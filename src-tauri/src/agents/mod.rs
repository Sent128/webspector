//! The three specialist agents (spec 4.5): what each one is told, what evidence it gets, and how
//! its answer is read back.

pub mod check;
pub mod evidence;
pub mod patch;
mod prompts;
pub mod report;

use std::path::Path;

use schemars::generate::SchemaSettings;
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::context::frames;
use crate::error::{AppError, Result};
use crate::i18n::Message;
use crate::sanitizer::{Sanitized, Sanitizer, Tally};
use crate::types::{AgentKind, AgentReport, ArchGraph, ArchitectureReport, BugReport, CodeReviewReport, EdgeOrigin, Language, ProposedEdit, SecurityReport};
use evidence::Section;

pub struct Prompt {
    pub system: Sanitized,
    pub user: Sanitized,
    pub tally: Tally,
    pub omissions: Vec<Message>,
    pub estimated_tokens: u32,
}

pub fn schema(agent: AgentKind) -> Value {
    match agent {
        AgentKind::Architecture => strict_schema::<ArchitectureReport>(),
        AgentKind::BugTriage => strict_schema::<BugReport>(),
        AgentKind::Security => strict_schema::<SecurityReport>(),
        AgentKind::CodeReview => strict_schema::<CodeReviewReport>(),
    }
}

/// The subset every provider's strict mode accepts: no `$ref`, closed objects, all fields
/// required, no numeric formats.
fn strict_schema<T: JsonSchema>() -> Value {
    fn tighten(v: &mut Value) {
        if let Value::Object(map) = v {
            for key in ["$schema", "title", "format", "minimum", "default"] {
                if !map.get(key).is_some_and(Value::is_object) { map.remove(key); }
            }
            if let Some(Value::Object(props)) = map.get("properties") {
                let names: Vec<Value> = props.keys().map(|k| k.as_str().into()).collect();
                map.insert("required".into(), names.into());
                map.insert("additionalProperties".into(), false.into());
            }
            map.values_mut().for_each(tighten);
        } else if let Value::Array(items) = v {
            items.iter_mut().for_each(tighten);
        }
    }
    let settings = SchemaSettings::draft2020_12().with(|s| s.inline_subschemas = true);
    let mut schema = settings.into_generator().into_root_schema_for::<T>().to_value();
    tighten(&mut schema);
    schema
}

/// Rough on purpose. Thai runs close to one token per character, code about 3.5 characters each.
pub fn estimate_tokens(text: &str) -> u32 {
    let ascii = text.bytes().filter(u8::is_ascii).count();
    let other = text.chars().filter(|c| !c.is_ascii()).count();
    u32::try_from(ascii * 10 / 35 + other).unwrap_or(u32::MAX)
}

/// Packs sections in order until the budget is spent, then sanitizes the finished text as a
/// whole. This last pass covers every byte that leaves, whatever the collectors did before.
pub fn build_prompt(
    agent: AgentKind, sections: Vec<Section>, language: Language, include_schema: bool, budget: u32, sanitizer: &Sanitizer,
) -> Prompt {
    let mut system = prompts::system(agent, language);
    if include_schema {
        // Small local models follow a schema better when they can also read it.
        system.push_str("\n\nAnswer with one JSON object matching this schema:\n");
        system.push_str(&schema(agent).to_string());
    }
    let mut left = budget.saturating_sub(estimate_tokens(&system));
    let mut user = String::new();
    let mut omissions = Vec::new();
    for Section { title, body } in sections {
        let cost = estimate_tokens(&body) + 20;
        let body = if cost <= left {
            body
        } else if left > 400 {
            omissions.push(tr!("Part of \"{title}\" was cut to fit the token limit", title));
            cut(&body, left - 60)
        } else {
            omissions.push(tr!("\"{title}\" was left out because it does not fit the token limit", title));
            continue;
        };
        left = left.saturating_sub(estimate_tokens(&body) + 20);
        user.push_str(&format!("<evidence name=\"{title}\">\n{}\n</evidence>\n\n", body.trim_end()));
    }
    user.push_str(prompts::task(agent));

    let mut tally = Tally::default();
    let system = sanitizer.clean(&system, &mut tally);
    let user = sanitizer.clean(&user, &mut tally);
    let estimated_tokens = estimate_tokens(system.as_str()) + estimate_tokens(user.as_str());
    Prompt { system, user, tally, omissions, estimated_tokens }
}

fn cut(text: &str, tokens: u32) -> String {
    let mut out = String::new();
    let mut used = 0;
    for line in text.lines() {
        used += estimate_tokens(line) + 1;
        if used > tokens { break; }
        out.push_str(line);
        out.push('\n');
    }
    out.push_str("[cut here to fit the token budget]");
    out
}

pub fn parse_report(agent: AgentKind, text: &str) -> Result<AgentReport> {
    fn read<T: DeserializeOwned>(text: &str) -> Result<T> {
        // Servers without schema support may wrap the object in prose or a code fence.
        let object = text.find('{').zip(text.rfind('}')).filter(|(a, b)| a < b).map_or(text, |(a, b)| &text[a..=b]);
        serde_json::from_str(object).map_err(|e| AppError::Upstream(tr!("The model's answer does not match the expected format. Send it again or choose another model ({error})", error = e)))
    }
    Ok(match agent {
        AgentKind::Architecture => AgentReport::Architecture(read(text)?),
        AgentKind::BugTriage => AgentReport::BugTriage(read(text)?),
        AgentKind::Security => {
            let mut report: SecurityReport = read(text)?;
            report.issues.sort_by_key(|i| i.severity);
            AgentReport::Security(report)
        }
        AgentKind::CodeReview => {
            let mut report: CodeReviewReport = read(text)?;
            report.issues.sort_by_key(|i| i.severity);
            AgentReport::CodeReview(report)
        }
    })
}

/// Models often name a file by its path in the stack trace. Point those at the workspace file.
pub fn localize(report: &mut AgentReport, root: &Path) {
    let paths: Box<dyn Iterator<Item = &mut String>> = match report {
        AgentReport::Architecture(_) => return,
        AgentReport::BugTriage(r) => Box::new(edit_paths(&mut r.edits).chain(r.root_causes.iter_mut().flat_map(|c| c.locations.iter_mut()).map(|l| &mut l.file))),
        AgentReport::Security(r) => Box::new(edit_paths(&mut r.edits)),
        AgentReport::CodeReview(r) => Box::new(edit_paths(&mut r.edits).chain(r.issues.iter_mut().flat_map(|c| c.locations.iter_mut()).map(|l| &mut l.file))),
    };
    frames::localize(root, paths);
}

/// The paths of edits that change an existing file. An edit without `search` creates a file, so
/// its path is not expected to exist yet.
fn edit_paths(edits: &mut [ProposedEdit]) -> impl Iterator<Item = &mut String> {
    edits.iter_mut().filter(|e| !e.search.is_empty()).map(|e| &mut e.file)
}

pub fn edits(report: &AgentReport) -> &[ProposedEdit] {
    match report {
        AgentReport::Architecture(_) => &[],
        AgentReport::BugTriage(r) => &r.edits,
        AgentReport::Security(r) => &r.edits,
        AgentReport::CodeReview(r) => &r.edits,
    }
}

/// Adds the model's edges between components we actually found. An edge naming an unknown
/// component stays only in the report text, so the graph never shows an invented box.
pub fn merge_inferred(mut graph: ArchGraph, report: &ArchitectureReport) -> ArchGraph {
    let find = |name: &str| graph.node(name).map(|n| n.id.clone());
    let extra: Vec<_> = report
        .inferred_edges
        .iter()
        .filter_map(|e| {
            let (from, to) = (find(&e.from)?, find(&e.to)?);
            let known = from == to || graph.edges.iter().any(|x| x.from == from && x.to == to);
            (!known).then(|| crate::types::ArchEdge { from, to, label: Some(e.label.clone()).filter(|l| !l.is_empty()), origin: EdgeOrigin::Ai })
        })
        .collect();
    graph.edges.extend(extra);
    graph
}

#[cfg(test)]
mod tests;
