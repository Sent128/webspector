//! Turns the model's search/replace edits into unified diffs. Diffs are computed here from the
//! file on disk, so one marked `Applies` really does, which a diff written by a model often
//! does not. Nothing in this module writes to the workspace.

use std::collections::BTreeMap;
use std::path::{Component, Path};

use serde::Deserialize;
use similar::TextDiff;

use crate::collectors::workspace;
use crate::sanitizer::{Sanitizer, Tally, contains_placeholder};
use crate::types::{PatchFile, PatchStatus, ProposedEdit};

pub fn build(root: &Path, edits: &[ProposedEdit], sanitizer: &Sanitizer) -> Vec<PatchFile> {
    let mut by_file: BTreeMap<String, Vec<&ProposedEdit>> = BTreeMap::new();
    for edit in edits { by_file.entry(normalize(&edit.file)).or_default().push(edit); }
    by_file.into_iter().flat_map(|(file, edits)| patch_file(root, &file, &edits, sanitizer)).collect()
}

fn normalize(path: &str) -> String { path.trim().trim_start_matches("./").replace('\\', "/") }

fn inside(path: &str) -> bool {
    // Git refuses patches to its own folder, and a hook placed there would run code.
    !path.is_empty() && Path::new(path).components().all(|c| matches!(c, Component::Normal(n) if !n.eq_ignore_ascii_case(".git")))
}

/// Edits that fit are combined into one diff per file. Each one that does not is reported alone.
fn patch_file(root: &Path, file: &str, edits: &[&ProposedEdit], sanitizer: &Sanitizer) -> Vec<PatchFile> {
    let failed = |e: &ProposedEdit, status| PatchFile { file: file.into(), rationale: e.rationale.clone(), status, diff: String::new() };
    if !inside(file) || !workspace::stays_inside(root, file) { return edits.iter().map(|e| failed(e, PatchStatus::OutsideWorkspace)).collect(); }

    let exists = root.join(file).symlink_metadata().is_ok();
    let old = if exists {
        match workspace::read_exact(root, file) {
            Ok(text) => text,
            Err(_) => return edits.iter().map(|e| failed(e, PatchStatus::Unreadable)).collect(),
        }
    } else {
        String::new()
    };

    let mut new = old.clone();
    let mut out = Vec::new();
    let mut reasons = Vec::new();
    for edit in edits {
        match apply(&new, edit, exists) {
            Ok(text) => { new = text; reasons.push(edit.rationale.clone()); }
            Err(status) => out.push(failed(edit, status)),
        }
    }
    if new != old {
        let from = if exists { format!("a/{file}") } else { "/dev/null".into() };
        let diff = TextDiff::from_lines(old.as_str(), new.as_str()).unified_diff().context_radius(3).header(&from, &format!("b/{file}")).to_string();
        // Context lines come from the real file and may hold a secret. Reports get shared, so
        // hide it and stop calling the diff applicable.
        let mut tally = Tally::default();
        let clean = sanitizer.clean(&diff, &mut tally).as_str().to_owned();
        let status = if !tally.counts().is_empty() {
            PatchStatus::TouchesRedacted
        } else if (!exists || is_well_formed(file, &old)) && !is_well_formed(file, &new) {
            PatchStatus::BreaksFile
        } else {
            PatchStatus::Applies
        };
        out.insert(0, PatchFile { file: file.into(), rationale: reasons.join("\n"), status, diff: clean });
    }
    out
}

/// Models sometimes replace one line with a whole block that repeats what follows it. The edit fits,
/// but leaves a key twice or a bracket too many.
fn is_well_formed(file: &str, text: &str) -> bool {
    match Path::new(file).extension().and_then(|e| e.to_str()).unwrap_or_default() {
        "json" => serde_json::from_str::<serde_json::Value>(text).is_ok(),
        "yml" | "yaml" => serde_yaml_ng::Deserializer::from_str(text).all(|doc| serde_yaml_ng::Value::deserialize(doc).is_ok()),
        "toml" => text.parse::<toml::Table>().is_ok(),
        "md" | "txt" => true,
        _ => ["()", "[]", "{}"].iter().all(|pair| text.matches(&pair[..1]).count() == text.matches(&pair[1..]).count()),
    }
}

fn apply(text: &str, edit: &ProposedEdit, exists: bool) -> Result<String, PatchStatus> {
    if contains_placeholder(&edit.search) || contains_placeholder(&edit.replace) { return Err(PatchStatus::TouchesRedacted); }
    if !exists {
        // Only an edit that says "new file" may create one. Any other means a wrong path.
        return if edit.search.is_empty() && text.is_empty() { Ok(edit.replace.clone()) } else { Err(PatchStatus::FileMissing) };
    }
    let (search, replace) = if text.contains("\r\n") {
        (to_crlf(&edit.search), to_crlf(&edit.replace))
    } else {
        (edit.search.clone(), edit.replace.clone())
    };
    match if search.is_empty() { 0 } else { text.matches(&search).count() } {
        0 => Err(PatchStatus::SearchNotFound),
        1 => Ok(text.replacen(&search, &replace, 1)),
        _ => Err(PatchStatus::Ambiguous),
    }
}

fn to_crlf(s: &str) -> String { s.replace("\r\n", "\n").replace('\n', "\r\n") }
