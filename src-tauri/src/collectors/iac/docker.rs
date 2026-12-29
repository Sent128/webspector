//! Dockerfiles: what the image runs, and how it was built.

use std::collections::{BTreeMap, HashMap};

use super::graph::{image_name, kind_of_image};
use super::manifests::Package;
use super::{Report, Source, dir_of, is_literal_secret, is_secret_name, is_unpinned, join, rules};
use crate::types::NodeKind;

struct Instruction { line: usize, name: String, args: String }

pub struct Dockerfile {
    /// Image of the final stage, after following earlier stages. `None` when it depends on a build argument.
    pub image: Option<String>,
    pub has_healthcheck: bool,
    ports: Vec<String>,
    /// Paths copied in from the build context.
    pub copies: Vec<String>,
}

impl Dockerfile {
    pub fn kind(&self) -> NodeKind { self.image.as_deref().map_or(NodeKind::Service, kind_of_image) }
}

/// Which components a file belongs to, by the path of a Dockerfile, build context or mounted file.
pub type Owners = BTreeMap<String, Vec<String>>;

pub fn read<'a>(sources: impl Iterator<Item = &'a Source>, report: &mut Report) -> BTreeMap<String, Dockerfile> {
    let mut files = BTreeMap::new();
    for source in sources {
        let instructions = instructions(&source.text);
        if !instructions.iter().any(|i| i.name == "FROM") {
            report.warnings.push(tr!("{path}: could not be read: no FROM instruction found", path = source.path));
            continue;
        }
        files.insert(source.path.clone(), inspect(&source.path, &instructions, report));
    }
    files
}

/// Adds what each Dockerfile says to the component built from it, creating one if no other file did.
pub fn attach(files: &BTreeMap<String, Dockerfile>, packages: &BTreeMap<String, Package>, project: &str, owners: &mut Owners, report: &mut Report) {
    for (path, file) in files {
        let dir = dir_of(path);
        let ids = owners.entry(path.clone()).or_insert_with(|| {
            let folder = dir.rsplit('/').next().filter(|d| !d.is_empty() && !["docker", "build", "deploy", ".docker"].contains(d)).unwrap_or(project);
            let name = packages.get(dir).and_then(|p| p.name.as_deref()).unwrap_or(folder);
            // A manifest that deploys `registry.example/shop-api:1.2` means this image.
            let deployed = report.graph.nodes().iter().find(|n| {
                n.details.iter().filter_map(|d| d.strip_prefix("image: ")).any(|i| [name, folder].contains(&image_name(i)))
            });
            vec![deployed.map_or_else(|| name.to_lowercase(), |n| n.id.clone())]
        }).clone();
        for id in &ids {
            report.graph.node(id, file.kind(), path);
            if let Some(image) = &file.image { report.graph.detail(id, format!("base image: {image}")); }
            for port in &file.ports { report.graph.detail(id, format!("expose: {port}")); }
        }
        owners.entry(dir.to_owned()).or_insert_with(|| ids.clone());
        for copied in &file.copies { owners.entry(join(dir, copied)).or_insert_with(|| ids.clone()); }
    }
}

fn inspect(path: &str, instructions: &[Instruction], report: &mut Report) -> Dockerfile {
    struct Stage { name: Option<String>, image: Option<String>, user: Option<String> }
    let mut args: HashMap<String, String> = HashMap::new();
    let mut stages: Vec<Stage> = Vec::new();
    let mut file = Dockerfile { image: None, has_healthcheck: false, ports: Vec::new(), copies: Vec::new() };
    let findings = &mut report.findings;
    let mut last_from = 0;

    for Instruction { line, name, args: text } in instructions {
        match name.as_str() {
            "FROM" => {
                last_from = *line;
                let words: Vec<&str> = text.split_whitespace().filter(|w| !w.starts_with("--")).collect();
                let image = expand(words.first().copied().unwrap_or_default(), &args);
                let alias = words.iter().position(|w| w.eq_ignore_ascii_case("as")).and_then(|i| words.get(i + 1)).map(|n| n.to_lowercase());
                let parent = stages.iter().rev().find(|s| s.name.as_deref() == Some(&image.to_lowercase()));
                let stage = match parent {
                    Some(p) => Stage { name: alias, image: p.image.clone(), user: p.user.clone() },
                    None => {
                        if image != "scratch" && is_unpinned(&image) { findings.add(&rules::DOCKER_UNPINNED, path, format!("line {line}: {image}")); }
                        Stage { name: alias, image: (!image.contains('$')).then_some(image), user: None }
                    }
                };
                stages.push(stage);
                (file.has_healthcheck, file.ports, file.copies) = (false, Vec::new(), Vec::new());
            }
            "ARG" => {
                for (key, value) in pairs(text) {
                    if is_secret_name(&key) { findings.add(&rules::DOCKER_SECRET_ARG, path, format!("line {line}: ARG {key}")); }
                    args.insert(key, value);
                }
            }
            "ENV" => for (key, value) in pairs(text) {
                if is_literal_secret(&key, &expand(&value, &args)) { findings.add(&rules::DOCKER_SECRET_ENV, path, format!("line {line}: ENV {key}")); }
            },
            "ADD" if ["http://", "https://"].iter().any(|s| text.contains(s)) && !text.contains("--checksum") => {
                findings.add(&rules::DOCKER_ADD_URL, path, format!("line {line}"));
            }
            "USER" => if let Some(stage) = stages.last_mut() { stage.user = Some(expand(text, &args)); },
            "HEALTHCHECK" => file.has_healthcheck = !text.eq_ignore_ascii_case("none"),
            "EXPOSE" => file.ports.extend(text.split_whitespace().map(|p| expand(p, &args))),
            "COPY" | "ADD" if !text.contains("--from") => {
                let words: Vec<&str> = text.split_whitespace().filter(|w| !w.starts_with("--")).collect();
                file.copies.extend(words.split_last().map_or(&[][..], |(_, from)| from).iter().map(|w| w.trim_matches(['[', '"', ',']).to_owned()));
            }
            _ => {}
        }
    }

    let last = stages.pop().expect("read() checked for FROM");
    // Some images already switch to another user.
    let safe_base = last.image.as_deref().is_some_and(|i| ["nonroot", "unprivileged", "rootless", "cgr.dev/chainguard"].iter().any(|s| i.contains(s)));
    let user = last.user.as_deref().map(|u| u.split(':').next().unwrap_or(u).trim());
    match user {
        Some("root" | "0") => findings.add(&rules::DOCKER_ROOT, path, "USER root"),
        None if !safe_base && last.image.as_deref() != Some("scratch") => findings.add(&rules::DOCKER_ROOT, path, format!("no USER after FROM on line {last_from}")),
        _ => {}
    }
    file.image = last.image;
    file
}

/// Joins continued lines and skips comments and heredoc bodies.
fn instructions(text: &str) -> Vec<Instruction> {
    let mut found: Vec<Instruction> = Vec::new();
    let mut continues = false;
    let mut heredoc: Option<String> = None;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if let Some(end) = &heredoc {
            if line == end { heredoc = None; }
            continue;
        }
        if line.is_empty() || line.starts_with('#') { continue; }
        let (body, more) = match line.strip_suffix(['\\', '`']) { Some(b) => (b.trim_end(), true), None => (line, false) };
        if continues && let Some(last) = found.last_mut() {
            last.args.push(' ');
            last.args.push_str(body);
        } else {
            let (name, args) = body.split_once(char::is_whitespace).unwrap_or((body, ""));
            found.push(Instruction { line: i + 1, name: name.to_uppercase(), args: args.trim().into() });
        }
        continues = more;
        if !more && let Some((_, marker)) = body.split_once("<<") {
            let marker: String = marker.trim_start_matches(['-', '"', '\'']).chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
            if !marker.is_empty() { heredoc = Some(marker); }
        }
    }
    found
}

/// `A=1 B="two words"`, or the old form `A one value`.
fn pairs(text: &str) -> Vec<(String, String)> {
    let first = text.split_whitespace().next().unwrap_or_default();
    if !first.contains('=') {
        let (key, value) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
        return vec![(key.into(), value.trim().into())];
    }
    let mut found = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    for c in text.chars().chain([' ']) {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => word.push(c),
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c.is_whitespace() => {
                if let Some((key, value)) = word.split_once('=') { found.push((key.into(), value.into())); }
                word.clear();
            }
            None => word.push(c),
        }
    }
    found
}

/// Replaces `$NAME` and `${NAME}` with the default of a build argument, when it has one.
fn expand(text: &str, args: &HashMap<String, String>) -> String {
    let mut out = super::graph::with_defaults(text);
    let mut names: Vec<_> = args.iter().filter(|(_, v)| !v.is_empty()).collect();
    names.sort_by_key(|(k, _)| std::cmp::Reverse(k.len()));
    for (key, value) in names { out = out.replace(&format!("${{{key}}}"), value).replace(&format!("${key}"), value); }
    out
}
