//! Infrastructure and manifest files: graph, misconfigurations, dependency versions.

mod compose;
mod docker;
mod graph;
mod kubernetes;
mod manifests;
mod nginx;
pub mod rules;
mod terraform;
mod yaml;

use std::path::Path;

use super::workspace;
use crate::error::{AppError, Result};
use crate::i18n::Message;
use crate::types::{Dependency, WorkspaceAnalysis};
use graph::Graph;
use rules::Findings;

/// Lockfiles of large projects pass the 1 MB that is enough for everything else.
const MAX_LOCKFILE: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind { Dockerfile, Compose, Kubernetes, Terraform, Nginx, PackageJson, CargoToml, Requirements, NpmLock, CargoLock, YarnLock, PnpmLock, PythonLock, OtherLock }

/// A recognized file and its text.
struct Source { path: String, kind: Kind, text: String }

impl Source {
    fn dir(&self) -> &str { dir_of(&self.path) }
}

/// What the parsers fill in.
#[derive(Default)]
struct Report { graph: Graph, findings: Findings, dependencies: Vec<Dependency>, warnings: Vec<Message> }

impl Report {
    /// Records why a file was left out and keeps going with the others.
    fn parsed<T>(&mut self, path: &str, result: std::result::Result<T, impl std::fmt::Display>) -> Option<T> {
        result.map_err(|e| self.warnings.push(tr!("{path}: could not be read: {reason}", path, reason = first_line(&e.to_string())))).ok()
    }
}

pub fn analyze(root: &Path) -> Result<WorkspaceAnalysis> {
    let root = &root.canonicalize().map_err(|_| AppError::NotFound(tr!("{path}: folder not found", path = root.display())))?;
    let project = root.file_name().and_then(|n| n.to_str()).unwrap_or("app");
    let mut report = Report::default();
    let mut sources = Vec::new();
    for path in workspace::files(root) {
        let Some(kind) = classify(root, &path) else { continue };
        let max = if matches!(kind, Kind::NpmLock | Kind::CargoLock | Kind::YarnLock | Kind::PnpmLock | Kind::PythonLock) { MAX_LOCKFILE } else { 1 << 20 };
        match workspace::read_up_to(root, &path, max) {
            Ok(text) => sources.push(Source { path, kind, text }),
            Err(e) => report.warnings.push(e.into_message()),
        }
    }
    let of = |kind: Kind| sources.iter().filter(move |s| s.kind == kind);

    // Compose and Kubernetes name the services, so the files that only describe one come after.
    let dockerfiles = docker::read(of(Kind::Dockerfile), &mut report);
    let mut owners = compose::read(of(Kind::Compose), &dockerfiles, &mut report);
    kubernetes::read(of(Kind::Kubernetes), &mut report);
    terraform::read(of(Kind::Terraform), &mut report);
    let packages = manifests::read(&sources, project, &mut report);
    docker::attach(&dockerfiles, &packages, project, &mut owners, &mut report);
    manifests::attach(&packages, &owners, &mut report);
    nginx::read(of(Kind::Nginx), &owners, &mut report);

    Ok(WorkspaceAnalysis {
        graph: report.graph.finish(),
        findings: report.findings.finish(),
        dependencies: report.dependencies,
        warnings: report.warnings,
    })
}

/// The files `analyze` reads, for the workspace overview.
pub(crate) fn config_files(root: &Path, files: &[String]) -> Vec<String> {
    files.iter().filter(|f| classify(root, f).is_some_and(|k| k != Kind::OtherLock)).cloned().collect()
}

/// Lockfiles whose exact versions are already pulled out, so the text itself need not go to the
/// model. They are large and add nothing a dependency list does not already carry.
pub(crate) fn is_lockfile(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    matches!(name.as_str(), "package-lock.json" | "npm-shrinkwrap.json" | "cargo.lock" | "yarn.lock" | "pnpm-lock.yaml" | "poetry.lock" | "uv.lock")
}

fn classify(root: &Path, path: &str) -> Option<Kind> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let lower = name.to_ascii_lowercase();
    let yaml = lower.ends_with(".yml") || lower.ends_with(".yaml");
    let content = || workspace::read(root, path).ok();
    Some(match lower.as_str() {
        "package.json" => Kind::PackageJson,
        "cargo.toml" => Kind::CargoToml,
        "package-lock.json" | "npm-shrinkwrap.json" => Kind::NpmLock,
        "cargo.lock" => Kind::CargoLock,
        "yarn.lock" => Kind::YarnLock,
        "pnpm-lock.yaml" => Kind::PnpmLock,
        "poetry.lock" | "uv.lock" => Kind::PythonLock,
        "bun.lock" | "pipfile.lock" => Kind::OtherLock,
        n if n.ends_with(".dockerignore") => return None,
        n if n == "dockerfile" || n == "containerfile" || n.starts_with("dockerfile.") || n.ends_with(".dockerfile") => Kind::Dockerfile,
        n if yaml && ["docker-compose", "compose"].iter().any(|p| n.strip_prefix(p).is_some_and(|r| r.starts_with(['.', '-', '_']))) => Kind::Compose,
        n if n.ends_with(".tf") => Kind::Terraform,
        n if n.ends_with(".txt") && (n.starts_with("requirements") || path.contains("requirements/")) => Kind::Requirements,
        _ if yaml => {
            let text = content()?;
            let has = |key: &str| text.lines().any(|l| l.starts_with(key));
            if !(has("apiVersion:") && has("kind:")) { return None; }
            Kind::Kubernetes
        }
        n if n.ends_with(".conf") || n.ends_with(".conf.template") || path.contains("sites-available/") || path.contains("sites-enabled/") => {
            let nginx_name = n.contains("nginx") || path.split('/').any(|d| d.contains("nginx") || d == "conf.d" || d.starts_with("sites-"));
            let text = content().filter(|_| nginx_name)?;
            let has_blocks = ["server", "upstream", "location"].iter().any(|w| text.contains(w)) && text.contains('{');
            if !has_blocks || text.contains("<VirtualHost") { return None; }
            Kind::Nginx
        }
        _ => return None,
    })
}

fn dir_of(path: &str) -> &str { path.rsplit_once('/').map_or("", |(dir, _)| dir) }

/// Resolves `relative` against a folder of the workspace, both with `/` separators.
fn join(dir: &str, relative: &str) -> String {
    let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    for part in relative.split('/') {
        match part {
            "" | "." => {}
            ".." => { parts.pop(); }
            part => parts.push(part),
        }
    }
    parts.join("/")
}

/// Parsers quote the offending source below this line, which may hold a secret.
fn first_line(text: &str) -> &str { text.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or_default().trim_start_matches("--> ") }

/// True when an image has no tag, or the moving tag `latest`.
fn is_unpinned(image: &str) -> bool {
    if image.contains('@') || image.contains(['$', '{']) || image.is_empty() { return false; }
    let name = image.rsplit('/').next().unwrap_or(image);
    name.split_once(':').is_none_or(|(_, tag)| tag == "latest")
}

/// True when `name=value` puts a secret in the file. The value itself is never reported.
fn is_literal_secret(name: &str, value: &str) -> bool {
    let value = value.trim();
    let reference = value.is_empty() || value.contains("$") || value.contains("{{") || value.starts_with(['<', '/']) || value.starts_with("arn:") || value.parse::<bool>().is_ok();
    if reference { return false; }
    let has_password = value.split_once("://").and_then(|(_, rest)| rest.rsplit_once('@')).is_some_and(|(user, _)| user.split_once(':').is_some_and(|(_, p)| !p.is_empty()));
    has_password || is_secret_name(name)
}

fn is_secret_name(name: &str) -> bool {
    const SECRET: &[&str] = &["PASSWORD", "PASSWD", "PASSPHRASE", "SECRET", "TOKEN", "API_KEY", "APIKEY", "PRIVATE_KEY", "ACCESS_KEY", "CREDENTIAL"];
    const ABOUT: &[&str] = &["_FILE", "_PATH", "_URL", "_URI", "_NAME", "_ID", "_ARN", "_TTL", "_HEADER", "_HOST", "_PORT", "_TYPE", "_ALGORITHM", "_LENGTH", "TOKENS", "_EXPIRY", "_EXPIRES_IN", "_EXPIRATION", "_ENABLED", "_REGION"];
    let name = name.to_ascii_uppercase().replace('-', "_");
    SECRET.iter().any(|s| name.contains(s)) && !ABOUT.iter().any(|s| name.ends_with(s)) && !name.contains("ALLOW_EMPTY")
}

#[cfg(test)]
mod tests;
