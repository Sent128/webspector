//! Package manifests and lockfiles.

use std::collections::BTreeMap;

use serde_json::Value;

use super::docker::Owners;
use super::{Kind, Report, Source};
use crate::types::{Dependency, Ecosystem, NodeKind};

/// Libraries that say how a service is built or what it talks to.
const TELLING: &[&str] = &[
    "express", "fastify", "koa", "next", "nuxt", "@nestjs/core", "@hapi/hapi", "react", "vue", "pg", "mysql", "mysql2", "mongodb", "mongoose",
    "@prisma/client", "typeorm", "sequelize", "knex", "redis", "ioredis", "amqplib", "kafkajs", "bull", "bullmq", "socket.io", "graphql", "@grpc/grpc-js",
    "@aws-sdk/client-s3", "@aws-sdk/client-sqs", "stripe", "elasticsearch", "@elastic/elasticsearch",
    "django", "flask", "fastapi", "gunicorn", "uvicorn", "psycopg2", "psycopg2-binary", "psycopg", "asyncpg", "sqlalchemy", "pymysql", "pymongo", "celery", "pika", "kafka-python", "boto3",
    "axum", "actix-web", "rocket", "warp", "tonic", "sqlx", "diesel", "tokio-postgres", "rdkafka", "lapin", "aws-sdk-s3",
];

/// What the manifests in one folder say.
#[derive(Default)]
pub struct Package { pub name: Option<String>, files: Vec<String>, libraries: Vec<String> }

/// Reads every manifest. The result is keyed by folder.
pub fn read(sources: &[Source], project: &str, report: &mut Report) -> BTreeMap<String, Package> {
    let mut packages: BTreeMap<String, Package> = BTreeMap::new();
    for source in sources {
        let (name, libraries) = match source.kind {
            Kind::PackageJson => match report.parsed(&source.path, serde_json::from_str::<Value>(&source.text)) {
                Some(v) => package_json(&v),
                None => continue,
            },
            Kind::CargoToml => match report.parsed(&source.path, source.text.parse::<toml::Table>()) {
                Some(t) => cargo_toml(&t),
                None => continue,
            },
            Kind::Requirements => (None, requirements(source, report)),
            Kind::NpmLock => {
                if let Some(v) = report.parsed(&source.path, serde_json::from_str::<Value>(&source.text)) { npm_lock(&v, source, report); }
                continue;
            }
            Kind::CargoLock => {
                if let Some(t) = report.parsed(&source.path, source.text.parse::<toml::Table>()) { cargo_lock(&t, source, report); }
                continue;
            }
            Kind::OtherLock => {
                report.warnings.push(tr!("{path}: this lockfile type is not supported, so dependency versions were not checked", path = source.path));
                continue;
            }
            _ => continue,
        };
        let package = packages.entry(source.dir().to_owned()).or_default();
        package.name = package.name.take().or(name);
        package.files.push(source.path.clone());
        package.libraries.extend(libraries.into_iter().filter(|l| TELLING.contains(&l.as_str())));
    }

    // Without any infrastructure file, the application itself is still worth drawing.
    if report.graph.nodes().is_empty() && !sources.iter().any(|s| s.kind == Kind::Dockerfile)
        && let Some(root) = packages.get("")
    {
        report.graph.node(root.name.as_deref().unwrap_or(project), NodeKind::Service, &root.files[0]);
    }
    packages
}

/// Adds the manifests of a folder to the component built from it.
pub fn attach(packages: &BTreeMap<String, Package>, owners: &Owners, report: &mut Report) {
    for (dir, package) in packages {
        let named = || package.name.as_ref().map(|n| n.to_lowercase()).filter(|n| report.graph.get(n).is_some());
        let ids = match owners.get(dir) {
            Some(ids) => ids.clone(),
            None => named().into_iter().collect(),
        };
        for id in ids {
            for file in &package.files { report.graph.node(&id, NodeKind::Service, file); }
            if !package.libraries.is_empty() { report.graph.detail(&id, format!("libraries: {}", package.libraries.join(", "))); }
        }
    }
}

fn package_json(v: &Value) -> (Option<String>, Vec<String>) {
    // `@acme/shop` is deployed as `shop`.
    let name = v["name"].as_str().map(|n| n.rsplit('/').next().unwrap_or(n).to_owned());
    (name, v["dependencies"].as_object().into_iter().flatten().map(|(k, _)| k.clone()).collect())
}

fn cargo_toml(t: &toml::Table) -> (Option<String>, Vec<String>) {
    let name = t.get("package").and_then(|p| p.get("name")?.as_str()).map(str::to_owned);
    (name, t.get("dependencies").and_then(toml::Value::as_table).into_iter().flatten().map(|(k, _)| k.clone()).collect())
}

fn add(report: &mut Report, source: &Source, ecosystem: Ecosystem, name: &str, version: &str) {
    let dependency = Dependency { name: name.into(), version: version.into(), ecosystem, manifest: source.path.clone() };
    report.dependencies.push(dependency);
}

fn npm_lock(v: &Value, source: &Source, report: &mut Report) {
    let mut found = std::collections::BTreeSet::new();
    if let Some(packages) = v["packages"].as_object() {
        for (path, package) in packages {
            // Workspace folders are the project's own code, and links point at them.
            let Some((_, name)) = path.rsplit_once("node_modules/") else { continue };
            if package["link"].as_bool() == Some(true) { continue; }
            // An alias keeps the real name in `name`.
            let name = package["name"].as_str().unwrap_or(name);
            if let Some(version) = package["version"].as_str() { found.insert((name.to_owned(), version.to_owned())); }
        }
    } else if v["dependencies"].is_object() {
        npm_lock_v1(&v["dependencies"], &mut found);
    } else if v["lockfileVersion"].is_null() {
        report.warnings.push(tr!("{path}: could not be read: not an npm lockfile", path = source.path));
    }
    for (name, version) in found { add(report, source, Ecosystem::Npm, &name, &version); }
}

/// npm 6 nests the packages instead of listing their paths.
fn npm_lock_v1(dependencies: &Value, found: &mut std::collections::BTreeSet<(String, String)>) {
    for (name, package) in dependencies.as_object().into_iter().flatten() {
        let version = package["version"].as_str().unwrap_or_default();
        if version.starts_with(|c: char| c.is_ascii_digit()) { found.insert((name.clone(), version.to_owned())); }
        npm_lock_v1(&package["dependencies"], found);
    }
}

fn cargo_lock(t: &toml::Table, source: &Source, report: &mut Report) {
    for package in t.get("package").and_then(toml::Value::as_array).into_iter().flatten() {
        let field = |key: &str| package.get(key).and_then(toml::Value::as_str);
        // Packages without a source are members of this workspace.
        if let (Some(name), Some(version), Some(_)) = (field("name"), field("version"), field("source")) {
            add(report, source, Ecosystem::Cargo, name, version);
        }
    }
}

/// Records the pinned versions and returns every package name.
fn requirements(source: &Source, report: &mut Report) -> Vec<String> {
    let mut names = Vec::new();
    for line in source.text.lines() {
        let line = line.split(" #").next().unwrap_or(line).split(';').next().unwrap_or(line).trim();
        if line.is_empty() || line.starts_with(['#', '-']) || line.contains("://") { continue; }
        let end = line.find(|c: char| !(c.is_ascii_alphanumeric() || "-_.".contains(c))).unwrap_or(line.len());
        // PyPI treats `Flask_Login` and `flask-login` as one name.
        let name = line[..end].to_lowercase().replace(['_', '.'], "-");
        let after_extras = line[end..].trim_start();
        let spec = after_extras.strip_prefix('[').and_then(|r| r.split_once(']')).map_or(after_extras, |(_, s)| s).trim_start();
        if let Some(version) = spec.strip_prefix("==").map(|v| v.trim_start_matches('=').trim())
            && let Some(version) = version.split_whitespace().next()
            && !version.contains(['*', ','])
        {
            add(report, source, Ecosystem::PyPi, &name, version);
        }
        names.push(name);
    }
    names
}
