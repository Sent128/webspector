//! Docker Compose files.

use std::collections::BTreeMap;

use super::docker::{Dockerfile, Owners};
use super::graph::{DEPENDS_ON, Endpoint, kind_of_image, with_defaults};
use super::yaml::{Value, at, entries, is_true, list, text, text_at};
use super::{Report, Source, is_literal_secret, is_unpinned, join, rules, yaml};
use crate::types::NodeKind;

pub fn read<'a>(sources: impl Iterator<Item = &'a Source>, dockerfiles: &BTreeMap<String, Dockerfile>, report: &mut Report) -> Owners {
    let mut owners = Owners::new();
    for source in sources {
        let Some(file) = report.parsed(&source.path, yaml::parse(&source.text)) else { continue };
        if at(&file, "services").and_then(Value::as_mapping).is_none() {
            report.warnings.push(tr!("{path}: could not be read: no services found", path = source.path));
            continue;
        }
        for (name, service) in entries(&file, "services") { read_service(name, service, source, dockerfiles, &mut owners, report); }
    }
    owners
}

fn read_service(name: &str, service: &Value, source: &Source, dockerfiles: &BTreeMap<String, Dockerfile>, owners: &mut Owners, report: &mut Report) {
    let file = &source.path;
    let image = text_at(service, "image").map(|i| with_defaults(&i));
    let build = at(service, "build").and_then(|b| {
        let context = text(b).or_else(|| text_at(b, "context")).unwrap_or_else(|| ".".into());
        if context.contains("://") { return None; }
        let context = join(source.dir(), &with_defaults(&context));
        let dockerfile = join(&context, &text_at(b, "dockerfile").unwrap_or_else(|| "Dockerfile".into()));
        Some((context, dockerfile))
    });
    let built = build.as_ref().and_then(|(_, path)| dockerfiles.get(path));
    // With `build`, `image` is only the name of the result.
    let kind = match (&build, &image) {
        (Some(_), _) => built.map_or(NodeKind::Service, Dockerfile::kind),
        (None, Some(image)) => kind_of_image(image),
        (None, None) => NodeKind::Service,
    };

    let node = report.graph.node(name, kind, file);
    let id = node.id.clone();
    let replicas = text_at(service, "deploy.replicas").or_else(|| text_at(service, "scale")).and_then(|n| n.parse().ok());
    node.replicas = replicas.or(node.replicas);
    if let Some(image) = &image { report.graph.detail(&id, format!("image: {image}")); }
    for host in [text_at(service, "container_name"), text_at(service, "hostname")].into_iter().flatten() { report.graph.alias(&host, &id); }
    for (_, network) in entries(service, "networks") {
        for alias in list(network, "aliases").iter().filter_map(text) { report.graph.alias(&alias, &id); }
    }
    if let Some((context, dockerfile)) = build {
        owners.entry(context).or_default().push(id.clone());
        owners.entry(dockerfile).or_default().push(id.clone());
    }

    // Both are a list of names or a map keyed by name.
    let names = |key: &str| {
        let listed = list(service, key).iter().filter_map(text).collect::<Vec<_>>();
        if listed.is_empty() { entries(service, key).map(|(k, _)| k.to_owned()).collect() } else { listed }
    };
    for target in names("depends_on") { report.graph.link(&id, component(&target, DEPENDS_ON), file); }
    for target in names("links") { report.graph.link(&id, component(target.split(':').next().unwrap_or(&target), "link"), file); }

    for (key, value) in environment(service) {
        if is_literal_secret(&key, &value) { report.findings.add(&rules::COMPOSE_SECRET, file, format!("{name}: {key}")); }
        report.graph.link_env(&id, &key, &value, file);
    }

    for volume in list(service, "volumes") {
        let from = text(volume).map(|v| v.split(':').next().unwrap_or_default().to_owned()).or_else(|| text_at(volume, "source"));
        let Some(from) = from else { continue };
        if from.ends_with("docker.sock") { report.findings.add(&rules::COMPOSE_SOCKET, file, name); }
        if from.starts_with('.') { owners.entry(join(source.dir(), &from)).or_default().push(id.clone()); }
    }

    let is_datastore = matches!(kind, NodeKind::Database | NodeKind::Cache | NodeKind::Queue);
    for port in list(service, "ports").iter().filter_map(Port::read) {
        report.graph.detail(&id, format!("port: {}", port.shown));
        if is_datastore && port.on_all_interfaces { report.findings.add(&rules::COMPOSE_PUBLIC_DATASTORE, file, format!("{name} ({})", port.shown)); }
    }

    if is_true(service, "privileged") { report.findings.add(&rules::COMPOSE_PRIVILEGED, file, name); }
    if text_at(service, "network_mode").as_deref() == Some("host") { report.findings.add(&rules::COMPOSE_HOST_NETWORK, file, name); }
    if at(service, "build").is_none() && let Some(image) = image.filter(|i| is_unpinned(i)) {
        report.findings.add(&rules::COMPOSE_UNPINNED, file, format!("{name}: {image}"));
    }
    let checks_health = at(service, "healthcheck").is_some_and(|h| !is_true(h, "disable")) || built.is_some_and(|b| b.has_healthcheck);
    if !checks_health { report.findings.add(&rules::COMPOSE_NO_HEALTHCHECK, file, name); }
    if at(service, "restart").is_none() && at(service, "deploy.restart_policy").is_none() { report.findings.add(&rules::COMPOSE_NO_RESTART, file, name); }
}

fn component(name: &str, label: &str) -> Endpoint { Endpoint { host: name.to_lowercase(), scheme: Some(label.into()), guess: true } }

/// `environment` as a map or as a `NAME=value` list. Names without a value come from the host.
fn environment(service: &Value) -> Vec<(String, String)> {
    let listed = list(service, "environment").iter().filter_map(|v| {
        let line = text(v)?;
        let (key, value) = line.split_once('=')?;
        Some((key.to_owned(), value.to_owned()))
    });
    listed.chain(entries(service, "environment").filter_map(|(k, v)| Some((k.to_owned(), text(v)?)))).collect()
}

struct Port { shown: String, on_all_interfaces: bool }

impl Port {
    /// `8080:80`, `127.0.0.1:5432:5432`, `5432`, or the long form with `published` and `host_ip`.
    fn read(value: &Value) -> Option<Self> {
        let (ip, shown) = if let Some(short) = text(value) {
            let short = with_defaults(&short);
            let mut parts: Vec<&str> = short.rsplitn(3, ':').collect();
            parts.reverse();
            let ip = if parts.len() == 3 { parts[0].to_owned() } else { String::new() };
            (ip, short)
        } else {
            let published = text_at(value, "published")?;
            (text_at(value, "host_ip").unwrap_or_default(), format!("{published}:{}", text_at(value, "target")?))
        };
        // An unresolved variable may hold a private address.
        let on_all_interfaces = matches!(ip.trim_matches(['[', ']']), "" | "0.0.0.0" | "::");
        Some(Self { shown, on_all_interfaces })
    }
}
