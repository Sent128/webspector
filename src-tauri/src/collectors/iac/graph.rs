//! Builds one graph from many files. The same name in two files is the same component.

use std::collections::{HashMap, HashSet};

use crate::types::{ArchEdge, ArchGraph, ArchNode, EdgeOrigin, NodeKind};

/// Label of an edge that only says one service starts after another.
pub const DEPENDS_ON: &str = "depends_on";

#[derive(Default)]
pub struct Graph {
    nodes: Vec<ArchNode>,
    index: HashMap<String, usize>,
    edges: Vec<ArchEdge>,
    /// Host names that lead to a node under another id.
    aliases: HashMap<String, String>,
    /// Kubernetes namespaces, which follow the service name in a host name.
    pub namespaces: HashSet<String>,
    links: Vec<Link>,
}

/// A connection to a host name. It is resolved after every file was read, because the component
/// behind the name may be defined in a later one.
struct Link { from: String, to: Endpoint, source: String }

/// The address part of a URL or connection string. Credentials are dropped while parsing.
#[derive(Debug, Clone, PartialEq)]
pub struct Endpoint {
    pub host: String,
    pub scheme: Option<String>,
    /// Only worth an edge when the host is a known component, because the text may be anything.
    pub guess: bool,
}

impl Graph {
    /// Adds the component `name`, or returns the one that already has this name.
    pub fn node(&mut self, name: &str, kind: NodeKind, source: &str) -> &mut ArchNode {
        let id = name.to_lowercase();
        let at = *self.index.entry(id.clone()).or_insert_with(|| {
            self.nodes.push(ArchNode { id, label: name.into(), kind, sources: Vec::new(), replicas: None, details: Vec::new() });
            self.nodes.len() - 1
        });
        let node = &mut self.nodes[at];
        // `Service` is what a component is called until some file tells more.
        if node.kind == NodeKind::Service { node.kind = kind; }
        push_new(&mut node.sources, source);
        node
    }

    pub fn detail(&mut self, id: &str, detail: impl Into<String>) {
        if let Some(&at) = self.index.get(id) { push_new(&mut self.nodes[at].details, &detail.into()); }
    }

    pub fn get(&self, id: &str) -> Option<&ArchNode> { self.index.get(id).map(|&i| &self.nodes[i]) }
    pub fn nodes(&self) -> &[ArchNode] { &self.nodes }

    pub fn alias(&mut self, host: &str, id: &str) { self.aliases.entry(host.to_lowercase()).or_insert_with(|| id.to_lowercase()); }

    pub fn edge(&mut self, from: &str, to: &str, label: Option<&str>) {
        if from == to { return; }
        match self.edges.iter_mut().find(|e| e.from == from && e.to == to) {
            Some(e) => if label.is_some_and(|l| l != DEPENDS_ON) && e.label.as_deref().is_none_or(|l| l == DEPENDS_ON) {
                e.label = label.map(Into::into);
            },
            None => self.edges.push(ArchEdge { from: from.into(), to: to.into(), label: label.map(Into::into), origin: EdgeOrigin::Config }),
        }
    }

    pub fn link(&mut self, from: &str, to: Endpoint, source: &str) {
        self.links.push(Link { from: from.into(), to, source: source.into() });
    }

    /// Adds the connections that the value of an environment variable reveals.
    pub fn link_env(&mut self, from: &str, name: &str, value: &str, source: &str) {
        let name = name.to_uppercase();
        let names_a_host = ["HOST", "ADDR", "URL", "URI", "SERVER", "ENDPOINT", "BROKER", "SERVICE", "UPSTREAM"].iter().any(|w| name.contains(w));
        for endpoint in endpoints(value) {
            // `POSTGRES_USER=shop` does not point at a service called `shop`.
            if endpoint.guess && !names_a_host && !value.contains([':', '=']) { continue; }
            // The public address of the service itself, not something it calls.
            let own = ["ORIGIN", "PUBLIC", "BASE_URL", "SITE", "APP_URL", "FRONTEND", "CALLBACK", "REDIRECT", "NEXTAUTH", "DOMAIN", "ROOT_URL"];
            let web = endpoint.scheme.as_deref().is_some_and(|s| s.starts_with("http"));
            let guess = endpoint.guess || (web && own.iter().any(|w| name.contains(w)));
            self.link(from, Endpoint { guess, ..endpoint }, source);
        }
    }

    fn resolve(&self, host: &str) -> Option<String> {
        let known = |h: &str| self.index.contains_key(h).then(|| h.to_owned()).or_else(|| self.aliases.get(h).cloned());
        known(host).or_else(|| {
            // Kubernetes DNS: `postgres.default.svc.cluster.local`, `postgres.default`.
            let (service, rest) = host.split_once('.')?;
            (rest.split('.').any(|p| p == "svc") || self.namespaces.contains(rest)).then(|| known(service)).flatten()
        })
    }

    pub fn finish(mut self) -> ArchGraph {
        for Link { from, to, source } in std::mem::take(&mut self.links) {
            let label = to.scheme.as_deref();
            match self.resolve(&to.host) {
                Some(id) => self.edge(&from, &id, label),
                None if to.guess => {}
                None => {
                    let id = self.node(&to.host, kind_of_endpoint(&to), &source).id.clone();
                    self.edge(&from, &id, label);
                }
            }
        }
        ArchGraph { nodes: self.nodes, edges: self.edges }
    }
}

fn push_new(list: &mut Vec<String>, item: &str) {
    if !list.iter().any(|i| i == item) { list.push(item.into()); }
}

/// `registry.example/team/postgres:15` is a database, `postgres-exporter` is not.
pub fn kind_of_image(image: &str) -> NodeKind {
    const KINDS: &[(NodeKind, &[&str])] = &[
        (NodeKind::Database, &["postgres", "postgis", "timescale", "pgvector", "mysql", "mariadb", "percona", "mongo", "cockroach", "cassandra", "scylla", "clickhouse", "elasticsearch", "opensearch", "influxdb", "neo4j", "couchdb", "mssql", "qdrant", "weaviate", "milvus", "dynamodb"]),
        (NodeKind::Cache, &["redis", "valkey", "memcached", "keydb", "dragonfly"]),
        (NodeKind::Queue, &["rabbitmq", "kafka", "redpanda", "nats", "activemq", "pulsar", "mosquitto", "nsq", "elasticmq"]),
        (NodeKind::Proxy, &["nginx", "traefik", "haproxy", "envoy", "caddy", "httpd", "varnish", "kong", "openresty", "pgbouncer"]),
        (NodeKind::Storage, &["minio", "seaweedfs", "azurite"]),
    ];
    const TOOLS: &[&str] = &["exporter", "admin", "ui", "express", "commander", "insight", "backup", "operator", "client", "migrate", "migrations"];
    let path = image.split('@').next().unwrap_or(image).to_lowercase();
    let name = image_name(&path);
    // Microsoft publishes SQL Server as `mssql/server`.
    let name = if name == "server" { &path } else { name };
    let words: Vec<&str> = name.split(['-', '_', '.', '/']).collect();
    if words.iter().any(|w| TOOLS.contains(w)) { return NodeKind::Service; }
    KINDS.iter().find(|(_, names)| words.iter().any(|w| names.iter().any(|n| w.starts_with(n)))).map_or(NodeKind::Service, |(kind, _)| *kind)
}

/// The last part of an image path, without tag and digest.
pub fn image_name(image: &str) -> &str {
    let image = image.split('@').next().unwrap_or(image);
    let name = image.rsplit('/').next().unwrap_or(image);
    name.split(':').next().unwrap_or(name)
}

fn kind_of_endpoint(e: &Endpoint) -> NodeKind {
    const HOSTS: &[(NodeKind, &[&str])] = &[
        (NodeKind::Cache, &[".cache.amazonaws.com", ".redis.cache.windows.net", ".upstash.io"]),
        (NodeKind::Database, &[".rds.amazonaws.com", ".mongodb.net", ".database.azure.com", ".database.windows.net", ".neon.tech"]),
        (NodeKind::Queue, &["sqs.", ".servicebus.windows.net", ".confluent.cloud", ".mq."]),
        (NodeKind::Storage, &["s3.", "s3-", ".blob.core.windows.net", "storage.googleapis.com"]),
    ];
    match e.scheme.as_deref().unwrap_or_default() {
        "postgres" | "postgresql" | "mysql" | "mariadb" | "mongodb" | "mongodb+srv" | "sqlserver" | "clickhouse" | "cassandra" => NodeKind::Database,
        "redis" | "rediss" | "memcached" => NodeKind::Cache,
        "amqp" | "amqps" | "kafka" | "nats" | "mqtt" | "sqs" => NodeKind::Queue,
        "s3" | "gs" => NodeKind::Storage,
        _ => HOSTS.iter().find(|(_, hosts)| hosts.iter().any(|h| e.host.contains(h))).map_or(NodeKind::External, |(kind, _)| *kind),
    }
}

/// Every host in the value of a setting: URLs, `host:port` lists, bare names and database DSNs.
pub fn endpoints(value: &str) -> Vec<Endpoint> {
    let value = with_defaults(value);
    let mut found = Vec::new();
    if value.contains("://") {
        let mut rest = value.as_str();
        while let Some((before, after)) = rest.split_once("://") {
            let scheme = before.rsplit(|c: char| !(c.is_ascii_alphanumeric() || "+.-".contains(c))).next().unwrap_or_default().to_lowercase();
            let url = after.split([' ', '"', '\'', '\n']).next().unwrap_or_default();
            let authority = url.split(['/', '?', '#']).next().unwrap_or_default();
            // A password may hold an unescaped `/`. Then the host cannot be told from the secret.
            let unclear = !scheme.starts_with("http") && url[authority.len()..].contains('@');
            if !unclear {
                let hosts = authority.rsplit_once('@').map_or(authority, |(_, hosts)| hosts);
                found.extend(hosts.split(',').filter(|h| !h.ends_with(':')).filter_map(host_name).map(|host| Endpoint { host, scheme: Some(scheme.clone()), guess: false }));
            }
            rest = after;
        }
        return found;
    }
    let guess = |host: String| Endpoint { host, scheme: None, guess: true };
    // `app:secret@tcp(mysql:3306)/shop` and `Host=postgres;Password=secret`.
    if let Some((_, rest)) = value.split_once("@tcp(") {
        found.extend(rest.split(')').next().and_then(host_name).map(guess));
        return found;
    }
    for part in value.split([';', ',', ' ']) {
        let part = match part.split_once('=') {
            Some((key, host)) if ["host", "server", "data source"].contains(&key.trim().to_lowercase().as_str()) => host.trim_start_matches("tcp:"),
            Some(_) => continue,
            None => part,
        };
        found.extend(host_name(part).map(guess));
    }
    found
}

/// The host of `host:port`, if it is a name that means the same on every machine.
fn host_name(text: &str) -> Option<String> {
    let host = text.split(':').next()?.trim().to_lowercase();
    let valid = !host.is_empty() && host.len() <= 253 && host.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) && host.starts_with(|c: char| c.is_ascii_alphanumeric());
    let local = host == "localhost" || host.starts_with("127.") || host == "0.0.0.0" || host == "host.docker.internal";
    (valid && !local).then_some(host)
}

/// Replaces `${NAME:-default}` and `${NAME-default}` with the default.
pub fn with_defaults(value: &str) -> String {
    let mut out = String::new();
    let mut rest = value;
    while let Some((before, after)) = rest.split_once("${") {
        out.push_str(before);
        let Some((inside, tail)) = after.split_once('}') else {
            rest = &rest[before.len()..];
            break;
        };
        match inside.split_once(":-").or_else(|| inside.split_once('-')) {
            Some((_, default)) => out.push_str(default),
            None => out.push_str(&format!("${{{inside}}}")),
        }
        rest = tail;
    }
    out + rest
}
