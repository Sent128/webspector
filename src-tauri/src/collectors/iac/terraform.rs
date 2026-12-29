//! Terraform files. Each folder is one module, whose files share one set of names.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::LazyLock;

use hcl::expr::TemplateExpr;
use hcl::{Block, Body, Expression, ObjectKey};
use regex::Regex;
use serde_json::{Map, Value};

use super::{Report, Source, is_literal_secret, rules};
use crate::types::NodeKind;

/// Resource types drawn as components. The first match wins, so narrower names come first.
const TYPES: &[(NodeKind, &[&str])] = &[
    (NodeKind::Database, &[
        "aws_db_instance", "aws_rds_cluster", "aws_dynamodb_table", "aws_docdb_cluster", "aws_neptune_cluster", "aws_redshift_cluster",
        "aws_opensearch_domain", "aws_elasticsearch_domain", "google_sql_database_instance", "google_spanner_instance",
        "google_bigtable_instance", "google_firestore_database", "google_bigquery_dataset", "azurerm_postgresql_server",
        "azurerm_postgresql_flexible_server", "azurerm_mysql_server", "azurerm_mysql_flexible_server", "azurerm_mssql_server",
        "azurerm_cosmosdb_account",
    ]),
    (NodeKind::Cache, &[
        "aws_elasticache_cluster", "aws_elasticache_replication_group", "aws_elasticache_serverless_cache", "aws_memorydb_cluster",
        "google_redis_instance", "google_memcache_instance", "azurerm_redis_cache",
    ]),
    (NodeKind::Queue, &[
        "aws_sqs_queue", "aws_sns_topic", "aws_mq_broker", "aws_msk_cluster", "aws_kinesis_stream", "aws_cloudwatch_event_bus",
        "google_pubsub_topic", "google_cloud_tasks_queue", "azurerm_servicebus_namespace", "azurerm_servicebus_queue",
        "azurerm_eventhub_namespace", "azurerm_storage_queue",
    ]),
    (NodeKind::Storage, &["aws_s3_bucket", "aws_efs_file_system", "google_storage_bucket", "google_filestore_instance", "azurerm_storage_account"]),
    (NodeKind::Proxy, &[
        "aws_lb", "aws_alb", "aws_elb", "aws_cloudfront_distribution", "aws_api_gateway_rest_api", "aws_apigatewayv2_api",
        "google_compute_forwarding_rule", "google_compute_global_forwarding_rule", "azurerm_lb", "azurerm_application_gateway",
        "azurerm_frontdoor", "azurerm_cdn_frontdoor_profile",
    ]),
    (NodeKind::Service, &[
        "aws_instance", "aws_ecs_service", "aws_lambda_function", "aws_autoscaling_group", "aws_eks_cluster", "aws_apprunner_service",
        "aws_elastic_beanstalk_environment", "google_cloud_run_service", "google_cloud_run_v2_service", "google_compute_instance",
        "google_compute_instance_group_manager", "google_compute_region_instance_group_manager", "google_container_cluster",
        "google_cloudfunctions_function", "google_cloudfunctions2_function", "azurerm_linux_virtual_machine",
        "azurerm_windows_virtual_machine", "azurerm_linux_web_app", "azurerm_windows_web_app", "azurerm_container_app",
        "azurerm_container_group", "azurerm_kubernetes_cluster", "azurerm_linux_function_app",
    ]),
];

/// Registry modules, by a word in their source.
const MODULES: &[(NodeKind, &[&str])] = &[
    (NodeKind::Database, &["rds", "aurora", "sql-db", "postgresql", "mysql", "dynamodb"]),
    (NodeKind::Cache, &["elasticache", "memorystore", "redis"]),
    (NodeKind::Queue, &["sqs", "sns", "msk", "pubsub", "eventhub"]),
    (NodeKind::Storage, &["s3-bucket", "cloud-storage"]),
    (NodeKind::Proxy, &["alb", "elb", "lb-http", "cloudfront", "apigateway"]),
    (NodeKind::Service, &["ecs", "eks", "kubernetes-engine", "lambda", "cloud-run", "autoscaling", "ec2-instance"]),
];

/// Settings that describe a component and can never hold a secret.
const DETAILS: &[&str] = &[
    "engine", "engine_version", "instance_class", "instance_type", "node_type", "machine_type", "vm_size", "tier", "database_version",
    "runtime", "launch_type", "multi_az", "availability_type",
];

/// Ports that nobody but an operator or the application itself should reach.
const ADMIN_PORTS: &[u16] = &[22, 23, 135, 445, 1433, 1521, 2375, 2379, 3306, 3389, 5432, 5601, 5672, 5984, 6379, 6443, 9092, 9200, 11211, 15672, 27017];

/// A `resource`, `module` or `locals` entry. `values` holds literals as they are and any other
/// expression as `${...}` text, so a check can tell "not set" from "set elsewhere".
struct Item<'a> {
    file: &'a str,
    /// `aws_lb`, `module` or `local`.
    of: String,
    name: String,
    values: Value,
    refs: BTreeSet<String>,
    node: Option<(NodeKind, String)>,
}

impl Item<'_> {
    fn address(&self) -> String { format!("{}.{}", self.of, self.name) }
}

pub fn read<'a>(sources: impl Iterator<Item = &'a Source>, report: &mut Report) {
    let mut modules: BTreeMap<&str, Vec<Item>> = BTreeMap::new();
    for source in sources {
        let Some(body) = report.parsed(&source.path, hcl::parse(&source.text)) else { continue };
        let items = modules.entry(source.dir()).or_default();
        for block in body.blocks() { read_block(block, &source.path, items, report); }
    }
    // Terraform names are compared with other files, but two resources are never one component.
    let mut own: HashSet<String> = HashSet::new();
    for items in modules.values_mut() {
        name_nodes(items, &mut own, report);
        connect(items, report);
    }
}

fn read_block<'a>(block: &Block, file: &'a str, items: &mut Vec<Item<'a>>, report: &mut Report) {
    let values = body_value(block.body());
    let label = |i: usize| block.labels().get(i).map_or("", |l| l.as_str()).to_owned();
    let place = match block.identifier() {
        "resource" => format!("{}.{}", label(0), label(1)),
        "data" => format!("data.{}.{}", label(0), label(1)),
        other => [other, &label(0)].join(".").trim_end_matches('.').to_owned(),
    };
    check_secrets(block.identifier(), &place, &values, file, report);
    let item = |of: String, name: String, text: String, values: Value| Item { file, of, name, refs: references(&text), values, node: None };
    match block.identifier() {
        "resource" => {
            check_resource(&label(0), &place, &values, file, report);
            items.push(item(label(0), label(1), format_hcl(block), values));
        }
        "data" if label(0) == "aws_iam_policy_document" => {
            let open = each(&values["statement"]).any(|s| s["effect"] != "Deny" && allows_all(&s["actions"]) && has(&s["resources"], "*"));
            if open { report.findings.add(&rules::TF_IAM_WILDCARD, file, place); }
        }
        "module" => items.push(item("module".into(), label(0), format_hcl(block), values)),
        "locals" => for attribute in block.body().attributes() {
            items.push(item("local".into(), attribute.key().into(), format_hcl(attribute.expr()), Value::Null));
        },
        _ => {}
    }
}

fn name_nodes(items: &mut [Item], own: &mut HashSet<String>, report: &mut Report) {
    let kinds: Vec<Option<NodeKind>> = items.iter().map(kind_of).collect();
    let wanted: Vec<String> = items.iter().map(nice_name).collect();
    for i in 0..items.len() {
        let Some(kind) = kinds[i] else { continue };
        let rivals: Vec<usize> = (0..items.len()).filter(|&j| kinds[j].is_some() && wanted[j] == wanted[i]).collect();
        // When a load balancer and a service are both called `web`, the service keeps the name.
        let winner = rivals.iter().copied().find(|&j| kinds[j] == Some(NodeKind::Service)).unwrap_or(rivals[0]);
        let free = !own.contains(&wanted[i]) && report.graph.get(&wanted[i]).is_none_or(|n| n.kind == kind);
        let item = &mut items[i];
        let name = if winner == i && free { wanted[i].clone() } else { item.address().to_lowercase() };
        own.insert(name.clone());

        let replicas = ["count", "desired_count", "desired_capacity", "num_cache_clusters", "node_count"].iter().find_map(|k| item.values[*k].as_u64());
        let node = report.graph.node(&name, kind, item.file);
        node.replicas = replicas.map(|n| n as u32).or(node.replicas);
        report.graph.detail(&name, format!("terraform: {}", item.address()));
        for key in DETAILS {
            let value = &item.values[*key];
            let text = value.as_str().map(str::to_owned).or_else(|| value.as_bool().map(|b| b.to_string()));
            if let Some(text) = text.filter(|t| !t.contains('$')) { report.graph.detail(&name, format!("{key}: {text}")); }
        }
        item.node = Some((kind, name));
    }
}

fn kind_of(item: &Item) -> Option<NodeKind> {
    if item.of == "module" {
        let source = item.values["source"].as_str().filter(|s| !s.starts_with('.'))?;
        let words: Vec<&str> = source.split(['/', '?', ':', '.']).collect();
        return MODULES.iter().find(|(_, names)| words.iter().any(|w| names.iter().any(|n| w == n || w.starts_with(&format!("{n}-")) || w.ends_with(&format!("-{n}"))))).map(|(k, _)| *k);
    }
    TYPES.iter().find(|(_, types)| types.contains(&item.of.as_str())).map(|(k, _)| *k)
}

/// The resource name, unless it says nothing. Then the name given to the cloud provider.
fn nice_name(item: &Item) -> String {
    if !["main", "this", "default", "primary", "example"].contains(&item.name.as_str()) { return item.name.to_lowercase(); }
    let given = ["identifier", "cluster_identifier", "name", "bucket", "function_name", "replication_group_id", "cluster_id"].iter().find_map(|k| item.values[*k].as_str());
    given.filter(|g| !g.contains('$')).map_or_else(|| item.address(), str::to_owned).to_lowercase()
}

fn connect(items: &[Item], report: &mut Report) {
    let by_address: BTreeMap<String, usize> = items.iter().enumerate().map(|(i, item)| (item.address(), i)).collect();
    let refs = |i: usize| items[i].refs.iter().filter_map(|r| by_address.get(r).copied()).filter(move |&j| j != i);
    let node = |i: usize| items[i].node.as_ref();

    for (i, item) in items.iter().enumerate() {
        if let Some((_, from)) = &item.node {
            // Task definitions, launch templates and locals pass a reference on.
            let mut seen = HashSet::from([i]);
            let mut queue: Vec<usize> = refs(i).collect();
            while let Some(j) = queue.pop() {
                if !seen.insert(j) { continue; }
                match node(j) {
                    Some((_, to)) => report.graph.edge(from, to, None),
                    None => queue.extend(refs(j)),
                }
            }
            continue;
        }
        if item.of.contains("target_group") && !item.of.contains("attachment") {
            let users: Vec<usize> = (0..items.len()).filter(|&j| refs(j).any(|k| k == i)).collect();
            // Listener rules reach the load balancer through their listener.
            let fronts: BTreeSet<&String> = users.iter().filter(|&&u| node(u).is_none())
                .flat_map(|&u| refs(u).flat_map(|l| refs(l).chain([l])).collect::<Vec<_>>())
                .filter_map(node).filter(|(k, _)| *k == NodeKind::Proxy).map(|(_, id)| id).collect();
            let members: BTreeSet<&String> = users.iter()
                .flat_map(|&u| if node(u).is_some() { vec![u] } else { refs(u).collect() })
                .filter_map(node).filter(|(k, _)| *k != NodeKind::Proxy).map(|(_, id)| id).collect();
            for front in &fronts { for member in &members { report.graph.edge(front, member, Some("http")); } }
        }
        // These join an event source or an entry point with what handles it.
        let joins = ["event_source_mapping", "topic_subscription", "bucket_notification", "_integration", "pubsub_subscription"].iter().any(|t| item.of.contains(t));
        if joins {
            let ends: Vec<&(NodeKind, String)> = refs(i).filter_map(node).collect();
            let topic = refs(i).find(|&j| items[j].of.contains("topic")).and_then(node);
            let from = topic.or_else(|| ends.iter().copied().find(|(k, _)| *k != NodeKind::Service));
            let label = if item.of.contains("_integration") { "http" } else { "event" };
            if let Some((_, from)) = from { for (_, to) in &ends { report.graph.edge(from, to, Some(label)); } }
        }
    }
}

fn check_resource(of: &str, place: &str, v: &Value, file: &str, report: &mut Report) {
    let mut open_ports: Vec<(u16, u16)> = Vec::new();
    let mut flag = |rule| report.findings.add(rule, file, place);
    let unset_or_false = |key: &str| v[key].is_null() || v[key] == false;
    let public = |cidrs: &Value| has(cidrs, "0.0.0.0/0") || has(cidrs, "::/0");
    let range = |rule: &Value| {
        let protocol = rule["protocol"].as_str().or(rule["ip_protocol"].as_str()).unwrap_or("tcp");
        if protocol.starts_with("icmp") { return None; }
        if protocol == "-1" || protocol == "all" { return Some((0, u16::MAX)); }
        Some((port(&rule["from_port"])?, port(&rule["to_port"])?))
    };
    match of {
        "aws_security_group" | "aws_default_security_group" => {
            open_ports.extend(each(&v["ingress"]).filter(|r| public(&r["cidr_blocks"]) || public(&r["ipv6_cidr_blocks"])).filter_map(range));
        }
        "aws_security_group_rule" if v["type"] == "ingress" && (public(&v["cidr_blocks"]) || public(&v["ipv6_cidr_blocks"])) => open_ports.extend(range(v)),
        "aws_vpc_security_group_ingress_rule" if public(&v["cidr_ipv4"]) || public(&v["cidr_ipv6"]) => open_ports.extend(range(v)),
        "google_compute_firewall" if v["direction"] != "EGRESS" && public(&v["source_ranges"]) => {
            for allow in each(&v["allow"]).filter(|a| a["protocol"] != "icmp") {
                if allow["ports"].is_null() { open_ports.push((0, u16::MAX)); }
                open_ports.extend(each(&allow["ports"]).filter_map(port_range));
            }
        }
        "azurerm_network_security_rule" => open_ports.extend(azure_rule(v)),
        "azurerm_network_security_group" => open_ports.extend(each(&v["security_rule"]).filter_map(azure_rule)),

        "aws_db_instance" | "aws_rds_cluster" | "aws_rds_cluster_instance" | "aws_redshift_cluster" => {
            if v["publicly_accessible"] == true { flag(&rules::TF_PUBLIC_DB); }
            let encryption = if of == "aws_redshift_cluster" { "encrypted" } else { "storage_encrypted" };
            if of != "aws_rds_cluster_instance" && unset_or_false(encryption) { flag(&rules::TF_UNENCRYPTED); }
        }
        "google_sql_database_instance" => {
            let networks = each(&v["settings"]).flat_map(|s| each(&s["ip_configuration"])).flat_map(|c| each(&c["authorized_networks"]));
            if networks.into_iter().any(|n| n["value"] == "0.0.0.0/0") { flag(&rules::TF_PUBLIC_DB); }
        }
        "aws_ebs_volume" | "aws_efs_file_system" if unset_or_false("encrypted") => flag(&rules::TF_UNENCRYPTED),
        "aws_elasticache_replication_group" if unset_or_false("at_rest_encryption_enabled") => flag(&rules::TF_UNENCRYPTED),

        "aws_s3_bucket" | "aws_s3_bucket_acl" | "google_storage_bucket_acl" if v["acl"].as_str().or(v["predefined_acl"].as_str()).is_some_and(|a| a.to_lowercase().starts_with("public")) => {
            flag(&rules::TF_PUBLIC_BUCKET);
        }
        "google_storage_bucket_iam_member" | "google_storage_bucket_iam_binding" if ["member", "members"].iter().any(|k| has(&v[*k], "allUsers")) => flag(&rules::TF_PUBLIC_BUCKET),

        "aws_iam_policy" | "aws_iam_role_policy" | "aws_iam_user_policy" | "aws_iam_group_policy" if is_admin_policy(&v["policy"]) => flag(&rules::TF_IAM_WILDCARD),
        "aws_iam_role" if each(&v["inline_policy"]).any(|p| is_admin_policy(&p["policy"])) => flag(&rules::TF_IAM_WILDCARD),
        "aws_iam_role_policy_attachment" | "aws_iam_user_policy_attachment" | "aws_iam_group_policy_attachment" | "aws_iam_policy_attachment"
            if v["policy_arn"].as_str().is_some_and(|a| a.ends_with(":policy/AdministratorAccess")) => flag(&rules::TF_IAM_WILDCARD),
        _ => {}
    }
    for (low, high) in open_ports {
        if low == high && matches!(low, 80 | 443) { continue; }
        let admin = ADMIN_PORTS.iter().any(|p| (low..=high).contains(p));
        let ports = match (low, high) { (0, u16::MAX) => "all ports".into(), (l, h) if l == h => format!("port {l}"), (l, h) => format!("port {l}-{h}") };
        report.findings.add(if admin { &rules::TF_ADMIN_PORT } else { &rules::TF_OPEN_INGRESS }, file, format!("{place} ({ports})"));
    }
}

fn azure_rule(v: &Value) -> Option<(u16, u16)> {
    let any_source = ["*", "0.0.0.0/0", "Internet"].iter().any(|s| v["source_address_prefix"] == *s);
    if v["direction"] != "Inbound" || v["access"] != "Allow" || !any_source { return None; }
    port_range(&v["destination_port_range"])
}

fn is_admin_policy(policy: &Value) -> bool {
    let parsed = policy.as_str().and_then(|s| serde_json::from_str(s).ok());
    let policy: &Value = parsed.as_ref().unwrap_or(policy);
    each(&policy["Statement"]).any(|s| s["Effect"] == "Allow" && allows_all(&s["Action"]) && has(&s["Resource"], "*"))
}

fn allows_all(actions: &Value) -> bool { has(actions, "*") || has(actions, "*:*") }

/// Literal passwords and keys, in any block and at any depth.
fn check_secrets(kind: &str, place: &str, v: &Value, file: &str, report: &mut Report) {
    if kind == "variable" {
        let name = place.rsplit('.').next().unwrap_or(place);
        if v["default"].as_str().is_some_and(|d| is_literal_secret(name, d)) { report.findings.add(&rules::TF_SECRET, file, place); }
        return;
    }
    let mut check = |key: &str, value: &Value| {
        if value.as_str().is_some_and(|s| is_literal_secret(key, s)) { report.findings.add(&rules::TF_SECRET, file, format!("{place}: {key}")); }
    };
    let mut queue = vec![v];
    while let Some(v) = queue.pop() {
        match v {
            Value::Object(map) => {
                // ECS lists environment variables as `{ name = ..., value = ... }`.
                if let Some(name) = map.get("name").and_then(Value::as_str) && let Some(value) = map.get("value") { check(name, value); }
                for (key, value) in map {
                    check(key, value);
                    queue.push(value);
                }
            }
            Value::Array(items) => queue.extend(items),
            _ => {}
        }
    }
}

/// One value or a list of them.
fn each(v: &Value) -> std::slice::Iter<'_, Value> {
    match v {
        Value::Array(items) => items.iter(),
        Value::Null => [].iter(),
        one => std::slice::from_ref(one).iter(),
    }
}

fn has(v: &Value, wanted: &str) -> bool { each(v).any(|v| v == wanted) }

fn port(v: &Value) -> Option<u16> { v.as_u64().and_then(|n| n.try_into().ok()).or_else(|| v.as_str()?.parse().ok()) }

/// `22`, `"22"`, `"8000-9000"` or `"*"`.
fn port_range(v: &Value) -> Option<(u16, u16)> {
    if v == "*" { return Some((0, u16::MAX)); }
    if let Some((low, high)) = v.as_str().and_then(|s| s.split_once('-')) { return Some((low.parse().ok()?, high.parse().ok()?)); }
    port(v).map(|p| (p, p))
}

fn format_hcl(item: &impl hcl::format::Format) -> String { hcl::format::to_string(item).unwrap_or_default() }

/// Addresses this text mentions, such as `aws_lb.web` in `aws_lb.web.dns_name`.
fn references(text: &str) -> BTreeSet<String> {
    static ADDRESS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(data\.)?\b([a-z][a-z0-9]*_[a-z0-9_]+|module|local)\.([A-Za-z_][\w-]*)").expect("static regex"));
    ADDRESS.captures_iter(text).filter(|c| c.get(1).is_none()).map(|c| format!("{}.{}", &c[2], &c[3])).collect()
}

/// Attributes by name, and nested blocks as a list under their name.
fn body_value(body: &Body) -> Value {
    let mut map = Map::new();
    for attribute in body.attributes() { map.insert(attribute.key().into(), expression_value(attribute.expr())); }
    for block in body.blocks() {
        // `dynamic "ingress" { content { ... } }` stands for `ingress { ... }`.
        let (name, body) = match (block.identifier(), block.labels().first(), block.body().blocks().find(|b| b.identifier() == "content")) {
            ("dynamic", Some(label), Some(content)) => (label.as_str(), content.body()),
            (name, ..) => (name, block.body()),
        };
        if let Value::Array(blocks) = map.entry(name).or_insert_with(|| Value::Array(Vec::new())) { blocks.push(body_value(body)); }
    }
    Value::Object(map)
}

fn expression_value(expression: &Expression) -> Value {
    match expression {
        Expression::Null => Value::Null,
        Expression::Bool(b) => (*b).into(),
        Expression::Number(n) => n.as_u64().map(Value::from).or_else(|| n.as_f64().map(Value::from)).unwrap_or(Value::Null),
        Expression::String(s) => s.as_str().into(),
        Expression::Array(items) => items.iter().map(expression_value).collect(),
        Expression::Object(fields) => Value::Object(fields.iter().map(|(key, value)| {
            let key = match key {
                ObjectKey::Expression(Expression::String(s)) => s.clone(),
                other => format_hcl(other),
            };
            (key, expression_value(value))
        }).collect()),
        Expression::Parenthesis(inner) => expression_value(inner),
        Expression::TemplateExpr(template) => match template.as_ref() {
            TemplateExpr::QuotedString(s) => s.as_str().into(),
            TemplateExpr::Heredoc(h) => h.template.as_str().into(),
        },
        // The argument is what the resource receives.
        Expression::FuncCall(call) if call.name.name.as_str() == "jsonencode" && call.args.len() == 1 => expression_value(&call.args[0]),
        other => format!("${{{}}}", format_hcl(other)).into(),
    }
}
