use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use super::*;
use crate::types::{ArchNode, Ecosystem, Finding, NodeKind, Severity};

fn fixture(name: &str) -> PathBuf { Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name) }

fn analyze_files(files: &[(&str, &str)]) -> WorkspaceAnalysis {
    let dir = tempfile::Builder::new().prefix("demo").tempdir().unwrap();
    for (path, text) in files {
        let path = dir.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    analyze(dir.path()).unwrap()
}

fn node<'a>(a: &'a WorkspaceAnalysis, id: &str) -> &'a ArchNode {
    a.graph.nodes.iter().find(|n| n.id == id).unwrap_or_else(|| panic!("no {id} in {:#?}", a.graph.nodes))
}

fn edges(a: &WorkspaceAnalysis) -> BTreeSet<String> {
    a.graph.edges.iter().map(|e| format!("{} -> {} {}", e.from, e.to, e.label.as_deref().unwrap_or("-"))).collect()
}

fn set(items: &[&str]) -> BTreeSet<String> { items.iter().map(|s| (*s).to_owned()).collect() }

/// `rule @ file: evidence`.
fn hits(a: &WorkspaceAnalysis) -> BTreeSet<String> {
    a.findings.iter().map(|f| format!("{} @ {}: {}", f.rule.strip_prefix("config.").unwrap(), f.location.as_deref().unwrap(), f.evidence.as_deref().unwrap())).collect()
}

fn finding<'a>(a: &'a WorkspaceAnalysis, rule: &str) -> Option<&'a Finding> { a.findings.iter().find(|f| f.rule == rule) }

#[test]
fn shop_graph_joins_compose_dockerfile_nginx_and_package() {
    let a = analyze(&fixture("shop")).unwrap();
    let kinds: Vec<_> = a.graph.nodes.iter().map(|n| (n.id.as_str(), n.kind)).collect();
    assert_eq!(
        kinds,
        [
            ("nginx", NodeKind::Proxy), ("web", NodeKind::Service), ("postgres", NodeKind::Database), ("redis", NodeKind::Cache),
            ("api.payments.example", NodeKind::External),
        ]
    );
    assert_eq!(node(&a, "web").sources, ["docker-compose.yml", "Dockerfile", "package.json"]);
    assert_eq!(node(&a, "nginx").sources, ["docker-compose.yml", "nginx.conf"]);
    assert_eq!(edges(&a), set(&["nginx -> web http", "web -> postgres postgres", "web -> redis redis", "web -> api.payments.example https"]));
    assert_eq!(
        hits(&a),
        set(&[
            "docker.root-user @ Dockerfile: no USER after FROM on line 1",
            "compose.public-datastore-port @ docker-compose.yml: postgres (5432:5432)",
            "compose.unpinned-image @ docker-compose.yml: redis: redis",
            "compose.no-healthcheck @ docker-compose.yml: nginx, web, postgres, redis",
            "compose.no-restart @ docker-compose.yml: nginx, postgres, redis",
            "nginx.old-tls @ nginx.conf: line 17: ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3",
        ])
    );
    assert!(a.findings.is_sorted_by_key(|f| f.severity));
    assert!(a.warnings.is_empty(), "{:?}", a.warnings);
    let lodash = a.dependencies.iter().find(|d| d.name == "lodash").unwrap();
    assert_eq!((lodash.version.as_str(), lodash.ecosystem, lodash.manifest.as_str()), ("4.17.15", Ecosystem::Npm, "package-lock.json"));
    assert_eq!(a.dependencies.len(), 6);
    assert!(a.dependencies.iter().any(|d| d.name == "@redis/client"));

    let w = workspace::open(&fixture("shop")).unwrap();
    assert_eq!(w.config_files, ["Dockerfile", "docker-compose.yml", "nginx.conf", "package-lock.json", "package.json"]);
}

#[test]
fn infra_fixture() {
    let a = analyze(&fixture("infra")).unwrap();

    let expected = [
        // Kubernetes
        "storefront-ingress -> storefront http", "storefront-ingress -> api-svc http", "storefront -> api-svc http", "api-svc -> api -",
        "api -> postgres postgres", "api -> redis -", "nightly-report -> postgres -", "legacy-external -> legacy.corp.example ExternalName",
        // Terraform
        "aws_lb.web -> web http", "web -> shop-db -", "web -> sessions -", "orders -> aws_lambda_function.invoices event",
        "aws_lambda_function.invoices -> aws_s3_bucket.invoices -",
    ];
    let expected: BTreeSet<String> = expected.iter().map(|e| e.replace("aws_lambda_function.invoices", "invoices")).collect();
    assert_eq!(edges(&a), expected);
    assert_eq!(node(&a, "storefront").replicas, Some(3));
    assert_eq!(node(&a, "api").sources, ["k8s/app.yaml", "services/api/Dockerfile", "services/api/requirements.txt"]);
    assert_eq!((node(&a, "web").replicas, node(&a, "web").kind), (Some(2), NodeKind::Service));
    assert_eq!(node(&a, "aws_lb.web").kind, NodeKind::Proxy);
    assert_eq!(node(&a, "shop-db").kind, NodeKind::Database);

    assert_eq!(
        hits(&a),
        set(&[
            "k8s.privileged @ k8s/app.yaml: api/api",
            "k8s.run-as-root @ k8s/app.yaml: api/api",
            "k8s.no-resource-limits @ k8s/app.yaml: api/api",
            "k8s.no-probes @ k8s/app.yaml: api/api",
            "k8s.unpinned-image @ k8s/app.yaml: api/api: registry.example/api",
            "k8s.host-path @ k8s/app.yaml: api: /var/log",
            "k8s.single-replica @ k8s/app.yaml: api",
            "k8s.hardcoded-secret @ k8s/app.yaml: api/api: DATABASE_URL",
            "docker.secret-in-arg @ services/api/Dockerfile: line 4: ARG NPM_TOKEN",
            "docker.secret-in-env @ services/api/Dockerfile: line 15: ENV API_KEY",
            "docker.unpinned-image @ services/api/Dockerfile: line 14: gcr.io/distroless/nodejs22-debian12",
            "docker.add-url @ services/api/Dockerfile: line 16",
            "terraform.public-database @ terraform/data.tf: aws_db_instance.main",
            "terraform.unencrypted-storage @ terraform/data.tf: aws_db_instance.main",
            "terraform.public-bucket @ terraform/data.tf: aws_s3_bucket_acl.invoices",
            "terraform.hardcoded-secret @ terraform/main.tf: aws_ecs_task_definition.web: SMTP_PASSWORD",
            "terraform.open-ingress @ terraform/security.tf: aws_security_group.lb (port 8080)",
            "terraform.open-admin-port @ terraform/security.tf: aws_security_group.bastion (port 22)",
            "terraform.iam-wildcard @ terraform/security.tf: aws_iam_role_policy.deploy",
        ])
    );

    let warned: Vec<String> = a.warnings.iter().map(|w| w.to_string().split(':').next().unwrap().to_owned()).collect();
    assert_eq!(warned, ["k8s/broken.yaml", "charts/web/templates", "terraform/broken.tf"]);
    let pinned: Vec<_> = a.dependencies.iter().map(|d| (d.name.as_str(), d.version.as_str(), d.ecosystem)).collect();
    assert_eq!(pinned, [("flask-login", "0.6.3", Ecosystem::PyPi), ("urllib3", "1.26.5", Ecosystem::PyPi)]);
}

#[test]
fn no_output_contains_a_credential() {
    let secret = "correct-horse-battery";
    let mut outputs = vec![analyze(&fixture("infra")).unwrap()];
    outputs.push(analyze_files(&[
        ("compose.yaml", &format!("services:
  api:
    image: api:1
    environment:
      - DATABASE_URL=mysql://root:{secret}@db/shop
      - ODD_URL=postgres://root:{secret}/x@db/shop
      - DSN=root:{secret}@tcp(db:3306)/shop
      - NET=Server=db;Password={secret}
      - API_TOKEN={secret}
  db: {{ image: mysql:8 }}
")),
        ("nginx.conf", &format!("http {{ server {{ location / {{ proxy_pass http://user:{secret}@api:80; }} }} }}")),
        ("main.tf", &format!("resource \"aws_db_instance\" \"main\" {{\n  password = \"{secret}\"\n  engine = \"mysql\"\n}}\n")),
        ("Dockerfile", &format!("FROM node:22\nARG PASSWORD={secret}\nENV PASSWORD {secret}\nENV TOKEN=$PASSWORD\n")),
        // Parser errors like to quote the line they stopped at.
        ("a/Cargo.toml", &format!("token = = \"{secret}\"")),
        ("a/package.json", &format!("{{\"token\": {secret}}}")),
        ("a/compose.yaml", &format!("services: {secret}: {secret}: [")),
        ("a/nginx.conf", &format!("server {{ auth \"{secret} }}")),
        ("a/main.tf", &format!("password = \"{secret}\" \"{secret}\"")),
    ]));
    assert_eq!(outputs[1].warnings.len(), 5, "{:?}", outputs[1].warnings);
    for output in outputs {
        let text = serde_json::to_string(&output).unwrap();
        assert!(!text.contains(secret) && !text.contains("correct horse battery"), "{text}");
        assert!(output.findings.iter().any(|f| f.rule.ends_with("hardcoded-secret")));
    }
}

#[test]
fn dockerfile_users() {
    let rooted = |text: &str| finding(&analyze_files(&[("Dockerfile", text)]), "config.docker.root-user").is_some();
    assert!(rooted("FROM node:22\nCMD node"));
    assert!(rooted("FROM node:22\nUSER node\nRUN x\nUSER root"));
    assert!(rooted("FROM node:22 AS build\nUSER node\nFROM alpine:3\nCMD x"));
    assert!(!rooted("FROM node:22\nUSER node:node"));
    assert!(!rooted("FROM node:22 AS base\nUSER node\nFROM base\nCMD x"));
    assert!(!rooted("FROM gcr.io/distroless/static:nonroot"));
    assert!(!rooted("FROM scratch\nCOPY app /"));
}

#[test]
fn image_tags() {
    let unpinned = |image: &str| finding(&analyze_files(&[("Dockerfile", &format!("FROM {image}\nUSER app"))]), "config.docker.unpinned-image").is_some();
    for image in ["node", "node:latest", "localhost:5000/node"] { assert!(unpinned(image), "{image}"); }
    for image in ["node:22", "localhost:5000/node:22", "node@sha256:abc", "${BASE}", "scratch"] { assert!(!unpinned(image), "{image}"); }
}

#[test]
fn compose_details() {
    let a = analyze_files(&[
        ("docker-compose.yml", r#"
x-common: &common
  restart: always
  healthcheck: { test: "true" }
services:
  proxy:
    <<: *common
    image: traefik:v3
    privileged: true
    volumes: ["/var/run/docker.sock:/var/run/docker.sock:ro"]
  api:
    <<: *common
    build: { context: ./api, dockerfile: prod.Dockerfile }
    deploy: { replicas: 4 }
    network_mode: host
    links: ["cache:session-store"]
    environment:
      MYSQL_HOST: ${DB_HOST:-db}
      BROKERS: kafka-1:9092,kafka-2:9092
      DB_PASSWORD: ${DB_PASSWORD}
      DB_PASSWORD_FILE: /run/secrets/db
      PUBLIC_URL: https://shop.example
      SEARCH_URL: https://search.example/v1
      MODE: cache
  db:
    <<: *common
    image: mysql:8
    ports: ["127.0.0.1:3306:3306"]
  cache:
    <<: *common
    image: redis:7
    ports: [{ target: 6379, published: 6379 }]
  kafka-1: { <<: *common, image: "bitnami/kafka:3.7" }
  kafka-ui: { <<: *common, image: "provectuslabs/kafka-ui:v0.7.2" }
"#),
        ("api/prod.Dockerfile", "FROM golang:1.23 AS build\nFROM alpine:3.20\nUSER app\nEXPOSE 8080"),
        ("api/go.mod", "module x"),
    ]);
    assert_eq!(edges(&a), set(&["api -> db -", "api -> cache link", "api -> kafka-1 -", "api -> search.example https"]));
    assert_eq!(node(&a, "api").replicas, Some(4));
    assert_eq!(node(&a, "api").sources, ["docker-compose.yml", "api/prod.Dockerfile"]);
    assert_eq!((node(&a, "kafka-1").kind, node(&a, "kafka-ui").kind), (NodeKind::Queue, NodeKind::Service));
    assert_eq!(
        hits(&a),
        set(&[
            "compose.privileged @ docker-compose.yml: proxy",
            "compose.docker-socket @ docker-compose.yml: proxy",
            "compose.host-network @ docker-compose.yml: api",
            "compose.public-datastore-port @ docker-compose.yml: cache (6379:6379)",
        ])
    );
}

#[test]
fn autoscaler_counts_as_replicas() {
    let manifest = |min: u32| format!("apiVersion: apps/v1
kind: Deployment
metadata: {{ name: api }}
spec:
  template:
    metadata: {{ labels: {{ app: api }} }}
    spec: {{ containers: [{{ name: api, image: 'api:1' }}] }}
---
apiVersion: v1
kind: Service
metadata: {{ name: api }}
spec: {{ selector: {{ app: api }} }}
---
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata: {{ name: api }}
spec: {{ minReplicas: {min}, scaleTargetRef: {{ kind: Deployment, name: api }} }}
");
    let single = |min| finding(&analyze_files(&[("k8s.yaml", &manifest(min))]), "config.k8s.single-replica").is_some();
    assert!(single(1));
    assert!(!single(2));
}

#[test]
fn cluster_dns_names_need_a_known_namespace() {
    let a = analyze_files(&[("k8s.yaml", "apiVersion: v1
kind: Service
metadata: { name: billing, namespace: shop }
---
apiVersion: v1
kind: Pod
metadata: { name: web, namespace: shop }
spec:
  containers:
    - name: web
      image: web:1
      env:
        - { name: BILLING, value: 'http://billing.shop:80' }
        - { name: PARTNER, value: 'https://billing.example/v1' }
")]);
    assert_eq!(edges(&a), set(&["web -> billing http", "web -> billing.example https"]));
}

#[test]
fn nginx_syntax_and_settings() {
    let a = analyze_files(&[
        ("nginx/nginx.conf", r#"
# proxy_pass http://commented;
user nginx;
http {
    server_tokens on;
    log_format main '$remote_addr "$request" {json; like}';
    upstream php { server php-fpm:9000 max_fails=3; server unix:/run/php.sock backup; }
    include /etc/nginx/conf.d/*.conf;
}
"#),
        ("nginx/conf.d/site.conf", r#"
server {
    server_name shop.example www.shop.example;
    ssl_protocols TLSv1.2 TLSv1.3;
    set $api http://api:3000;
    location ~* "^/files/\d{4}/" { autoindex on; }
    location ~ \.php$ { fastcgi_pass php; }
    location /api/ { proxy_pass $api; }
    location /local/ { proxy_pass http://127.0.0.1:9000/; }
    location /lua { content_by_lua_block { local t = { a = 1; } } }
    location /cdn/ { proxy_pass https://assets.example/v1/; }
}
"#),
        ("nginx/bad.conf", "server {\n  listen 80\n}\n"),
    ]);
    assert_eq!(edges(&a), set(&["nginx -> php-fpm fastcgi", "nginx -> api http", "nginx -> assets.example https"]));
    assert_eq!(hits(&a), set(&["nginx.server-tokens @ nginx/nginx.conf: line 5", "nginx.autoindex @ nginx/conf.d/site.conf: line 6"]));
    assert_eq!(a.warnings.len(), 1);
    assert!(a.warnings[0].to_string().contains("nginx/bad.conf: could not be read: line 3"), "{:?}", a.warnings);
}

#[test]
fn terraform_firewalls_policies_and_modules() {
    let a = analyze_files(&[("infra/main.tf", r#"
module "database" {
  source  = "terraform-aws-modules/rds/aws"
  version = "6.0"
}
resource "google_cloud_run_service" "api" {
  env = module.database.address
}
resource "google_compute_firewall" "web" {
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["443", "8000-9000"]
  }
}
resource "google_compute_firewall" "inside" {
  source_ranges = ["10.0.0.0/8"]
  allow { protocol = "all" }
}
resource "aws_vpc_security_group_ingress_rule" "any" {
  cidr_ipv4   = "0.0.0.0/0"
  ip_protocol = "-1"
}
resource "azurerm_network_security_rule" "rdp" {
  direction                  = "Inbound"
  access                     = "Allow"
  source_address_prefix      = "*"
  destination_port_range     = "3389"
}
resource "aws_iam_policy" "ops" {
  policy = <<EOT
{"Statement": {"Effect": "Allow", "Action": ["s3:Get*", "*"], "Resource": ["*"]}}
EOT
}
data "aws_iam_policy_document" "all" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}
resource "aws_db_instance" "encrypted" {
  storage_encrypted = var.encrypt
  password          = random_password.db.result
}
variable "admin_password" { default = "hunter22" }
"#)]);
    assert_eq!(edges(&a), set(&["api -> database -"]));
    assert_eq!(node(&a, "database").kind, NodeKind::Database);
    assert_eq!(
        hits(&a),
        set(&[
            "terraform.open-ingress @ infra/main.tf: google_compute_firewall.web (port 8000-9000)",
            "terraform.open-admin-port @ infra/main.tf: aws_vpc_security_group_ingress_rule.any (all ports), azurerm_network_security_rule.rdp (port 3389)",
            "terraform.iam-wildcard @ infra/main.tf: aws_iam_policy.ops, data.aws_iam_policy_document.all",
            "terraform.hardcoded-secret @ infra/main.tf: variable.admin_password",
        ])
    );
}

#[test]
fn lockfiles_give_exact_versions() {
    let a = analyze_files(&[
        ("package-lock.json", r#"{"lockfileVersion":2,"packages":{"":{"name":"x"},"packages/own":{"version":"1.0.0"},"node_modules/own":{"link":true},
            "node_modules/a":{"version":"1.0.0"},"node_modules/a/node_modules/@s/b":{"version":"2.0.0"},"node_modules/c":{"name":"real-c","version":"3.0.0"}}}"#),
        ("old/package-lock.json", r#"{"lockfileVersion":1,"dependencies":{"a":{"version":"0.1.0","dependencies":{"b":{"version":"0.2.0"}}},"g":{"version":"github:x/y#1"}}}"#),
        ("Cargo.lock", "version = 4\n[[package]]\nname = \"mine\"\nversion = \"0.1.0\"\n[[package]]\nname = \"time\"\nversion = \"0.1.45\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"),
        ("bad/package-lock.json", "{"),
    ]);
    let found: Vec<_> = a.dependencies.iter().map(|d| format!("{} {} {}", d.manifest, d.name, d.version)).collect();
    assert_eq!(found, [
        "Cargo.lock time 0.1.45", "old/package-lock.json a 0.1.0", "old/package-lock.json b 0.2.0",
        "package-lock.json @s/b 2.0.0", "package-lock.json a 1.0.0", "package-lock.json real-c 3.0.0",
    ]);
    assert_eq!(a.warnings.len(), 1);
}

#[test]
fn yarn_pnpm_and_python_lockfiles_give_exact_versions() {
    let a = analyze_files(&[
        // yarn v1 and Berry in one file, plus the metadata block that is not a package.
        ("yarn.lock", "# yarn lockfile v1\n\nlodash@^4.17.0, lodash@~4.17.20:\n  version \"4.17.21\"\n\n\"@babel/core@npm:^7.0.0\":\n  version: 7.24.0\n\n__metadata:\n  version: 8\n"),
        // pnpm 9 (name@version, with a peer context), pnpm 6 (/name@version), pnpm 5 (/name/version).
        ("web/pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  react@18.3.1:\n    resolution: {integrity: sha}\n  '@scope/ui@2.1.0':\n    resolution: {integrity: sha}\nsnapshots:\n  react@18.3.1(typescript@5.4.0):\n    dependencies: {}\n  /legacy@1.2.3:\n    dev: false\n  /old/0.9.0:\n    dev: false\n"),
        // uv.lock: a registry release is kept, the editable project itself is skipped.
        ("svc/uv.lock", "version = 1\n[[package]]\nname = \"Requests\"\nversion = \"2.31.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n[[package]]\nname = \"my-app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n"),
        // poetry.lock: a registry release is kept, a directory dependency is skipped.
        ("old/poetry.lock", "[[package]]\nname = \"certifi\"\nversion = \"2024.2.2\"\n[[package]]\nname = \"local-lib\"\nversion = \"0.1.0\"\n[package.source]\ntype = \"directory\"\nurl = \"../local-lib\"\n"),
    ]);
    let found: Vec<_> = a.dependencies.iter().map(|d| format!("{} {} {} {:?}", d.manifest, d.name, d.version, d.ecosystem)).collect();
    assert_eq!(found, [
        "old/poetry.lock certifi 2024.2.2 PyPi",
        "svc/uv.lock requests 2.31.0 PyPi",
        "web/pnpm-lock.yaml @scope/ui 2.1.0 Npm",
        "web/pnpm-lock.yaml legacy 1.2.3 Npm",
        "web/pnpm-lock.yaml old 0.9.0 Npm",
        "web/pnpm-lock.yaml react 18.3.1 Npm",
        "yarn.lock @babel/core 7.24.0 Npm",
        "yarn.lock lodash 4.17.21 Npm",
    ]);
    assert!(a.warnings.is_empty(), "{:?}", a.warnings);
}

#[test]
fn a_project_without_infrastructure_is_one_service() {
    let a = analyze_files(&[("package.json", r#"{"name":"@acme/billing","dependencies":{"express":"4","left-pad":"1"}}"#)]);
    assert_eq!((a.graph.nodes.len(), node(&a, "billing").kind), (1, NodeKind::Service));
    assert_eq!(node(&a, "billing").details, ["libraries: express"]);
    assert!(analyze_files(&[]).graph.nodes.is_empty());
}

#[test]
fn every_rule_is_complete_and_unique() {
    let ids: BTreeSet<&str> = rules::ALL.iter().map(|r| r.id).collect();
    assert_eq!(ids.len(), rules::ALL.len());
    for rule in rules::ALL {
        assert!(rule.id.starts_with("config."), "{}", rule.id);
        assert!(rule.severity != Severity::Critical && !rule.title.is_empty() && !rule.fix.is_empty(), "{}", rule.id);
    }
}
