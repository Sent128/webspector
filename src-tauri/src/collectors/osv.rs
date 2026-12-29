//! Known vulnerabilities from OSV.dev. Sends package names and versions, nothing else.

mod severity;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use reqwest::header::{CONTENT_TYPE, HeaderValue};
use serde_json::{Value, json};

use crate::error::{AppError, Result};
use crate::net::{Net, ReadRequest, api_url, json_headers};
use crate::types::{Dependency, Ecosystem, Finding, FindingCategory, Severity};

const SERVICE: &str = "OSV.dev";
const BATCH: usize = 500;
const MAX_DETAILS: usize = 60;
/// A package has many result pages only if something is wrong with the answer.
const MAX_ROUNDS: usize = 20;

pub async fn check(net: &Net, dependencies: &[Dependency]) -> Result<Vec<Finding>> {
    check_at(net, "https://api.osv.dev", dependencies).await
}

/// One version of one package, whatever number of manifests list it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Package {
    ecosystem: Ecosystem,
    name: String,
    version: String,
}

async fn check_at(net: &Net, base: &str, dependencies: &[Dependency]) -> Result<Vec<Finding>> {
    let mut manifests: BTreeMap<Package, BTreeSet<&str>> = BTreeMap::new();
    for d in dependencies {
        let package = Package { ecosystem: d.ecosystem, name: canonical_name(d.ecosystem, &d.name), version: d.version.clone() };
        manifests.entry(package).or_default().insert(&d.manifest);
    }
    let packages: Vec<_> = manifests.keys().cloned().collect();
    let advisories = advisory_ids(net, base, &packages).await?;

    let wanted = in_fetch_order(advisories.values());
    let mut details = HashMap::new();
    let mut stopped = None;
    for id in wanted.iter().take(MAX_DETAILS) {
        let request = ReadRequest::Get { url: api_url(base, &["v1", "vulns", id])?, headers: json_headers() };
        match net.json(SERVICE, request).await {
            Ok(advisory) => {
                details.insert(id.as_str(), advisory);
            }
            Err(AppError::NotFound(_)) => {}
            Err(error) => {
                stopped = Some(error);
                break;
            }
        }
    }

    let mut findings: Vec<_> =
        advisories.iter().filter_map(|(package, ids)| finding(package, ids, &details, &manifests[package])).collect();
    findings.sort_by_key(|f| f.severity);
    let missing = wanted.iter().filter(|id| !details.contains_key(id.as_str())).count();
    if missing > 0 {
        findings.push(incomplete(missing, wanted.len(), stopped));
    }
    Ok(findings)
}

/// Every advisory id for each vulnerable package.
async fn advisory_ids(net: &Net, base: &str, packages: &[Package]) -> Result<BTreeMap<Package, Vec<String>>> {
    let url = api_url(base, &["v1", "querybatch"])?;
    let mut headers = json_headers();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let mut found: BTreeMap<Package, Vec<String>> = BTreeMap::new();
    let mut pending: Vec<(&Package, Option<String>)> = packages.iter().map(|p| (p, None)).collect();
    for _ in 0..MAX_ROUNDS {
        let mut next = Vec::new();
        for batch in pending.chunks(BATCH) {
            let queries: Vec<_> = batch.iter().map(|(package, page)| query(package, page.as_deref())).collect();
            let body = json!({ "queries": queries }).to_string().into_bytes();
            let reply = net.json(SERVICE, ReadRequest::Query { url: url.clone(), headers: headers.clone(), body }).await?;
            let results = reply["results"].as_array().filter(|r| r.len() == batch.len());
            let results = results.ok_or_else(|| AppError::Upstream(tr!("OSV.dev returned a different number of results than requested")))?;
            for ((package, _), result) in batch.iter().zip(results) {
                let ids = result["vulns"].as_array().into_iter().flatten().filter_map(|v| v["id"].as_str().map(str::to_string));
                for id in ids {
                    found.entry((*package).clone()).or_default().push(id);
                }
                if let Some(token) = result["next_page_token"].as_str().filter(|t| !t.is_empty()) {
                    next.push((*package, Some(token.to_string())));
                }
            }
        }
        if next.is_empty() {
            return Ok(found);
        }
        pending = next;
    }
    Err(AppError::Upstream(tr!("OSV.dev returned too many pages of results")))
}

fn query(package: &Package, page: Option<&str>) -> Value {
    let ecosystem = ecosystem_name(package.ecosystem);
    let mut query = json!({ "package": { "name": package.name, "ecosystem": ecosystem }, "version": package.version });
    if let Some(page) = page {
        query["page_token"] = page.into();
    }
    query
}

fn ecosystem_name(ecosystem: Ecosystem) -> &'static str {
    match ecosystem {
        Ecosystem::Npm => "npm",
        Ecosystem::Cargo => "crates.io",
        Ecosystem::PyPi => "PyPI",
    }
}

/// PyPI treats `Foo.Bar`, `foo_bar` and `foo-bar` as one name (PEP 503).
fn canonical_name(ecosystem: Ecosystem, name: &str) -> String {
    match ecosystem {
        Ecosystem::PyPi => {
            name.to_lowercase().split(['-', '_', '.']).filter(|part| !part.is_empty()).collect::<Vec<_>>().join("-")
        }
        _ => name.to_string(),
    }
}

/// Malware first, then the first advisory of every package, then the second, and so on, so that
/// the limit on details never leaves a package without any.
fn in_fetch_order<'a>(per_package: impl Iterator<Item = &'a Vec<String>> + Clone) -> Vec<String> {
    let deepest = per_package.clone().map(Vec::len).max().unwrap_or(0);
    let mut seen = HashSet::new();
    let mut order: Vec<_> = (0..deepest)
        .flat_map(|depth| per_package.clone().filter_map(move |ids| ids.get(depth)))
        .filter(|id| seen.insert(id.as_str()))
        .cloned()
        .collect();
    order.sort_by_key(|id| !id.starts_with("MAL-"));
    order
}

/// Advisories that describe the same problem, merged through their aliases.
struct Issue {
    names: HashSet<String>,
    label: String,
    summary: String,
    severity: Option<Severity>,
}

fn finding(package: &Package, ids: &[String], details: &HashMap<&str, Value>, manifests: &BTreeSet<&str>) -> Option<Finding> {
    let mut issues: Vec<Issue> = Vec::new();
    let mut fixes: Vec<String> = Vec::new();
    for id in ids {
        let advisory = details.get(id.as_str()).unwrap_or(&Value::Null);
        if advisory["withdrawn"].is_string() {
            continue;
        }
        for fixed in fixed_versions(advisory, package) {
            if !fixes.contains(&fixed) {
                fixes.push(fixed);
            }
        }
        let issue = Issue::read(id, advisory);
        match issues.iter_mut().find(|known| !known.names.is_disjoint(&issue.names)) {
            Some(known) => known.merge(issue),
            None => issues.push(issue),
        }
    }
    issues.sort_by_key(|issue| issue.severity.unwrap_or(Severity::Medium));
    let worst = issues.first()?;
    let lines = issues.iter().map(Issue::line).collect::<Vec<_>>().join("\n");
    let detail = if issues.iter().any(|issue| issue.severity.is_none()) {
        tr!("{issues}\nEntries of unknown severity count as medium", issues = lines)
    } else {
        lines.into()
    };
    let Package { name, version, .. } = package;
    Some(Finding {
        rule: "dependency.vulnerable".into(),
        severity: worst.severity.unwrap_or(Severity::Medium),
        category: FindingCategory::Dependency,
        title: tr!("{name} {version} has {count} known vulnerabilities", name, version, count = issues.len()),
        detail,
        evidence: Some(format!("{} {name}@{version}", ecosystem_name(package.ecosystem))),
        remediation: Some(match fixes.as_slice() {
            [] => tr!("No fixed version is listed. Read the advisory and consider another package"),
            fixes => tr!("Update to a fixed version: {versions}", versions = fixes.join(", ")),
        }),
        location: Some(manifests.iter().copied().collect::<Vec<_>>().join(", ")),
    })
}

impl Issue {
    /// `advisory` is null when its details were not fetched.
    fn read(id: &str, advisory: &Value) -> Self {
        let aliases: Vec<_> = advisory["aliases"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let cve = aliases.iter().find(|alias| alias.starts_with("CVE-"));
        let summary = advisory["summary"].as_str().or_else(|| advisory["details"].as_str()?.lines().next());
        Self {
            label: cve.map_or_else(|| id.to_string(), |cve| format!("{id} ({cve})")),
            names: aliases.into_iter().chain([id]).map(Into::into).collect(),
            summary: summary.unwrap_or_default().to_string(),
            severity: severity::of(advisory),
        }
    }

    fn merge(&mut self, other: Self) {
        self.severity = [self.severity, other.severity].into_iter().flatten().min();
        if self.summary.is_empty() {
            self.summary = other.summary;
        }
        self.names.extend(other.names);
    }

    fn line(&self) -> String {
        let summary = if self.summary.is_empty() { "details not fetched" } else { &self.summary };
        format!("{}: {summary}", self.label)
    }
}

fn fixed_versions(advisory: &Value, package: &Package) -> Vec<String> {
    let affected = advisory["affected"].as_array().into_iter().flatten();
    affected
        .filter(|a| canonical_name(package.ecosystem, a["package"]["name"].as_str().unwrap_or_default()) == package.name)
        .flat_map(|a| a["ranges"].as_array().into_iter().flatten())
        .filter(|range| range["type"] != "GIT")
        .flat_map(|range| range["events"].as_array().into_iter().flatten())
        .filter_map(|event| event["fixed"].as_str().map(Into::into))
        .collect()
}

fn incomplete(missing: usize, total: usize, stopped: Option<AppError>) -> Finding {
    let reason = stopped.map_or_else(|| tr!("the app fetches at most {count} per run", count = MAX_DETAILS), AppError::into_message);
    Finding {
        rule: "dependency.details.incomplete".into(),
        severity: Severity::Info,
        category: FindingCategory::Dependency,
        title: tr!("Details were not fetched for {missing} of {total} advisories", missing, total),
        detail: tr!("Their severity is unknown and may be higher than shown: {reason}", reason),
        evidence: None,
        remediation: Some(tr!("Update the packages found and check again, or look up the advisory numbers on osv.dev")),
        location: None,
    }
}

#[cfg(test)]
mod tests {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    use super::*;
    use crate::net::testing::fast_net;

    fn dependency(ecosystem: Ecosystem, name: &str, version: &str) -> Dependency {
        Dependency { name: name.into(), version: version.into(), ecosystem, manifest: "lock".into() }
    }

    /// Answers `querybatch` with whatever `ids` gives for each query.
    async fn server(ids: impl Fn(&Value) -> Value + Send + Sync + 'static) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .respond_with(move |request: &Request| {
                let body: Value = request.body_json().unwrap();
                let results: Vec<_> = body["queries"].as_array().unwrap().iter().map(&ids).collect();
                ResponseTemplate::new(200).set_body_json(json!({ "results": results }))
            })
            .mount(&server)
            .await;
        server
    }

    async fn advisory(server: &MockServer, id: &str, body: Value) {
        Mock::given(path(format!("/v1/vulns/{id}"))).respond_with(ResponseTemplate::new(200).set_body_json(body)).mount(server).await;
    }

    #[tokio::test]
    async fn one_finding_per_package_with_ids_fixes_and_worst_severity() {
        let server = server(|query| match query["package"]["name"].as_str().unwrap() {
            "lodash" => json!({ "vulns": [{ "id": "GHSA-low" }, { "id": "GHSA-high" }] }),
            _ => json!({}),
        })
        .await;
        let affected = |fixed: &str| {
            json!([
                { "package": { "name": "lodash" }, "ranges": [
                    { "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": fixed }] },
                    { "type": "GIT", "events": [{ "fixed": "abcdef" }] }
                ] },
                { "package": { "name": "lodash-es" }, "ranges": [{ "type": "SEMVER", "events": [{ "fixed": "9.9.9" }] }] }
            ])
        };
        advisory(&server, "GHSA-low", json!({ "id": "GHSA-low", "summary": "small", "database_specific": { "severity": "LOW" }, "affected": affected("4.17.12") })).await;
        advisory(&server, "GHSA-high", json!({
            "id": "GHSA-high", "summary": "Command injection", "aliases": ["CVE-2021-23337"],
            "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H" }], "affected": affected("4.17.21")
        })).await;

        let mut dependencies = vec![dependency(Ecosystem::Npm, "lodash", "4.17.11"), dependency(Ecosystem::Cargo, "serde", "1.0.0")];
        dependencies.push(Dependency { manifest: "web/lock".into(), ..dependencies[0].clone() });
        let findings = check_at(&fast_net(), &server.uri(), &dependencies).await.unwrap();

        assert_eq!(findings.len(), 1);
        let found = &findings[0];
        assert_eq!((found.severity, found.evidence.as_deref()), (Severity::High, Some("npm lodash@4.17.11")));
        assert_eq!(found.location.as_deref(), Some("lock, web/lock"));
        assert_eq!(found.detail.to_string(), "GHSA-high (CVE-2021-23337): Command injection\nGHSA-low: small");
        assert!(found.remediation.as_ref().unwrap().to_string().ends_with("4.17.12, 4.17.21"));

        let body: Value = server.received_requests().await.unwrap()[0].body_json().unwrap();
        assert_eq!(
            body,
            json!({ "queries": [
                { "package": { "name": "lodash", "ecosystem": "npm" }, "version": "4.17.11" },
                { "package": { "name": "serde", "ecosystem": "crates.io" }, "version": "1.0.0" }
            ] })
        );
    }

    #[tokio::test]
    async fn the_same_problem_under_two_ids_counts_once_and_withdrawn_ones_do_not_count() {
        let server = server(|_| json!({ "vulns": [{ "id": "PYSEC-1" }, { "id": "GHSA-1" }, { "id": "GHSA-gone" }] })).await;
        advisory(&server, "PYSEC-1", json!({ "id": "PYSEC-1", "aliases": ["CVE-1"], "details": "First line\nmore" })).await;
        advisory(&server, "GHSA-1", json!({ "id": "GHSA-1", "aliases": ["CVE-1"], "database_specific": { "severity": "HIGH" } })).await;
        advisory(&server, "GHSA-gone", json!({ "id": "GHSA-gone", "withdrawn": "2024-01-01T00:00:00Z" })).await;
        let findings = check_at(&fast_net(), &server.uri(), &[dependency(Ecosystem::PyPi, "Foo_Bar", "1")]).await.unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!((findings[0].severity, findings[0].detail.to_string()), (Severity::High, "PYSEC-1 (CVE-1): First line".into()));
        assert_eq!(findings[0].evidence.as_deref(), Some("PyPI foo-bar@1"));
    }

    #[tokio::test]
    async fn follows_page_tokens() {
        let server = server(|query| match query["page_token"].as_str() {
            None => json!({ "vulns": [{ "id": "A" }], "next_page_token": "p2" }),
            Some(_) => json!({ "vulns": [{ "id": "B" }] }),
        })
        .await;
        for id in ["A", "B"] {
            advisory(&server, id, json!({ "id": id, "summary": id, "database_specific": { "severity": "LOW" } })).await;
        }
        let findings = check_at(&fast_net(), &server.uri(), &[dependency(Ecosystem::Npm, "x", "1")]).await.unwrap();
        assert_eq!(findings[0].detail.to_string(), "A: A\nB: B");
    }

    #[tokio::test]
    async fn asks_in_batches_and_reports_advisories_left_without_details() {
        let server = server(|query| json!({ "vulns": [{ "id": format!("GHSA-{}", query["package"]["name"].as_str().unwrap()) }] })).await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "summary": "s", "database_specific": { "severity": "LOW" } })))
            .mount(&server)
            .await;
        let dependencies: Vec<_> = (0..501).map(|i| dependency(Ecosystem::Npm, &format!("p{i:03}"), "1")).collect();
        let findings = check_at(&fast_net(), &server.uri(), &dependencies).await.unwrap();

        assert_eq!(findings.len(), 502);
        let last = findings.last().unwrap();
        assert_eq!((last.rule.as_str(), last.severity), ("dependency.details.incomplete", Severity::Info));
        assert!(last.title.to_string().contains("441 of 501"), "{}", last.title);
        assert_eq!(findings.iter().filter(|f| f.severity == Severity::Low).count(), 60);
        assert_eq!(findings.iter().filter(|f| f.severity == Severity::Medium).count(), 441);
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.iter().filter(|r| r.method.as_str() == "POST").count(), 2);
        assert_eq!(requests.iter().filter(|r| r.method.as_str() == "GET").count(), 60);
    }

    #[tokio::test]
    async fn nothing_is_sent_without_dependencies() {
        let server = server(|_| json!({})).await;
        assert_eq!(check_at(&fast_net(), &server.uri(), &[]).await.unwrap(), vec![]);
        assert!(server.received_requests().await.unwrap().is_empty());
    }
}
