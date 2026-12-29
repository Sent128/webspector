//! Opt-in active checks, authorized per host. Everything here is non-destructive by construction:
//! it sends only GET requests, never submits a form or a login, and never uses a payload that
//! could change or delete data. It crawls same-origin pages, then probes the parameters it found
//! for reflected XSS and for database errors, and looks for a few sensitive paths left in the open.
//! Every request goes through [`Net`], so the rate limit and circuit breaker that protect
//! production apply here too.

use std::collections::{HashSet, VecDeque};
use std::sync::LazyLock;

use regex::Regex;
use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use url::Url;

use super::parse::mask_url;
use super::rules::finding;
use crate::error::{AppError, Result};
use crate::i18n::Message;
use crate::net::{Net, ReadRequest};
use crate::types::{ActiveScanReport, Finding, FindingCategory, Severity};

/// Most pages to fetch while crawling.
const MAX_PAGES: usize = 20;
/// Most distinct endpoints to probe.
const MAX_TARGETS: usize = 15;
/// A hard ceiling on every request the active scan sends, so it can never flood a host.
const MAX_REQUESTS: u32 = 150;
const MAX_BODY: usize = 1 << 20;

/// Runs the active scan. Returns the extra findings and a report of what it did. The caller has
/// already checked that active scanning is enabled.
pub async fn run(net: &Net, start: &Url, authorized_host: &str, auth: &HeaderMap) -> Result<(Vec<Finding>, ActiveScanReport)> {
    // The probes may only touch the exact host the user confirmed owning.
    if !start.host_str().is_some_and(|h| h.eq_ignore_ascii_case(authorized_host)) {
        return Err(AppError::Invalid(tr!(
            "The active scan was allowed for {host}, but the address scanned is somewhere else",
            host = authorized_host.to_owned()
        )));
    }

    let mut requests = 0;
    let mut warnings = Vec::new();
    let (pages_crawled, targets) = crawl(net, start, &mut requests, &mut warnings, auth).await;

    let mut findings = exposed_paths(net, start, &mut requests, &mut warnings, auth).await;
    let params_tested = probe(net, &targets, &mut findings, &mut requests, &mut warnings, auth).await;

    for f in &mut findings {
        f.evidence = f.evidence.take().map(|e| super::parse::mask_text(&e));
    }
    findings.sort_by_key(|f| f.severity);
    let report = ActiveScanReport { authorized_host: authorized_host.to_owned(), pages_crawled, params_tested, request_count: requests, warnings };
    Ok((findings, report))
}

/// Reads a page and returns its status and body, or an error. The body stops at [`MAX_BODY`].
async fn fetch(net: &Net, url: &Url, auth: &HeaderMap) -> Result<(u16, String)> {
    let mut headers = auth.clone();
    headers.insert(ACCEPT, HeaderValue::from_static("text/html,application/xhtml+xml,*/*;q=0.8"));
    let mut response = net.send(ReadRequest::Get { url: url.clone(), headers }).await?;
    let status = response.status().as_u16();
    let mut body = Vec::new();
    while body.len() < MAX_BODY {
        match response.chunk().await {
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            _ => break,
        }
    }
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

/// Visits same-origin pages, collecting the ones with query parameters as probe targets.
async fn crawl(net: &Net, start: &Url, requests: &mut u32, warnings: &mut Vec<Message>, auth: &HeaderMap) -> (u32, Vec<Url>) {
    let origin = start.origin();
    let mut queue = VecDeque::from([without_fragment(start.clone())]);
    let mut seen: HashSet<String> = HashSet::from([queue[0].as_str().to_owned()]);
    let mut target_keys: HashSet<String> = HashSet::new();
    let mut targets = Vec::new();
    let mut pages = 0;

    while let Some(url) = queue.pop_front() {
        if pages as usize >= MAX_PAGES || *requests >= MAX_REQUESTS {
            break;
        }
        let body = match fetch(net, &url, auth).await {
            Ok((status, body)) => {
                *requests += 1;
                if (200..300).contains(&status) { body } else { continue }
            }
            Err(error) => {
                warnings.push(error.into_message());
                continue;
            }
        };
        pages += 1;
        for link in links(&body, &url).into_iter().filter(|l| l.origin() == origin) {
            if link.query().is_some() && !is_state_changing(&link) {
                let key = target_key(&link);
                if targets.len() < MAX_TARGETS && target_keys.insert(key) {
                    targets.push(link.clone());
                }
            }
            let next = without_fragment(link);
            if next.query().is_none() && seen.insert(next.as_str().to_owned()) {
                queue.push_back(next);
            }
        }
    }
    (pages, targets)
}

/// Injects a harmless marker and a single quote into each parameter, one at a time.
async fn probe(net: &Net, targets: &[Url], findings: &mut Vec<Finding>, requests: &mut u32, warnings: &mut Vec<Message>, auth: &HeaderMap) -> u32 {
    let mut params_tested = 0;
    for target in targets {
        let keys: Vec<String> = target.query_pairs().map(|(k, _)| k.into_owned()).collect::<HashSet<_>>().into_iter().collect();
        for (i, key) in keys.iter().enumerate() {
            if *requests + 2 > MAX_REQUESTS {
                warnings.push(tr!("The active scan stopped at its request limit, so some parameters were not tested"));
                return params_tested;
            }
            params_tested += 1;

            // Reflected XSS: a marker with HTML-significant characters. A finding only when the
            // characters come back unescaped, so an escaped reflection is correctly left alone.
            let marker = format!("wzspqr{i}z");
            let payload = format!("{marker}'\"<svg/onload=1>");
            match fetch(net, &with_param(target, key, &payload), auth).await {
                Ok((_, body)) => {
                    *requests += 1;
                    if body.contains(&payload) {
                        findings.push(reflected(target, key));
                    }
                }
                Err(error) => warnings.push(error.into_message()),
            }

            // Error-based SQL injection: appending a quote often breaks SQL that was built by
            // concatenation, and the server leaks a database error. This changes nothing.
            match fetch(net, &with_param(target, key, "wzspqr'"), auth).await {
                Ok((_, body)) => {
                    *requests += 1;
                    if sql_error(&body).is_some() {
                        findings.push(sql_injection(target, key));
                    }
                }
                Err(error) => warnings.push(error.into_message()),
            }
        }
    }
    params_tested
}

/// Fetches a few paths that should never be public and reports the ones that answer.
async fn exposed_paths(net: &Net, start: &Url, requests: &mut u32, warnings: &mut Vec<Message>, auth: &HeaderMap) -> Vec<Finding> {
    const PATHS: &[(&str, Signature, Severity)] = &[
        ("/.env", Signature::EnvFile, Severity::High),
        ("/.git/config", Signature::Contains("[core]"), Severity::High),
        ("/.git/HEAD", Signature::Contains("ref:"), Severity::Medium),
        ("/.aws/credentials", Signature::Contains("aws_access_key_id"), Severity::High),
        ("/server-status", Signature::Contains("Apache Server Status"), Severity::Medium),
        ("/actuator/env", Signature::Contains("propertySources"), Severity::High),
        ("/phpinfo.php", Signature::Contains("phpinfo()"), Severity::Medium),
    ];
    let mut findings = Vec::new();
    for (path, signature, severity) in PATHS {
        if *requests >= MAX_REQUESTS {
            break;
        }
        let Ok(url) = start.join(path) else { continue };
        match fetch(net, &url, auth).await {
            Ok((status, body)) => {
                *requests += 1;
                if (200..300).contains(&status) && signature.matches(&body) {
                    findings.push(exposure(&url, path, *severity));
                }
            }
            Err(error) => warnings.push(error.into_message()),
        }
    }
    findings
}

enum Signature {
    Contains(&'static str),
    /// A line that looks like `KEY=value`, which marks a dotenv file.
    EnvFile,
}

impl Signature {
    fn matches(&self, body: &str) -> bool {
        match self {
            Signature::Contains(needle) => body.contains(needle),
            Signature::EnvFile => body.lines().take(50).any(|line| {
                line.split_once('=').is_some_and(|(key, _)| !key.is_empty() && key.trim().chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
            }),
        }
    }
}

const SQL_ERRORS: &[&str] = &[
    "You have an error in your SQL syntax", "SQLSTATE", "syntax error at or near", "unclosed quotation mark",
    "quoted string not properly terminated", "ORA-00933", "ORA-01756", "mysql_fetch", "PG::SyntaxError",
    "org.postgresql.util.PSQLException", "SQLiteException", "sqlite3.OperationalError", "psycopg2.errors",
    "com.microsoft.sqlserver", "Microsoft OLE DB Provider for SQL Server", "Warning: pg_",
];

fn sql_error(body: &str) -> Option<&'static str> { SQL_ERRORS.iter().find(|needle| body.contains(**needle)).copied() }

fn reflected(target: &Url, param: &str) -> Finding {
    let mut f = finding(
        "active.xss.reflected",
        Severity::High,
        FindingCategory::Injection,
        tr!("A parameter is reflected without escaping"),
        tr!("The value of {param} comes back in the page with the characters < > and quotes left as they are, so injected HTML or script could run (reflected XSS)", param = format!("`{param}`")),
        Some(param.to_owned()),
        Some(tr!("Escape the value for the HTML context when it is written out, and add a Content-Security-Policy")),
    );
    f.location = Some(mask_url(target));
    f
}

fn sql_injection(target: &Url, param: &str) -> Finding {
    let mut f = finding(
        "active.sqli.error",
        Severity::High,
        FindingCategory::Injection,
        tr!("A database error appears when a parameter is given a quote"),
        tr!("Adding a single quote to {param} made the server return a database error. That usually means the value reaches SQL without being parameterized (SQL injection)", param = format!("`{param}`")),
        Some(param.to_owned()),
        Some(tr!("Use parameterized queries or an ORM, and never build SQL by joining strings")),
    );
    f.location = Some(mask_url(target));
    f
}

fn exposure(url: &Url, path: &str, severity: Severity) -> Finding {
    let mut f = finding(
        "active.exposure.sensitive-path",
        severity,
        FindingCategory::Exposure,
        tr!("A sensitive path can be fetched"),
        tr!("{path} answered with 200 and content that should not be reachable from outside, so anyone can download it", path = path.to_owned()),
        Some(path.to_owned()),
        Some(tr!("Block this path at the web server, or stop serving the file")),
    );
    f.location = Some(mask_url(url));
    f
}

/// `true` for a URL that looks as if fetching it would change state, so the scan leaves it alone.
fn is_state_changing(url: &Url) -> bool {
    const WORDS: &[&str] = &["delete", "remove", "destroy", "drop", "logout", "signout", "reset", "create", "update", "edit", "save", "confirm", "cancel", "add", "unsubscribe", "revoke", "purge"];
    let haystack = format!("{} {}", url.path().to_ascii_lowercase(), url.query().unwrap_or_default().to_ascii_lowercase());
    WORDS.iter().any(|w| haystack.contains(*w))
}

/// Identifies an endpoint by its path and the set of parameter names, so one endpoint is probed
/// once however many links point at it.
fn target_key(url: &Url) -> String {
    let mut keys: Vec<String> = url.query_pairs().map(|(k, _)| k.into_owned()).collect();
    keys.sort();
    keys.dedup();
    format!("{}?{}", url.path(), keys.join("&"))
}

fn with_param(url: &Url, key: &str, value: &str) -> Url {
    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| {
            let replaced = if k == key { value.to_owned() } else { v.into_owned() };
            (k.into_owned(), replaced)
        })
        .collect();
    let mut out = url.clone();
    out.query_pairs_mut().clear().extend_pairs(pairs);
    out
}

fn without_fragment(mut url: Url) -> Url {
    url.set_fragment(None);
    url
}

/// Same-origin-looking links from `href` attributes, resolved against the page URL.
fn links(body: &str, base: &Url) -> Vec<Url> {
    static HREF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)href\s*=\s*["']([^"'\s>]+)"#).expect("static regex"));
    HREF.captures_iter(body)
        .filter_map(|c| base.join(c.get(1)?.as_str()).ok())
        .filter(|u| matches!(u.scheme(), "http" | "https"))
        .collect()
}

#[cfg(test)]
mod tests {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    use super::super::scan;
    use crate::net::testing::fast_net;

    /// Echoes the `id` parameter into the page, and leaks a SQL error when the value ends in a
    /// quote, so one endpoint can show both a reflected value and a database error.
    struct Endpoint;
    impl Respond for Endpoint {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let id = request.url.query_pairs().find(|(k, _)| k == "id").map(|(_, v)| v.into_owned()).unwrap_or_default();
            let mut body = format!("<html><body>You searched for {id}</body></html>");
            if id.ends_with('\'') {
                body.push_str("You have an error in your SQL syntax near");
            }
            ResponseTemplate::new(200).set_body_raw(body, "text/html")
        }
    }

    async fn mount(server: &MockServer, at: &str, response: ResponseTemplate) {
        Mock::given(method("GET")).and(path(at)).respond_with(response).mount(server).await;
    }

    fn host(server: &MockServer) -> String { url::Url::parse(&server.uri()).unwrap().host_str().unwrap().to_owned() }

    #[tokio::test]
    async fn it_finds_reflection_sql_errors_and_an_exposed_file_without_touching_state() {
        let server = MockServer::start().await;
        let home = r#"<html><a href="/item?id=1">item</a> <a href="/delete?id=1">delete</a> <a href="/about">about</a></html>"#;
        mount(&server, "/", ResponseTemplate::new(200).set_body_raw(home, "text/html")).await;
        mount(&server, "/about", ResponseTemplate::new(200).set_body_raw("<html>about</html>", "text/html")).await;
        mount(&server, "/.env", ResponseTemplate::new(200).set_body_raw("SECRET_KEY=leaked\nDEBUG=1\n", "text/plain")).await;
        Mock::given(method("GET")).and(path("/item")).respond_with(Endpoint).mount(&server).await;

        let scan = scan(&fast_net(), &server.uri(), Some(&host(&server)), None).await.unwrap();

        let rules: Vec<&str> = scan.findings.iter().map(|f| f.rule.as_str()).collect();
        assert!(rules.contains(&"active.xss.reflected"), "{rules:?}");
        assert!(rules.contains(&"active.sqli.error"), "{rules:?}");
        assert!(rules.contains(&"active.exposure.sensitive-path"), "{rules:?}");

        // No stored finding or report carries the exposed file's contents.
        assert!(!serde_json::to_string(&scan).unwrap().contains("leaked"));
        let report = scan.active.as_ref().unwrap();
        assert_eq!(report.params_tested, 1);
        assert_eq!(report.pages_crawled, 2, "crawled / and /about");

        let requests = server.received_requests().await.unwrap();
        // Non-destructive: only GET, and the state-changing link was never touched.
        assert!(requests.iter().all(|r| r.method.as_str() == "GET"), "only GET");
        assert!(!requests.iter().any(|r| r.url.path() == "/delete"), "the delete link is skipped");
    }

    /// Run by hand against Acunetix's public, intentionally vulnerable scanner-test site:
    /// `cargo test --lib live_active_scan -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "talks to a live, sanctioned vulnerable test site"]
    async fn live_active_scan_of_a_sanctioned_target() {
        let net = crate::net::Net::new(std::sync::Arc::default());
        let url = std::env::var("WEBSPECTOR_LIVE_URL").unwrap_or_else(|_| "http://testphp.vulnweb.com/".into());
        let host = std::env::var("WEBSPECTOR_LIVE_HOST").unwrap_or_else(|_| "testphp.vulnweb.com".into());
        let scan = scan(&net, &url, Some(&host), None).await.unwrap();
        let report = scan.active.as_ref().expect("active ran");
        println!("\ncrawled {} pages, tested {} parameters, sent {} requests", report.pages_crawled, report.params_tested, report.request_count);
        for f in &scan.findings {
            println!("[{:?}] {} — {} @ {}", f.severity, f.rule, f.title, f.location.as_deref().unwrap_or("-"));
        }
        for w in &report.warnings {
            println!("warning: {w}");
        }
        assert!(report.pages_crawled >= 1);
    }

    #[tokio::test]
    async fn it_refuses_a_host_the_user_did_not_authorize() {
        let server = MockServer::start().await;
        mount(&server, "/", ResponseTemplate::new(200).set_body_raw("<html>x</html>", "text/html")).await;
        Mock::given(method("GET")).and(path("/item")).respond_with(ResponseTemplate::new(200)).mount(&server).await;

        let scan = scan(&fast_net(), &server.uri(), Some("someone-else.example"), None).await.unwrap();

        let report = scan.active.as_ref().unwrap();
        assert_eq!((report.pages_crawled, report.params_tested, report.request_count), (0, 0, 0));
        assert_eq!(report.warnings.len(), 1);
        // The passive scan ran, but no active probe reached the server.
        let requests = server.received_requests().await.unwrap();
        assert!(!requests.iter().any(|r| r.url.path() == "/item" || r.url.path() == "/.env"));
    }
}
