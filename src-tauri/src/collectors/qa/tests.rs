use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;

async fn mount(server: &MockServer, at: &str, response: ResponseTemplate) {
    Mock::given(method("GET")).and(path(at)).respond_with(response).mount(server).await;
}

/// Run by hand (needs a Chromium browser), with the rest of the suite too:
///   cargo test --lib collectors::qa -- --ignored --nocapture
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a Chromium browser"]
async fn it_reports_the_defects_a_tester_would_see() {
    let Some(browser) = find_browser() else {
        eprintln!("no Chromium browser found, skipping");
        return;
    };
    let server = MockServer::start().await;
    let home = r#"<html><head><title>Home</title></head><body><h1>Home</h1>
        <img src="/missing.png"><img src="/ok.png" alt="ok"><input type="text" name="q">
        <a href="/good">good</a> <a href="/broken">broken</a> <a href="/logout">logout</a>
        <script>throw new Error('kaboom')</script></body></html>"#;
    mount(&server, "/", ResponseTemplate::new(200).set_body_raw(home, "text/html")).await;
    mount(&server, "/good", ResponseTemplate::new(200).set_body_raw("<html lang=\"en\"><head><title>Good</title></head><body><h1>Good</h1><p>real content here</p></body></html>", "text/html")).await;
    mount(&server, "/broken", ResponseTemplate::new(404).set_body_raw("<html><body>not found</body></html>", "text/html")).await;
    mount(&server, "/ok.png", ResponseTemplate::new(200).set_body_raw(vec![0u8; 8], "image/png")).await;
    mount(&server, "/missing.png", ResponseTemplate::new(404)).await;
    mount(&server, "/logout", ResponseTemplate::new(200).set_body_raw("bye", "text/html")).await;

    let uri = server.uri();
    let report = tokio::task::spawn_blocking(move || test(&uri, &browser, 10)).await.unwrap().unwrap();

    println!("browser={} pages={}", report.browser, report.pages_tested);
    for f in &report.findings {
        println!("[{:?}] {} @ {}", f.severity, f.rule, f.location.as_deref().unwrap_or("-"));
    }

    let rules: std::collections::BTreeSet<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
    for rule in ["qa.console.error", "qa.resource.broken", "qa.a11y.image-alt", "qa.a11y.input-label", "qa.page.error-status", "qa.a11y.lang"] {
        assert!(rules.contains(rule), "missing {rule} in {rules:?}");
    }
    assert!(report.pages_tested >= 2, "crawled more than the first page: {}", report.pages_tested);

    let requests = server.received_requests().await.unwrap();
    assert!(!requests.iter().any(|r| r.url.path() == "/logout"), "a state-changing link is never followed");
}
