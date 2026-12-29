use rustls::version::{TLS12, TLS13};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use super::tls::testing::TlsServer;
use super::*;
use crate::net::testing::fast_net;

fn severity(scan: &WebScan, rule: &str) -> Option<Severity> { scan.findings.iter().find(|f| f.rule == rule).map(|f| f.severity) }

async fn mount(server: &MockServer, at: &str, response: ResponseTemplate) {
    Mock::given(method("GET")).and(path(at)).respond_with(response).mount(server).await;
}

fn redirect(to: &str) -> ResponseTemplate { ResponseTemplate::new(302).insert_header("location", to) }

#[tokio::test]
async fn follows_redirects_then_samples_the_final_page_three_times_with_plain_gets() {
    let server = MockServer::start().await;
    mount(&server, "/", redirect("/home?ticket=s3cret").append_header("set-cookie", "sid=s3cret; Path=/")).await;
    mount(
        &server,
        "/home",
        ResponseTemplate::new(200)
            .insert_header("server", "nginx/1.18.0")
            .insert_header("content-security-policy", "script-src 'self' 'unsafe-inline'; report-uri https://r.example/?k=s3cret")
            .append_header("set-cookie", "theme=s3cret; SameSite=Lax; HttpOnly")
            .set_body_raw("x".repeat(1000), "text/html"),
    )
    .await;

    let start = format!("{}/?key=s3cret", server.uri().replace("http://", "http://user:s3cret@"));
    let scan = scan(&fast_net(), &start, None, None).await.unwrap();

    assert_eq!((scan.status, scan.http_version.as_str()), (200, "HTTP/1.1"));
    assert_eq!(scan.url, format!("{}/?key=***", server.uri()));
    assert_eq!(scan.final_url, format!("{}/home?ticket=***", server.uri()));
    assert_eq!(scan.redirects, [Redirect { status: 302, from: scan.url.clone(), to: scan.final_url.clone() }]);
    assert_eq!(scan.timing.samples.len(), 3);
    assert_eq!(scan.timing.body_bytes, 1000);
    assert!(scan.timing.median_ttfb_ms > 0.0 && scan.timing.median_total_ms >= scan.timing.median_ttfb_ms);
    assert_eq!(scan.cookies.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), ["sid", "theme"]);
    assert_eq!(scan.tls, None);
    assert_eq!(severity(&scan, "tls.https.missing"), Some(Severity::High));
    assert_eq!(severity(&scan, "headers.csp.unsafe-inline"), Some(Severity::Medium));
    assert_eq!(severity(&scan, "headers.version-disclosure"), Some(Severity::Low));
    assert!(scan.findings.is_sorted_by_key(|f| f.severity));
    assert!(!serde_json::to_string(&scan).unwrap().contains("s3cret"));

    let requests = server.received_requests().await.unwrap();
    assert_eq!(scan.request_count as usize, requests.len());
    assert_eq!(requests.iter().map(|r| r.url.path()).collect::<Vec<_>>(), ["/", "/home", "/home", "/home"]);
    assert!(requests.iter().all(|r| r.method.as_str() == "GET" && r.body.is_empty()));
    let origins: Vec<_> = requests.iter().filter_map(|r| r.headers.get("origin")).collect();
    assert_eq!(origins, ["https://webspector.invalid"]);
}

#[tokio::test]
async fn detects_an_origin_that_is_echoed_with_credentials() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(|request: &Request| match request.headers.get("origin") {
            None => ResponseTemplate::new(200),
            Some(origin) => ResponseTemplate::new(200)
                .insert_header("access-control-allow-origin", origin)
                .insert_header("access-control-allow-credentials", "true"),
        })
        .mount(&server)
        .await;
    let scan = scan(&fast_net(), &server.uri(), None, None).await.unwrap();
    assert!(scan.cors.reflects_origin && scan.cors.allow_credentials);
    assert_eq!(severity(&scan, "cors.reflected-origin.credentials"), Some(Severity::High));
}

#[tokio::test]
async fn stops_after_five_redirects() {
    let server = MockServer::start().await;
    mount(&server, "/loop", redirect("/loop")).await;
    let scan = scan(&fast_net(), &format!("{}/loop", server.uri()), None, None).await.unwrap();
    assert_eq!((scan.redirects.len(), scan.status), (5, 302));
    assert_eq!(severity(&scan, "web.redirects.unfinished"), Some(Severity::Info));
    assert_eq!(scan.request_count as usize, server.received_requests().await.unwrap().len());
}

#[tokio::test]
async fn a_host_that_answers_429_gets_no_more_requests() {
    let server = MockServer::start().await;
    mount(&server, "/", ResponseTemplate::new(429).insert_header("retry-after", "60")).await;
    let scan = scan(&fast_net(), &server.uri(), None, None).await.unwrap();
    assert_eq!((scan.status, scan.request_count, scan.timing.samples.len()), (429, 1, 1));
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    assert_eq!(severity(&scan, "performance.samples.incomplete"), Some(Severity::Info));
    assert_eq!(severity(&scan, "web.status.error"), Some(Severity::Info));
}

#[tokio::test]
async fn sends_no_http_request_over_an_untrusted_certificate() {
    let tls_server = TlsServer::start(&[&TLS13, &TLS12], 2099).await;
    let front = MockServer::start().await;
    mount(&front, "/", redirect(tls_server.url.as_str())).await;
    for (start, requests) in [(tls_server.url.to_string(), 0), (front.uri(), 1)] {
        let scan = scan(&fast_net(), &start, None, None).await.unwrap();
        assert_eq!((scan.request_count, scan.status, scan.http_version.as_str()), (requests, 0, ""));
        assert_eq!(scan.final_url, tls_server.url.as_str());
        assert!(scan.timing.samples.is_empty() && scan.headers.is_empty());
        assert!(!scan.tls.as_ref().unwrap().trusted);
        assert_eq!(scan.findings.iter().map(|f| f.rule.as_str()).collect::<Vec<_>>(), ["tls.certificate.untrusted"]);
        assert_eq!(scan.findings[0].severity, Severity::Critical);
    }
    assert_eq!(*tls_server.received.lock().unwrap(), b"");
}

#[tokio::test]
async fn an_expired_certificate_is_described() {
    let server = TlsServer::start(&[&TLS13, &TLS12], 2021).await;
    let scan = scan(&fast_net(), server.url.as_str(), None, None).await.unwrap();
    assert_eq!(severity(&scan, "tls.certificate.expired"), Some(Severity::Critical));
    assert!(scan.tls.unwrap().certificate.unwrap().days_until_expiry < 0);
}

#[tokio::test]
async fn unusable_input_is_rejected() {
    for input in ["", "not a url", "ftp://example.com"] {
        assert!(matches!(scan(&fast_net(), input, None, None).await, Err(AppError::Invalid(_))), "{input}");
    }
}

/// Run by hand: `cargo test --lib live_example_com -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "talks to the internet"]
async fn live_example_com() {
    let scan = scan(&Net::new(std::sync::Arc::default()), "example.com", None, None).await.unwrap();
    println!("{}", serde_json::to_string_pretty(&scan).unwrap());
    assert_eq!((scan.url.as_str(), scan.status), ("https://example.com/", 200));
    assert!(scan.tls.unwrap().trusted);
    assert_eq!((scan.request_count, scan.timing.samples.len()), (3, 3));
}

/// Run by hand: `cargo test --lib live_expired -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "talks to the internet"]
async fn live_expired_certificate_stops_before_http() {
    let scan = scan(&Net::new(std::sync::Arc::default()), "https://expired.badssl.com", None, None).await.unwrap();
    println!("{}", serde_json::to_string_pretty(&scan).unwrap());
    let tls = scan.tls.unwrap();
    assert!(!tls.trusted && tls.certificate.unwrap().days_until_expiry < 0);
    assert_eq!((scan.status, scan.request_count), (0, 0));
    assert!(scan.findings.iter().any(|f| f.severity == Severity::Critical));
}

#[tokio::test]
async fn a_session_header_rides_on_every_request() {
    let server = MockServer::start().await;
    mount(&server, "/", ResponseTemplate::new(200).set_body_raw("x".repeat(20), "text/html")).await;
    let mut auth = reqwest::header::HeaderMap::new();
    auth.insert(reqwest::header::COOKIE, "session=abc".parse().unwrap());
    auth.insert("authorization", "Bearer t0ken".parse().unwrap());

    let _ = scan(&fast_net(), &server.uri(), None, Some(&auth)).await.unwrap();
    let requests = server.received_requests().await.unwrap();
    assert!(!requests.is_empty());
    assert!(requests.iter().all(|r| r.headers.get("cookie").and_then(|v| v.to_str().ok()) == Some("session=abc")), "the session cookie is on every request");
    assert!(requests.iter().all(|r| r.headers.contains_key("authorization")), "the auth header is on every request");
}
