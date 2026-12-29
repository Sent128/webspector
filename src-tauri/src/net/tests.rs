use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::testing::{fast_limits, fast_net};
use super::*;

fn get(url: &str) -> ReadRequest { ReadRequest::Get { url: Url::parse(url).unwrap(), headers: HeaderMap::new() } }

async fn server(template: ResponseTemplate) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET")).respond_with(template).mount(&server).await;
    server
}

async fn received(server: &MockServer) -> usize { server.received_requests().await.unwrap().len() }

#[tokio::test]
async fn opens_after_three_server_errors_and_sends_nothing_more_until_the_wait_is_over() {
    let server = MockServer::start().await;
    Mock::given(method("GET")).respond_with(ResponseTemplate::new(503)).up_to_n_times(3).mount(&server).await;
    Mock::given(method("GET")).respond_with(ResponseTemplate::new(200)).mount(&server).await;
    let net = fast_net();
    for _ in 0..3 {
        assert_eq!(net.send(get(&server.uri())).await.unwrap().status(), 503);
    }
    assert!(matches!(net.send(get(&server.uri())).await, Err(AppError::CircuitOpen(_))));
    assert_eq!(received(&server).await, 3);

    tokio::time::sleep(Duration::from_millis(320)).await;
    for _ in 0..2 {
        assert_eq!(net.send(get(&server.uri())).await.unwrap().status(), 200);
    }
    assert_eq!(received(&server).await, 5);
}

#[tokio::test]
async fn one_429_stops_the_host_for_as_long_as_it_asks() {
    let server = server(ResponseTemplate::new(429).insert_header("retry-after", "30")).await;
    let net = fast_net();
    assert_eq!(net.send(get(&server.uri())).await.unwrap().status(), 429);
    tokio::time::sleep(Duration::from_millis(320)).await;
    assert!(matches!(net.send(get(&server.uri())).await, Err(AppError::CircuitOpen(_))));
    assert_eq!(received(&server).await, 1);
}

#[tokio::test]
async fn refused_connections_open_the_circuit() {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let (net, url) = (fast_net(), format!("http://127.0.0.1:{port}/"));
    for _ in 0..3 {
        assert!(matches!(net.send(get(&url)).await, Err(AppError::Network(_))));
    }
    assert!(matches!(net.send(get(&url)).await, Err(AppError::CircuitOpen(_))));
}

#[tokio::test]
async fn a_slow_host_times_out() {
    let server = server(ResponseTemplate::new(200).set_delay(Duration::from_secs(2))).await;
    let net = Net::with_limits(Arc::default(), Limits { timeout: Duration::from_millis(100), ..fast_limits() });
    assert!(matches!(net.send(get(&server.uri())).await, Err(AppError::Network(_))));
}

#[tokio::test]
async fn requests_to_one_host_are_spaced_and_never_overlap() {
    let server = server(ResponseTemplate::new(200).set_body_string("ok").set_delay(Duration::from_millis(60))).await;
    let net = Net::with_limits(Arc::default(), Limits { spacing: Duration::from_millis(100), ..fast_limits() });
    let started = Instant::now();
    let send = || async {
        let mut response = net.send(get(&server.uri())).await.unwrap();
        let sent = response.extensions().get::<SentAt>().unwrap().0 - started;
        while response.chunk().await.unwrap().is_some() {}
        (sent, started.elapsed())
    };
    let (a, b, c) = tokio::join!(send(), send(), send());
    let mut spans = [a, b, c];
    spans.sort();
    for pair in spans.windows(2) {
        assert!(pair[1].0 - pair[0].0 >= Duration::from_millis(100), "too close: {spans:?}");
        assert!(pair[1].0 >= pair[0].1, "overlap: {spans:?}");
    }
}

#[tokio::test]
async fn redirects_are_returned_and_not_followed() {
    let server = MockServer::start().await;
    Mock::given(path("/a")).respond_with(ResponseTemplate::new(302).insert_header("location", "/b")).mount(&server).await;
    Mock::given(path("/b")).respond_with(ResponseTemplate::new(200)).expect(0).mount(&server).await;
    let response = fast_net().send(get(&format!("{}/a", server.uri()))).await.unwrap();
    assert_eq!(response.status(), 302);
}

#[tokio::test]
async fn identifies_itself_without_naming_the_user() {
    let server = server(ResponseTemplate::new(200)).await;
    fast_net().send(get(&server.uri())).await.unwrap();
    let request = &server.received_requests().await.unwrap()[0];
    assert_eq!(request.headers["user-agent"], "Webspector/0.1 (passive; read-only)");
}

#[tokio::test]
async fn offline_mode_allows_local_hosts_only() {
    let server = server(ResponseTemplate::new(200)).await;
    let offline = Arc::new(AtomicBool::new(true));
    let net = Net::with_limits(offline.clone(), fast_limits());
    assert_eq!(net.send(get(&server.uri())).await.unwrap().status(), 200);
    for url in ["https://192.0.2.1/", "https://[2001:db8::1]/", "https://no-such-host.invalid/"] {
        let blocked = net.guard(&Url::parse(url).unwrap()).await;
        assert!(matches!(blocked, Err(AppError::OfflineBlocked(_))), "{url}: {blocked:?}");
        assert!(matches!(net.send(get(url)).await, Err(AppError::OfflineBlocked(_))));
        assert!(matches!(net.connect(&Url::parse(url).unwrap()).await, Err(AppError::OfflineBlocked(_))));
    }
    offline.store(false, Ordering::Relaxed);
    assert!(net.guard(&Url::parse("https://192.0.2.1/").unwrap()).await.is_ok());
}

#[tokio::test]
async fn local_means_loopback_private_link_local_or_unique_local() {
    for (url, expected) in [
        ("http://localhost:11434/", true),
        ("http://127.0.0.1/", true),
        ("http://10.1.2.3/", true),
        ("http://172.31.0.1/", true),
        ("http://192.168.1.10/", true),
        ("http://169.254.0.5/", true),
        ("http://[::1]/", true),
        ("http://[fd00::1]/", true),
        ("http://[fe80::1]/", true),
        ("http://[::ffff:10.0.0.1]/", true),
        ("http://172.32.0.1/", false),
        ("http://8.8.8.8/", false),
        ("http://0.0.0.0/", false),
        ("http://[::ffff:8.8.8.8]/", false),
        ("http://[2001:db8::1]/", false),
        ("http://no-such-host.invalid/", false),
    ] {
        assert_eq!(is_local(&Url::parse(url).unwrap()).await, expected, "{url}");
    }
}

#[tokio::test]
async fn only_http_and_https_are_accepted() {
    for url in ["ftp://127.0.0.1/", "file:///etc/passwd"] {
        assert!(matches!(fast_net().send(get(url)).await, Err(AppError::Invalid(_))), "{url}");
    }
}

#[test]
fn api_urls_keep_the_base_path_and_encode_names() {
    let url = |base, segments: &[&str]| api_url(base, segments).map(String::from);
    assert_eq!(url("https://h/sentry/", &["api", "0", ""]).unwrap(), "https://h/sentry/api/0/");
    assert_eq!(url("h.example", &["projects", "a/b?c#d"]).unwrap(), "https://h.example/projects/a%2Fb%3Fc%23d");
    assert!(url("https://h", &["projects", ".."]).is_err());
}

#[tokio::test]
async fn failed_replies_become_errors_the_ui_can_tell_apart() {
    for (response, kind) in [
        (ResponseTemplate::new(401), "unauthorized"),
        (ResponseTemplate::new(403), "unauthorized"),
        (ResponseTemplate::new(403).insert_header("x-ratelimit-remaining", "0"), "circuitOpen"),
        (ResponseTemplate::new(404), "notFound"),
        (ResponseTemplate::new(429), "circuitOpen"),
        (ResponseTemplate::new(500), "upstream"),
        (ResponseTemplate::new(200).set_body_string("<html>"), "upstream"),
    ] {
        let error = fast_net().json("API", get(&server(response).await.uri())).await.unwrap_err();
        assert_eq!(serde_json::to_value(error).unwrap()["kind"], kind);
    }
}

#[tokio::test]
async fn a_token_is_not_sent_over_plain_http_outside_the_local_network() {
    let net = fast_net();
    let send = |url: &str| net.send(ReadRequest::Get { url: Url::parse(url).unwrap(), headers: bearer("t0ken").unwrap() });
    assert!(matches!(send("http://192.0.2.1/api").await, Err(AppError::Invalid(_))));
    let local = server(ResponseTemplate::new(200)).await;
    assert_eq!(send(&local.uri()).await.unwrap().status(), 200);
}

#[tokio::test]
async fn a_public_page_that_points_at_a_private_address_is_noticed() {
    for (from, to, inside) in [
        ("https://192.0.2.1/", "http://127.0.0.1:2375/", true),
        ("https://192.0.2.1/", "http://169.254.169.254/latest/meta-data", true),
        ("https://192.0.2.1/", "https://192.0.2.2/", false),
        ("http://10.0.0.5/", "http://10.0.0.6/", false),
    ] {
        assert_eq!(leads_inside(&Url::parse(from).unwrap(), &Url::parse(to).unwrap()).await, inside, "{from} to {to}");
    }
}
