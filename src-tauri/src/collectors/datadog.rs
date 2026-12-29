//! Datadog log search and metric queries.

use chrono::{DateTime, Utc};
use reqwest::header::{CONTENT_TYPE, HeaderValue};
use serde_json::{Value, json};
use url::Url;

use super::metrics;
use crate::error::{AppError, Result};
use crate::i18n::Message;
use crate::net::{Net, ReadRequest, api_url, bearer};
use crate::types::{EventKind, LogEvent, LogLevel, MetricSeries, RawLogs};

const SERVICE: &str = "Datadog";
const PAGE_SIZE: u32 = 200;
const MAX_PAGES: usize = 3;

pub async fn fetch(net: &Net, site: &str, query: &str, metric_query: Option<&str>, token: &str, hours: u32) -> Result<RawLogs> {
    if !site.contains('.') || !site.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
        return Err(AppError::Invalid(tr!("The Datadog site must be a host name such as datadoghq.com or us3.datadoghq.com")));
    }
    let base = format!("https://api.{site}");
    let mut logs = search(net, api_url(&base, &["api", "v2", "logs", "events", "search"])?, query, token, hours).await?;
    if let Some(query) = metric_query.filter(|q| !q.trim().is_empty()) {
        match timeseries(net, api_url(&base, &["api", "v1", "query"])?, query, token, hours).await {
            Ok(found) => logs.metrics = found,
            Err(error) => logs.warnings.push(tr!("Could not fetch metrics from Datadog: {error}", error)),
        }
        metrics::limit(&mut logs.metrics, &mut logs.warnings);
    }
    Ok(logs)
}

async fn timeseries(net: &Net, mut url: Url, query: &str, token: &str, hours: u32) -> Result<Vec<MetricSeries>> {
    let now = Utc::now().timestamp();
    url.query_pairs_mut()
        .append_pair("from", &(now - i64::from(hours) * 3600).to_string())
        .append_pair("to", &now.to_string())
        .append_pair("query", query.trim());
    let reply = net.json(SERVICE, ReadRequest::Get { url, headers: bearer(token)? }).await?;
    if let Some(error) = reply["error"].as_str().filter(|e| !e.is_empty()) {
        return Err(AppError::Upstream(format!("Datadog: {error}").into()));
    }
    Ok(reply["series"].as_array().into_iter().flatten().filter_map(|series| {
        let points = series["pointlist"].as_array()?.iter()
            .filter_map(|p| Some((DateTime::from_timestamp_millis(p[0].as_f64()? as i64)?, p[1].as_f64()?))).collect();
        let name = series["expression"].as_str().or(series["metric"].as_str())?;
        metrics::summarize(name.into(), series["unit"][0]["short_name"].as_str().map(Into::into), points)
    }).collect())
}

async fn search(net: &Net, url: Url, query: &str, token: &str, hours: u32) -> Result<RawLogs> {
    let mut headers = bearer(token)?;
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    const LEVELS: &str = "status:(error OR critical OR alert OR emergency OR warn)";
    let query = match query.trim() {
        "" | "*" => LEVELS.to_string(),
        query => format!("({query}) {LEVELS}"),
    };
    let mut body = json!({
        "filter": { "query": query, "from": format!("now-{hours}h"), "to": "now" },
        "page": { "limit": PAGE_SIZE },
        "sort": "-timestamp"
    });
    let mut logs = RawLogs::default();
    for page in 1..=MAX_PAGES {
        let request = ReadRequest::Query { url: url.clone(), headers: headers.clone(), body: body.to_string().into_bytes() };
        let reply = match net.json(SERVICE, request).await {
            Err(error) if page > 1 => {
                logs.warnings.push(tr!("Only {pages} pages of logs were fetched from Datadog: {error}", pages = page - 1, error));
                break;
            }
            reply => reply?,
        };
        let found = reply["data"].as_array().map(Vec::as_slice).unwrap_or_default();
        logs.total += found.len() as u32;
        logs.events.extend(found.iter().map(|log| event(&log["attributes"])));
        for warning in reply["meta"]["warnings"].as_array().into_iter().flatten() {
            let text = warning["detail"].as_str().or_else(|| warning["title"].as_str()).unwrap_or("unknown reason");
            let text = Message::from(format!("Datadog: {text}"));
            // Every page repeats the same warnings.
            if !logs.warnings.contains(&text) {
                logs.warnings.push(text);
            }
        }
        let Some(after) = reply["meta"]["page"]["after"].as_str() else { break };
        if page == MAX_PAGES {
            logs.warnings.push(tr!("Datadog has more logs. Only the latest {count} entries were fetched", count = logs.total));
        }
        body["page"]["cursor"] = after.into();
    }
    Ok(logs)
}

fn event(log: &Value) -> LogEvent {
    let custom = &log["attributes"];
    let error = &custom["error"];
    let text = |value: &Value| value.as_str().filter(|s| !s.is_empty()).map(str::to_string);
    let error_text = match (text(&error["kind"]), text(&error["message"])) {
        (Some(kind), Some(message)) => Some(format!("{kind}: {message}")),
        (kind, message) => message.or(kind),
    };
    let message = text(&log["message"]).or(error_text).unwrap_or_else(|| "(no message)".into());
    // The stack stays in `raw`, where the log parser reads its frames.
    let raw = match text(&error["stack"]) {
        Some(stack) if !message.contains(&stack) => format!("{message}\n{stack}"),
        _ => message.clone(),
    };
    let status = &custom["http"]["status_code"];
    let status = status.as_u64().or_else(|| status.as_str()?.parse().ok());
    LogEvent {
        kind: if status.is_some_and(|code| code >= 500) { EventKind::HttpServerError } else { EventKind::Error },
        level: match log["status"].as_str().unwrap_or_default() {
            "emergency" | "alert" | "critical" => LogLevel::Fatal,
            "warn" | "warning" => LogLevel::Warn,
            _ => LogLevel::Error,
        },
        timestamp: log["timestamp"].as_str().and_then(|t| t.parse::<DateTime<Utc>>().ok()),
        service: text(&log["service"]),
        message,
        frames: Vec::new(),
        raw,
        // Datadog's standard `duration` attribute is in nanoseconds.
        duration_ms: custom["duration"].as_f64().map(|nanos| nanos / 1e6),
        occurrences: 1,
    }
}

#[cfg(test)]
mod tests {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    use super::*;
    use crate::net::testing::fast_net;

    fn log(message: &str, status: &str, attributes: Value) -> Value {
        json!({ "id": "x", "type": "log", "attributes": {
            "timestamp": "2026-05-01T10:00:00.123Z", "service": "checkout", "status": status, "message": message, "attributes": attributes
        } })
    }

    async fn run(server: &MockServer, query: &str) -> Result<RawLogs> {
        let url = Url::parse(&format!("{}/api/v2/logs/events/search", server.uri())).unwrap();
        search(&fast_net(), url, query, "tok", 6).await
    }

    #[tokio::test]
    async fn metric_points_become_one_summary_per_series() {
        let server = MockServer::start().await;
        Mock::given(method("GET")).respond_with(ResponseTemplate::new(200).set_body_json(json!({ "status": "ok", "series": [
            { "metric": "trace.http.p95", "expression": "p95:trace.http{service:web}", "unit": [{ "short_name": "ms" }, null], "pointlist": [[1681683300000.0, 120.0], [1681683360000.0, null], [1681683420000.0, 900.0]] },
            { "metric": "empty", "pointlist": [] }
        ] }))).mount(&server).await;
        let found = timeseries(&fast_net(), Url::parse(&server.uri()).unwrap(), " p95:trace.http{service:web} ", "t", 2).await.unwrap();
        let [m] = found.as_slice() else { panic!("{found:?}") };
        assert_eq!((m.name.as_str(), m.unit.as_deref(), m.samples, m.avg, m.max), ("p95:trace.http{service:web}", Some("ms"), 2, 510.0, 900.0));
        assert_eq!(m.peak_at.timestamp(), 1681683420);
        let request = &server.received_requests().await.unwrap()[0];
        let sent: std::collections::HashMap<_, _> = request.url.query_pairs().into_owned().collect();
        assert_eq!(sent["query"], "p95:trace.http{service:web}");
        assert_eq!(sent["to"].parse::<i64>().unwrap() - sent["from"].parse::<i64>().unwrap(), 7200);
        assert_eq!(request.headers["authorization"], "Bearer t");
    }

    #[tokio::test]
    async fn follows_the_cursor_for_at_most_three_pages() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(|request: &Request| {
                let body: Value = request.body_json().unwrap();
                let page = body["page"]["cursor"].as_str().map_or(1, |c| c.parse::<u32>().unwrap());
                ResponseTemplate::new(200).set_body_json(json!({
                    "data": [log(&format!("page {page}"), "error", json!({}))],
                    "meta": { "page": { "after": (page + 1).to_string() }, "warnings": [{ "code": "x", "detail": "index disabled" }] }
                }))
            })
            .mount(&server)
            .await;
        let logs = run(&server, "service:checkout").await.unwrap();
        assert_eq!(logs.events.iter().map(|e| e.message.as_str()).collect::<Vec<_>>(), ["page 1", "page 2", "page 3"]);
        assert_eq!(logs.total, 3);
        assert_eq!(logs.warnings.len(), 2);

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0].headers["authorization"], "Bearer tok");
        assert_eq!(
            requests[0].body_json::<Value>().unwrap(),
            json!({
                "filter": {
                    "query": "(service:checkout) status:(error OR critical OR alert OR emergency OR warn)",
                    "from": "now-6h", "to": "now"
                },
                "page": { "limit": 200 }, "sort": "-timestamp"
            })
        );
    }

    #[tokio::test]
    async fn reads_level_stack_and_server_errors() {
        let server = MockServer::start().await;
        let error = json!({ "error": { "kind": "TypeError", "message": "x is undefined", "stack": "TypeError: x\n    at pay (/app/pay.js:3:1)" } });
        let data = json!({ "data": [
            log("request failed", "critical", error.clone()),
            log("", "warn", error),
            log("upstream", "error", json!({ "http": { "status_code": 502 }, "duration": 2_500_000 })),
        ] });
        Mock::given(method("POST")).respond_with(ResponseTemplate::new(200).set_body_json(data)).mount(&server).await;
        let logs = run(&server, "").await.unwrap();
        let [first, second, third] = &logs.events[..] else { panic!("{logs:?}") };
        assert_eq!((first.level, first.kind, first.message.as_str()), (LogLevel::Fatal, EventKind::Error, "request failed"));
        assert_eq!(first.raw, "request failed\nTypeError: x\n    at pay (/app/pay.js:3:1)");
        assert_eq!((second.level, second.message.as_str()), (LogLevel::Warn, "TypeError: x is undefined"));
        assert_eq!((third.kind, third.duration_ms), (EventKind::HttpServerError, Some(2.5)));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_site_that_is_not_a_host_name_is_rejected() {
        for site in ["", "localhost", "datadoghq.com/evil", "a@b.com", "x.com#"] {
            assert!(matches!(fetch(&fast_net(), site, "*", None, "tok", 1).await, Err(AppError::Invalid(_))), "{site}");
        }
    }
}
