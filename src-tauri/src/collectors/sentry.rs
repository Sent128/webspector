//! Sentry issues and their latest events.

use std::fmt::Write as _;

use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::error::{AppError, Result};
use crate::net::{Net, ReadRequest, api_url, bearer};
use crate::types::{EventKind, LogEvent, LogLevel, RawLogs, StackFrame};

const SERVICE: &str = "Sentry";
const ISSUES: &str = "25";
/// Only the most frequent issues get a second request for their stack trace.
const WITH_FRAMES: usize = 10;

pub async fn fetch(
    net: &Net,
    base_url: &str,
    organization: &str,
    project: Option<&str>,
    token: &str,
    hours: u32,
) -> Result<RawLogs> {
    let headers = bearer(token)?;
    let mut url = api_url(base_url, &["api", "0", "organizations", organization, "issues", ""])?;
    url.query_pairs_mut()
        .append_pair("query", "is:unresolved")
        .append_pair("statsPeriod", &format!("{hours}h"))
        .append_pair("limit", ISSUES)
        .append_pair("sort", "freq");
    if let Some(project) = project.filter(|p| !p.is_empty()) {
        // `project` takes ids. Slugs have their own parameter, which old self-hosted versions need.
        let key = if project.bytes().all(|b| b.is_ascii_digit()) { "project" } else { "projectSlug" };
        url.query_pairs_mut().append_pair(key, project);
    }
    let reply = net.fetch(SERVICE, ReadRequest::Get { url, headers: headers.clone() }).await?.success(SERVICE)?;
    let issues = reply.json(SERVICE)?;
    let issues = issues.as_array().ok_or_else(|| AppError::Upstream(tr!("Sentry returned the issue list in an unknown format")))?;

    let mut logs = RawLogs::default();
    if reply.headers.get("link").and_then(|l| l.to_str().ok()).is_some_and(has_next_page) {
        logs.warnings.push(tr!("Sentry has more issues. Only the {count} most frequent are shown", count = ISSUES));
    }
    logs.total = issues.iter().map(occurrences).fold(0, u32::saturating_add);

    let mut stop_reason = None;
    for (rank, issue) in issues.iter().enumerate() {
        let Some(level) = level(issue["level"].as_str().unwrap_or("error")) else { continue };
        let mut frames = Vec::new();
        if rank < WITH_FRAMES && stop_reason.is_none() {
            let id = issue["id"].as_str().unwrap_or_default();
            let url = api_url(base_url, &["api", "0", "organizations", organization, "issues", id, "events", "latest", ""])?;
            match net.json(SERVICE, ReadRequest::Get { url, headers: headers.clone() }).await {
                Ok(event) => frames = frames_of(&event),
                Err(AppError::NotFound(_)) => logs.warnings.push(tr!("Issue {id} has no latest event, so it has no stack trace", id)),
                Err(error) => stop_reason = Some(error),
            }
        }
        logs.events.push(event(issue, level, frames));
    }
    if let Some(error) = stop_reason {
        logs.warnings.push(tr!("Fetching stack traces stopped early: {error}", error));
    }
    Ok(logs)
}

fn has_next_page(link: &str) -> bool {
    link.split(',').any(|part| part.contains("rel=\"next\"") && part.contains("results=\"true\""))
}

fn occurrences(issue: &Value) -> u32 {
    let count = &issue["count"];
    let count = count.as_u64().or_else(|| count.as_str()?.parse().ok()).unwrap_or(1);
    u32::try_from(count).unwrap_or(u32::MAX)
}

/// `None` for levels below WARN.
fn level(name: &str) -> Option<LogLevel> {
    match name {
        "fatal" => Some(LogLevel::Fatal),
        "error" => Some(LogLevel::Error),
        "warning" => Some(LogLevel::Warn),
        _ => None,
    }
}

fn event(issue: &Value, level: LogLevel, frames: Vec<StackFrame>) -> LogEvent {
    let title = issue["title"].as_str().unwrap_or("(untitled)").to_string();
    let mut raw = title.clone();
    if let Some(culprit) = issue["culprit"].as_str().filter(|c| !c.is_empty()) {
        let _ = write!(raw, "\nculprit: {culprit}");
    }
    for frame in &frames {
        let function = frame.function.as_deref().unwrap_or("?");
        let _ = write!(raw, "\n  at {function} ({}:{})", frame.file, frame.line.unwrap_or(0));
    }
    LogEvent {
        kind: EventKind::Error,
        level,
        timestamp: issue["lastSeen"].as_str().and_then(|t| t.parse::<DateTime<Utc>>().ok()),
        service: issue["project"]["slug"].as_str().map(Into::into),
        message: title,
        frames,
        raw,
        duration_ms: None,
        occurrences: occurrences(issue),
    }
}

/// Frames of the exception that reached the top. Sentry lists its causes before it, and lists
/// frames oldest call first.
fn frames_of(event: &Value) -> Vec<StackFrame> {
    let entries = event["entries"].as_array().map(Vec::as_slice).unwrap_or_default();
    let exceptions = entries.iter().filter(|e| e["type"] == "exception").flat_map(|e| e["data"]["values"].as_array()).flatten();
    let frames = exceptions.filter_map(|e| e["stacktrace"]["frames"].as_array()).rfind(|frames| !frames.is_empty());
    frames.into_iter().flatten().filter_map(frame).collect()
}

fn frame(frame: &Value) -> Option<StackFrame> {
    let file = frame["filename"].as_str().or_else(|| frame["absPath"].as_str())?;
    Some(StackFrame {
        file: file.into(),
        line: frame["lineNo"].as_u64().and_then(|n| n.try_into().ok()),
        function: frame["function"].as_str().map(Into::into),
        in_app: frame["inApp"].as_bool().unwrap_or(false),
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::net::testing::fast_net;

    const LIST: &str = "/api/0/organizations/acme/issues/";

    fn issue(id: usize, level: &str) -> Value {
        json!({
            "id": id.to_string(), "title": format!("TypeError {id}"), "culprit": "app/pay in charge", "level": level,
            "count": "42", "lastSeen": "2026-05-01T10:00:00.000000Z", "project": { "slug": "shop" }
        })
    }

    async fn server(issues: Vec<Value>, event: ResponseTemplate) -> MockServer {
        let server = MockServer::start().await;
        let list = ResponseTemplate::new(200)
            .set_body_json(issues)
            .insert_header("link", r#"<https://s/?cursor=0>; rel="previous"; results="false", <https://s/?cursor=1>; rel="next"; results="true""#);
        Mock::given(method("GET")).and(path(LIST)).and(header("authorization", "Bearer tok")).respond_with(list).mount(&server).await;
        Mock::given(method("GET")).respond_with(event).mount(&server).await;
        server
    }

    fn event_body() -> Value {
        json!({ "entries": [
            { "type": "message", "data": {} },
            { "type": "exception", "data": { "values": [
                { "type": "KeyError", "stacktrace": { "frames": [{ "filename": "cause.py", "lineNo": 1 }] } },
                { "type": "TypeError", "stacktrace": { "frames": [
                    { "filename": "lib/http.py", "lineNo": 9, "function": "handle", "inApp": false },
                    { "filename": null, "absPath": "/srv/app/pay.py", "lineNo": 42, "function": "charge", "inApp": true }
                ] } },
                { "type": "Wrapper", "stacktrace": null }
            ] } }
        ] })
    }

    #[tokio::test]
    async fn reads_issues_with_the_frames_of_the_raised_exception() {
        let server = server(vec![issue(7, "error"), issue(8, "info"), issue(9, "fatal")], ResponseTemplate::new(200).set_body_json(event_body())).await;
        let logs = fetch(&fast_net(), &server.uri(), "acme", Some("shop"), "tok", 24).await.unwrap();

        assert_eq!((logs.total, logs.events.len(), logs.warnings.len()), (126, 2, 1));
        let first = &logs.events[0];
        assert_eq!((first.level, first.occurrences, first.message.as_str()), (LogLevel::Error, 42, "TypeError 7"));
        assert_eq!(first.service.as_deref(), Some("shop"));
        assert_eq!(first.timestamp.unwrap().to_rfc3339(), "2026-05-01T10:00:00+00:00");
        assert_eq!(
            first.frames,
            [
                StackFrame { file: "lib/http.py".into(), line: Some(9), function: Some("handle".into()), in_app: false },
                StackFrame { file: "/srv/app/pay.py".into(), line: Some(42), function: Some("charge".into()), in_app: true },
            ]
        );
        assert!(first.raw.contains("charge (/srv/app/pay.py:42)"));
        assert_eq!(logs.events[1].level, LogLevel::Fatal);

        let requests = server.received_requests().await.unwrap();
        let paths: Vec<_> = requests.iter().map(|r| r.url.path()).collect();
        assert_eq!(paths, [LIST, &format!("{LIST}7/events/latest/"), &format!("{LIST}9/events/latest/")]);
        let query = requests[0].url.query().unwrap();
        assert_eq!(query, "query=is%3Aunresolved&statsPeriod=24h&limit=25&sort=freq&projectSlug=shop");
    }

    #[tokio::test]
    async fn a_numeric_project_is_sent_as_an_id() {
        let server = MockServer::start().await;
        Mock::given(query_param("project", "123")).respond_with(ResponseTemplate::new(200).set_body_json(json!([]))).expect(1).mount(&server).await;
        let logs = fetch(&fast_net(), &server.uri(), "acme", Some("123"), "tok", 1).await.unwrap();
        assert!(logs.events.is_empty() && logs.warnings.is_empty());
    }

    #[tokio::test]
    async fn asks_for_the_stack_of_the_ten_most_frequent_issues_only() {
        let issues = (1..=12).map(|id| issue(id, "error")).collect();
        let server = server(issues, ResponseTemplate::new(200).set_body_json(event_body())).await;
        let logs = fetch(&fast_net(), &server.uri(), "acme", None, "tok", 24).await.unwrap();
        assert_eq!(logs.events.iter().filter(|e| !e.frames.is_empty()).count(), 10);
        assert_eq!(server.received_requests().await.unwrap().len(), 11);
    }

    #[tokio::test]
    async fn keeps_the_issues_when_stack_traces_fail() {
        let server = server((1..=5).map(|id| issue(id, "error")).collect(), ResponseTemplate::new(429)).await;
        let logs = fetch(&fast_net(), &server.uri(), "acme", None, "tok", 24).await.unwrap();
        assert_eq!((logs.events.len(), logs.warnings.len()), (5, 2));
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn a_rejected_token_is_unauthorized() {
        let server = MockServer::start().await;
        Mock::given(method("GET")).respond_with(ResponseTemplate::new(401)).mount(&server).await;
        let result = fetch(&fast_net(), &server.uri(), "acme", None, "tok", 24).await;
        assert!(matches!(result, Err(AppError::Unauthorized(_))));
    }
}
