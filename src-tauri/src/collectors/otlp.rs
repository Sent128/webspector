//! OTLP JSON: error spans, error log records, service-to-service calls and metrics.

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Utc};
use serde_json::Value;

use super::metrics;
use crate::error::{AppError, Result};
use crate::types::{EventKind, LogEvent, LogLevel, RawLogs, ServiceDependency};

/// Accepts `resourceSpans`, `resourceLogs` and `resourceMetrics` at the top level or under `result`.
pub fn parse(document: &Value) -> Result<RawLogs> {
    let root = document.get("result").unwrap_or(document);
    if ["resourceSpans", "resourceLogs", "resourceMetrics"].iter().all(|key| root.get(*key).is_none()) {
        return Err(AppError::Invalid(tr!("No resourceSpans, resourceLogs or resourceMetrics found. This file is not OTLP JSON")));
    }
    let mut logs = RawLogs::default();
    let mut spans = Vec::new();
    for resource in list(root, "resourceSpans") {
        let service = attribute(&resource["resource"], &["service.name"]);
        // Exporters from before OTLP 1.0 used the longer name.
        let scopes = list(resource, "scopeSpans").iter().chain(list(resource, "instrumentationLibrarySpans"));
        spans.extend(scopes.flat_map(|scope| list(scope, "spans")).map(|span| Span::read(span, service.clone())));
    }
    logs.total += spans.len() as u32;
    logs.events.extend(spans.iter().filter_map(Span::event));
    logs.dependencies = dependencies(&spans);

    for resource in list(root, "resourceLogs") {
        let service = attribute(&resource["resource"], &["service.name"]);
        let scopes = list(resource, "scopeLogs").iter().chain(list(resource, "instrumentationLibraryLogs"));
        for record in scopes.flat_map(|scope| list(scope, "logRecords")) {
            logs.total += 1;
            logs.events.extend(log_event(record, service.clone()));
        }
    }
    read_metrics(root, &mut logs);
    Ok(logs)
}

/// One series per service, metric and attribute set, as OTLP defines them.
fn read_metrics(root: &Value, logs: &mut RawLogs) {
    type Points = Vec<(DateTime<Utc>, f64)>;
    let mut series: BTreeMap<(String, String), Points> = BTreeMap::new();
    for resource in list(root, "resourceMetrics") {
        let service = attribute(&resource["resource"], &["service.name"]);
        for metric in list(resource, "scopeMetrics").iter().flat_map(|scope| list(scope, "metrics")) {
            let average = metric.get("histogram").is_some() || metric.get("exponentialHistogram").is_some() || metric.get("summary").is_some();
            // A running total always peaks at its end, which reads like a spike unless it is named.
            let running_total = metric["sum"]["isMonotonic"] == true
                && (metric["sum"]["aggregationTemporality"] == 2 || metric["sum"]["aggregationTemporality"] == "AGGREGATION_TEMPORALITY_CUMULATIVE");
            for point in ["gauge", "sum", "histogram", "exponentialHistogram", "summary"].iter().flat_map(|kind| list(&metric[*kind], "dataPoints")) {
                let number = |key: &str| point[key].as_f64().or_else(|| integer(&point[key]).map(|n| n as f64));
                let value = if average { number("sum").zip(number("count").filter(|n| *n > 0.0)).map(|(sum, n)| sum / n) } else { number("asDouble").or_else(|| number("asInt")) };
                let (Some(value), Some(at)) = (value, nanos(&point["timeUnixNano"]).map(DateTime::from_timestamp_nanos)) else { continue };
                let labels: Vec<String> = list(point, "attributes").iter()
                    .filter_map(|a| Some(format!("{}={}", a["key"].as_str()?, text(&a["value"])?))).collect();
                let mut name: Vec<String> = service.iter().cloned().collect();
                name.push(metric["name"].as_str().unwrap_or("metric").into());
                if !labels.is_empty() { name.push(format!("{{{}}}", labels.join(", "))); }
                if average { name.push("(average)".into()); }
                if running_total { name.push("(running total)".into()); }
                let unit = metric["unit"].as_str().unwrap_or_default().to_string();
                series.entry((name.join(" "), unit)).or_default().push((at, value));
            }
        }
    }
    logs.metrics.extend(series.into_iter().filter_map(|((name, unit), points)| metrics::summarize(name, Some(unit), points)));
    metrics::limit(&mut logs.metrics, &mut logs.warnings);
}

struct Span<'a> {
    json: &'a Value,
    service: Option<String>,
    trace: &'a str,
    id: &'a str,
    parent: &'a str,
    kind: Kind,
}

#[derive(Clone, Copy, PartialEq)]
enum Kind { Client, Producer, Consumer, Other }

impl<'a> Span<'a> {
    fn read(json: &'a Value, service: Option<String>) -> Self {
        let text = |key: &str| json[key].as_str().unwrap_or_default();
        let kind = match enum_value(&json["kind"], "SPAN_KIND_", &["UNSPECIFIED", "INTERNAL", "SERVER", "CLIENT", "PRODUCER", "CONSUMER"]) {
            Some(3) => Kind::Client,
            Some(4) => Kind::Producer,
            Some(5) => Kind::Consumer,
            _ => Kind::Other,
        };
        Self { json, service, trace: text("traceId"), id: text("spanId"), parent: text("parentSpanId"), kind }
    }

    fn event(&self) -> Option<LogEvent> {
        let status = &self.json["status"];
        let failed = enum_value(&status["code"], "STATUS_CODE_", &["UNSET", "OK", "ERROR"]) == Some(2);
        let server_error = server_error(self.json);
        if !failed && server_error.is_none() {
            return None;
        }
        let name = self.json["name"].as_str().unwrap_or("span");
        let exception = list(self.json, "events").iter().rfind(|e| e["name"] == "exception");
        let message = exception
            .and_then(exception_message)
            .or_else(|| status["message"].as_str().filter(|m| !m.is_empty()).map(Into::into))
            .unwrap_or_else(|| match server_error {
                Some(code) => format!("{name}: HTTP {code}"),
                None => format!("{name}: span status ERROR"),
            });
        let stack = exception.and_then(|e| attribute(e, &["exception.stacktrace"]));
        let (start, end) = (nanos(&self.json["startTimeUnixNano"]), nanos(&self.json["endTimeUnixNano"]));
        Some(LogEvent {
            kind: if server_error.is_some() { EventKind::HttpServerError } else { EventKind::Error },
            level: LogLevel::Error,
            timestamp: end.or(start).map(DateTime::from_timestamp_nanos),
            service: self.service.clone(),
            raw: with_stack(&format!("{message}\nspan: {name}"), stack),
            message,
            frames: Vec::new(),
            duration_ms: start.zip(end).map(|(start, end)| end.saturating_sub(start) as f64 / 1e6),
            occurrences: 1,
        })
    }
}

fn log_event(record: &Value, service: Option<String>) -> Option<LogEvent> {
    let server_error = server_error(record);
    let level = match severity(record) {
        21.. => LogLevel::Fatal,
        17..=20 => LogLevel::Error,
        13..=16 => LogLevel::Warn,
        _ if server_error.is_some() => LogLevel::Error,
        _ => return None,
    };
    let body = text(&record["body"]).filter(|b| !b.is_empty());
    let message = body.or_else(|| exception_message(record)).unwrap_or_else(|| "(no message)".into());
    let time = nanos(&record["timeUnixNano"]).or_else(|| nanos(&record["observedTimeUnixNano"]));
    Some(LogEvent {
        kind: if server_error.is_some() { EventKind::HttpServerError } else { EventKind::Error },
        level,
        timestamp: time.map(DateTime::<Utc>::from_timestamp_nanos),
        service,
        raw: with_stack(&message, attribute(record, &["exception.stacktrace"])),
        message,
        frames: Vec::new(),
        duration_ms: None,
        occurrences: 1,
    })
}

/// `severityNumber`, or the lowest number of the level that `severityText` names.
fn severity(record: &Value) -> i64 {
    let number = &record["severityNumber"];
    let name = number.as_str().and_then(|s| s.strip_prefix("SEVERITY_NUMBER_"));
    if let Some(number) = integer(number).filter(|n| *n > 0) {
        return number;
    }
    let name = name.or(record["severityText"].as_str()).unwrap_or_default().to_ascii_uppercase();
    match name.trim_end_matches(|c: char| c.is_ascii_digit()) {
        "FATAL" | "CRITICAL" => 21,
        "ERROR" => 17,
        "WARN" | "WARNING" => 13,
        _ => 0,
    }
}

/// Calls between services, plus the databases, queues and hosts that client spans name.
fn dependencies(spans: &[Span]) -> Vec<ServiceDependency> {
    let by_id: HashMap<_, _> = spans.iter().map(|span| ((span.trace, span.id), span)).collect();
    let mut calls: BTreeMap<(String, String), u32> = BTreeMap::new();
    let mut add = |from: &str, to: &str| {
        if from != to {
            *calls.entry((from.into(), to.into())).or_default() += 1;
        }
    };
    let mut answered = std::collections::HashSet::new();
    for span in spans {
        let parent = by_id.get(&(span.trace, span.parent));
        if let (Some(service), Some(parent)) = (&span.service, parent)
            && let Some(caller) = &parent.service
            && caller != service
        {
            add(caller, service);
            answered.insert((parent.trace, parent.id));
        }
    }
    for span in spans {
        let Some(service) = &span.service else { continue };
        let system = attribute(span.json, &["messaging.system"]);
        match (span.kind, system) {
            (Kind::Consumer, Some(system)) => add(&system, service),
            (Kind::Client | Kind::Producer, system) => {
                // The called service traced itself, so its name is already known.
                if system.is_none() && answered.contains(&(span.trace, span.id)) {
                    continue;
                }
                let named = attribute(span.json, &["peer.service", "db.system.name", "db.system"])
                    .or(system)
                    .or_else(|| attribute(span.json, &["server.address", "net.peer.name"]));
                if let Some(target) = named {
                    add(service, &target);
                }
            }
            _ => {}
        }
    }
    calls.into_iter().map(|((from, to), calls)| ServiceDependency { from, to, calls }).collect()
}

fn list<'a>(value: &'a Value, key: &str) -> &'a [Value] { value[key].as_array().map(Vec::as_slice).unwrap_or_default() }

/// The first of `names` that has a value.
fn attribute(owner: &Value, names: &[&str]) -> Option<String> {
    let attributes = list(owner, "attributes");
    names
        .iter()
        .find_map(|name| attributes.iter().find(|a| a["key"] == **name).and_then(|a| text(&a["value"])))
        .filter(|value| !value.is_empty())
}

/// An OTLP `AnyValue` as text.
fn text(value: &Value) -> Option<String> {
    let (_, inner) = value.as_object()?.iter().next()?;
    Some(match inner {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    })
}

fn exception_message(owner: &Value) -> Option<String> {
    match (attribute(owner, &["exception.type"]), attribute(owner, &["exception.message"])) {
        (Some(kind), Some(message)) => Some(format!("{kind}: {message}")),
        (kind, message) => message.or(kind),
    }
}

/// The stack stays in `raw`, where the log parser reads its frames.
fn with_stack(head: &str, stack: Option<String>) -> String {
    stack.map_or_else(|| head.to_string(), |stack| format!("{head}\n{stack}"))
}

fn server_error(owner: &Value) -> Option<i64> {
    let code = attribute(owner, &["http.response.status_code", "http.status_code"])?.parse().ok()?;
    (500..600).contains(&code).then_some(code)
}

/// Protobuf JSON allows 64-bit integers as strings or numbers.
fn integer(value: &Value) -> Option<i64> { value.as_i64().or_else(|| value.as_str()?.parse().ok()) }

fn nanos(value: &Value) -> Option<i64> { integer(value).filter(|n| *n > 0) }

/// Protobuf JSON allows enum values as numbers or names.
fn enum_value(value: &Value, prefix: &str, names: &[&str]) -> Option<i64> {
    integer(value).or_else(|| {
        let name = value.as_str()?.strip_prefix(prefix)?;
        names.iter().position(|n| *n == name).map(|i| i as i64)
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn attributes(pairs: &[(&str, Value)]) -> Value {
        pairs.iter().map(|(key, value)| json!({ "key": key, "value": value })).collect()
    }

    fn string(value: &str) -> Value { json!({ "stringValue": value }) }

    fn service(name: &str, spans: Value) -> Value {
        json!({ "resource": { "attributes": attributes(&[("service.name", string(name))]) }, "scopeSpans": [{ "spans": spans }] })
    }

    fn span(id: &str, parent: &str, kind: Value, pairs: &[(&str, Value)]) -> Value {
        json!({ "traceId": "t1", "spanId": id, "parentSpanId": parent, "name": "op", "kind": kind, "attributes": attributes(pairs) })
    }

    fn edges(logs: &RawLogs) -> Vec<(&str, &str, u32)> {
        logs.dependencies.iter().map(|d| (d.from.as_str(), d.to.as_str(), d.calls)).collect()
    }

    #[test]
    fn metrics_become_one_summary_per_service_name_and_attributes() {
        let point = |second: u64, value: Value, route: &str| {
            let mut p = json!({ "timeUnixNano": (second * 1_000_000_000).to_string(), "attributes": attributes(&[("route", string(route))]) });
            p.as_object_mut().unwrap().extend(value.as_object().unwrap().clone());
            p
        };
        let document = json!({ "resourceMetrics": [{
            "resource": { "attributes": attributes(&[("service.name", string("web"))]) },
            "scopeMetrics": [{ "metrics": [
                { "name": "queue.size", "unit": "1", "gauge": { "dataPoints": [point(1, json!({ "asInt": "3" }), "/a"), point(2, json!({ "asInt": "7" }), "/a"), point(2, json!({ "asDouble": 1.5 }), "/b")] } },
                { "name": "http.requests", "sum": { "isMonotonic": true, "aggregationTemporality": 2, "dataPoints": [point(1, json!({ "asInt": "10" }), "/a"), point(2, json!({ "asInt": "25" }), "/a")] } },
                { "name": "http.duration", "unit": "ms", "histogram": { "dataPoints": [point(1, json!({ "sum": 500.0, "count": "4" }), "/a"), point(2, json!({ "count": "0" }), "/a")] } }
            ] }]
        }] });
        let logs = parse(&document).unwrap();
        let found: Vec<_> = logs.metrics.iter().map(|m| (m.name.as_str(), m.unit.as_deref(), m.samples, m.max)).collect();
        assert_eq!(found, [
            ("web http.duration {route=/a} (average)", Some("ms"), 1, 125.0),
            ("web http.requests {route=/a} (running total)", None, 2, 25.0),
            ("web queue.size {route=/a}", Some("1"), 2, 7.0),
            ("web queue.size {route=/b}", Some("1"), 1, 1.5),
        ]);
    }

    #[test]
    fn an_error_span_becomes_an_event_with_its_exception() {
        let failed = json!({
            "traceId": "t1", "spanId": "a", "name": "POST /pay", "kind": 2,
            "startTimeUnixNano": "1777629600000000000", "endTimeUnixNano": 1_777_629_600_250_000_000_i64,
            "status": { "code": 2, "message": "failed" },
            "events": [{ "name": "exception", "attributes": attributes(&[
                ("exception.type", string("TypeError")), ("exception.message", string("x is undefined")),
                ("exception.stacktrace", string("TypeError: x\n    at pay (/app/pay.js:3:1)")),
            ]) }]
        });
        let fine = json!({ "traceId": "t1", "spanId": "b", "name": "ok", "status": { "code": 1 } });
        let logs = parse(&json!({ "resourceSpans": [service("shop", json!([failed, fine]))] })).unwrap();
        assert_eq!((logs.total, logs.events.len()), (2, 1));
        let event = &logs.events[0];
        assert_eq!((event.kind, event.level, event.message.as_str()), (EventKind::Error, LogLevel::Error, "TypeError: x is undefined"));
        assert_eq!((event.service.as_deref(), event.duration_ms), (Some("shop"), Some(250.0)));
        assert_eq!(event.timestamp.unwrap().to_rfc3339(), "2026-05-01T10:00:00.250+00:00");
        assert_eq!(event.raw, "TypeError: x is undefined\nspan: POST /pay\nTypeError: x\n    at pay (/app/pay.js:3:1)");
    }

    #[test]
    fn enum_names_and_integer_status_codes_are_understood() {
        let mut by_name = span("a", "", json!("SPAN_KIND_SERVER"), &[]);
        by_name["status"] = json!({ "code": "STATUS_CODE_ERROR", "message": "deadline" });
        let by_http = span("b", "", json!("SPAN_KIND_SERVER"), &[("http.response.status_code", json!({ "intValue": "503" }))]);
        let not_found = span("c", "", json!(2), &[("http.status_code", json!({ "intValue": 404 }))]);
        let logs = parse(&json!({ "result": { "resourceSpans": [service("shop", json!([by_name, by_http, not_found]))] } })).unwrap();
        let seen: Vec<_> = logs.events.iter().map(|e| (e.kind, e.message.as_str())).collect();
        assert_eq!(seen, [(EventKind::Error, "deadline"), (EventKind::HttpServerError, "op: HTTP 503")]);
    }

    #[test]
    fn log_records_from_warn_up_are_kept() {
        let record = |number: Value, severity_text: &str| json!({
            "timeUnixNano": "1777629600000000000", "severityNumber": number, "severityText": severity_text, "body": string("m")
        });
        let records = json!([
            record(json!(9), "INFO"), record(json!(13), ""), record(json!("SEVERITY_NUMBER_ERROR2"), ""),
            record(json!(0), "fatal"), record(json!("21"), ""), record(Value::Null, "debug"),
        ]);
        let document = json!({ "resourceLogs": [{
            "resource": { "attributes": attributes(&[("service.name", string("api"))]) }, "scopeLogs": [{ "logRecords": records }]
        }] });
        let logs = parse(&document).unwrap();
        assert_eq!(logs.total, 6);
        let levels: Vec<_> = logs.events.iter().map(|e| e.level).collect();
        assert_eq!(levels, [LogLevel::Warn, LogLevel::Error, LogLevel::Fatal, LogLevel::Fatal]);
        assert_eq!(logs.events[0].service.as_deref(), Some("api"));
    }

    #[test]
    fn calls_between_services_are_counted_once_each() {
        let host = ("server.address", string("shop.internal"));
        let logs = parse(&json!({ "resourceSpans": [
            service("web", json!([
                span("a", "", json!(2), &[]),
                span("b", "a", json!(3), std::slice::from_ref(&host)),
                span("c", "a", json!("SPAN_KIND_CLIENT"), &[host]),
            ])),
            service("shop", json!([
                span("d", "b", json!(2), &[]),
                span("e", "c", json!(2), &[]),
                span("f", "d", json!(3), &[("db.system", string("postgresql")), ("server.address", string("10.0.0.5"))]),
                span("g", "d", json!(4), &[("messaging.system", string("kafka"))]),
                span("h", "d", json!(3), &[("server.address", string("api.stripe.com"))]),
            ])),
            service("mailer", json!([span("i", "g", json!(5), &[("messaging.system", string("kafka"))])])),
        ] }))
        .unwrap();
        assert_eq!(
            edges(&logs),
            [
                ("kafka", "mailer", 1),
                ("shop", "api.stripe.com", 1),
                ("shop", "kafka", 1),
                ("shop", "mailer", 1),
                ("shop", "postgresql", 1),
                ("web", "shop", 2),
            ]
        );
    }

    #[test]
    fn other_json_is_rejected() {
        assert!(matches!(parse(&json!({ "a": 1 })), Err(AppError::Invalid(_))));
        assert_eq!(parse(&json!({ "resourceSpans": [] })).unwrap().total, 0);
    }
}
