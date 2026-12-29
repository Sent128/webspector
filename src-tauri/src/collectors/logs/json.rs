//! JSON logs: one object per line, one array, or pretty-printed documents.

use std::fmt;

use serde::de::{Deserializer, IgnoredAny, SeqAccess, Visitor};
use serde_json::{Map, Value};

use super::{Collected, Level, error_event, event, headline, http_message, parse_stack, read_value, text, time};
use crate::collectors::otlp;
use crate::types::{EventKind, LogEvent, LogLevel};

pub enum Layout { Lines, Array, Documents }

pub fn layout(text: &str) -> Layout {
    let start = text.trim_start();
    // `[2024-01-15 10:23:45] ERROR` starts with a bracket too.
    if start.strip_prefix('[').is_some_and(|rest| rest.trim_start().starts_with(['{', '"', ']'])) { return Layout::Array; }
    let first_line = start.lines().next().unwrap_or_default();
    let unfinished = start.starts_with('{') && serde_json::from_str::<IgnoredAny>(first_line).is_err_and(|e| e.is_eof());
    if unfinished { Layout::Documents } else { Layout::Lines }
}

/// Reads elements one at a time, so a large array is never held in memory twice.
pub fn read_array(text: &str, out: &mut Collected) -> serde_json::Result<()> {
    struct Elements<'a>(&'a mut Collected);
    impl<'de> Visitor<'de> for Elements<'_> {
        type Value = ();
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str("an array of log records") }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            while let Some(value) = seq.next_element::<Value>()? { read_value(value, self.0); }
            Ok(())
        }
    }
    serde_json::Deserializer::from_str(text).deserialize_seq(Elements(out))
}

pub fn read_documents(text: &str, out: &mut Collected) -> serde_json::Result<()> {
    for value in serde_json::Deserializer::from_str(text).into_iter::<Value>() { read_value(value?, out); }
    Ok(())
}

pub fn read_object(mut map: Map<String, Value>, out: &mut Collected) {
    if ["resourceSpans", "resourceLogs", "resourceMetrics"].iter().any(|k| map.contains_key(*k)) {
        match otlp::parse(&Value::Object(map)) {
            Ok(logs) => out.merge(logs),
            Err(e) => out.logs.warnings.push(e.into_message()),
        }
        return;
    }
    if let Some(Value::Object(source)) = map.remove("_source") { return read_object(source, out); }
    // Exports wrap the records in an envelope.
    let is_record = ["level", "severity", "message", "msg"].iter().any(|k| map.contains_key(*k));
    for path in ["hits.hits", "events", "logs", "records", "logEvents", "entries"] {
        if !is_record && let Some(Value::Array(items)) = get(&map, path) && items.iter().any(Value::is_object) {
            return items.clone().into_iter().for_each(|v| read_value(v, out));
        }
    }

    out.count();
    let record = Record::new(&map);
    out.recognized |= record.level.is_some() || record.at.is_some() || record.status.is_some() || !record.stack.is_empty();
    if let Some(event) = record.into_event(&map) { out.logs.events.push(event); }
}

/// The fields we understand, under whichever names the logger gave them.
struct Record<'a> {
    level: Option<Level>,
    at: Option<chrono::DateTime<chrono::Utc>>,
    message: &'a str,
    /// What the logged exception says: its stack trace, or only its message.
    stack: String,
    status: Option<u16>,
}

impl<'a> Record<'a> {
    fn new(map: &'a Map<String, Value>) -> Self {
        let status = first(map, &[
            "status", "statusCode", "status_code", "http.status_code", "http.response.status_code", "res.statusCode",
            "res.status", "response.status", "httpRequest.status", "http_status",
        ], |v| number(v).filter(|n| (100.0..600.0).contains(n)).map(|n| n as u16));
        let level = first(map, &[
            "level", "severity", "lvl", "loglevel", "logLevel", "log.level", "levelname", "level_name", "severity_text",
            "severityText", "error_severity", "@level", "s", "status",
        ], level);
        let stack = first(map, &[
            "err.stack", "error.stack", "error.stack_trace", "stack", "stacktrace", "stack_trace", "stackTrace",
            "exception.stacktrace", "exception.stack_trace", "exception.stack", "exc_info", "traceback", "exception",
        ], lines);
        let error = || first(map, &["err.message", "error.message", "exception.message", "error", "err"], lines);
        Self {
            level,
            at: first(map, &["timestamp", "@timestamp", "time", "ts", "t", "datetime", "date", "asctime", "eventTime"], time::from_json),
            message: first(map, &["msg", "message", "@message", "event"], |v| v.as_str().filter(|s| !s.trim().is_empty())).unwrap_or_default(),
            stack: stack.or_else(error).unwrap_or_default(),
            status,
        }
    }

    fn into_event(self, map: &Map<String, Value>) -> Option<LogEvent> {
        let (first_line, rest) = self.message.split_once('\n').unwrap_or((self.message, ""));
        let raw = || {
            let mut raw = Value::Object(map.clone()).to_string();
            super::truncate(&mut raw, super::MAX_RECORD);
            raw
        };
        let level = match self.level {
            Some(Level::Kept(level)) => Some(level),
            None if !self.stack.is_empty() => Some(LogLevel::Error),
            _ => None,
        };

        let mut e = if let Some((ms, query)) = self.slow_query(map) {
            LogEvent { duration_ms: Some(ms), ..event(EventKind::SlowQuery, LogLevel::Warn, query, raw()) }
        } else if let Some(status) = self.status.filter(|s| *s >= 500 && !self.stack.contains('\n')) {
            let message = match request(map) {
                Some((method, target)) => http_message(method, target, status),
                None => format!("HTTP {status} {first_line}").trim_end().to_owned(),
            };
            event(EventKind::HttpServerError, level.unwrap_or(LogLevel::Error).min(LogLevel::Error), message, raw())
        } else {
            let body = format!("{rest}\n{}", self.stack);
            let mut message = headline(first_line, &body);
            // An exception without a stack or a familiar name is still the reason.
            let reason = self.stack.trim();
            if !reason.contains('\n') && !message.contains(reason) {
                message = headline(format!("{message}: {reason}").trim_start_matches(": "), "");
            }
            error_event(level?, message, parse_stack(&body), raw())
        };
        e.timestamp = self.at;
        e.service = first(map, &[
            "service.name", "service", "app", "application", "serviceName", "service_name", "container_name",
            "kubernetes.container_name", "name",
        ], |v| v.as_str().map(str::to_owned));
        if e.duration_ms.is_none() {
            e.duration_ms = first(map, &["duration_ms", "durationMs", "responseTime", "response_time_ms", "elapsed_ms", "latency_ms"], number);
        }
        Some(e)
    }

    fn slow_query(&self, map: &Map<String, Value>) -> Option<(f64, String)> {
        if let Some((ms, sql)) = text::postgres_duration(self.message) { return Some((ms, sql.to_owned())); }
        if !self.message.to_ascii_lowercase().contains("slow") { return None; }
        // MongoDB 4.4 and later log slow operations as JSON.
        if let (Some(ms), Some(Value::Object(command))) = (get(map, "attr.durationMillis").and_then(number), get(map, "attr.command")) {
            let mut command = command.clone();
            command.retain(|k, _| !k.starts_with('$') && k != "lsid");
            let ns = get(map, "attr.ns").and_then(Value::as_str).unwrap_or_default();
            return Some((ms, format!("{ns} {}", Value::Object(command))));
        }
        let query = first(map, &["query", "sql", "statement", "db.statement"], |v| v.as_str().map(str::to_owned))?;
        Some((first(map, &["duration_ms", "durationMs", "duration", "elapsed_ms", "took"], number)?, query))
    }
}

fn request(map: &Map<String, Value>) -> Option<(&str, &str)> {
    let text = |names: &[&str]| first(map, names, Value::as_str);
    let method = text(&["method", "req.method", "request.method", "http.method", "http.request.method", "httpRequest.requestMethod", "request_method"]);
    let target = text(&["path", "url", "req.url", "request.url", "request.path", "http.target", "http.url", "url.path", "request_uri", "uri", "httpRequest.requestUrl"]);
    match (method, target) {
        (Some(method), Some(target)) => Some((method, target)),
        _ => text::request_line(text(&["request"])?),
    }
}

/// Finds `a.b` as a literal key first, since many loggers flatten their fields, then as a path.
fn get<'a>(map: &'a Map<String, Value>, path: &str) -> Option<&'a Value> {
    if let Some(v) = map.get(path) { return Some(v); }
    let (head, rest) = path.split_once('.')?;
    get(map.get(head)?.as_object()?, rest)
}

fn first<'a, T>(map: &'a Map<String, Value>, names: &[&str], read: impl Fn(&'a Value) -> Option<T>) -> Option<T> {
    names.iter().filter_map(|name| get(map, name)).find_map(read)
}

fn number(v: &Value) -> Option<f64> { v.as_f64().or_else(|| v.as_str()?.trim().parse().ok()) }

fn lines(v: &Value) -> Option<String> {
    let text = match v {
        Value::String(s) => s.clone(),
        Value::Array(items) => items.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("\n"),
        _ => return None,
    };
    (!text.trim().is_empty()).then_some(text)
}

fn level(v: &Value) -> Option<Level> {
    let Some(n) = number(v) else {
        return v.as_str().map(|word| match word.trim() {
            // MongoDB writes one letter.
            "F" => Level::Kept(LogLevel::Fatal),
            "E" => Level::Kept(LogLevel::Error),
            "W" => Level::Kept(LogLevel::Warn),
            word => Level::from_word(word).unwrap_or(Level::Quiet),
        });
    };
    Some(match n as u32 {
        // Syslog and GELF count down from 7.
        0..=2 => Level::Kept(LogLevel::Fatal),
        3 => Level::Kept(LogLevel::Error),
        4 => Level::Kept(LogLevel::Warn),
        5..=9 => Level::Quiet,
        // Pino, Bunyan and Python count up in tens.
        10..=39 => Level::Quiet,
        40..=49 => Level::Kept(LogLevel::Warn),
        50..=59 => Level::Kept(LogLevel::Error),
        60..=69 => Level::Kept(LogLevel::Fatal),
        // `status` may hold an HTTP status, which is not a level.
        _ => return None,
    })
}
