//! Local log files: plain text, JSON lines, JSON arrays, OTLP JSON, access logs, slow query logs.
//!
//! The format is decided per line, because one file often mixes them: access lines between
//! application logs, or a crash printed without a timestamp in the middle of JSON.

mod json;
mod stack;
mod text;
mod time;

use std::collections::BTreeMap;

use serde_json::Value;

use crate::error::{AppError, Result};
use crate::types::{EventKind, LogEvent, LogLevel, RawLogs, StackFrame};

pub use stack::parse_stack;

/// Long enough for a deep stack trace, short enough that one bad record cannot fill memory.
const MAX_RECORD: usize = 64 * 1024;
const MAX_MESSAGE: usize = 1000;
const MAX_FRAMES: usize = 100;

pub fn parse(file_name: &str, text: &str) -> Result<RawLogs> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.trim().is_empty() { return Err(AppError::Invalid(tr!("{file}: the file is empty", file = file_name))); }
    if text.contains('\0') {
        return Err(AppError::Invalid(tr!("{file}: this is a binary or UTF-16 file. Only UTF-8 text is supported", file = file_name)));
    }

    let mut out = Collected::default();
    let json_error = match json::layout(text) {
        json::Layout::Lines => {
            read_lines(text, &mut out);
            None
        }
        json::Layout::Array => json::read_array(text, &mut out).err(),
        json::Layout::Documents => json::read_documents(text, &mut out).err(),
    };

    if !out.recognized {
        return Err(AppError::Invalid(match (json_error, out.malformed) {
            (Some(e), _) => tr!("{file}: invalid JSON: {error}", file = file_name, error = e),
            (None, Some((_, line))) => tr!("{file}: JSON could not be read from line {line}", file = file_name, line),
            _ => tr!("{file}: no known log format found (JSON, OTLP, nginx/apache access logs, MySQL/PostgreSQL slow query logs, and text with timestamps or levels such as ERROR are supported)", file = file_name),
        }));
    }
    if let Some(e) = json_error {
        out.logs.warnings.push(tr!("{file}: the JSON is incomplete. {count} entries were read before the error: {error}", file = file_name, count = out.logs.total, error = e));
    }
    if let Some((count, line)) = out.malformed {
        out.logs.warnings.push(tr!("{file}: skipped {count} lines of incomplete JSON, starting at line {line}", file = file_name, count, line));
    }
    Ok(out.logs)
}

/// Everything read so far.
#[derive(Default)]
struct Collected {
    logs: RawLogs,
    /// At least one record had a format we know. Without it the file is not a log.
    recognized: bool,
    /// How many JSON lines were broken, and the number of the first one.
    malformed: Option<(u32, usize)>,
}

impl Collected {
    fn count(&mut self) { self.logs.total = self.logs.total.saturating_add(1); }

    fn merge(&mut self, other: RawLogs) {
        self.recognized = true;
        self.logs.total = self.logs.total.saturating_add(other.total);
        self.logs.events.extend(other.events);
        self.logs.dependencies.extend(other.dependencies);
        self.logs.metrics.extend(other.metrics);
        self.logs.warnings.extend(other.warnings);
    }
}

fn read_lines(text: &str, out: &mut Collected) {
    // `docker compose logs` interleaves services, so each one gets its own reader.
    let mut readers: BTreeMap<&str, text::Reader> = BTreeMap::new();
    let compose = text::has_compose_prefix(text);
    let mut number = 0;
    for line in text.lines() {
        number += 1;
        let (service, line) = if compose { text::split_compose_prefix(line) } else { ("", line) };
        readers.entry(service).or_insert_with(|| text::Reader::new(service)).line(line, number, out);
    }
    for reader in readers.into_values() { reader.finish(out); }
}

/// Severity of any record, including the ones that are dropped.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Level { Quiet, Kept(LogLevel) }

impl Level {
    fn from_word(word: &str) -> Option<Self> {
        const WORDS: &[(Level, &[&str])] = &[
            (Level::Quiet, &["info", "debug", "trace", "notice", "log", "information", "informational", "verbose", "dbug", "trce", "inf", "dbg"]),
            (Level::Kept(LogLevel::Warn), &["warn", "warning", "wrn"]),
            (Level::Kept(LogLevel::Error), &["error", "err", "severe", "fail"]),
            (Level::Kept(LogLevel::Fatal), &["fatal", "critical", "crit", "emerg", "emergency", "alert", "panic", "ftl"]),
        ];
        if word.len() > 13 { return None; }
        WORDS.iter().find(|(_, words)| words.iter().any(|w| w.eq_ignore_ascii_case(word))).map(|(level, _)| *level)
    }
}

/// `GET /api/orders/7 -> 502`. The query string is dropped because it often holds user data.
fn http_message(method: &str, target: &str, status: u16) -> String {
    let path = target.split(['?', '#']).next().unwrap_or(target);
    format!("{method} {path} -> {status}")
}

/// One line that names the failure: the log message, the exception under it and the root cause.
fn headline(message: &str, body: &str) -> String {
    let mut exception = "";
    let mut cause = "";
    let mut expected = stack::expects_more(message);
    for line in body.lines().filter(|l| !l.trim().is_empty()) {
        let at_margin = !line.starts_with([' ', '\t']);
        let line = line.trim();
        if let Some(c) = line.strip_prefix("Caused by: ").or_else(|| line.strip_prefix("[cause]: ")) {
            cause = c;
        } else if exception.is_empty() && at_margin && !stack::expects_more(line) && (expected || stack::is_exception(line)) {
            exception = line;
        }
        expected = (expected && !at_margin) || stack::expects_more(line);
    }

    let message = message.trim();
    let mut title = match (message, exception) {
        (m, "") => m.to_owned(),
        // The site is in the frames already, so a Rust panic is named by its message.
        (m, e) if m.is_empty() || stack::expects_more(m) || e.contains(m) => e.to_owned(),
        (m, e) if m.contains(e) => m.to_owned(),
        (m, e) => format!("{m}: {e}"),
    };
    if !cause.is_empty() && !title.contains(cause) { title = format!("{title} (caused by {cause})"); }
    truncate(&mut title, MAX_MESSAGE);
    title
}

/// A record at WARN or above. One without any message is named by its own text.
fn error_event(level: LogLevel, mut message: String, mut frames: Vec<StackFrame>, raw: String) -> LogEvent {
    if message.is_empty() {
        message = raw.lines().next().unwrap_or_default().to_owned();
        truncate(&mut message, MAX_MESSAGE);
    }
    // Keep the crash end. The outer calls of an endless recursion add nothing.
    frames.drain(..frames.len().saturating_sub(MAX_FRAMES));
    LogEvent { frames, ..event(EventKind::Error, level, message, raw) }
}

fn event(kind: EventKind, level: LogLevel, message: String, raw: String) -> LogEvent {
    LogEvent { kind, level, timestamp: None, service: None, message, frames: Vec::new(), raw, duration_ms: None, occurrences: 1 }
}

fn truncate(text: &mut String, max: usize) {
    if text.len() > max {
        text.truncate(text.floor_char_boundary(max));
        text.push('…');
    }
}

/// Handles one parsed JSON value wherever it came from.
fn read_value(value: Value, out: &mut Collected) {
    match value {
        Value::Object(map) => json::read_object(map, out),
        Value::String(line) => {
            let mut reader = text::Reader::new("");
            line.lines().for_each(|l| reader.line(l, 1, out));
            reader.finish(out);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests;
