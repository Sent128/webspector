//! Groups repeated errors (spec 4.2).

use std::cmp::Reverse;
use std::collections::HashMap;
use std::sync::LazyLock;

use regex::{Captures, Regex};
use sha2::{Digest, Sha256};

use crate::types::{ErrorGroup, EventKind, LogEvent, StackFrame};

const MAX_TITLE: usize = 300;

/// Most frequent first.
pub fn group(events: Vec<LogEvent>) -> Vec<ErrorGroup> {
    let mut groups: HashMap<String, ErrorGroup> = HashMap::new();
    for event in events {
        let fingerprint = fingerprint(&event);
        match groups.get_mut(&fingerprint) {
            Some(group) => add(group, event),
            None => {
                groups.insert(fingerprint.clone(), start(fingerprint, event));
            }
        }
    }
    let mut groups: Vec<_> = groups.into_values().collect();
    groups.sort_by(|a, b| {
        let key = |g: &ErrorGroup| (Reverse(g.count), g.level, Reverse(g.last_seen));
        key(a).cmp(&key(b)).then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
    groups
}

fn start(fingerprint: String, e: LogEvent) -> ErrorGroup {
    let mut title = e.message.lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join(" ");
    if title.len() > MAX_TITLE {
        title.truncate(title.floor_char_boundary(MAX_TITLE));
        title.push('…');
    }
    ErrorGroup {
        fingerprint,
        kind: e.kind,
        level: e.level,
        title,
        service: e.service,
        count: e.occurrences,
        first_seen: e.timestamp,
        last_seen: e.timestamp,
        frames: e.frames,
        sample: e.raw,
        max_duration_ms: e.duration_ms,
    }
}

fn add(group: &mut ErrorGroup, e: LogEvent) {
    group.count = group.count.saturating_add(e.occurrences);
    group.level = group.level.min(e.level);
    group.first_seen = [group.first_seen, e.timestamp].into_iter().flatten().min();
    group.last_seen = group.last_seen.max(e.timestamp);
    group.max_duration_ms = [group.max_duration_ms, e.duration_ms].into_iter().flatten().reduce(f64::max);
}

/// Same failure, same value, on every run: kind, service, message without its variable parts, and
/// the application frame closest to the crash.
fn fingerprint(e: &LogEvent) -> String {
    let message = match e.kind {
        EventKind::SlowQuery => normalize_sql(&e.message),
        // A 502 and a 500 on one path have different causes, so the status is kept.
        EventKind::HttpServerError => match e.message.rsplit_once(" -> ") {
            Some((request, status)) => format!("{} -> {status}", normalize(request)),
            None => e.message.clone(),
        },
        EventKind::Error => normalize(&e.message),
    };
    let site = e.frames.iter().rfind(|f| f.in_app).or(e.frames.last());
    let site = site.map(|StackFrame { file, function, .. }| (normalize(file), function.as_deref().unwrap_or_default()));
    let (file, function) = site.as_ref().map_or(("", ""), |(file, function)| (file.as_str(), *function));

    let mut hash = Sha256::new();
    for part in [&format!("{:?}", e.kind), e.service.as_deref().unwrap_or_default(), &message, file, function] {
        hash.update(part.as_bytes());
        hash.update([0]);
    }
    hex::encode(&hash.finalize()[..8])
}

/// Replaces ids, numbers, quoted text and other parts that differ between two occurrences.
fn normalize(message: &str) -> String {
    static VARIABLE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"\[(?P<redacted>REDACTED_[A-Z_]+):[0-9a-f]{4}\]",
            r"|\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?",
            // The port of a peer tells PostgreSQL from Redis. High ports are picked at random.
            r"|\b\d{1,3}(?:\.\d{1,3}){3}(?P<port>:\d{1,5})?\b",
            r"|(?i:\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){3,7}\b)",
            r"|\?[\w.%~+-]+=[^\s'\x22)]*",
            // An apostrophe inside a word does not open a quote.
            r#"|"[^"\n]*"|\B'[^'\n]*'\B"#,
            r"|\b[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}\b",
            r"|\w*\d\w*",
        ))
        .expect("static regex")
    });
    VARIABLE
        .replace_all(message, |c: &Captures| {
            if let Some(kind) = c.name("redacted") { return format!("<{}>", kind.as_str()); }
            if let Some(port) = c.name("port").filter(|p| p.as_str()[1..].parse::<u32>().is_ok_and(|p| p < 32768)) {
                return format!("#{}", port.as_str());
            }
            if c[0].starts_with('?') { return String::new(); }
            word_shape(&c[0])
        })
        .into_owned()
}

/// `T123` and `T9` differ in a number, so they become `T#`. A generated id becomes `#` whole.
fn word_shape(word: &str) -> String {
    let digits = word.bytes().filter(u8::is_ascii_digit).count();
    let is_word = word.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !is_word || digits == word.len() || (word.len() >= 8 && digits >= 2) || word.starts_with("0x") { return "#".into(); }
    let mut shape = String::new();
    for c in word.chars() {
        if !c.is_ascii_digit() { shape.push(c); } else if !shape.ends_with('#') { shape.push('#'); }
    }
    shape
}

/// The statement without its literals, comments and layout.
fn normalize_sql(sql: &str) -> String {
    static NOISE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)/\*.*?\*/|--[^\n]*|\s+").expect("static regex"));
    static LITERAL: LazyLock<Regex> = LazyLock::new(|| {
        // Double quotes hold identifiers in standard SQL, so only text that cannot be one counts.
        Regex::new(r#"(?s)'(?:[^'\\]|''|\\.)*'|"[^"]*[^\w"$][^"]*"|\[REDACTED_[A-Z_]+:[0-9a-f]{4}\]|\$\d+|\b0x[0-9a-fA-F]+\b|\b\d+(?:\.\d+)?\b"#).expect("static regex")
    });
    static LIST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\? ?(?:, ?\? ?)+").expect("static regex"));
    // Literals go first: `'--'` is a value, not a comment.
    let sql = LITERAL.replace_all(sql, "?");
    let sql = NOISE.replace_all(&sql, " ");
    LIST.replace_all(&sql, "?").trim().trim_end_matches(';').trim_end().to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::LogLevel;

    fn event(message: &str) -> LogEvent {
        LogEvent {
            kind: EventKind::Error, level: LogLevel::Error, timestamp: None, service: None, message: message.into(),
            frames: vec![], raw: message.into(), duration_ms: None, occurrences: 1,
        }
    }

    fn slow(sql: &str, ms: f64) -> LogEvent { LogEvent { kind: EventKind::SlowQuery, duration_ms: Some(ms), ..event(sql) } }

    fn groups_of(messages: &[&str]) -> usize { group(messages.iter().map(|m| event(m)).collect()).len() }

    #[test]
    fn shop_log_collapses_into_a_few_groups() {
        let logs = crate::collectors::logs::parse("shop.log", include_str!("../../tests/fixtures/shop.log")).unwrap();
        let groups = group(logs.events);
        let summary: Vec<_> = groups.iter().map(|g| (g.count, g.level, g.kind)).collect();
        use {EventKind::*, LogLevel::{Error as E, Warn as W}};
        assert_eq!(summary, [(20, E, Error), (20, E, HttpServerError), (6, W, Error), (5, E, HttpServerError), (1, E, Error), (1, W, Error), (1, W, Error)]);
        let crash = &groups.iter().find(|g| g.kind == Error).unwrap();
        assert!(crash.title.contains("'order.customer' as it is null"));
        assert!(crash.first_seen < crash.last_seen);
        assert!(crash.sample.contains("at receiptAddress"));
    }

    #[test]
    fn variable_parts_do_not_split_a_group() {
        for pair in [
            ["order 17 failed", "order 98123 failed"],
            ["user 7f3a9c1e-1111-4222-8333-444455556666 missing", "user 00000000-aaaa-4bbb-8ccc-dddddddddddd missing"],
            ["key 'abc' not found", "key 'x y z' not found"],
            ["peer 10.0.0.5:51234 reset", "peer 192.168.1.77:60001 reset"],
            ["at 2024-01-15T10:23:45Z lost", "at 2025-02-01T00:00:00.123+07:00 lost"],
            ["GET https://api.example/v1/users/42?token=abc failed", "GET https://api.example/v1/users/7 failed"],
            ["charge ch_3MqLiJ2eZvKYlo2C declined", "charge ch_1NqLkK9eZvKYab7D declined"],
            ["ptr 0xc000012345", "ptr 0xdeadbeef"],
            ["mail [REDACTED_EMAIL:ab12] bounced", "mail [REDACTED_EMAIL:99ff] bounced"],
        ] {
            assert_eq!(groups_of(&pair), 1, "{pair:?}");
        }
    }

    #[test]
    fn different_failures_stay_apart() {
        for pair in [
            ["order 17 failed", "order 17 rejected"],
            ["connect ECONNREFUSED 10.0.0.5:5432", "connect ECONNREFUSED 10.0.0.5:6379"],
            ["bad [REDACTED_EMAIL:ab12]", "bad [REDACTED_PHONE:ab12]"],
            ["can't open the user's file", "can't close the user's file"],
            ["POST /api/orders -> 500", "GET /api/orders -> 500"],
        ] {
            assert_eq!(groups_of(&pair), 2, "{pair:?}");
        }
    }

    #[test]
    fn http_errors_group_by_route_and_status() {
        let http = |message: &str| LogEvent { kind: EventKind::HttpServerError, ..event(message) };
        assert_eq!(group(vec![http("GET /api/orders/7 -> 500"), http("GET /api/orders/8 -> 500")]).len(), 1);
        assert_eq!(group(vec![http("GET /api/orders/7 -> 500"), http("GET /api/orders/7 -> 502")]).len(), 2);
    }

    #[test]
    fn the_application_frame_nearest_the_crash_separates_groups() {
        let at = |file: &str, function: &str, line| StackFrame { file: file.into(), line: Some(line), function: Some(function.into()), in_app: !file.contains("node_modules") };
        let library = || at("/app/node_modules/pg/lib/client.js", "query", 9);
        let crash = |function: &str, line| LogEvent { frames: vec![at("/app/main.js", "main", 1), at("/app/a.js", function, line), library()], ..event("boom") };
        assert_eq!(group(vec![crash("load", 10), crash("load", 12)]).len(), 1);
        assert_eq!(group(vec![crash("load", 10), crash("save", 10)]).len(), 2);
        assert_eq!(group(vec![LogEvent { service: Some("a".into()), ..event("x") }, LogEvent { service: Some("b".into()), ..event("x") }]).len(), 2);
    }

    #[test]
    fn slow_queries_ignore_literals_and_layout() {
        let same = group(vec![
            slow("SELECT * FROM orders WHERE id IN (1, 2, 3) AND name = 'O''Brien';", 100.0),
            slow("select *\n  from orders where id in (9) and name = '--x' -- by id", 900.0),
            slow("SELECT * FROM orders WHERE id IN ($1,$2) AND name = $3", 300.0),
        ]);
        assert_eq!(same.len(), 1);
        assert_eq!((same[0].count, same[0].max_duration_ms), (3, Some(900.0)));
        let tables = group(vec![slow("SELECT 1 FROM \"orders\"", 1.0), slow("SELECT 1 FROM \"users\"", 1.0), slow("SELECT 1 FROM orders2", 1.0)]);
        assert_eq!(tables.len(), 3);
    }

    #[test]
    fn counts_and_times_are_merged_and_sorted() {
        let seen = |message: &str, occurrences, day: u32, level| LogEvent {
            occurrences, level, timestamp: Some(format!("2024-01-{day:02}T00:00:00Z").parse().unwrap()), ..event(message)
        };
        let groups = group(vec![
            seen("old warn", 3, 1, LogLevel::Warn),
            seen("new warn", 3, 9, LogLevel::Warn),
            seen("rare", 1, 9, LogLevel::Error),
            seen("sentry issue 5", 40, 5, LogLevel::Error),
            seen("sentry issue 6", 2, 2, LogLevel::Fatal),
            seen("error", 3, 1, LogLevel::Error),
        ]);
        let order: Vec<_> = groups.iter().map(|g| (g.title.as_str(), g.count)).collect();
        assert_eq!(order, [("sentry issue 5", 42), ("error", 3), ("new warn", 3), ("old warn", 3), ("rare", 1)]);
        let issue = &groups[0];
        assert_eq!(issue.level, LogLevel::Fatal);
        assert_eq!(issue.first_seen, Some("2024-01-02T00:00:00Z".parse().unwrap()));
        assert_eq!(issue.last_seen, Some("2024-01-05T00:00:00Z".parse().unwrap()));
    }

    #[test]
    fn fingerprints_are_the_same_in_every_run() {
        // A changed value here orphans the fingerprints that saved history refers to.
        let groups = group(vec![event("order 17 failed")]);
        assert_eq!(groups[0].fingerprint, "a6ed335a1797633e");
    }
}
