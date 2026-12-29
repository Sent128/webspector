//! Line-oriented logs: application text, access logs, server error logs and slow query logs.

use std::borrow::Cow;

use chrono::{DateTime, Utc};
use serde_json::{Map, Value};

use super::{Collected, Level, MAX_RECORD, error_event, event, headline, http_message, json, parse_stack, stack, time, truncate};
use crate::types::{EventKind, LogEvent, LogLevel};

/// Reads one stream of lines and joins the lines of a record.
pub struct Reader { service: Option<String>, open: Option<Open>, mysql: Option<MySql> }

/// A record that later lines may still extend.
struct Open {
    kind: Kind,
    at: Option<DateTime<Utc>>,
    service: Option<String>,
    message: String,
    raw: String,
    /// Records of a file with timestamps run until the next timestamp.
    timestamped: bool,
    /// Exception lines seen, not counting one in the text of a timestamped record.
    exceptions: u32,
    has_frames: bool,
    /// The next line at the left margin still belongs here.
    expects_more: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Kind { Quiet, Error(LogLevel), SlowQuery }

/// One entry of a MySQL or MariaDB slow query log.
#[derive(Default)]
struct MySql { at: Option<DateTime<Utc>>, ms: Option<f64>, sql: String }

impl Reader {
    pub fn new(service: &str) -> Self {
        Self { service: Some(service.to_owned()).filter(|s| !s.is_empty()), open: None, mysql: None }
    }

    pub fn line(&mut self, line: &str, number: usize, out: &mut Collected) {
        let line = strip_colors(line);
        let line = line.trim_end();
        if line.starts_with("{\"") || line.starts_with("{ \"") {
            match serde_json::from_str::<Map<String, Value>>(line) {
                Ok(map) => return self.object(map, out),
                Err(_) if self.open.is_none() => {
                    out.malformed.get_or_insert((0, number)).0 += 1;
                    return;
                }
                Err(_) => {}
            }
        }
        // Kubernetes nodes store `<time> stderr F <line>`.
        if let Some((at, n)) = time::leading(line)
            && let Some(rest) = line[n..].strip_prefix(" stdout ").or_else(|| line[n..].strip_prefix(" stderr "))
            && let Some((_, inner)) = rest.split_once(' ')
        {
            return self.text(inner, Some(at), out);
        }
        self.text(line, None, out);
    }

    fn object(&mut self, map: Map<String, Value>, out: &mut Collected) {
        // Docker's json-file driver wraps each output line in an object.
        if let (Some(Value::String(line)), true) = (map.get("log"), map.contains_key("stream")) {
            return self.text(line.trim_end(), map.get("time").and_then(time::from_json), out);
        }
        self.close(out);
        let before = out.logs.events.len();
        json::read_object(map, out);
        for e in &mut out.logs.events[before..] {
            if e.service.is_none() { e.service.clone_from(&self.service); }
        }
    }

    fn text(&mut self, line: &str, at: Option<DateTime<Utc>>, out: &mut Collected) {
        if line.trim().is_empty() {
            if let Some(open) = &mut self.open { open.extend(line); }
            return;
        }
        if self.mysql.is_some() || ["# Time: ", "# User@Host: ", "# Query_time: "].iter().any(|p| line.starts_with(p)) {
            return self.mysql_line(line, out);
        }
        if let Some(open) = &mut self.open
            && (line.starts_with([' ', '\t']) || (open.expects_more && time::leading(line).is_none()))
        {
            return open.extend(line);
        }
        if stack::is_exception(line) { return self.exception(line, at, out); }
        if let Some(a) = access_line(line) {
            self.close(out);
            out.count();
            out.recognized = true;
            if a.status >= 500 { self.push(server_error(a.method, a.target, a.status, line), Some(a.at), out); }
            return;
        }

        let h = Header::read(line);
        let known = h.has_time || h.level.is_some();
        let at = h.at.or(at);
        if h.has_time {
            // `docker logs -t` puts a timestamp in front of every line of a stack trace.
            let inner = h.after_time.strip_prefix(']').unwrap_or(h.after_time);
            let inner = inner.strip_prefix(' ').unwrap_or(inner);
            if stack::is_exception(inner) {
                // `PHP Fatal error:` has a level of its own, so it does not explain the record before.
                if h.level.is_some() { self.close(out); }
                return self.exception(inner, at, out);
            }
            if h.level.is_none()
                && let Some(open) = self.open.as_mut().filter(|o| o.kind != Kind::Quiet)
                && (inner.starts_with([' ', '\t']) || stack::is_stack_line(inner))
            {
                return open.extend(inner);
            }
        }
        if !known {
            if let Some(map) = logfmt(line) { return self.object(map, out); }
            if let Some(open) = &mut self.open
                && (open.timestamped || (open.kind != Kind::Quiet && stack::is_stack_line(line)))
            {
                return open.extend(line);
            }
        }
        if is_postgres_detail(h.after_time) && let Some(open) = &mut self.open { return open.extend(line); }

        if let Some((method, target, status)) = request_status(h.message) && status >= 500 {
            self.close(out);
            out.count();
            out.recognized = true;
            return self.push(server_error(method, target, status, line), at, out);
        }
        let kind = match h.level {
            _ if postgres_duration(h.message).is_some() => Kind::SlowQuery,
            Some(Level::Kept(level)) => Kind::Error(level),
            _ => Kind::Quiet,
        };
        let mut open = Open::new(kind, at, line);
        open.timestamped = h.has_time;
        if let Kind::Error(_) = kind {
            let (service, message) = describe(h.message);
            open.service = service.map(str::to_owned);
            open.message = message;
        }
        if open.kind != Kind::Quiet && open.service.is_none() { open.service = syslog_ident(h.after_time); }
        out.recognized |= known;
        self.start(open, out);
    }

    /// An exception either explains the open record or is a crash of its own.
    fn exception(&mut self, line: &str, at: Option<DateTime<Utc>>, out: &mut Collected) {
        if let Some(open) = &mut self.open
            && matches!(open.kind, Kind::Error(_))
            && (open.expects_more || (!open.has_frames && open.exceptions == 0))
        {
            return open.extend(line);
        }
        let crash = ["panic: ", "fatal error: ", "PHP Fatal", "Fatal error", "Unhandled exception", "Exception in thread", "thread '"];
        let level = if crash.iter().any(|p| line.starts_with(p)) { LogLevel::Fatal } else { LogLevel::Error };
        let mut open = Open::new(Kind::Error(level), at, line);
        open.message = line.to_owned();
        open.exceptions = 1;
        open.expects_more = stack::expects_more(line);
        out.recognized = true;
        self.start(open, out);
    }

    fn start(&mut self, open: Open, out: &mut Collected) {
        self.close(out);
        out.count();
        self.open = Some(open);
    }

    fn close(&mut self, out: &mut Collected) {
        let Some(open) = self.open.take() else { return };
        let (service, at) = (open.service.clone(), open.at);
        if let Some(e) = open.into_event() { self.push(LogEvent { service, ..e }, at, out); }
    }

    fn push(&self, mut e: LogEvent, at: Option<DateTime<Utc>>, out: &mut Collected) {
        e.timestamp = at;
        if e.service.is_none() { e.service.clone_from(&self.service); }
        out.logs.events.push(e);
    }

    pub fn finish(mut self, out: &mut Collected) {
        self.close(out);
        self.close_mysql(out);
    }

    fn mysql_line(&mut self, line: &str, out: &mut Collected) {
        // Other programs may write to the same stream after the statement ended.
        if self.mysql.as_ref().is_some_and(|m| m.sql.trim_end().ends_with(';')) && !line.starts_with('#') {
            let h = Header::read(line);
            if h.has_time || h.level.is_some() || stack::is_exception(line) {
                self.close_mysql(out);
                return self.text(line, None, out);
            }
        }
        self.close(out);
        out.recognized = true;
        let entry = self.mysql.get_or_insert_default();
        let starts_entry = line.starts_with("# Time: ") || line.starts_with("# User@Host: ");
        if starts_entry && entry.ms.is_some() {
            // Entries within the same second share one `# Time` line.
            let at = entry.at;
            self.close_mysql(out);
            self.mysql = Some(MySql { at, ..MySql::default() });
        }
        let entry = self.mysql.get_or_insert_default();
        if let Some(t) = line.strip_prefix("# Time: ") {
            entry.at = time::leading(t.trim()).map(|(t, _)| t);
        } else if let Some(rest) = line.strip_prefix("# Query_time: ") {
            entry.ms = rest.split_whitespace().next().and_then(|s| s.parse::<f64>().ok()).map(|s| s * 1000.0);
        } else if let Some(t) = line.strip_prefix("SET timestamp=") {
            entry.at = t.trim_end_matches(';').parse().ok().and_then(time::epoch).or(entry.at);
        } else if !line.starts_with('#') && !line.starts_with("use ") && !is_mysql_banner(line) && entry.sql.len() < MAX_RECORD {
            if !entry.sql.is_empty() { entry.sql.push('\n'); }
            entry.sql.push_str(line);
        }
    }

    fn close_mysql(&mut self, out: &mut Collected) {
        let Some(MySql { at, ms: Some(ms), sql }) = self.mysql.take() else { return };
        out.count();
        if sql.is_empty() { return; }
        let raw = format!("# Query_time: {}\n{sql}", ms / 1000.0);
        let e = event(EventKind::SlowQuery, LogLevel::Warn, sql, raw);
        self.push(LogEvent { duration_ms: Some(ms), ..e }, at, out);
    }
}

impl Open {
    fn new(kind: Kind, at: Option<DateTime<Utc>>, line: &str) -> Self {
        let mut raw = if kind == Kind::Quiet { String::new() } else { line.to_owned() };
        truncate(&mut raw, MAX_RECORD);
        Self { kind, at, service: None, message: String::new(), raw, timestamped: at.is_some(), exceptions: 0, has_frames: false, expects_more: false }
    }

    fn extend(&mut self, line: &str) {
        if self.kind == Kind::Quiet || self.raw.len() + line.len() > MAX_RECORD { return; }
        self.raw.push('\n');
        self.raw.push_str(line);
        self.has_frames |= stack::is_frame(line);
        if !line.is_empty() && !line.starts_with([' ', '\t']) {
            self.exceptions += u32::from(stack::is_exception(line));
            self.expects_more = stack::expects_more(line);
        }
    }

    fn into_event(self) -> Option<LogEvent> {
        match self.kind {
            Kind::Quiet => None,
            Kind::Error(level) => {
                let body = self.raw.split_once('\n').map_or("", |(_, body)| body);
                Some(error_event(level, headline(&self.message, body), parse_stack(&self.raw), self.raw))
            }
            Kind::SlowQuery => {
                let (ms, sql) = postgres_duration(&self.raw)?;
                let e = event(EventKind::SlowQuery, LogLevel::Warn, sql.to_owned(), String::new());
                Some(LogEvent { duration_ms: Some(ms), raw: self.raw, ..e })
            }
        }
    }
}

fn server_error(method: &str, target: &str, status: u16, line: &str) -> LogEvent {
    let mut raw = line.to_owned();
    truncate(&mut raw, MAX_RECORD);
    event(EventKind::HttpServerError, LogLevel::Error, http_message(method, target, status), raw)
}

/// What the start of a line says about the record.
struct Header<'a> {
    at: Option<DateTime<Utc>>,
    /// Also true for a time of day without a date, which gives no `at`.
    has_time: bool,
    level: Option<Level>,
    after_time: &'a str,
    message: &'a str,
}

impl<'a> Header<'a> {
    fn read(line: &'a str) -> Self {
        const EDGES: &[char] = &['[', ']', '(', ')', '<', '>', ' ', '\t', ':', '|', '-', ','];
        let mut h = Self { at: None, has_time: false, level: None, after_time: line, message: line };
        if let Some(level) = glog_level(line) {
            h.level = Some(level);
            h.message = line.split_once("] ").map_or(line, |(_, m)| m);
            return h;
        }
        if let Some((at, warns, message)) = redis_line(line) {
            let level = if warns { Level::Kept(LogLevel::Warn) } else { Level::Quiet };
            return Self { at: Some(at), has_time: true, level: Some(level), after_time: message, message };
        }
        // Ruby's logger repeats the level as a letter: `E, [2024-01-15T10:23:45 #42] ERROR -- : boom`.
        let mut rest = line.strip_prefix(['D', 'I', 'W', 'E', 'F']).filter(|r| r.starts_with(", [")).unwrap_or(line);
        for _ in 0..4 {
            let inner = rest.trim_start_matches(EDGES);
            if let Some((at, n)) = time::leading(inner) {
                (h.at, h.has_time) = (Some(at), true);
                rest = &inner[n..];
                h.after_time = rest;
            } else if !h.has_time && let Some(n) = time::time_of_day(inner) {
                h.has_time = true;
                rest = &inner[n..];
                h.after_time = rest;
            } else if h.level.is_none() && let Some((level, n)) = leading_level(inner) {
                h.level = Some(level);
                rest = &inner[n..];
            } else {
                break;
            }
        }
        if (h.has_time || line.starts_with('[')) && h.level.is_none() && let Some((level, end)) = find_level(rest) {
            h.level = Some(level);
            rest = &rest[end..];
        }
        h.message = rest.trim_start_matches([']', ')', '>', ' ', '\t', ':', '|', '-', ',']);
        h
    }
}

/// `E0115 10:23:45.123456    42 server.go:17] message`.
fn glog_level(line: &str) -> Option<Level> {
    let b = line.as_bytes();
    if b.len() < 22 || !b[1..5].iter().all(u8::is_ascii_digit) || b[5] != b' ' || b[8] != b':' || b[11] != b':' { return None; }
    match b[0] {
        b'I' => Some(Level::Quiet),
        b'W' => Some(Level::Kept(LogLevel::Warn)),
        b'E' => Some(Level::Kept(LogLevel::Error)),
        b'F' => Some(Level::Kept(LogLevel::Fatal)),
        _ => None,
    }
}

/// `1:M 15 Jan 2024 10:23:45.123 # message`, where `#` marks a warning.
fn redis_line(line: &str) -> Option<(DateTime<Utc>, bool, &str)> {
    let (process, rest) = line.split_once(' ')?;
    let (pid, role) = process.split_once(':')?;
    if role.len() != 1 || pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) { return None; }
    let (at, n) = time::leading(rest)?;
    let (mark, message) = rest[n..].trim_start().split_once(' ')?;
    Some((at, mark == "#", message))
}

/// A level at the start of a line. Lowercase needs punctuation, because prose starts with words too.
fn leading_level(text: &str) -> Option<(Level, usize)> {
    let end = text.find(|c: char| !c.is_ascii_alphabetic()).unwrap_or(text.len());
    let word = &text[..end];
    let level = Level::from_word(word)?;
    let next = text[end..].chars().next();
    let upper = word.bytes().all(|b| b.is_ascii_uppercase());
    let marked = matches!(next, Some(':' | ']' | '|' | '>' | '/'));
    (marked || (upper && matches!(next, None | Some(' ' | '\t' | ',' | ')')))).then_some((level, end))
}

/// A level behind a thread, logger or host name.
fn find_level(text: &str) -> Option<(Level, usize)> {
    let b = text.as_bytes();
    let is_word = |c: &u8| c.is_ascii_alphanumeric() || *c == b'_';
    let mut at = 0;
    while at < b.len().min(200) {
        let len = b[at..].iter().take_while(|c| is_word(c)).count();
        if len == 0 { at += 1; continue; }
        let end = at + len;
        if text.is_char_boundary(at) && text.is_char_boundary(end) && let Some(level) = Level::from_word(&text[at..end]) {
            let before = at.checked_sub(1).map(|i| b[i]);
            let after = b.get(end);
            let enclosed = matches!(before, Some(b'[' | b'<' | b'(' | b':' | b'=' | b'.')) && matches!(after, None | Some(b']' | b'>' | b')' | b' ' | b':'));
            if b[at..end].iter().all(u8::is_ascii_uppercase) || after == Some(&b':') || enclosed { return Some((level, end)); }
        }
        at = end;
    }
    None
}

/// Drops process ids and thread names from the message, and finds the service when the format has it.
fn describe(message: &str) -> (Option<&str>, String) {
    if let Some(detail) = nginx_error(message) { return (Some("nginx"), detail); }
    let mut m = message;
    // Apache: `[pid 42:tid 7] [client 10.0.0.1:55] AH00128: ...`.
    while ["[pid ", "[client ", "[remote "].iter().any(|p| m.starts_with(p)) && let Some((_, rest)) = m.split_once("] ") { m = rest; }
    // Spring Boot: `42 --- [nio-8080-exec-1] c.a.OrderController   : ...`.
    if let Some((pid, rest)) = m.split_once(" --- [") && pid.bytes().all(|b| b.is_ascii_digit()) && let Some((_, rest)) = rest.split_once("] ") {
        let (logger, text) = rest.split_once(" : ").unwrap_or(("", rest));
        return (None, format!("{} : {text}", logger.trim()).trim_start_matches(" : ").to_owned());
    }
    (None, m.trim().to_owned())
}

/// `42#7: *99 connect() failed (111: Connection refused) while connecting to upstream, client: ...`.
fn nginx_error(message: &str) -> Option<String> {
    let (worker, rest) = message.split_once(": ")?;
    let (pid, tid) = worker.split_once('#')?;
    if !pid.bytes().chain(tid.bytes()).all(|b| b.is_ascii_digit()) { return None; }
    let rest = rest.strip_prefix('*').and_then(|r| r.split_once(' ')).map_or(rest, |(_, r)| r);
    let (what, fields) = rest.split_once(", client: ").unwrap_or((rest, ""));
    let field = |name: &str| fields.split_once(name).and_then(|(_, v)| v.split('"').next());
    let mut detail = what.to_owned();
    if let Some((method, target)) = field("request: \"").and_then(request_line) {
        detail += &format!(", request {method} {}", target.split('?').next().unwrap_or(target));
    }
    if let Some(upstream) = field("upstream: \"") { detail += &format!(", upstream {}", upstream.split('?').next().unwrap_or(upstream)); }
    Some(detail)
}

struct Access<'a> { at: DateTime<Utc>, method: &'a str, target: &'a str, status: u16 }

/// Common and combined log format, with or without a virtual host in front.
fn access_line(line: &str) -> Option<Access<'_>> {
    let close = line.find("] \"")?;
    let (at, _) = time::leading(&line[line[..close].rfind('[')? + 1..])?;
    let request = &line[close + 3..];
    // The request may hold escaped quotes, so look for the quote in front of the status.
    let (request, status) = request.match_indices("\" ").find_map(|(i, _)| {
        let digits = request.get(i + 2..i + 5)?;
        Some((&request[..i], digits.parse().ok()?))
    })?;
    let (method, target) = request_line(request).unwrap_or(("-", "-"));
    Some(Access { at, method, target, status })
}

/// `GET /path HTTP/1.1` without the protocol.
pub fn request_line(request: &str) -> Option<(&str, &str)> {
    let mut words = request.split_whitespace();
    let method = words.next().filter(|m| is_method(m))?;
    Some((method, words.next()?))
}

fn is_method(word: &str) -> bool {
    matches!(word, "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS")
}

/// `GET /api/orders 500 12 ms - 100`, the format of small HTTP loggers such as morgan.
fn request_status(message: &str) -> Option<(&str, &str, u16)> {
    let mut words = message.split_whitespace();
    let method = words.next().filter(|m| is_method(m))?;
    let target = words.next().filter(|t| t.starts_with('/'))?;
    let status = words.find(|w| !w.starts_with("HTTP/") && *w != "-" && *w != "->")?;
    Some((method, target, status.parse().ok().filter(|s| (100..600).contains(s))?))
}

/// The duration and SQL of `duration: 5123.4 ms  statement: SELECT ...` or `execute <name>: SELECT ...`.
pub fn postgres_duration(message: &str) -> Option<(f64, &str)> {
    let (_, rest) = message.split_once("duration: ")?;
    let (ms, rest) = rest.split_once(" ms")?;
    let (step, sql) = rest.trim_start().split_once(": ")?;
    let known = step == "statement" || ["execute ", "parse ", "bind "].iter().any(|s| step.starts_with(s));
    Some((ms.trim().parse().ok().filter(|_| known)?, sql.trim()))
}

/// PostgreSQL continues an error on lines with their own timestamp.
fn is_postgres_detail(after_time: &str) -> bool {
    ["DETAIL:  ", "HINT:  ", "STATEMENT:  ", "CONTEXT:  ", "QUERY:  "].iter().any(|w| after_time.contains(w))
}

fn is_mysql_banner(line: &str) -> bool {
    line.starts_with("Tcp port:") || line.contains(", Version: ") || (line.starts_with("Time ") && line.contains("Id Command"))
}

/// The program of a syslog or journal line: `web-01 shop-api[42]: message`.
fn syslog_ident(after_time: &str) -> Option<String> {
    let mut words = after_time.split_whitespace();
    words.next()?;
    let (name, pid) = words.next()?.strip_suffix("]:")?.split_once('[')?;
    pid.bytes().all(|b| b.is_ascii_digit()).then(|| name.to_owned())
}

/// `time=... level=error msg="..."`, as logrus and slog write it.
fn logfmt(line: &str) -> Option<Map<String, Value>> {
    if !["level=", "lvl=", "severity="].iter().any(|k| line.contains(k)) || !line.split(' ').next()?.contains('=') { return None; }
    let mut map = Map::new();
    let mut rest = line;
    while let Some((key, tail)) = rest.trim_start().split_once('=') {
        let (value, after) = if let Some(quoted) = tail.strip_prefix('"') {
            let mut escaped = false;
            let end = quoted.find(|c| {
                let closes = c == '"' && !escaped;
                escaped = c == '\\' && !escaped;
                closes
            }).unwrap_or(quoted.len());
            let text = serde_json::from_str(&format!("\"{}\"", &quoted[..end])).unwrap_or_else(|_| quoted[..end].to_owned());
            (text, quoted.get(end + 1..).unwrap_or_default())
        } else {
            let end = tail.find(' ').unwrap_or(tail.len());
            (tail[..end].to_owned(), &tail[end..])
        };
        let key = key.rsplit(' ').next().unwrap_or(key);
        map.insert(key.to_owned(), Value::String(value));
        rest = after;
    }
    Some(map)
}

/// Terminal colors, which survive in logs captured from a console.
fn strip_colors(line: &str) -> Cow<'_, str> {
    if !line.contains('\x1b') { return Cow::Borrowed(line); }
    let mut parts = line.split("\x1b[");
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts { out.push_str(part.find(|c: char| c.is_ascii_alphabetic()).map_or("", |i| &part[i + 1..])); }
    Cow::Owned(out)
}

/// True when the file starts like `docker compose logs`: every line is `service-1  | text`.
pub fn has_compose_prefix(text: &str) -> bool {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty()).take(20).peekable();
    lines.peek().is_some() && lines.all(|l| !split_compose_prefix(l).0.is_empty())
}

pub fn split_compose_prefix(line: &str) -> (&str, &str) {
    let Some((name, rest)) = line.split_once(" | ").or_else(|| line.strip_suffix(" |").map(|n| (n, ""))) else { return ("", line) };
    let name = name.trim_end();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) { return ("", line); }
    // Compose numbers the containers of a service.
    let service = name.trim_end_matches(|c: char| c.is_ascii_digit()).strip_suffix(['-', '_']).filter(|s| !s.is_empty());
    (service.unwrap_or(name), rest)
}
