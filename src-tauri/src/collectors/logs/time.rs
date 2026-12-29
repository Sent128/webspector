//! Timestamps as log files write them. One without a zone is taken as UTC.

use chrono::{DateTime, Datelike, NaiveDate, Utc};

/// Reads a timestamp at the start of `text` and tells how many bytes it took.
pub fn leading(text: &str) -> Option<(DateTime<Utc>, usize)> {
    let b = text.as_bytes();
    match b.first()? {
        b'0'..=b'9' => iso(b).or_else(|| day_first(b)),
        b'A'..=b'Z' => syslog(b).or_else(|| ctime(b)),
        _ => None,
    }
}

/// Length of a time of day without a date, as Logback prints it by default: `10:23:45.123`.
pub fn time_of_day(text: &str) -> Option<usize> { clock(text.as_bytes(), 0, NaiveDate::default()).map(|(_, end)| end) }

/// A JSON timestamp: a string in any known format, or an epoch in s, ms, us or ns.
pub fn from_json(value: &serde_json::Value) -> Option<DateTime<Utc>> {
    if let Some(date) = value.get("$date") { return from_json(date); }
    match value {
        serde_json::Value::String(s) => leading(s.trim()).map(|(t, _)| t).or_else(|| epoch(s.trim().parse().ok()?)),
        serde_json::Value::Number(n) => epoch(n.as_f64()?),
        _ => None,
    }
}

pub fn epoch(n: f64) -> Option<DateTime<Utc>> {
    let micros = match n {
        n if n < 1e8 => return None,
        n if n < 1e11 => n * 1e6,
        n if n < 1e14 => n * 1e3,
        n if n < 1e17 => n,
        _ => n / 1e3,
    };
    DateTime::from_timestamp_micros(micros as i64)
}

fn num(b: &[u8], at: usize, len: usize) -> Option<u32> {
    b.get(at..at + len)?.iter().try_fold(0, |n, c| c.is_ascii_digit().then(|| n * 10 + u32::from(c - b'0')))
}

fn month(b: &[u8], at: usize) -> Option<u32> {
    const NAMES: [&[u8]; 12] = [b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec"];
    let name = b.get(at..at + 3)?;
    NAMES.iter().position(|m| *m == name).map(|i| i as u32 + 1)
}

/// `HH:MM:SS`, a fraction and a zone, starting at `at`. Returns the instant and the end offset.
fn clock(b: &[u8], at: usize, date: NaiveDate) -> Option<(DateTime<Utc>, usize)> {
    if b.get(at + 2) != Some(&b':') || b.get(at + 5) != Some(&b':') { return None; }
    let mut end = at + 8;
    let mut nanos = 0;
    if matches!(b.get(end), Some(b'.' | b',')) && b.get(end + 1).is_some_and(u8::is_ascii_digit) {
        let digits = b[end + 1..].iter().take_while(|c| c.is_ascii_digit()).count();
        nanos = num(b, end + 1, digits.min(9))? * 10u32.pow(9 - digits.min(9) as u32);
        end += 1 + digits;
    }
    let time = date.and_hms_nano_opt(num(b, at, 2)?, num(b, at + 3, 2)?, num(b, at + 6, 2)?.min(59), nanos)?;
    let (offset, zone_len) = zone(&b[end..]);
    Some((time.and_utc() - chrono::TimeDelta::minutes(offset), end + zone_len))
}

/// Offset from UTC in minutes, and the length of the zone text.
fn zone(b: &[u8]) -> (i64, usize) {
    let space = usize::from(b.first() == Some(&b' '));
    let z = &b[space..];
    if z.starts_with(b"UTC") || z.starts_with(b"GMT") { return (0, space + 3); }
    if z.first() == Some(&b'Z') { return (0, space + 1); }
    let sign = match z.first() { Some(b'+') => 1, Some(b'-') => -1, _ => return (0, 0) };
    let Some(hours) = num(z, 1, 2) else { return (0, 0) };
    let (minutes, len) = match (z.get(3), num(z, 4, 2), num(z, 3, 2)) {
        (Some(b':'), Some(m), _) => (m, 6),
        (_, _, Some(m)) => (m, 5),
        // ` -07` after a space is more likely a list item or a thread id.
        _ if space == 1 || z.get(3).is_some_and(u8::is_ascii_digit) => return (0, 0),
        _ => (0, 3),
    };
    (sign * i64::from(hours * 60 + minutes), space + len)
}

/// `2024-01-15T10:23:45.123Z`, `2024/01/15 10:23:45`.
fn iso(b: &[u8]) -> Option<(DateTime<Utc>, usize)> {
    let sep = *b.get(4)?;
    if !matches!(sep, b'-' | b'/') || b.get(7) != Some(&sep) || !matches!(b.get(10), Some(b'T' | b' ' | b'_')) { return None; }
    let date = NaiveDate::from_ymd_opt(num(b, 0, 4)? as i32, num(b, 5, 2)?, num(b, 8, 2)?)?;
    clock(b, 11, date)
}

/// `15/Jan/2024:10:23:45 +0700`, `15-Jan-2024 10:23:45`, `15 Jan 2024 10:23:45`.
fn day_first(b: &[u8]) -> Option<(DateTime<Utc>, usize)> {
    let date = NaiveDate::from_ymd_opt(num(b, 7, 4)? as i32, month(b, 3)?, num(b, 0, 2)?)?;
    clock(b, 12, date)
}

/// `Jan 15 10:23:45`. It has no year, so the latest one that is not in the future is used.
fn syslog(b: &[u8]) -> Option<(DateTime<Utc>, usize)> {
    let month = month(b, 0)?;
    let day = num(b, 4, 2).or_else(|| (b.get(4) == Some(&b' ')).then(|| num(b, 5, 1))?)?;
    let now = Utc::now();
    let at = |year| NaiveDate::from_ymd_opt(year, month, day).and_then(|d| clock(b, 7, d));
    at(now.year()).filter(|(t, _)| *t <= now + chrono::TimeDelta::days(1)).or_else(|| at(now.year() - 1))
}

/// `Mon Jan 15 10:23:45.123456 2024`, used by the Apache error log.
fn ctime(b: &[u8]) -> Option<(DateTime<Utc>, usize)> {
    let day = num(b, 8, 2).or_else(|| num(b, 9, 1))?;
    let month = month(b, 4)?;
    let fraction = if b.get(19) == Some(&b'.') { 1 + b[20..].iter().take_while(|c| c.is_ascii_digit()).count() } else { 0 };
    let year = num(b, 20 + fraction, 4)?;
    let (t, _) = clock(&b[..19 + fraction], 11, NaiveDate::from_ymd_opt(year as i32, month, day)?)?;
    Some((t, 24 + fraction))
}
