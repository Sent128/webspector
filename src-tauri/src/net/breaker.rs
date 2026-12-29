//! Circuit breaker for one host, and the rules that turn a response into an outcome.

use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::StatusCode;
use reqwest::header::{HeaderMap, RETRY_AFTER, SERVER};
use tokio::time::Instant;

use super::Limits;

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Breaker {
    Closed { failures: u32 },
    Open { until: Instant },
    /// One request is testing the host. Its outcome closes or reopens the circuit.
    HalfOpen,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Outcome {
    Success,
    /// Connect error, timeout or 5xx. Opens the circuit after several in a row.
    Failure { retry_after: Option<Duration> },
    /// 429 or a WAF block. Opens the circuit at once.
    Refused { retry_after: Option<Duration> },
}

impl Breaker {
    /// `Err` carries the time left until the host may be tried again.
    pub fn admit(&mut self, now: Instant) -> Result<(), Duration> {
        if let Self::Open { until } = *self {
            if now < until {
                return Err(until - now);
            }
            *self = Self::HalfOpen;
        }
        Ok(())
    }

    pub fn record(&mut self, outcome: Outcome, now: Instant, limits: &Limits) {
        *self = match (*self, outcome) {
            (_, Outcome::Success) => Self::Closed { failures: 0 },
            (Self::Closed { failures }, Outcome::Failure { .. }) if failures + 1 < limits.failures_to_open => {
                Self::Closed { failures: failures + 1 }
            }
            (_, Outcome::Failure { retry_after } | Outcome::Refused { retry_after }) => {
                Self::Open { until: now + retry_after.map_or(limits.open_for, |wait| wait.min(limits.max_open)) }
            }
        };
    }
}

impl Outcome {
    pub fn of(status: StatusCode, headers: &HeaderMap) -> Self {
        let retry_after = retry_after(headers, Utc::now());
        match status {
            StatusCode::TOO_MANY_REQUESTS => Self::Refused { retry_after },
            StatusCode::FORBIDDEN if is_waf_block(headers) => Self::Refused { retry_after },
            s if s.is_server_error() => Self::Failure { retry_after },
            _ => Self::Success,
        }
    }
}

/// Headers that WAF products add when they, and not the application, refuse a request.
fn is_waf_block(headers: &HeaderMap) -> bool {
    const MARKERS: [&str; 5] = ["cf-mitigated", "x-amzn-waf-action", "x-sucuri-block", "x-datadome", "x-iinfo"];
    MARKERS.iter().any(|name| headers.contains_key(*name))
        || headers.get(SERVER).is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"AkamaiGHost"))
}

/// Seconds or an HTTP date.
fn retry_after(headers: &HeaderMap, now: DateTime<Utc>) -> Option<Duration> {
    let value = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(seconds) = value.parse() {
        return Some(Duration::from_secs(seconds));
    }
    let at = DateTime::parse_from_rfc2822(value).ok()?;
    Some((at.with_timezone(&Utc) - now).to_std().unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAILURE: Outcome = Outcome::Failure { retry_after: None };

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        pairs.iter().map(|(name, value)| (name.parse().unwrap(), value.parse().unwrap())).collect()
    }

    #[test]
    fn opens_after_three_failures_in_a_row_and_a_success_resets_the_count() {
        let (now, limits) = (Instant::now(), Limits::default());
        let mut breaker = Breaker::Closed { failures: 0 };
        for outcome in [FAILURE, FAILURE, Outcome::Success, FAILURE, FAILURE] {
            breaker.record(outcome, now, &limits);
            assert_eq!(breaker.admit(now), Ok(()));
        }
        breaker.record(FAILURE, now, &limits);
        assert_eq!(breaker.admit(now), Err(Duration::from_secs(60)));
    }

    #[test]
    fn half_open_closes_on_success_and_reopens_on_one_failure() {
        let (now, limits) = (Instant::now(), Limits::default());
        let later = now + Duration::from_secs(60);
        for (outcome, next) in [(Outcome::Success, Ok(())), (FAILURE, Err(Duration::from_secs(60)))] {
            let mut breaker = Breaker::Open { until: later };
            assert_eq!(breaker.admit(now), Err(Duration::from_secs(60)));
            assert_eq!(breaker.admit(later), Ok(()));
            breaker.record(outcome, later, &limits);
            assert_eq!(breaker.admit(later), next);
        }
    }

    #[test]
    fn retry_after_is_honoured_and_capped_at_ten_minutes() {
        let (now, limits) = (Instant::now(), Limits::default());
        for (header, seconds) in [("120", 120), ("86400", 600)] {
            let mut breaker = Breaker::Closed { failures: 0 };
            breaker.record(Outcome::of(StatusCode::TOO_MANY_REQUESTS, &headers(&[("retry-after", header)])), now, &limits);
            assert_eq!(breaker.admit(now), Err(Duration::from_secs(seconds)));
        }
    }

    #[test]
    fn retry_after_accepts_an_http_date() {
        let now = DateTime::parse_from_rfc3339("2015-10-21T07:27:00Z").unwrap().with_timezone(&Utc);
        let map = headers(&[("retry-after", "Wed, 21 Oct 2015 07:28:00 GMT")]);
        assert_eq!(retry_after(&map, now), Some(Duration::from_secs(60)));
    }

    #[test]
    fn only_a_403_from_a_waf_counts_as_refused() {
        let refused = Outcome::Refused { retry_after: None };
        assert_eq!(Outcome::of(StatusCode::FORBIDDEN, &headers(&[("cf-mitigated", "challenge")])), refused);
        assert_eq!(Outcome::of(StatusCode::FORBIDDEN, &headers(&[("server", "AkamaiGHost")])), refused);
        assert_eq!(Outcome::of(StatusCode::FORBIDDEN, &headers(&[("server", "cloudflare")])), Outcome::Success);
    }
}
