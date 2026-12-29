//! Pure readers for response headers. Nothing here keeps a cookie value or a query value.

use std::sync::LazyLock;

use chrono::{DateTime, Utc};
use regex::Regex;
use reqwest::header::{HeaderMap, HeaderName, SET_COOKIE};
use url::Url;

use crate::types::{CookieInfo, HeaderEntry};

const MASK: &str = "***";

pub fn text(headers: &HeaderMap, name: &str) -> Option<String> {
    let values: Vec<_> = headers.get_all(name).iter().map(|v| String::from_utf8_lossy(v.as_bytes())).collect();
    (!values.is_empty()).then(|| values.join(", "))
}

/// The URL as it may be stored: no user info or fragment, and no query values.
pub fn mask_url(url: &Url) -> String {
    let mut url = url.clone();
    // Both fail only for URLs without a host, which have no user info either.
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_fragment(None);
    if let Some(query) = url.query() {
        let masked: Vec<_> = query
            .split('&')
            .map(|pair| pair.split_once('=').map_or(MASK.to_string(), |(key, _)| format!("{key}={MASK}")))
            .collect();
        url.set_query(Some(&masked.join("&")));
    }
    url.into()
}

/// Response headers as they may be stored.
pub fn storable_headers(headers: &HeaderMap, base: &Url) -> Vec<HeaderEntry> {
    headers
        .iter()
        .filter(|(name, _)| **name != SET_COOKIE && name.as_str() != "set-cookie2")
        .map(|(name, value)| HeaderEntry {
            name: name.to_string(),
            value: mask_value(name, &String::from_utf8_lossy(value.as_bytes()), base),
        })
        .collect()
}

fn mask_value(name: &HeaderName, value: &str, base: &Url) -> String {
    if matches!(name.as_str(), "location" | "content-location")
        && let Ok(url) = base.join(value)
    {
        return mask_url(&url);
    }
    mask_text(value)
}

/// Masks the query values of any URL inside `text`.
pub fn mask_text(text: &str) -> String {
    static QUERY_VALUE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"([?&][^=&\s"'<>;,]+=)[^&\s"'<>;,]+"#).expect("static regex"));
    QUERY_VALUE.replace_all(text, format!("${{1}}{MASK}")).into_owned()
}

/// `None` for a cookie that the response deletes.
pub fn cookie(header: &str, now: DateTime<Utc>) -> Option<CookieInfo> {
    let mut parts = header.split(';');
    // Without `=` the whole pair is the value of a nameless cookie, so it must not be stored.
    let name = parts.next()?.split_once('=').map_or("", |(name, _)| name.trim()).to_string();
    let mut cookie = CookieInfo {
        name,
        secure: false,
        http_only: false,
        same_site: None,
        domain: None,
        path: None,
        persistent: false,
    };
    let (mut max_age, mut expires) = (None, None);
    for part in parts {
        let (key, value) = part.split_once('=').unwrap_or((part, ""));
        let value = value.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "secure" => cookie.secure = true,
            "httponly" => cookie.http_only = true,
            "samesite" => cookie.same_site = Some(value.to_string()),
            "domain" => cookie.domain = Some(value.to_string()),
            "path" => cookie.path = Some(value.to_string()),
            "max-age" => max_age = value.parse::<i64>().ok(),
            "expires" => expires = http_date(value),
            _ => {}
        }
    }
    cookie.persistent = max_age.is_some() || expires.is_some();
    let deleted = match (max_age, expires) {
        (Some(seconds), _) => seconds <= 0,
        (None, Some(at)) => at <= now,
        (None, None) => false,
    };
    (!deleted).then_some(cookie)
}

/// Accepts the obsolete `Thu, 01-Jan-1970` spelling as well.
fn http_date(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc2822(&value.replace('-', " ")).ok().map(|at| at.with_timezone(&Utc))
}

/// `max-age` in seconds. `None` when the header is absent or has no usable `max-age`.
pub fn hsts_max_age(headers: &HeaderMap) -> Option<u64> {
    text(headers, "strict-transport-security")?.split([';', ',']).find_map(|directive| {
        let (key, value) = directive.split_once('=')?;
        key.trim().eq_ignore_ascii_case("max-age").then(|| value.trim().trim_matches('"').parse().ok())?
    })
}

/// One enforced policy. A response can carry several, and the browser applies all of them.
pub struct Csp(Vec<(String, Vec<String>)>);

impl Csp {
    pub fn all(headers: &HeaderMap) -> Vec<Self> {
        let Some(value) = text(headers, "content-security-policy") else { return Vec::new() };
        value.split(',').map(Self::parse).filter(|policy| !policy.0.is_empty()).collect()
    }

    fn parse(policy: &str) -> Self {
        let mut directives: Vec<(String, Vec<String>)> = Vec::new();
        for directive in policy.split(';') {
            let mut words = directive.split_whitespace().map(str::to_ascii_lowercase);
            let Some(name) = words.next() else { continue };
            // The first occurrence of a directive wins.
            if !directives.iter().any(|(seen, _)| *seen == name) {
                directives.push((name, words.collect()));
            }
        }
        Self(directives)
    }

    pub fn has(&self, directive: &str) -> bool { self.0.iter().any(|(name, _)| name == directive) }

    /// The sources scripts may come from, or `None` when the policy does not limit scripts.
    pub fn script_sources(&self) -> Option<&[String]> {
        ["script-src", "default-src"]
            .iter()
            .find_map(|wanted| self.0.iter().find(|(name, _)| name == wanted).map(|(_, sources)| sources.as_slice()))
    }

    pub fn allows_inline_scripts(&self) -> bool {
        self.script_sources().is_some_and(|sources| {
            sources.iter().any(|s| s == "'unsafe-inline'") && !sources.iter().any(|s| disables_unsafe_inline(s))
        })
    }

    pub fn allows_eval(&self) -> bool {
        self.script_sources().is_some_and(|sources| sources.iter().any(|s| s == "'unsafe-eval'"))
    }

    pub fn allows_any_script_host(&self) -> bool {
        self.script_sources().is_some_and(|sources| {
            sources.iter().any(|s| matches!(s.as_str(), "*" | "http:" | "https:" | "data:"))
                && !sources.iter().any(|s| s == "'strict-dynamic'")
        })
    }
}

/// Browsers ignore `'unsafe-inline'` when one of these is present.
fn disables_unsafe_inline(source: &str) -> bool {
    source == "'strict-dynamic'" || ["'nonce-", "'sha256-", "'sha384-", "'sha512-"].iter().any(|p| source.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, value.parse().unwrap());
        }
        map
    }

    fn at(date: &str) -> DateTime<Utc> { date.parse().unwrap() }

    #[test]
    fn stored_urls_hold_no_credentials_or_query_values() {
        let mask = |url: &str| mask_url(&Url::parse(url).unwrap());
        assert_eq!(mask("https://bob:pw@h.example/p?token=s3cret&x=1#access_token=abc"), "https://h.example/p?token=***&x=***");
        assert_eq!(mask("https://h.example/reset?s3cret"), "https://h.example/reset?***");
        assert_eq!(mask("https://h.example/plain"), "https://h.example/plain");
    }

    #[test]
    fn stored_headers_drop_cookies_and_mask_query_values() {
        let map = headers(&[
            ("set-cookie", "sid=s3cret"),
            ("location", "/login?next=s3cret"),
            ("content-security-policy", "default-src 'self'; report-uri https://r.example/i?key=s3cret; img-src *"),
            ("server", "nginx"),
        ]);
        let stored = storable_headers(&map, &Url::parse("https://h.example/a").unwrap());
        assert!(!format!("{stored:?}").contains("s3cret"));
        let value = |name| stored.iter().find(|h| h.name == name).map(|h| h.value.as_str());
        assert_eq!(value("set-cookie"), None);
        assert_eq!(value("location"), Some("https://h.example/login?next=***"));
        assert_eq!(
            value("content-security-policy"),
            Some("default-src 'self'; report-uri https://r.example/i?key=***; img-src *")
        );
        assert_eq!(value("server"), Some("nginx"));
    }

    #[test]
    fn cookie_attributes_are_read_and_the_value_is_not_kept() {
        let now = at("2026-01-01T00:00:00Z");
        let parsed = cookie("sid=s3cret=x; Path=/; secure; HTTPONLY; SameSite=Lax; Domain=h.example; Max-Age=60", now).unwrap();
        assert_eq!(
            parsed,
            CookieInfo {
                name: "sid".into(),
                secure: true,
                http_only: true,
                same_site: Some("Lax".into()),
                domain: Some("h.example".into()),
                path: Some("/".into()),
                persistent: true,
            }
        );
        let nameless = cookie("s3cret; Secure", now).unwrap();
        assert_eq!(nameless.name, "");
        assert!(!nameless.persistent);
    }

    #[test]
    fn deleted_cookies_are_ignored() {
        let now = at("2026-01-01T00:00:00Z");
        for header in [
            "sid=; Max-Age=0",
            "sid=; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            "sid=; Expires=Thu, 01-Jan-1970 00:00:00 GMT",
        ] {
            assert_eq!(cookie(header, now), None, "{header}");
        }
        assert!(cookie("sid=a; Expires=Fri, 01 Jan 2027 00:00:00 GMT", now).unwrap().persistent);
    }

    #[test]
    fn hsts_max_age_is_read_in_any_position() {
        let age = |value| hsts_max_age(&headers(&[("strict-transport-security", value)]));
        assert_eq!(age("max-age=31536000; includeSubDomains"), Some(31_536_000));
        assert_eq!(age("includeSubDomains; Max-Age=\"60\""), Some(60));
        assert_eq!(age("includeSubDomains"), None);
        assert_eq!(hsts_max_age(&HeaderMap::new()), None);
    }
}
