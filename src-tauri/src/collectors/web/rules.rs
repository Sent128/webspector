//! Turns what a scan observed into findings. Pure, so every rule can be tested without a server.

use regex::Regex;
use reqwest::header::HeaderMap;
use std::sync::LazyLock;

use super::parse::{Csp, hsts_max_age, text};
use crate::i18n::Message;
use crate::types::{CertificateInfo, CookieInfo, CorsInfo, Finding, FindingCategory, Severity, TlsInfo};

const HALF_YEAR: u64 = 180 * 24 * 3600;
const SLOW_TTFB_MS: f64 = 800.0;

pub fn finding(
    rule: &str,
    severity: Severity,
    category: FindingCategory,
    title: Message,
    detail: Message,
    evidence: Option<String>,
    remediation: impl Into<Option<Message>>,
) -> Finding {
    Finding {
        rule: rule.into(),
        severity,
        category,
        title,
        detail,
        evidence,
        remediation: remediation.into(),
        location: None,
    }
}

/// `https` says how the final response arrived.
pub fn headers(map: &HeaderMap, https: bool) -> Vec<Finding> {
    let mut found = Vec::new();
    // Rules about how a browser renders a page matter little for an API or a file.
    let is_page = text(map, "content-type").is_none_or(|t| t.to_ascii_lowercase().contains("html"));
    let page = |severity| if is_page { severity } else { Severity::Info };
    let mut add = |rule: &str, severity, title: Message, detail: Message, evidence, remediation: Message| {
        found.push(finding(rule, severity, FindingCategory::Headers, title, detail, evidence, remediation));
    };

    let policies = Csp::all(map);
    let csp = text(map, "content-security-policy");
    // Every policy applies, so a weakness is real only when all of them have it.
    let every = |weak: fn(&Csp) -> bool| !policies.is_empty() && policies.iter().all(weak);
    if policies.is_empty() {
        let detail = if map.contains_key("content-security-policy-report-only") {
            tr!("There is only Content-Security-Policy-Report-Only, which reports but does not block injected scripts")
        } else {
            tr!("There is no Content-Security-Policy header. If the site has an XSS flaw, the browser runs the attacker's script")
        };
        add(
            "headers.csp.missing",
            page(Severity::Medium),
            tr!("No Content-Security-Policy"),
            detail,
            None,
            tr!("Start with Content-Security-Policy-Report-Only: default-src 'self', then enforce it once the reports are clean"),
        );
    }
    if every(|p| p.script_sources().is_none()) {
        add(
            "headers.csp.scripts-unrestricted",
            page(Severity::Low),
            tr!("CSP does not limit where scripts come from"),
            tr!("The CSP has neither script-src nor default-src, so it does not help against XSS"),
            csp.clone(),
            tr!("Add script-src or default-src"),
        );
    }
    if every(Csp::allows_inline_scripts) {
        add(
            "headers.csp.unsafe-inline",
            page(Severity::Medium),
            tr!("CSP allows inline scripts"),
            tr!("'unsafe-inline' lets injected scripts run, so the CSP hardly helps against XSS"),
            csp.clone(),
            tr!("Use a nonce or hash instead of 'unsafe-inline' in script-src"),
        );
    }
    if every(Csp::allows_eval) {
        add(
            "headers.csp.unsafe-eval",
            page(Severity::Low),
            tr!("CSP allows eval()"),
            tr!("'unsafe-eval' lets code create scripts from strings, which opens more ways to XSS"),
            csp.clone(),
            tr!("Stop using eval() and new Function(), then remove 'unsafe-eval'"),
        );
    }
    if every(Csp::allows_any_script_host) {
        add(
            "headers.csp.wildcard",
            page(Severity::Medium),
            tr!("CSP accepts scripts from any host"),
            tr!("script-src (or default-src) has *, http:, https: or data:, so an attacker can load a script from any host"),
            csp.clone(),
            tr!("List only the hosts in use, or use a nonce with 'strict-dynamic'"),
        );
    }

    if https {
        let fix = tr!("Set Strict-Transport-Security: max-age=31536000; includeSubDomains after checking that every subdomain works over HTTPS");
        match hsts_max_age(map) {
            None => add(
                "headers.hsts.missing",
                Severity::Medium,
                tr!("No HSTS"),
                tr!("There is no valid Strict-Transport-Security. A visitor who first arrives over http:// can be intercepted or downgraded"),
                text(map, "strict-transport-security"),
                fix,
            ),
            Some(age) if age < HALF_YEAR => add(
                "headers.hsts.short",
                Severity::Low,
                tr!("HSTS lifetime is short"),
                tr!("max-age is below 180 days, so browsers forget to enforce HTTPS too soon"),
                text(map, "strict-transport-security"),
                fix,
            ),
            Some(_) => {}
        }
    }

    let frame_options = text(map, "x-frame-options");
    let framing_limited = policies.iter().any(|p| p.has("frame-ancestors"))
        || frame_options.as_deref().is_some_and(|v| ["deny", "sameorigin"].contains(&v.trim().to_ascii_lowercase().as_str()));
    if !framing_limited {
        add(
            "headers.frame-options.missing",
            page(Severity::Medium),
            tr!("Other sites can put this page in an iframe"),
            tr!("There is neither a valid X-Frame-Options nor CSP frame-ancestors, so clickjacking is possible"),
            frame_options,
            tr!("Set Content-Security-Policy: frame-ancestors 'self' or X-Frame-Options: SAMEORIGIN"),
        );
    }
    let nosniff = text(map, "x-content-type-options");
    if !nosniff.as_deref().is_some_and(|v| v.trim().eq_ignore_ascii_case("nosniff")) {
        add(
            "headers.content-type-options.missing",
            Severity::Low,
            tr!("No X-Content-Type-Options: nosniff"),
            tr!("The browser may guess the file type and run an uploaded file as a script"),
            nosniff,
            tr!("Set X-Content-Type-Options: nosniff"),
        );
    }
    let referrer = text(map, "referrer-policy");
    if referrer.is_none() {
        add(
            "headers.referrer-policy.missing",
            page(Severity::Low),
            tr!("No Referrer-Policy"),
            tr!("How much of the page URL is sent to other sites depends on each browser's default"),
            None,
            tr!("Set Referrer-Policy: strict-origin-when-cross-origin"),
        );
    } else if referrer.as_deref().and_then(|v| v.rsplit(',').next()).is_some_and(|v| v.trim().eq_ignore_ascii_case("unsafe-url")) {
        add(
            "headers.referrer-policy.unsafe",
            page(Severity::Medium),
            tr!("Referrer-Policy sends the full URL to other sites"),
            tr!("unsafe-url sends the path and query string everywhere, including to http destinations"),
            referrer,
            tr!("Set Referrer-Policy: strict-origin-when-cross-origin"),
        );
    }
    if !map.contains_key("permissions-policy") {
        add(
            "headers.permissions-policy.missing",
            page(Severity::Low),
            tr!("No Permissions-Policy"),
            tr!("The page and its iframes are not restricted from using the camera, microphone and location"),
            None,
            tr!("Turn off features you do not use, such as Permissions-Policy: camera=(), microphone=(), geolocation=()"),
        );
    }

    static VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+\.\d+|/\d").expect("static regex"));
    let leaks: Vec<_> = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"]
        .into_iter()
        .filter_map(|name| Some((name, text(map, name)?)))
        .filter(|(name, value)| *name != "server" || VERSION.is_match(value))
        .map(|(name, value)| format!("{name}: {value}"))
        .collect();
    if !leaks.is_empty() {
        add(
            "headers.version-disclosure",
            Severity::Low,
            tr!("Headers reveal the software or version in use"),
            tr!("Attackers use this to find matching vulnerabilities faster"),
            Some(leaks.join("\n")),
            tr!("Hide the version, such as with server_tokens off in nginx, or remove X-Powered-By"),
        );
    }
    found
}

/// The scan stops there, so the finding rests on the `Location` header alone.
pub fn redirect_inside(target: &str) -> Finding {
    finding(
        "redirect.private-address",
        Severity::High,
        FindingCategory::Config,
        tr!("Public site redirects to an internal address"),
        tr!("Visitors from outside cannot open this address, and it reveals where internal systems are. The app does not follow it because it is on your computer or network"),
        Some(format!("Location: {target}")),
        tr!("Point the redirect at a public domain name"),
    )
}

pub fn no_https() -> Finding {
    finding(
        "tls.https.missing",
        Severity::High,
        FindingCategory::Tls,
        tr!("Page is served over unencrypted HTTP"),
        tr!("Everything, including passwords and cookies, can be read and changed on the way"),
        None,
        tr!("Turn on HTTPS and redirect every http:// request to https://"),
    )
}

pub fn tls(info: &TlsInfo) -> Vec<Finding> {
    let mut found = Vec::new();
    let mut add = |rule: &str, severity, title: Message, detail: Message, evidence, remediation: Message| {
        found.push(finding(rule, severity, FindingCategory::Tls, title, detail, evidence, remediation));
    };
    let certificate = info.certificate.as_ref();
    let expired = certificate.is_some_and(|c| c.days_until_expiry < 0);
    if let Some(c) = certificate {
        let until = c.not_after.format("%Y-%m-%d %H:%M UTC");
        let expiring = |severity| (severity, tr!("{days} days left (expires {until})", days = c.days_until_expiry, until));
        let renew = tr!("Renew the certificate and check that automatic renewal works");
        match c.days_until_expiry {
            ..0 => add(
                "tls.certificate.expired",
                Severity::Critical,
                tr!("Certificate has expired"),
                tr!("It expired on {until}. Browsers show a warning, and visitors cannot reach the site normally", until),
                info.trust_error.as_ref().map(ToString::to_string),
                renew,
            ),
            days @ 0..30 => {
                let (severity, detail) = expiring(if days < 7 { Severity::High } else { Severity::Medium });
                add("tls.certificate.expiring", severity, tr!("Certificate expires soon"), detail, None, renew);
            }
            _ => {}
        }
        if let Some(weakness) = weakness(c) {
            add(
                "tls.certificate.weak",
                Severity::High,
                tr!("Certificate uses a weak algorithm"),
                weakness,
                Some(format!("{}, {}", c.public_key, c.signature_algorithm)),
                tr!("Issue a new certificate with ECDSA P-256, or RSA of at least 2048 bits, signed with SHA-256"),
            );
        }
    }
    if !info.trusted && !expired {
        add(
            "tls.certificate.untrusted",
            Severity::Critical,
            tr!("The operating system does not trust this certificate"),
            tr!("Visitors see a warning and cannot tell the real server from an interceptor"),
            info.trust_error.as_ref().map(ToString::to_string),
            tr!("Use a certificate from a trusted CA that matches the host name, and send the full intermediate chain"),
        );
    }
    if info.supports_tls12 && !info.supports_tls13 {
        add(
            "tls.version.no-tls13",
            Severity::Low,
            tr!("TLS 1.3 is not supported"),
            tr!("The server supports only up to TLS 1.2. This app cannot test TLS 1.0 and 1.1, so it is unknown whether they are still on"),
            None,
            tr!("Turn on TLS 1.3, and check in the server's settings that TLS 1.0 and 1.1 are off"),
        );
    }
    found
}

fn weakness(certificate: &CertificateInfo) -> Option<Message> {
    let signature = certificate.signature_algorithm.to_ascii_lowercase();
    if signature.contains("sha1") || signature.contains("md5") {
        return Some(tr!("The {algorithm} signature can be forged in practice", algorithm = certificate.signature_algorithm));
    }
    let bits: u32 = certificate.public_key.strip_prefix("RSA ")?.split(' ').next()?.parse().ok()?;
    (bits < 2048).then(|| tr!("The {bits} bit RSA key is shorter than the 2048 bit minimum", bits))
}

pub fn cookies(cookies: &[CookieInfo], https: bool) -> Vec<Finding> {
    static SESSION: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)sess|(^|[._-])sid($|[._-])|auth|token|jwt|login|remember").expect("static regex")
    });
    static CSRF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)csrf|xsrf").expect("static regex"));
    let same_site = |c: &CookieInfo| c.same_site.as_deref().unwrap_or_default().to_ascii_lowercase();

    let mut found = Vec::new();
    let mut add = |rule: &str, normal, session, title: Message, detail: Message, remediation: Message, lacks: &dyn Fn(&CookieInfo) -> bool| {
        let names: Vec<_> = cookies.iter().filter(|c| lacks(c)).map(|c| c.name.as_str()).collect();
        if names.is_empty() {
            return;
        }
        let is_session = |name: &&str| SESSION.is_match(name) && !CSRF.is_match(name);
        let severity = if names.iter().any(is_session) { session } else { normal };
        let shown: Vec<_> = names.iter().map(|n| if n.is_empty() { "(unnamed)" } else { n }).collect();
        found.push(finding(rule, severity, FindingCategory::Cookies, title, detail, Some(shown.join(", ")), remediation));
    };
    if https {
        add(
            "cookies.secure.missing",
            Severity::Low,
            Severity::Medium,
            tr!("Cookie without Secure"),
            tr!("The browser also sends this cookie over http://, where anyone on the network can read it"),
            tr!("Add Secure"),
            &|c| !c.secure && same_site(c) != "none",
        );
    }
    add(
        "cookies.samesite.none-insecure",
        Severity::Medium,
        Severity::Medium,
        tr!("Cookie with SameSite=None but without Secure"),
        tr!("Current browsers reject such a cookie, so logins or embeds may not work"),
        tr!("Add Secure, or change to SameSite=Lax"),
        &|c| !c.secure && same_site(c) == "none",
    );
    add(
        "cookies.httponly.missing",
        Severity::Info,
        Severity::Medium,
        tr!("Cookie without HttpOnly"),
        tr!("JavaScript can read this cookie. An XSS flaw would let an attacker steal it"),
        tr!("Add HttpOnly if the site's own scripts do not need this cookie"),
        &|c| !c.http_only && !CSRF.is_match(&c.name),
    );
    add(
        "cookies.samesite.missing",
        Severity::Info,
        Severity::Low,
        tr!("Cookie without SameSite"),
        tr!("Some browsers send this cookie with requests from other sites, which opens the way to CSRF"),
        tr!("Set SameSite=Lax or Strict"),
        &|c| !["lax", "strict", "none"].contains(&same_site(c).as_str()),
    );
    found
}

pub fn cors(cors: &CorsInfo) -> Option<Finding> {
    let origin = cors.allow_origin.as_deref()?;
    let evidence = format!(
        "Access-Control-Allow-Origin: {origin}{}",
        if cors.allow_credentials { "\nAccess-Control-Allow-Credentials: true" } else { "" }
    );
    let (rule, severity, title, detail) = match (cors.reflects_origin, origin == "*", cors.allow_credentials) {
        (true, _, true) => (
            "cors.reflected-origin.credentials",
            Severity::High,
            tr!("CORS accepts any Origin with credentials"),
            tr!("The server echoes an unknown Origin and allows cookies, so any site can read the data of a signed-in user"),
        ),
        (true, _, false) => (
            "cors.reflected-origin",
            Severity::Low,
            tr!("CORS echoes any Origin"),
            tr!("Any site can read this response (without cookies), the same as setting *"),
        ),
        (false, true, true) => (
            "cors.wildcard.credentials",
            Severity::Medium,
            tr!("CORS uses * with credentials"),
            tr!("Browsers reject this pair, so cross-origin calls with cookies fail. It also suggests that the CORS policy was not planned"),
        ),
        (false, true, false) => (
            "cors.wildcard",
            Severity::Low,
            tr!("CORS lets any site read the response"),
            tr!("This is fine only for public data. Check that this endpoint returns nothing specific to a user"),
        ),
        _ => return None,
    };
    let fix = tr!("Check Origin against an allowlist and echo only the origins on it");
    Some(finding(rule, severity, FindingCategory::Cors, title, detail, Some(evidence), fix))
}

pub fn timing(median_ttfb_ms: f64) -> Option<Finding> {
    (median_ttfb_ms > SLOW_TTFB_MS).then(|| {
        finding(
            "performance.ttfb.slow",
            Severity::Low,
            FindingCategory::Performance,
            tr!("Server responds slowly"),
            tr!("The median TTFB is {median_ttfb_ms} ms (limit {limit} ms). It was measured from this computer, so it includes network time", median_ttfb_ms = format!("{median_ttfb_ms:.0}"), limit = format!("{SLOW_TTFB_MS:.0}")),
            None,
            tr!("Look at a trace of this endpoint, and consider a cache or CDN"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, value.parse().unwrap());
        }
        map
    }

    fn rules(found: &[Finding]) -> Vec<(&str, Severity)> { found.iter().map(|f| (f.rule.as_str(), f.severity)).collect() }

    const HARDENED: [(&str, &str); 6] = [
        ("content-security-policy", "default-src 'self'; frame-ancestors 'none'"),
        ("strict-transport-security", "max-age=31536000"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("permissions-policy", "camera=()"),
        ("server", "nginx"),
    ];

    /// Findings after replacing or adding headers on an otherwise hardened response.
    fn with(changes: &[(&'static str, &str)]) -> Vec<Finding> {
        let mut map = map(&HARDENED);
        for (name, value) in changes {
            map.insert(*name, value.parse().unwrap());
        }
        headers(&map, true)
    }

    #[test]
    fn a_hardened_response_has_no_findings_and_a_bare_one_has_all_of_them() {
        assert_eq!(with(&[]), vec![]);
        assert_eq!(
            rules(&headers(&HeaderMap::new(), true)),
            [
                ("headers.csp.missing", Severity::Medium),
                ("headers.hsts.missing", Severity::Medium),
                ("headers.frame-options.missing", Severity::Medium),
                ("headers.content-type-options.missing", Severity::Low),
                ("headers.referrer-policy.missing", Severity::Low),
                ("headers.permissions-policy.missing", Severity::Low),
            ]
        );
    }

    #[test]
    fn hsts_is_only_expected_over_https() {
        assert!(!rules(&headers(&HeaderMap::new(), false)).iter().any(|(rule, _)| rule.contains("hsts")));
        assert_eq!(rules(&with(&[("strict-transport-security", "max-age=86400")])), [("headers.hsts.short", Severity::Low)]);
        assert_eq!(rules(&with(&[("strict-transport-security", "max-age=15552000")])), []);
    }

    #[test]
    fn page_only_rules_are_informational_for_an_api() {
        let found = headers(&map(&[("content-type", "application/json")]), true);
        let severity = |rule| found.iter().find(|f| f.rule == rule).unwrap().severity;
        assert_eq!(severity("headers.csp.missing"), Severity::Info);
        assert_eq!(severity("headers.hsts.missing"), Severity::Medium);
    }

    #[test]
    fn weak_csp_is_reported_only_when_the_browser_would_honour_the_weakness() {
        let csp = |policy: &str| {
            let policy = format!("{policy}; frame-ancestors 'none'");
            with(&[("content-security-policy", &policy)]).into_iter().map(|f| f.rule).collect::<Vec<_>>()
        };
        assert_eq!(csp("script-src 'self' 'unsafe-inline'"), ["headers.csp.unsafe-inline"]);
        assert_eq!(csp("script-src 'unsafe-inline' 'nonce-abc'"), [""; 0]);
        assert_eq!(csp("default-src 'unsafe-inline'; script-src 'self'"), [""; 0]);
        assert_eq!(csp("default-src 'self' 'unsafe-eval'"), ["headers.csp.unsafe-eval"]);
        assert_eq!(csp("script-src https:"), ["headers.csp.wildcard"]);
        assert_eq!(csp("script-src https: 'strict-dynamic' 'nonce-a'"), [""; 0]);
        assert_eq!(csp("img-src *"), ["headers.csp.scripts-unrestricted"]);
    }

    #[test]
    fn a_second_policy_can_close_the_gap_of_the_first() {
        let mut map = map(&HARDENED);
        map.insert("content-security-policy", "script-src *".parse().unwrap());
        map.append("content-security-policy", "script-src 'self'; frame-ancestors 'self'".parse().unwrap());
        assert_eq!(headers(&map, true), vec![]);
    }

    #[test]
    fn framing_can_be_limited_by_either_header() {
        let csp = ("content-security-policy", "default-src 'self'");
        assert_eq!(rules(&with(&[csp])), [("headers.frame-options.missing", Severity::Medium)]);
        assert_eq!(rules(&with(&[csp, ("x-frame-options", "SAMEORIGIN")])), []);
        assert_eq!(rules(&with(&[csp, ("x-frame-options", "ALLOW-FROM https://a")])).len(), 1);
    }

    #[test]
    fn version_disclosure_needs_a_version_in_server_but_not_in_powered_by() {
        assert_eq!(rules(&with(&[("server", "nginx/1.18.0")])), [("headers.version-disclosure", Severity::Low)]);
        assert_eq!(rules(&with(&[("x-powered-by", "Express")])), [("headers.version-disclosure", Severity::Low)]);
    }

    fn cookie_named(name: &str) -> CookieInfo {
        CookieInfo {
            name: name.into(),
            secure: true,
            http_only: true,
            same_site: Some("Lax".into()),
            domain: None,
            path: None,
            persistent: false,
        }
    }

    #[test]
    fn missing_cookie_attributes_weigh_more_on_a_session_cookie() {
        assert_eq!(cookies(&[cookie_named("sid")], true), vec![]);
        for (name, secure, http_only, same_site) in [
            ("theme", Severity::Low, Severity::Info, Severity::Info),
            ("connect.sid", Severity::Medium, Severity::Medium, Severity::Low),
            ("PHPSESSID", Severity::Medium, Severity::Medium, Severity::Low),
        ] {
            let bare = CookieInfo { secure: false, http_only: false, same_site: None, ..cookie_named(name) };
            let expected = [
                ("cookies.secure.missing", secure),
                ("cookies.httponly.missing", http_only),
                ("cookies.samesite.missing", same_site),
            ];
            assert_eq!(rules(&cookies(&[bare], true)), expected, "{name}");
        }
    }

    #[test]
    fn csrf_cookies_are_meant_to_be_read_by_scripts() {
        let csrf = CookieInfo { http_only: false, ..cookie_named("XSRF-TOKEN") };
        assert_eq!(cookies(&[csrf], true), vec![]);
    }

    #[test]
    fn samesite_none_requires_secure() {
        let none = |secure| CookieInfo { secure, same_site: Some("None".into()), ..cookie_named("embed") };
        assert_eq!(rules(&cookies(&[none(false)], true)), [("cookies.samesite.none-insecure", Severity::Medium)]);
        assert_eq!(cookies(&[none(true)], true), vec![]);
    }

    #[test]
    fn cors_severity_depends_on_credentials() {
        let cors = |origin: &str, credentials, reflects| {
            let info = CorsInfo { allow_origin: Some(origin.into()), allow_credentials: credentials, reflects_origin: reflects };
            cors(&info).map(|f| f.severity)
        };
        assert_eq!(cors("https://webspector.invalid", true, true), Some(Severity::High));
        assert_eq!(cors("https://webspector.invalid", false, true), Some(Severity::Low));
        assert_eq!(cors("*", true, false), Some(Severity::Medium));
        assert_eq!(cors("*", false, false), Some(Severity::Low));
        assert_eq!(cors("https://app.example", true, false), None);
    }

    fn tls_info(days: i32) -> TlsInfo {
        TlsInfo {
            version: "TLS 1.3".into(),
            cipher_suite: "TLS_AES_128_GCM_SHA256".into(),
            alpn: None,
            supports_tls12: true,
            supports_tls13: true,
            trusted: true,
            trust_error: None,
            certificate: Some(CertificateInfo {
                subject: "CN=h".into(),
                issuer: "CN=ca".into(),
                sans: vec![],
                not_before: Default::default(),
                not_after: Default::default(),
                days_until_expiry: days,
                signature_algorithm: "sha256WithRSAEncryption".into(),
                public_key: "RSA 2048 bit".into(),
            }),
            connect_ms: 1.0,
            handshake_ms: 1.0,
        }
    }

    #[test]
    fn certificate_expiry_thresholds() {
        for (days, expected) in [
            (-1, Some(("tls.certificate.expired", Severity::Critical))),
            (0, Some(("tls.certificate.expiring", Severity::High))),
            (6, Some(("tls.certificate.expiring", Severity::High))),
            (7, Some(("tls.certificate.expiring", Severity::Medium))),
            (29, Some(("tls.certificate.expiring", Severity::Medium))),
            (30, None),
        ] {
            assert_eq!(rules(&tls(&tls_info(days))), Vec::from_iter(expected), "{days} days");
        }
    }

    #[test]
    fn untrusted_is_critical_and_not_repeated_for_an_expired_certificate() {
        let untrusted = |days| TlsInfo { trusted: false, ..tls_info(days) };
        assert_eq!(rules(&tls(&untrusted(90))), [("tls.certificate.untrusted", Severity::Critical)]);
        assert_eq!(rules(&tls(&untrusted(-1))), [("tls.certificate.expired", Severity::Critical)]);
    }

    #[test]
    fn weak_keys_signatures_and_old_versions() {
        let certificate = |signature: &str, key: &str| {
            let mut info = tls_info(90);
            let c = info.certificate.as_mut().unwrap();
            (c.signature_algorithm, c.public_key) = (signature.into(), key.into());
            tls(&info).into_iter().map(|f| f.rule).collect::<Vec<_>>()
        };
        assert_eq!(certificate("sha1WithRSAEncryption", "RSA 2048 bit"), ["tls.certificate.weak"]);
        assert_eq!(certificate("sha256WithRSAEncryption", "RSA 1024 bit"), ["tls.certificate.weak"]);
        assert_eq!(certificate("ecdsa-with-SHA256", "EC 256 bit"), [""; 0]);
        let old = TlsInfo { supports_tls13: false, ..tls_info(90) };
        assert_eq!(rules(&tls(&old)), [("tls.version.no-tls13", Severity::Low)]);
    }

    #[test]
    fn slow_ttfb_is_above_800_ms() {
        assert_eq!(timing(800.0), None);
        assert_eq!(timing(801.0).unwrap().severity, Severity::Low);
    }
}
