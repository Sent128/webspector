//! Turns what a scan observed into findings. Pure, so every rule can be tested without a server.

use regex::Regex;
use reqwest::header::HeaderMap;
use std::sync::LazyLock;

use super::parse::{Csp, hsts_max_age, text};
use crate::types::{CertificateInfo, CookieInfo, CorsInfo, Finding, FindingCategory, Severity, TlsInfo};

const HALF_YEAR: u64 = 180 * 24 * 3600;
const SLOW_TTFB_MS: f64 = 800.0;

pub fn finding(
    rule: &str,
    severity: Severity,
    category: FindingCategory,
    title: &str,
    detail: impl Into<String>,
    evidence: Option<String>,
    remediation: &str,
) -> Finding {
    Finding {
        rule: rule.into(),
        severity,
        category,
        title: title.into(),
        detail: detail.into(),
        evidence,
        remediation: (!remediation.is_empty()).then(|| remediation.into()),
        location: None,
    }
}

/// `https` says how the final response arrived.
pub fn headers(map: &HeaderMap, https: bool) -> Vec<Finding> {
    let mut found = Vec::new();
    // Rules about how a browser renders a page matter little for an API or a file.
    let is_page = text(map, "content-type").is_none_or(|t| t.to_ascii_lowercase().contains("html"));
    let page = |severity| if is_page { severity } else { Severity::Info };
    let mut add = |rule: &str, severity, title: &str, detail: &str, evidence, remediation: &str| {
        found.push(finding(rule, severity, FindingCategory::Headers, title, detail, evidence, remediation));
    };

    let policies = Csp::all(map);
    let csp = text(map, "content-security-policy");
    // Every policy applies, so a weakness is real only when all of them have it.
    let every = |weak: fn(&Csp) -> bool| !policies.is_empty() && policies.iter().all(weak);
    if policies.is_empty() {
        let detail = if map.contains_key("content-security-policy-report-only") {
            "มีเพียง Content-Security-Policy-Report-Only ซึ่งรายงานอย่างเดียว ไม่ได้บล็อก script ที่ถูกแทรกเข้ามา"
        } else {
            "ไม่มี Content-Security-Policy header ถ้ามีช่องโหว่ XSS เบราว์เซอร์จะรัน script ของผู้โจมตีได้ทันที"
        };
        add(
            "headers.csp.missing",
            page(Severity::Medium),
            "ไม่มี Content-Security-Policy",
            detail,
            None,
            "เริ่มจาก Content-Security-Policy-Report-Only: default-src 'self' แล้วเปิดบังคับใช้เมื่อไม่มีรายงานผิดพลาด",
        );
    }
    if every(|p| p.script_sources().is_none()) {
        add(
            "headers.csp.scripts-unrestricted",
            page(Severity::Low),
            "CSP ไม่ได้จำกัดแหล่งที่มาของ script",
            "CSP ไม่มีทั้ง script-src และ default-src จึงไม่ช่วยป้องกัน XSS",
            csp.clone(),
            "เพิ่ม script-src หรือ default-src",
        );
    }
    if every(Csp::allows_inline_scripts) {
        add(
            "headers.csp.unsafe-inline",
            page(Severity::Medium),
            "CSP อนุญาต inline script",
            "'unsafe-inline' ทำให้ script ที่ถูกแทรกในหน้าเว็บทำงานได้ CSP จึงแทบไม่ช่วยป้องกัน XSS",
            csp.clone(),
            "ใช้ nonce หรือ hash แทน 'unsafe-inline' ใน script-src",
        );
    }
    if every(Csp::allows_eval) {
        add(
            "headers.csp.unsafe-eval",
            page(Severity::Low),
            "CSP อนุญาต eval()",
            "'unsafe-eval' ให้โค้ดสร้าง script จาก string ได้ ซึ่งเพิ่มช่องทาง XSS",
            csp.clone(),
            "เลิกใช้ eval() และ new Function() แล้วเอา 'unsafe-eval' ออก",
        );
    }
    if every(Csp::allows_any_script_host) {
        add(
            "headers.csp.wildcard",
            page(Severity::Medium),
            "CSP ยอมรับ script จากทุก host",
            "script-src (หรือ default-src) มี *, http:, https: หรือ data: ผู้โจมตีจึงโหลด script จาก host ใดก็ได้",
            csp.clone(),
            "ระบุเฉพาะ host ที่ใช้จริง หรือใช้ nonce ร่วมกับ 'strict-dynamic'",
        );
    }

    if https {
        const FIX: &str = "ตั้ง Strict-Transport-Security: max-age=31536000; includeSubDomains หลังตรวจว่าทุก subdomain ใช้ HTTPS ได้";
        match hsts_max_age(map) {
            None => add(
                "headers.hsts.missing",
                Severity::Medium,
                "ไม่มี HSTS",
                "ไม่มี Strict-Transport-Security ที่ใช้งานได้ ผู้ใช้ที่เข้าผ่าน http:// ครั้งแรกอาจถูกดักหรือลดระดับการเชื่อมต่อ",
                text(map, "strict-transport-security"),
                FIX,
            ),
            Some(age) if age < HALF_YEAR => add(
                "headers.hsts.short",
                Severity::Low,
                "HSTS มีอายุสั้น",
                "max-age ต่ำกว่า 180 วัน เบราว์เซอร์จะลืมการบังคับ HTTPS เร็วเกินไป",
                text(map, "strict-transport-security"),
                FIX,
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
            "เว็บอื่นนำหน้านี้ไปใส่ใน iframe ได้",
            "ไม่มีทั้ง X-Frame-Options ที่ใช้ได้และ CSP frame-ancestors จึงเสี่ยงต่อ clickjacking",
            frame_options,
            "ตั้ง Content-Security-Policy: frame-ancestors 'self' หรือ X-Frame-Options: SAMEORIGIN",
        );
    }
    let nosniff = text(map, "x-content-type-options");
    if !nosniff.as_deref().is_some_and(|v| v.trim().eq_ignore_ascii_case("nosniff")) {
        add(
            "headers.content-type-options.missing",
            Severity::Low,
            "ไม่มี X-Content-Type-Options: nosniff",
            "เบราว์เซอร์อาจเดาชนิดไฟล์เองและรันไฟล์ที่ผู้ใช้อัปโหลดเป็น script",
            nosniff,
            "ตั้ง X-Content-Type-Options: nosniff",
        );
    }
    let referrer = text(map, "referrer-policy");
    if referrer.is_none() {
        add(
            "headers.referrer-policy.missing",
            page(Severity::Low),
            "ไม่มี Referrer-Policy",
            "นโยบายการส่ง URL ต้นทางขึ้นกับค่าเริ่มต้นของเบราว์เซอร์แต่ละรุ่น",
            None,
            "ตั้ง Referrer-Policy: strict-origin-when-cross-origin",
        );
    } else if referrer.as_deref().and_then(|v| v.rsplit(',').next()).is_some_and(|v| v.trim().eq_ignore_ascii_case("unsafe-url")) {
        add(
            "headers.referrer-policy.unsafe",
            page(Severity::Medium),
            "Referrer-Policy ส่ง URL เต็มไปยังเว็บอื่น",
            "unsafe-url ส่ง path และ query string ไปทุกปลายทาง รวมถึงปลายทางที่เป็น http",
            referrer,
            "ตั้ง Referrer-Policy: strict-origin-when-cross-origin",
        );
    }
    if !map.contains_key("permissions-policy") {
        add(
            "headers.permissions-policy.missing",
            page(Severity::Low),
            "ไม่มี Permissions-Policy",
            "ไม่ได้จำกัดการใช้กล้อง ไมโครโฟน และตำแหน่งของหน้าเว็บและ iframe ภายใน",
            None,
            "ปิดความสามารถที่ไม่ได้ใช้ เช่น Permissions-Policy: camera=(), microphone=(), geolocation=()",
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
            "Header เปิดเผยซอฟต์แวร์หรือเวอร์ชันที่ใช้",
            "ผู้โจมตีใช้ข้อมูลนี้ค้นหาช่องโหว่ที่ตรงกับเวอร์ชันได้เร็วขึ้น",
            Some(leaks.join("\n")),
            "ปิดการแสดงเวอร์ชัน เช่น server_tokens off ใน nginx หรือเอา X-Powered-By ออก",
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
        "เว็บสาธารณะ redirect ไปที่อยู่ภายใน",
        "ผู้ใช้จากภายนอกเปิดปลายทางนี้ไม่ได้ และทำให้รู้ที่อยู่ของระบบภายใน แอปไม่ตามไปเพราะปลายทางอยู่ในเครื่องหรือเครือข่ายของคุณ",
        Some(format!("Location: {target}")),
        "แก้ redirect ให้ชี้ไปที่ชื่อโดเมนสาธารณะ",
    )
}

pub fn no_https() -> Finding {
    finding(
        "tls.https.missing",
        Severity::High,
        FindingCategory::Tls,
        "หน้าเว็บส่งผ่าน HTTP ที่ไม่เข้ารหัส",
        "ข้อมูลทั้งหมด รวมถึงรหัสผ่านและ cookie อ่านและแก้ไขได้ระหว่างทาง",
        None,
        "เปิด HTTPS แล้ว redirect ทุก request จาก http:// ไป https://",
    )
}

pub fn tls(info: &TlsInfo) -> Vec<Finding> {
    let mut found = Vec::new();
    let mut add = |rule: &str, severity, title: &str, detail: String, evidence, remediation: &str| {
        found.push(finding(rule, severity, FindingCategory::Tls, title, detail, evidence, remediation));
    };
    let certificate = info.certificate.as_ref();
    let expired = certificate.is_some_and(|c| c.days_until_expiry < 0);
    if let Some(c) = certificate {
        let until = c.not_after.format("%Y-%m-%d %H:%M UTC");
        let expiring = |severity| (severity, format!("เหลือ {} วัน (หมดอายุ {until})", c.days_until_expiry));
        const RENEW: &str = "ต่ออายุ certificate และตรวจว่าระบบต่ออายุอัตโนมัติทำงาน";
        match c.days_until_expiry {
            ..0 => add(
                "tls.certificate.expired",
                Severity::Critical,
                "Certificate หมดอายุแล้ว",
                format!("หมดอายุเมื่อ {until} เบราว์เซอร์จะขึ้นหน้าเตือนและผู้ใช้เข้าเว็บไม่ได้ตามปกติ"),
                info.trust_error.clone(),
                RENEW,
            ),
            days @ 0..30 => {
                let (severity, detail) = expiring(if days < 7 { Severity::High } else { Severity::Medium });
                add("tls.certificate.expiring", severity, "Certificate ใกล้หมดอายุ", detail, None, RENEW);
            }
            _ => {}
        }
        if let Some(weakness) = weakness(c) {
            add(
                "tls.certificate.weak",
                Severity::High,
                "Certificate ใช้อัลกอริทึมที่อ่อนเกินไป",
                weakness,
                Some(format!("{}, {}", c.public_key, c.signature_algorithm)),
                "ออก certificate ใหม่ด้วย ECDSA P-256 หรือ RSA 2048 bit ขึ้นไป และลายเซ็น SHA-256",
            );
        }
    }
    if !info.trusted && !expired {
        add(
            "tls.certificate.untrusted",
            Severity::Critical,
            "ระบบปฏิบัติการไม่เชื่อถือ certificate นี้",
            "ผู้ใช้จะเห็นหน้าเตือน และแยกไม่ออกว่ากำลังคุยกับ server จริงหรือถูกดักกลางทาง".into(),
            info.trust_error.clone(),
            "ใช้ certificate จาก CA ที่เชื่อถือได้ ตรงกับชื่อ host และส่ง intermediate certificate ให้ครบ",
        );
    }
    if info.supports_tls12 && !info.supports_tls13 {
        add(
            "tls.version.no-tls13",
            Severity::Low,
            "ไม่รองรับ TLS 1.3",
            "Server ใช้ได้ถึง TLS 1.2 เท่านั้น แอปนี้ทดสอบ TLS 1.0 และ 1.1 ไม่ได้ จึงบอกไม่ได้ว่ายังเปิดอยู่หรือไม่".into(),
            None,
            "เปิด TLS 1.3 และตรวจในการตั้งค่า server ว่าปิด TLS 1.0 และ 1.1 แล้ว",
        );
    }
    found
}

fn weakness(certificate: &CertificateInfo) -> Option<String> {
    let signature = certificate.signature_algorithm.to_ascii_lowercase();
    if signature.contains("sha1") || signature.contains("md5") {
        return Some(format!("ลายเซ็น {} ปลอมแปลงได้ในทางปฏิบัติ", certificate.signature_algorithm));
    }
    let bits: u32 = certificate.public_key.strip_prefix("RSA ")?.split(' ').next()?.parse().ok()?;
    (bits < 2048).then(|| format!("กุญแจ RSA {bits} bit สั้นกว่า 2048 bit ที่เป็นขั้นต่ำ"))
}

pub fn cookies(cookies: &[CookieInfo], https: bool) -> Vec<Finding> {
    static SESSION: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)sess|(^|[._-])sid($|[._-])|auth|token|jwt|login|remember").expect("static regex")
    });
    static CSRF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)csrf|xsrf").expect("static regex"));
    let same_site = |c: &CookieInfo| c.same_site.as_deref().unwrap_or_default().to_ascii_lowercase();

    let mut found = Vec::new();
    let mut add = |rule: &str, normal, session, title: &str, detail: &str, remediation: &str, lacks: &dyn Fn(&CookieInfo) -> bool| {
        let names: Vec<_> = cookies.iter().filter(|c| lacks(c)).map(|c| c.name.as_str()).collect();
        if names.is_empty() {
            return;
        }
        let is_session = |name: &&str| SESSION.is_match(name) && !CSRF.is_match(name);
        let severity = if names.iter().any(is_session) { session } else { normal };
        let shown: Vec<_> = names.iter().map(|n| if n.is_empty() { "(ไม่มีชื่อ)" } else { n }).collect();
        found.push(finding(rule, severity, FindingCategory::Cookies, title, detail, Some(shown.join(", ")), remediation));
    };
    if https {
        add(
            "cookies.secure.missing",
            Severity::Low,
            Severity::Medium,
            "Cookie ไม่มี Secure",
            "เบราว์เซอร์จะส่ง cookie นี้ผ่าน http:// ด้วย ผู้ที่ดักเครือข่ายจึงอ่านได้",
            "เพิ่ม Secure",
            &|c| !c.secure && same_site(c) != "none",
        );
    }
    add(
        "cookies.samesite.none-insecure",
        Severity::Medium,
        Severity::Medium,
        "Cookie ใช้ SameSite=None โดยไม่มี Secure",
        "เบราว์เซอร์รุ่นปัจจุบันปฏิเสธ cookie แบบนี้ ระบบ login หรือ embed อาจใช้ไม่ได้",
        "เพิ่ม Secure หรือเปลี่ยนเป็น SameSite=Lax",
        &|c| !c.secure && same_site(c) == "none",
    );
    add(
        "cookies.httponly.missing",
        Severity::Info,
        Severity::Medium,
        "Cookie ไม่มี HttpOnly",
        "JavaScript อ่าน cookie นี้ได้ ถ้ามี XSS ค่าใน cookie จะถูกขโมย",
        "เพิ่ม HttpOnly ถ้าโค้ดฝั่งหน้าเว็บไม่ต้องอ่าน cookie นี้",
        &|c| !c.http_only && !CSRF.is_match(&c.name),
    );
    add(
        "cookies.samesite.missing",
        Severity::Info,
        Severity::Low,
        "Cookie ไม่ได้ระบุ SameSite",
        "เบราว์เซอร์บางรุ่นจะส่ง cookie นี้ไปกับ request จากเว็บอื่น ซึ่งเปิดทางให้ CSRF",
        "ระบุ SameSite=Lax หรือ Strict",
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
            "CORS ยอมรับทุก Origin พร้อม credentials",
            "Server ตอบ Origin ที่ไม่รู้จักกลับมาและอนุญาต cookie เว็บใดก็ได้จึงอ่านข้อมูลของผู้ใช้ที่ login อยู่ได้",
        ),
        (true, _, false) => (
            "cors.reflected-origin",
            Severity::Low,
            "CORS ตอบกลับ Origin ใดก็ได้",
            "ทุกเว็บอ่าน response นี้ได้ (ไม่รวม cookie) มีผลเท่ากับการตั้งเป็น *",
        ),
        (false, true, true) => (
            "cors.wildcard.credentials",
            Severity::Medium,
            "CORS ใช้ * คู่กับ credentials",
            "เบราว์เซอร์ปฏิเสธคู่นี้ การเรียกข้าม origin พร้อม cookie จึงใช้ไม่ได้ และแสดงว่านโยบาย CORS ยังไม่ได้ออกแบบไว้",
        ),
        (false, true, false) => (
            "cors.wildcard",
            Severity::Low,
            "CORS เปิดให้ทุกเว็บอ่าน response",
            "ใช้ได้กับข้อมูลสาธารณะเท่านั้น ตรวจว่า endpoint นี้ไม่มีข้อมูลเฉพาะผู้ใช้",
        ),
        _ => return None,
    };
    let fix = "ตรวจ Origin กับรายชื่อที่อนุญาต และตอบกลับเฉพาะ Origin ที่อยู่ในรายชื่อ";
    Some(finding(rule, severity, FindingCategory::Cors, title, detail, Some(evidence), fix))
}

pub fn timing(median_ttfb_ms: f64) -> Option<Finding> {
    (median_ttfb_ms > SLOW_TTFB_MS).then(|| {
        finding(
            "performance.ttfb.slow",
            Severity::Low,
            FindingCategory::Performance,
            "Server ตอบช้า",
            format!("ค่ามัธยฐานของ TTFB คือ {median_ttfb_ms:.0} ms (เกณฑ์ {SLOW_TTFB_MS:.0} ms) วัดจากเครื่องนี้ จึงรวมเวลาของเครือข่ายด้วย"),
            None,
            "ดู trace ของ endpoint นี้ และพิจารณา cache หรือ CDN",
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
