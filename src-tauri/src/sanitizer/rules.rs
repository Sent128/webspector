//! Built-in redaction rules, highest priority first.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use crate::types::RedactionKind::{self, *};

pub struct Rule {
    pub kind: RedactionKind,
    pattern: Regex,
    /// Rejects matches the pattern alone cannot rule out, such as a card number failing Luhn.
    accept: fn(&str) -> bool,
}

impl Rule {
    pub fn new(kind: RedactionKind, pattern: Regex, accept: fn(&str) -> bool) -> Self {
        Self { kind, pattern, accept }
    }

    /// The span to hide: the first capture group that matched, or the whole match.
    pub fn matches<'a>(&'a self, text: &'a str) -> impl Iterator<Item = Range<usize>> + 'a {
        self.pattern.captures_iter(text).filter_map(move |c| {
            let m = c.iter().skip(1).flatten().next().or_else(|| c.get(0))?;
            (!m.is_empty() && (self.accept)(m.as_str())).then(|| m.range())
        })
    }
}

pub fn label(kind: RedactionKind) -> &'static str {
    match kind {
        PrivateKey => "PRIVATE_KEY",
        AwsCredential => "AWS_CREDENTIAL",
        Jwt => "JWT",
        ApiKey => "API_KEY",
        Password => "PASSWORD",
        ConnectionString => "CONNECTION_STRING",
        HighEntropy => "HIGH_ENTROPY",
        Cookie => "COOKIE",
        Email => "EMAIL",
        Phone => "PHONE",
        InternalIp => "INTERNAL_IP",
        NationalId => "NATIONAL_ID",
        CreditCard => "CREDIT_CARD",
        Custom => "CUSTOM",
    }
}

/// Names whose value is a secret.
const SECRET_NAME: &str = r"(?:passw(?:or)?d|passwd|passphrase|pwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|encryption[_-]?key|signing[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|bot[_-]?token|session[_-]?(?:id|token|key)|credentials?)";

pub static BUILTIN: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    let any: fn(&str) -> bool = |_| true;
    let table: Vec<(RedactionKind, String, fn(&str) -> bool)> = vec![
        (PrivateKey, r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----".into(), any),
        // Cut off before END, as happens in truncated logs.
        (PrivateKey, r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----(?:[A-Za-z0-9+/=\s]|\\[nr])*".into(), any),
        // The scheme stays readable because it names the engine.
        (ConnectionString, r#"\b[a-zA-Z][a-zA-Z0-9+.-]*://([^\s/:@"'<>]*:[^\s@"'<>]+@[^\s"'<>]+)"#.into(), has_literal_password),
        (ConnectionString, r#"(?i)\b(?:Server|Data Source|Host)=[^\n"']*?\b(?:Password|Pwd)=[^\s"']+"#.into(), any),
        (Jwt, r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?".into(), any),
        (AwsCredential, r"\b(?:AKIA|ASIA|AROA|AIDA|AGPA|ANPA|ANVA|ABIA|ACCA)[A-Z0-9]{16}\b".into(), any),
        (AwsCredential, r#"(?i)aws[\w.-]{0,20}(?:secret|session)[\w.-]{0,30}\\?["']?\s*(?:=>|:=|=|:)\s*\\?["']?([A-Za-z0-9/+=]{40,})"#.into(), any),
        (ApiKey, [
            r"\bsk-[A-Za-z0-9_-]{16,}", r"\bgh[pousr]_[A-Za-z0-9]{20,}", r"\bgithub_pat_[A-Za-z0-9_]{20,}",
            r"\bglpat-[A-Za-z0-9_-]{16,}", r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}", r"\bxapp-[A-Za-z0-9-]{10,}",
            r"\bAIza[0-9A-Za-z_-]{30,}", r"\bya29\.[A-Za-z0-9_-]{20,}", r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}",
            r"\bwhsec_[A-Za-z0-9+/=]{16,}", r"\bnpm_[A-Za-z0-9]{30,}", r"\bpypi-[A-Za-z0-9_-]{20,}",
            r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}", r"\bdop_v1_[a-f0-9]{40,}", r"\bhf_[A-Za-z0-9]{20,}",
            r"\bsntry[su]_[A-Za-z0-9_+/=-]{20,}", r"\bhooks\.slack\.com/services/[A-Za-z0-9/]+",
        ].join("|"), any),
        (ApiKey, r"(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{8,})".into(), any),
        (ApiKey, r#"(?i)\bauthorization\\?["']?\s*[:=]\s*\\?["']?(?:basic|token|digest|apikey)\s+([^\s"'\\]+)"#.into(), any),
        (Cookie, r#"(?i)\b(?:set-)?cookie\\?["']?\s*:\s*\\?["']?([^\r\n"'\\]*=[^\r\n"'\\]*)"#.into(), any),
        // Whole rest of the line for `.env` files, whose values may hold any character.
        (Password, format!(r"(?m)^\s*(?:export\s+|ENV\s+|ARG\s+|-\s+)?[A-Z0-9_]*(?i:{SECRET_NAME})[A-Z0-9_]*=([^\r\n]+)"), is_literal_secret),
        (Password, format!(r"(?mi)^\s*(?:-\s+)?[\w.-]*{SECRET_NAME}[\w.-]*:[ \t]+([^\r\n]+)"), is_literal_secret),
        (Password, format!(r#"(?i){SECRET_NAME}[\w.-]*(?:\\?["'])?\]?\s*(?:=>|:=|=|:)\s*(?:\\"(.+?)\\"|"((?:[^"\\\n]|\\.)+)"|'((?:[^'\\\n]|\\.)+)'|`([^`\n]+)`|(\$\{{[^}}\n]*\}}|[^\s"'`,;&}}{{)\]\\]+))"#), is_literal_secret),
        (Password, r#"(?i)[?&\s,;"'](?:[\w-]*token|sig|signature|key)\\?["']?\s*[=:]\s*\\?["']?([A-Za-z0-9._~+/=%-]{8,})"#.into(), is_token_value),
        (Password, format!(r"(?i)--?(?:{SECRET_NAME}|token)[= ]+([^\s]+)"), is_literal_secret),
        (Email, r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}".into(), any),
        (CreditCard, r"\b\d(?:[ -]?\d){12,18}\b".into(), is_card),
        // About 1 in 10 millisecond timestamps also pass this checksum. Losing one is cheaper than
        // sending an id number out.
        (NationalId, r"\b\d[ -]?\d{4}[ -]?\d{5}[ -]?\d{2}[ -]?\d\b".into(), is_thai_id),
        (NationalId, r"\b\d{3}-\d{2}-\d{4}\b".into(), any),
        (Phone, r"(?:\+66|\b66|\b0)[ -]?[689]\d[ -]?\d{3}[ -]?\d{4}\b".into(), any),
        (Phone, r"(?:\+66[ -]?|\b0)[2-7][ -]\d{3}[ -]\d{3,4}\b".into(), any),
        (Phone, r"\+\d{1,3}[ -]?\(?\d{1,4}\)?(?:[ -]?\d{2,4}){2,4}\b".into(), any),
        (Phone, r"(?:\(\d{3}\) ?|\b\d{3}[-.])\d{3}[-.]\d{4}\b".into(), any),
        (InternalIp, r"\b(?:10|127|169|172|192|100)(?:\.\d{1,3}){3}\b".into(), is_internal_v4),
        (InternalIp, r"(?i)\bf[cde][0-9a-f]{2}:[0-9a-f:]+".into(), is_internal_v6),
        (HighEntropy, r"[A-Za-z0-9+/_=-]{24,}".into(), is_random),
    ];
    table
        .into_iter()
        .map(|(kind, pattern, accept)| Rule::new(kind, Regex::new(&pattern).expect("built-in rule compiles"), accept))
        .collect()
});

/// False for references and type names, which hold no secret and matter to code analysis.
fn is_literal_secret(value: &str) -> bool {
    static REFERENCE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r#"^["'`]?(?:"#,
            // Environment, template and secret-manager references.
            r"\$\{[^}]*\}|\$\([^)]*\)|\$[A-Za-z_]\w*|\{\{[^}]*\}\}|<[^>]*>|%[A-Z_]+%",
            // Reads from a well-known object.
            r"|(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|System\.getenv|std::env|env|ENV|getenv|req|request|ctx|self|this|config|settings|options|opts|props|var|local|data|module|secrets)(?:\.|\[|\(|::)[\w.\[\]()'\x22:$?!-]*",
            // Types, literals and block openers.
            r"|(?i:string|str|text|number|int|bool|boolean|any|unknown|null|nil|none|undefined|true|false|optional|required|bytes)(?:\s*[|?=\[(<].*)?|[|>][-+]?|\{|\[",
            r#")["'`]?[\s;,)}\]]*$"#,
        ))
        .expect("static regex")
    });
    !REFERENCE.is_match(value.trim())
}

/// `shop:${DB_PASSWORD}@db/shop` holds no secret and shows which service talks to which.
fn has_literal_password(userinfo_and_rest: &str) -> bool {
    let userinfo = userinfo_and_rest.rsplit_once('@').map_or(userinfo_and_rest, |(u, _)| u);
    userinfo.split_once(':').is_none_or(|(_, password)| is_literal_secret(password))
}

/// `token=` and `key=` are too common to redact short or purely numeric values.
fn is_token_value(value: &str) -> bool {
    value.chars().any(|c| c.is_ascii_digit()) && value.chars().any(|c| c.is_ascii_alphabetic()) && is_literal_secret(value)
}

fn digits(s: &str) -> Vec<u32> { s.chars().filter_map(|c| c.to_digit(10)).collect() }

fn is_card(s: &str) -> bool {
    let d = digits(s);
    let prefix = |n: usize| d[..n].iter().fold(0, |a, x| a * 10 + x);
    let issuer_ok = match d.len() {
        13 | 19 if d[0] == 4 => true,
        15 => matches!(prefix(2), 34 | 37),
        16 => d[0] == 4 || matches!(prefix(2), 51..=55 | 35 | 62 | 64 | 65) || prefix(4) == 6011 || matches!(prefix(4), 2221..=2720),
        17..=19 => prefix(2) == 62,
        _ => false,
    };
    let luhn: u32 = d.iter().rev().enumerate().map(|(i, &x)| if i % 2 == 0 { x } else { let y = x * 2; if y > 9 { y - 9 } else { y } }).sum();
    issuer_ok && luhn % 10 == 0
}

fn is_thai_id(s: &str) -> bool {
    let d = digits(s);
    let sum: u32 = d.iter().take(12).enumerate().map(|(i, x)| x * (13 - i as u32)).sum();
    d.len() == 13 && (1..=8).contains(&d[0]) && (11 - sum % 11) % 10 == d[12]
}

fn is_internal_v4(s: &str) -> bool {
    s.parse::<Ipv4Addr>().is_ok_and(|ip| {
        let [a, b, ..] = ip.octets();
        ip.is_private() || ip.is_link_local() || (a == 100 && (64..128).contains(&b))
    })
}

fn is_internal_v6(s: &str) -> bool {
    s.trim_end_matches(':').parse::<Ipv6Addr>().is_ok_and(|ip| ip.is_unique_local() || ip.is_unicast_link_local())
}

/// Looks generated: mixed character classes and high Shannon entropy. Hex-only strings are left
/// alone because commit ids and digests are useful evidence, and real hex keys sit next to a
/// secret-looking name that an earlier rule catches.
fn is_random(s: &str) -> bool {
    let has = |f: fn(&char) -> bool| s.chars().filter(f).count();
    if has(char::is_ascii_digit) < 2 || has(char::is_ascii_uppercase) < 2 || has(char::is_ascii_lowercase) < 2 { return false; }
    if s.matches('/').count() >= 2 && s.split('/').all(|p| p.len() < 20) { return false; }
    let mut freq = [0u32; 128];
    for b in s.bytes() { freq[b as usize] += 1; }
    let n = s.len() as f64;
    let entropy: f64 = freq.iter().filter(|&&c| c > 0).map(|&c| { let p = f64::from(c) / n; -p * p.log2() }).sum();
    entropy >= 4.2
}
