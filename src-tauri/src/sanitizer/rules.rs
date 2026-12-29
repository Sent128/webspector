//! Built-in redaction rules, highest priority first.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use crate::types::RedactionKind::{self, *};

/// Rejects matches the pattern alone cannot rule out, such as a card number failing Luhn.
type Accept = fn(&str) -> bool;

pub struct Rule {
    pub kind: RedactionKind,
    pattern: Regex,
    accept: Accept,
}

impl Rule {
    pub fn new(kind: RedactionKind, pattern: Regex, accept: Accept) -> Self {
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
/// `DB_PASS` and `dbPass`, but not `bypass` or `passenger`.
const PASS_NAME: &str = r"(?:(?:\b|_)(?i:pass|pw)\b|[a-z](?:Pass|Pw)\b)";
/// A string literal. One of its groups holds the content.
const QUOTED: &str = r#"[a-zA-Z]{0,2}(?:"((?:[^"\\\n]|\\.)+)"|'((?:[^'\\\n]|\\.)+)'|`([^`\n]+)`)"#;
/// What can stand before a setting on its line: indent, list dash, diff sign or comment sign.
const LINE: &str = r"(?m)^[\s+\-#/;*>]*";
/// Where a number or key may start. A plain `\b` misses Thai text, `_` and escapes such as `\n`.
const START: &str = r"(?:(?-u:\b)|_|\\[nrt]|%[0-9A-Fa-f]{2})";
const END: &str = r"(?:(?-u:\b)|_)";

pub static BUILTIN: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    let any: Accept = |_| true;
    let name = format!(r"(?:(?i:{SECRET_NAME})[\w.-]*|{PASS_NAME})");
    // `name: X` in YAML, `"key": "X"` in JSON and `ParameterKey = X` in between.
    let key_is_secret = format!(r#"\w*(?i:name|key)\\?["']?\s*[:=]\s*\\?["']?[\w.-]*(?:(?i:{SECRET_NAME})[\w.-]*|(?i:\b|[_.-])(?i:pass|pw|token|key|salt)\b)"#);
    let of_type = r"(?::\s*[\w.]+(?:[\[<][\w.,| ]*[\]>])?(?:\s*\|\s*[\w.]+)*)?";
    let table: Vec<(RedactionKind, String, Accept)> = vec![
        (PrivateKey, r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----".into(), any),
        // Cut off before END, as happens in truncated logs.
        (PrivateKey, r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----(?:[A-Za-z0-9+/=\s]|\\[nr])*".into(), any),
        // The scheme stays readable because it names the engine.
        (ConnectionString, r#"\b[a-zA-Z][a-zA-Z0-9+.-]*://([^\s/:@"'<>]*:[^\s@"'<>]+@[^\s"'<>]+)"#.into(), has_literal_password),
        (ConnectionString, r#"(?i)\b(?:Server|Data Source|Host)=[^\n"']*?\b(?:Password|Pwd)=[^\s"']+"#.into(), any),
        (Jwt, format!(r"{START}(eyJ[A-Za-z0-9_-]{{8,}}\.[A-Za-z0-9_-]{{8,}}(?:\.[A-Za-z0-9_-]*)?)"), any),
        (AwsCredential, format!(r"{START}((?:AKIA|ASIA|AROA|AIDA|AGPA|ANPA|ANVA|ABIA|ACCA)[A-Z0-9]{{16}}){END}"), any),
        (AwsCredential, r#"(?i)aws[\w.-]{0,20}(?:secret|session)[\w.-]{0,30}\\?["']?\s*(?:=>|:=|=|:)\s*\\?["']?([A-Za-z0-9/+=]{40,})"#.into(), any),
        (ApiKey, format!("{START}({})", [
            r"sk-[A-Za-z0-9_-]{16,}", r"gh[pousr]_[A-Za-z0-9]{20,}", r"github_pat_[A-Za-z0-9_]{20,}",
            r"glpat-[A-Za-z0-9_-]{16,}", r"xox[abeoprs]-[A-Za-z0-9-]{10,}", r"xapp-[A-Za-z0-9-]{10,}",
            r"AIza[0-9A-Za-z_-]{30,}", r"ya29\.[A-Za-z0-9_-]{20,}", r"(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}",
            r"whsec_[A-Za-z0-9+/=]{16,}", r"npm_[A-Za-z0-9]{30,}", r"pypi-[A-Za-z0-9_-]{20,}",
            r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}", r"dop_v1_[a-f0-9]{40,}", r"hf_[A-Za-z0-9]{20,}",
            r"sntry[su]_[A-Za-z0-9_+/=-]{20,}", r"hooks\.slack\.com/services/[A-Za-z0-9/]+",
        ].join("|")), any),
        (ApiKey, r"(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{8,})".into(), any),
        // nginx separates the header name and its value with a space.
        (ApiKey, r#"(?i)\bauthorization\\?["']?(?:\s*[:=,]\s*|\s+["'])\\?["']?(?:basic|token|digest|apikey)\s+([^\s"'\\]+)"#.into(), any),
        (ApiKey, r"(?i)\bbasic\s+([A-Za-z0-9+/]{6,}={0,2})".into(), is_basic_credential),
        (Cookie, r#"(?i)\b(?:set-)?cookie\\?["']?\s*:\s*\\?["']?([^\r\n"'\\]*=[^\r\n"'\\]*)"#.into(), any),

        // Settings files. The value is the whole rest of the line, because it may hold any character.
        (Password, format!(r#"{LINE}["']?(?:export\s+|ENV\s+|ARG\s+)?(?:[A-Z0-9_]*(?i:{SECRET_NAME})[A-Z0-9_]*|(?:[A-Z0-9_]*_)?(?:PASS|TOKEN|KEY|PW|SALT))=([^\r\n]+)"#), is_literal_secret),
        (Password, format!(r"{LINE}ENV\s+[A-Z0-9_]*(?i:{SECRET_NAME})[A-Z0-9_]*[ \t]+([^\r\n]+)"), is_literal_secret),
        (Password, format!(r"{LINE}[\w.-]*(?i:{SECRET_NAME})[\w.-]*:[ \t]+([^\r\n]+)"), is_literal_secret),
        (Password, format!(r"{LINE}(?:[\w.-]*_)?(?i:pass|pw):[ \t]+([^\r\n]+)"), is_literal_with_letters),
        // `a.b.password=` is a properties file. Without the dot it may also be an argument in code,
        // which has brackets.
        (Password, format!(r#"{LINE}[\w-]+\.[\w.-]*(?i:{SECRET_NAME})[\w.-]*=([^\s"'`][^\r\n]*)"#), is_literal_secret),
        (Password, format!(r#"{LINE}[\w-]*(?i:{SECRET_NAME})[\w-]*=([^\s"'`][^\r\n()]*)\r?$"#), is_literal_secret),
        // First line of a YAML block value.
        (Password, format!(r"(?i:{SECRET_NAME})[\w.-]*:[ \t]*[|>][-+]?[ \t]*\r?\n[ \t]*([^\r\n]+)"), is_literal_secret),

        // Name and value under separate keys: Kubernetes, ECS, Terraform, CloudFormation, XML.
        (Password, format!(r#"{key_is_secret}\\?["']?\s*[,;]?\s*\\?["']?\w*(?i:value|default)\\?["']?\s*[:=]\s*(?:\\"(.+?)\\"|{QUOTED}|([^\s"'`{{}}\[\]][^\r\n"'}}]*))"#), is_literal_secret),
        (Password, format!(r#"\w*(?i:value|default)\\?["']?\s*[:=]\s*(?:\\"(.+?)\\"|{QUOTED}|([^\s"'`,;{{}}]+))\s*,?\s*\\?["']?{key_is_secret}"#), is_literal_secret),
        (Password, format!(r#"variable\s+"[^"\n]*(?:(?i:{SECRET_NAME})|[_-](?i:pass|token|key))[^"\n]*"\s*\{{[^}}]*?\bdefault\s*=\s*{QUOTED}"#), is_literal_secret),
        (Password, format!(r"<[\w:.-]*(?i:{SECRET_NAME})[\w:.-]*(?:\s[^<>\n]*)?>([^<>\n]+)</"), is_literal_secret),
        (Password, format!(r#"(?i:name|key)=["'][\w.-]*(?i:{SECRET_NAME})[\w.-]*["'][^<>\n]*>([^<>\n]+)</"#), is_literal_secret),

        // Code. A type, a wrapper or a lookup may stand between the name and the literal.
        (Password, format!(r"{name}[?!]?\s*{of_type}\s*=\s*(?:new\s+)?(?:[\w.]*(?:Secret\w*|SecureString|Field|of|from|Some|String|str|bytes)\(\s*(?:\w+\s*=\s*)?)?{QUOTED}"), is_literal_secret),
        (Password, format!(r#"{name}["']?(?:[^\n"'`;{{}}]|[\[(]\s*["'][\w.-]+["']\s*[\])]){{0,80}}?(?:\|\||\?\?=?|\?:|\bor\b)\s*{QUOTED}"#), is_literal_secret),
        (Password, format!(r#"\w\(\s*["'][\w.-]*{name}["']\s*,\s*(?:\w+\s*=\s*)?{QUOTED}"#), is_literal_secret),
        (Password, format!(r#"{name}["']?\]?\s*{of_type}\s*(?:=>|=|:)\s*[\w.:]+\(\s*["'][^"'\n]*["']\s*,\s*{QUOTED}"#), is_literal_secret),
        (Password, format!(r"\$\{{[\w.-]*(?:{name}(?::-|:=|:|=)([^?}}=+-][^}}]*)|(?i:{SECRET_NAME})[A-Z0-9_]*-([^}}]+))\}}"), any),
        (Password, format!(r#"(?i:{SECRET_NAME})[\w.-]*(?:\\?["'])?\]?\s*(?:=>|:=|=|:)(?:\s*(?:\\"(.+?)\\"|{QUOTED})|[ \t]*(\$\{{[^}}\n]*\}}|[^\s"'`,;&}}{{)\]\\]+))"#), is_literal_secret),
        (Password, format!(r#"{PASS_NAME}(?:\\?["'])?\]?\s*(?:=>|:=|=|:)(?:\s*(?:\\"(.+?)\\"|{QUOTED})|[ \t]*(\$\{{[^}}\n]*\}}|[^\s"'`,;&}}{{)\]\\]+))"#), is_literal_with_letters),
        (Password, r#"(?i)[?&\s,;"'](?:[\w-]*token|sig|signature|key)\\?["']?\s*[=:]\s*\\?["']?([A-Za-z0-9._~+/=%-]{8,})"#.into(), is_token_value),
        (Password, format!(r"(?i)--?(?:{SECRET_NAME}|token|pass)[= ]+([^\s]+)"), is_literal_secret),
        (Password, r#"(?:\s-u|--(?:proxy-)?user)[ =]*["']?[^\s:"'/]+:([^\s"']+)"#.into(), is_literal_with_letters),
        (Password, r#"\$(?:apr1|2[abxy]|5|6|y|argon2(?:id|i|d)|scrypt)\$[^\s:"'<>]+"#.into(), any),

        (Email, r"[A-Za-z0-9._%+-]+(?:@|%40)[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}".into(), any),
        // The usual groupings come first, so digits that follow a card number cannot join it.
        (CreditCard, format!(r"{START}(\d{{4}}[ -]\d{{4}}[ -]\d{{4}}[ -]\d{{4}}){END}"), is_card),
        (CreditCard, format!(r"{START}(3[47]\d\d[ -]?\d{{6}}[ -]?\d{{5}}){END}"), is_card),
        (CreditCard, format!(r"{START}(\d{{13,19}}){END}"), is_card),
        (CreditCard, format!(r"{START}(\d(?:[ -]?\d){{12,18}}){END}"), is_card),
        // About 1 in 10 millisecond timestamps also pass this checksum. Losing one is cheaper than
        // sending an id number out.
        (NationalId, format!(r"{START}(\d[ -]?\d{{4}}[ -]?\d{{5}}[ -]?\d{{2}}[ -]?\d){END}"), is_thai_id),
        (NationalId, format!(r"{START}(\d{{3}}-\d{{2}}-\d{{4}}){END}"), any),
        (Phone, format!(r"(?:(\+66[ -]?[689]\d[ -]?\d{{3}}[ -]?\d{{4}})|{START}((?:66|0)[ -]?[689]\d[ -]?\d{{3}}[ -]?\d{{4}})){END}"), any),
        (Phone, format!(r"(?:(\+66[ -]?[2-7][ -]\d{{3}}[ -]\d{{3,4}})|{START}(0[2-7][ -]\d{{3}}[ -]\d{{3,4}})){END}"), any),
        (Phone, format!(r"(\+\d{{1,3}}[ -]?\(?\d{{1,4}}\)?(?:[ -]?\d{{2,4}}){{2,4}}){END}"), any),
        (Phone, format!(r"((?:\(\d{{3}}\) ?|(?-u:\b)\d{{3}}[-.])\d{{3}}[-.]\d{{4}}){END}"), any),
        (InternalIp, format!(r"{START}((?:10|127|169|172|192|100)(?:\.\d{{1,3}}){{3}}){END}"), is_internal_v4),
        (InternalIp, r"(?i)\bf[cde][0-9a-f]{2}:[0-9a-f:]+".into(), is_internal_v6),
        (HighEntropy, r"[A-Za-z0-9+/_=-]{24,}".into(), is_random),
    ];
    table
        .into_iter()
        .map(|(kind, pattern, accept)| Rule::new(kind, Regex::new(&pattern).unwrap_or_else(|e| panic!("built-in {kind:?} rule: {e}")), accept))
        .collect()
});

/// Every value under `data` of a Kubernetes `Secret`, whatever its key is called.
pub fn secret_manifest_values(text: &str) -> Vec<Range<usize>> {
    static KIND: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?m)^kind:\s*["']?Secret["']?\s*(?:#.*)?$"#).expect("static regex"));
    static DATA: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:data|stringData):\s*$").expect("static regex"));
    static KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"^\s+(?:["']?[\w.-]+["']?:(?:\s+|$))?"#).expect("static regex"));
    let mut found = Vec::new();
    if !KIND.is_match(text) { return found; }
    let mut start = 0;
    for document in text.split_inclusive("\n---") {
        let mut at = start;
        start += document.len();
        if !KIND.is_match(document) { continue; }
        let mut in_data = false;
        for line in document.split_inclusive('\n') {
            let (from, shown) = (at, line.trim_end());
            at += line.len();
            if !line.starts_with([' ', '\t']) && !shown.is_empty() { in_data = DATA.is_match(shown); continue; }
            let key = KEY.find(shown).map_or(0, |m| m.end());
            if in_data && key < shown.len() && is_literal_secret(&shown[key..]) { found.push(from + key..from + shown.len()); }
        }
    }
    found
}

/// False for references and type names, which hold no secret and matter to code analysis.
fn is_literal_secret(value: &str) -> bool {
    static REFERENCE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r#"^["'`]?(?:"#,
            // Environment and template references without a default value of their own.
            r"\$\{[^}:]*(?::(?:\?[^}]*|[-=+]?))?\}|\$\{(?:env|ssm|self|cf|opt|param|sls|aws|vault|secretsmanager|file)[:(][^},]*\}",
            r"|\$\([^)]*\)|\$[A-Za-z_]\w*|\{\{[^}]*\}\}|<[^>]*>|%[A-Z_]+%",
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

/// For names such as `pass`, which also stand for a count or a user id.
fn is_literal_with_letters(value: &str) -> bool { value.chars().any(char::is_alphabetic) && is_literal_secret(value) }

/// `Basic` is also an ordinary word, so check that the rest decodes to `user:password`.
fn is_basic_credential(value: &str) -> bool {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD_NO_PAD.decode(value.trim_end_matches('=')).is_ok_and(|b| b.contains(&b':'))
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
