use super::*;
use crate::types::RedactionKind::*;

fn clean(text: &str) -> (String, Vec<RedactionCount>) {
    let mut t = Tally::default();
    let out = Sanitizer::new(&[]).unwrap().clean(text, &mut t);
    (out.as_str().to_owned(), t.counts())
}

/// (kind, text, the part that must not survive)
const LEAKS: &[(RedactionKind, &str, &str)] = &[
    (PrivateKey, "x\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA7\nabc\n-----END RSA PRIVATE KEY-----\ny", "MIIEpAIBAAKCAQEA7"),
    (PrivateKey, r#"{"key":"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n"#, "MIIEvQIBADANBg"),
    (ConnectionString, "DB: postgres://admin:s3cr3t@db.internal:5432/app failed", "s3cr3t"),
    (ConnectionString, "postgres://admin:p/ss@db:5432/app", "p/ss"),
    (ConnectionString, "Server=db1;Database=x;User Id=sa;Password=Sup3r!;", "Sup3r!"),
    (Jwt, "got eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9P expired", "eyJzdWIi"),
    (AwsCredential, "id AKIAIOSFODNN7EXAMPLE used", "AKIAIOSFODNN7EXAMPLE"),
    (AwsCredential, "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI"),
    (ApiKey, "Authorization: Bearer abcDEF123456.xyz", "abcDEF123456"),
    (ApiKey, "authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
    (ApiKey, "using ghp_16C7e42F292c6912E7710c838347Ae178B4a", "ghp_16C7"),
    (ApiKey, "using sk-ant-api03-abcdefghijklmnop", "sk-ant-api03"),
    (Cookie, "Cookie: sid=abc123; theme=dark", "abc123"),
    (Password, "DB_PASSWORD=a,b&c d#e", "d#e"),
    (Password, "  password: my secret phrase", "secret phrase"),
    (Password, r#"{"user":"bob","password":"hunter2"}"#, "hunter2"),
    (Password, r#"msg="{\"password\":\"hunter2\"}""#, "hunter2"),
    (Password, r#"const apiKey = "abc-def-ghi";"#, "abc-def-ghi"),
    (Password, "mysql --password hunter2 -h db", "hunter2"),
    (Password, "GET /cb?code=1&access_token=q1w2e3r4&x=1", "q1w2e3r4"),
    (Password, "GET /r?token=q1w2e3r4t5", "q1w2e3r4t5"),
    (Password, r#"os.environ["DB_PASSWORD"] = "hunter2""#, "hunter2"),
    (Email, "user somchai.j@example.co.th failed", "somchai"),
    (Phone, "call 081-234-5678 now", "234-5678"),
    (Phone, "tel 0812345678", "0812345678"),
    (Phone, "tel +66 81 234 5678", "234 5678"),
    (Phone, "tel 02-123-4567", "123-4567"),
    (InternalIp, "upstream 10.2.3.4:8080 refused", "10.2.3.4"),
    (InternalIp, "peer fd12:3456:789a::1 gone", "fd12:3456"),
    (NationalId, "id 1-1017-00230-70-8 not found", "00230"),
    (CreditCard, "card 4111 1111 1111 1111 declined", "4111 1111"),
    (HighEntropy, "blob Zm9vYmFyMTIzNDU2Nzg5MGFiY2RlZg9xQ7 end", "Zm9vYmFy"),
    // The name and the value sit under separate keys.
    (Password, "        - name: DB_PASSWORD\n          value: hunter2\n", "hunter2"),
    (Password, "- name: \"API_SECRET\"\n  value: \"hunter2\"", "hunter2"),
    (Password, r#"{ name = "DB_PASSWORD", value = "hunter2" }"#, "hunter2"),
    (Password, r#"[{"name":"LOG_LEVEL","value":"debug"},{"name":"API_SECRET","value":"hunter2"}]"#, "hunter2"),
    (Password, r#"{"value":"hunter2","name":"API_SECRET"}"#, "hunter2"),
    (Password, "ParameterKey: DbPassword\nParameterValue: hunter2", "hunter2"),
    (Password, "variable \"db_password\" {\n  type    = string\n  default = \"hunter2\"\n}", "hunter2"),
    (Password, r#"<add key="DbPassword" value="hunter2" />"#, "hunter2"),
    (Password, "<server><password>hunter2</password></server>", "hunter2"),
    (Password, r#"<property name="password">hunter2</property>"#, "hunter2"),
    (Password, "password: |\n  hunter2\nuser: bob", "hunter2"),
    (Password, "apiVersion: v1\nkind: Secret\nmetadata:\n  name: shop\ndata:\n  db: aHVudGVyMg==\n", "aHVudGVyMg"),
    (Password, "kind: ConfigMap\ndata:\n  a: b\n---\nstringData:\n  db: hunter2\nkind: Secret\n", "hunter2"),
    // A type or a fallback stands between the name and the value.
    (Password, r#"DB_PASSWORD: str = "hunter2""#, "hunter2"),
    (Password, r#"db_password: SecretStr = SecretStr("hunter2")"#, "hunter2"),
    (Password, r#"const password: string = "hunter2";"#, "hunter2"),
    (Password, r#"private final Optional<String> apiKey = Optional.of("hunter2");"#, "hunter2"),
    (Password, r#"password = os.getenv("DB_PASSWORD", "hunter2")"#, "hunter2"),
    (Password, r#"password = os.getenv("PG", "hunter2")"#, "hunter2"),
    (Password, r#"DB_PASS = os.environ.get("DB_PASS") or "hunter2""#, "hunter2"),
    (Password, r#"const p = process.env.DB_PASSWORD || "hunter2";"#, "hunter2"),
    (Password, r#"const p = process.env["DB_PASSWORD"] ?? 'hunter2'"#, "hunter2"),
    (Password, r#"password: process.env.PG || "hunter2","#, "hunter2"),
    (Password, "define('DB_PASSWORD', 'hunter2');", "hunter2"),
    (Password, "'password' => env('DB_PASSWORD', 'hunter2'),", "hunter2"),
    (Password, "POSTGRES_PASSWORD: ${DB_PASSWORD:-hunter2}", "hunter2"),
    (Password, "url: jdbc:mysql://db/shop?user=a&pw=${DB_PASSWORD:hunter2}", "hunter2"),
    (Password, "password: ${PG:-hunter2}", "hunter2"),
    // Short names.
    (Password, "      - DB_PASS=hunter2", "hunter2"),
    (Password, "SMTP_PASS: hunter2", "hunter2"),
    (Password, r#"auth: { user: "shop", pass: "hunter2" }"#, "hunter2"),
    (Password, r#"const dbPass = 'hunter2'"#, "hunter2"),
    (Password, "APP_TOKEN=abcdefgh", "abcdefgh"),
    (Password, "APP_KEY=base64;a b", "a b"),
    (Password, "curl -u shop:hunter2 https://x", "hunter2"),
    (Password, "shop:$apr1$abcd$Zk3Q9y", "Zk3Q9y"),
    (ApiKey, r#"proxy_set_header Authorization "Basic dXNlcjpodW50ZXIy";"#, "dXNlcjpodW50ZXIy"),
    (ApiKey, r#"h["X-Upstream-Auth"] = "Basic dXNlcjpodW50ZXIy""#, "dXNlcjpodW50ZXIy"),
    // Lines of a diff and commented-out settings.
    (Password, "+  password: correct horse battery", "horse"),
    (Password, "-DB_PASSWORD=abc;def,ghi", "ghi"),
    (Password, "# DB_PASSWORD=abc;def,ghi", "ghi"),
    (Password, "spring.datasource.password=abc;def,ghi", "ghi"),
    // PII next to characters that hide where a word ends.
    (Email, "GET /u?email=john.doe%40example.com HTTP/1.1", "john.doe"),
    (CreditCard, "4111 1111 1111 1111 12/27", "4111 1111"),
    (CreditCard, "4111111111111111 12/27", "4111111111111111"),
    (CreditCard, r#""payment failed\n4111111111111111""#, "4111111111111111"),
    (Phone, r#""sms failed:\n0812345678""#, "0812345678"),
    (Phone, "โทร0812345678ค่ะ", "0812345678"),
    (NationalId, "เลขบัตร1101700230708ไม่ถูกต้อง", "1101700230708"),
    (ApiKey, r#""key\nghp_16C7e42F292c6912E7710c838347Ae178B4a""#, "ghp_16C7"),
];

#[test]
fn every_secret_and_pii_kind_is_removed_and_counted() {
    let wrong: Vec<String> = LEAKS.iter().filter_map(|(kind, text, secret)| {
        let (out, counts) = clean(text);
        if out.contains(secret) { return Some(format!("{kind:?} leaked `{secret}` in `{out}`")); }
        (!counts.iter().any(|c| c.kind == *kind)).then(|| format!("{kind:?} not counted for `{text}`: {counts:?}"))
    }).collect();
    assert!(wrong.is_empty(), "{} of {} cases:\n{}", wrong.len(), LEAKS.len(), wrong.join("\n"));
}

#[test]
fn code_and_evidence_the_model_needs_survives() {
    for text in [
        "const password = process.env.DB_PASSWORD;",
        "  password: string;",
        "password: ${DB_PASSWORD}",
        "      DATABASE_URL: postgres://shop:${POSTGRES_PASSWORD}@postgres:5432/shop",
        "POSTGRES_PASSWORD=${PG_PASS}",
        "password = var.db_password",
        "- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n      name: shop-secrets\n      key: db-password\n- name: LOG_LEVEL\n  value: debug",
        "variable \"db_password\" {\n  type      = string\n  sensitive = true\n}\nvariable \"region\" {\n  default = \"ap-southeast-1\"\n}",
        r#"password = os.environ["DB_PASSWORD"]"#,
        r#"password = os.getenv("DB_PASSWORD")"#,
        "db_password: str",
        "password: ${DB_PASSWORD:?set it in .env}",
        "POSTGRES_PASSWORD: ${DB_PASSWORD:-}",
        "tests pass: 12, bypass=true, compass: north, passenger = 3",
        "PRIMARY_KEYS=3 MAX_TOKENS=4096 KEYCLOAK_URL=https://sso.example.com",
        "kind: ConfigMap\ndata:\n  LOG_LEVEL: debug",
        "authorization token expired for user 42",
        r#"{"password":null,"user":"bob","plan":"free"}"#,
        "docker run -u 1000:1000 shop",
        "max_tokens=4096 total_tokens: 12",
        "commit 3f786850e387550fdab836ed7e6dc881de23001b broke it",
        "at /srv/app/node_modules/express/lib/router/index.js:284:15",
        "org.springframework.beans.factory.support.AbstractAutowireCapableBeanFactory.doCreateBean",
        "request 550e8400-e29b-41d4-a716-446655440000 took 1200 ms",
        "upstream 8.8.8.8 and version 10.4.2",
        "TypeError: Cannot read properties of undefined (reading 'id') at getUser (src/users.ts:42:7)",
    ] {
        assert_eq!(clean(text).0, text);
    }
}

#[test]
fn cleaning_twice_changes_nothing() {
    for (_, text, _) in LEAKS {
        let once = clean(text).0;
        let (twice, counts) = clean(&once);
        assert_eq!(once, twice);
        assert!(counts.is_empty(), "second pass redacted again: {counts:?} in {once}");
    }
}

#[test]
fn same_value_gets_the_same_tag_and_different_values_do_not() {
    let (out, _) = clean("a@example.com b@example.com a@example.com");
    let tags: Vec<_> = out.split(' ').collect();
    assert_eq!(tags[0], tags[2]);
    assert_ne!(tags[0], tags[1]);
}

#[test]
fn overlapping_rules_leave_no_gap() {
    let custom = [CustomRule { name: "emp".into(), pattern: r"EMP\d{4}".into() }];
    let mut t = Tally::default();
    let out = Sanitizer::new(&custom).unwrap().clean("password: abEMP1234cd", &mut t);
    assert_eq!(PLACEHOLDER.replace_all(out.as_str(), ""), "password: ");
}

#[test]
fn a_broken_custom_rule_is_reported_not_ignored() {
    let bad = [CustomRule { name: "bad".into(), pattern: "(".into() }];
    assert!(matches!(Sanitizer::new(&bad), Err(AppError::Invalid(_))));
}

/// Run by hand: `cargo test --release --lib sanitizer::tests::speed -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn speed() {
    let log = include_str!("../../tests/fixtures/shop.log");
    let code = include_str!("rules.rs");
    let s = Sanitizer::new(&[]).unwrap();
    s.clean("", &mut Tally::default());
    for (name, text) in [("log, whole", log.to_owned()), ("code, whole", code.to_owned())] {
        let start = std::time::Instant::now();
        for _ in 0..20 { s.clean(&text, &mut Tally::default()); }
        println!("{name}: {:.2} MB/s", 20.0 * text.len() as f64 / 1e6 / start.elapsed().as_secs_f64());
    }
    let lines: Vec<&str> = log.lines().cycle().take(20_000).collect();
    let start = std::time::Instant::now();
    for l in &lines { s.clean(l, &mut Tally::default()); }
    println!("log, line by line: {:.0} lines/s", lines.len() as f64 / start.elapsed().as_secs_f64());
}
