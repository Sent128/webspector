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
];

#[test]
fn every_secret_and_pii_kind_is_removed_and_counted() {
    for (kind, text, secret) in LEAKS {
        let (out, counts) = clean(text);
        assert!(!out.contains(secret), "{kind:?} leaked `{secret}` in `{out}`");
        assert!(counts.iter().any(|c| c.kind == *kind), "{kind:?} not counted for `{text}`: {counts:?}");
    }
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
