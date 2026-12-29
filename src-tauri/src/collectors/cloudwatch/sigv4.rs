//! AWS Signature Version 4 for a POST to `/` without a query string.

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use super::AwsCredentials;

pub struct Scope<'a> {
    pub region: &'a str,
    pub service: &'a str,
}

/// The value of the `Authorization` header. `headers` must be every signed header, with
/// lowercase names in alphabetical order, including `host` and `x-amz-date`.
pub fn authorization(aws: &AwsCredentials, scope: &Scope, now: DateTime<Utc>, headers: &[(&str, &str)], body: &[u8]) -> String {
    let date = now.format("%Y%m%d").to_string();
    let names = headers.iter().map(|(name, _)| *name).collect::<Vec<_>>().join(";");
    let lines: String = headers.iter().map(|(name, value)| format!("{name}:{}\n", value.trim())).collect();
    let canonical = format!("POST\n/\n\n{lines}\n{names}\n{}", hex::encode(Sha256::digest(body)));

    let credential_scope = format!("{date}/{}/{}/aws4_request", scope.region, scope.service);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{credential_scope}\n{}",
        amz_date(now),
        hex::encode(Sha256::digest(canonical.as_bytes()))
    );
    let key = [date.as_str(), scope.region, scope.service, "aws4_request"]
        .iter()
        .fold(format!("AWS4{}", aws.secret_access_key).into_bytes(), |key, part| hmac(&key, part));
    let signature = hex::encode(hmac(&key, &to_sign));
    format!("AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={names}, Signature={signature}", aws.access_key_id)
}

pub fn amz_date(now: DateTime<Utc>) -> String { now.format("%Y%m%dT%H%M%SZ").to_string() }

fn hmac(key: &[u8], message: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(message.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `post-vanilla` and `post-x-www-form-urlencoded` from the AWS SigV4 test suite.
    #[test]
    fn matches_the_published_aws_test_vectors() {
        let aws = AwsCredentials {
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
            session_token: None,
        };
        let scope = Scope { region: "us-east-1", service: "service" };
        let now = "2015-08-30T12:36:00Z".parse().unwrap();
        let base = [("host", "example.amazonaws.com"), ("x-amz-date", "20150830T123600Z")];
        let form = [("content-type", "application/x-www-form-urlencoded"), base[0], base[1]];
        let prefix = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=";
        assert_eq!(
            authorization(&aws, &scope, now, &base, b""),
            format!("{prefix}host;x-amz-date, Signature=5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b")
        );
        assert_eq!(
            authorization(&aws, &scope, now, &form, b"Param1=value1"),
            format!("{prefix}content-type;host;x-amz-date, Signature=ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a")
        );
    }
}
