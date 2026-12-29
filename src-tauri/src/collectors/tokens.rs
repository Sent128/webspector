//! Least-privilege check for stored tokens (spec 5).

use reqwest::header::{HeaderMap, HeaderValue};
use serde_json::Value;

use crate::error::Result;
use crate::i18n::Message;
use crate::net::{Net, ReadRequest, Reply, api_url, bearer};
use crate::types::{SecretSlot, TokenCheck, TokenVerdict};

/// `base_url` is the API base for self-hosted Sentry or GitLab. `None` uses the public host.
pub async fn check(net: &Net, slot: SecretSlot, secret: &str, base_url: Option<&str>) -> Result<TokenCheck> {
    match slot {
        SecretSlot::Sentry => sentry(net, secret, base_url.unwrap_or("https://sentry.io")).await,
        SecretSlot::GitHub => github(net, secret, base_url.unwrap_or("https://api.github.com")).await,
        SecretSlot::GitLab => gitlab(net, secret, base_url.unwrap_or("https://gitlab.com")).await,
        SecretSlot::Datadog => Ok(unknown(
            slot,
            tr!("Datadog has no API that reliably reports a token's scopes. Check yourself that it has only logs_read_data, logs_read_index_data, and timeseries_query if you fetch metrics"),
        )),
        SecretSlot::AwsAccessKeyId | SecretSlot::AwsSecretAccessKey | SecretSlot::AwsSessionToken => Ok(unknown(
            slot,
            tr!("The app cannot read the permissions of an AWS key. Use an IAM user or role with only logs:FilterLogEvents, and cloudwatch:GetMetricData if you fetch metrics. Never use a root account key"),
        )),
        SecretSlot::Anthropic if secret.trim().starts_with("sk-ant-admin") => Ok(admin_key(slot)),
        SecretSlot::OpenAi if secret.trim().starts_with("sk-admin-") => Ok(admin_key(slot)),
        SecretSlot::Anthropic | SecretSlot::OpenAi | SecretSlot::Gemini | SecretSlot::OpenAiCompatible => Ok(unknown(
            slot,
            tr!("This provider does not report the scopes of a key. Create a separate key for this app and set a spending limit"),
        )),
    }
}

async fn sentry(net: &Net, secret: &str, base: &str) -> Result<TokenCheck> {
    let slot = SecretSlot::Sentry;
    let Some(reply) = ask(net, "Sentry", base, &["api", "0", ""], bearer(secret)?).await? else { return Ok(invalid(slot)) };
    let body = reply.json("Sentry")?;
    // Sentry answers 200 to anyone here, and leaves `auth` empty when it did not accept the token.
    let Some(scopes) = strings(&body["auth"]["scopes"]) else { return Ok(invalid(slot)) };
    Ok(judge(slot, scopes, |scope| scope.ends_with(":read"), tr!("Create a new token with only event:read, project:read and org:read")))
}

async fn github(net: &Net, secret: &str, base: &str) -> Result<TokenCheck> {
    let slot = SecretSlot::GitHub;
    let Some(reply) = ask(net, "GitHub", base, &["user"], bearer(secret)?).await? else { return Ok(invalid(slot)) };
    let Some(scopes) = reply.headers.get("x-oauth-scopes") else {
        return Ok(unknown(
            slot,
            tr!("This is a fine-grained token, and GitHub does not report its permissions through the API. Check on the token page that it has only Contents: Read-only, on the repos you need"),
        ));
    };
    let scopes = scopes.to_str().unwrap_or_default().split(',').map(str::trim).filter(|s| !s.is_empty()).map(Into::into).collect();
    Ok(judge(
        slot,
        scopes,
        |scope| scope.starts_with("read:") || scope == "user:email",
        tr!("A classic token cannot read private repos without write access. Use a fine-grained token with only Contents: Read-only instead"),
    ))
}

async fn gitlab(net: &Net, secret: &str, base: &str) -> Result<TokenCheck> {
    let slot = SecretSlot::GitLab;
    let path = ["api", "v4", "personal_access_tokens", "self"];
    let Some(reply) = ask(net, "GitLab", base, &path, bearer(secret)?).await? else { return Ok(invalid(slot)) };
    let body = reply.json("GitLab")?;
    if body["active"] == false || body["revoked"] == true {
        return Ok(invalid(slot));
    }
    Ok(judge(
        slot,
        strings(&body["scopes"]).unwrap_or_default(),
        |scope| scope.starts_with("read_") || ["openid", "profile", "email"].contains(&scope),
        tr!("Create a new token with only read_api and read_repository"),
    ))
}

/// `None` when the service says the token itself is not valid.
async fn ask(net: &Net, service: &str, base: &str, path: &[&str], mut headers: HeaderMap) -> Result<Option<Reply>> {
    headers.insert("accept", HeaderValue::from_static("application/json"));
    let reply = net.fetch(service, ReadRequest::Get { url: api_url(base, path)?, headers }).await?;
    if reply.status == 401 {
        return Ok(None);
    }
    reply.success(service).map(Some)
}

fn strings(value: &Value) -> Option<Vec<String>> {
    Some(value.as_array()?.iter().filter_map(|s| s.as_str().map(Into::into)).collect())
}

fn judge(slot: SecretSlot, scopes: Vec<String>, is_read_only: impl Fn(&str) -> bool, advice: Message) -> TokenCheck {
    let excessive: Vec<_> = scopes.iter().filter(|scope| !is_read_only(scope)).cloned().collect();
    let (verdict, note) = if excessive.is_empty() {
        (TokenVerdict::ReadOnly, tr!("This token is read-only"))
    } else {
        (TokenVerdict::HasWrite, tr!("This token can do more than read. {advice}", advice))
    };
    TokenCheck { slot, verdict, scopes, excessive, note }
}

fn unknown(slot: SecretSlot, note: Message) -> TokenCheck {
    TokenCheck { slot, verdict: TokenVerdict::Unknown, scopes: vec![], excessive: vec![], note }
}

fn invalid(slot: SecretSlot) -> TokenCheck {
    let note = tr!("The provider did not accept this token. It may be mistyped, expired or revoked");
    TokenCheck { slot, verdict: TokenVerdict::Invalid, scopes: vec![], excessive: vec![], note }
}

fn admin_key(slot: SecretSlot) -> TokenCheck {
    let note = tr!("This is an admin key, which can manage the whole organization. Use a regular API key instead");
    TokenCheck { slot, verdict: TokenVerdict::HasWrite, scopes: vec!["admin".into()], excessive: vec!["admin".into()], note }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use wiremock::matchers::{header, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::net::testing::fast_net;

    async fn run(slot: SecretSlot, at: &str, response: ResponseTemplate) -> TokenCheck {
        let server = MockServer::start().await;
        Mock::given(path(at)).and(header("authorization", "Bearer tok")).respond_with(response).expect(1).mount(&server).await;
        check(&fast_net(), slot, "tok", Some(&server.uri())).await.unwrap()
    }

    fn github(scopes: &str) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(json!({})).insert_header("x-oauth-scopes", scopes)
    }

    #[tokio::test]
    async fn sentry_scopes() {
        let reply = |scopes: Value| ResponseTemplate::new(200).set_body_json(json!({ "version": "0", "auth": scopes }));
        let read = run(SecretSlot::Sentry, "/api/0/", reply(json!({ "scopes": ["event:read", "org:read"] }))).await;
        assert_eq!((read.verdict, read.scopes.len()), (TokenVerdict::ReadOnly, 2));
        let write = run(SecretSlot::Sentry, "/api/0/", reply(json!({ "scopes": ["event:read", "event:admin", "project:write"] }))).await;
        assert_eq!((write.verdict, write.excessive), (TokenVerdict::HasWrite, vec!["event:admin".into(), "project:write".into()]));
        assert_eq!(run(SecretSlot::Sentry, "/api/0/", reply(Value::Null)).await.verdict, TokenVerdict::Invalid);
    }

    #[tokio::test]
    async fn github_scopes() {
        let check = |response| run(SecretSlot::GitHub, "/user", response);
        assert_eq!(check(github("read:org, read:user")).await.verdict, TokenVerdict::ReadOnly);
        assert_eq!(check(github("")).await.verdict, TokenVerdict::ReadOnly);
        let write = check(github("repo, workflow, read:org, admin:org")).await;
        assert_eq!((write.verdict, write.excessive.join(",").as_str()), (TokenVerdict::HasWrite, "repo,workflow,admin:org"));
        let fine_grained = check(ResponseTemplate::new(200).set_body_json(json!({}))).await;
        assert_eq!(fine_grained.verdict, TokenVerdict::Unknown);
        assert!(fine_grained.note.to_string().contains("Contents: Read-only"));
        assert_eq!(check(ResponseTemplate::new(401)).await.verdict, TokenVerdict::Invalid);
    }

    #[tokio::test]
    async fn gitlab_scopes() {
        let check = |body: Value| {
            run(SecretSlot::GitLab, "/api/v4/personal_access_tokens/self", ResponseTemplate::new(200).set_body_json(body))
        };
        assert_eq!(check(json!({ "active": true, "scopes": ["read_api", "read_repository"] })).await.verdict, TokenVerdict::ReadOnly);
        let write = check(json!({ "active": true, "scopes": ["api", "read_user", "write_repository", "sudo"] })).await;
        assert_eq!((write.verdict, write.excessive.join(",").as_str()), (TokenVerdict::HasWrite, "api,write_repository,sudo"));
        assert_eq!(check(json!({ "active": false, "scopes": ["read_api"] })).await.verdict, TokenVerdict::Invalid);
    }

    #[tokio::test]
    async fn keys_without_readable_scopes_are_judged_without_sending_them_anywhere() {
        // Offline mode would refuse any request.
        let net = Net::new(std::sync::Arc::new(true.into()));
        for (slot, secret, verdict) in [
            (SecretSlot::AwsAccessKeyId, "AKIA", TokenVerdict::Unknown),
            (SecretSlot::Datadog, "dd", TokenVerdict::Unknown),
            (SecretSlot::Anthropic, "sk-ant-api03-x", TokenVerdict::Unknown),
            (SecretSlot::Anthropic, "sk-ant-admin01-x", TokenVerdict::HasWrite),
            (SecretSlot::OpenAi, "sk-admin-x", TokenVerdict::HasWrite),
            (SecretSlot::Gemini, "AIza", TokenVerdict::Unknown),
        ] {
            assert_eq!(check(&net, slot, secret, None).await.unwrap().verdict, verdict, "{slot:?}");
        }
    }
}
