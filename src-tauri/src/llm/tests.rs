use serde_json::{Value, json};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;
use crate::agents;
use crate::sanitizer::{Sanitizer, Tally};
use crate::types::AgentKind;

const ALL: [ProviderKind; 5] =
    [ProviderKind::Ollama, ProviderKind::OpenAiCompatible, ProviderKind::OpenAi, ProviderKind::Gemini, ProviderKind::Anthropic];

fn target(kind: ProviderKind, server: &MockServer) -> Target {
    Target { kind, base: Url::parse(&server.uri()).unwrap(), model: "m1".into() }
}

fn sse(stop: &str) -> ResponseTemplate { sse_from("m1", stop) }

fn sse_from(model: &str, stop: &str) -> ResponseTemplate {
    let event = |name: &str, data: Value| format!("event: {name}\ndata: {data}\n\n");
    let body = [
        event("message_start", json!({"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":model,"content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":11,"output_tokens":1}}})),
        event("content_block_start", json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}})),
        event("content_block_delta", json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"{\"ok\":1}"}})),
        event("content_block_stop", json!({"type":"content_block_stop","index":0})),
        event("message_delta", json!({"type":"message_delta","delta":{"stop_reason":stop,"stop_sequence":null},"usage":{"output_tokens":7}})),
        event("message_stop", json!({"type":"message_stop"})),
    ].concat();
    ResponseTemplate::new(200).set_body_raw(body, "text/event-stream")
}

/// A successful answer, or one that was cut off, in each provider's own format.
fn answer(kind: ProviderKind, cut_off: bool) -> ResponseTemplate {
    let ok = |body: Value| ResponseTemplate::new(200).set_body_json(body);
    match kind {
        ProviderKind::Ollama => ok(json!({"message":{"content":"{\"ok\":1}"},"done_reason": if cut_off {"length"} else {"stop"},"prompt_eval_count":11,"eval_count":7})),
        ProviderKind::OpenAi | ProviderKind::OpenAiCompatible =>
            ok(json!({"choices":[{"message":{"content":"{\"ok\":1}","refusal":null},"finish_reason": if cut_off {"length"} else {"stop"}}],"usage":{"prompt_tokens":11,"completion_tokens":7}})),
        ProviderKind::Gemini =>
            ok(json!({"candidates":[{"content":{"parts":[{"text":"thinking","thought":true},{"text":"{\"ok\":1}"}]},"finishReason": if cut_off {"MAX_TOKENS"} else {"STOP"}}],"usageMetadata":{"promptTokenCount":11,"candidatesTokenCount":5,"thoughtsTokenCount":2}})),
        ProviderKind::Anthropic => sse(if cut_off { "max_tokens" } else { "end_turn" }),
    }
}

async fn ask(kind: ProviderKind, response: ResponseTemplate, evidence: &str) -> (Result<Reply>, Vec<wiremock::Request>) {
    ask_model(kind, "m1", response, evidence).await
}

async fn ask_model(kind: ProviderKind, model: &str, response: ResponseTemplate, evidence: &str) -> (Result<Reply>, Vec<wiremock::Request>) {
    let server = MockServer::start().await;
    Mock::given(method("POST")).respond_with(response).mount(&server).await;
    let user = Sanitizer::new(&[]).unwrap().clean(evidence, &mut Tally::default());
    let schema = agents::schema(AgentKind::BugTriage);
    let request = Request { system: &Sanitized::from_static("system text"), user: &user, schema: &schema, estimated_tokens: 100 };
    let reply = Target { model: model.into(), ..target(kind, &server) }.complete(Some("test-key"), request).await;
    (reply, server.received_requests().await.unwrap())
}

#[tokio::test]
async fn every_provider_returns_the_answer_and_never_receives_the_secret() {
    let evidence = "login failed for somchai@example.com with postgres://app:hunter2@10.0.0.5/shop on card 4111111111111111";
    for kind in ALL {
        let (reply, sent) = ask(kind, answer(kind, false), evidence).await;
        let reply = reply.unwrap_or_else(|e| panic!("{kind:?}: {e}"));
        assert_eq!((reply.text.as_str(), reply.input_tokens, reply.output_tokens), ("{\"ok\":1}", 11, 7), "{kind:?}");
        assert_eq!(sent.len(), 1, "{kind:?}");
        let body = String::from_utf8(sent[0].body.clone()).unwrap();
        for secret in ["somchai", "hunter2", "10.0.0.5", "4111111111111111"] {
            assert!(!body.contains(secret), "{kind:?} received `{secret}`");
        }
        assert!(body.contains("system text") && body.contains("[REDACTED_EMAIL:") && body.contains("rootCauses"), "{kind:?}: {body}");
    }
}

#[tokio::test]
async fn a_cut_off_answer_is_an_error_not_a_partial_report() {
    for kind in ALL {
        let (reply, _) = ask(kind, answer(kind, true), "x").await;
        assert!(matches!(reply, Err(AppError::Upstream(_))), "{kind:?}: {reply:?}");
    }
}

#[tokio::test]
async fn a_rejected_key_and_a_redirect_are_reported() {
    for kind in ALL {
        let denied = ResponseTemplate::new(401).set_body_json(json!({"type":"error","error":{"type":"authentication_error","message":"bad key"}}));
        let (reply, _) = ask(kind, denied, "x").await;
        assert!(matches!(reply, Err(AppError::Unauthorized(_))), "{kind:?}: {reply:?}");

        let elsewhere = MockServer::start().await;
        let (reply, _) = ask(kind, ResponseTemplate::new(307).insert_header("location", elsewhere.uri()), "x").await;
        assert!(reply.is_err(), "{kind:?}");
        assert!(elsewhere.received_requests().await.unwrap().is_empty(), "{kind:?} sent the payload to a redirect target");
    }
}

#[tokio::test]
async fn anthropic_refusal_is_reported() {
    let (reply, _) = ask(ProviderKind::Anthropic, sse("refusal"), "x").await;
    assert!(matches!(reply, Err(AppError::Upstream(m)) if m.to_string().contains("declined")));
}

#[tokio::test]
async fn a_declined_request_goes_to_the_same_family_with_the_same_effort() {
    for (model, others) in [
        ("claude-opus-5-6", &["claude-opus-5-5", "claude-opus-5"][..]),
        ("claude-opus-5-5", &["claude-opus-5", "claude-opus-4-8"]),
        ("claude-sonnet-5-6", &["claude-sonnet-5-5", "claude-sonnet-5"]),
        ("claude-sonnet-5-5", &["claude-sonnet-5"]),
        ("claude-fable-5-2", &["claude-fable-5-1"]),
    ] {
        let (reply, sent) = ask_model(ProviderKind::Anthropic, model, sse_from(others[0], "end_turn"), "x").await;
        assert_eq!(reply.unwrap().answered_by.as_deref(), Some(others[0]), "the user learns which model answered");
        let body: Value = sent[0].body_json().unwrap();
        let named: Vec<_> = body["fallbacks"].as_array().unwrap().iter().map(|f| f["model"].as_str().unwrap()).collect();
        assert_eq!(named, others, "{model}");
        assert_eq!((&body["thinking"]["type"], &body["output_config"]["effort"]), (&json!("adaptive"), &json!("high")), "{model}");
        assert!(body["output_config"]["format"]["schema"].is_object(), "{model}: {body}");

        let (reply, _) = ask_model(ProviderKind::Anthropic, model, sse_from(model, "end_turn"), "x").await;
        assert_eq!(reply.unwrap().answered_by, None, "{model} answered itself");
    }
    let (_, sent) = ask_model(ProviderKind::Anthropic, "claude-haiku-4-5", sse("end_turn"), "x").await;
    let body: Value = sent[0].body_json().unwrap();
    assert!(body.get("fallbacks").is_none() && body.get("thinking").is_none() && body["output_config"].get("effort").is_none(), "{body}");
}

#[tokio::test]
async fn openai_is_told_not_to_store_the_answer() {
    let stored = async |kind| ask(kind, answer(kind, false), "x").await.1[0].body_json::<Value>().unwrap().get("store").cloned();
    assert_eq!(stored(ProviderKind::OpenAi).await, Some(json!(false)));
    assert_eq!(stored(ProviderKind::OpenAiCompatible).await, None, "other servers may reject a field they do not know");
}

#[tokio::test]
async fn a_provider_that_may_keep_data_is_blocked_until_the_user_allows_it() {
    use RetentionChoice::{Accept, Refuse, ZeroRetention};
    let blocked = async |kind, base: &str, model: &str, choice| {
        let place = Target { kind, base: Url::parse(base).unwrap(), model: model.into() }.destination(choice).await.unwrap();
        assert!(!place.is_local, "{base}");
        place.blocked.is_some()
    };
    for (kind, base) in [
        (ProviderKind::Anthropic, "https://api.anthropic.com"), (ProviderKind::OpenAi, "https://api.openai.com/v1"),
        (ProviderKind::Gemini, "https://generativelanguage.googleapis.com/v1beta"),
        (ProviderKind::Ollama, "http://203.0.113.7:11434"), (ProviderKind::OpenAiCompatible, "https://203.0.113.7/v1"),
    ] {
        let got = [blocked(kind, base, "m1", Refuse).await, blocked(kind, base, "m1", ZeroRetention).await, blocked(kind, base, "m1", Accept).await];
        assert_eq!(got, [true, false, false], "{kind:?}");
    }
    for model in ["claude-opus-5-6", "claude-fable-5-2", "claude-fable-5", "claude-mythos-5-1"] {
        assert!(blocked(ProviderKind::Anthropic, "https://api.anthropic.com", model, ZeroRetention).await, "{model} needs 30 days of retention");
    }
    assert!(!blocked(ProviderKind::Anthropic, "https://api.anthropic.com", &Settings::default().models.anthropic, ZeroRetention).await, "the default model runs without retention");
    assert_eq!(ProviderKind::ALL.iter().map(|k| Settings::default().retention.of(*k)).collect::<Vec<_>>(), [Refuse; 5]);
}

#[tokio::test]
async fn an_ollama_model_that_runs_in_the_cloud_is_not_called_local() {
    for (model, body, cloud) in [
        ("gemma4", json!({}), None),
        ("mine", json!({"remote_host": "https://ollama.com:443", "remote_model": "gpt-oss:120b"}), Some("https://ollama.com:443")),
        ("mine", json!({"remote_host": "ollama.com"}), Some("https://ollama.com")),
        ("gpt-oss:120b-cloud", json!({}), Some("https://ollama.com")),
        ("glm:cloud", json!({"remote_host": ""}), Some("https://ollama.com")),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST")).and(path("/api/show")).respond_with(ResponseTemplate::new(200).set_body_json(body)).mount(&server).await;
        let place = Target { model: model.into(), ..target(ProviderKind::Ollama, &server) }.destination(RetentionChoice::Refuse).await.unwrap();
        assert_eq!((place.is_local, (!place.is_local).then_some(place.address.as_str())), (cloud.is_none(), cloud), "{model}");
    }
    let silent = MockServer::start().await;
    assert!(target(ProviderKind::Ollama, &silent).destination(RetentionChoice::Refuse).await.is_err(), "no answer is not proof that the model is local");
}

#[tokio::test]
async fn cloud_providers_without_a_key_send_nothing() {
    let server = MockServer::start().await;
    for kind in [ProviderKind::OpenAi, ProviderKind::Gemini, ProviderKind::Anthropic] {
        let reply = target(kind, &server).list_models(None).await;
        assert!(matches!(reply, Err(AppError::MissingSecret(_))), "{kind:?}: {reply:?}");
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn models_are_listed_from_each_provider() {
    let model = json!({"id":"m1","type":"model","display_name":"M1","created_at":"2026-01-01T00:00:00Z"});
    for (kind, route, auth, body) in [
        (ProviderKind::Ollama, "/api/tags", None, json!({"models":[{"name":"m1"}]})),
        (ProviderKind::OpenAi, "/models", Some(("authorization", "Bearer k")), json!({"data":[{"id":"m1"}]})),
        (ProviderKind::Gemini, "/models", Some(("x-goog-api-key", "k")), json!({"models":[{"name":"models/m1","supportedGenerationMethods":["generateContent"]},{"name":"models/embed","supportedGenerationMethods":["embedContent"]}]})),
        (ProviderKind::Anthropic, "/v1/models", Some(("authorization", "Bearer k")), json!({"data":[model],"has_more":false,"first_id":"m1","last_id":"m1"})),
    ] {
        let server = MockServer::start().await;
        let mut mock = Mock::given(method("GET")).and(path(route));
        if let Some((name, value)) = auth { mock = mock.and(header(name, value)); }
        mock.respond_with(ResponseTemplate::new(200).set_body_json(body)).mount(&server).await;
        let models = target(kind, &server).list_models(Some("k")).await;
        assert_eq!(models.unwrap_or_else(|e| panic!("{kind:?}: {e}")), ["m1"]);
    }
}

/// The proxy comes from the environment, so the request runs in a child process that has one.
#[test]
fn a_plain_http_payload_never_goes_through_a_proxy() {
    const CHILD: &str = "WEBSPECTOR_TEST_PROXY_CHILD";
    let test = "llm::tests::a_plain_http_payload_never_goes_through_a_proxy";
    let runtime = tokio::runtime::Runtime::new().unwrap();
    if std::env::var_os(CHILD).is_some() {
        let (reply, sent) = runtime.block_on(ask(ProviderKind::Ollama, answer(ProviderKind::Ollama, false), "x"));
        assert!(reply.is_ok() && sent.len() == 1, "{reply:?}");
        return;
    }
    let proxy = runtime.block_on(MockServer::start());
    let run = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test])
        .env(CHILD, "1").env("HTTP_PROXY", proxy.uri()).env("http_proxy", proxy.uri()).env_remove("NO_PROXY").env_remove("no_proxy")
        .output().unwrap();
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stdout));
    assert_eq!(runtime.block_on(proxy.received_requests()).unwrap().len(), 0);
}
