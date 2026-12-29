//! OpenAI and every server that copies its Chat Completions API (LM Studio, vLLM).

use serde_json::json;

use super::ollama::names;
use super::{MAX_OUTPUT_TOKENS, Reply, Request, Target, client, refused, required, send_json, tokens, truncated};
use crate::error::{AppError, Result};
use crate::types::ProviderKind;

fn authorize(target: &Target, key: Option<&str>, request: reqwest::RequestBuilder) -> Result<reqwest::RequestBuilder> {
    Ok(match (target.kind, key) {
        (ProviderKind::OpenAi, key) => request.bearer_auth(required(key)?),
        (_, Some(key)) => request.bearer_auth(key),
        (_, None) => request,
    })
}

pub async fn complete(target: &Target, key: Option<&str>, request: Request<'_>) -> Result<Reply> {
    let mut body = json!({
        "model": target.model,
        "messages": [
            {"role": "system", "content": request.system.as_str()},
            {"role": "user", "content": request.user.as_str()},
        ],
        "response_format": {"type": "json_schema", "json_schema": {"name": "diagnosis", "strict": true, "schema": request.schema}},
    });
    if target.kind == ProviderKind::OpenAi {
        body["max_completion_tokens"] = MAX_OUTPUT_TOKENS.into();
        // Keeps the answer out of the stored completions in the account's dashboard.
        body["store"] = false.into();
    } else {
        body["max_tokens"] = MAX_OUTPUT_TOKENS.into();
    }
    let reply = send_json(authorize(target, key, client(&target.base)?.post(target.url("chat/completions")))?.json(&body)).await?;
    let choice = &reply["choices"][0];
    if let Some(reason) = choice["message"]["refusal"].as_str() { return Err(refused(reason)); }
    match choice["finish_reason"].as_str() {
        Some("length") => return Err(truncated()),
        Some("content_filter") => return Err(refused("content_filter")),
        _ => {}
    }
    let text = choice["message"]["content"].as_str().ok_or_else(|| AppError::Upstream(tr!("The provider returned no text")))?;
    Ok(Reply { text: text.into(), input_tokens: tokens(&reply["usage"]["prompt_tokens"]), output_tokens: tokens(&reply["usage"]["completion_tokens"]), answered_by: None })
}

pub async fn list_models(target: &Target, key: Option<&str>) -> Result<Vec<String>> {
    let reply = send_json(authorize(target, key, client(&target.base)?.get(target.url("models")))?).await?;
    Ok(names(&reply["data"], "id"))
}
