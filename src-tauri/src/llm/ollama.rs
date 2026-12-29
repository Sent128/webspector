use serde_json::{Value, json};
use url::Url;

use super::{MAX_OUTPUT_TOKENS, Reply, Request, Target, client, send_json, tokens, truncated};
use crate::error::{AppError, Result};

pub async fn complete(target: &Target, request: Request<'_>) -> Result<Reply> {
    let body = json!({
        "model": target.model,
        "messages": [
            {"role": "system", "content": request.system.as_str()},
            {"role": "user", "content": request.user.as_str()},
        ],
        "format": request.schema,
        "stream": false,
        "think": false,
        // Ollama silently drops the start of a prompt that exceeds `num_ctx`, so leave a margin
        // over the rough estimate.
        "options": {"temperature": 0, "num_ctx": request.estimated_tokens * 5 / 4 + 6_000, "num_predict": MAX_OUTPUT_TOKENS.min(6_000)},
    });
    let reply = send_json(client(&target.base)?.post(target.url("api/chat")).json(&body)).await?;
    if reply["done_reason"] == "length" { return Err(truncated()); }
    let text = reply["message"]["content"].as_str().ok_or_else(|| AppError::Upstream(tr!("Ollama returned no text")))?;
    Ok(Reply { text: text.into(), input_tokens: tokens(&reply["prompt_eval_count"]), output_tokens: tokens(&reply["eval_count"]) })
}

pub async fn list_models(target: &Target) -> Result<Vec<String>> {
    let reply = send_json(client(&target.base)?.get(target.url("api/tags"))).await?;
    Ok(names(&reply["models"], "name"))
}

/// Raw source code goes in here, so callers must check that `base` is local first.
pub async fn embed(base: &Url, model: &str, texts: &[String]) -> Result<Vec<Vec<f32>>> {
    let url = format!("{}/api/embed", base.as_str().trim_end_matches('/'));
    let reply = send_json(client(base)?.post(url).json(&json!({"model": model, "input": texts}))).await?;
    let vectors: Vec<Vec<f32>> = serde_json::from_value(reply["embeddings"].clone())
        .map_err(|e| AppError::Upstream(tr!("Ollama returned embeddings in an unexpected format: {error}", error = e)))?;
    if vectors.len() != texts.len() { return Err(AppError::Upstream(tr!("Ollama returned too few embeddings"))); }
    Ok(vectors)
}

pub(super) fn names(list: &Value, field: &str) -> Vec<String> {
    list.as_array().into_iter().flatten().filter_map(|m| m[field].as_str().map(str::to_owned)).collect()
}
