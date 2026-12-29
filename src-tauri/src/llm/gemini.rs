use serde_json::json;

use super::{MAX_OUTPUT_TOKENS, Reply, Request, Target, client, refused, send_json, tokens, truncated};
use crate::error::{AppError, Result};

pub async fn complete(target: &Target, key: &str, request: Request<'_>) -> Result<Reply> {
    let body = json!({
        "systemInstruction": {"parts": [{"text": request.system.as_str()}]},
        "contents": [{"role": "user", "parts": [{"text": request.user.as_str()}]}],
        "generationConfig": {
            "responseMimeType": "application/json",
            "responseJsonSchema": request.schema,
            "maxOutputTokens": MAX_OUTPUT_TOKENS,
        },
    });
    let url = target.url(&format!("models/{}:generateContent", target.model.trim_start_matches("models/")));
    let reply = send_json(client(&target.base)?.post(url).header("x-goog-api-key", key).json(&body)).await?;
    if let Some(reason) = reply["promptFeedback"]["blockReason"].as_str() { return Err(refused(reason)); }
    let candidate = &reply["candidates"][0];
    match candidate["finishReason"].as_str() {
        Some("STOP") | None => {}
        Some("MAX_TOKENS") => return Err(truncated()),
        Some(reason) => return Err(refused(reason)),
    }
    // Thought parts are not the answer.
    let text: String = candidate["content"]["parts"].as_array().into_iter().flatten()
        .filter(|p| p["thought"] != true).filter_map(|p| p["text"].as_str()).collect();
    if text.is_empty() { return Err(AppError::Upstream(tr!("Gemini returned no text"))); }
    let usage = &reply["usageMetadata"];
    Ok(Reply { text, input_tokens: tokens(&usage["promptTokenCount"]), output_tokens: tokens(&usage["candidatesTokenCount"]) + tokens(&usage["thoughtsTokenCount"]), answered_by: None })
}

pub async fn list_models(target: &Target, key: &str) -> Result<Vec<String>> {
    let reply = send_json(client(&target.base)?.get(target.url("models?pageSize=1000")).header("x-goog-api-key", key)).await?;
    Ok(reply["models"].as_array().into_iter().flatten()
        .filter(|m| m["supportedGenerationMethods"].as_array().is_some_and(|a| a.iter().any(|x| x == "generateContent")))
        .filter_map(|m| m["name"].as_str().map(|n| n.trim_start_matches("models/").to_owned()))
        .collect())
}
