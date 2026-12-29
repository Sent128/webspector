use anthropic::types::beta::messages::{
    BetaFallbacksParam, BetaJsonOutputFormat, BetaMessageParam, BetaOutputConfig, BetaStopReason, MessageCreateParams,
};
use anthropic::types::models::ModelListParams;
use anthropic::{ApiErrorKind, CallError, Client};

use super::{Reply, Request, TIMEOUT, Target, refused, status_error, truncated};
use crate::error::{AppError, Result};

/// Streaming carries this much without hitting an HTTP timeout.
const MAX_TOKENS: u32 = 64_000;

/// Security evidence can trip a safety classifier. These models let the API retry a declined
/// request on another Claude model by itself; the others reject the parameter.
fn supports_fallback(model: &str) -> bool {
    ["claude-opus-5", "claude-sonnet-5-5", "claude-sonnet-5-6", "claude-fable-5-1", "claude-fable-5-2"]
        .iter().any(|m| model.starts_with(m))
}

fn client(target: &Target, key: &str) -> Result<Client> {
    Client::builder().api_key(key).base_url(target.base.as_str().trim_end_matches('/')).timeout(TIMEOUT)
        // The SDK follows redirects by default, which could carry the payload to a host the user
        // never approved.
        .max_redirects(0)
        .build()
        .map_err(|e| AppError::Invalid(e.to_string().into()))
}

pub async fn complete(target: &Target, key: &str, request: Request<'_>) -> Result<Reply> {
    // Effort is left at each model's default because some selectable models reject the field.
    let mut params = MessageCreateParams::new(target.model.as_str(), [BetaMessageParam::user(request.user.as_str())], MAX_TOKENS.into())
        .system(request.system.as_str())
        .output_config(BetaOutputConfig::new().format(BetaJsonOutputFormat::new(request.schema.clone())));
    if supports_fallback(&target.model) {
        params = params.add_beta("server-side-fallback-2026-07-01").fallbacks(BetaFallbacksParam::Default);
    }
    let stream = client(target, key)?.beta().messages().create_stream(params).accumulate().await.map_err(call_error)?;
    let message = stream.final_message().await.map_err(|e| AppError::Upstream(tr!("The stream from Anthropic broke off: {error}", error = e)))?;
    match message.stop_reason {
        Some(BetaStopReason::Refusal) => return Err(refused("Anthropic's safety classifier")),
        Some(BetaStopReason::MaxTokens | BetaStopReason::ModelContextWindowExceeded) => return Err(truncated()),
        Some(BetaStopReason::SchemaEnforcementFailed) => return Err(AppError::Upstream(tr!("The model's answer did not match the schema. Send it again"))),
        _ => {}
    }
    Ok(Reply {
        text: message.text(),
        input_tokens: u32::try_from(message.usage.input_tokens).unwrap_or(0),
        output_tokens: u32::try_from(message.usage.output_tokens).unwrap_or(0),
    })
}

pub async fn list_models(target: &Target, key: &str) -> Result<Vec<String>> {
    let client = client(target, key)?;
    let mut pager = client.models().list(ModelListParams::new()).auto_pager();
    let mut models = Vec::new();
    while let Some(model) = pager.try_next().await.map_err(call_error)? { models.push(model.id); }
    Ok(models)
}

fn call_error(e: CallError) -> AppError {
    match &e {
        CallError::Api(api) => match api.kind() {
            ApiErrorKind::Authentication | ApiErrorKind::PermissionDenied => status_error(401, &api.to_string()),
            ApiErrorKind::RateLimit => status_error(429, &api.to_string()),
            _ => AppError::Upstream(format!("Anthropic API: {api}").into()),
        },
        CallError::Timeout(_) | CallError::Connection(_) => AppError::Network(tr!("Could not reach the Anthropic API: {error}", error = e)),
        _ => AppError::Upstream(format!("Anthropic API: {e}").into()),
    }
}
