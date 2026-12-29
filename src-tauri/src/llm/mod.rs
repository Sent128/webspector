//! One gateway for every model provider (spec 3.1). It accepts only `Sanitized` text.

mod anthropic;
mod destination;
mod gemini;
mod ollama;
mod openai;

use std::time::Duration;

use serde_json::Value;
use url::Url;

use crate::error::{AppError, Result};
use crate::sanitizer::Sanitized;
use crate::types::{Destination, ProviderKind, RetentionChoice, Settings};

pub use ollama::{cloud_host, embed};

pub struct Request<'a> {
    pub system: &'a Sanitized,
    pub user: &'a Sanitized,
    /// JSON schema the answer must match.
    pub schema: &'a Value,
    pub estimated_tokens: u32,
}

#[derive(Debug)]
pub struct Reply {
    pub text: String,
    pub input_tokens: u32,
    pub output_tokens: u32,
    /// Set when another model took over because the chosen one declined.
    pub answered_by: Option<String>,
}

/// Where a request goes. Fixed when the payload is prepared, so changing settings afterwards
/// cannot redirect a payload the user already approved.
#[derive(Debug, Clone, PartialEq)]
pub struct Target { pub kind: ProviderKind, pub base: Url, pub model: String }

/// Room for the answer, including reasoning tokens on models that think.
const MAX_OUTPUT_TOKENS: u32 = 16_000;
/// Local models on a laptop are slow, so the user's cancel button is the real limit.
const TIMEOUT: Duration = Duration::from_secs(30 * 60);

impl Target {
    pub fn from_settings(s: &Settings, kind: ProviderKind) -> Result<Self> {
        let (base, model) = match kind {
            ProviderKind::Ollama => (s.ollama_url.as_str(), &s.models.ollama),
            ProviderKind::OpenAiCompatible => (s.open_ai_compatible_url.as_str(), &s.models.open_ai_compatible),
            ProviderKind::Anthropic => ("https://api.anthropic.com", &s.models.anthropic),
            ProviderKind::OpenAi => ("https://api.openai.com/v1", &s.models.open_ai),
            ProviderKind::Gemini => ("https://generativelanguage.googleapis.com/v1beta", &s.models.gemini),
        };
        Ok(Self { kind, base: parse_base(base)?, model: model.clone() })
    }

    pub async fn destination(&self, choice: RetentionChoice) -> Result<Destination> { destination::inspect(self, choice).await }

    pub async fn complete(&self, key: Option<&str>, request: Request<'_>) -> Result<Reply> {
        match self.kind {
            ProviderKind::Ollama => ollama::complete(self, request).await,
            ProviderKind::OpenAi | ProviderKind::OpenAiCompatible => openai::complete(self, key, request).await,
            ProviderKind::Anthropic => anthropic::complete(self, required(key)?, request).await,
            ProviderKind::Gemini => gemini::complete(self, required(key)?, request).await,
        }
    }

    pub async fn list_models(&self, key: Option<&str>) -> Result<Vec<String>> {
        let mut models = match self.kind {
            ProviderKind::Ollama => ollama::list_models(self).await?,
            ProviderKind::OpenAi | ProviderKind::OpenAiCompatible => openai::list_models(self, key).await?,
            ProviderKind::Anthropic => anthropic::list_models(self, required(key)?).await?,
            ProviderKind::Gemini => gemini::list_models(self, required(key)?).await?,
        };
        models.sort();
        Ok(models)
    }

    fn url(&self, path: &str) -> String { format!("{}/{path}", self.base.as_str().trim_end_matches('/')) }
}

pub fn parse_base(url: &str) -> Result<Url> {
    Url::parse(url.trim())
        .ok()
        .filter(|u| matches!(u.scheme(), "http" | "https") && u.host().is_some())
        .ok_or_else(|| AppError::Invalid(tr!("This URL cannot be used: {url}", url)))
}

fn required(key: Option<&str>) -> Result<&str> {
    key.ok_or_else(|| AppError::MissingSecret(tr!("No API key is set for this provider. Add it in Settings")))
}

fn client(base: &Url) -> Result<reqwest::Client> {
    let builder = reqwest::Client::builder();
    // A proxy would read a plain HTTP payload, and offline mode promises to keep it local. HTTPS
    // goes through a company proxy as an encrypted tunnel.
    let builder = if base.scheme() == "http" { builder.no_proxy() } else { builder };
    builder
        .connect_timeout(Duration::from_secs(10))
        .timeout(TIMEOUT)
        // A redirect could carry the payload to a host the user never approved.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| AppError::Network(e.to_string().into()))
}

async fn send_json(request: reqwest::RequestBuilder) -> Result<Value> {
    let response = request.send().await.map_err(|e| {
        AppError::Network(if e.is_timeout() { tr!("The model did not answer in time") } else { tr!("Could not reach the LLM provider: {error}", error = e.without_url()) })
    })?;
    let status = response.status();
    let body = response.text().await.map_err(|e| AppError::Network(e.without_url().to_string().into()))?;
    if !status.is_success() {
        let detail: Value = serde_json::from_str(&body).unwrap_or_default();
        let message = detail["error"]["message"].as_str().or(detail["error"].as_str()).unwrap_or("no details");
        return Err(status_error(status.as_u16(), message));
    }
    serde_json::from_str(&body).map_err(|e| AppError::Upstream(tr!("The LLM provider did not answer with JSON: {error}", error = e)))
}

fn status_error(status: u16, message: &str) -> AppError {
    let short: String = message.chars().take(300).collect();
    match status {
        401 | 403 => AppError::Unauthorized(tr!("The LLM provider rejected the API key ({status}): {detail}", status, detail = short)),
        429 => AppError::Upstream(tr!("The LLM provider is limiting requests (429). Try again later: {detail}", detail = short)),
        _ => AppError::Upstream(tr!("The LLM provider answered {status}: {detail}", status, detail = short)),
    }
}

fn truncated() -> AppError {
    AppError::Upstream(tr!("The answer was cut off at the token limit. Choose less data or another model"))
}
fn refused(reason: &str) -> AppError { AppError::Upstream(tr!("The model declined this request: {reason}", reason)) }
fn tokens(v: &Value) -> u32 { v.as_u64().and_then(|n| u32::try_from(n).ok()).unwrap_or(0) }

#[cfg(test)]
mod tests;
