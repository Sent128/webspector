//! Where the chosen model really runs, and whether the user allows what happens to the data there.
//! No provider can be told per request to keep nothing, so the app asks the user once and refuses
//! to send until then.

use super::{Target, ollama};
use crate::error::Result;
use crate::i18n::Message;
use crate::types::{Destination, ProviderKind, RetentionChoice};

/// Anthropic only serves these to accounts where it keeps data for 30 days.
const NEEDS_RETENTION: [&str; 3] = ["claude-fable-5", "claude-mythos-5", "claude-opus-5-6"];

pub(super) async fn inspect(target: &Target, choice: RetentionChoice) -> Result<Destination> {
    let address = target.base.to_string();
    let vendor = matches!(target.kind, ProviderKind::Anthropic | ProviderKind::OpenAi | ProviderKind::Gemini);
    if !vendor && crate::net::is_local(&target.base).await {
        if target.kind == ProviderKind::Ollama && let Some(address) = ollama::cloud_host(&target.base, &target.model).await? {
            let retention = tr!("Ollama runs this model on its own cloud. Its policy says it does not store or log what it receives");
            return Ok(Destination { address, is_local: false, retention, blocked: None });
        }
        let retention = match target.kind {
            ProviderKind::OpenAiCompatible => tr!("The app sends it to a server on this computer or the local network. It cannot see whether that server passes it on"),
            _ => tr!("Nothing leaves this computer or the local network"),
        };
        return Ok(Destination { address, is_local: true, retention, blocked: None });
    }
    let blocked = match choice {
        RetentionChoice::Refuse => Some(tr!("You have not allowed this provider to keep data. Choose what to allow in Settings, or use a model on this computer")),
        RetentionChoice::ZeroRetention if needs_retention(target) =>
            Some(tr!("{model} does not run on accounts with zero data retention. Choose another model, such as claude-opus-5-5", model = target.model)),
        RetentionChoice::ZeroRetention | RetentionChoice::Accept => None,
    };
    let retention = match choice {
        RetentionChoice::ZeroRetention => tr!("You said this account has a zero data retention agreement. The app cannot check that"),
        RetentionChoice::Refuse | RetentionChoice::Accept => policy(target.kind),
    };
    Ok(Destination { address, is_local: false, retention, blocked })
}

fn needs_retention(target: &Target) -> bool {
    target.kind == ProviderKind::Anthropic && NEEDS_RETENTION.iter().any(|m| target.model.starts_with(m))
}

/// What each provider's public documents said in December 2026.
fn policy(kind: ProviderKind) -> Message {
    match kind {
        ProviderKind::Anthropic => tr!("Anthropic deletes what it receives within 30 days, but keeps content flagged as misuse for up to 2 years"),
        ProviderKind::OpenAi => tr!("OpenAI keeps what it receives for up to 30 days to detect abuse"),
        ProviderKind::Gemini => tr!("Google keeps what it receives for 55 days to detect abuse. On the free tier, people may read it and Google uses it to improve its products"),
        ProviderKind::Ollama | ProviderKind::OpenAiCompatible => tr!("This server is outside the local network, and the app does not know how long it keeps what it receives"),
    }
}
