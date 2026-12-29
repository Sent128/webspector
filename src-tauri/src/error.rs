//! One error type for every IPC command. The UI switches on `kind`.

use serde::Serialize;
use ts_rs::TS;

use crate::i18n::Message;

#[derive(Debug, Clone, thiserror::Error, Serialize, TS)]
#[serde(tag = "kind", content = "message", rename_all = "camelCase")]
#[ts(export)]
pub enum AppError {
    /// The user gave something we cannot use (bad URL, bad regex, missing file).
    #[error("{0}")]
    Invalid(Message),
    /// Offline mode refused the connection before any packet left.
    #[error("{0}")]
    OfflineBlocked(Message),
    /// The user has not allowed the provider to keep what it receives.
    #[error("{0}")]
    RetentionBlocked(Message),
    /// The circuit breaker is open for this host.
    #[error("{0}")]
    CircuitOpen(Message),
    #[error("{0}")]
    MissingSecret(Message),
    /// The remote rejected the credentials (401 or 403).
    #[error("{0}")]
    Unauthorized(Message),
    #[error("{0}")]
    Network(Message),
    /// The remote answered with something we could not use.
    #[error("{0}")]
    Upstream(Message),
    #[error("{0}")]
    Storage(Message),
    #[error("{0}")]
    NotFound(Message),
}

impl AppError {
    pub fn into_message(self) -> Message {
        match self {
            Self::Invalid(m) | Self::OfflineBlocked(m) | Self::RetentionBlocked(m) | Self::CircuitOpen(m) | Self::MissingSecret(m) | Self::Unauthorized(m)
            | Self::Network(m) | Self::Upstream(m) | Self::Storage(m) | Self::NotFound(m) => m,
        }
    }
}

pub type Result<T> = std::result::Result<T, AppError>;

impl From<rusqlite::Error> for AppError {
    fn from(e: rusqlite::Error) -> Self { Self::Storage(e.to_string().into()) }
}
impl From<std::io::Error> for AppError {
    fn from(e: std::io::Error) -> Self { Self::Storage(e.to_string().into()) }
}
