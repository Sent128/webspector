//! One error type for every IPC command. The UI switches on `kind`.

use serde::Serialize;
use ts_rs::TS;

#[derive(Debug, Clone, thiserror::Error, Serialize, TS)]
#[serde(tag = "kind", content = "message", rename_all = "camelCase")]
#[ts(export)]
pub enum AppError {
    /// The user gave something we cannot use (bad URL, bad regex, missing file).
    #[error("{0}")]
    Invalid(String),
    /// Offline mode refused the connection before any packet left.
    #[error("{0}")]
    OfflineBlocked(String),
    /// The circuit breaker is open for this host.
    #[error("{0}")]
    CircuitOpen(String),
    #[error("{0}")]
    MissingSecret(String),
    /// The remote rejected the credentials (401 or 403).
    #[error("{0}")]
    Unauthorized(String),
    #[error("{0}")]
    Network(String),
    /// The remote answered with something we could not use.
    #[error("{0}")]
    Upstream(String),
    #[error("{0}")]
    Storage(String),
    #[error("{0}")]
    NotFound(String),
}

pub type Result<T> = std::result::Result<T, AppError>;

impl From<rusqlite::Error> for AppError {
    fn from(e: rusqlite::Error) -> Self { Self::Storage(e.to_string()) }
}
impl From<std::io::Error> for AppError {
    fn from(e: std::io::Error) -> Self { Self::Storage(e.to_string()) }
}
