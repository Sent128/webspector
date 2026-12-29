//! The only way out to production and observability hosts (spec 5: rate limit, circuit breaker,
//! read-only, offline mode).

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use reqwest::header::HeaderMap;
use url::Url;

use crate::error::Result;

/// There is no variant that can change remote state. `Query` is for search endpoints that are
/// read-only but take their filter in a POST body.
pub enum ReadRequest {
    Get { url: Url, headers: HeaderMap },
    Query { url: Url, headers: HeaderMap, body: Vec<u8> },
}

pub struct Net {
    #[allow(dead_code)]
    offline: Arc<AtomicBool>,
}

impl Net {
    pub fn new(offline: Arc<AtomicBool>) -> Self { Self { offline } }

    /// Refuses a host that is not loopback or private while offline mode is on.
    pub async fn guard(&self, _url: &Url) -> Result<()> { todo!("network worker") }

    /// Waits for the host's rate limit, then sends. Does not follow redirects.
    pub async fn send(&self, _request: ReadRequest) -> Result<reqwest::Response> { todo!("network worker") }
}
pub async fn is_local(_url: &Url) -> bool { todo!("network worker") }
