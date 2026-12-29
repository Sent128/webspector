//! Least-privilege check for stored tokens (spec 5).

use crate::error::Result;
use crate::net::Net;
use crate::types::{SecretSlot, TokenCheck};

/// `base_url` is the API base for self-hosted Sentry or GitLab. `None` uses the public host.
pub async fn check(_net: &Net, _slot: SecretSlot, _secret: &str, _base_url: Option<&str>) -> Result<TokenCheck> { todo!("network worker") }
