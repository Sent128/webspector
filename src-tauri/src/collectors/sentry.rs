//! Sentry issues and their latest events.

use crate::error::Result;
use crate::net::Net;
use crate::types::RawLogs;

pub async fn fetch(_net: &Net, _base_url: &str, _organization: &str, _project: Option<&str>, _token: &str, _hours: u32) -> Result<RawLogs> { todo!("network worker") }
