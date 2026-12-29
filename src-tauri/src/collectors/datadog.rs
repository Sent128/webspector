//! Datadog log search.

use crate::error::Result;
use crate::net::Net;
use crate::types::RawLogs;

pub async fn fetch(_net: &Net, _site: &str, _query: &str, _token: &str, _hours: u32) -> Result<RawLogs> { todo!("network worker") }
