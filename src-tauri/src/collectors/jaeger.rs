//! Jaeger v3 query API, which answers in OTLP JSON.

use crate::error::Result;
use crate::net::Net;
use crate::types::RawLogs;

pub async fn fetch(_net: &Net, _base_url: &str, _service: &str, _hours: u32) -> Result<RawLogs> { todo!("network worker") }
