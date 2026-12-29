//! OTLP JSON traces and logs: error spans, error log records and service-to-service calls.

use serde_json::Value;

use crate::error::Result;
use crate::types::RawLogs;

pub fn parse(_document: &Value) -> Result<RawLogs> { todo!("network worker") }
