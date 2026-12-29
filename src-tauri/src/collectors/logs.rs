//! Local log files: plain text, JSON lines, JSON arrays, OTLP JSON, access logs, slow query logs.

use crate::error::Result;
use crate::types::RawLogs;

pub fn parse(_file_name: &str, _text: &str) -> Result<RawLogs> { todo!("workspace worker") }
pub fn parse_stack(_text: &str) -> Vec<crate::types::StackFrame> { todo!("workspace worker") }
