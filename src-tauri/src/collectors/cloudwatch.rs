//! CloudWatch Logs `FilterLogEvents`, signed with SigV4.

use crate::error::Result;
use crate::net::Net;
use crate::types::RawLogs;

pub struct AwsCredentials { pub access_key_id: String, pub secret_access_key: String, pub session_token: Option<String> }

pub async fn fetch(_net: &Net, _region: &str, _log_group: &str, _filter: Option<&str>, _aws: &AwsCredentials, _hours: u32) -> Result<RawLogs> { todo!("network worker") }
