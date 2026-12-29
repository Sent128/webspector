//! Passive web scan (spec 4.1).

use crate::error::Result;
use crate::net::Net;
use crate::types::WebScan;

pub async fn scan(_net: &Net, _url: &str) -> Result<WebScan> { todo!("network worker") }
