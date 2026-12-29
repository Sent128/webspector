//! Known vulnerabilities from OSV.dev. Sends package names and versions, nothing else.

use crate::error::Result;
use crate::net::Net;
use crate::types::{Dependency, Finding};

pub async fn check(_net: &Net, _dependencies: &[Dependency]) -> Result<Vec<Finding>> { todo!("network worker") }
