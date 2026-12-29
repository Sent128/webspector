//! Read-only snapshot of a GitHub or GitLab repository.

use std::path::Path;

use crate::error::Result;
use crate::net::Net;
use crate::types::{CommitInfo, RemoteRepo};

pub struct Snapshot { pub branch: Option<String>, pub recent_commits: Vec<CommitInfo> }

/// Unpacks the archive into `dest`, which must be empty.
pub async fn download(_net: &Net, _repo: &RemoteRepo, _token: Option<&str>, _dest: &Path) -> Result<Snapshot> { todo!("network worker") }
