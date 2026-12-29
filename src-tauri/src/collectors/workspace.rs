//! Local source tree and Git history. Never writes to the workspace.

use std::path::Path;

use crate::error::Result;
use crate::types::CommitInfo;

pub struct Workspace { pub branch: Option<String>, pub is_git: bool, pub file_count: u32, pub config_files: Vec<String>, pub recent_commits: Vec<CommitInfo> }

pub fn open(_root: &Path) -> Result<Workspace> { todo!("workspace worker") }

/// Reads a file inside `root`. Rejects paths and symlinks that lead outside.
pub fn read(_root: &Path, _relative: &str) -> Result<String> { todo!("workspace worker") }

/// The newest commits that touched any of `files`, newest first, each with its diff for those files.
pub fn commits_touching(_root: &Path, _files: &[String], _limit: usize) -> Result<Vec<(CommitInfo, String)>> { todo!("workspace worker") }
