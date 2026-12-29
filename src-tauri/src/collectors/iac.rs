//! Infrastructure and manifest files: graph, misconfigurations, dependency versions.

use std::path::Path;

use crate::error::Result;
use crate::types::WorkspaceAnalysis;

pub fn analyze(_root: &Path) -> Result<WorkspaceAnalysis> { todo!("workspace worker") }
