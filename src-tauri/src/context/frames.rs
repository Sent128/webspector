//! Matches production stack frames to files in the workspace.

use std::path::Path;

use crate::types::StackFrame;

#[derive(Debug, Clone, PartialEq)]
pub struct SourceWindow { pub file: String, pub start_line: u32, pub focus_line: Option<u32>, pub text: String }

/// Crash site first, one window per distinct place, frames with no local file skipped.
pub fn resolve(_root: &Path, _frames: &[StackFrame], _context_lines: u32) -> Vec<SourceWindow> { todo!("workspace worker") }
