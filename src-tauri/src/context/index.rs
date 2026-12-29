//! Local code search for RAG: SQLite FTS5 for keywords, sqlite-vec for embeddings.

use std::path::Path;

use crate::error::Result;
use crate::types::IndexStatus;

#[derive(Debug, Clone, PartialEq)]
pub struct Chunk { pub id: i64, pub file: String, pub start_line: u32, pub text: String }

pub struct CodeIndex {}

impl CodeIndex {
    pub fn open(_db: &Path) -> Result<Self> { todo!("workspace worker") }
    /// Re-chunks files whose content changed and drops deleted ones. Unchanged files keep their embeddings.
    pub fn refresh(&mut self, _workspace_id: &str, _root: &Path) -> Result<IndexStatus> { todo!("workspace worker") }
    /// Chunks with no embedding from `model` yet.
    pub fn pending(&self, _workspace_id: &str, _model: &str, _limit: usize) -> Result<Vec<Chunk>> { todo!("workspace worker") }
    pub fn store_embeddings(&mut self, _model: &str, _vectors: &[(i64, Vec<f32>)]) -> Result<()> { todo!("workspace worker") }
    /// Keyword search, fused with vector search when `vector` is given as (model, query embedding).
    pub fn search(&self, _workspace_id: &str, _query: &str, _vector: Option<(&str, &[f32])>, _limit: usize) -> Result<Vec<Chunk>> { todo!("workspace worker") }
    pub fn remove(&mut self, _workspace_id: &str) -> Result<()> { todo!("workspace worker") }
}
