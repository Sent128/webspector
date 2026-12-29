//! Local code search for RAG: SQLite FTS5 for keywords, sqlite-vec for embeddings.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Once;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sha2::{Digest, Sha256};

use crate::collectors::workspace;
use crate::error::{AppError, Result};
use crate::sanitizer::{Sanitizer, Tally};
use crate::types::IndexStatus;

const CHUNK_LINES: usize = 60;
const OVERLAP: usize = 10;
/// Embedding models read about 2000 tokens at a time.
const MAX_CHUNK_BYTES: usize = 6000;
const MAX_FILE: u64 = 512 * 1024;
/// How many results of each search take part in the ranking.
const CANDIDATES: usize = 50;
/// Usual constant of reciprocal rank fusion. A larger one flattens the weight of the first ranks.
const RRF_K: f64 = 60.0;

#[derive(Debug, Clone, PartialEq)]
pub struct Chunk { pub id: i64, pub file: String, pub start_line: u32, pub text: String }

pub struct CodeIndex { db: Connection }

impl CodeIndex {
    pub fn open(db: &Path) -> Result<Self> {
        load_vector_extension();
        let db = Connection::open(db)?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        // The index can be rebuilt from the workspace, so a lost last write costs nothing.
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS files(
                 workspace TEXT NOT NULL, path TEXT NOT NULL, hash TEXT NOT NULL, PRIMARY KEY(workspace, path)) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS chunks(
                 id INTEGER PRIMARY KEY AUTOINCREMENT, workspace TEXT NOT NULL, file TEXT NOT NULL, start_line INTEGER NOT NULL, text TEXT NOT NULL);
             CREATE INDEX IF NOT EXISTS chunks_by_file ON chunks(workspace, file);
             CREATE VIRTUAL TABLE IF NOT EXISTS words USING fts5(body, path, content='', contentless_delete=1);
             CREATE TABLE IF NOT EXISTS models(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, dimension INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS embedded(
                 model INTEGER NOT NULL, chunk INTEGER NOT NULL, PRIMARY KEY(model, chunk)) WITHOUT ROWID;",
        )?;
        Ok(Self { db })
    }

    /// Re-chunks files whose content changed and drops deleted ones. Unchanged files keep their
    /// embeddings. Text is cleaned first, so the index is no second copy of a hardcoded secret.
    pub fn refresh(&mut self, workspace_id: &str, root: &Path, sanitizer: &Sanitizer) -> Result<IndexStatus> {
        let root = root.canonicalize().map_err(|_| AppError::NotFound(tr!("{path}: folder not found", path = root.display())))?;
        let tx = self.db.transaction()?;
        let mut known: HashMap<String, String> = tx
            .prepare("SELECT path, hash FROM files WHERE workspace = ?1")?
            .query_map([workspace_id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;

        for path in workspace::files(&root).into_iter().filter(|p| is_indexable(p)) {
            // Unreadable, binary and oversized files stay out of the index.
            let Ok(text) = workspace::read_up_to(&root, &path, MAX_FILE) else { continue };
            if is_minified(&text) { continue; }
            let hash = hex::encode(Sha256::digest(&text));
            if known.remove(&path).as_ref() == Some(&hash) { continue; }
            drop_file(&tx, workspace_id, &path)?;
            tx.execute("INSERT INTO files VALUES (?1, ?2, ?3)", params![workspace_id, path, hash])?;
            let text = sanitizer.clean(&text, &mut Tally::default());
            for (start_line, chunk) in chunks(text.as_str()) {
                tx.execute("INSERT INTO chunks(workspace, file, start_line, text) VALUES (?1, ?2, ?3, ?4)", params![workspace_id, path, start_line, chunk])?;
                tx.execute("INSERT INTO words(rowid, body, path) VALUES (?1, ?2, ?3)", params![tx.last_insert_rowid(), split_identifiers(chunk), split_identifiers(&path)])?;
            }
        }
        for path in known.into_keys() { drop_file(&tx, workspace_id, &path)?; }
        tx.commit()?;
        self.status(workspace_id)
    }

    /// Current size of the index, with the model that covers most of it.
    pub fn status(&self, workspace_id: &str) -> Result<IndexStatus> {
        let chunks = self.db.query_row("SELECT count(*) FROM chunks WHERE workspace = ?1", [workspace_id], |r| r.get(0))?;
        let best = self.db.query_row(
            "SELECT m.name, count(*) FROM embedded e JOIN models m ON m.id = e.model JOIN chunks c ON c.id = e.chunk
             WHERE c.workspace = ?1 GROUP BY m.id ORDER BY count(*) DESC, m.id DESC LIMIT 1",
            [workspace_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).optional()?;
        let (embedding_model, embedded) = best.map_or((None, 0), |(name, count)| (Some(name), count));
        Ok(IndexStatus { chunks, embedded, embedding_model })
    }

    /// Chunks with no embedding from `model` yet.
    pub fn pending(&self, workspace_id: &str, model: &str, limit: usize) -> Result<Vec<Chunk>> {
        let mut query = self.db.prepare(
            "SELECT id, file, start_line, text FROM chunks c WHERE workspace = ?1 AND NOT EXISTS (
                 SELECT 1 FROM embedded e JOIN models m ON m.id = e.model WHERE e.chunk = c.id AND m.name = ?2)
             ORDER BY id LIMIT ?3",
        )?;
        let rows = query.query_map(params![workspace_id, model, limit as i64], read_chunk)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn store_embeddings(&mut self, model: &str, vectors: &[(i64, Vec<f32>)]) -> Result<()> {
        let Some(dimension) = vectors.first().map(|(_, v)| v.len()) else { return Ok(()) };
        let usable = |v: &Vec<f32>| !v.is_empty() && v.len() == dimension && v.iter().all(|x| x.is_finite());
        if !vectors.iter().all(|(_, v)| usable(v)) {
            return Err(AppError::Invalid(tr!("The model {model} returned unusable embeddings (different sizes or values that are not numbers)", model)));
        }
        let tx = self.db.transaction()?;
        let id = model_table(&tx, model, dimension)?;
        for (chunk, vector) in vectors {
            // The file may have changed while the model was working.
            let workspace: Option<String> = tx.query_row("SELECT workspace FROM chunks WHERE id = ?1", [chunk], |r| r.get(0)).optional()?;
            let Some(workspace) = workspace else { continue };
            tx.execute(&format!("DELETE FROM vectors_{id} WHERE chunk = ?1"), [chunk])?;
            tx.execute(&format!("INSERT INTO vectors_{id}(chunk, workspace, embedding) VALUES (?1, ?2, ?3)"), params![chunk, workspace, blob(vector)])?;
            tx.execute("INSERT OR IGNORE INTO embedded VALUES (?1, ?2)", params![id, chunk])?;
        }
        Ok(tx.commit()?)
    }

    /// Keyword search, fused with vector search when `vector` is given as (model, query embedding).
    pub fn search(&self, workspace_id: &str, query: &str, vector: Option<(&str, &[f32])>, limit: usize) -> Result<Vec<Chunk>> {
        let mut rankings = Vec::new();
        if let Some(words) = fts_query(query) {
            // A hit in the path outweighs one in the body.
            let mut statement = self.db.prepare(
                "SELECT w.rowid FROM words w JOIN chunks c ON c.id = w.rowid WHERE words MATCH ?1 AND c.workspace = ?2 ORDER BY bm25(words, 1.0, 3.0), w.rowid LIMIT ?3",
            )?;
            rankings.push(ids(statement.query_map(params![words, workspace_id, CANDIDATES as i64], |r| r.get(0))?)?);
        }
        if let Some((model, vector)) = vector {
            let table: Option<i64> = self.db.query_row("SELECT id FROM models WHERE name = ?1 AND dimension = ?2", params![model, vector.len() as i64], |r| r.get(0)).optional()?;
            if let Some(id) = table {
                let mut statement = self.db.prepare(&format!("SELECT chunk FROM vectors_{id} WHERE embedding MATCH ?1 AND k = ?2 AND workspace = ?3 ORDER BY distance"))?;
                rankings.push(ids(statement.query_map(params![blob(vector), CANDIDATES as i64, workspace_id], |r| r.get(0))?)?);
            }
        }

        let mut scores: HashMap<i64, f64> = HashMap::new();
        for ranking in &rankings {
            for (rank, id) in ranking.iter().enumerate() { *scores.entry(*id).or_default() += 1.0 / (RRF_K + rank as f64 + 1.0); }
        }
        let mut found: Vec<(i64, f64)> = scores.into_iter().collect();
        found.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        let mut read = self.db.prepare("SELECT id, file, start_line, text FROM chunks WHERE id = ?1")?;
        Ok(found.into_iter().take(limit).map(|(id, _)| read.query_row([id], read_chunk)).collect::<rusqlite::Result<_>>()?)
    }

    /// Forgets everything about one workspace.
    pub fn remove(&mut self, workspace_id: &str) -> Result<()> {
        let tx = self.db.transaction()?;
        let files: Vec<String> = tx.prepare("SELECT path FROM files WHERE workspace = ?1")?.query_map([workspace_id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        for file in files { drop_file(&tx, workspace_id, &file)?; }
        Ok(tx.commit()?)
    }
}

/// Makes `vec0` tables available to every connection this process opens from now on.
fn load_vector_extension() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // SAFETY: sqlite-vec declares its entry point without the arguments SQLite passes. The C
        // function takes exactly the ones in this signature.
        unsafe {
            let init = std::mem::transmute::<*const (), rusqlite::auto_extension::RawAutoExtension>(sqlite_vec::sqlite3_vec_init as *const ());
            rusqlite::auto_extension::register_auto_extension(init).expect("SQLite accepts the extension");
        }
    });
}

/// The vector table of `model`. A vector table has a fixed dimension, so a model that starts to
/// answer in another one gets a new table and its chunks become pending again.
fn model_table(tx: &Transaction, model: &str, dimension: usize) -> Result<i64> {
    let known: Option<(i64, i64)> = tx.query_row("SELECT id, dimension FROM models WHERE name = ?1", [model], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
    if let Some((id, old)) = known {
        if old == dimension as i64 { return Ok(id); }
        tx.execute_batch(&format!("DROP TABLE vectors_{id}; DELETE FROM embedded WHERE model = {id}; DELETE FROM models WHERE id = {id};"))?;
    }
    tx.execute("INSERT INTO models(name, dimension) VALUES (?1, ?2)", params![model, dimension as i64])?;
    let id = tx.last_insert_rowid();
    tx.execute_batch(&format!(
        "CREATE VIRTUAL TABLE vectors_{id} USING vec0(chunk INTEGER PRIMARY KEY, workspace TEXT PARTITION KEY, embedding FLOAT[{dimension}] distance_metric=cosine)"
    ))?;
    Ok(id)
}

fn drop_file(tx: &Transaction, workspace: &str, path: &str) -> Result<()> {
    let chunks = ids(tx.prepare_cached("SELECT id FROM chunks WHERE workspace = ?1 AND file = ?2")?.query_map([workspace, path], |r| r.get(0))?)?;
    let models = ids(tx.prepare_cached("SELECT id FROM models")?.query_map([], |r| r.get(0))?)?;
    for chunk in chunks {
        tx.execute("DELETE FROM words WHERE rowid = ?1", [chunk])?;
        tx.execute("DELETE FROM embedded WHERE chunk = ?1", [chunk])?;
        for model in &models { tx.execute(&format!("DELETE FROM vectors_{model} WHERE chunk = ?1"), [chunk])?; }
        tx.execute("DELETE FROM chunks WHERE id = ?1", [chunk])?;
    }
    tx.execute("DELETE FROM files WHERE workspace = ?1 AND path = ?2", [workspace, path])?;
    Ok(())
}

fn ids(rows: impl Iterator<Item = rusqlite::Result<i64>>) -> Result<Vec<i64>> { Ok(rows.collect::<rusqlite::Result<_>>()?) }

fn read_chunk(r: &rusqlite::Row) -> rusqlite::Result<Chunk> {
    Ok(Chunk { id: r.get(0)?, file: r.get(1)?, start_line: r.get(2)?, text: r.get(3)? })
}

fn blob(vector: &[f32]) -> Vec<u8> { vector.iter().flat_map(|x| x.to_le_bytes()).collect() }

/// False for files that hold secrets, generated files, and data that says nothing about the code.
fn is_indexable(path: &str) -> bool {
    const NAMES: &[&str] = &[
        "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "cargo.lock", "poetry.lock", "uv.lock",
        "pipfile.lock", "composer.lock", "gemfile.lock", "go.sum", "flake.lock",
        "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".npmrc", ".pypirc", ".git-credentials", "auth.json", ".netrc", ".pgpass", ".htpasswd", "credentials", "credentials.json", "kubeconfig",
    ];
    const ENDINGS: &[&str] = &[
        ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".ppk", ".asc", ".tfvars", ".tfvars.json", ".env", ".p8", ".kdbx", ".tfstate", ".tfstate.backup",
        ".min.js", ".min.css", ".map", ".snap", ".svg", ".csv", ".tsv", ".log",
    ];
    let name = path.rsplit('/').next().unwrap_or(path).to_lowercase();
    !NAMES.contains(&name.as_str()) && !name.starts_with(".env") && !name.contains(".env.") && !ENDINGS.iter().any(|e| name.ends_with(e))
}

fn is_minified(text: &str) -> bool { text.len() > 2000 && text.len() / (text.lines().count().max(1)) > 300 }

/// Pieces of about `CHUNK_LINES` lines with their first line number. A piece ends where a new
/// top-level block starts when there is one nearby, and the next piece repeats its last lines.
fn chunks(text: &str) -> Vec<(u32, &str)> {
    // Offset of each line start, and the end of the text.
    let starts: Vec<usize> = std::iter::once(0).chain(text.match_indices('\n').map(|(i, _)| i + 1)).filter(|&i| i < text.len()).chain([text.len()]).collect();
    let count = starts.len() - 1;
    let line = |i: usize| text[starts[i]..starts[i + 1]].trim_end();
    let mut found = Vec::new();
    let mut from = 0;
    while from < count {
        let fits = |end: usize| starts[end] - starts[from] <= MAX_CHUNK_BYTES;
        let end = if count - from <= CHUNK_LINES + OVERLAP { count } else {
            // Prefer a blank line before a top-level line, then either one alone, close to the target.
            let quality = |i: usize| {
                let top_level = !line(i).starts_with([' ', '\t', '}', ')', ']']) && !line(i).is_empty();
                usize::from(top_level) + usize::from(line(i - 1).is_empty())
            };
            let target = from + CHUNK_LINES;
            (target - 15..=target + 10).max_by_key(|&i| (quality(i), std::cmp::Reverse(i.abs_diff(target)))).unwrap_or(target)
        };
        // One line may be longer than the limit by itself.
        let end = (from + 1..=end).rev().find(|&e| fits(e)).unwrap_or(from + 1);
        let piece = text[starts[from]..starts[end]].trim_end();
        if !piece.trim().is_empty() { found.push((from as u32 + 1, piece)); }
        if end == count { break; }
        from = end.saturating_sub(OVERLAP).max(from + 1);
    }
    found
}

/// Puts a space between the words of `getUserById`, so that it reads like `get_user_by_id`.
fn split_identifiers(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 8);
    let mut chars = text.chars().peekable();
    let mut previous = ' ';
    while let Some(c) = chars.next() {
        let starts_word = c.is_uppercase() && (previous.is_lowercase() || previous.is_ascii_digit() || (previous.is_uppercase() && chars.peek().is_some_and(|n| n.is_lowercase())));
        if starts_word { out.push(' '); }
        // SQLite keeps `_` out of words already.
        out.push(c);
        previous = c;
    }
    out
}

/// An FTS5 expression that matches any word of `text`. Quoting every word leaves no operators.
fn fts_query(text: &str) -> Option<String> {
    let mut terms: Vec<String> = Vec::new();
    for token in text.split(|c: char| !(c.is_alphanumeric() || c == '_')).filter(|t| !t.is_empty()) {
        let spaced = split_identifiers(token).replace('_', " ").to_lowercase();
        let words: Vec<&str> = spaced.split_whitespace().collect();
        // The whole identifier as a phrase is rare, so it ranks above its parts.
        if words.len() > 1 { terms.push(format!("\"{}\"", words.join(" "))); }
        terms.extend(words.iter().filter(|w| w.chars().count() > 1).map(|w| format!("\"{w}\"")));
    }
    let mut seen = std::collections::HashSet::new();
    terms.retain(|t| seen.insert(t.clone()));
    terms.truncate(64);
    (!terms.is_empty()).then(|| terms.join(" OR "))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use tempfile::TempDir;

    use super::*;

    struct Fixture { dir: TempDir, index: CodeIndex }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::Builder::new().prefix("demo").tempdir().unwrap();
            fs::create_dir(dir.path().join("ws")).unwrap();
            let index = CodeIndex::open(&dir.path().join("index.db")).unwrap();
            Self { dir, index }
        }
        fn root(&self) -> PathBuf { self.dir.path().join("ws") }
        fn write(&self, path: &str, text: &str) {
            let path = self.root().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        fn refresh(&mut self) -> IndexStatus { self.index.refresh("ws", &self.root(), &Sanitizer::new(&[]).unwrap()).unwrap() }
        fn files(&self, query: &str) -> Vec<String> { names(self.index.search("ws", query, None, 10).unwrap()) }
    }

    fn names(chunks: Vec<Chunk>) -> Vec<String> { chunks.into_iter().map(|c| c.file).collect() }

    #[test]
    fn a_hardcoded_secret_is_not_copied_into_the_index() {
        let mut f = Fixture::new();
        f.write("config.py", "API_KEY = \"hunter2-hunter2\"\ndef connect():\n    pass\n");
        f.write("prod.env", "X=1");
        f.write(".git-credentials", "https://bob:hunter2-hunter2@example.com");
        assert_eq!(f.refresh().chunks, 1);
        let found = f.index.search("ws", "connect", None, 5).unwrap();
        assert!(found[0].text.contains("def connect") && !found[0].text.contains("hunter2"), "{found:?}");
    }

    #[test]
    fn finds_an_identifier_in_any_spelling() {
        let mut f = Fixture::new();
        f.write("repo.py", "def get_user_by_id(id):\n    return 1\n");
        f.write("api.ts", "export function getUserById(id) {}\n");
        f.write("noise.ts", "// the user may get a coupon\nconst id = 1;\n");
        f.write("XMLHttpClient.java", "class XMLHttpClient {}\n");
        f.refresh();
        for query in ["getUserById", "get_user_by_id", "GetUserByID"] {
            let found = f.files(query);
            assert_eq!(found.iter().take(2).collect::<std::collections::BTreeSet<_>>(), [&"api.ts".to_owned(), &"repo.py".to_owned()].into(), "{query}: {found:?}");
        }
        assert_eq!(f.files("xml http client"), ["XMLHttpClient.java"]);
    }

    #[test]
    fn user_text_is_never_query_syntax() {
        let mut f = Fixture::new();
        f.write("a.js", "const near = order.customer;\n");
        f.refresh();
        for query in ["\"", "order AND", "NEAR(order customer", "body: order", "order* -customer", "(order", "'; DROP TABLE chunks; --", "TypeError: Cannot read 'order'"] {
            let result = f.index.search("ws", query, None, 5);
            assert!(result.is_ok(), "{query}: {result:?}");
        }
        assert_eq!(f.files("why is order* null?"), ["a.js"]);
        assert!(f.files("").is_empty() && f.files("?!").is_empty());
        assert_eq!(f.refresh().chunks, 1);
    }

    #[test]
    fn secrets_and_generated_files_are_not_indexed() {
        let mut f = Fixture::new();
        let marker = "findmarker\n";
        for path in [".env", ".env.production", "certs/server.pem", "a.key", "id_rsa", "b.p12", "package-lock.json", "Cargo.lock", "app.min.js", "prod.tfvars"] { f.write(path, marker); }
        f.write("bundle.js", &"findmarker;".repeat(400));
        f.write("huge.js", &marker.repeat(60_000));
        f.write("ok/app.js", marker);
        f.write(".github/ci.yml", marker);
        f.refresh();
        let mut found = f.files("findmarker");
        found.sort();
        assert_eq!(found, [".github/ci.yml", "ok/app.js"]);
    }

    #[test]
    fn refresh_only_touches_what_changed() {
        let mut f = Fixture::new();
        f.write("a.js", "alpha\n");
        f.write("b.js", "bravo\n");
        f.write("c.js", "charlie\n");
        assert_eq!(f.refresh(), IndexStatus { chunks: 3, embedded: 0, embedding_model: None });
        let vectors: Vec<(i64, Vec<f32>)> = f.index.pending("ws", "m", 10).unwrap().into_iter().map(|c| (c.id, vec![1.0, c.id as f32])).collect();
        f.index.store_embeddings("m", &vectors).unwrap();
        assert_eq!(f.index.status("ws").unwrap(), IndexStatus { chunks: 3, embedded: 3, embedding_model: Some("m".into()) });

        f.write("b.js", "bravo two\n");
        fs::remove_file(f.root().join("c.js")).unwrap();
        assert_eq!(f.refresh(), IndexStatus { chunks: 2, embedded: 1, embedding_model: Some("m".into()) });
        assert_eq!(names(f.index.pending("ws", "m", 10).unwrap()), ["b.js"]);
        assert!(f.files("charlie").is_empty());
        assert_eq!(names(f.index.search("ws", "zzz", Some(("m", &[1.0, 1.0])), 10).unwrap()), ["a.js"]);
        // An embedding that arrives for a chunk that is gone is ignored.
        f.index.store_embeddings("m", &[(vectors[2].0, vec![1.0, 1.0])]).unwrap();
        assert_eq!(f.index.status("ws").unwrap().embedded, 1);
    }

    #[test]
    fn keyword_and_vector_ranks_are_fused() {
        let mut f = Fixture::new();
        f.write("words.js", "payment payment payment\n");
        f.write("both.js", "payment gateway for the shop\n");
        f.write("meaning.js", "charge the card\n");
        f.write("far.js", "render a button\n");
        f.refresh();
        let vector = |file: &str| match file { "both.js" => vec![1.0, 0.1, 0.0], "meaning.js" => vec![1.0, 0.0, 0.0], "words.js" => vec![-1.0, 0.0, 0.0], _ => vec![0.0, 0.0, 1.0] };
        let vectors: Vec<_> = f.index.pending("ws", "m", 10).unwrap().into_iter().map(|c| (c.id, vector(&c.file))).collect();
        f.index.store_embeddings("m", &vectors).unwrap();
        let found = names(f.index.search("ws", "payment", Some(("m", &[1.0, 0.0, 0.0])), 3).unwrap());
        assert_eq!(found.len(), 3);
        assert_eq!(found[0], "both.js");
        assert!(found.contains(&"meaning.js".into()), "{found:?}");
        // Keywords still work when the model has no vectors here, or another size.
        assert_eq!(f.index.search("ws", "gateway", Some(("other", &[1.0])), 3).unwrap().len(), 1);
        assert_eq!(f.index.search("ws", "gateway", Some(("m", &[1.0])), 3).unwrap().len(), 1);
    }

    #[test]
    fn a_model_may_change_its_dimension() {
        let mut f = Fixture::new();
        f.write("a.js", "alpha\n");
        f.write("b.js", "bravo\n");
        f.refresh();
        let ids: Vec<i64> = f.index.pending("ws", "m", 10).unwrap().iter().map(|c| c.id).collect();
        f.index.store_embeddings("m", &[(ids[0], vec![1.0, 0.0]), (ids[1], vec![0.0, 1.0])]).unwrap();
        f.index.store_embeddings("m", &[(ids[0], vec![1.0, 0.0, 0.0])]).unwrap();
        assert_eq!(names(f.index.pending("ws", "m", 10).unwrap()), ["b.js"]);
        assert!(matches!(f.index.store_embeddings("m", &[(ids[0], vec![1.0]), (ids[1], vec![1.0, 2.0])]), Err(AppError::Invalid(_))));
        assert!(matches!(f.index.store_embeddings("m", &[(ids[0], vec![f32::NAN])]), Err(AppError::Invalid(_))));
    }

    #[test]
    fn workspaces_are_separate_and_removable() {
        let mut f = Fixture::new();
        f.write("a.js", "alpha\n");
        f.refresh();
        let root = f.root();
        f.index.refresh("other", &root, &Sanitizer::new(&[]).unwrap()).unwrap();
        for ws in ["ws", "other"] {
            let vectors: Vec<_> = f.index.pending(ws, "m", 10).unwrap().iter().map(|c| (c.id, vec![1.0, 0.0])).collect();
            f.index.store_embeddings("m", &vectors).unwrap();
        }
        f.index.remove("ws").unwrap();
        f.index.remove("ws").unwrap();
        assert!(f.index.search("ws", "alpha", Some(("m", &[1.0, 0.0])), 5).unwrap().is_empty());
        assert_eq!(f.index.search("other", "alpha", Some(("m", &[1.0, 0.0])), 5).unwrap().len(), 1);
        assert_eq!(f.index.status("ws").unwrap(), IndexStatus { chunks: 0, embedded: 0, embedding_model: None });

        // The index survives a restart.
        let path = f.dir.path().join("index.db");
        drop(f.index);
        assert_eq!(CodeIndex::open(&path).unwrap().status("other").unwrap().embedded, 1);
    }

    #[test]
    fn chunks_cover_the_file_and_prefer_block_borders() {
        let function = |n: usize| format!("function f{n}() {{\n{}}}\n\n", "  work();\n".repeat(25));
        let text: String = (0..10).map(function).collect();
        let pieces = chunks(&text);
        let lines: Vec<&str> = text.lines().collect();
        assert!(pieces.len() >= 4);
        for (start, piece) in &pieces {
            let count = piece.lines().count();
            assert!(count <= CHUNK_LINES + OVERLAP);
            assert_eq!(piece.lines().collect::<Vec<_>>(), lines[*start as usize - 1..*start as usize - 1 + count]);
        }
        assert!(pieces[..pieces.len() - 1].iter().all(|(_, p)| p.ends_with("\n}")), "{pieces:#?}");
        for pair in pieces.windows(2) {
            let end = pair[0].0 as usize + pair[0].1.lines().count();
            assert!((pair[1].0 as usize) < end && end - pair[1].0 as usize <= OVERLAP);
        }
        assert_eq!(chunks("one\ntwo"), [(1, "one\ntwo")]);
        assert!(chunks("").is_empty() && chunks("\n\n").is_empty());
        // Long lines are limited by size, and one huge line still makes progress.
        let wide = format!("{}\n", "ก".repeat(500)).repeat(40);
        assert!(chunks(&wide).iter().all(|(_, p)| p.len() <= MAX_CHUNK_BYTES));
        assert_eq!(chunks(&"y".repeat(20_000)).len(), 1);
    }

    #[test]
    fn index_can_move_between_threads() {
        fn assert_send<T: Send>() {}
        assert_send::<CodeIndex>();
    }
}
