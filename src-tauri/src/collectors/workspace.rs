//! Local source tree and Git history. Never writes to the workspace.

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use chrono::DateTime;
use git2::{Commit, DiffFormat, DiffOptions, Oid, Repository, Sort};
use ignore::WalkBuilder;

use super::iac;
use crate::error::{AppError, Result};
use crate::types::CommitInfo;

const MAX_READ: u64 = 1024 * 1024;
const RECENT_COMMITS: usize = 20;
/// How far back `commits_touching` searches.
const MAX_LOOKBACK: usize = 500;
const MAX_DIFF_LINES: usize = 200;
/// A commit that vendors a library would otherwise list thousands of paths.
const MAX_FILES_PER_COMMIT: usize = 100;

pub struct Workspace { pub branch: Option<String>, pub is_git: bool, pub file_count: u32, pub config_files: Vec<String>, pub recent_commits: Vec<CommitInfo> }

pub fn open(root: &Path) -> Result<Workspace> {
    let root = canonical_root(root)?;
    let files = files(&root);
    let history = History::open(&root);
    Ok(Workspace {
        branch: history.as_ref().and_then(History::branch),
        is_git: history.is_some(),
        file_count: files.len() as u32,
        config_files: iac::config_files(&root, &files),
        recent_commits: history.map(|h| h.recent(RECENT_COMMITS)).unwrap_or_default(),
    })
}

/// Reads a file inside `root`. Rejects paths and symlinks that lead outside.
pub fn read(root: &Path, relative: &str) -> Result<String> { read_up_to(root, relative, MAX_READ) }

pub(crate) fn read_up_to(root: &Path, relative: &str, max: u64) -> Result<String> {
    Ok(String::from_utf8_lossy(&read_text(root, relative, max)?).into_owned())
}

/// Like `read`, but fails when the text would differ from the bytes on disk.
pub fn read_exact(root: &Path, relative: &str) -> Result<String> {
    String::from_utf8(read_text(root, relative, MAX_READ)?).map_err(|_| AppError::Invalid(tr!("{path}: not a UTF-8 file", path = relative)))
}

/// Whether `relative` would land inside `root`, also when it does not exist yet. A link on the way
/// may lead out.
pub fn stays_inside(root: &Path, relative: &str) -> bool {
    let Ok(root) = canonical_root(root) else { return false };
    let path = root.join(relative);
    let nearest = path.ancestors().find(|p| p.symlink_metadata().is_ok());
    nearest.and_then(|p| p.canonicalize().ok()).is_some_and(|p| p.starts_with(&root))
}

fn read_text(root: &Path, relative: &str, max: u64) -> Result<Vec<u8>> {
    let bytes = read_bytes(root, relative, max)?;
    if bytes[..bytes.len().min(8192)].contains(&0) {
        return Err(AppError::Invalid(tr!("{path}: this is a binary file and cannot be read as text", path = relative)));
    }
    Ok(bytes)
}

fn read_bytes(root: &Path, relative: &str, max: u64) -> Result<Vec<u8>> {
    let outside = || AppError::Invalid(tr!("{path}: outside the workspace, so it is not read", path = relative));
    let inner = Path::new(relative);
    if !inner.components().all(|c| matches!(c, Component::Normal(_) | Component::CurDir)) { return Err(outside()); }
    // `.git/config` can hold a remote URL with a token in it.
    if inner.components().any(|c| c.as_os_str() == ".git") {
        return Err(AppError::Invalid(tr!("{path}: files inside .git are not read", path = relative)));
    }
    let root = canonical_root(root)?;
    let missing = |_| AppError::NotFound(tr!("{path}: file not found in the workspace", path = relative));
    let path = root.join(inner).canonicalize().map_err(missing)?;
    if !path.starts_with(&root) { return Err(outside()); }

    let meta = path.metadata().map_err(missing)?;
    if !meta.is_file() { return Err(AppError::Invalid(tr!("{path}: not a file", path = relative))); }
    let mut bytes = Vec::new();
    std::fs::File::open(&path)
        .and_then(|f| f.take(max + 1).read_to_end(&mut bytes))
        .map_err(|e| AppError::Storage(tr!("{path}: could not be read: {reason}", path = relative, reason = e)))?;
    if bytes.len() as u64 > max { return Err(AppError::Invalid(tr!("{path}: the file is larger than {megabytes} MB", path = relative, megabytes = max >> 20))); }
    Ok(bytes)
}

/// The newest commits that touched any of `files`, newest first, each with its diff for those files.
pub fn commits_touching(root: &Path, files: &[String], limit: usize) -> Result<Vec<(CommitInfo, String)>> {
    let Some(history) = History::open(&canonical_root(root)?) else { return Ok(Vec::new()) };
    let paths: Vec<String> = files.iter().map(|f| format!("{}{}", history.prefix, f.trim_start_matches("./"))).collect();
    if paths.is_empty() { return Ok(Vec::new()); }
    let mut found = Vec::new();
    for commit in history.commits().take(MAX_LOOKBACK) {
        if found.len() == limit { break; }
        let Some(diff) = history.change(&commit, &paths) else { continue };
        found.push((history.describe(&commit), diff));
    }
    Ok(found)
}

fn canonical_root(root: &Path) -> Result<PathBuf> {
    let shown = root.display();
    let path = root.canonicalize().map_err(|_| AppError::NotFound(tr!("{path}: folder not found", path = shown)))?;
    if path.is_dir() { Ok(path) } else { Err(AppError::Invalid(tr!("{path}: not a folder", path = shown))) }
}

/// Every text file the project keeps, as sorted paths relative to `root` with `/` separators.
pub(crate) fn files(root: &Path) -> Vec<String> {
    const SKIPPED_DIRS: &[&str] = &[".git", "node_modules", "target", "__pycache__", ".venv", "venv", ".terraform", ".next", ".idea"];
    let mut files: Vec<String> = WalkBuilder::new(root)
        // CI and container settings live in dotfiles.
        .hidden(false)
        .require_git(false)
        .git_global(false)
        .filter_entry(|e| e.depth() == 0 || !(e.file_type().is_some_and(|t| t.is_dir()) && SKIPPED_DIRS.iter().any(|d| e.file_name() == *d)))
        .build()
        .flatten()
        // A symlink reports its own type, so links are never followed.
        .filter(|e| e.file_type().is_some_and(|t| t.is_file()))
        .filter_map(|e| {
            let relative = e.path().strip_prefix(root).ok()?;
            let parts: Option<Vec<&str>> = relative.iter().map(|p| p.to_str()).collect();
            parts.map(|p| p.join("/"))
        })
        .filter(|f| !is_binary_name(f))
        .collect();
    files.sort_unstable();
    files
}

/// Source-code files for a review: the ones in `first` (such as recently changed files) before
/// the rest of the workspace's code, deduplicated and capped at `limit`.
pub fn code_files(root: &Path, first: &[String], limit: usize) -> Vec<String> {
    let all = files(root);
    let is_code: std::collections::HashSet<&String> = all.iter().filter(|f| is_code_name(f)).collect();
    let mut chosen = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for file in first.iter().chain(all.iter()) {
        if chosen.len() == limit { break; }
        if is_code.contains(file) && seen.insert(file) { chosen.push(file.clone()); }
    }
    chosen
}

fn is_code_name(path: &str) -> bool {
    const EXTENSIONS: &[&str] = &[
        "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "pyi", "go", "java", "kt", "kts", "scala", "rb", "php", "c", "h",
        "cc", "cpp", "hpp", "cxx", "cs", "swift", "m", "mm", "ex", "exs", "erl", "clj", "cljs", "dart", "vue", "svelte", "sql", "sh", "bash", "lua",
    ];
    path.rsplit_once('.').is_some_and(|(_, ext)| EXTENSIONS.iter().any(|e| e.eq_ignore_ascii_case(ext)))
}

/// Folders down to three levels with how many files each holds, for the model to see the layout.
pub fn folder_tree(root: &Path) -> String {
    const DEPTH: usize = 3;
    const MAX_LINES: usize = 150;
    let mut counts: std::collections::BTreeMap<String, u32> = std::collections::BTreeMap::new();
    for file in files(root) {
        let folders: Vec<&str> = file.split('/').rev().skip(1).collect::<Vec<_>>().into_iter().rev().collect();
        for depth in 1..=folders.len().min(DEPTH) { *counts.entry(folders[..depth].join("/")).or_default() += 1; }
    }
    let mut lines: Vec<String> = counts.iter().take(MAX_LINES).map(|(folder, n)| format!("{folder}/ ({n} files)\n")).collect();
    if counts.len() > MAX_LINES { lines.push(format!("... {} more folders\n", counts.len() - MAX_LINES)); }
    lines.concat()
}

fn is_binary_name(path: &str) -> bool {
    const EXTENSIONS: &[&str] = &[
        "png", "jpg", "jpeg", "gif", "webp", "ico", "bmp", "tif", "tiff", "avif", "heic", "pdf", "zip", "gz", "tgz", "bz2", "xz",
        "zst", "7z", "rar", "tar", "jar", "war", "class", "o", "a", "so", "dylib", "dll", "exe", "bin", "wasm", "pyc", "woff",
        "woff2", "ttf", "otf", "eot", "mp3", "mp4", "mov", "avi", "webm", "wav", "ogg", "flac", "sqlite", "sqlite3", "db", "icns",
        "psd", "parquet", "onnx", "pt", "dmg", "iso", "rlib", "rmeta", "node", "DS_Store",
    ];
    path.rsplit_once('.').is_some_and(|(_, ext)| EXTENSIONS.iter().any(|e| e.eq_ignore_ascii_case(ext)))
}

/// A repository seen from the workspace folder, which may be a subfolder of it.
struct History {
    repo: Repository,
    /// Path of the workspace inside the repository, empty or ending in `/`.
    prefix: String,
}

impl History {
    fn open(root: &Path) -> Option<Self> {
        let repo = Repository::discover(root).ok()?;
        let top = repo.workdir()?.canonicalize().ok()?;
        let inside = root.strip_prefix(&top).ok()?.to_str()?.replace('\\', "/");
        if inside.is_empty() { return Some(Self { repo, prefix: String::new() }); }
        // A home folder under Git does not make every project below it part of that repository.
        repo.head().ok()?.peel_to_tree().ok()?.get_path(Path::new(&inside)).ok()?;
        Some(Self { repo, prefix: format!("{inside}/") })
    }

    /// `None` when HEAD is detached. Known even before the first commit.
    fn branch(&self) -> Option<String> {
        let head = self.repo.find_reference("HEAD").ok()?;
        let target = head.symbolic_target().ok().flatten()?;
        target.strip_prefix("refs/heads/").map(str::to_owned)
    }

    /// Newest first. Empty when nothing was committed yet.
    fn commits(&self) -> impl Iterator<Item = Commit<'_>> {
        let walk = self.repo.revwalk().and_then(|mut walk| {
            // Topological order would load the whole history first.
            walk.set_sorting(Sort::TIME)?;
            walk.push_head()?;
            Ok(walk)
        });
        walk.into_iter().flatten().flatten().filter_map(|id: Oid| self.repo.find_commit(id).ok())
    }

    fn recent(&self, limit: usize) -> Vec<CommitInfo> {
        let own = [self.prefix.trim_end_matches('/').to_owned()];
        self.commits()
            .take(MAX_LOOKBACK)
            .filter(|c| self.prefix.is_empty() || !self.unchanged(c, 0, &own))
            .take(limit)
            .map(|c| self.describe(&c))
            .collect()
    }

    fn describe(&self, commit: &Commit) -> CommitInfo {
        let own = [self.prefix.trim_end_matches('/').to_owned()];
        let paths = if self.prefix.is_empty() { &[][..] } else { &own };
        let files = self.diff(commit, 0, paths).map(|diff| {
            diff.deltas()
                .filter_map(|d| d.new_file().path().or(d.old_file().path())?.to_str()?.strip_prefix(&self.prefix).map(str::to_owned))
                .take(MAX_FILES_PER_COMMIT)
                .collect()
        });
        CommitInfo {
            id: commit.id().to_string(),
            timestamp: DateTime::from_timestamp(commit.time().seconds(), 0).unwrap_or_default(),
            summary: commit.summary().ok().flatten().unwrap_or_default().to_owned(),
            files: files.unwrap_or_default(),
        }
    }

    /// What `commit` changed in `paths` compared with its parent number `parent`.
    fn diff(&self, commit: &Commit, parent: usize, paths: &[String]) -> Option<git2::Diff<'_>> {
        let old = commit.parent(parent).ok().and_then(|p| p.tree().ok());
        let mut options = DiffOptions::new();
        options.disable_pathspec_match(true);
        for path in paths { options.pathspec(path).ok()?; }
        self.repo.diff_tree_to_tree(old.as_ref(), Some(&commit.tree().ok()?), Some(&mut options)).ok()
    }

    /// Compares object ids only, which is much cheaper than a diff.
    fn unchanged(&self, commit: &Commit, parent: usize, paths: &[String]) -> bool {
        let Ok(new) = commit.tree() else { return true };
        let old = commit.parent(parent).ok().and_then(|p| p.tree().ok());
        paths.iter().all(|p| {
            let entry = |tree: &git2::Tree| tree.get_path(Path::new(p)).ok().map(|e| e.id());
            entry(&new) == old.as_ref().and_then(entry)
        })
    }

    /// The patch for `paths`, or `None` when the commit did not change them.
    fn change(&self, commit: &Commit, paths: &[String]) -> Option<String> {
        // A merge that equals one of its parents here only carries changes that parent shows itself.
        if (0..commit.parent_count().max(1)).any(|p| self.unchanged(commit, p, paths)) { return None; }
        let mut text = String::new();
        let mut lines = 0;
        self.diff(commit, 0, paths)?
            .print(DiffFormat::Patch, |_, _, line| {
                // A file header is one callback with several lines.
                let content = String::from_utf8_lossy(line.content());
                lines += content.lines().count();
                if lines <= MAX_DIFF_LINES {
                    if matches!(line.origin(), '+' | '-' | ' ') { text.push(line.origin()); }
                    text.push_str(&content);
                }
                true
            })
            .ok()?;
        if lines > MAX_DIFF_LINES { text.push_str(&format!("... ({} diff lines cut)\n", lines - MAX_DIFF_LINES)); }
        Some(text)
    }
}

#[cfg(test)]
mod tests;
