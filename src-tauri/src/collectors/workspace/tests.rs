use std::fs;

use git2::{IndexAddOption, Signature, Time};
use tempfile::TempDir;

use super::*;

fn write(root: &Path, file: &str, text: impl AsRef<[u8]>) {
    let path = root.join(file);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn commit_with(repo: &Repository, message: &str, seconds: i64, parents: &[Oid]) -> Oid {
    let mut index = repo.index().unwrap();
    index.add_all(["*"], IndexAddOption::DEFAULT, None).unwrap();
    index.update_all(["*"], None).unwrap();
    index.write().unwrap();
    let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
    let who = Signature::new("Dev", "dev@example.com", &Time::new(1_700_000_000 + seconds, 0)).unwrap();
    let parents: Vec<Commit> = parents.iter().map(|id| repo.find_commit(*id).unwrap()).collect();
    repo.commit(Some("HEAD"), &who, &who, message, &tree, &parents.iter().collect::<Vec<_>>()).unwrap()
}

fn commit(repo: &Repository, message: &str, seconds: i64) -> Oid {
    let parents: Vec<Oid> = repo.head().ok().and_then(|h| h.target()).into_iter().collect();
    commit_with(repo, message, seconds, &parents)
}

fn repo() -> (TempDir, Repository) {
    let dir = tempfile::tempdir().unwrap();
    let mut options = git2::RepositoryInitOptions::new();
    let repo = Repository::init_opts(dir.path(), options.initial_head("main").unwrap()).unwrap();
    (dir, repo)
}

fn summaries(found: &[(CommitInfo, String)]) -> Vec<&str> { found.iter().map(|(c, _)| c.summary.as_str()).collect() }

#[test]
fn folder_without_git() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "src/a.js", "a");
    write(dir.path(), ".github/workflows/ci.yml", "on: push");
    write(dir.path(), "logo.PNG", "x");
    write(dir.path(), "node_modules/x/index.js", "x");
    write(dir.path(), "target/debug/x.txt", "x");
    write(dir.path(), "ignored/secret.txt", "x");
    write(dir.path(), ".gitignore", "ignored/\n");
    let w = open(dir.path()).unwrap();
    assert!(!w.is_git && w.branch.is_none() && w.recent_commits.is_empty());
    assert_eq!(w.file_count, 3);
    assert_eq!(files(dir.path()), [".github/workflows/ci.yml", ".gitignore", "src/a.js"]);
    assert!(commits_touching(dir.path(), &["src/a.js".into()], 5).unwrap().is_empty());
    assert!(matches!(open(&dir.path().join("nope")), Err(AppError::NotFound(_))));
    assert!(matches!(open(&dir.path().join("logo.PNG")), Err(AppError::Invalid(_))));
}

#[test]
fn repository_before_its_first_commit() {
    let (dir, _repo) = repo();
    let w = open(dir.path()).unwrap();
    assert!(w.is_git && w.recent_commits.is_empty());
    assert_eq!(w.branch.as_deref(), Some("main"));
    assert!(commits_touching(dir.path(), &["a.js".into()], 5).unwrap().is_empty());
}

#[test]
fn recent_commits_newest_first_and_at_most_twenty() {
    let (dir, repo) = repo();
    for i in 0..25 {
        write(dir.path(), "a.js", format!("{i}"));
        write(dir.path(), &format!("only{i}.js"), "x");
        commit(&repo, &format!("change {i}\n\nbody"), i);
    }
    let w = open(dir.path()).unwrap();
    assert_eq!(w.recent_commits.len(), 20);
    let newest = &w.recent_commits[0];
    assert_eq!((newest.summary.as_str(), newest.timestamp.timestamp()), ("change 24", 1_700_000_024));
    assert_eq!(newest.files, ["a.js", "only24.js"]);
    assert_eq!(newest.id, repo.head().unwrap().target().unwrap().to_string());

    repo.set_head_detached(repo.head().unwrap().target().unwrap()).unwrap();
    let w = open(dir.path()).unwrap();
    assert_eq!((w.is_git, w.branch, w.recent_commits.len()), (true, None, 20));
}

#[test]
fn commits_touching_a_file_come_with_its_diff_only() {
    let (dir, repo) = repo();
    write(dir.path(), "src/a.js", "one\n");
    write(dir.path(), "src/b.js", "one\n");
    commit(&repo, "first", 0);
    write(dir.path(), "src/b.js", "two\n");
    commit(&repo, "only b", 1);
    write(dir.path(), "src/a.js", "two\n");
    write(dir.path(), "src/b.js", "three\n");
    commit(&repo, "both", 2);

    let found = commits_touching(dir.path(), &["src/a.js".into()], 5).unwrap();
    assert_eq!(summaries(&found), ["both", "first"]);
    let (info, diff) = &found[0];
    assert_eq!(info.files, ["src/a.js", "src/b.js"]);
    assert!(diff.contains("-one\n+two\n"), "{diff}");
    assert!(!diff.contains("b.js"), "{diff}");
    assert_eq!(summaries(&commits_touching(dir.path(), &["src/a.js".into()], 1).unwrap()), ["both"]);
    assert!(commits_touching(dir.path(), &["src/[ab].js".into()], 5).unwrap().is_empty());
}

#[test]
fn long_diffs_are_cut_and_say_so() {
    let (dir, repo) = repo();
    write(dir.path(), "a.txt", "line\n".repeat(1000));
    commit(&repo, "big", 0);
    let found = commits_touching(dir.path(), &["a.txt".into()], 1).unwrap();
    let diff = &found[0].1;
    assert!(diff.lines().count() <= MAX_DIFF_LINES + 1);
    assert!(diff.ends_with("diff lines cut)\n"));
}

#[test]
fn a_clean_merge_is_not_reported_next_to_the_commit_it_brings() {
    let (dir, repo) = repo();
    write(dir.path(), "a.js", "one\n");
    let base = commit(&repo, "base", 0);
    write(dir.path(), "a.js", "two\n");
    let side = commit(&repo, "on branch", 1);
    repo.set_head_detached(base).unwrap();
    repo.checkout_head(Some(git2::build::CheckoutBuilder::new().force())).unwrap();
    write(dir.path(), "b.js", "x\n");
    let main = commit(&repo, "on main", 2);
    write(dir.path(), "a.js", "two\n");
    commit_with(&repo, "merge", 3, &[main, side]);
    let found = commits_touching(dir.path(), &["a.js".into()], 5).unwrap();
    assert_eq!(summaries(&found), ["on branch", "base"]);
}

#[test]
fn subfolder_of_a_repository_sees_its_own_history() {
    let (dir, repo) = repo();
    write(dir.path(), "api/a.js", "one\n");
    write(dir.path(), "web/b.js", "one\n");
    commit(&repo, "both", 0);
    write(dir.path(), "web/b.js", "two\n");
    commit(&repo, "web only", 1);
    let api = dir.path().join("api");
    let w = open(&api).unwrap();
    assert!(w.is_git);
    assert_eq!(w.recent_commits.iter().map(|c| (c.summary.as_str(), c.files.clone())).collect::<Vec<_>>(), [("both", vec!["a.js".to_owned()])]);
    assert_eq!(summaries(&commits_touching(&api, &["a.js".into()], 5).unwrap()), ["both"]);
    // Not part of the repository around it.
    write(dir.path(), "untracked/x.js", "x");
    assert!(!open(&dir.path().join("untracked")).unwrap().is_git);
}

#[test]
fn read_stays_inside_the_workspace() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("project");
    write(dir.path(), "outside.txt", "secret");
    write(&root, "src/a.js", "let x = 'ก';\n");
    write(&root, "latin.txt", b"caf\xe9");
    write(&root, "data.bin", b"a\0b");
    write(&root, "big.txt", "x".repeat(MAX_READ as usize + 1));
    write(&root, "limit.txt", "x".repeat(MAX_READ as usize));
    write(&root, ".git/config", "[remote]");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(dir.path().join("outside.txt"), root.join("link.txt")).unwrap();
        std::os::unix::fs::symlink(dir.path(), root.join("up")).unwrap();
        std::os::unix::fs::symlink(root.join("src/a.js"), root.join("inner.js")).unwrap();
        assert!(matches!(read(&root, "link.txt"), Err(AppError::Invalid(_))));
        assert!(matches!(read(&root, "up/outside.txt"), Err(AppError::Invalid(_))));
        assert!(read(&root, "inner.js").is_ok());
        assert!(!files(&root).iter().any(|f| f.contains("outside") || f == "link.txt"));
    }
    assert_eq!(read(&root, "src/a.js").unwrap(), "let x = 'ก';\n");
    assert_eq!(read(&root, "./src/a.js").unwrap(), "let x = 'ก';\n");
    assert_eq!(read(&root, "latin.txt").unwrap(), "caf\u{fffd}");
    assert_eq!(read(&root, "limit.txt").unwrap().len(), MAX_READ as usize);
    let absolute = root.join("src/a.js");
    for path in ["../outside.txt", "src/../../outside.txt", "/etc/hosts", absolute.to_str().unwrap(), "data.bin", "big.txt", "src", ".git/config"] {
        assert!(matches!(read(&root, path), Err(AppError::Invalid(_))), "{path}");
    }
    assert!(matches!(read(&root, "missing.js"), Err(AppError::NotFound(_))));
}
