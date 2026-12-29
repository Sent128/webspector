//! Real network collectors that cost nothing and need no credentials: a tokenless fetch of a
//! public repository, and a live OSV.dev dependency check. Ignored by default:
//!
//! REPO=Sent128/webspector cargo test --test live_net -- --ignored --nocapture

use std::sync::Arc;

use webspector_lib::app::App;
use webspector_lib::storage::MemorySecrets;
use webspector_lib::types::*;

fn env(name: &str, default: &str) -> String { std::env::var(name).unwrap_or_else(|_| default.into()) }

#[tokio::test(flavor = "multi_thread")]
#[ignore = "talks to the real GitHub and OSV.dev"]
async fn a_public_repo_is_fetched_and_its_dependencies_checked_live() {
    let data = tempfile::tempdir().unwrap();
    let app = App::open(data.path(), Arc::new(MemorySecrets::default())).unwrap();

    let (source, base_url) = match env("SOURCE", "github").as_str() {
        "gitlab" | "gitLab" => (WorkspaceSource::GitLab, env("BASE_URL", "https://gitlab.com")),
        _ => (WorkspaceSource::GitHub, env("BASE_URL", "https://api.github.com")),
    };
    let repo = RemoteRepo { source, base_url, repo: env("REPO", "Sent128/webspector"), reference: None };
    let info = app.fetch_remote_workspace(&repo).await.unwrap();
    println!("fetched {} on branch {:?}: {} files, {} config files, {} recent commits",
        info.label, info.branch, info.file_count, info.config_files.len(), info.recent_commits.len());
    assert!(info.file_count > 0 && !info.recent_commits.is_empty());

    let analysis = app.analyze_workspace(&info.id).await.unwrap();
    println!("graph: {} components, {} dependencies with exact versions", analysis.graph.nodes.len(), analysis.dependencies.len());
    let mut by_ecosystem: std::collections::BTreeMap<String, u32> = std::collections::BTreeMap::new();
    for d in &analysis.dependencies { *by_ecosystem.entry(format!("{:?}", d.ecosystem)).or_default() += 1; }
    println!("by ecosystem: {by_ecosystem:?}");
    assert!(!analysis.dependencies.is_empty(), "the lockfiles yielded pinned versions");

    let found = app.check_dependencies(&info.id).await.unwrap();
    println!("OSV.dev reported {} vulnerable dependencies", found.len());
    for f in &found {
        println!("[{:?}] {} — {} @ {}", f.severity, f.rule, f.title, f.location.as_deref().unwrap_or("-"));
    }
}
