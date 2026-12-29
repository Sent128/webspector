use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::json;
use tar::{EntryType, Header};
use wiremock::matchers::{header, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;
use crate::net::testing::fast_net;

/// Writes the name bytes directly, because `tar::Builder` refuses the unsafe ones.
fn archive(entries: &[(&str, EntryType, &str)]) -> Vec<u8> {
    let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    for (name, kind, content) in entries {
        let mut header = Header::new_gnu();
        header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
        header.set_entry_type(*kind);
        header.set_mode(0o644);
        let is_link = matches!(kind, EntryType::Symlink | EntryType::Link);
        if is_link {
            header.set_link_name(content).unwrap();
        }
        let data = if is_link { "" } else { content };
        header.set_size(data.len() as u64);
        header.set_cksum();
        builder.append(&header, data.as_bytes()).unwrap();
    }
    builder.into_inner().unwrap().finish().unwrap()
}

const FILE: EntryType = EntryType::Regular;

fn repo(source: WorkspaceSource, server: &MockServer, name: &str, reference: Option<&str>) -> RemoteRepo {
    RemoteRepo { source, base_url: server.uri(), repo: name.into(), reference: reference.map(Into::into) }
}

fn files(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder).unwrap().map(|e| e.unwrap().path()) {
            if entry.is_dir() && !entry.is_symlink() {
                folders.push(entry);
            } else {
                found.push(entry.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/"));
            }
        }
    }
    found.sort();
    found
}

#[tokio::test]
async fn github_snapshot_of_the_default_branch_without_leaking_the_token() {
    let (api, codeload) = (MockServer::start().await, MockServer::start().await);
    let auth = || header("authorization", "Bearer tok");
    Mock::given(path("/repos/acme/shop")).and(auth())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "default_branch": "release/2.x" }))).mount(&api).await;
    let commits = json!([{ "sha": "abc", "commit": { "message": "fix: pay\n\nlong", "committer": { "date": "2026-05-01T10:00:00Z" } } }]);
    Mock::given(path("/repos/acme/shop/commits")).and(auth()).and(query_param("sha", "release/2.x")).and(query_param("per_page", "20"))
        .respond_with(ResponseTemplate::new(200).set_body_json(commits)).mount(&api).await;
    let location = format!("{}/shop.tar.gz?token=x", codeload.uri());
    Mock::given(path("/repos/acme/shop/tarball/release/2.x")).and(auth())
        .respond_with(ResponseTemplate::new(302).insert_header("location", location.as_str())).mount(&api).await;
    let body = archive(&[("shop-abc/", EntryType::Directory, ""), ("shop-abc/src/pay.js", FILE, "pay()"), ("shop-abc/README.md", FILE, "hi")]);
    Mock::given(path("/shop.tar.gz")).respond_with(ResponseTemplate::new(200).set_body_bytes(body)).mount(&codeload).await;

    let dest = tempfile::tempdir().unwrap();
    let snapshot = download(&fast_net(), &repo(WorkspaceSource::GitHub, &api, "acme/shop", None), Some("tok"), dest.path()).await.unwrap();

    assert_eq!(snapshot.branch.as_deref(), Some("release/2.x"));
    assert_eq!((snapshot.recent_commits[0].id.as_str(), snapshot.recent_commits[0].summary.as_str()), ("abc", "fix: pay"));
    assert_eq!(files(dest.path()), ["README.md", "src/pay.js"]);
    assert_eq!(fs::read_to_string(dest.path().join("src/pay.js")).unwrap(), "pay()");
    let forwarded = &codeload.received_requests().await.unwrap()[0];
    assert!(!forwarded.headers.contains_key("authorization"));
}

#[tokio::test]
async fn gitlab_snapshot_of_a_nested_project() {
    let server = MockServer::start().await;
    let commits = json!([{ "id": "def", "title": "feat: x", "committed_date": "2026-05-01T17:00:00.000+07:00" }]);
    Mock::given(path("/api/v4/projects/group%2Fsub%2Fshop/repository/commits")).and(query_param("ref_name", "main"))
        .respond_with(ResponseTemplate::new(200).set_body_json(commits)).mount(&server).await;
    Mock::given(path("/api/v4/projects/group%2Fsub%2Fshop/repository/archive.tar.gz")).and(query_param("sha", "main"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(archive(&[("shop/a.txt", FILE, "a")]))).mount(&server).await;
    let dest = tempfile::tempdir().unwrap();
    let source = repo(WorkspaceSource::GitLab, &server, "group/sub/shop", Some("main"));
    let snapshot = download(&fast_net(), &source, None, dest.path()).await.unwrap();
    assert_eq!(snapshot.recent_commits[0].timestamp.to_rfc3339(), "2026-05-01T10:00:00+00:00");
    assert_eq!(files(dest.path()), ["a.txt"]);
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn names_that_change_the_request_path_are_rejected_before_any_request() {
    let server = MockServer::start().await;
    let dest = tempfile::tempdir().unwrap();
    for (name, reference) in [
        ("acme", None),
        ("acme/../admin", None),
        ("acme/shop/issues", None),
        ("acme/shop?x=1", None),
        ("acme/shop#x", None),
        ("acme/%2e%2e", None),
        ("acme/shop", Some("../../user")),
        ("acme/shop", Some("main?x")),
        ("acme/shop", Some("a//b")),
        ("acme/shop", Some("")),
    ] {
        let result = download(&fast_net(), &repo(WorkspaceSource::GitHub, &server, name, reference), None, dest.path()).await;
        assert!(matches!(result, Err(AppError::Invalid(_))), "{name} {reference:?}");
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_folder_with_files_in_it_is_left_alone() {
    let server = MockServer::start().await;
    let dest = tempfile::tempdir().unwrap();
    fs::write(dest.path().join("mine"), "x").unwrap();
    let result = download(&fast_net(), &repo(WorkspaceSource::GitHub, &server, "a/b", None), None, dest.path()).await;
    assert!(matches!(result, Err(AppError::Invalid(_))));
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn an_archive_over_the_limit_is_not_kept() {
    let server = MockServer::start().await;
    Mock::given(path("/repos/a/b/tarball/main")).respond_with(ResponseTemplate::new(200).set_body_bytes(vec![0; 2048])).mount(&server).await;
    let (net, source) = (fast_net(), repo(WorkspaceSource::GitHub, &server, "a/b", None));
    let api = Api::new(&net, &source, None).unwrap();
    assert!(api.archive("main", &["main"], 2048).await.is_ok());
    assert!(matches!(api.archive("main", &["main"], 2047).await, Err(AppError::Invalid(_))));
}

#[test]
fn links_and_paths_that_lead_outside_are_skipped() {
    let outer = tempfile::tempdir().unwrap();
    let dest = outer.path().join("dest");
    fs::create_dir(&dest).unwrap();
    let body = archive(&[
        ("top/ok.txt", FILE, "ok"),
        ("top/../../escape.txt", FILE, "x"),
        ("../escape.txt", FILE, "x"),
        ("/top/absolute.txt", FILE, "x"),
        ("top/link", EntryType::Symlink, "../../"),
        ("top/link/through.txt", FILE, "x"),
        ("top/hard", EntryType::Link, "top/ok.txt"),
        ("top/.git/config", FILE, "x"),
        ("top/sub/.GIT/hooks/post-checkout", FILE, "x"),
        ("top-level-file", FILE, "x"),
    ]);
    unpack(&body[..], &dest, &CAPS).unwrap();
    assert_eq!(files(&dest), ["link/through.txt", "ok.txt"]);
    assert_eq!(files(outer.path()), ["dest/link/through.txt", "dest/ok.txt"]);
}

#[test]
fn unpacking_stops_at_the_entry_and_size_limits() {
    let body = archive(&[("t/a", FILE, "12345"), ("t/b", FILE, "12345")]);
    let run = |entries, unpacked_bytes| {
        let dest = tempfile::tempdir().unwrap();
        unpack(&body[..], dest.path(), &Caps { archive_bytes: 0, entries, unpacked_bytes })
    };
    assert!(run(2, 10).is_ok());
    assert!(matches!(run(1, 10), Err(AppError::Invalid(_))));
    assert!(matches!(run(2, 9), Err(AppError::Invalid(_))));
}
