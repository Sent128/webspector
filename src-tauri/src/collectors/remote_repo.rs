//! Read-only snapshot of a GitHub or GitLab repository.

use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::{Component, Path, PathBuf};

use chrono::{DateTime, Utc};
use flate2::read::GzDecoder;
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue, LOCATION};
use serde_json::Value;
use url::Url;

use crate::error::{AppError, Result};
use crate::net::{Net, ReadRequest, Reply, api_url, bearer, body_error, json_headers};
use crate::types::{CommitInfo, RemoteRepo, WorkspaceSource};

const COMMITS: &str = "20";
const MAX_REDIRECTS: usize = 3;

pub struct Snapshot { pub branch: Option<String>, pub recent_commits: Vec<CommitInfo> }

struct Caps {
    archive_bytes: u64,
    entries: usize,
    unpacked_bytes: u64,
}

const CAPS: Caps = Caps { archive_bytes: 200 << 20, entries: 50_000, unpacked_bytes: 1 << 30 };

/// Unpacks the archive into `dest`, which must be empty. After an error `dest` can hold part of
/// the repository, so the caller should discard it.
///
/// Links and unsafe paths in the archive are skipped. `CommitInfo::files` stays empty because
/// both services need one more request per commit for it.
pub async fn download(net: &Net, repo: &RemoteRepo, token: Option<&str>, dest: &Path) -> Result<Snapshot> {
    if fs::read_dir(dest)?.next().is_some() {
        return Err(AppError::Invalid(tr!("The destination folder must be empty")));
    }
    let api = Api::new(net, repo, token)?;
    let reference = match &repo.reference {
        Some(reference) => reference.clone(),
        None => api.default_branch().await?,
    };
    let reference_parts = path_parts(&reference)?;
    let recent_commits = api.commits(&reference).await?;
    let archive = api.archive(&reference, &reference_parts, CAPS.archive_bytes).await?;
    let dest = dest.to_path_buf();
    tokio::task::spawn_blocking(move || unpack(archive, &dest, &CAPS))
        .await
        .map_err(|_| AppError::Storage(tr!("The archive could not be unpacked")))??;
    Ok(Snapshot { branch: Some(reference), recent_commits })
}

/// Rejects names that would change the request path once they are part of a URL.
fn path_parts(name: &str) -> Result<Vec<&str>> {
    let parts: Vec<_> = name.split('/').collect();
    let is_safe = |part: &&str| {
        !matches!(*part, "" | "." | "..") && part.chars().all(|c| c.is_alphanumeric() || "._-+@".contains(c))
    };
    if parts.iter().all(is_safe) {
        return Ok(parts);
    }
    Err(AppError::Invalid(tr!("This repo or branch name cannot be used: {name}", name)))
}

/// The differences between the two services.
struct Api<'a> {
    net: &'a Net,
    service: &'static str,
    base: &'a str,
    /// Path of the repository resource.
    root: Vec<&'a str>,
    headers: HeaderMap,
}

impl<'a> Api<'a> {
    fn new(net: &'a Net, repo: &'a RemoteRepo, token: Option<&str>) -> Result<Self> {
        let parts = path_parts(&repo.repo)?;
        let (service, root) = match (repo.source, &parts[..]) {
            (WorkspaceSource::GitHub, [owner, name]) => ("GitHub", vec!["repos", owner, name]),
            (WorkspaceSource::GitLab, [_, _, ..]) => ("GitLab", vec!["api", "v4", "projects", &repo.repo]),
            (WorkspaceSource::Local, _) => return Err(AppError::Invalid(tr!("This repo is on this computer and needs no download"))),
            _ => return Err(AppError::Invalid(tr!("Give the repo as owner/name"))),
        };
        let headers = token.map_or_else(|| Ok(json_headers()), bearer)?;
        Ok(Self { net, service, base: &repo.base_url, root, headers })
    }

    fn url(&self, rest: &[&str], query: &[(&str, &str)]) -> Result<Url> {
        let mut url = api_url(self.base, &[&self.root, rest].concat())?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        Ok(url)
    }

    fn is_github(&self) -> bool { self.service == "GitHub" }

    async fn default_branch(&self) -> Result<String> {
        let repo = self.json(self.url(&[], &[])?).await?;
        let branch = repo["default_branch"].as_str().filter(|b| !b.is_empty());
        branch.map(Into::into).ok_or_else(|| AppError::NotFound(tr!("This repo has no branches yet")))
    }

    async fn commits(&self, reference: &str) -> Result<Vec<CommitInfo>> {
        let url = if self.is_github() {
            self.url(&["commits"], &[("sha", reference), ("per_page", COMMITS)])?
        } else {
            self.url(&["repository", "commits"], &[("ref_name", reference), ("per_page", COMMITS)])?
        };
        let commits = self.json(url).await?;
        Ok(commits.as_array().into_iter().flatten().filter_map(commit).collect())
    }

    async fn json(&self, url: Url) -> Result<Value> {
        self.net.json(self.service, ReadRequest::Get { url, headers: self.headers.clone() }).await
    }

    /// Downloads the archive to an unnamed temporary file, which the system removes on close.
    async fn archive(&self, reference: &str, reference_parts: &[&str], max_bytes: u64) -> Result<File> {
        let mut url = if self.is_github() {
            self.url(&[&["tarball"], reference_parts].concat(), &[])?
        } else {
            self.url(&["repository", "archive.tar.gz"], &[("sha", reference)])?
        };
        let mut headers = self.headers.clone();
        headers.insert(ACCEPT, HeaderValue::from_static("*/*"));
        for _ in 0..=MAX_REDIRECTS {
            let mut response = self.net.download(ReadRequest::Get { url: url.clone(), headers: headers.clone() }).await?;
            if response.status().is_redirection() {
                let next = response.headers().get(LOCATION).and_then(|l| url.join(l.to_str().ok()?).ok());
                let next = next.filter(|next| next.scheme() == url.scheme() || next.scheme() == "https");
                let next = next.ok_or_else(|| AppError::Upstream(tr!("{service} redirected to an address that cannot be used", service = self.service)))?;
                if next.origin() != url.origin() {
                    headers.remove(AUTHORIZATION);
                }
                url = next;
                continue;
            }
            let status = response.status();
            Reply { status, headers: std::mem::take(response.headers_mut()), body: Vec::new() }.success(self.service)?;
            let mut file = tempfile::tempfile()?;
            let mut size = 0;
            while let Some(chunk) = response.chunk().await.map_err(|e| body_error(self.service, &e))? {
                size += chunk.len() as u64;
                if size > max_bytes {
                    return Err(AppError::Invalid(tr!("The repo is larger than {megabytes} MB. Clone it yourself and open it as a local folder", megabytes = max_bytes >> 20)));
                }
                file.write_all(&chunk)?;
            }
            file.rewind()?;
            return Ok(file);
        }
        Err(AppError::Upstream(tr!("{service} redirected too many times", service = self.service)))
    }
}

fn commit(commit: &Value) -> Option<CommitInfo> {
    let time = |value: &Value| value.as_str()?.parse::<DateTime<Utc>>().ok();
    let github = &commit["commit"];
    let id = commit["sha"].as_str().or_else(|| commit["id"].as_str())?;
    let message = github["message"].as_str().or_else(|| commit["title"].as_str()).unwrap_or_default();
    Some(CommitInfo {
        id: id.into(),
        timestamp: time(&github["committer"]["date"]).or_else(|| time(&commit["committed_date"]))?,
        summary: message.lines().next().unwrap_or_default().into(),
        files: Vec::new(),
    })
}

fn unpack(archive: impl Read, dest: &Path, caps: &Caps) -> Result<()> {
    let failed = |error: io::Error| AppError::Storage(tr!("The archive could not be unpacked: {error}", error));
    // Skipped entries are read as well, so the whole stream is limited, not only what is written.
    let stream_limit = caps.unpacked_bytes + 4096 * caps.entries as u64;
    let mut tar = tar::Archive::new(GzDecoder::new(archive).take(stream_limit));
    let mut bytes_left = caps.unpacked_bytes;
    for (index, entry) in tar.entries().map_err(failed)?.enumerate() {
        if index >= caps.entries {
            return Err(AppError::Invalid(tr!("The repo has more than {count} files", count = caps.entries)));
        }
        let mut entry = entry.map_err(failed)?;
        let Some(path) = inside(&entry.path().map_err(failed)?) else { continue };
        let target = dest.join(path);
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            fs::create_dir_all(&target)?;
        } else if kind.is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let written = io::copy(&mut entry.by_ref().take(bytes_left + 1), &mut File::create(&target)?).map_err(failed)?;
            bytes_left = bytes_left.checked_sub(written).ok_or_else(|| {
                AppError::Invalid(tr!("The repo is larger than {megabytes} MB when unpacked", megabytes = caps.unpacked_bytes >> 20))
            })?;
        }
    }
    Ok(())
}

/// The path without the archive's top folder. `None` for the top folder itself, for a path that
/// could lead outside, and for a `.git` folder, which no real archive contains.
fn inside(path: &Path) -> Option<PathBuf> {
    let mut parts = path.components().map(|part| match part {
        Component::Normal(name) if !name.eq_ignore_ascii_case(".git") => Some(name),
        _ => None,
    });
    parts.next()??;
    let rest: PathBuf = parts.collect::<Option<_>>()?;
    (!rest.as_os_str().is_empty()).then_some(rest)
}

#[cfg(test)]
mod tests;
