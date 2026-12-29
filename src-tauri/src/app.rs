//! Application service: every use case the UI can trigger, with no Tauri types, so tests drive
//! the same code the window does.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use sha2::{Digest, Sha256};
use tokio::sync::Notify;

use crate::agents::evidence::Evidence;
use crate::agents::{self, check, patch, report};
use crate::collectors::{self, cloudwatch::AwsCredentials, workspace};
use crate::context::index::CodeIndex;
use crate::context::{dedupe, frames};
use crate::error::{AppError, Result};
use crate::llm::{self, Target};
use crate::net::Net;
use crate::sanitizer::{Sanitized, Sanitizer, Tally};
use crate::storage::{Db, SecretStore, new_id};
use crate::types::*;

/// A payload the user has seen or is looking at, waiting to be sent.
struct Prepared {
    preview: PayloadPreview,
    system: Sanitized,
    user: Sanitized,
    target: Target,
    root: Option<PathBuf>,
    graph: Option<ArchGraph>,
}

pub struct App {
    db: Db,
    secrets: Arc<dyn SecretStore>,
    net: Net,
    offline: Arc<AtomicBool>,
    index: Arc<Mutex<CodeIndex>>,
    snapshots: PathBuf,
    prepared: Mutex<VecDeque<Arc<Prepared>>>,
    running: Mutex<HashMap<String, Arc<Notify>>>,
    /// Results of the last OSV check per workspace, reused by the security agent.
    vulnerabilities: Mutex<HashMap<String, Vec<Finding>>>,
}

/// Prepared payloads kept so a failed send can be retried.
const KEEP_PREPARED: usize = 8;
const LOG_FILE_LIMIT: u64 = 200 * 1024 * 1024;
const TRIAGE_GROUPS: usize = 5;
const EMBED_BATCH: usize = 16;
/// A code review reads the files of the most recent commits first, then the rest, up to a cap.
const REVIEW_COMMITS: usize = 10;
const REVIEW_FILES: usize = 25;
const REVIEW_FILE_BYTES: u64 = 64 * 1024;

/// Parsing, Git and SQLite work runs off the async threads so the window stays responsive.
async fn blocking<T: Send + 'static>(work: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(work).await.map_err(|e| AppError::Storage(tr!("A background task failed: {error}", error = e)))?
}

impl App {
    pub fn open(data_dir: &Path, secrets: Arc<dyn SecretStore>) -> Result<Self> {
        Self::with_net(data_dir, secrets, Net::new)
    }

    /// Lets tests inject faster rate limits.
    pub fn with_net(data_dir: &Path, secrets: Arc<dyn SecretStore>, net: impl FnOnce(Arc<AtomicBool>) -> Net) -> Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        let db = Db::open(&data_dir.join("webspector.sqlite"))?;
        let offline = Arc::new(AtomicBool::new(db.settings()?.offline));
        Ok(Self {
            net: net(offline.clone()),
            offline,
            index: Arc::new(Mutex::new(CodeIndex::open(&data_dir.join("code-index.sqlite"))?)),
            snapshots: data_dir.join("snapshots"),
            db,
            secrets,
            prepared: Mutex::default(),
            running: Mutex::default(),
            vulnerabilities: Mutex::default(),
        })
    }

    // ------------------------------------------------------------ settings and secrets

    pub fn settings(&self) -> Result<Settings> { self.db.settings() }

    pub fn save_settings(&self, settings: Settings) -> Result<Settings> {
        Sanitizer::new(&settings.custom_rules)?;
        llm::parse_base(&settings.ollama_url)?;
        llm::parse_base(&settings.open_ai_compatible_url)?;
        if !(4_000..=400_000).contains(&settings.max_payload_tokens) {
            return Err(AppError::Invalid(tr!("The token limit must be between 4,000 and 400,000")));
        }
        self.db.save_settings(&settings)?;
        // They were made with the old redaction rules, model and destination.
        self.prepared.lock().expect("lock").clear();
        self.offline.store(settings.offline, Ordering::SeqCst);
        Ok(settings)
    }

    pub fn secret_status(&self) -> Result<Vec<SecretStatus>> {
        let filled = self.db.filled_slots()?;
        Ok(SecretSlot::ALL.iter().map(|&slot| SecretStatus { slot, present: filled.contains(&slot) }).collect())
    }
    pub fn set_secret(&self, slot: SecretSlot, value: &str) -> Result<()> {
        let value = value.trim();
        if value.is_empty() { return Err(AppError::Invalid(tr!("The value is empty"))); }
        self.secrets.set(slot, value)?;
        self.db.mark_slot(slot, true)
    }
    pub fn delete_secret(&self, slot: SecretSlot) -> Result<()> {
        self.secrets.delete(slot)?;
        self.db.mark_slot(slot, false)
    }
    fn secret(&self, slot: SecretSlot) -> Result<String> {
        self.optional_secret(slot)?.ok_or_else(|| AppError::MissingSecret(tr!("No token is set for {slot}", slot = format!("{slot:?}"))))
    }
    fn optional_secret(&self, slot: SecretSlot) -> Result<Option<String>> {
        // An empty slot never touches the keychain, so it never shows an access prompt.
        if self.db.filled_slots()?.contains(&slot) { self.secrets.get(slot) } else { Ok(None) }
    }
    pub async fn check_token(&self, slot: SecretSlot, base_url: Option<&str>) -> Result<TokenCheck> {
        collectors::tokens::check(&self.net, slot, &self.secret(slot)?, base_url).await
    }

    pub fn preview_redaction(&self, text: &str, rules: &[CustomRule]) -> Result<RedactionPreview> {
        let mut tally = Tally::default();
        let clean = Sanitizer::new(rules)?.clean(text, &mut tally);
        Ok(RedactionPreview { text: clean.as_str().into(), redactions: tally.counts() })
    }

    // ------------------------------------------------------------ collectors

    pub async fn scan_web(&self, url: &str, authorized_host: Option<&str>, auth: Option<WebAuth>) -> Result<Stored<WebScan>> {
        // Active scanning is opt-in. The UI sends the host only after the user confirms they own
        // it, and the setting must be on, so a passive scan can never turn into an active one.
        let active = match authorized_host.map(str::trim).filter(|h| !h.is_empty()) {
            Some(host) => {
                if !self.db.settings()?.active_scan {
                    return Err(AppError::Invalid(tr!("Active scanning is off. Turn it on in Settings before you run it")));
                }
                Some(host)
            }
            None => None,
        };
        let auth = self.resolve_auth(url, auth).await?;
        let scan = collectors::web::scan(&self.net, url, active, auth.as_ref()).await?;
        let id = new_id();
        self.db.insert(&id, HistoryKind::WebScan, &scan.final_url, scan.scanned_at, &scan)?;
        Ok(Stored { id, value: scan })
    }

    /// Turns the user's authentication into the request headers the scanners send. When a form
    /// login is given, it signs in with a browser and adds the session cookie it gets back.
    async fn resolve_auth(&self, url: &str, auth: Option<WebAuth>) -> Result<Option<reqwest::header::HeaderMap>> {
        let Some(auth) = auth.filter(|a| !a.headers.is_empty() || a.login.is_some()) else { return Ok(None) };
        let mut map = header_map(&auth.headers)?;
        if let Some(login) = auth.login {
            let Some(browser) = collectors::qa::find_browser() else {
                return Err(AppError::Invalid(tr!("No Chromium browser was found. Install Chrome, Edge or Brave to sign in for a scan")));
            };
            let cookie = blocking(move || collectors::qa::login_cookies(&browser, &login)).await?;
            if !cookie.is_empty() { append_cookie(&mut map, &cookie); }
        }
        // A session must never leave over plain HTTP to a host that is not on this machine.
        let target = crate::net::parse_url(url)?;
        if target.scheme() == "http" && !crate::net::is_local(&target).await {
            return Err(AppError::Invalid(tr!("{host} uses http, so the app will not send a login session to it. Use https", host = target.host_str().unwrap_or_default().to_owned())));
        }
        Ok(Some(map))
    }

    /// Drives a real browser over the site like a QA tester. With `login` it signs in first, in
    /// the same session, and tests the pages behind the login too.
    pub async fn qa_test(&self, url: &str, login: Option<QaLogin>) -> Result<QaReport> {
        let target = crate::net::parse_url(url)?;
        // The browser makes its own requests, so offline mode is enforced here instead of in Net.
        if self.offline.load(Ordering::Relaxed) && !crate::net::is_local(&target).await {
            return Err(AppError::OfflineBlocked(tr!("Offline mode is on, so the QA tester may only open a site on this computer or network")));
        }
        let Some(browser) = collectors::qa::find_browser() else {
            return Err(AppError::Invalid(tr!("No Chromium browser was found. Install Chrome, Edge or Brave, which the QA tester drives")));
        };
        let url = url.to_owned();
        blocking(move || collectors::qa::test(&url, &browser, 20, login.as_ref())).await
    }

    pub async fn import_log_file(&self, path: &Path) -> Result<LogBatch> {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let (path, label) = (path.to_owned(), name.clone());
        let raw = blocking(move || {
            let size = std::fs::metadata(&path)?.len();
            if size > LOG_FILE_LIMIT { return Err(AppError::Invalid(tr!("The file is larger than 200 MB. Cut it down to the time range you need"))); }
            collectors::logs::parse(&name, &String::from_utf8_lossy(&std::fs::read(&path)?))
        })
        .await?;
        self.store_logs(LogSource::File, label, raw).await
    }

    pub async fn fetch_logs(&self, connector: &ConnectorConfig, hours: u32) -> Result<LogBatch> {
        let hours = hours.clamp(1, 24 * 14);
        let (source, label, raw) = match connector {
            ConnectorConfig::Sentry { base_url, organization, project } => {
                let token = self.secret(SecretSlot::Sentry)?;
                (LogSource::Sentry, format!("Sentry {organization}"),
                 collectors::sentry::fetch(&self.net, base_url, organization, project.as_deref(), &token, hours).await?)
            }
            ConnectorConfig::Datadog { site, query, metric_query } => {
                let token = self.secret(SecretSlot::Datadog)?;
                (LogSource::Datadog, format!("Datadog {query}"), collectors::datadog::fetch(&self.net, site, query, metric_query.as_deref(), &token, hours).await?)
            }
            ConnectorConfig::CloudWatch { region, log_group, filter_pattern, metric_query } => {
                let aws = AwsCredentials {
                    access_key_id: self.secret(SecretSlot::AwsAccessKeyId)?,
                    secret_access_key: self.secret(SecretSlot::AwsSecretAccessKey)?,
                    session_token: self.optional_secret(SecretSlot::AwsSessionToken)?,
                };
                (LogSource::CloudWatch, format!("CloudWatch {log_group}"),
                 collectors::cloudwatch::fetch(&self.net, region, log_group, filter_pattern.as_deref(), metric_query.as_deref(), &aws, hours).await?)
            }
            ConnectorConfig::Jaeger { base_url, service } =>
                (LogSource::Jaeger, format!("Jaeger {service}"), collectors::jaeger::fetch(&self.net, base_url, service, hours).await?),
        };
        self.store_logs(source, label, raw).await
    }

    /// Raw events stop here. Only grouped, sanitized text reaches the database or the UI.
    async fn store_logs(&self, source: LogSource, label: String, raw: RawLogs) -> Result<LogBatch> {
        let sanitizer = Sanitizer::new(&self.db.settings()?.custom_rules)?;
        let batch = blocking(move || {
            let RawLogs { total, mut events, mut dependencies, mut metrics, mut warnings } = raw;
            for e in &mut events {
                if e.frames.is_empty() { e.frames = collectors::logs::parse_stack(&e.raw); }
                // Before grouping, or one error seen by a hundred customers becomes a hundred
                // groups. Not counted here because the same text is counted in the sample.
                sanitizer.clean_string(&mut e.message, &mut Tally::default());
            }
            let kept_events = events.iter().map(|e| e.occurrences).sum();
            let mut groups = dedupe::group(events);
            let mut tally = Tally::default();
            let mut label = label;
            {
                let mut clean = |s: &mut String| sanitizer.clean_string(s, &mut tally);
                clean(&mut label);
                for w in &mut warnings { w.map_data(&mut clean); }
                for m in &mut metrics { clean(&mut m.name); }
                for d in &mut dependencies { clean(&mut d.from); clean(&mut d.to); }
                for g in &mut groups {
                    clean(&mut g.title);
                    clean(&mut g.sample);
                    if let Some(s) = &mut g.service { clean(s); }
                    for f in &mut g.frames { clean(&mut f.file); if let Some(n) = &mut f.function { clean(n); } }
                }
            }
            Ok(LogBatch { id: new_id(), source, label, imported_at: Utc::now(), total_events: total, kept_events, groups, dependencies, metrics, redactions: tally.counts(), warnings })
        })
        .await?;
        self.db.insert(&batch.id, HistoryKind::Logs, &batch.label, batch.imported_at, &batch)?;
        Ok(batch)
    }

    // ------------------------------------------------------------ workspaces

    pub async fn open_workspace(&self, path: &Path) -> Result<WorkspaceInfo> {
        let path = path.to_owned();
        let info = blocking(move || {
            let root = path.canonicalize().map_err(|_| AppError::NotFound(tr!("Folder not found")))?;
            if !root.is_dir() { return Err(AppError::Invalid(tr!("Choose a folder, not a file"))); }
            // Derived from the path, so reopening a folder finds its existing index.
            let id = hex::encode(&Sha256::digest(root.to_string_lossy().as_bytes())[..16]);
            let label = root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| root.display().to_string());
            describe(id, &root, label, WorkspaceSource::Local)
        })
        .await?;
        self.keep_workspace(info)
    }

    pub async fn fetch_remote_workspace(&self, repo: &RemoteRepo) -> Result<WorkspaceInfo> {
        let slot = match repo.source {
            WorkspaceSource::GitHub => SecretSlot::GitHub,
            WorkspaceSource::GitLab => SecretSlot::GitLab,
            WorkspaceSource::Local => return Err(AppError::Invalid(tr!("Choose GitHub or GitLab"))),
        };
        let token = self.optional_secret(slot)?;
        let key = format!("{:?} {} {} {:?}", repo.source, repo.base_url, repo.repo, repo.reference);
        let id = hex::encode(&Sha256::digest(key.as_bytes())[..16]);
        // Download next to the old snapshot and swap, so a failed download keeps the old one.
        let (dest, fresh) = (self.snapshots.join(&id), self.snapshots.join(format!("{id}.new")));
        let _ = std::fs::remove_dir_all(&fresh);
        std::fs::create_dir_all(&fresh)?;
        let snapshot = match collectors::remote_repo::download(&self.net, repo, token.as_deref(), &fresh).await {
            Ok(s) => s,
            Err(e) => { let _ = std::fs::remove_dir_all(&fresh); return Err(e); }
        };
        let _ = std::fs::remove_dir_all(&dest);
        std::fs::rename(&fresh, &dest)?;
        let (label, source) = (repo.repo.clone(), repo.source);
        let mut info = blocking(move || describe(id, &dest, label, source)).await?;
        info.branch = snapshot.branch;
        info.recent_commits = snapshot.recent_commits;
        self.keep_workspace(info)
    }

    fn keep_workspace(&self, mut info: WorkspaceInfo) -> Result<WorkspaceInfo> {
        if let Ok(before) = self.db.workspace(&info.id) { info.index = before.index; }
        self.vulnerabilities.lock().expect("lock").remove(&info.id);
        self.db.put_workspace(&info)?;
        Ok(info)
    }

    pub fn workspaces(&self) -> Result<Vec<WorkspaceInfo>> { self.db.workspaces() }

    pub fn forget_workspace(&self, id: &str) -> Result<()> {
        let info = self.db.workspace(id)?;
        self.prepared.lock().expect("lock").clear();
        self.vulnerabilities.lock().expect("lock").remove(id);
        self.index.lock().expect("lock").remove(id)?;
        // Only snapshots we downloaded are ours to delete. The user's own folder stays.
        if info.source != WorkspaceSource::Local { let _ = std::fs::remove_dir_all(self.snapshots.join(&info.id)); }
        self.db.delete_workspace(id)
    }

    pub async fn index_workspace(&self, id: &str) -> Result<IndexStatus> {
        let mut info = self.db.workspace(id)?;
        let settings = self.db.settings()?;
        let (index, key, root) = (self.index.clone(), info.id.clone(), PathBuf::from(&info.root));
        let mut status = {
            let sanitizer = Sanitizer::new(&settings.custom_rules)?;
            blocking(move || index.lock().expect("lock").refresh(&key, &root, &sanitizer)).await?
        };
        let model = settings.models.embedding.trim();
        if !model.is_empty() {
            let base = self.embedding_host(&settings, model).await?;
            loop {
                let batch = self.index.lock().expect("lock").pending(id, model, EMBED_BATCH)?;
                if batch.is_empty() { break; }
                let texts: Vec<String> = batch.iter().map(|c| format!("{}\n{}", c.file, c.text)).collect();
                let vectors = llm::embed(&base, model, &texts).await?;
                let rows: Vec<_> = batch.iter().map(|c| c.id).zip(vectors).collect();
                self.index.lock().expect("lock").store_embeddings(model, &rows)?;
            }
            status = self.index.lock().expect("lock").status(id)?;
        }
        info.index = status.clone();
        self.db.put_workspace(&info)?;
        Ok(status)
    }

    /// Embedding input is raw source code, so it may only go to this machine or the local network.
    async fn embedding_host(&self, settings: &Settings, model: &str) -> Result<url::Url> {
        let base = llm::parse_base(&settings.ollama_url)?;
        if !crate::net::is_local(&base).await || llm::cloud_host(&base, model).await?.is_some() {
            return Err(AppError::Invalid(tr!("Embeddings need the source code of the whole workspace, so they only run on an Ollama server on this computer or the local network")));
        }
        Ok(base)
    }

    pub async fn analyze_workspace(&self, id: &str) -> Result<WorkspaceAnalysis> {
        let root = PathBuf::from(self.db.workspace(id)?.root);
        blocking(move || collectors::iac::analyze(&root)).await
    }

    pub async fn check_dependencies(&self, id: &str) -> Result<Vec<Finding>> {
        let analysis = self.analyze_workspace(id).await?;
        let found = collectors::osv::check(&self.net, &analysis.dependencies).await?;
        self.vulnerabilities.lock().expect("lock").insert(id.into(), found.clone());
        Ok(found)
    }

    // ------------------------------------------------------------ diagnosis

    fn provider_key(&self, kind: ProviderKind) -> Result<Option<String>> {
        match kind {
            ProviderKind::Ollama => Ok(None),
            ProviderKind::OpenAiCompatible => self.optional_secret(SecretSlot::OpenAiCompatible),
            ProviderKind::Anthropic => self.secret(SecretSlot::Anthropic).map(Some),
            ProviderKind::OpenAi => self.secret(SecretSlot::OpenAi).map(Some),
            ProviderKind::Gemini => self.secret(SecretSlot::Gemini).map(Some),
        }
    }

    pub async fn list_models(&self, kind: ProviderKind) -> Result<Vec<String>> {
        let target = Target::from_settings(&self.db.settings()?, kind)?;
        self.net.guard_confidential(&target.base).await?;
        target.list_models(self.provider_key(kind)?.as_deref()).await
    }

    /// Tells the settings page and the status line what the preview would say. Sends no evidence.
    pub async fn check_destination(&self, settings: &Settings) -> Result<Destination> {
        self.destination(&Target::from_settings(settings, settings.provider)?, settings.retention.of(settings.provider)).await
    }

    /// Fails when offline mode or plain HTTP rules the place out.
    async fn destination(&self, target: &Target, choice: RetentionChoice) -> Result<Destination> {
        self.net.guard_confidential(&target.base).await?;
        let destination = target.destination(choice).await?;
        // A local Ollama may forward the model to its cloud.
        self.net.guard_confidential(&llm::parse_base(&destination.address)?).await?;
        Ok(destination)
    }

    pub async fn prepare_diagnosis(&self, request: DiagnosisRequest) -> Result<PayloadPreview> {
        let settings = self.db.settings()?;
        let target = Target::from_settings(&settings, settings.provider)?;
        if target.model.trim().is_empty() { return Err(AppError::Invalid(tr!("Choose a model in Settings first"))); }
        let destination = self.destination(&target, settings.retention.of(target.kind)).await?;

        let workspace = request.workspace_id.as_deref().map(|id| self.db.workspace(id)).transpose()?;
        let evidence = self.gather(&request, workspace.as_ref(), &settings).await?;
        let mut graph = evidence.analysis.as_ref().map(|a| a.graph.clone());
        if request.agent == AgentKind::Architecture { graph = with_traces(graph, &evidence.logs); }

        let sections = evidence.sections(request.agent);
        if sections.is_empty() { return Err(AppError::Invalid(tr!("There is nothing to analyze. Choose a workspace, a scan or logs first"))); }
        let sanitizer = Sanitizer::new(&settings.custom_rules)?;
        // The report keeps and exports this graph, and the model answers with the ids it saw.
        let graph = graph.map(|g| clean_graph(&g, &sanitizer)).transpose()?;
        let (agent, language, budget) = (request.agent, settings.language, settings.max_payload_tokens);
        let local_provider = matches!(target.kind, ProviderKind::Ollama | ProviderKind::OpenAiCompatible);
        let prompt = blocking(move || Ok(agents::build_prompt(agent, sections, language, local_provider, budget, &sanitizer))).await?;

        let preview = PayloadPreview {
            id: new_id(),
            agent,
            provider: target.kind,
            model: target.model.clone(),
            destination,
            system: prompt.system.as_str().into(),
            user: prompt.user.as_str().into(),
            redactions: prompt.tally.counts(),
            estimated_tokens: prompt.estimated_tokens,
            omissions: prompt.omissions,
        };
        let prepared = Prepared {
            preview: preview.clone(), system: prompt.system, user: prompt.user, target,
            root: workspace.map(|w| w.root.into()),
            graph: graph.filter(|_| agent == AgentKind::Architecture),
        };
        if self.db.settings()? != settings { return Err(AppError::Invalid(tr!("The settings changed while the payload was being prepared. Create a new preview"))); }
        let mut queue = self.prepared.lock().expect("lock");
        if queue.len() == KEEP_PREPARED { queue.pop_front(); }
        queue.push_back(Arc::new(prepared));
        Ok(preview)
    }

    async fn gather(&self, request: &DiagnosisRequest, workspace: Option<&WorkspaceInfo>, settings: &Settings) -> Result<Evidence> {
        let logs = request.log_ids.iter().map(|id| self.logs(id)).collect::<Result<Vec<_>>>()?;
        let wanted: HashSet<&String> = request.fingerprints.iter().collect();
        let mut groups: Vec<ErrorGroup> = logs.iter().flat_map(|l| l.groups.clone())
            .filter(|g| wanted.is_empty() || wanted.contains(&g.fingerprint)).collect();
        groups.sort_by_key(|g| std::cmp::Reverse(g.count));
        if wanted.is_empty() { groups.truncate(TRIAGE_GROUPS); }

        let mut evidence = Evidence {
            note: request.note.clone().filter(|n| !n.trim().is_empty()),
            scan: request.scan_id.as_deref().map(|id| self.scan(id)).transpose()?.map(|s| s.value),
            logs, groups, ..Evidence::default()
        };
        let Some(ws) = workspace else { return Ok(evidence) };
        let root = PathBuf::from(&ws.root);
        if !root.is_dir() { return Err(AppError::NotFound(tr!("The folder of this workspace was moved or deleted"))); }

        if request.agent == AgentKind::BugTriage {
            let all_frames: Vec<StackFrame> = evidence.groups.iter().flat_map(|g| g.frames.clone()).collect();
            let (r, is_git) = (root.clone(), ws.is_git);
            (evidence.windows, evidence.commits) = blocking(move || {
                let windows = frames::resolve(&r, &all_frames, 40);
                let mut files: Vec<String> = windows.iter().map(|w| w.file.clone()).collect();
                files.dedup();
                let commits = if is_git && !files.is_empty() { workspace::commits_touching(&r, &files, 5)? } else { Vec::new() };
                Ok((windows, commits))
            })
            .await?;
            evidence.related = self.related_code(ws, &evidence, settings).await?;
        } else if request.agent == AgentKind::CodeReview {
            let (r, is_git) = (root.clone(), ws.is_git);
            let recent: Vec<String> = ws.recent_commits.iter().take(REVIEW_COMMITS).flat_map(|c| c.files.clone()).collect();
            (evidence.folders, evidence.source_files, evidence.commits) = blocking(move || {
                let folders = workspace::folder_tree(&r);
                let files = workspace::code_files(&r, &recent, REVIEW_FILES);
                let source_files = files.iter().filter_map(|f| workspace::read_up_to(&r, f, REVIEW_FILE_BYTES).ok().map(|text| (f.clone(), text))).collect();
                let commits = if is_git && !files.is_empty() { workspace::commits_touching(&r, &files, 5)? } else { Vec::new() };
                Ok((folders, source_files, commits))
            })
            .await?;
        } else {
            evidence.analysis = Some(self.analyze_workspace(&ws.id).await?);
            if request.agent == AgentKind::Architecture {
                let r = root.clone();
                evidence.folders = blocking(move || Ok(workspace::folder_tree(&r))).await?;
            }
            evidence.vulnerabilities = self.vulnerabilities.lock().expect("lock").get(&ws.id).cloned().unwrap_or_default();
            // Lockfiles are huge, and their useful part is already in the vulnerability list.
            evidence.config_files = ws.config_files.iter()
                .filter(|f| !collectors::iac::is_lockfile(f))
                .filter_map(|f| workspace::read(&root, f).ok().map(|text| (f.clone(), text))).collect();
        }
        Ok(evidence)
    }

    /// RAG: code that resembles the error but is not on the stack.
    async fn related_code(&self, ws: &WorkspaceInfo, evidence: &Evidence, settings: &Settings) -> Result<Vec<crate::context::index::Chunk>> {
        if ws.index.chunks == 0 { return Ok(Vec::new()); }
        let mut query: String = evidence.groups.iter().map(|g| format!("{} ", g.title)).collect();
        for f in evidence.groups.iter().flat_map(|g| &g.frames).filter(|f| f.in_app) { query.extend(f.function.iter().map(|n| format!("{n} "))); }
        query.push_str(evidence.note.as_deref().unwrap_or_default());
        // This leaves for the embedding model before there is a preview.
        Sanitizer::new(&settings.custom_rules)?.clean_string(&mut query, &mut Tally::default());

        let vector = match &ws.index.embedding_model {
            // Search still works on keywords when Ollama is not running or may not get the text.
            Some(model) => match self.embedding_host(settings, model).await {
                Ok(base) => llm::embed(&base, model, std::slice::from_ref(&query)).await.ok().and_then(|v| v.into_iter().next()).map(|v| (model.clone(), v)),
                Err(_) => None,
            },
            None => None,
        };
        let found = self.index.lock().expect("lock").search(&ws.id, &query, vector.as_ref().map(|(m, v)| (m.as_str(), v.as_slice())), 12)?;
        let shown = |file: &str, line: u32| evidence.windows.iter().any(|w| w.file == file && (w.start_line..w.start_line + 80).contains(&line));
        Ok(found.into_iter().filter(|c| !shown(&c.file, c.start_line)).take(6).collect())
    }

    /// Sends exactly the previewed payload.
    pub async fn run_diagnosis(&self, payload_id: &str) -> Result<Diagnosis> {
        let prepared = self.prepared.lock().expect("lock").iter().find(|p| p.preview.id == payload_id).cloned()
            .ok_or_else(|| AppError::NotFound(tr!("This payload has expired. Create a new preview")))?;
        // Registered before anything can wait, so a cancel is never lost.
        let cancel = Arc::new(Notify::new());
        match self.running.lock().expect("lock").entry(payload_id.into()) {
            Entry::Occupied(_) => return Err(AppError::Invalid(tr!("This payload is already being sent"))),
            Entry::Vacant(slot) => { slot.insert(cancel.clone()); }
        }
        let schema = agents::schema(prepared.preview.agent);
        let request = llm::Request { system: &prepared.system, user: &prepared.user, schema: &schema, estimated_tokens: prepared.preview.estimated_tokens };
        let send = async {
            // Offline mode may have been switched on after the preview, and the model behind a name on
            // a local server may have been replaced by one that runs elsewhere.
            let choice = self.db.settings()?.retention.of(prepared.target.kind);
            let now = self.destination(&prepared.target, choice).await?;
            if now != prepared.preview.destination { return Err(AppError::Invalid(tr!("The model now runs somewhere else than the preview says. Create a new preview"))); }
            if let Some(reason) = now.blocked { return Err(AppError::RetentionBlocked(reason)); }
            // The keychain may stop here to ask the user, who can cancel meanwhile.
            let key = self.provider_key(prepared.target.kind)?;
            prepared.target.complete(key.as_deref(), request).await
        };
        let reply = tokio::select! {
            biased;
            () = cancel.notified() => Err(AppError::Invalid(tr!("Cancelled"))),
            reply = send => reply,
        };
        self.running.lock().expect("lock").remove(payload_id);

        let diagnosis = self.finish(&prepared, reply?)?;
        self.prepared.lock().expect("lock").retain(|p| p.preview.id != payload_id);
        Ok(diagnosis)
    }

    fn finish(&self, prepared: &Prepared, reply: llm::Reply) -> Result<Diagnosis> {
        let mut output = agents::parse_report(prepared.preview.agent, &reply.text)?;
        if let Some(root) = &prepared.root { agents::localize(&mut output, root); }
        let checks = check::run(&output, prepared.user.as_str(), prepared.root.as_deref(), prepared.graph.as_ref());
        let sanitizer = Sanitizer::new(&self.db.settings()?.custom_rules)?;
        let patches = prepared.root.as_deref().map(|r| patch::build(r, agents::edits(&output), &sanitizer)).unwrap_or_default();
        let graph = match (&output, &prepared.graph) {
            (AgentReport::Architecture(r), Some(g)) => Some(agents::merge_inferred(g.clone(), r)),
            _ => None,
        };
        let summary = match &output {
            AgentReport::Architecture(r) => &r.summary,
            AgentReport::BugTriage(r) => r.root_causes.first().map_or(&r.summary, |c| &c.title),
            AgentReport::Security(r) => &r.summary,
            AgentReport::CodeReview(r) => r.issues.first().map_or(&r.summary, |i| &i.title),
        };
        let label: String = summary.chars().take(90).collect();
        let diagnosis = Diagnosis {
            id: new_id(), created_at: Utc::now(), provider: prepared.target.kind, model: prepared.target.model.clone(), answered_by: reply.answered_by,
            output, checks, graph, patches, redactions: prepared.preview.redactions.clone(),
            input_tokens: reply.input_tokens, output_tokens: reply.output_tokens,
        };
        self.db.insert(&diagnosis.id, HistoryKind::Diagnosis, &label, diagnosis.created_at, &diagnosis)?;
        Ok(diagnosis)
    }

    pub fn cancel_diagnosis(&self, payload_id: &str) {
        if let Some(n) = self.running.lock().expect("lock").get(payload_id) { n.notify_one(); }
    }

    // ------------------------------------------------------------ history and export

    pub fn history(&self) -> Result<Vec<HistoryItem>> { self.db.history() }
    pub fn scan(&self, id: &str) -> Result<Stored<WebScan>> { Ok(Stored { id: id.into(), value: self.db.load(id, HistoryKind::WebScan)? }) }
    pub fn logs(&self, id: &str) -> Result<LogBatch> { self.db.load(id, HistoryKind::Logs) }
    pub fn diagnosis(&self, id: &str) -> Result<Diagnosis> { self.db.load(id, HistoryKind::Diagnosis) }
    pub fn delete_history(&self, id: &str) -> Result<()> {
        self.prepared.lock().expect("lock").clear();
        self.db.delete(id)
    }

    pub fn export_diagnosis(&self, id: &str, format: ExportFormat, path: &Path) -> Result<()> {
        let text = report::render(&self.diagnosis(id)?, format, self.db.settings()?.language)?;
        std::fs::write(path, text).map_err(|e| AppError::Storage(tr!("Could not write the file: {error}", error = e)))
    }
}

/// Turns the user's header list into a validated header map. An unusable name or value is an error
/// rather than silently dropped.
fn header_map(headers: &[HttpHeader]) -> Result<reqwest::header::HeaderMap> {
    use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
    let mut map = HeaderMap::new();
    for h in headers {
        let name = h.name.trim();
        if name.is_empty() && h.value.trim().is_empty() { continue; }
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| AppError::Invalid(tr!("{header} is not a valid header name", header = h.name.clone())))?;
        let value = HeaderValue::from_str(h.value.trim()).map_err(|_| AppError::Invalid(tr!("The value of {header} has characters a header cannot carry", header = name.as_str().to_owned())))?;
        map.append(name, value);
    }
    Ok(map)
}

/// Merges a harvested session into any `Cookie` header the user also gave.
fn append_cookie(map: &mut reqwest::header::HeaderMap, cookie: &str) {
    use reqwest::header::{COOKIE, HeaderValue};
    let combined = match map.get(COOKIE).and_then(|v| v.to_str().ok()) {
        Some(existing) if !existing.is_empty() => format!("{existing}; {cookie}"),
        _ => cookie.to_owned(),
    };
    if let Ok(value) = HeaderValue::from_str(&combined) { map.insert(COOKIE, value); }
}

fn describe(id: String, root: &Path, label: String, source: WorkspaceSource) -> Result<WorkspaceInfo> {
    let ws = workspace::open(root)?;
    Ok(WorkspaceInfo {
        id, root: root.to_string_lossy().into_owned(), label, source,
        branch: ws.branch, is_git: ws.is_git, file_count: ws.file_count, config_files: ws.config_files, recent_commits: ws.recent_commits,
        index: IndexStatus { chunks: 0, embedded: 0, embedding_model: None },
    })
}

/// Adds services and calls seen in traces to the graph read from config.
fn clean_graph(graph: &ArchGraph, sanitizer: &Sanitizer) -> Result<ArchGraph> {
    let mut value = serde_json::to_value(graph).map_err(|e| AppError::Storage(e.to_string().into()))?;
    sanitizer.clean_json(&mut value, &mut Tally::default());
    serde_json::from_value(value).map_err(|e| AppError::Storage(e.to_string().into()))
}

fn with_traces(graph: Option<ArchGraph>, logs: &[LogBatch]) -> Option<ArchGraph> {
    let calls: Vec<&ServiceDependency> = logs.iter().flat_map(|l| &l.dependencies).collect();
    if calls.is_empty() { return graph; }
    let mut graph = graph.unwrap_or(ArchGraph { nodes: vec![], edges: vec![] });
    for call in calls {
        let (from, to) = (call.from.to_lowercase(), call.to.to_lowercase());
        for (id, label) in [(&from, &call.from), (&to, &call.to)] {
            if !graph.nodes.iter().any(|n| n.id == *id) {
                graph.nodes.push(ArchNode { id: id.clone(), label: label.clone(), kind: NodeKind::Service, sources: vec!["traces".into()], replicas: None, details: vec![] });
            }
        }
        if !graph.edges.iter().any(|e| e.from == from && e.to == to) {
            graph.edges.push(ArchEdge { from, to, label: Some(format!("{} calls", call.calls)), origin: EdgeOrigin::Trace });
        }
    }
    Some(graph)
}
