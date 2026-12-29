//! Shared domain types. Every type here is exported to `src/types/generated` by
//! `cargo test`, so the frontend never re-declares a shape by hand.

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::i18n::Message;

macro_rules! wire {
    ($($item:item)*) => { $(
        #[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
        #[serde(rename_all = "camelCase")]
        #[ts(export)]
        $item
    )* };
}

macro_rules! wire_enum {
    ($($(#[$meta:meta])* pub enum $name:ident { $($(#[$note:meta])* $variant:ident),* $(,)? })*) => { $(
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS, JsonSchema)]
        #[serde(rename_all = "camelCase")]
        #[schemars(inline)]
        #[ts(export)]
        pub enum $name { $($(#[$note])* $variant),* }
        impl $name { pub const ALL: &'static [$name] = &[$($name::$variant),*]; }
    )* };
}

wire_enum! {
    /// Ordered from most to least severe, so sorting ascending puts the worst first.
    pub enum Severity { Critical, High, Medium, Low, Info }
    pub enum FindingCategory { Headers, Tls, Cookies, Cors, Performance, Config, Dependency, Exposure, Injection, Console, Availability, Accessibility, Rendering }
    pub enum LogLevel { Fatal, Error, Warn }
    pub enum EventKind { Error, HttpServerError, SlowQuery }
    pub enum LogSource { File, Sentry, Datadog, CloudWatch, Jaeger }
    pub enum WorkspaceSource { Local, GitHub, GitLab }
    pub enum NodeKind { Service, Database, Cache, Queue, Proxy, Storage, External }
    pub enum EdgeOrigin { Config, Trace, Ai }
    pub enum Ecosystem { Npm, Cargo, PyPi }
    pub enum RedactionKind {
        PrivateKey, AwsCredential, Jwt, ApiKey, Password, ConnectionString, HighEntropy,
        Cookie, Email, Phone, InternalIp, NationalId, CreditCard, Custom
    }
    pub enum ProviderKind { Ollama, OpenAiCompatible, Anthropic, OpenAi, Gemini }
    /// What a provider outside the local network may do with the data it receives.
    pub enum RetentionChoice {
        /// Send nothing.
        Refuse,
        /// The user's account has an agreement that the provider keeps nothing.
        ZeroRetention,
        /// The provider may keep it as its public policy says.
        Accept
    }
    pub enum AgentKind { Architecture, BugTriage, Security, CodeReview }
    pub enum Confidence { High, Medium, Low }
    pub enum Language { English, Thai }
    pub enum TokenVerdict { ReadOnly, HasWrite, Unknown, Invalid }
    pub enum ExportFormat { Markdown, Json, Patch }
    pub enum HistoryKind { WebScan, Logs, Diagnosis }
    pub enum SecretSlot {
        Anthropic, OpenAi, Gemini, OpenAiCompatible,
        Sentry, Datadog, AwsAccessKeyId, AwsSecretAccessKey, AwsSessionToken,
        GitHub, GitLab
    }
    /// Why a proposed edit is, or is not, an applicable patch.
    pub enum PatchStatus { Applies, BreaksFile, SearchNotFound, Ambiguous, TouchesRedacted, FileMissing, Unreadable, OutsideWorkspace }
}

// ---------------------------------------------------------------- findings
wire! {
    /// A deterministic finding produced by a collector (not by the AI).
    pub struct Finding {
        /// Stable rule id such as `headers.csp.missing`.
        pub rule: String,
        pub severity: Severity,
        pub category: FindingCategory,
        pub title: Message,
        pub detail: Message,
        pub evidence: Option<String>,
        pub remediation: Option<Message>,
        /// File path or URL the finding is about.
        pub location: Option<String>,
    }
}

// ---------------------------------------------------------------- 4.1 web scan
wire! {
    pub struct WebScan {
        pub url: String,
        pub final_url: String,
        pub scanned_at: DateTime<Utc>,
        pub redirects: Vec<Redirect>,
        pub status: u16,
        pub http_version: String,
        /// Response headers without `Set-Cookie`, whose values are secrets.
        pub headers: Vec<HeaderEntry>,
        pub tls: Option<TlsInfo>,
        pub cookies: Vec<CookieInfo>,
        pub cors: CorsInfo,
        pub timing: TimingInfo,
        pub findings: Vec<Finding>,
        /// How many HTTP requests this scan sent to the target.
        pub request_count: u32,
        /// Set only when the user ran an authorized active scan on top of the passive one.
        #[serde(default)]
        pub active: Option<ActiveScanReport>,
    }
    /// What an opt-in active scan did. Its findings are merged into `WebScan.findings`.
    pub struct ActiveScanReport {
        /// The host the user confirmed they are allowed to test.
        pub authorized_host: String,
        pub pages_crawled: u32,
        pub params_tested: u32,
        pub request_count: u32,
        pub warnings: Vec<Message>,
    }
    pub struct Redirect { pub status: u16, pub from: String, pub to: String }
    pub struct HeaderEntry { pub name: String, pub value: String }
    pub struct TlsInfo {
        pub version: String,
        pub cipher_suite: String,
        pub alpn: Option<String>,
        pub supports_tls12: bool,
        pub supports_tls13: bool,
        pub trusted: bool,
        pub trust_error: Option<Message>,
        pub certificate: Option<CertificateInfo>,
        pub connect_ms: f64,
        pub handshake_ms: f64,
    }
    pub struct CertificateInfo {
        pub subject: String,
        pub issuer: String,
        pub sans: Vec<String>,
        pub not_before: DateTime<Utc>,
        pub not_after: DateTime<Utc>,
        pub days_until_expiry: i32,
        pub signature_algorithm: String,
        pub public_key: String,
    }
    /// Cookie attributes only. The value is never kept.
    pub struct CookieInfo {
        pub name: String,
        pub secure: bool,
        pub http_only: bool,
        pub same_site: Option<String>,
        pub domain: Option<String>,
        pub path: Option<String>,
        pub persistent: bool,
    }
    pub struct CorsInfo {
        pub allow_origin: Option<String>,
        pub allow_credentials: bool,
        /// The server echoed the foreign `Origin` we sent.
        pub reflects_origin: bool,
    }
    pub struct TimingInfo {
        pub samples: Vec<TimingSample>,
        pub median_ttfb_ms: f64,
        pub median_total_ms: f64,
        pub body_bytes: u32,
    }
    pub struct TimingSample { pub ttfb_ms: f64, pub total_ms: f64 }
}

// ---------------------------------------------------------------- QA tester (browser-driven)
wire! {
    /// A run of the QA tester, which drives a real browser like a person checking a site.
    pub struct QaReport {
        pub url: String,
        pub scanned_at: DateTime<Utc>,
        pub browser: String,
        pub pages_tested: u32,
        /// Whether the gated interactive flows ran on top of the smoke test.
        pub interactive: bool,
        pub pages: Vec<QaPage>,
        /// Defects found, worst first. The same `Finding` shape the other collectors use.
        pub findings: Vec<Finding>,
        pub warnings: Vec<Message>,
    }
    pub struct QaPage {
        pub url: String,
        pub status: u16,
        pub title: String,
        pub load_ms: f64,
        pub console_errors: u32,
        pub broken_resources: u32,
    }
    /// Test-account credentials for a form login. They are used to log in once and are never stored.
    pub struct QaLogin {
        /// The page that holds the login form. Empty uses the URL being tested.
        pub login_url: String,
        pub username: String,
        pub password: String,
    }
    pub struct HttpHeader { pub name: String, pub value: String }
    /// How the web tools reach a site that needs a login. Either or both may be set.
    pub struct WebAuth {
        /// Headers sent with every request, such as `Cookie` or `Authorization`, copied from a
        /// browser where the user is already signed in.
        pub headers: Vec<HttpHeader>,
        /// A form login the tool performs first, in a browser, to obtain a session.
        pub login: Option<QaLogin>,
    }
}

// ---------------------------------------------------------------- 4.2 logs
wire! {
    pub struct StackFrame {
        pub file: String,
        pub line: Option<u32>,
        pub function: Option<String>,
        /// False for runtime and dependency frames.
        pub in_app: bool,
    }
    /// One error-level event from any source, before deduplication.
    pub struct LogEvent {
        pub kind: EventKind,
        pub level: LogLevel,
        pub timestamp: Option<DateTime<Utc>>,
        pub service: Option<String>,
        pub message: String,
        /// Outermost call first, crash site last, whatever order the source used.
        pub frames: Vec<StackFrame>,
        pub raw: String,
        pub duration_ms: Option<f64>,
        /// How many occurrences this event stands for. Sentry issues carry their own count.
        pub occurrences: u32,
    }
    pub struct ErrorGroup {
        pub fingerprint: String,
        pub kind: EventKind,
        pub level: LogLevel,
        pub title: String,
        pub service: Option<String>,
        pub count: u32,
        pub first_seen: Option<DateTime<Utc>>,
        pub last_seen: Option<DateTime<Utc>>,
        pub frames: Vec<StackFrame>,
        pub sample: String,
        pub max_duration_ms: Option<f64>,
    }
    pub struct ServiceDependency { pub from: String, pub to: String, pub calls: u32 }
    /// One metric over the period of the batch.
    pub struct MetricSeries {
        pub name: String,
        pub unit: Option<String>,
        pub samples: u32,
        pub min: f64,
        pub avg: f64,
        pub max: f64,
        pub peak_at: DateTime<Utc>,
        pub last: f64,
        pub last_at: DateTime<Utc>,
    }
    /// Sanitized and deduplicated. This is the only log shape the UI, storage and AI see.
    pub struct LogBatch {
        pub id: String,
        pub source: LogSource,
        pub label: String,
        pub imported_at: DateTime<Utc>,
        pub total_events: u32,
        pub kept_events: u32,
        pub groups: Vec<ErrorGroup>,
        pub dependencies: Vec<ServiceDependency>,
        pub metrics: Vec<MetricSeries>,
        pub redactions: Vec<RedactionCount>,
        pub warnings: Vec<Message>,
    }
}

/// What a collector returns: raw, unsanitized, in memory only. Not serializable on purpose.
#[derive(Debug, Clone, Default)]
pub struct RawLogs {
    /// Events seen before the level filter.
    pub total: u32,
    /// Only WARN and above, 5xx, and slow queries.
    pub events: Vec<LogEvent>,
    pub dependencies: Vec<ServiceDependency>,
    pub metrics: Vec<MetricSeries>,
    pub warnings: Vec<Message>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
#[ts(export)]
pub enum ConnectorConfig {
    Sentry { base_url: String, organization: String, project: Option<String> },
    /// `site` is the API host suffix such as `datadoghq.com` or `us3.datadoghq.com`.
    /// `metric_query` is optional and uses Datadog's metric query language.
    Datadog { site: String, query: String, metric_query: Option<String> },
    /// `metric_query` is a CloudWatch metric expression, such as a Metrics Insights `SELECT`.
    CloudWatch { region: String, log_group: String, filter_pattern: Option<String>, metric_query: Option<String> },
    Jaeger { base_url: String, service: String },
}

// ---------------------------------------------------------------- 4.3 workspace
wire! {
    pub struct WorkspaceInfo {
        pub id: String,
        pub root: String,
        pub label: String,
        pub source: WorkspaceSource,
        pub branch: Option<String>,
        pub is_git: bool,
        pub file_count: u32,
        pub config_files: Vec<String>,
        pub recent_commits: Vec<CommitInfo>,
        pub index: IndexStatus,
    }
    pub struct IndexStatus { pub chunks: u32, pub embedded: u32, pub embedding_model: Option<String> }
    pub struct CommitInfo {
        pub id: String,
        pub timestamp: DateTime<Utc>,
        pub summary: String,
        pub files: Vec<String>,
    }
    pub struct RemoteRepo {
        pub source: WorkspaceSource,
        /// Host such as `https://api.github.com` or `https://gitlab.com`.
        pub base_url: String,
        /// `owner/name`, or a GitLab project path.
        pub repo: String,
        pub reference: Option<String>,
    }
    pub struct ArchNode {
        /// Lowercase name, unique within a graph.
        pub id: String,
        pub label: String,
        pub kind: NodeKind,
        /// Files this node was read from.
        pub sources: Vec<String>,
        pub replicas: Option<u32>,
        pub details: Vec<String>,
    }
    pub struct ArchEdge { pub from: String, pub to: String, pub label: Option<String>, pub origin: EdgeOrigin }
    pub struct ArchGraph { pub nodes: Vec<ArchNode>, pub edges: Vec<ArchEdge> }
    pub struct Dependency { pub name: String, pub version: String, pub ecosystem: Ecosystem, pub manifest: String }
    pub struct WorkspaceAnalysis {
        pub graph: ArchGraph,
        pub findings: Vec<Finding>,
        /// Exact versions only, from lockfiles and pinned requirements.
        pub dependencies: Vec<Dependency>,
        /// Files that could not be parsed, and why.
        pub warnings: Vec<Message>,
    }
}

// ---------------------------------------------------------------- 4.4 privacy gateway
wire! {
    pub struct RedactionCount { pub kind: RedactionKind, pub count: u32 }
    pub struct RedactionPreview { pub text: String, pub redactions: Vec<RedactionCount> }
    pub struct CustomRule { pub name: String, pub pattern: String }
    /// Where the chosen model runs, and what happens to the data there.
    pub struct Destination {
        pub address: String,
        pub is_local: bool,
        pub retention: Message,
        /// Why the app will not send there with the current settings.
        pub blocked: Option<Message>,
    }
    /// Exactly what will be sent. `run_diagnosis` takes only this id, so the text cannot change
    /// between preview and send.
    pub struct PayloadPreview {
        pub id: String,
        pub agent: AgentKind,
        pub provider: ProviderKind,
        pub model: String,
        pub destination: Destination,
        pub system: String,
        pub user: String,
        pub redactions: Vec<RedactionCount>,
        pub estimated_tokens: u32,
        /// What was left out to fit the token budget.
        pub omissions: Vec<Message>,
    }
}

// ---------------------------------------------------------------- 4.5 agents
/// Types the model fills in. Their doc comments become schema descriptions in the prompt.
macro_rules! ai_output {
    ($($item:item)*) => { $(
        #[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS, JsonSchema)]
        #[serde(rename_all = "camelCase")]
        #[ts(export)]
        $item
    )* };
}

ai_output! {
    pub struct Concern {
        pub title: String,
        pub explanation: String,
        /// Names of the graph components involved.
        pub components: Vec<String>,
        /// Lines copied exactly from the evidence that support this.
        pub evidence: Vec<String>,
        pub recommendation: String,
        pub severity: Severity,
    }
    pub struct AiEdge {
        pub from: String,
        pub to: String,
        /// Protocol or purpose, a few words.
        pub label: String,
    }
    pub struct ArchitectureReport {
        pub summary: String,
        /// Connections the evidence supports that the supplied graph is missing.
        pub inferred_edges: Vec<AiEdge>,
        pub bottlenecks: Vec<Concern>,
        pub single_points_of_failure: Vec<Concern>,
    }
    pub struct CodeRef {
        pub file: String,
        pub line: u32,
        pub why: String,
    }
    pub struct RootCause {
        pub title: String,
        pub explanation: String,
        pub confidence: Confidence,
        /// Lines copied exactly from the supplied logs, code or commits.
        pub evidence: Vec<String>,
        pub locations: Vec<CodeRef>,
        /// Commit id that likely introduced it, or an empty string.
        pub suspect_commit: String,
    }
    pub struct ProposedEdit {
        /// Path relative to the workspace root.
        pub file: String,
        /// Text copied exactly from the current file, long enough to occur only once. Empty to create a new file.
        pub search: String,
        /// Text that replaces it.
        pub replace: String,
        pub rationale: String,
    }
    pub struct BugReport {
        pub summary: String,
        /// Most likely first.
        pub root_causes: Vec<RootCause>,
        pub edits: Vec<ProposedEdit>,
        /// How a human can confirm the fix.
        pub verification: Vec<String>,
    }
    pub struct SecurityIssue {
        pub severity: Severity,
        pub title: String,
        pub explanation: String,
        /// Lines copied exactly from the evidence that support this.
        pub evidence: Vec<String>,
        pub remediation: String,
    }
    pub struct SecurityReport {
        pub summary: String,
        /// Most severe first.
        pub issues: Vec<SecurityIssue>,
        pub edits: Vec<ProposedEdit>,
    }
    pub struct CodeIssue {
        pub severity: Severity,
        pub title: String,
        pub explanation: String,
        /// Lines copied exactly from the source that was sent.
        pub evidence: Vec<String>,
        pub locations: Vec<CodeRef>,
        pub recommendation: String,
    }
    pub struct CodeReviewReport {
        pub summary: String,
        /// Most severe first.
        pub issues: Vec<CodeIssue>,
        pub edits: Vec<ProposedEdit>,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(tag = "agent", content = "report", rename_all = "camelCase")]
#[ts(export)]
pub enum AgentReport {
    Architecture(ArchitectureReport),
    BugTriage(BugReport),
    Security(SecurityReport),
    CodeReview(CodeReviewReport),
}

wire! {
    pub struct PatchFile {
        pub file: String,
        pub rationale: String,
        pub status: PatchStatus,
        /// Unified diff against the file on disk. With `breaksFile` it is only for reading, and with
        /// `touchesRedacted` it is redacted and will not apply. Empty for every other failed status.
        pub diff: String,
    }
    /// The same test for every model: does the evidence a claim names really exist?
    pub struct ClaimCheck { pub problems: Vec<Message> }
    pub struct Diagnosis {
        pub id: String,
        pub created_at: DateTime<Utc>,
        pub provider: ProviderKind,
        pub model: String,
        /// The model that took over because the chosen one declined.
        pub answered_by: Option<String>,
        pub output: AgentReport,
        /// One for each claim in `output`, in the order it lists them.
        pub checks: Vec<ClaimCheck>,
        /// Config and trace graph merged with the edges the model inferred.
        pub graph: Option<ArchGraph>,
        pub patches: Vec<PatchFile>,
        pub redactions: Vec<RedactionCount>,
        pub input_tokens: u32,
        pub output_tokens: u32,
    }
    /// What the user picked as input. Ids refer to earlier results.
    pub struct DiagnosisRequest {
        pub agent: AgentKind,
        pub workspace_id: Option<String>,
        pub scan_id: Option<String>,
        pub log_ids: Vec<String>,
        /// Limit bug triage to these fingerprints. Empty means the most frequent groups.
        pub fingerprints: Vec<String>,
        pub note: Option<String>,
    }
}

// ---------------------------------------------------------------- settings, secrets, history
wire! {
    #[serde(default)]
    pub struct Settings {
        pub provider: ProviderKind,
        pub models: ModelChoices,
        pub retention: RetentionChoices,
        pub ollama_url: String,
        pub open_ai_compatible_url: String,
        /// Blocks every non-local connection in the Rust core.
        pub offline: bool,
        /// Lets the Web scan page run authorized, non-destructive active checks. Off by default.
        pub active_scan: bool,
        pub language: Language,
        pub custom_rules: Vec<CustomRule>,
        pub max_payload_tokens: u32,
        pub connectors: Vec<ConnectorConfig>,
    }
    #[serde(default)]
    pub struct ModelChoices {
        pub ollama: String,
        pub open_ai_compatible: String,
        pub anthropic: String,
        pub open_ai: String,
        pub gemini: String,
        /// Ollama model for code search. Empty means keyword search only.
        pub embedding: String,
    }
    #[serde(default)]
    pub struct RetentionChoices {
        /// For a server outside the local network.
        pub ollama: RetentionChoice,
        /// For a server outside the local network.
        pub open_ai_compatible: RetentionChoice,
        pub anthropic: RetentionChoice,
        pub open_ai: RetentionChoice,
        pub gemini: RetentionChoice,
    }
    pub struct SecretStatus { pub slot: SecretSlot, pub present: bool }
    pub struct TokenCheck {
        pub slot: SecretSlot,
        pub verdict: TokenVerdict,
        pub scopes: Vec<String>,
        /// The scopes that go beyond reading.
        pub excessive: Vec<String>,
        pub note: Message,
    }
    pub struct HistoryItem {
        pub id: String,
        pub kind: HistoryKind,
        pub label: String,
        pub created_at: DateTime<Utc>,
    }
    /// A stored result with the id later commands refer to.
    pub struct Stored<T> { pub id: String, pub value: T }
}

impl ArchGraph {
    /// By the id or label a model may have used.
    pub fn node(&self, name: &str) -> Option<&ArchNode> {
        let name = name.trim().to_lowercase();
        self.nodes.iter().find(|n| n.id.to_lowercase() == name || n.label.to_lowercase() == name)
    }
}

impl Default for ModelChoices {
    fn default() -> Self {
        Self {
            ollama: String::new(),
            open_ai_compatible: String::new(),
            // The newest Opus that also runs on accounts with zero data retention.
            anthropic: "claude-opus-5-5".into(),
            open_ai: String::new(),
            gemini: String::new(),
            embedding: String::new(),
        }
    }
}

impl Default for RetentionChoices {
    fn default() -> Self {
        let refuse = RetentionChoice::Refuse;
        Self { ollama: refuse, open_ai_compatible: refuse, anthropic: refuse, open_ai: refuse, gemini: refuse }
    }
}

impl RetentionChoices {
    pub fn of(&self, kind: ProviderKind) -> RetentionChoice {
        match kind {
            ProviderKind::Ollama => self.ollama,
            ProviderKind::OpenAiCompatible => self.open_ai_compatible,
            ProviderKind::Anthropic => self.anthropic,
            ProviderKind::OpenAi => self.open_ai,
            ProviderKind::Gemini => self.gemini,
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            provider: ProviderKind::Ollama,
            models: ModelChoices::default(),
            retention: RetentionChoices::default(),
            ollama_url: "http://127.0.0.1:11434".into(),
            open_ai_compatible_url: "http://127.0.0.1:1234/v1".into(),
            offline: false,
            active_scan: false,
            language: Language::English,
            custom_rules: Vec::new(),
            max_payload_tokens: 24_000,
            connectors: Vec::new(),
        }
    }
}
