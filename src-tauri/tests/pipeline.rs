//! The whole product path on a realistic project: collect, sanitize, preview, ask a model, get a
//! patch. The model is a fake Ollama that records what it was sent.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::TempDir;
use webspector_lib::app::App;
use webspector_lib::error::AppError;
use webspector_lib::net::{Limits, Net};
use webspector_lib::storage::{MemorySecrets, SecretStore};
use webspector_lib::types::*;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const PLANTED: [&str; 4] = ["somchai.j", "081-234-5678", "fake-token-3f9a1c7e5b2d4680", "N0tARealPassw0rd"];

struct Bench { app: App, model: MockServer, data: TempDir, shop: TempDir }

fn git(dir: &Path, args: &[&str]) {
    let run = Command::new("git").args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"]).args(args).current_dir(dir).output().unwrap();
    assert!(run.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&run.stderr));
}

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().map(Result::unwrap) {
        if e.file_type().unwrap().is_dir() { copy(&e.path(), &to.join(e.file_name())) } else { std::fs::copy(e.path(), to.join(e.file_name())).unwrap(); }
    }
}

/// The shop project with two commits. The second one introduces the crash.
fn shop_repo() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    copy(Path::new("tests/fixtures/shop"), dir.path());
    let orders = dir.path().join("src/orders.js");
    let broken = std::fs::read_to_string(&orders).unwrap();
    git(dir.path(), &["init", "-q", "-b", "main"]);
    std::fs::write(&orders, broken.replace("receiptTo: receiptAddress(order),", "receiptTo: null,")).unwrap();
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-qm", "initial shop"]);
    std::fs::write(&orders, broken).unwrap();
    git(dir.path(), &["commit", "-qam", "show receipt address on orders"]);
    dir
}

async fn runs_here(model: &MockServer) { show(model, json!({"details": {}})).await; }

/// Later answers win over earlier ones.
async fn show(model: &MockServer, answer: Value) {
    static NEWEST: AtomicU8 = AtomicU8::new(200);
    Mock::given(method("POST")).and(path("/api/show")).respond_with(ResponseTemplate::new(200).set_body_json(answer))
        .with_priority(NEWEST.fetch_sub(1, Ordering::Relaxed)).mount(model).await;
}

async fn bench(answer: Value) -> Bench {
    let model = MockServer::start().await;
    runs_here(&model).await;
    Mock::given(method("POST")).and(path("/api/embed")).respond_with(|r: &Request| {
        let body: Value = r.body_json().unwrap();
        let vectors: Vec<_> = body["input"].as_array().unwrap().iter()
            .map(|t| { let t = t.as_str().unwrap(); [t.len() as f32, t.matches("order").count() as f32, 1.0, 0.5] }).collect();
        ResponseTemplate::new(200).set_body_json(json!({"embeddings": vectors}))
    }).mount(&model).await;
    Mock::given(method("POST")).and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"message": {"content": answer.to_string()}, "done_reason": "stop", "prompt_eval_count": 10, "eval_count": 5})))
        .mount(&model).await;

    let data = tempfile::tempdir().unwrap();
    let fast = |offline| Net::with_limits(offline, Limits { spacing: Duration::from_millis(1), ..Limits::default() });
    let app = App::with_net(data.path(), Arc::new(MemorySecrets::default()), fast).unwrap();
    let mut settings = app.settings().unwrap();
    settings.ollama_url = model.uri();
    settings.models.ollama = "fake".into();
    app.save_settings(settings).unwrap();
    Bench { app, model, data, shop: shop_repo() }
}

fn request(agent: AgentKind) -> DiagnosisRequest {
    DiagnosisRequest { agent, workspace_id: None, scan_id: None, log_ids: vec![], fingerprints: vec![], note: None }
}

async fn chats(b: &Bench) -> Vec<Value> {
    b.model.received_requests().await.unwrap().iter().filter(|r| r.url.path() == "/api/chat").map(|r| r.body_json().unwrap()).collect()
}

fn assert_clean(what: &str, text: &str) {
    for secret in PLANTED { assert!(!text.contains(secret), "{what} holds `{secret}`"); }
}

fn bug_answer() -> Value {
    json!({
        "summary": "guest orders crash",
        "rootCauses": [{"title": "customer is null", "explanation": "x", "confidence": "high", "evidence": ["const { name, email } = order.customer;"], "locations": [{"file": "/app/src/orders.js", "line": 14, "why": "destructures null"}], "suspectCommit": ""}],
        "edits": [{"file": "/app/src/orders.js", "search": "  const { name, email } = order.customer;", "replace": "  if (!order.customer) return null;\n  const { name, email } = order.customer;", "rationale": "guest checkout has no customer"}],
        "verification": ["GET a guest order"]
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_production_log_becomes_an_applicable_patch() {
    let b = bench(bug_answer()).await;
    let mut settings = b.app.settings().unwrap();
    settings.models.embedding = "fake-embed".into();
    b.app.save_settings(settings).unwrap();

    let logs = b.app.import_log_file(Path::new("tests/fixtures/shop.log")).await.unwrap();
    let crash = logs.groups.iter().find(|g| g.title.contains("order.customer")).expect("the crash is a group");
    assert!(crash.count >= 15, "repeats are merged, got {}", crash.count);
    assert!(logs.kept_events < logs.total_events, "INFO noise is dropped");
    assert!(logs.redactions.len() >= 4, "{:?}", logs.redactions);

    let ws = b.app.open_workspace(b.shop.path()).await.unwrap();
    let index = b.app.index_workspace(&ws.id).await.unwrap();
    assert!(index.chunks > 0 && index.embedded == index.chunks, "{index:?}");

    let preview = b.app.prepare_diagnosis(DiagnosisRequest {
        workspace_id: Some(ws.id.clone()), log_ids: vec![logs.id.clone()], fingerprints: vec![crash.fingerprint.clone()], ..request(AgentKind::BugTriage)
    }).await.unwrap();
    assert!(preview.destination.is_local && preview.destination.blocked.is_none());
    assert!(chats(&b).await.is_empty(), "preview must not send anything");
    assert!(preview.user.contains("const { name, email } = order.customer;"), "source at the crash site");
    assert!(preview.user.contains("show receipt address on orders") && preview.user.contains("+    receiptTo: receiptAddress(order),"), "the commit that introduced it");

    let diagnosis = b.app.run_diagnosis(&preview.id).await.unwrap();
    let sent = chats(&b).await;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["messages"][0]["content"], preview.system);
    assert_eq!(sent[0]["messages"][1]["content"], preview.user, "what was sent is what was shown");

    assert_eq!(diagnosis.checks, [ClaimCheck { problems: vec![] }], "the quote and the place are real");
    assert_eq!(diagnosis.patches.len(), 1);
    assert_eq!(diagnosis.patches[0].status, PatchStatus::Applies);
    let before = std::fs::read_to_string(b.shop.path().join("src/orders.js")).unwrap();
    assert!(!before.contains("if (!order.customer)"), "the app never edits the workspace");
    let file: PathBuf = b.data.path().join("fix.patch");
    b.app.export_diagnosis(&diagnosis.id, ExportFormat::Patch, &file).unwrap();
    git(b.shop.path(), &["apply", file.to_str().unwrap()]);
    assert!(std::fs::read_to_string(b.shop.path().join("src/orders.js")).unwrap().contains("if (!order.customer) return null;"));
}

#[tokio::test(flavor = "multi_thread")]
async fn planted_secrets_reach_neither_the_model_nor_the_disk() {
    let b = bench(bug_answer()).await;
    let logs = b.app.import_log_file(Path::new("tests/fixtures/shop.log")).await.unwrap();
    let every_group = logs.groups.iter().map(|g| g.fingerprint.clone()).collect();
    let preview = b.app.prepare_diagnosis(DiagnosisRequest {
        log_ids: vec![logs.id.clone()], fingerprints: every_group, note: Some("ลูกค้า somchai.j@example.com โทร 081-234-5678 แจ้งมา".into()), ..request(AgentKind::BugTriage)
    }).await.unwrap();
    let d = b.app.run_diagnosis(&preview.id).await.unwrap();

    assert_clean("the request to the model", &chats(&b).await[0].to_string());
    assert_clean("the UI", &serde_json::to_string(&(&logs, &preview)).unwrap());
    for format in ExportFormat::ALL {
        let file = b.data.path().join("report.out");
        if b.app.export_diagnosis(&d.id, *format, &file).is_ok() { assert_clean("an export", &std::fs::read_to_string(&file).unwrap()); }
    }
    for f in std::fs::read_dir(b.data.path()).unwrap().map(|f| f.unwrap().path()).filter(|p| p.is_file()) {
        assert_clean(&f.display().to_string(), &String::from_utf8_lossy(&std::fs::read(&f).unwrap()));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn architecture_shows_the_components_and_the_edges_the_model_adds() {
    let b = bench(json!({
        "summary": "a shop", "bottlenecks": [], "singlePointsOfFailure": [{"title": "one postgres", "explanation": "x", "components": ["postgres", "ghost"], "evidence": ["image: postgres:15"], "recommendation": "replica", "severity": "high"}],
        "inferredEdges": [{"from": "nginx", "to": "redis", "label": "made up"}, {"from": "nginx", "to": "ghost", "label": "unknown"}]
    })).await;
    let ws = b.app.open_workspace(b.shop.path()).await.unwrap();
    let preview = b.app.prepare_diagnosis(DiagnosisRequest { workspace_id: Some(ws.id), ..request(AgentKind::Architecture) }).await.unwrap();
    assert!(preview.user.contains("config.compose.no-healthcheck") && !preview.user.contains("config.nginx.old-tls"), "security findings belong to another agent");
    let d = b.app.run_diagnosis(&preview.id).await.unwrap();
    let graph = d.graph.as_ref().expect("a graph");
    let kind = |id: &str| graph.nodes.iter().find(|n| n.id == id).unwrap_or_else(|| panic!("no {id} in {:?}", graph.nodes)).kind;
    assert_eq!((kind("postgres"), kind("redis"), kind("nginx")), (NodeKind::Database, NodeKind::Cache, NodeKind::Proxy));
    let has = |a: &str, z: &str, o: EdgeOrigin| graph.edges.iter().any(|e| e.from == a && e.to == z && e.origin == o);
    assert!(has("web", "postgres", EdgeOrigin::Config) && has("nginx", "web", EdgeOrigin::Config), "{:?}", graph.edges);
    assert!(has("nginx", "redis", EdgeOrigin::Ai) && !graph.nodes.iter().any(|n| n.id == "ghost"));

    let [claim] = d.checks.as_slice() else { panic!("{:?}", d.checks) };
    assert!(claim.problems.iter().all(|p| p.to_string().ends_with(": ghost")) && claim.problems.len() == 1, "{claim:?}");

    let file = b.data.path().join("r.md");
    b.app.export_diagnosis(&d.id, ExportFormat::Markdown, &file).unwrap();
    let md = std::fs::read_to_string(&file).unwrap();
    assert!(md.contains("```mermaid") && md.contains("one postgres") && md.contains("not in the system diagram: ghost"), "{md}");
    let mut settings = b.app.settings().unwrap();
    settings.language = Language::Thai;
    b.app.save_settings(settings).unwrap();
    b.app.export_diagnosis(&d.id, ExportFormat::Markdown, &file).unwrap();
    let md = std::fs::read_to_string(&file).unwrap();
    assert!(md.contains("สรุป") && !md.contains("Summary") && md.contains("one postgres"), "an old report can be exported in the other language\n{md}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_web_scan_feeds_the_security_agent() {
    let b = bench(json!({"summary": "s", "issues": [{"severity": "medium", "title": "no CSP", "explanation": "", "evidence": [], "remediation": ""}], "edits": []})).await;
    let site = MockServer::start().await;
    Mock::given(method("GET")).respond_with(ResponseTemplate::new(200).insert_header("set-cookie", "session=N0tARealPassw0rd; Path=/").insert_header("server", "nginx/1.25.1")).mount(&site).await;
    let scan = b.app.scan_web(&site.uri(), None, None).await.unwrap();
    assert_eq!(site.received_requests().await.unwrap().len(), scan.value.request_count as usize, "the reported count is the real one");
    let preview = b.app.prepare_diagnosis(DiagnosisRequest { scan_id: Some(scan.id.clone()), ..request(AgentKind::Security) }).await.unwrap();
    assert!(preview.user.contains("nginx/1.25.1"));
    assert_clean("the scan", &serde_json::to_string(&(&scan, &preview)).unwrap());
    let d = b.app.run_diagnosis(&preview.id).await.unwrap();
    assert!(matches!(d.output, AgentReport::Security(_)));
    let kinds: Vec<_> = b.app.history().unwrap().into_iter().map(|h| h.kind).collect();
    assert_eq!(kinds, [HistoryKind::Diagnosis, HistoryKind::WebScan]);
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_stops_the_wait_and_the_payload_can_be_sent_again() {
    let b = bench(bug_answer()).await;
    b.model.reset().await;
    runs_here(&b.model).await;
    Mock::given(path("/api/chat")).respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30))).up_to_n_times(1).mount(&b.model).await;
    Mock::given(path("/api/chat")).respond_with(ResponseTemplate::new(200).set_body_json(json!({"message": {"content": bug_answer().to_string()}, "done_reason": "stop"}))).mount(&b.model).await;
    let preview = b.app.prepare_diagnosis(DiagnosisRequest { note: Some("ระบบช้า".into()), ..request(AgentKind::BugTriage) }).await.unwrap();

    let started = Instant::now();
    let (first, second, ()) = tokio::join!(b.app.run_diagnosis(&preview.id), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        b.app.run_diagnosis(&preview.id).await
    }, async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        b.app.cancel_diagnosis(&preview.id);
    });
    assert!(first.is_err() && second.is_err(), "the first was cancelled, the second was a duplicate");
    assert!(started.elapsed() < Duration::from_secs(5), "cancel did not wait for the model");
    b.app.run_diagnosis(&preview.id).await.expect("a retry after cancel works");
}

#[tokio::test(flavor = "multi_thread")]
async fn offline_mode_blocks_the_cloud_but_local_work_goes_on() {
    let b = bench(bug_answer()).await;
    b.app.set_secret(SecretSlot::Anthropic, "k").unwrap();
    let mut settings = b.app.settings().unwrap();
    settings.offline = true;
    settings.provider = ProviderKind::Anthropic;
    b.app.save_settings(settings.clone()).unwrap();
    let logs = b.app.import_log_file(Path::new("tests/fixtures/shop.log")).await.unwrap();
    let ask = DiagnosisRequest { log_ids: vec![logs.id], ..request(AgentKind::BugTriage) };
    assert!(matches!(b.app.prepare_diagnosis(ask.clone()).await, Err(AppError::OfflineBlocked(_))));
    assert!(matches!(b.app.list_models(ProviderKind::Anthropic).await, Err(AppError::OfflineBlocked(_))));

    settings.provider = ProviderKind::Ollama;
    b.app.save_settings(settings).unwrap();
    let preview = b.app.prepare_diagnosis(ask).await.unwrap();
    b.app.run_diagnosis(&preview.id).await.expect("a local model works offline");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cloud_may_get_the_payload_only_after_the_user_allows_it_to_keep_data() {
    let b = bench(bug_answer()).await;
    b.app.set_secret(SecretSlot::Anthropic, "k").unwrap();
    let mut settings = b.app.settings().unwrap();
    settings.provider = ProviderKind::Anthropic;
    b.app.save_settings(settings).unwrap();
    let preview = b.app.prepare_diagnosis(DiagnosisRequest { note: Some("ระบบช้า".into()), ..request(AgentKind::BugTriage) }).await.unwrap();
    assert!(!preview.destination.is_local && preview.destination.blocked.is_some(), "{:?}", preview.destination);
    assert!(matches!(b.app.run_diagnosis(&preview.id).await, Err(AppError::RetentionBlocked(_))));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_ollama_cloud_model_counts_as_leaving_the_computer() {
    let b = bench(bug_answer()).await;
    let mut settings = b.app.settings().unwrap();
    settings.models.embedding = "fake-embed".into();
    b.app.save_settings(settings.clone()).unwrap();
    let ws = b.app.open_workspace(b.shop.path()).await.unwrap();
    let ask = DiagnosisRequest { note: Some("ระบบช้า".into()), ..request(AgentKind::BugTriage) };
    let local = b.app.prepare_diagnosis(ask.clone()).await.unwrap();

    show(&b.model, json!({"remote_host": "https://ollama.com:443", "remote_model": "fake"})).await;
    assert!(b.app.run_diagnosis(&local.id).await.is_err(), "the preview promised a local model");
    let preview = b.app.prepare_diagnosis(ask.clone()).await.unwrap();
    assert_eq!((preview.destination.is_local, preview.destination.address.as_str()), (false, "https://ollama.com:443"));
    assert!(b.app.index_workspace(&ws.id).await.is_err(), "source code of the whole workspace stays here");

    settings.offline = true;
    b.app.save_settings(settings.clone()).unwrap();
    assert!(matches!(b.app.prepare_diagnosis(ask).await, Err(AppError::OfflineBlocked(_))));
    assert!(matches!(b.app.check_destination(&settings).await, Err(AppError::OfflineBlocked(_))));
    let sent = b.model.received_requests().await.unwrap();
    assert!(sent.iter().all(|r| r.url.path() == "/api/show"), "{:?}", sent.iter().map(|r| r.url.path()).collect::<Vec<_>>());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_preview_is_void_once_its_settings_or_inputs_change() {
    let b = bench(bug_answer()).await;
    let logs = b.app.import_log_file(Path::new("tests/fixtures/shop.log")).await.unwrap();
    let ask = DiagnosisRequest { log_ids: vec![logs.id.clone()], ..request(AgentKind::BugTriage) };

    let preview = b.app.prepare_diagnosis(ask.clone()).await.unwrap();
    let mut settings = b.app.settings().unwrap();
    settings.custom_rules.push(CustomRule { name: "order".into(), pattern: "ORD-[0-9]+".into() });
    b.app.save_settings(settings).unwrap();
    assert!(matches!(b.app.run_diagnosis(&preview.id).await, Err(AppError::NotFound(_))));

    let preview = b.app.prepare_diagnosis(ask).await.unwrap();
    b.app.delete_history(&logs.id).unwrap();
    assert!(matches!(b.app.run_diagnosis(&preview.id).await, Err(AppError::NotFound(_))));
    assert!(chats(&b).await.is_empty());
}

/// Stands for an OS access prompt the user leaves open while pressing cancel. The first `get`
/// announces that it is open and blocks until the test releases it, so the cancel always lands
/// while the prompt is up, with no reliance on timing.
struct SlowKeychain {
    inner: MemorySecrets,
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}
impl SecretStore for SlowKeychain {
    fn get(&self, slot: SecretSlot) -> webspector_lib::error::Result<Option<String>> {
        let _ = self.entered.send(());
        let _ = self.release.lock().unwrap().recv();
        self.inner.get(slot)
    }
    fn set(&self, slot: SecretSlot, value: &str) -> webspector_lib::error::Result<()> { self.inner.set(slot, value) }
    fn delete(&self, slot: SecretSlot) -> webspector_lib::error::Result<()> { self.inner.delete(slot) }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_during_the_keychain_prompt_sends_nothing() {
    let model = MockServer::start().await;
    let data = tempfile::tempdir().unwrap();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let keychain = SlowKeychain { inner: MemorySecrets::default(), entered: entered_tx, release: std::sync::Mutex::new(release_rx) };
    let app = Arc::new(App::open(data.path(), Arc::new(keychain)).unwrap());
    app.set_secret(SecretSlot::OpenAiCompatible, "k").unwrap();
    let mut settings = app.settings().unwrap();
    settings.provider = ProviderKind::OpenAiCompatible;
    settings.open_ai_compatible_url = model.uri();
    settings.models.open_ai_compatible = "m".into();
    app.save_settings(settings).unwrap();
    let preview = app.prepare_diagnosis(DiagnosisRequest { note: Some("ระบบช้า".into()), ..request(AgentKind::BugTriage) }).await.unwrap();
    let run = tokio::spawn({ let (app, id) = (app.clone(), preview.id.clone()); async move { app.run_diagnosis(&id).await } });

    // The send is now parked in the keychain prompt. Cancel while it is open, then let it return.
    entered_rx.recv().unwrap();
    app.cancel_diagnosis(&preview.id);
    release_tx.send(()).unwrap();

    assert!(run.await.unwrap().is_err(), "a cancel during the prompt stops the send");
    assert!(model.received_requests().await.unwrap().is_empty(), "nothing reached the model");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exported_graph_hides_internal_addresses() {
    let b = bench(json!({"summary": "s", "bottlenecks": [], "singlePointsOfFailure": [], "inferredEdges": []})).await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("nginx.conf"), "upstream api { server 10.20.30.40:3000; }\nserver { listen 80; server_name shop.example.com; location / { proxy_pass http://api; } }\n").unwrap();
    let ws = b.app.open_workspace(dir.path()).await.unwrap();
    assert!(serde_json::to_string(&b.app.analyze_workspace(&ws.id).await.unwrap().graph).unwrap().contains("10.20.30.40"), "the user still sees it on their own screen");
    let preview = b.app.prepare_diagnosis(DiagnosisRequest { workspace_id: Some(ws.id), ..request(AgentKind::Architecture) }).await.unwrap();
    let d = b.app.run_diagnosis(&preview.id).await.unwrap();
    let file = b.data.path().join("r.md");
    b.app.export_diagnosis(&d.id, ExportFormat::Markdown, &file).unwrap();
    let md = std::fs::read_to_string(&file).unwrap();
    assert!(!md.contains("10.20.30.40") && md.contains("REDACTED_INTERNAL_IP"), "{md}");
}

fn code_review_answer() -> Value {
    json!({
        "summary": "guest orders crash",
        "issues": [{"severity": "high", "title": "null customer", "explanation": "x", "evidence": ["const { name, email } = order.customer;"], "locations": [{"file": "/app/src/orders.js", "line": 14, "why": "null deref"}], "recommendation": "guard"}],
        "edits": [{"file": "/app/src/orders.js", "search": "  const { name, email } = order.customer;", "replace": "  if (!order.customer) return null;\n  const { name, email } = order.customer;", "rationale": "guest checkout"}]
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn code_review_reads_the_source_without_logs_and_proposes_a_patch() {
    let b = bench(code_review_answer()).await;
    let ws = b.app.open_workspace(b.shop.path()).await.unwrap();
    let preview = b.app.prepare_diagnosis(DiagnosisRequest { workspace_id: Some(ws.id), ..request(AgentKind::CodeReview) }).await.unwrap();
    assert!(preview.user.contains("source file src/orders.js"), "the source itself is the evidence");
    assert!(preview.user.contains("const { name, email } = order.customer;"), "the real code is sent");
    assert!(chats(&b).await.is_empty(), "preview sends nothing");

    let d = b.app.run_diagnosis(&preview.id).await.unwrap();
    assert!(matches!(d.output, AgentReport::CodeReview(_)));
    assert_eq!(d.checks, [ClaimCheck { problems: vec![] }], "the quote and the place are real");
    assert_eq!(d.patches.len(), 1);
    assert_eq!(d.patches[0].status, PatchStatus::Applies);
    assert!(!std::fs::read_to_string(b.shop.path().join("src/orders.js")).unwrap().contains("if (!order.customer)"), "the workspace is untouched");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_active_scan_is_gated_by_the_setting_and_an_authorized_host() {
    let b = bench(json!({})).await;
    let site = MockServer::start().await;
    Mock::given(method("GET")).and(path("/")).respond_with(ResponseTemplate::new(200).set_body_raw("<html><a href=\"/p?id=1\">p</a></html>", "text/html")).mount(&site).await;
    Mock::given(method("GET")).and(path("/.env")).respond_with(ResponseTemplate::new(200).set_body_raw("SECRET_KEY=hidden\n", "text/plain")).mount(&site).await;
    let host = site.uri().strip_prefix("http://").unwrap().split(':').next().unwrap().to_owned();

    // Off by default: an active scan is refused outright.
    assert!(matches!(b.app.scan_web(&site.uri(), Some(&host), None).await, Err(AppError::Invalid(_))));
    assert!(!site.received_requests().await.unwrap().iter().any(|r| r.url.path() == "/.env"), "no probe was sent");

    let mut settings = b.app.settings().unwrap();
    settings.active_scan = true;
    b.app.save_settings(settings).unwrap();

    let scan = b.app.scan_web(&site.uri(), Some(&host), None).await.unwrap().value;
    let report = scan.active.as_ref().expect("the active scan ran");
    assert!(report.pages_crawled >= 1 && report.authorized_host == host);
    assert!(scan.findings.iter().any(|f| f.rule == "active.exposure.sensitive-path"), "{:?}", scan.findings);
    assert!(!serde_json::to_string(&scan).unwrap().contains("hidden"), "the file's contents are never stored");
}
