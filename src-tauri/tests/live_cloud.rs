//! A real cloud-provider diagnosis. It needs an API key, spends a little money, and sends the
//! synthetic shop fixture (not real data) to the provider. Ignored by default:
//!
//!   PROVIDER=openai OPENAI_API_KEY=sk-... MODEL=gpt-4o-mini \
//!       cargo test --test live_cloud -- --ignored --nocapture
//!   PROVIDER=gemini GEMINI_API_KEY=... MODEL=gemini-2.0-flash \
//!       cargo test --test live_cloud -- --ignored --nocapture

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use webspector_lib::app::App;
use webspector_lib::storage::MemorySecrets;
use webspector_lib::types::*;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a cloud API key and spends money"]
async fn a_cloud_provider_answers_a_real_diagnosis() {
    let data = tempfile::tempdir().unwrap();
    let app = App::open(data.path(), Arc::new(MemorySecrets::default())).unwrap();

    let (provider, slot, key_env, default_model) = match std::env::var("PROVIDER").unwrap_or_default().as_str() {
        "gemini" => (ProviderKind::Gemini, SecretSlot::Gemini, "GEMINI_API_KEY", "gemini-2.0-flash"),
        _ => (ProviderKind::OpenAi, SecretSlot::OpenAi, "OPENAI_API_KEY", "gpt-4o-mini"),
    };
    let key = std::env::var(key_env).unwrap_or_else(|_| panic!("set {key_env}"));
    let model = std::env::var("MODEL").unwrap_or_else(|_| default_model.into());
    app.set_secret(slot, &key).unwrap();

    let mut settings = app.settings().unwrap();
    settings.provider = provider;
    // The user has chosen to let this provider keep the request under its public policy.
    match provider {
        ProviderKind::OpenAi => { settings.models.open_ai = model; settings.retention.open_ai = RetentionChoice::Accept; }
        ProviderKind::Gemini => { settings.models.gemini = model; settings.retention.gemini = RetentionChoice::Accept; }
        _ => unreachable!(),
    }
    app.save_settings(settings).unwrap();

    let ws = app.open_workspace(Path::new("tests/fixtures/shop")).await.unwrap();
    let preview = app.prepare_diagnosis(DiagnosisRequest {
        agent: AgentKind::CodeReview, workspace_id: Some(ws.id), scan_id: None, log_ids: vec![], fingerprints: vec![], note: None,
    }).await.unwrap();
    println!("destination: {} — {}", preview.destination.address, preview.destination.retention);
    assert!(preview.destination.blocked.is_none(), "retention blocked the send: {:?}", preview.destination.blocked);
    assert!(!preview.destination.is_local, "a cloud provider is not local");

    let started = Instant::now();
    let d = app.run_diagnosis(&preview.id).await.unwrap();
    let issues = match &d.output { AgentReport::CodeReview(r) => r.issues.len(), _ => 0 };
    let passed = d.checks.iter().filter(|c| c.problems.is_empty()).count();
    println!("\n{:?} / {} answered in {:.0?}: {} in / {} out tokens, {issues} issues, {passed} of {} claims confirmed",
        d.provider, d.model, started.elapsed(), d.input_tokens, d.output_tokens, d.checks.len());
    assert!(matches!(d.output, AgentReport::CodeReview(_)));

    let file = data.path().join("r.md");
    app.export_diagnosis(&d.id, ExportFormat::Markdown, &file).unwrap();
    println!("{}", std::fs::read_to_string(&file).unwrap());
}
