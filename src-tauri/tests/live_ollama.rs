//! Runs the three agents on the shop fixture with a real local model. Needs a running Ollama, so
//! it is ignored by default:
//!
//! OLLAMA_URL=http://127.0.0.1:11434 MODEL=gemma4 EMBED=bge-m3 cargo test --test live_ollama -- --ignored --nocapture

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use webspector_lib::app::App;
use webspector_lib::storage::MemorySecrets;
use webspector_lib::types::*;

fn env(name: &str, default: &str) -> String { std::env::var(name).unwrap_or_else(|_| default.into()) }

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a running Ollama"]
async fn agents_answer_with_a_real_model() {
    let data = tempfile::tempdir().unwrap();
    let app = App::open(data.path(), Arc::new(MemorySecrets::default())).unwrap();
    let mut settings = app.settings().unwrap();
    settings.offline = true;
    settings.ollama_url = env("OLLAMA_URL", "http://127.0.0.1:11434");
    settings.models.ollama = env("MODEL", "gemma4");
    settings.models.embedding = env("EMBED", "bge-m3");
    app.save_settings(settings).unwrap();

    let ws = app.open_workspace(Path::new("tests/fixtures/shop")).await.unwrap();
    let index = app.index_workspace(&ws.id).await.unwrap();
    println!("index: {index:?}");
    assert_eq!(index.embedded, index.chunks);
    let logs = app.import_log_file(Path::new("tests/fixtures/shop.log")).await.unwrap();
    let crash = logs.groups.iter().find(|g| g.title.contains("order.customer")).unwrap().fingerprint.clone();

    let only = env("AGENT", "");
    for (name, agent) in [("bug", AgentKind::BugTriage), ("review", AgentKind::CodeReview), ("arch", AgentKind::Architecture), ("security", AgentKind::Security)] {
        if !only.is_empty() && only != name { continue; }
        let bug = agent == AgentKind::BugTriage;
        let request = DiagnosisRequest {
            agent,
            workspace_id: Some(ws.id.clone()),
            scan_id: None,
            log_ids: if bug { vec![logs.id.clone()] } else { vec![] },
            fingerprints: if bug { vec![crash.clone()] } else { vec![] },
            note: None,
        };
        let preview = app.prepare_diagnosis(request).await.unwrap();
        let started = Instant::now();
        let d = app.run_diagnosis(&preview.id).await.unwrap();
        println!("\n===== {agent:?} in {:.0?}: estimated {} tokens, model counted {} in / {} out", started.elapsed(), preview.estimated_tokens, d.input_tokens, d.output_tokens);
        println!("{}", preview.destination.retention);
        let file = data.path().join("r.md");
        app.export_diagnosis(&d.id, ExportFormat::Markdown, &file).unwrap();
        println!("{}", std::fs::read_to_string(&file).unwrap());
    }
}
