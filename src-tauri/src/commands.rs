//! IPC surface. Each command only forwards to `App`; `src/lib/ipc.ts` is the matching client.

use std::path::Path;

use tauri::State;

use crate::app::App;
use crate::error::{AppError, Result};
use crate::types::*;

type AppState<'a> = State<'a, App>;

#[tauri::command]
pub fn get_settings(app: AppState) -> Result<Settings> { app.settings() }
#[tauri::command]
pub fn save_settings(app: AppState, settings: Settings) -> Result<Settings> { app.save_settings(settings) }
#[tauri::command]
pub fn secret_status(app: AppState) -> Result<Vec<SecretStatus>> { app.secret_status() }
#[tauri::command(async)]
pub fn set_secret(app: AppState, slot: SecretSlot, value: String) -> Result<()> { app.set_secret(slot, &value) }
#[tauri::command(async)]
pub fn delete_secret(app: AppState, slot: SecretSlot) -> Result<()> { app.delete_secret(slot) }
#[tauri::command]
pub async fn check_token(app: AppState<'_>, slot: SecretSlot, base_url: Option<String>) -> Result<TokenCheck> { app.check_token(slot, base_url.as_deref()).await }
#[tauri::command(async)]
pub fn preview_redaction(app: AppState, text: String, rules: Vec<CustomRule>) -> Result<RedactionPreview> { app.preview_redaction(&text, &rules) }

#[tauri::command]
pub async fn scan_web(app: AppState<'_>, url: String, authorized_host: Option<String>, auth: Option<WebAuth>) -> Result<Stored<WebScan>> { app.scan_web(&url, authorized_host.as_deref(), auth).await }
#[tauri::command]
pub async fn qa_test(app: AppState<'_>, url: String, login: Option<QaLogin>) -> Result<QaReport> { app.qa_test(&url, login).await }
#[tauri::command]
pub async fn import_log_file(app: AppState<'_>, path: String) -> Result<LogBatch> { app.import_log_file(Path::new(&path)).await }
#[tauri::command]
pub async fn fetch_logs(app: AppState<'_>, connector: ConnectorConfig, hours: u32) -> Result<LogBatch> { app.fetch_logs(&connector, hours).await }

#[tauri::command]
pub async fn open_workspace(app: AppState<'_>, path: String) -> Result<WorkspaceInfo> { app.open_workspace(Path::new(&path)).await }
#[tauri::command]
pub async fn fetch_remote_workspace(app: AppState<'_>, repo: RemoteRepo) -> Result<WorkspaceInfo> { app.fetch_remote_workspace(&repo).await }
#[tauri::command]
pub fn list_workspaces(app: AppState) -> Result<Vec<WorkspaceInfo>> { app.workspaces() }
#[tauri::command(async)]
pub fn forget_workspace(app: AppState, id: String) -> Result<()> { app.forget_workspace(&id) }
#[tauri::command]
pub async fn index_workspace(app: AppState<'_>, id: String) -> Result<IndexStatus> { app.index_workspace(&id).await }
#[tauri::command]
pub async fn analyze_workspace(app: AppState<'_>, id: String) -> Result<WorkspaceAnalysis> { app.analyze_workspace(&id).await }
#[tauri::command]
pub async fn check_dependencies(app: AppState<'_>, id: String) -> Result<Vec<Finding>> { app.check_dependencies(&id).await }

#[tauri::command]
pub async fn list_models(app: AppState<'_>, provider: ProviderKind) -> Result<Vec<String>> { app.list_models(provider).await }
#[tauri::command]
pub async fn check_destination(app: AppState<'_>, settings: Settings) -> Result<Destination> { app.check_destination(&settings).await }
#[tauri::command]
pub async fn prepare_diagnosis(app: AppState<'_>, request: DiagnosisRequest) -> Result<PayloadPreview> { app.prepare_diagnosis(request).await }
#[tauri::command]
pub async fn run_diagnosis(app: AppState<'_>, payload_id: String) -> Result<Diagnosis> { app.run_diagnosis(&payload_id).await }
#[tauri::command]
pub fn cancel_diagnosis(app: AppState, payload_id: String) { app.cancel_diagnosis(&payload_id) }

#[tauri::command]
pub fn list_history(app: AppState) -> Result<Vec<HistoryItem>> { app.history() }
#[tauri::command]
pub fn get_scan(app: AppState, id: String) -> Result<Stored<WebScan>> { app.scan(&id) }
#[tauri::command]
pub fn get_logs(app: AppState, id: String) -> Result<LogBatch> { app.logs(&id) }
#[tauri::command]
pub fn get_diagnosis(app: AppState, id: String) -> Result<Diagnosis> { app.diagnosis(&id) }
#[tauri::command]
pub fn delete_history(app: AppState, id: String) -> Result<()> { app.delete_history(&id) }
#[tauri::command(async)]
pub fn export_diagnosis(app: AppState, id: String, format: ExportFormat, path: String) -> Result<()> { app.export_diagnosis(&id, format, Path::new(&path)) }
#[tauri::command]
pub fn print_page<R: tauri::Runtime>(window: tauri::WebviewWindow<R>) -> Result<()> {
    window.print().map_err(|e| AppError::Invalid(tr!("Could not open the print dialog: {error}", error = e)))
}

/// The only commands the window can reach.
pub fn handler<R: tauri::Runtime>() -> impl Fn(tauri::ipc::Invoke<R>) -> bool + Send + Sync + 'static {
    tauri::generate_handler![
        get_settings, save_settings, secret_status, set_secret, delete_secret, check_token, preview_redaction,
        scan_web, qa_test, import_log_file, fetch_logs,
        open_workspace, fetch_remote_workspace, list_workspaces, forget_workspace, index_workspace, analyze_workspace, check_dependencies,
        list_models, check_destination, prepare_diagnosis, run_diagnosis, cancel_diagnosis,
        list_history, get_scan, get_logs, get_diagnosis, delete_history, export_diagnosis, print_page,
    ]
}
