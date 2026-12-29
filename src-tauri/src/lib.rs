#[macro_use]
pub mod i18n;

pub mod agents;
pub mod app;
pub mod collectors;
pub mod commands;
pub mod context;
pub mod error;
pub mod llm;
pub mod net;
pub mod sanitizer;
pub mod storage;
pub mod types;

use std::sync::Arc;

use tauri::Manager;

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|tauri| {
            let secrets = Arc::new(storage::Keychain { service: "io.github.sent128.webspector" });
            tauri.manage(app::App::open(&tauri.path().app_data_dir()?, secrets)?);
            Ok(())
        })
        .invoke_handler(commands::handler())
        .run(tauri::generate_context!())
        .expect("the window failed to start");
}
