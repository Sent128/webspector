//! The contract between `src/lib/ipc.ts` and the Rust commands, checked from both ends.

use std::collections::BTreeMap;
use std::sync::Arc;

use regex::Regex;
use serde_json::{Value, json};
use tauri::test::{INVOKE_KEY, get_ipc_response, mock_builder, mock_context, noop_assets};
use webspector_lib::app::App;
use webspector_lib::commands;
use webspector_lib::storage::MemorySecrets;

/// Command name to its sorted camelCase argument names.
type Commands = BTreeMap<String, Vec<String>>;

fn from_typescript() -> Commands {
    let source = std::fs::read_to_string("../src/lib/ipc.ts").unwrap();
    let call = Regex::new(r#"invoke<.*?>\("(\w+)"(?:, \{ ([\w, ]+) \})?\)"#).unwrap();
    call.captures_iter(&source).map(|c| (c[1].to_owned(), sorted(c.get(2).map_or("", |m| m.as_str()).split(", ")))).collect()
}

fn from_rust() -> Commands {
    let source = std::fs::read_to_string("src/commands.rs").unwrap();
    let command = Regex::new(r"#\[tauri::command(?:\(async\))?\]\s+pub (?:async )?fn (\w+)(?:<[^(]*>)?\((.*?)\)(?: ->| \{)").unwrap();
    let argument = Regex::new(r"(\w+): ").unwrap();
    let camel = |s: &str| { let mut parts = s.split('_'); let first = parts.next().unwrap().to_owned(); parts.fold(first, |a, p| a + &p[..1].to_uppercase() + &p[1..]) };
    command.captures_iter(&source).map(|c| {
        let names: Vec<String> = argument.captures_iter(&c[2]).map(|a| camel(&a[1])).filter(|n| n != "app" && n != "window").collect();
        (c[1].to_owned(), sorted(names.iter().map(String::as_str)))
    }).collect()
}

fn sorted<'a>(names: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut v: Vec<String> = names.filter(|n| !n.is_empty()).map(str::to_owned).collect();
    v.sort();
    v
}

#[test]
fn typescript_and_rust_agree_on_every_command_and_argument() {
    let (ts, rust) = (from_typescript(), from_rust());
    assert!(ts.len() > 20, "the parser found only {}", ts.len());
    assert_eq!(ts, rust);
}

#[test]
fn commands_answer_through_the_real_ipc_layer() {
    let dir = tempfile::tempdir().unwrap();
    let app = mock_builder()
        .manage(App::open(dir.path(), Arc::new(MemorySecrets::default())).unwrap())
        .invoke_handler(commands::handler())
        .build(mock_context(noop_assets()))
        .unwrap();
    let window = tauri::WebviewWindowBuilder::new(&app, "main", Default::default()).build().unwrap();
    let call = |cmd: &str, args: Value| -> Result<Value, Value> {
        get_ipc_response(&window, tauri::webview::InvokeRequest {
            cmd: cmd.into(),
            callback: tauri::ipc::CallbackFn(0),
            error: tauri::ipc::CallbackFn(1),
            url: if cfg!(windows) { "http://tauri.localhost" } else { "tauri://localhost" }.parse().unwrap(),
            body: tauri::ipc::InvokeBody::Json(args),
            headers: Default::default(),
            invoke_key: INVOKE_KEY.to_string(),
        })
        .map(|body| body.deserialize().unwrap())
    };

    let mut settings = call("get_settings", json!({})).unwrap();
    assert_eq!(settings["provider"], "ollama", "nothing goes to a cloud until the user picks one");
    settings["customRules"] = json!([{"name": "bad", "pattern": "("}]);
    let error = call("save_settings", json!({"settings": settings})).unwrap_err();
    assert_eq!(error["kind"], "invalid");

    call("set_secret", json!({"slot": "sentry", "value": "sntryu_topsecret"})).unwrap();
    let status = call("secret_status", json!({})).unwrap();
    assert!(status.as_array().unwrap().contains(&json!({"slot": "sentry", "present": true})));
    assert!(!status.to_string().contains("topsecret"));
    for file in std::fs::read_dir(dir.path()).unwrap().map(|f| f.unwrap().path()).filter(|p| p.is_file()) {
        let bytes = std::fs::read(&file).unwrap();
        assert!(!bytes.windows(9).any(|w| w == b"topsecret"), "{file:?} holds the token");
    }

    let error = call("get_diagnosis", json!({"id": "nope"})).unwrap_err();
    assert_eq!(error["kind"], "notFound");
}
