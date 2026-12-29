//! Opens the real window (WebKit, the built page, the real CSP and IPC), scans a site through the
//! interface and saves pictures of what WebKit drew. Uses a temporary data folder and no keychain.
//!
//! The pictures end in an empty strip as high as the title bar, which covers the top of the view.
//!
//! npm run build && cargo run --example window_check --features window-check -- <folder for pictures> [url]

#[cfg(not(target_os = "macos"))]
fn main() { eprintln!("this check reads the picture from WKWebView, so it only runs on macOS"); }

#[cfg(target_os = "macos")]
fn main() { macos::main() }

#[cfg(target_os = "macos")]
mod macos {
    use std::path::PathBuf;
    use std::sync::{Arc, mpsc};
    use std::time::{Duration, Instant};

    use objc2_app_kit::{NSBitmapImageFileType, NSBitmapImageRep, NSImage};
    use objc2_foundation::{NSDictionary, NSError};
    use objc2_web_kit::WKWebView;
    use tauri::{Manager, WebviewWindow};
    use webspector_lib::{app::App, commands, storage::MemorySecrets};

    pub fn main() {
        let mut args = std::env::args().skip(1);
        let out = PathBuf::from(args.next().expect("give a folder for the pictures"));
        let url = args.next().unwrap_or("https://example.com".into());
        std::fs::create_dir_all(&out).unwrap();
        let data = tempfile::tempdir().unwrap();
        let app = App::open(data.path(), Arc::new(MemorySecrets::default())).unwrap();
        tauri::Builder::default()
            .plugin(tauri_plugin_dialog::init())
            .manage(app)
            .invoke_handler(commands::handler())
            .setup(move |tauri| {
                let window = tauri.get_webview_window("main").unwrap();
                let handle = tauri.handle().clone();
                let walk = std::thread::spawn(move || walk(&window, &out, &url));
                std::thread::spawn(move || handle.exit(if walk.join().is_ok() { 0 } else { 1 }));
                Ok(())
            })
            .run(tauri::generate_context!())
            .unwrap();
    }

    fn walk(window: &WebviewWindow, out: &std::path::Path, url: &str) {
        wait(window, "document.querySelector('.shell') !== null");
        js(window, "window.__bad = []; addEventListener('securitypolicyviolation', e => __bad.push('csp ' + e.violatedDirective + ' ' + e.blockedURI)); addEventListener('error', e => __bad.push(String(e.message))); addEventListener('unhandledrejection', e => __bad.push(String(e.reason))); 1");
        wait(window, "document.body.innerText.includes('Start with what you have')");
        picture(window, out.join("1-dashboard.png"));

        open(window, "Web scan");
        wait(window, "document.querySelector('form input.mono') !== null");
        js(window, &format!(
            "(() => {{ const i = document.querySelector('form input.mono'); \
             Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(i, {}); \
             i.dispatchEvent(new Event('input', {{ bubbles: true }})); return 1; }})()",
            serde_json::to_string(url).unwrap()
        ));
        wait(window, "!document.querySelector('form button[type=submit]').disabled");
        js(window, "document.querySelector('form button[type=submit]').click(), 1");
        wait(window, "document.body.innerText.includes('TLS and certificate')");
        picture(window, out.join("2-scan.png"));

        for (n, page) in [(3, "Logs"), (4, "Workspace"), (5, "Diagnose"), (6, "Settings")] {
            open(window, page);
            std::thread::sleep(Duration::from_millis(400));
            picture(window, out.join(format!("{n}.png")));
        }
        let bad = js(window, "__bad");
        println!("page errors and CSP violations: {bad}");
        assert_eq!(bad, "[]");
    }

    fn open(window: &WebviewWindow, label: &str) {
        let label = serde_json::to_string(label).unwrap();
        let hit = js(window, &format!("(() => {{ const b = [...document.querySelectorAll('nav a, nav button')].find(b => b.innerText.includes({label})); b?.click(); return !!b; }})()"));
        assert_eq!(hit, "true", "no sidebar entry {label}: {}", js(window, "[...document.querySelectorAll('nav a, nav button')].map(b => b.innerText)"));
    }

    fn js(window: &WebviewWindow, code: &str) -> String {
        let start = Instant::now();
        loop {
            let (tx, rx) = mpsc::channel();
            window.eval_with_callback(code, move |value| { let _ = tx.send(value); }).unwrap();
            // WebKit drops the callback while the page is still loading.
            if let Ok(value) = rx.recv_timeout(Duration::from_secs(5)) { return value; }
            assert!(start.elapsed() < Duration::from_secs(20), "the page did not answer: {code}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn wait(window: &WebviewWindow, condition: &str) {
        let start = Instant::now();
        while js(window, condition) != "true" {
            assert!(start.elapsed() < Duration::from_secs(40), "never true: {condition}\n{}", js(window, "document.body.innerText"));
            std::thread::sleep(Duration::from_millis(150));
        }
        println!("{:>6.0?} {condition}", start.elapsed());
    }

    fn picture(window: &WebviewWindow, path: PathBuf) {
        let (tx, rx) = mpsc::channel();
        window.with_webview(move |webview| {
            // SAFETY: Tauri calls this on the main thread with a live WKWebView.
            let view: &WKWebView = unsafe { &*webview.inner().cast() };
            let done = block2::RcBlock::new(move |image: *mut NSImage, _: *mut NSError| {
                // SAFETY: WebKit passes a valid image or null.
                let tiff = unsafe { image.as_ref() }.and_then(|i| i.TIFFRepresentation());
                let png = tiff.and_then(|t| NSBitmapImageRep::imageRepWithData(&t)).and_then(|rep| {
                    // SAFETY: no properties are passed.
                    unsafe { rep.representationUsingType_properties(NSBitmapImageFileType::PNG, &NSDictionary::new()) }
                });
                let _ = tx.send(png.map(|p| p.to_vec()));
            });
            // SAFETY: the block outlives the call because WebKit copies it.
            unsafe { view.takeSnapshotWithConfiguration_completionHandler(None, &done) };
        }).unwrap();
        std::fs::write(path, rx.recv_timeout(Duration::from_secs(10)).unwrap().expect("no picture")).unwrap();
    }
}
