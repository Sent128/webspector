//! QA tester: drives a real browser like a person checking a site, and reports the defects a
//! tester would notice. The smoke pass here is non-destructive. It only follows links and reads
//! what the browser rendered, never submits a form or logs in. It needs a Chromium-based browser
//! (Chrome, Edge, Brave, Chromium) installed; nothing is bundled.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use headless_chrome::protocol::cdp::types::Event;
use headless_chrome::protocol::cdp::{Network, Runtime};
use headless_chrome::{Browser, LaunchOptions};
use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::error::{AppError, Result};
use crate::net::parse_url;
use crate::types::{Finding, FindingCategory, QaLogin, QaPage, QaReport, Severity};

const MAX_PAGES: usize = 20;
const PER_PAGE_TIMEOUT: Duration = Duration::from_secs(20);
/// Time for late scripts to run and throw after the page settles.
const SETTLE: Duration = Duration::from_millis(400);
const SLOW_MS: f64 = 4000.0;
const BLANK_TEXT: usize = 8;
const MAX_EVIDENCE: usize = 6;

/// The browser the QA tester will drive, or `None` when no Chromium-based browser is installed.
pub fn find_browser() -> Option<PathBuf> {
    if let Some(path) = std::env::var("CHROME_PATH").ok().filter(|p| !p.is_empty()) {
        return Some(path.into());
    }
    headless_chrome::browser::default_executable().ok()
}

/// Launches the headless browser.
fn launch(browser: &Path) -> Result<Browser> {
    let options = LaunchOptions::default_builder()
        .path(Some(browser.to_owned()))
        .headless(true)
        .idle_browser_timeout(Duration::from_secs(120))
        .build()
        .map_err(|e| AppError::Invalid(tr!("Could not configure the browser: {error}", error = e.to_string())))?;
    Browser::new(options).map_err(|e| AppError::Invalid(tr!("Could not start the browser: {error}. Install Chrome, Edge or another Chromium browser", error = e.to_string())))
}

/// Logs in with a form and returns the session as a `Cookie` header value, for the scanners that
/// use plain HTTP. Blocking.
pub fn login_cookies(browser: &Path, creds: &QaLogin) -> Result<String> {
    if creds.login_url.trim().is_empty() {
        return Err(AppError::Invalid(tr!("The login page URL is needed to sign in for a scan")));
    }
    let chrome = launch(browser)?;
    let at = parse_url(&creds.login_url)?;
    let tab = chrome.new_tab().map_err(net_error)?;
    tab.set_default_timeout(PER_PAGE_TIMEOUT);
    tab.navigate_to(at.as_str()).and_then(|t| t.wait_until_navigated()).map_err(net_error)?;
    std::thread::sleep(SETTLE);
    if !fill_login_form(&tab, creds) {
        return Err(AppError::Invalid(tr!("No login form was found on that page")));
    }
    std::thread::sleep(Duration::from_millis(1800));
    let cookies = tab.get_cookies().map_err(net_error)?;
    Ok(cookies.iter().filter(|c| !c.value.is_empty()).map(|c| format!("{}={}", c.name, c.value)).collect::<Vec<_>>().join("; "))
}

/// Runs the smoke pass, after an optional login. Blocking: the caller runs it off the async threads.
pub fn test(url: &str, browser: &Path, max_pages: usize, login: Option<&QaLogin>) -> Result<QaReport> {
    let start = parse_url(url)?;
    let chrome = launch(browser)?;

    let mut queue = VecDeque::from([without_fragment(start.clone())]);
    let mut seen: HashSet<String> = HashSet::from([queue[0].as_str().to_owned()]);
    let mut pages = Vec::new();
    let mut findings: Vec<Finding> = Vec::new();
    let mut warnings = Vec::new();
    let max_pages = max_pages.clamp(1, MAX_PAGES);

    // Log in once, in the shared browser session, so the crawl reaches pages behind the login.
    if let Some(creds) = login {
        let where_to = if creds.login_url.trim().is_empty() { start.clone() } else { parse_url(&creds.login_url)? };
        match log_in(&chrome, creds, &where_to) {
            Ok(true) => {}
            Ok(false) => findings.push(Finding {
                rule: "qa.login.failed".into(),
                severity: Severity::High,
                category: FindingCategory::Availability,
                title: tr!("Could not log in with the test credentials"),
                detail: tr!("The tester filled the login form and submitted it, but the page still asked for a password, so the pages behind the login were not tested"),
                evidence: None,
                remediation: Some(tr!("Check the credentials and the login page, then run the test again")),
                location: Some(mask(&where_to)),
            }),
            Err(error) => warnings.push(tr!("The login step failed: {error}", error = error.to_string())),
        }
    }

    while let Some(current) = queue.pop_front() {
        if pages.len() >= max_pages {
            break;
        }
        match visit(&chrome, &current) {
            Ok(outcome) => {
                for link in &outcome.links {
                    if link.origin() == start.origin() && !is_state_changing(link) {
                        let next = without_fragment(link.clone());
                        if next.query().is_none() && seen.insert(next.as_str().to_owned()) {
                            queue.push_back(next);
                        }
                    }
                }
                findings.extend(outcome.findings);
                pages.push(outcome.page);
            }
            Err(error) => warnings.push(tr!("{url} could not be tested: {error}", url = mask(&current), error = error.to_string())),
        }
    }

    findings.sort_by(|a, b| (a.severity, &a.location, &a.rule).cmp(&(b.severity, &b.location, &b.rule)));
    Ok(QaReport {
        url: mask(&start),
        scanned_at: Utc::now(),
        browser: browser.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
        pages_tested: pages.len() as u32,
        interactive: login.is_some(),
        pages,
        findings,
        warnings,
    })
}

struct Outcome {
    page: QaPage,
    findings: Vec<Finding>,
    links: Vec<Url>,
}

/// Fills the login form and submits it in the shared session. Returns whether the page stopped
/// asking for a password, which is how a standard login shows it worked. It never submits any
/// other form.
fn log_in(chrome: &Browser, creds: &QaLogin, at: &Url) -> Result<bool> {
    let tab = chrome.new_tab().map_err(net_error)?;
    tab.set_default_timeout(PER_PAGE_TIMEOUT);
    tab.navigate_to(at.as_str()).and_then(|t| t.wait_until_navigated()).map_err(net_error)?;
    std::thread::sleep(SETTLE);

    if !fill_login_form(&tab, creds) {
        let _ = tab.close(true);
        return Ok(false);
    }
    // Let the login request and its redirect finish.
    std::thread::sleep(Duration::from_millis(1800));
    let still_asking = tab.evaluate("document.querySelector('input[type=password]') !== null", false)
        .ok()
        .and_then(|r| r.value)
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let _ = tab.close(true);
    Ok(!still_asking)
}

/// Fills the one password field and the username field before it, then submits that form only.
/// Returns whether a login form was found. It submits no other form.
fn fill_login_form(tab: &headless_chrome::Tab, creds: &QaLogin) -> bool {
    let script = format!(
        r#"(() => {{
          const pass = document.querySelector('input[type=password]');
          if (!pass) return false;
          const form = pass.form;
          const fields = [...(form || document).querySelectorAll('input')];
          const user = fields.find(i => i !== pass && ['text','email','tel',''].includes(i.type) && i.offsetParent !== null);
          const set = (el, val) => {{
            Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(el, val);
            el.dispatchEvent(new Event('input', {{ bubbles: true }}));
            el.dispatchEvent(new Event('change', {{ bubbles: true }}));
          }};
          if (user) set(user, {username});
          set(pass, {password});
          if (form && form.requestSubmit) form.requestSubmit();
          else if (form) form.submit();
          return true;
        }})()"#,
        username = serde_json::to_string(&creds.username).unwrap_or_default(),
        password = serde_json::to_string(&creds.password).unwrap_or_default(),
    );
    tab.evaluate(&script, false).ok().and_then(|r| r.value).and_then(|v| v.as_bool()).unwrap_or(false)
}

/// Everything the browser reports while one page loads.
#[derive(Default)]
struct Collected {
    /// request id to its URL and resource type.
    requests: HashMap<String, (String, String)>,
    /// url, status, resource type.
    responses: Vec<(String, u32, String)>,
    /// url, resource type, error text.
    failures: Vec<(String, String, String)>,
    console: Vec<String>,
}

fn visit(chrome: &Browser, url: &Url) -> Result<Outcome> {
    let tab = chrome.new_tab().map_err(net_error)?;
    tab.set_default_timeout(PER_PAGE_TIMEOUT);
    let state = Arc::new(Mutex::new(Collected::default()));
    let sink = state.clone();
    tab.add_event_listener(Arc::new(move |event: &Event| record(event, &sink))).map_err(net_error)?;
    tab.call_method(Network::Enable {
        max_total_buffer_size: None,
        max_resource_buffer_size: None,
        max_post_data_size: None,
        report_direct_socket_traffic: None,
        enable_durable_messages: None,
    })
    .map_err(net_error)?;
    tab.call_method(Runtime::Enable(None)).map_err(net_error)?;

    let started = Instant::now();
    let navigation = tab.navigate_to(url.as_str()).and_then(|t| t.wait_until_navigated());
    if let Err(error) = navigation {
        let _ = tab.close(true);
        return Err(net_error(error));
    }
    std::thread::sleep(SETTLE);
    let load_ms = started.elapsed().as_secs_f64() * 1000.0;

    let final_url = tab.get_url();
    let probe: Probe = tab.evaluate(PROBE, false).ok()
        .and_then(|r| r.value)
        .and_then(|v| v.as_str().and_then(|s| serde_json::from_str(s).ok()))
        .unwrap_or_default();
    let _ = tab.close(true);

    let data = std::mem::take(&mut *state.lock().expect("lock"));
    let status = document_status(&data, &final_url);
    let broken = broken_resources(&data);
    let location = mask(&Url::parse(&final_url).unwrap_or_else(|_| url.clone()));

    let mut findings = Vec::new();
    let mut add = |rule: &str, severity, category, title, detail, evidence: Option<String>, remediation| {
        findings.push(Finding { rule: rule.into(), severity, category, title, detail, evidence, remediation: Some(remediation), location: Some(location.clone()) });
    };

    if status >= 400 {
        add("qa.page.error-status", Severity::High, FindingCategory::Availability,
            tr!("A page answered with an error"),
            tr!("Opening this page returned HTTP {status}, so a visitor who follows this link reaches an error", status),
            None, tr!("Fix the link that leads here, or the route that serves it"));
    }
    if status != 0 && status < 400 && probe.body_text_len < BLANK_TEXT {
        add("qa.page.blank", Severity::High, FindingCategory::Rendering,
            tr!("A page rendered almost nothing"),
            tr!("The page answered {status} but the browser showed no text, which usually means a script failed before it could draw the page", status),
            None, tr!("Check the console errors for this page and the scripts it needs"));
    }
    if !data.console.is_empty() {
        add("qa.console.error", Severity::High, FindingCategory::Console,
            tr!("JavaScript errors on the page"),
            tr!("The browser logged {count} script errors while opening this page, which can break features for every visitor", count = data.console.len()),
            Some(quote(data.console.iter().map(String::as_str))), tr!("Open the browser console on this page and fix the errors"));
    }
    if !broken.is_empty() {
        add("qa.resource.broken", Severity::Medium, FindingCategory::Availability,
            tr!("Resources failed to load"),
            tr!("{count} things the page needs (images, scripts or styles) did not load, so the page may look or behave wrong", count = broken.len()),
            Some(quote(broken.iter().map(String::as_str))), tr!("Fix or remove the broken references"));
    }
    if probe.images_no_alt > 0 {
        add("qa.a11y.image-alt", Severity::Low, FindingCategory::Accessibility,
            tr!("Images without alt text"),
            tr!("{count} images have no alt text, so a screen reader cannot describe them", count = probe.images_no_alt),
            None, tr!("Add an alt attribute, empty for decorative images"));
    }
    if probe.inputs_no_label > 0 {
        add("qa.a11y.input-label", Severity::Low, FindingCategory::Accessibility,
            tr!("Form fields without a label"),
            tr!("{count} form fields have no label, so it is unclear what to type and a screen reader cannot name them", count = probe.inputs_no_label),
            None, tr!("Give each field a label, or an aria-label"));
    }
    if probe.no_lang {
        add("qa.a11y.lang", Severity::Low, FindingCategory::Accessibility,
            tr!("The page does not say its language"),
            tr!("There is no lang on the html element, so assistive tools and translators may read it wrong"),
            None, tr!("Set lang on the html element, such as lang=\"en\""));
    }
    if probe.empty_title {
        add("qa.content.title", Severity::Low, FindingCategory::Rendering,
            tr!("The page has no title"),
            tr!("The title is empty, so the browser tab and search results have nothing to show"),
            None, tr!("Give the page a short, descriptive title"));
    }
    if load_ms > SLOW_MS {
        add("qa.performance.slow", Severity::Low, FindingCategory::Performance,
            tr!("The page was slow to load"),
            tr!("The browser took {seconds} seconds to finish this page", seconds = format!("{:.1}", load_ms / 1000.0)),
            None, tr!("Look at what the page loads, and consider a cache or a CDN"));
    }

    let links = probe.links.iter().filter_map(|href| Url::parse(href).ok()).collect();
    let page = QaPage {
        url: location,
        status: u16::try_from(status).unwrap_or(0),
        title: probe.title,
        load_ms,
        console_errors: data.console.len() as u32,
        broken_resources: broken.len() as u32,
    };
    Ok(Outcome { page, findings, links })
}

fn record(event: &Event, sink: &Mutex<Collected>) {
    let mut data = sink.lock().expect("lock");
    match event {
        Event::NetworkRequestWillBeSent(e) => {
            let kind = e.params.Type.as_ref().map(|t| format!("{t:?}")).unwrap_or_default();
            data.requests.insert(e.params.request_id.clone(), (e.params.request.url.clone(), kind));
        }
        Event::NetworkResponseReceived(e) => {
            data.responses.push((e.params.response.url.clone(), e.params.response.status, format!("{:?}", e.params.Type)));
        }
        Event::NetworkLoadingFailed(e) => {
            if e.params.canceled != Some(true) {
                let url = data.requests.get(&e.params.request_id).map(|(u, _)| u.clone()).unwrap_or_default();
                data.failures.push((url, format!("{:?}", e.params.Type), e.params.error_text.clone()));
            }
        }
        Event::RuntimeExceptionThrown(e) => {
            let d = &e.params.exception_details;
            let message = d.exception.as_ref().and_then(|x| x.description.clone()).unwrap_or_else(|| d.text.clone());
            data.console.push(first_line(&message));
        }
        Event::RuntimeConsoleAPICalled(e) if format!("{:?}", e.params.Type) == "Error" => {
            let text: Vec<String> = e.params.args.iter().filter_map(|a| a.value.as_ref().map(value_text).or_else(|| a.description.clone())).collect();
            if !text.is_empty() { data.console.push(first_line(&text.join(" "))); }
        }
        _ => {}
    }
}

/// The HTTP status of the main document, by the response whose URL is the page's final URL.
fn document_status(data: &Collected, final_url: &str) -> u32 {
    data.responses.iter().rev().find(|(url, _, kind)| kind == "Document" && url == final_url)
        .or_else(|| data.responses.iter().rev().find(|(_, _, kind)| kind == "Document"))
        .map_or(0, |(_, status, _)| *status)
}

/// URLs of subresources that failed or answered 400+, deduplicated, worst kept first.
fn broken_resources(data: &Collected) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut broken = Vec::new();
    let mut push = |url: &str, detail: String| {
        if !url.is_empty() && seen.insert(url.to_owned()) {
            broken.push(format!("{} ({detail})", mask_text(url)));
        }
    };
    for (url, kind, error) in &data.failures {
        if kind != "Document" { push(url, error.clone()); }
    }
    for (url, status, kind) in &data.responses {
        if kind != "Document" && *status >= 400 { push(url, format!("HTTP {status}")); }
    }
    broken
}

#[derive(Default, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Probe {
    title: String,
    body_text_len: usize,
    images_no_alt: u32,
    inputs_no_label: u32,
    no_lang: bool,
    empty_title: bool,
    links: Vec<String>,
}

/// Runs in the page and reports what a tester would look at. It only reads the DOM.
const PROBE: &str = r#"JSON.stringify({
  title: document.title || "",
  bodyTextLen: ((document.body && document.body.innerText) || "").trim().length,
  imagesNoAlt: document.querySelectorAll('img:not([alt])').length,
  inputsNoLabel: [...document.querySelectorAll('input:not([type=hidden]):not([type=submit]):not([type=button]):not([type=reset]), select, textarea')].filter(el => !(el.labels && el.labels.length) && !el.getAttribute('aria-label') && !el.getAttribute('aria-labelledby') && !el.closest('label')).length,
  noLang: !document.documentElement.getAttribute('lang'),
  emptyTitle: (document.title || "").trim() === "",
  links: [...document.querySelectorAll('a[href]')].map(a => a.href).slice(0, 200)
})"#;

fn value_text(value: &Value) -> String {
    value.as_str().map(ToOwned::to_owned).unwrap_or_else(|| value.to_string())
}

fn net_error(error: impl std::fmt::Display) -> AppError { AppError::Network(first_line(&error.to_string()).into()) }

fn first_line(text: &str) -> String { text.lines().next().unwrap_or_default().trim().chars().take(300).collect() }

/// Keeps at most a few items as one evidence string.
fn quote<'a>(items: impl Iterator<Item = &'a str>) -> String {
    let all: Vec<&str> = items.collect();
    let shown = all.len().min(MAX_EVIDENCE);
    let mut text = all[..shown].join("\n");
    if all.len() > shown { text += &format!("\n... and {} more", all.len() - shown); }
    text
}

fn without_fragment(mut url: Url) -> Url { url.set_fragment(None); url }

fn is_state_changing(url: &Url) -> bool {
    const WORDS: &[&str] = &["logout", "signout", "sign-out", "delete", "remove", "destroy", "unsubscribe", "revoke", "/admin"];
    let path = url.path().to_ascii_lowercase();
    WORDS.iter().any(|w| path.contains(w))
}

/// Masks the query values of a URL for storage.
fn mask(url: &Url) -> String { mask_text(url.as_str()) }

fn mask_text(text: &str) -> String {
    static QUERY_VALUE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"([?&][^=&\s"'<>]+=)[^&\s"'<>]+"#).expect("static regex"));
    QUERY_VALUE.replace_all(text, "${1}***").into_owned()
}

#[cfg(test)]
mod tests;
