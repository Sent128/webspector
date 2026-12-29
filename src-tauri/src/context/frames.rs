//! Matches paths from production, such as those in stack frames, to files in the workspace.

use std::collections::HashMap;
use std::path::Path;

use regex::Regex;

use crate::collectors::workspace;
use crate::types::StackFrame;

const MAX_WINDOWS: usize = 8;
/// Folders that hold compiled output, usually built from `src`.
const BUILD_DIRS: &[&str] = &["dist", "build", "out", "lib", ".next"];

#[derive(Debug, Clone, PartialEq)]
pub struct SourceWindow { pub file: String, pub start_line: u32, pub focus_line: Option<u32>, pub text: String }

/// Crash site first, one window per distinct place, frames with no local file skipped.
pub fn resolve(root: &Path, frames: &[StackFrame], context_lines: u32) -> Vec<SourceWindow> {
    let Ok(root) = root.canonicalize() else { return Vec::new() };
    let files = workspace::files(&root);
    let mut sources = Sources::new(&root, &files);

    let mut windows: Vec<SourceWindow> = Vec::new();
    for frame in frames.iter().rev().filter(|f| f.in_app) {
        if windows.len() == MAX_WINDOWS { break; }
        let Some((file, line)) = sources.locate(frame) else { continue };
        let text = sources.text(file);
        let start = line.saturating_sub(context_lines).max(1);
        let is_shown = |w: &SourceWindow| w.file == file && (w.start_line..w.start_line + w.text.split('\n').count() as u32).contains(&line);
        if windows.iter().any(is_shown) { continue; }
        let shown: Vec<&str> = text.lines().skip(start as usize - 1).take((line - start + context_lines) as usize + 1).collect();
        windows.push(SourceWindow { file: file.to_owned(), start_line: start, focus_line: Some(line), text: shown.join("\n") });
    }
    windows
}

/// Rewrites each path that is not in the workspace, such as `/app/src/orders.js` from a container,
/// to the one file it can only mean. Paths that fit no file or several stay as they are, and so do
/// paths of compiled files, because their line numbers mean nothing in the source.
pub fn localize<'p>(root: &Path, paths: impl Iterator<Item = &'p mut String>) {
    let Ok(root) = root.canonicalize() else { return };
    let mut foreign = paths.filter(|p| Path::new(p.as_str()).is_absolute() || !root.join(p.as_str()).exists()).peekable();
    if foreign.peek().is_none() { return; }
    let files = workspace::files(&root);
    let mut sources = Sources::new(&root, &files);
    for path in foreign {
        let from = plain(&path.replace('\\', "/"));
        if let Some(file) = sources.file(&from, None).filter(|f| extension(f) == extension(&from) && (in_build(f) || !in_build(&from))) { *path = file.to_owned(); }
    }
}

/// The workspace files by name, and the text of those already read.
struct Sources<'a> { root: &'a Path, by_stem: HashMap<&'a str, Vec<&'a str>>, texts: HashMap<&'a str, String> }

impl<'a> Sources<'a> {
    fn new(root: &'a Path, files: &'a [String]) -> Self {
        let mut by_stem: HashMap<&str, Vec<&str>> = HashMap::new();
        for file in files { by_stem.entry(stem(file)).or_default().push(file); }
        Sources { root, by_stem, texts: HashMap::new() }
    }

    fn text(&mut self, file: &'a str) -> &str {
        self.texts.entry(file).or_insert_with(|| workspace::read(self.root, file).unwrap_or_default())
    }

    /// The one file `path` can mean. `name` is a function it defines, used to settle a tie.
    fn file(&mut self, path: &str, name: Option<&str>) -> Option<&'a str> {
        let candidates = self.by_stem.get(stem(path))?.iter().copied().filter(|f| is_same_source(path, f));
        let best = candidates.clone().map(|f| shared_folders(path, f)).max()?;
        let mut files: Vec<&'a str> = candidates.filter(|f| shared_folders(path, f) == best).collect();
        if files.iter().any(|f| extension(f) == extension(path)) { files.retain(|f| extension(f) == extension(path)); }

        // Two unrelated `index.js` share a name and nothing else.
        let unsure = files.len() > 1 || (best == 0 && files[0].contains('/') && path.contains('/'));
        if unsure {
            files.retain(|f| name.is_some_and(|n| definition(self.text(f), n).is_some()));
            if files.len() != 1 { return None; }
        }
        Some(files[0])
    }

    /// The file and line `frame` ran, or `None` when no file or more than one fits.
    fn locate(&mut self, frame: &StackFrame) -> Option<(&'a str, u32)> {
        let path = source_path(frame);
        let name = frame.function.as_deref().and_then(bare_name);
        let file = self.file(&path, name)?;
        let text = self.text(file);
        let defined = name.and_then(|n| definition(text, n));
        let line = frame.line.filter(|l| *l >= 1 && *l as usize <= text.lines().count());
        let trusted = if !extension(&path).is_empty() && extension(file) != extension(&path) {
            // Compiled from another language, so the numbers have nothing in common.
            None
        } else if in_build(&path) && !in_build(file) {
            line.filter(|l| defined.is_none_or(|d| d <= *l))
        } else {
            line
        };
        Some((file, trusted.or(defined)?))
    }
}

/// The path a frame was compiled from, with `/` separators and without URL parts.
fn source_path(frame: &StackFrame) -> String {
    let file = frame.file.replace('\\', "/");
    let file = file.split_once("://").map_or(file.as_str(), |(_, rest)| rest);
    let file = file.split('?').next().unwrap_or(file);
    if !file.contains('/') {
        let is_type_name = file.matches('.').count() >= 2 && file.rsplit('.').next().is_some_and(|n| n.starts_with(char::is_uppercase));
        if is_type_name { return file.replace('.', "/"); }
        // Java prints `UserService.java` and keeps the folder in `com.acme.UserService.find`.
        if matches!(extension(file), "java" | "kt" | "scala" | "groovy") && let Some(function) = &frame.function {
            let parts: Vec<&str> = function.split('.').collect();
            let package = &parts[..parts.len().saturating_sub(2)];
            return package.iter().chain([&file]).copied().collect::<Vec<_>>().join("/");
        }
    }
    plain(file)
}

fn plain(path: &str) -> String { path.split('/').filter(|p| !matches!(*p, "" | "." | "..")).collect::<Vec<_>>().join("/") }

fn in_build(path: &str) -> bool { path.split('/').any(|d| BUILD_DIRS.contains(&d)) }
fn base(path: &str) -> &str { path.rsplit('/').next().unwrap_or(path) }
fn stem(path: &str) -> &str { base(path).rsplit_once('.').map_or(base(path), |(s, _)| s) }
fn extension(path: &str) -> &str { base(path).rsplit_once('.').map_or("", |(_, e)| e) }

fn is_same_source(path: &str, file: &str) -> bool {
    const JS: &[&str] = &["js", "mjs", "cjs", "jsx", "ts", "mts", "cts", "tsx", "vue", "svelte"];
    let (a, b) = (extension(path), extension(file));
    a == b || a.is_empty() || (JS.contains(&a) && JS.contains(&b))
}

/// How many folders above the file agree, counted from the file up.
fn shared_folders(path: &str, file: &str) -> usize {
    let same = |a: &str, b: &str| a == b || (b == "src" && BUILD_DIRS.contains(&a));
    path.rsplit('/').skip(1).zip(file.rsplit('/').skip(1)).take_while(|(a, b)| same(a, b)).count()
}

/// The plain name in `Object.total`, `block in show`, `main.(*Server).run.func1` or `lambda$find$0`.
fn bare_name(function: &str) -> Option<&str> {
    let function = function.strip_prefix("lambda$").and_then(|f| f.split('$').next()).unwrap_or(function);
    function.rsplit(|c: char| !(c.is_alphanumeric() || c == '_' || c == '<' || c == '{')).find(|part| {
        let closure = part.strip_prefix("func").is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()));
        let hash = part.len() == 17 && part.starts_with('h') && part[1..].bytes().all(|b| b.is_ascii_hexdigit());
        !part.is_empty() && !closure && !hash && !part.starts_with(['{', '<'])
    }).filter(|_| !function.ends_with('>'))
}

/// The first line that defines `name`, in any of the languages we read traces of.
fn definition(text: &str, name: &str) -> Option<u32> {
    if !text.contains(name) { return None; }
    let name = regex::escape(name);
    let pattern = format!(
        r"(?m)^(?:[^\n=;(]*\b(?:function\*?|def|fn|func|fun|class|const|let|var|async|static|public|private|protected|internal|override|void|get|set)\b(?:\s*\([^)\n]*\))?[^\n=;(]*\b{name}\b|\s*{name}\s*\([^)\n]*\)\s*\{{|\s+[\w<>\[\],.? ]+\s{name}\s*\([^;\n]*\{{|\s*{name}\s*[:=]\s*(?:async\b|function\b|\())"
    );
    let at = Regex::new(&pattern).ok()?.find(text)?;
    Some(text[..at.end()].matches('\n').count() as u32 + 1)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    fn workspace(files: &[(&str, &str)]) -> TempDir {
        let dir = tempfile::Builder::new().prefix("demo").tempdir().unwrap();
        for (path, text) in files {
            let path = dir.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        dir
    }

    fn frame(file: &str, line: u32, function: &str) -> StackFrame {
        StackFrame { file: file.into(), line: Some(line), function: Some(function.into()).filter(|f: &String| !f.is_empty()), in_app: true }
    }

    fn places(dir: &TempDir, frames: &[StackFrame]) -> Vec<(String, Option<u32>)> {
        resolve(dir.path(), frames, 0).into_iter().map(|w| (w.file, w.focus_line)).collect()
    }

    fn place(dir: &TempDir, f: StackFrame) -> Option<(String, u32)> {
        places(dir, &[f]).pop().map(|(file, line)| (file, line.unwrap()))
    }

    #[test]
    fn paths_from_a_container_become_workspace_paths_only_when_certain() {
        let dir = workspace(&[("src/orders.js", ""), ("services/api/src/pay.js", ""), ("a/index.js", ""), ("b/index.js", ""), ("src/total.ts", ""), ("src/built.js", "")]);
        let local = |path: &str| {
            let mut path = path.to_owned();
            localize(dir.path(), std::iter::once(&mut path));
            path
        };
        for (path, expected) in [
            ("/app/src/orders.js", "src/orders.js"),
            ("app/src/orders.js", "src/orders.js"),
            ("C:\\app\\src\\orders.js", "src/orders.js"),
            ("/srv/src/pay.js", "services/api/src/pay.js"),
            ("orders.js", "src/orders.js"),
        ] { assert_eq!(local(path), expected, "{path}"); }
        for path in ["src/orders.js", "/app/index.js", "/etc/hosts", "src/gone.js", "/app/dist/total.js", "/app/dist/built.js", ""] { assert_eq!(local(path), path); }
    }

    #[test]
    fn shop_crash_leads_to_the_bug() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/shop");
        let logs = crate::collectors::logs::parse("shop.log", include_str!("../../tests/fixtures/shop.log")).unwrap();
        let crash = logs.events.iter().find(|e| !e.frames.is_empty()).unwrap();
        let windows = resolve(&root, &crash.frames, 3);
        let summary: Vec<_> = windows.iter().map(|w| (w.file.as_str(), w.start_line, w.focus_line)).collect();
        assert_eq!(summary, [("src/orders.js", 11, Some(14)), ("src/orders.js", 19, Some(22)), ("src/orders.js", 27, Some(30)), ("src/cache.js", 12, Some(15)), ("src/server.js", 16, Some(19))]);
        let source = fs::read_to_string(root.join("src/orders.js")).unwrap();
        assert!(windows[0].text.contains("  const { name, email } = order.customer;\n"));
        assert!(windows.iter().take(3).all(|w| source.contains(&w.text)));
        assert_eq!(windows[0].text.split('\n').count(), 7);
        // Wider windows overlap, so the caller three lines down is already visible.
        assert_eq!(resolve(&root, &crash.frames, 20).iter().filter(|w| w.file == "src/orders.js").count(), 1);
    }

    #[test]
    fn production_paths_map_to_source() {
        let dir = workspace(&[
            ("src/users.js", "a\nfunction load(id) {\n  x\n}\n"),
            ("src/a.ts", "import x\nexport const run = async () => {\n  y\n};\n"),
            ("src/main/java/com/acme/UserService.java", "package com.acme;\nclass UserService {\n  User find(int id) {\n  }\n}\n"),
            ("src/main/java/com/other/UserService.java", "package com.other;\nclass UserService {\n}\n"),
            ("orders/views.py", "import x\n\ndef show():\n    pass\n"),
        ]);
        let expect = |file: &str, line: u32, function: &str, found: (&str, u32)| {
            assert_eq!(place(&dir, frame(file, line, function)), Some((found.0.to_owned(), found.1)), "{file}");
        };
        expect("/app/src/users.js", 3, "load", ("src/users.js", 3));
        expect("/app/dist/src/users.js", 3, "Object.load", ("src/users.js", 3));
        expect("C:\\app\\src\\users.js", 1, "", ("src/users.js", 1));
        expect("webpack:///./src/a.ts?b1c2", 3, "run", ("src/a.ts", 3));
        expect("webpack-internal:///(rsc)/./src/a.ts", 3, "", ("src/a.ts", 3));
        // The line belongs to the compiled file, the name to both.
        expect("/app/dist/a.js", 1, "run", ("src/a.ts", 2));
        expect("UserService.java", 3, "com.acme.UserService.find", ("src/main/java/com/acme/UserService.java", 3));
        expect("com.acme.UserService", 4, "find", ("src/main/java/com/acme/UserService.java", 4));
        expect("UserService.java", 900, "com.acme.UserService.find", ("src/main/java/com/acme/UserService.java", 3));
        expect("/usr/src/app/orders/views.py", 4, "show", ("orders/views.py", 4));
        // The file is shorter now than when it was deployed.
        expect("/app/src/users.js", 900, "load", ("src/users.js", 2));
        assert_eq!(place(&dir, frame("/app/src/missing.js", 1, "load")), None);
        assert_eq!(place(&dir, frame("/app/dist/a.js", 1, "")), None);
    }

    #[test]
    fn ambiguous_names_need_the_function() {
        let dir = workspace(&[
            ("packages/cart/index.js", "function total() {}\n"),
            ("packages/user/index.js", "total();\nfunction load() {}\nconst both = 1;\n"),
            ("packages/item/index.js", "const both = 2;\n"),
        ]);
        assert_eq!(place(&dir, frame("/srv/index.js", 1, "total")), Some(("packages/cart/index.js".into(), 1)));
        assert_eq!(place(&dir, frame("/srv/user/index.js", 1, "nothing")), Some(("packages/user/index.js".into(), 1)));
        for function in ["both", "nothing", ""] { assert_eq!(place(&dir, frame("/srv/index.js", 1, function)), None, "{function}"); }

        let single = workspace(&[("docs/index.js", "function render() {}\n")]);
        assert_eq!(place(&single, frame("/app/api/index.js", 1, "handler")), None);
        assert_eq!(place(&single, frame("/app/api/index.js", 1, "render")), Some(("docs/index.js".into(), 1)));
    }

    #[test]
    fn library_frames_are_left_out_and_windows_are_limited() {
        let body = "x\n".repeat(200);
        let dir = workspace(&[("src/a.js", &body)]);
        let mut frames: Vec<StackFrame> = (1..=20).map(|i| frame("/app/src/a.js", i * 10, "")).collect();
        frames.push(StackFrame { in_app: false, ..frame("/app/src/a.js", 1, "") });
        let found = places(&dir, &frames);
        assert_eq!(found.len(), MAX_WINDOWS);
        assert_eq!(found[0], ("src/a.js".into(), Some(200)));
        assert!(resolve(Path::new("/does/not/exist"), &frames, 3).is_empty());
        // The first window is cut short by the start of the file, so line 9 is not in it.
        let near_top = [frame("/app/src/a.js", 9, ""), frame("/app/src/a.js", 2, "")];
        let shown: Vec<_> = resolve(dir.path(), &near_top, 5).iter().map(|w| (w.start_line, w.focus_line)).collect();
        assert_eq!(shown, [(1, Some(2)), (4, Some(9))]);
    }

    #[test]
    fn function_names_of_each_runtime() {
        for (function, name) in [
            ("Object.total", Some("total")), ("block in show", Some("show")), ("main.(*Server).run.func1", Some("run")),
            ("lambda$find$0", Some("find")), ("App\\Order->total", Some("total")), ("new Gateway", Some("Gateway")),
            ("shop::orders::total::h0123456789abcdef", Some("total")), ("shop::run::{{closure}}", Some("run")), ("Order#total", Some("total")),
            ("Object.<anonymous>", None), ("<module>", None),
        ] {
            assert_eq!(bare_name(function), name, "{function}");
        }
    }
}
