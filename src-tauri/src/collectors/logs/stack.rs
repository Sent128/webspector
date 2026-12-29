//! Stack traces of eight runtimes, in one frame order: outermost call first, crash site last.

use crate::types::StackFrame;

/// What one line of a stack trace says.
enum Line<'a> {
    Frame(StackFrame),
    /// Go and Rust name the function on the line before its location.
    Function(&'a str),
    /// PHP prints the callee next to the call site, and the crash site on its own.
    PhpCall(StackFrame),
    PhpCrash(StackFrame),
    /// The trace of the original error follows.
    Cause,
    /// Java leaves out this many frames that the enclosing trace already printed.
    Elided(usize),
    Goroutine,
    /// Frames after this are not on the path to the crash.
    Unrelated,
    Other,
}

/// One trace, in the order the runtime printed it.
#[derive(Default)]
struct Section { frames: Vec<StackFrame>, elided: usize, php: bool }

/// Reads the first stack trace in `text` and follows nested causes to the original error.
pub fn parse_stack(text: &str) -> Vec<StackFrame> {
    let mut sections = vec![Section::default()];
    let mut function: Option<&str> = None;
    let mut goroutines = 0;
    let mut unrelated = false;
    let mut python = false;

    for raw in text.lines() {
        let named = function.take();
        let section = sections.last_mut().expect("starts with one section");
        match classify(raw) {
            Line::Cause => {
                python |= raw.contains(TRACEBACK);
                unrelated = false;
                sections.push(Section::default());
            }
            Line::Unrelated => unrelated = true,
            Line::Goroutine => {
                goroutines += 1;
                unrelated |= goroutines > 1;
            }
            _ if unrelated => {}
            Line::Function(name) => function = Some(name),
            Line::Frame(mut f) => {
                if f.function.is_none() && let Some(name) = named {
                    f = frame(&f.file, f.line, Some(name));
                }
                section.frames.push(f);
            }
            Line::PhpCall(f) => {
                section.php = true;
                section.frames.push(f);
            }
            // The fatal error repeats its location after the trace.
            Line::PhpCrash(f) => if section.frames.is_empty() {
                section.php = true;
                section.frames.push(f);
            },
            Line::Elided(n) => section.elided = n,
            Line::Other => {}
        }
    }

    sections.iter_mut().filter(|s| s.php).for_each(name_php_frames);
    let mut frames: Vec<StackFrame> = if python {
        // Python prints the original error first and each trace outermost call first.
        sections.into_iter().rev().flat_map(|s| s.frames).collect()
    } else {
        let mut crash_first = Vec::new();
        for s in sections.into_iter().filter(|s| !s.frames.is_empty()) {
            let shared = crash_first.split_off(crash_first.len().saturating_sub(s.elided));
            crash_first = s.frames;
            crash_first.extend(shared);
        }
        crash_first.reverse();
        crash_first
    };
    if frames.is_empty() {
        frames.extend(text.lines().find_map(rust_panic_site));
    }
    frames
}

/// Moves each callee name down to the frame it runs in.
fn name_php_frames(section: &mut Section) {
    let frames = &mut section.frames;
    for i in 0..frames.len() {
        let name = frames.get_mut(i + 1).and_then(|f| f.function.take());
        frames[i] = frame(&frames[i].file, frames[i].line, name.as_deref());
    }
    frames.retain(|f| !f.file.is_empty());
}

const TRACEBACK: &str = "Traceback (most recent call last)";

/// True for a line that belongs to a stack trace rather than to the next log record.
pub fn is_stack_line(line: &str) -> bool {
    const MARKERS: &[&str] = &[
        "During handling of", "The above exception", "stack backtrace:", "note: ", "Stack trace:", "[stacktrace]",
        "[signal ", "... ", "--- End of", "---> ", "exit status", "created by ",
    ];
    !matches!(classify(line), Line::Other) || MARKERS.iter().any(|m| line.trim_start().starts_with(m))
}

pub fn is_frame(line: &str) -> bool { matches!(classify(line), Line::Frame(_) | Line::PhpCall(_)) }

/// True for a line that names an exception, such as `TypeError: x is not a function`.
pub fn is_exception(line: &str) -> bool {
    const PREFIXES: &[&str] = &[
        TRACEBACK, "panic: ", "fatal error: ", "Unhandled exception", "Exception in thread ", "Uncaught ",
        "PHP Fatal error:", "Fatal error: ", "PHP Parse error:", "UnhandledPromiseRejection",
    ];
    if PREFIXES.iter().any(|p| line.starts_with(p)) || (line.starts_with("thread '") && line.contains(" panicked at ")) {
        return true;
    }
    if ruby_frame(line).is_some() { return line.ends_with("Error)") || line.ends_with("Exception)"); }
    let word = line.split(char::is_whitespace).next().unwrap_or_default();
    let name = word.trim_end_matches(':');
    let rest = line[word.len()..].trim_start();
    let named = ["Error", "Exception", "Failure", "Violation", "Timeout", "Interrupt"].iter().any(|s| name.ends_with(s));
    named
        && name.chars().all(|c| c.is_alphanumeric() || "._$\\:".contains(c))
        && (rest.is_empty() || word.ends_with(':') || rest.starts_with(['[', '(']))
}

/// True when the next line at the left margin still belongs to this record.
pub fn expects_more(line: &str) -> bool {
    line.contains(TRACEBACK)
        || line.starts_with("During handling of")
        || line.starts_with("The above exception")
        || (line.contains(" panicked at ") && line.ends_with(':'))
}

fn classify(raw: &str) -> Line<'_> {
    let line = raw.trim();
    let indented = raw.starts_with([' ', '\t']);
    if let Some(rest) = line.strip_prefix("at ") {
        return at_frame(rest).map_or(Line::Other, Line::Frame);
    }
    if let Some(f) = python_frame(line).or_else(|| ruby_frame(line)).or_else(|| firefox_frame(line)) {
        return Line::Frame(f);
    }
    if line.contains(TRACEBACK) || line.starts_with("Caused by:") || line.starts_with("[cause]:") { return Line::Cause; }
    if line.starts_with("Suppressed:") || (line.starts_with("Next ") && line.contains(".php:")) { return Line::Unrelated; }
    if line.starts_with("goroutine ") && line.ends_with(':') { return Line::Goroutine; }
    if let Some(rest) = line.strip_prefix("... ") {
        let (n, what) = rest.split_once(' ').unwrap_or((rest, ""));
        return match n.parse() {
            Ok(n) if what.starts_with("more") || what.starts_with("common frames") => Line::Elided(n),
            _ => Line::Other,
        };
    }
    if let Some(rest) = line.strip_prefix('#') { return php_call(rest).map_or(Line::Other, Line::PhpCall); }
    if let Some(f) = php_crash(line) { return Line::PhpCrash(f); }
    if indented && line.contains(".go:") {
        let place = line.split(" +0x").next().unwrap_or(line);
        return location(place).map_or(Line::Other, |(file, n)| Line::Frame(frame(file, Some(n), None)));
    }
    if let Some((n, name)) = line.split_once(": ") && n.parse::<u32>().is_ok() { return Line::Function(name); }
    if !indented && let Some(name) = go_function(line) { return Line::Function(name); }
    Line::Other
}

/// `main.(*Server).handle(0xc000010, ...)`, `created by main.run in goroutine 1`, `main.run`.
fn go_function(line: &str) -> Option<&str> {
    let name = line.strip_prefix("created by ").unwrap_or(line);
    let name = name.split(" in goroutine ").next()?;
    let name = if name.ends_with(')') { &name[..name.rfind('(')?] } else { name };
    (!name.contains(char::is_whitespace) && (name.contains('.') || name == "panic")).then_some(name)
}

/// The part after `at ` in JavaScript, Java, .NET and Rust traces.
fn at_frame(rest: &str) -> Option<StackFrame> {
    let rest = rest.strip_suffix(" {").unwrap_or(rest);
    if let Some((call, place)) = rest.split_once(") in ") && let Some((file, line)) = place.rsplit_once(":line ") {
        return Some(frame(file, line.trim().parse().ok(), call.split('(').next()));
    }
    if let Some((name, place)) = rest.split_once(" (").filter(|_| rest.ends_with(')')) {
        let place = &place[..place.len() - 1];
        let name = name.strip_prefix("async ").unwrap_or(name);
        let name = name.split(" [as ").next().unwrap_or(name);
        let (file, line) = if place.starts_with("eval at ") { ("<anonymous>", None) } else {
            location(place).map_or((place, None), |(f, n)| (f, Some(n)))
        };
        return Some(frame(file, line, Some(name)));
    }
    if let Some((name, args)) = rest.split_once('(') && let Some((inside, _)) = args.split_once(')') {
        // `java.base/java.util.List.get`, but not `Foo$$Lambda$14/0x0800.run`.
        let name = name.split_once('/').filter(|(module, _)| !module.contains('$')).map_or(name, |(_, n)| n.trim_start_matches('/'));
        return Some(match location(inside) {
            Some((file, line)) => frame(file, Some(line), Some(name)),
            None if inside.ends_with(".java") || inside.ends_with(".kt") => frame(inside, None, Some(name)),
            None => frame("<unknown>", None, Some(name)),
        });
    }
    let (file, line) = location(rest.strip_prefix("async ").unwrap_or(rest))?;
    Some(frame(file, Some(line), None))
}

fn python_frame(line: &str) -> Option<StackFrame> {
    let (file, rest) = line.strip_prefix("File \"")?.split_once("\", line ")?;
    let (n, name) = match rest.split_once(", in ") {
        Some((n, name)) => (n, Some(name)),
        None => (rest, None),
    };
    Some(frame(file, n.trim().parse().ok(), name))
}

/// ``app/models/order.rb:12:in `total'``, with `from` in front for the callers.
fn ruby_frame(line: &str) -> Option<StackFrame> {
    let line = line.strip_prefix("from ").unwrap_or(line);
    let (place, rest) = line.split_once(":in ")?;
    let name = rest.strip_prefix(['`', '\''])?.split('\'').next()?;
    let (file, n) = location(place)?;
    (!file.contains(' ')).then(|| frame(file, Some(n), Some(name)))
}

/// `total@https://shop.example/app.js:12:34`, as Firefox and Safari print it.
fn firefox_frame(line: &str) -> Option<StackFrame> {
    let (name, place) = line.split_once('@')?;
    if name.contains(' ') || !place.contains('/') || !place.ends_with(|c: char| c.is_ascii_digit()) { return None; }
    let (file, n) = location(place)?;
    file.contains("//").then(|| frame(file, Some(n), Some(name)))
}

/// `0 /var/www/src/Order.php(17): App\Order->total()`, without the leading `#`.
fn php_call(rest: &str) -> Option<StackFrame> {
    let (n, call) = rest.split_once(' ')?;
    n.parse::<u32>().ok()?;
    if call.starts_with("{main}") { return Some(frame("", None, Some("{main}"))); }
    let (place, callee) = call.split_once(": ")?;
    let callee = callee.split('(').next();
    if place == "[internal function]" { return Some(frame(place, None, callee)); }
    let (file, line) = place.strip_suffix(')')?.rsplit_once('(')?;
    Some(frame(file, line.parse().ok(), callee))
}

/// `in /app/Order.php:42`, `at /app/Order.php:42)` and `in /app/Order.php on line 42`.
fn php_crash(line: &str) -> Option<StackFrame> {
    let end = line.find(".php:").or_else(|| line.find(".php on line "))? + 4;
    let start = line[..end].rfind([' ', '(', '"']).map_or(0, |i| i + 1);
    let digits = line[end..].trim_start_matches(" on line ").trim_start_matches(':');
    let n: String = digits.chars().take_while(char::is_ascii_digit).collect();
    Some(frame(&line[start..end], Some(n.parse().ok()?), None))
}

/// `thread 'main' panicked at src/main.rs:5:10:`, or with the message in front of the location.
fn rust_panic_site(line: &str) -> Option<StackFrame> {
    let (_, rest) = line.split_once(" panicked at ")?;
    let place = rest.trim_end_matches(':').rsplit(", ").next()?;
    location(place).map(|(file, n)| frame(file, Some(n), None))
}

/// Splits `path:line` or `path:line:column`.
fn location(text: &str) -> Option<(&str, u32)> {
    let (head, last) = text.trim().rsplit_once(':')?;
    let last = last.parse().ok()?;
    match head.rsplit_once(':') {
        Some((path, line)) if !path.is_empty() && let Ok(line) = line.parse() => Some((path, line)),
        _ => (!head.is_empty()).then_some((head, last)),
    }
}

fn frame(file: &str, line: Option<u32>, function: Option<&str>) -> StackFrame {
    let file = file.strip_prefix("file://").unwrap_or(file);
    let function = function.map(str::trim).filter(|f| !f.is_empty() && *f != "<anonymous>");
    StackFrame { file: file.into(), line, function: function.map(Into::into), in_app: is_in_app(file, function) }
}

/// False for runtimes, standard libraries and installed packages.
fn is_in_app(file: &str, function: Option<&str>) -> bool {
    const DIRS: &[&str] = &[
        "/node_modules/", "/site-packages/", "/dist-packages/", "/vendor/", "/gems/", "/rustc/", "/.cargo/registry/",
        "/go/pkg/mod/", "/go/src/runtime/", "/library/std/", "/library/core/",
    ];
    const ROOTS: &[&str] = &[
        "node:", "/usr/lib/", "/usr/local/lib/", "/usr/local/go/", "/usr/lib64/", "/opt/homebrew/", "/nix/store/", "<", "[",
        "node_modules/", "vendor/",
    ];
    const PACKAGES: &[&str] = &[
        "java.", "javax.", "jakarta.", "jdk.", "sun.", "com.sun.", "org.springframework.", "org.apache.", "org.hibernate.",
        "org.eclipse.", "org.jboss.", "org.postgresql.", "com.mysql.", "com.zaxxer.", "com.fasterxml.", "com.google.common.",
        "io.netty.", "io.undertow.", "io.micronaut.", "io.quarkus.", "reactor.", "kotlin.", "kotlinx.", "scala.", "akka.",
        "okhttp3.", "feign.", "System.", "Microsoft.", "runtime.", "std::", "core::", "alloc::", "tokio::", "<core::",
        "<alloc::", "<std::", "__rust", "rust_begin_unwind",
    ];
    /// Go binaries built with `-trimpath` print these without a leading folder.
    const GO_STD: &[&str] = &["net", "runtime", "internal", "os", "io", "reflect", "sync", "encoding", "database", "crypto", "syscall", "testing", "context"];
    const GENERATED: &[&str] = &["$$Lambda", "$$EnhancerBy", "$$FastClass", "$$SpringCGLIB", "$Proxy"];

    let unix = file.replace('\\', "/");
    // .NET frames without symbols have no file, but the type name still tells whose code it is.
    let has_source = file != "<unknown>";
    let first = unix.split('/').next().unwrap_or_default();
    let library_file = has_source
        && (DIRS.iter().any(|d| unix.contains(d))
            || ROOTS.iter().any(|r| unix.starts_with(r))
            || unix.contains("/lib/python3")
            || unix.contains("/lib/ruby/")
            || unix == "native"
            || (unix.ends_with(".js") && first == "internal")
            || (unix.ends_with(".go") && GO_STD.contains(&first)));
    let library_code = function.is_some_and(|f| {
        f == "panic" || PACKAGES.iter().any(|p| f.starts_with(p)) || GENERATED.iter().any(|g| f.contains(g))
    });
    !library_file && !library_code && !file.is_empty()
}
