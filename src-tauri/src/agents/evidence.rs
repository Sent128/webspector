//! Turns collected data into prompt sections, most important first.

use std::fmt::Write;

use crate::collectors::iac::rules::affects_uptime;
use crate::context::frames::SourceWindow;
use crate::context::index::Chunk;
use crate::types::{AgentKind, CommitInfo, Dependency, ErrorGroup, Finding, LogBatch, StackFrame, WebScan, WorkspaceAnalysis};

pub struct Section { pub title: String, pub body: String }

#[derive(Default)]
pub struct Evidence {
    pub note: Option<String>,
    pub scan: Option<WebScan>,
    pub logs: Vec<LogBatch>,
    /// The groups to triage, already chosen.
    pub groups: Vec<ErrorGroup>,
    pub analysis: Option<WorkspaceAnalysis>,
    pub folders: String,
    pub vulnerabilities: Vec<Finding>,
    pub config_files: Vec<(String, String)>,
    /// Whole source files for a code review, most recently changed first.
    pub source_files: Vec<(String, String)>,
    pub windows: Vec<SourceWindow>,
    pub commits: Vec<(CommitInfo, String)>,
    pub related: Vec<Chunk>,
}

impl Evidence {
    pub fn sections(self, agent: AgentKind) -> Vec<Section> {
        let mut out = Vec::new();
        let mut add = |title: String, body: String| if !body.trim().is_empty() { out.push(Section { title, body }) };

        add("note from the engineer".into(), self.note.clone().unwrap_or_default());
        match agent {
            AgentKind::BugTriage => {
                add("production errors".into(), self.groups.iter().map(error_group).collect());
                add("metrics in the same period".into(), metrics(&self.logs));
                for w in &self.windows { add(format!("source {} from line {}", w.file, w.start_line), window(w)); }
                add("recent commits touching this code".into(), self.commits.iter().map(commit).collect());
                for c in &self.related { add(format!("related code {} from line {}", c.file, c.start_line), c.text.clone()); }
            }
            AgentKind::Architecture => {
                if let Some(a) = &self.analysis {
                    add("component graph".into(), serde_json::to_string(&a.graph).unwrap_or_default());
                    let uptime: Vec<Finding> = a.findings.iter().filter(|f| affects_uptime(&f.rule)).cloned().collect();
                    add("config findings".into(), findings(&uptime));
                }
                add("folder structure".into(), self.folders.clone());
                let calls: String = self.logs.iter().flat_map(|l| &l.dependencies)
                    .map(|d| format!("{} -> {} ({} calls)\n", d.from, d.to, d.calls)).collect();
                add("service calls seen in traces".into(), calls);
                add("metrics".into(), metrics(&self.logs));
                add("most frequent production errors".into(), self.groups.iter().map(headline).collect());
                for (path, text) in &self.config_files { add(format!("file {path}"), text.clone()); }
            }
            AgentKind::Security => {
                if let Some(s) = &self.scan { add("passive web scan".into(), scan(s)); }
                add("known vulnerabilities in dependencies".into(), findings(&self.vulnerabilities));
                if let Some(a) = &self.analysis { add("config findings".into(), findings(&a.findings)); }
                for (path, text) in &self.config_files { add(format!("file {path}"), text.clone()); }
                // Last, so a small budget drops it first.
                if let Some(a) = &self.analysis { add("dependency versions".into(), dependencies(&a.dependencies)); }
            }
            AgentKind::CodeReview => {
                add("folder structure".into(), self.folders.clone());
                add("recent commits".into(), self.commits.iter().map(commit).collect());
                for (path, text) in &self.source_files { add(format!("source file {path}"), text.clone()); }
            }
        }
        out
    }
}

fn headline(g: &ErrorGroup) -> String {
    let service = g.service.as_deref().map(|s| format!(" [{s}]")).unwrap_or_default();
    let slowest = g.max_duration_ms.map(|d| format!(", slowest {d:.0} ms")).unwrap_or_default();
    format!("{:?} x{}{service}{slowest}: {}\n", g.level, g.count, g.title)
}

fn frame(f: &StackFrame) -> String {
    let line = f.line.map(|l| format!(":{l}")).unwrap_or_default();
    let library = if f.in_app { "" } else { " (library)" };
    format!("  {} at {}{line}{library}\n", f.function.as_deref().unwrap_or("?"), f.file)
}

fn error_group(g: &ErrorGroup) -> String {
    let mut s = headline(g);
    if let (Some(a), Some(b)) = (g.first_seen, g.last_seen) { let _ = writeln!(s, "first seen {a}, last seen {b}"); }
    if !g.frames.is_empty() {
        s.push_str("stack, crash site first:\n");
        g.frames.iter().rev().take(20).for_each(|f| s.push_str(&frame(f)));
    }
    let sample: String = g.sample.chars().take(2_000).collect();
    let _ = writeln!(s, "sample:\n{sample}\n");
    s
}

fn window(w: &SourceWindow) -> String {
    let focus = w.focus_line.map(|l| format!("[the stack frame is line {l}]\n")).unwrap_or_default();
    format!("{focus}{}", w.text)
}

fn commit((c, diff): &(CommitInfo, String)) -> String {
    format!("commit {} at {}\n{}\n{diff}\n\n", c.id, c.timestamp, c.summary)
}

fn metrics(logs: &[LogBatch]) -> String {
    logs.iter().flat_map(|l| &l.metrics).map(|m| {
        let unit = m.unit.as_deref().map(|u| format!(" {u}")).unwrap_or_default();
        format!("{}: min {:.4}, avg {:.4}, max {:.4}{unit} at {}, last {:.4} at {}, {} samples\n", m.name, m.min, m.avg, m.max, m.peak_at, m.last, m.last_at, m.samples)
    }).collect()
}

fn dependencies(list: &[Dependency]) -> String {
    const SHOWN: usize = 300;
    let mut out = String::new();
    let mut manifest = "";
    for d in list.iter().take(SHOWN) {
        if d.manifest != manifest { let _ = writeln!(out, "{}:", d.manifest); manifest = &d.manifest; }
        let _ = writeln!(out, "  {} {}", d.name, d.version);
    }
    if list.len() > SHOWN { let _ = writeln!(out, "... {} more", list.len() - SHOWN); }
    out
}

fn findings(list: &[Finding]) -> String {
    list.iter().map(|f| {
        let at = f.location.as_deref().map(|l| format!(" ({l})")).unwrap_or_default();
        let proof = f.evidence.as_deref().map(|e| format!("\n  evidence: {e}")).unwrap_or_default();
        format!("[{:?}] {}{at}: {}{proof}\n", f.severity, f.rule, f.detail)
    }).collect()
}

fn scan(s: &WebScan) -> String {
    let mut out = format!("{} -> {} status {} {}\n", s.url, s.final_url, s.status, s.http_version);
    out.push_str(&findings(&s.findings));
    if let Some(t) = &s.tls { let _ = writeln!(out, "tls: {}", serde_json::to_string(t).unwrap_or_default()); }
    if s.status == 0 {
        out.push_str("No HTTP request was sent because the certificate is not trusted. Headers, cookies, CORS and timing are unknown.\n");
        return out;
    }
    let _ = writeln!(out, "headers:");
    for h in &s.headers { let _ = writeln!(out, "  {}: {}", h.name, h.value); }
    if !s.cookies.is_empty() { let _ = writeln!(out, "cookies: {}", serde_json::to_string(&s.cookies).unwrap_or_default()); }
    let _ = writeln!(out, "cors: {}", serde_json::to_string(&s.cors).unwrap_or_default());
    let _ = writeln!(out, "median TTFB {:.0} ms", s.timing.median_ttfb_ms);
    out
}
