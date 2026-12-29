//! Export (spec 4.6): Markdown, JSON and a `.patch` file. PDF goes through the print dialog.

use std::fmt::Write;

use crate::error::{AppError, Result};
use crate::i18n::Message;
use crate::types::{AgentReport, ClaimCheck, Concern, Confidence, Diagnosis, EdgeOrigin, ExportFormat, ArchGraph, Language, PatchStatus, Severity};

pub fn render(d: &Diagnosis, format: ExportFormat, language: Language) -> Result<String> {
    match format {
        ExportFormat::Json => serde_json::to_string_pretty(d).map_err(|e| AppError::Storage(e.to_string().into())),
        ExportFormat::Patch => patch(d),
        ExportFormat::Markdown => Ok(Markdown { out: String::new(), language }.report(d)),
    }
}

fn patch(d: &Diagnosis) -> Result<String> {
    let diff: String = d.patches.iter().filter(|p| p.status == PatchStatus::Applies).map(|p| p.diff.as_str()).collect();
    if diff.is_empty() { return Err(AppError::Invalid(tr!("This report has no patch that applies"))); }
    Ok(diff)
}

fn severity(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "Critical",
        Severity::High => "High",
        Severity::Medium => "Medium",
        Severity::Low => "Low",
        Severity::Info => "Info",
    }
}

fn confidence(c: Confidence) -> Message {
    match c { Confidence::High => tr!("High confidence"), Confidence::Medium => tr!("Medium confidence"), Confidence::Low => tr!("Low confidence") }
}

fn status(s: PatchStatus) -> Message {
    match s {
        PatchStatus::Applies => tr!("Applies to the current file"),
        PatchStatus::BreaksFile => tr!("Would break the file"),
        PatchStatus::SearchNotFound => tr!("Original code not found"),
        PatchStatus::Ambiguous => tr!("Original code found more than once"),
        PatchStatus::TouchesRedacted => tr!("Touches a redacted value"),
        PatchStatus::FileMissing => tr!("No such file"),
        PatchStatus::Unreadable => tr!("File could not be read"),
        PatchStatus::OutsideWorkspace => tr!("Outside the workspace"),
    }
}

struct Markdown { out: String, language: Language }

impl Markdown {
    fn t(&self, message: Message) -> String { message.render(self.language) }
    fn heading(&mut self, level: usize, text: &str) { let _ = writeln!(self.out, "{} {text}\n", "#".repeat(level)); }
    fn paragraph(&mut self, text: &str) { let _ = writeln!(self.out, "{text}\n"); }
    fn item(&mut self, message: Message) { let text = self.t(message); let _ = writeln!(self.out, "- {text}"); }
    fn end_list(&mut self) { self.out.push('\n'); }
    fn section(&mut self, title: Message) { let title = self.t(title); self.heading(2, &title); }

    fn report(mut self, d: &Diagnosis) -> String {
        let title = self.t(match &d.output {
            AgentReport::Architecture(_) => tr!("Webspector report: system architecture"),
            AgentReport::BugTriage(_) => tr!("Webspector report: root causes"),
            AgentReport::Security(_) => tr!("Webspector report: security"),
            AgentReport::CodeReview(_) => tr!("Webspector report: code review"),
        });
        self.heading(1, &title);
        self.item(tr!("Date: {date}", date = d.created_at.format("%Y-%m-%d %H:%M UTC")));
        self.item(tr!("Model: {provider} / {model}", provider = format!("{:?}", d.provider), model = d.model));
        if let Some(model) = &d.answered_by { self.item(tr!("Answered by {model}, because the chosen model declined", model)); }
        if !d.checks.is_empty() {
            let passed = d.checks.iter().filter(|c| c.problems.is_empty()).count();
            self.item(tr!("Claims whose evidence the app found: {passed} of {total}", passed, total = d.checks.len()));
        }
        self.end_list();

        let (AgentReport::Architecture(crate::types::ArchitectureReport { summary, .. })
            | AgentReport::BugTriage(crate::types::BugReport { summary, .. })
            | AgentReport::Security(crate::types::SecurityReport { summary, .. })
            | AgentReport::CodeReview(crate::types::CodeReviewReport { summary, .. })) = &d.output;
        self.section(tr!("Summary"));
        self.paragraph(summary);

        // In the order the claims are written below.
        let mut checks = d.checks.iter();
        match &d.output {
            AgentReport::Architecture(r) => {
                if let Some(graph) = &d.graph { self.diagram(graph); }
                self.concerns(tr!("Bottlenecks"), &r.bottlenecks, &mut checks);
                self.concerns(tr!("Single points of failure"), &r.single_points_of_failure, &mut checks);
            }
            AgentReport::BugTriage(r) => {
                self.section(tr!("Root causes"));
                for c in &r.root_causes {
                    let confidence = self.t(confidence(c.confidence));
                    self.heading(3, &format!("{} ({confidence})", c.title));
                    self.paragraph(&c.explanation);
                    for l in &c.locations { let _ = writeln!(self.out, "- `{}:{}` {}", l.file, l.line, l.why); }
                    for e in &c.evidence { self.item(tr!("Evidence: {text}", text = e)); }
                    if !c.suspect_commit.is_empty() { self.item(tr!("Suspect commit: {commit}", commit = format!("`{}`", c.suspect_commit))); }
                    self.unconfirmed(checks.next());
                    self.end_list();
                }
                if !r.verification.is_empty() {
                    self.section(tr!("How to confirm the fix"));
                    for v in &r.verification { let _ = writeln!(self.out, "- {v}"); }
                    self.end_list();
                }
            }
            AgentReport::Security(r) => {
                self.section(tr!("Issues"));
                if r.issues.is_empty() { self.nothing_found(); }
                for i in &r.issues {
                    self.heading(3, &format!("[{}] {}", severity(i.severity), i.title));
                    self.paragraph(&i.explanation);
                    for e in &i.evidence { self.item(tr!("Evidence: {text}", text = e)); }
                    self.item(tr!("Fix: {text}", text = i.remediation));
                    self.unconfirmed(checks.next());
                    self.end_list();
                }
            }
            AgentReport::CodeReview(r) => {
                self.section(tr!("Issues"));
                if r.issues.is_empty() { self.nothing_found(); }
                for i in &r.issues {
                    self.heading(3, &format!("[{}] {}", severity(i.severity), i.title));
                    self.paragraph(&i.explanation);
                    for l in &i.locations { let _ = writeln!(self.out, "- `{}:{}` {}", l.file, l.line, l.why); }
                    for e in &i.evidence { self.item(tr!("Evidence: {text}", text = e)); }
                    self.item(tr!("Recommendation: {text}", text = i.recommendation));
                    self.unconfirmed(checks.next());
                    self.end_list();
                }
            }
        }
        self.patches(d);
        self.out
    }

    fn nothing_found(&mut self) { let text = self.t(tr!("Nothing found in the evidence")); self.paragraph(&text); }

    fn unconfirmed(&mut self, check: Option<&ClaimCheck>) {
        for problem in check.into_iter().flat_map(|c| &c.problems) { self.item(tr!("Not confirmed: {problem}", problem = *problem)); }
    }

    fn concerns(&mut self, title: Message, list: &[Concern], checks: &mut std::slice::Iter<'_, ClaimCheck>) {
        self.section(title);
        if list.is_empty() { self.nothing_found(); }
        for c in list {
            self.heading(3, &format!("[{}] {}", severity(c.severity), c.title));
            self.paragraph(&c.explanation);
            if !c.components.is_empty() { self.item(tr!("Components: {list}", list = c.components.join(", "))); }
            for e in &c.evidence { self.item(tr!("Evidence: {text}", text = e)); }
            self.item(tr!("Recommendation: {text}", text = c.recommendation));
            self.unconfirmed(checks.next());
            self.end_list();
        }
    }

    fn diagram(&mut self, graph: &ArchGraph) {
        self.section(tr!("Diagram"));
        self.out.push_str("```mermaid\nflowchart LR\n");
        let index = |id: &str| graph.nodes.iter().position(|n| n.id == id);
        for (i, n) in graph.nodes.iter().enumerate() { let _ = writeln!(self.out, "  n{i}[\"{}\"]", n.label.replace(['"', '\n'], " ")); }
        for e in &graph.edges {
            if let (Some(a), Some(b)) = (index(&e.from), index(&e.to)) {
                let arrow = if e.origin == EdgeOrigin::Ai { "-.->" } else { "-->" };
                let _ = writeln!(self.out, "  n{a} {arrow} n{b}");
            }
        }
        self.out.push_str("```\n\n");
    }

    fn patches(&mut self, d: &Diagnosis) {
        if d.patches.is_empty() { return; }
        self.section(tr!("Suggested patches"));
        let warning = self.t(tr!("Webspector never applies a patch. Review each one before you use it"));
        self.paragraph(&warning);
        for p in &d.patches {
            let status = self.t(status(p.status));
            self.heading(3, &format!("`{}` ({status})", p.file));
            self.paragraph(&p.rationale);
            if !p.diff.is_empty() {
                // A fence longer than any in the diff, so Markdown files inside cannot close it.
                let fence = "`".repeat(p.diff.split(|c| c != '`').map(str::len).max().unwrap_or(0).max(2) + 1);
                let _ = writeln!(self.out, "{fence}diff\n{}{fence}\n", p.diff);
            }
        }
    }
}
