//! Export (spec 4.6): Markdown, JSON and a `.patch` file. PDF goes through the print dialog.

use std::fmt::Write;

use crate::error::{AppError, Result};
use crate::types::{AgentReport, Concern, Diagnosis, ExportFormat, PatchStatus, Severity};

pub fn render(d: &Diagnosis, format: ExportFormat) -> Result<String> {
    match format {
        ExportFormat::Json => serde_json::to_string_pretty(d).map_err(|e| AppError::Storage(e.to_string())),
        ExportFormat::Patch => patch(d),
        ExportFormat::Markdown => Ok(markdown(d)),
    }
}

fn patch(d: &Diagnosis) -> Result<String> {
    let diff: String = d.patches.iter().filter(|p| p.status == PatchStatus::Applies).map(|p| p.diff.as_str()).collect();
    if diff.is_empty() { return Err(AppError::Invalid("รายงานนี้ไม่มี patch ที่ apply ได้".into())); }
    Ok(diff)
}

pub fn severity_label(s: Severity) -> &'static str {
    match s { Severity::Critical => "Critical", Severity::High => "High", Severity::Medium => "Medium", Severity::Low => "Low", Severity::Info => "Info" }
}

fn status_label(s: PatchStatus) -> &'static str {
    match s {
        PatchStatus::Applies => "apply ได้กับไฟล์ปัจจุบัน",
        PatchStatus::SearchNotFound => "ไม่พบข้อความเดิมในไฟล์",
        PatchStatus::Ambiguous => "ข้อความเดิมมีหลายจุดในไฟล์",
        PatchStatus::TouchesRedacted => "มีข้อมูลลับที่ถูกปิดไว้ ต้องแก้เอง",
        PatchStatus::FileMissing => "ไม่พบไฟล์นี้",
        PatchStatus::Unreadable => "อ่านไฟล์นี้เป็นข้อความ UTF-8 ไม่ได้ หรือใหญ่เกิน 1 MB",
        PatchStatus::OutsideWorkspace => "ไฟล์อยู่นอก workspace",
    }
}

fn concerns(out: &mut String, title: &str, list: &[Concern]) {
    let _ = writeln!(out, "## {title}\n");
    if list.is_empty() { out.push_str("ไม่พบจากหลักฐานที่มี\n\n"); }
    for c in list {
        let _ = writeln!(out, "### [{}] {}\n\n{}\n", severity_label(c.severity), c.title, c.explanation);
        if !c.components.is_empty() { let _ = writeln!(out, "- ส่วนที่เกี่ยวข้อง: {}", c.components.join(", ")); }
        let _ = writeln!(out, "- ข้อเสนอแนะ: {}\n", c.recommendation);
    }
}

fn markdown(d: &Diagnosis) -> String {
    let title = match &d.output { AgentReport::Architecture(_) => "สถาปัตยกรรมระบบ", AgentReport::BugTriage(_) => "สาเหตุของบัค", AgentReport::Security(_) => "ความปลอดภัย" };
    let mut o = format!("# รายงาน Webspector: {title}\n\n- วันที่: {}\n- โมเดล: {:?} / {}\n\n", d.created_at.format("%Y-%m-%d %H:%M UTC"), d.provider, d.model);
    match &d.output {
        AgentReport::Architecture(r) => {
            let _ = writeln!(o, "## สรุป\n\n{}\n", r.summary);
            if let Some(g) = &d.graph {
                o.push_str("## แผนผัง\n\n```mermaid\nflowchart LR\n");
                let index = |id: &str| g.nodes.iter().position(|n| n.id == id);
                for (i, n) in g.nodes.iter().enumerate() { let _ = writeln!(o, "  n{i}[\"{}\"]", n.label.replace(['"', '\n'], " ")); }
                for e in &g.edges {
                    if let (Some(a), Some(b)) = (index(&e.from), index(&e.to)) {
                        let arrow = if e.origin == crate::types::EdgeOrigin::Ai { "-.->" } else { "-->" };
                        let _ = writeln!(o, "  n{a} {arrow} n{b}");
                    }
                }
                o.push_str("```\n\n");
            }
            concerns(&mut o, "คอขวด", &r.bottlenecks);
            concerns(&mut o, "Single point of failure", &r.single_points_of_failure);
        }
        AgentReport::BugTriage(r) => {
            let _ = writeln!(o, "## สรุป\n\n{}\n\n## สาเหตุ\n", r.summary);
            for c in &r.root_causes {
                let _ = writeln!(o, "### {} (ความมั่นใจ: {:?})\n\n{}\n", c.title, c.confidence, c.explanation);
                for l in &c.locations { let _ = writeln!(o, "- `{}:{}` {}", l.file, l.line, l.why); }
                for e in &c.evidence { let _ = writeln!(o, "- หลักฐาน: {e}"); }
                if !c.suspect_commit.is_empty() { let _ = writeln!(o, "- commit ที่น่าสงสัย: `{}`", c.suspect_commit); }
                o.push('\n');
            }
            if !r.verification.is_empty() {
                o.push_str("## วิธียืนยันผลการแก้\n\n");
                for v in &r.verification { let _ = writeln!(o, "- {v}"); }
                o.push('\n');
            }
        }
        AgentReport::Security(r) => {
            let _ = writeln!(o, "## สรุป\n\n{}\n\n## ประเด็น\n", r.summary);
            for i in &r.issues {
                let _ = writeln!(o, "### [{}] {}\n\n{}\n\n- หลักฐาน: {}\n- วิธีแก้: {}\n", severity_label(i.severity), i.title, i.explanation, i.evidence, i.remediation);
            }
        }
    }
    if !d.patches.is_empty() {
        o.push_str("## Patch ที่แนะนำ\n\nWebspector ไม่ apply ให้เอง ต้องตรวจทานก่อนใช้\n\n");
        for p in &d.patches {
            let _ = writeln!(o, "### `{}` ({})\n\n{}\n", p.file, status_label(p.status), p.rationale);
            if !p.diff.is_empty() {
                // A fence longer than any in the diff, so Markdown files inside cannot close it.
                let fence = "`".repeat(p.diff.split(|c| c != '`').map(str::len).max().unwrap_or(0).max(2) + 1);
                let _ = writeln!(o, "{fence}diff\n{}{fence}\n", p.diff);
            }
        }
    }
    o
}
