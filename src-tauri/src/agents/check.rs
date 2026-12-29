//! One standard for every model: a claim counts only when the evidence it names exists. A quote must
//! be in the text that was sent, a code location in the workspace, a component in the graph.

use std::path::Path;

use crate::collectors::workspace;
use crate::i18n::Message;
use crate::types::{AgentReport, ArchGraph, ClaimCheck, CodeRef, Concern};

/// `sent` is the evidence exactly as the model saw it.
pub fn run(report: &AgentReport, sent: &str, root: Option<&Path>, graph: Option<&ArchGraph>) -> Vec<ClaimCheck> {
    let sent = Sent { text: sent, plain: plain(sent) };
    let claims: Vec<Vec<Message>> = match report {
        AgentReport::BugTriage(r) => r.root_causes.iter().map(|c| {
            let mut problems = sent.missing_quotes(&c.evidence);
            problems.extend(c.locations.iter().filter(|l| !sent.has_place(l, root))
                .map(|l| tr!("This place is neither in the workspace nor in the data that was sent: {place}", place = format!("{}:{}", l.file, l.line))));
            if let Some(commit) = c.suspect_commit.split_whitespace().next().filter(|c| !sent.has_commit(c)) {
                problems.push(tr!("This commit is not in the data that was sent: {commit}", commit));
            }
            problems
        }).collect(),
        AgentReport::Security(r) => r.issues.iter().map(|i| sent.missing_quotes(&i.evidence)).collect(),
        AgentReport::CodeReview(r) => r.issues.iter().map(|i| {
            let mut problems = sent.missing_quotes(&i.evidence);
            problems.extend(i.locations.iter().filter(|l| !sent.has_place(l, root))
                .map(|l| tr!("This place is neither in the workspace nor in the data that was sent: {place}", place = format!("{}:{}", l.file, l.line))));
            problems
        }).collect(),
        AgentReport::Architecture(r) => r.bottlenecks.iter().chain(&r.single_points_of_failure).map(|c| {
            let mut problems = sent.missing_quotes(&c.evidence);
            problems.extend(unknown_components(c, graph));
            problems
        }).collect(),
    };
    claims.into_iter().map(|problems| ClaimCheck { problems }).collect()
}

struct Sent<'a> { text: &'a str, plain: String }

impl Sent<'_> {
    fn missing_quotes(&self, quotes: &[String]) -> Vec<Message> {
        let lines: Vec<&str> = quotes.iter().flat_map(|q| q.split('\n')).flat_map(|l| l.split("...")).flat_map(|l| l.split('…'))
            .map(str::trim).filter(|l| l.chars().any(char::is_alphanumeric)).collect();
        if lines.is_empty() { return vec![tr!("It quotes no evidence")]; }
        lines.into_iter().filter(|l| !self.plain.contains(plain(l).trim_matches(|c: char| !c.is_alphanumeric())))
            .map(|l| tr!("This quote is not in the data that was sent: {quote}", quote = l)).collect()
    }

    fn has_place(&self, place: &CodeRef, root: Option<&Path>) -> bool {
        let name = format!("{}:{}", place.file, place.line);
        let in_text = self.text.match_indices(&name).any(|(at, _)| !self.text[at + name.len()..].starts_with(|c: char| c.is_ascii_digit()));
        in_text || root.and_then(|r| workspace::read(r, &place.file).ok()).is_some_and(|text| (1..=text.lines().count()).contains(&(place.line as usize)))
    }

    fn has_commit(&self, id: &str) -> bool { id.len() >= 7 && self.text.contains(&format!("commit {id}")) }
}

fn unknown_components(concern: &Concern, graph: Option<&ArchGraph>) -> Vec<Message> {
    if concern.components.is_empty() { return vec![tr!("It names no component of the system")]; }
    let known = |name: &str| graph.is_some_and(|g| g.node(name).is_some());
    concern.components.iter().filter(|c| !known(c)).map(|c| tr!("This component is not in the system diagram: {name}", name = c)).collect()
}

/// Leaves what carries meaning. Models re-wrap lines and change quote marks when they quote.
fn plain(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '`' | '\\' | '“' | '”' | '‘' | '’')).flat_map(char::to_lowercase).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{BugReport, Confidence, RootCause, SecurityIssue, SecurityReport, Severity};

    const SENT: &str = "commit 4f1c2d3e5a6b at 2026-01-01\n  render at /app/src/orders.js:142\n   12 | const total = order.items\n   13 |   .reduce(add);\nTypeError: Cannot read properties of null (reading 'name')\n";

    fn problems(evidence: &[&str], place: Option<(&str, u32)>, commit: &str, root: Option<&Path>) -> Vec<String> {
        let cause = RootCause {
            title: "t".into(), explanation: "e".into(), confidence: Confidence::High,
            evidence: evidence.iter().map(ToString::to_string).collect(),
            locations: place.into_iter().map(|(file, line)| CodeRef { file: file.into(), line, why: String::new() }).collect(),
            suspect_commit: commit.into(),
        };
        let report = AgentReport::BugTriage(BugReport { summary: String::new(), root_causes: vec![cause], edits: vec![], verification: vec![] });
        let [check] = &run(&report, SENT, root, None)[..] else { panic!("one claim, one check") };
        check.problems.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn a_quote_is_found_however_the_model_wraps_it() {
        for quote in [
            "TypeError: Cannot read properties of null (reading 'name')", "`Cannot read properties of null (reading \"name\")`.",
            "const total = order.items\n.reduce(add);", "const total = ... .reduce(add)", "  CONST total  =  order.items ",
        ] { assert_eq!(problems(&[quote], None, "", None), [""; 0], "{quote}"); }
    }

    #[test]
    fn an_invented_quote_or_none_at_all_is_a_problem() {
        assert_eq!(problems(&["const total = cart.items"], None, "", None).len(), 1);
        assert_eq!(problems(&["const total = order.items", "timeout after 30 s"], None, "", None).len(), 1, "each quote counts");
        for nothing in [&[][..], &[""], &["-"]] { assert_eq!(problems(nothing, None, "", None), ["It quotes no evidence"]); }
        let issue = |evidence: &str| SecurityIssue { severity: Severity::Low, title: String::new(), explanation: String::new(), evidence: vec![evidence.into()], remediation: String::new() };
        let report = AgentReport::Security(SecurityReport { summary: String::new(), issues: vec![issue("order.items"), issue("server: nginx")], edits: vec![] });
        assert_eq!(run(&report, SENT, None, None).iter().map(|c| c.problems.len()).collect::<Vec<_>>(), [0, 1]);
    }

    #[test]
    fn places_and_commits_must_exist() {
        let quote = &["order.items"];
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.js"), "one\ntwo\n").unwrap();
        let root = Some(dir.path());
        for (place, ok) in [(("/app/src/orders.js", 142), true), (("/app/src/orders.js", 14), false), (("a.js", 2), true), (("a.js", 3), false), (("a.js", 0), false), (("b.js", 1), false), (("../a.js", 1), false)] {
            assert_eq!(problems(quote, Some(place), "", root).is_empty(), ok, "{place:?}");
        }
        for (commit, ok) in [("4f1c2d3e5a6b", true), ("4f1c2d3", true), ("4f1c2d3 (adds receipts)", true), ("4f1", false), ("deadbeef00", false)] {
            assert_eq!(problems(quote, None, commit, None).is_empty(), ok, "{commit}");
        }
    }
}
