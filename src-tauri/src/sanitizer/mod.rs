//! Privacy gateway (spec 4.4). Runs on the user's machine before anything reaches a model.
//!
//! `Sanitized` has a private field and only this module builds one from runtime text. The LLM
//! client accepts nothing else, so skipping the gateway is a compile error rather than a code
//! review question.

mod rules;

use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::{LazyLock, OnceLock};

use hmac::{Hmac, KeyInit, Mac};
use regex::Regex;
use sha2::Sha256;

use crate::error::{AppError, Result};
use crate::types::{CustomRule, RedactionCount, RedactionKind};
use rules::{BUILTIN, Rule};

/// Text that went through the gateway.
#[derive(Debug, Clone, PartialEq)]
pub struct Sanitized(String);

impl Sanitized {
    /// For prompt text compiled into the app, which cannot hold user data.
    pub fn from_static(text: &'static str) -> Self { Self(text.to_owned()) }
    pub fn as_str(&self) -> &str { &self.0 }
}

/// Redaction totals across several `clean` calls.
#[derive(Debug, Clone, Default)]
pub struct Tally(BTreeMap<RedactionKind, u32>);

impl Tally {
    pub fn counts(&self) -> Vec<RedactionCount> {
        self.0.iter().map(|(&kind, &count)| RedactionCount { kind, count }).collect()
    }
    pub fn merge(&mut self, counts: &[RedactionCount]) {
        for c in counts { *self.0.entry(c.kind).or_default() += c.count; }
    }
}

pub struct Sanitizer { custom: Vec<Rule> }

static PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[REDACTED_[A-Z_]+:[0-9a-f]{4}\]").expect("static regex"));

pub fn contains_placeholder(text: &str) -> bool { PLACEHOLDER.is_match(text) }

impl Sanitizer {
    pub fn new(custom: &[CustomRule]) -> Result<Self> {
        let custom = custom
            .iter()
            .map(|r| {
                Regex::new(&r.pattern)
                    .map(|re| Rule::new(RedactionKind::Custom, re, |_| true))
                    .map_err(|e| AppError::Invalid(tr!("The rule \"{name}\" cannot be used: {error}", name = r.name, error = e)))
            })
            .collect::<Result<_>>()?;
        Ok(Self { custom })
    }

    /// Replaces every secret and PII match. Running it again on its own output changes nothing.
    pub fn clean(&self, text: &str, tally: &mut Tally) -> Sanitized {
        // Placeholders from an earlier pass are already safe, so no rule may touch them.
        let mut taken: Vec<Range<usize>> = PLACEHOLDER.find_iter(text).map(|m| m.range()).collect();
        let mut hits: Vec<(Range<usize>, RedactionKind)> = Vec::new();

        let by_rule = self.custom.iter().chain(BUILTIN.iter()).flat_map(|rule| rule.matches(text).map(|span| (span, rule.kind)));
        let by_manifest = rules::secret_manifest_values(text).into_iter().map(|span| (span, RedactionKind::Password));
        for (span, kind) in by_rule.chain(by_manifest) {
            let free = subtract(&span, &taken);
            if free.is_empty() { continue; }
            *tally.0.entry(kind).or_default() += 1;
            taken.extend(free.iter().cloned());
            hits.extend(free.into_iter().map(|r| (r, kind)));
        }

        hits.sort_by_key(|(r, _)| r.start);
        let mut out = String::with_capacity(text.len());
        let mut at = 0;
        for (range, kind) in hits {
            out.push_str(&text[at..range.start]);
            out.push_str(&placeholder(kind, &text[range.clone()]));
            at = range.end;
        }
        out.push_str(&text[at..]);
        Sanitized(out)
    }

    /// Cleans every string inside a value. Object keys stay as they are.
    pub fn clean_json(&self, value: &mut serde_json::Value, tally: &mut Tally) {
        match value {
            serde_json::Value::String(s) => self.clean_string(s, tally),
            serde_json::Value::Array(items) => items.iter_mut().for_each(|v| self.clean_json(v, tally)),
            serde_json::Value::Object(map) => map.values_mut().for_each(|v| self.clean_json(v, tally)),
            _ => {}
        }
    }

    pub fn clean_string(&self, text: &mut String, tally: &mut Tally) {
        *text = self.clean(text, tally).0;
    }
}

/// The parts of `span` no higher-priority rule claimed. A partial overlap still gets its
/// uncovered part redacted, so two rules meeting in one secret never leak the gap.
fn subtract(span: &Range<usize>, taken: &[Range<usize>]) -> Vec<Range<usize>> {
    let mut free = vec![span.clone()];
    for t in taken {
        free = free
            .into_iter()
            .flat_map(|f| {
                if t.end <= f.start || t.start >= f.end { return vec![f]; }
                let mut parts = Vec::new();
                if f.start < t.start { parts.push(f.start..t.start); }
                if t.end < f.end { parts.push(t.end..f.end); }
                parts
            })
            .collect();
    }
    free
}

/// The tag lets the model see that two redactions were the same value. It is keyed with a random
/// per-run secret, so a short value such as a phone number cannot be recovered by guessing.
fn placeholder(kind: RedactionKind, value: &str) -> String {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    let key = KEY.get_or_init(|| {
        let mut k = [0u8; 32];
        getrandom::fill(&mut k).expect("the OS random source is available");
        k
    });
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(value.as_bytes());
    let tag = mac.finalize().into_bytes();
    format!("[REDACTED_{}:{:02x}{:02x}]", rules::label(kind), tag[0], tag[1])
}

#[cfg(test)]
mod tests;
