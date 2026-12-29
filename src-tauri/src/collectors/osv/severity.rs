//! Severity of an OSV advisory.

use serde_json::Value;

use crate::types::Severity;

/// `None` when the advisory has no rating that can be read.
pub fn of(advisory: &Value) -> Option<Severity> {
    let id = advisory["id"].as_str().unwrap_or_default();
    // The package itself is malware.
    if id.starts_with("MAL-") {
        return Some(Severity::Critical);
    }
    let affected = advisory["affected"].as_array().map(Vec::as_slice).unwrap_or_default();
    // RustSec also lists packages that are merely unmaintained.
    if affected.iter().any(|a| matches!(a["database_specific"]["informational"].as_str(), Some("unmaintained" | "notice"))) {
        return Some(Severity::Info);
    }
    match advisory["database_specific"]["severity"].as_str().map(str::to_ascii_uppercase).as_deref() {
        Some("CRITICAL") => return Some(Severity::Critical),
        Some("HIGH") => return Some(Severity::High),
        Some("MODERATE" | "MEDIUM") => return Some(Severity::Medium),
        Some("LOW") => return Some(Severity::Low),
        _ => {}
    }
    let ratings = advisory["severity"].as_array()?;
    let score = ratings.iter().filter_map(|r| cvss3(r["score"].as_str()?)).max_by(f64::total_cmp)?;
    Some(match score {
        9.0.. => Severity::Critical,
        7.0.. => Severity::High,
        4.0.. => Severity::Medium,
        0.1.. => Severity::Low,
        _ => Severity::Info,
    })
}

/// CVSS 3.x base score, from section 7.1 of the specification.
fn cvss3(vector: &str) -> Option<f64> {
    let metrics = vector.strip_prefix("CVSS:3.1/").or_else(|| vector.strip_prefix("CVSS:3.0/"))?;
    let metric = |name: &str| metrics.split('/').find_map(|m| m.strip_prefix(name)?.strip_prefix(':'));
    let changed = metric("S")? == "C";
    let impact_of = |name| match metric(name)? {
        "H" => Some(0.56),
        "L" => Some(0.22),
        "N" => Some(0.0),
        _ => None,
    };
    let vector = match metric("AV")? { "N" => 0.85, "A" => 0.62, "L" => 0.55, "P" => 0.2, _ => return None };
    let complexity = match metric("AC")? { "L" => 0.77, "H" => 0.44, _ => return None };
    let privileges = match (metric("PR")?, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let interaction = match metric("UI")? { "N" => 0.85, "R" => 0.62, _ => return None };

    let base = 1.0 - (1.0 - impact_of("C")?) * (1.0 - impact_of("I")?) * (1.0 - impact_of("A")?);
    let impact = if changed { 7.52 * (base - 0.029) - 3.25 * (base - 0.02_f64).powi(15) } else { 6.42 * base };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploitability = 8.22 * vector * complexity * privileges * interaction;
    let total = (impact + exploitability) * if changed { 1.08 } else { 1.0 };
    Some(round_up(total.min(10.0)))
}

/// Rounds up to one decimal, ignoring floating point noise, as CVSS 3.1 defines it.
fn round_up(value: f64) -> f64 {
    let scaled = (value * 100_000.0).round() as i64;
    let tenths = scaled.div_euclid(10_000) + i64::from(scaled % 10_000 != 0);
    tenths as f64 / 10.0
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn cvss_scores_match_published_ones() {
        for (vector, score) in [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0), // CVE-2021-44228, Log4Shell
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
            ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5), // CVE-2014-0160, Heartbleed
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1), // typical reflected XSS
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ] {
            assert_eq!(cvss3(vector), Some(score), "{vector}");
        }
        assert_eq!(cvss3("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"), None);
        assert_eq!(cvss3("CVSS:3.1/AV:N"), None);
    }

    #[test]
    fn the_reviewed_rating_wins_over_the_vector() {
        let critical = json!([{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }]);
        assert_eq!(of(&json!({ "id": "GHSA-1", "severity": critical })), Some(Severity::Critical));
        assert_eq!(
            of(&json!({ "id": "GHSA-1", "severity": critical, "database_specific": { "severity": "MODERATE" } })),
            Some(Severity::Medium)
        );
        assert_eq!(of(&json!({ "id": "MAL-2024-1" })), Some(Severity::Critical));
        assert_eq!(of(&json!({ "id": "PYSEC-1" })), None);
        let unmaintained = json!({ "id": "RUSTSEC-1", "affected": [{ "database_specific": { "informational": "unmaintained" } }] });
        assert_eq!(of(&unmaintained), Some(Severity::Info));
    }
}
