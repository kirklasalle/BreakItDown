//! Universal Differential Behavioral Verifiers (`L3`, pure Rust, zero-`unsafe`).
//!
//! Generalizes the `Study -> Build -> Check -> Refine` verification loop across four harnesses:
//! - [`cli_io`]: CLI & native I/O sandbox matrix (argv, stdin, env, exit codes, normalized output,
//!   bounded filesystem side effects).
//! - [`http_protocol`]: HTTP / JSON-RPC / protocol contract replay against live loopback targets,
//!   captured responses, HAR 1.2 recordings, or PCAP/PCAPNG captures.
//! - [`desktop_a11y`]: Cross-platform accessibility-tree structural equivalence, walkthrough step
//!   transitions, and multi-size frame/visual comparisons (with blank-frame rejection).
//! - [`format_codec`]: Differential corpus verification (`valid`, `boundary`, `hostile`) with
//!   optional round-trip (`decode -> encode -> decode`) fidelity checks.
//! - [`suite`]: Blueprint-driven acceptance suite uniting all four harnesses with honest grading.
//!
//! All external program execution goes strictly through `breakitdown_platform::process`.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unimplemented, clippy::todo, clippy::unreachable)]

pub mod cli_io;
pub mod desktop_a11y;
pub mod format_codec;
pub mod http_protocol;
pub mod suite;

use breakitdown_evidence::{canonical_json, sha256_hex};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::{Component, Path};

/// Persisted schema version of `differential-verification.json`.
pub const VERIFICATION_REPORT_VERSION: u32 = 1;
/// Persisted schema version of `verifier-suite.json`.
pub const VERIFIER_SUITE_VERSION: u32 = 1;
/// Maximum number of individual [`FieldDiff`] records retained per case.
pub const MAX_DIFFS_PER_CASE: usize = 32;
/// Maximum characters retained in expected/actual diff snippets.
pub const MAX_DIFF_TEXT_CHARS: usize = 512;

/// Target surface evaluated by a differential verifier harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VerifierSurface {
    CliIo,
    HttpProtocol,
    DesktopA11y,
    FormatCodec,
    BlueprintSuite,
}

impl VerifierSurface {
    pub fn as_str(self) -> &'static str {
        match self {
            VerifierSurface::CliIo => "cli_io",
            VerifierSurface::HttpProtocol => "http_protocol",
            VerifierSurface::DesktopA11y => "desktop_a11y",
            VerifierSurface::FormatCodec => "format_codec",
            VerifierSurface::BlueprintSuite => "blueprint_suite",
        }
    }

    pub fn matches_clause_surface(self, clause_surface: &str) -> bool {
        let norm = clause_surface.trim().to_ascii_lowercase();
        if norm == self.as_str() {
            return true;
        }
        match self {
            VerifierSurface::CliIo => matches!(norm.as_str(), "cli" | "io" | "stdin_stdout"),
            VerifierSurface::HttpProtocol => matches!(norm.as_str(), "http" | "rpc" | "jsonrpc" | "api" | "protocol"),
            VerifierSurface::DesktopA11y => matches!(norm.as_str(), "desktop" | "ui" | "a11y" | "accessibility"),
            VerifierSurface::FormatCodec => matches!(norm.as_str(), "format" | "codec" | "file" | "binary"),
            VerifierSurface::BlueprintSuite => false,
        }
    }
}

/// Honest aggregate verdict for a [`VerificationReport`].
///
/// Unverified or partial cases never promote to [`VerificationGrade::VerifiedPass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VerificationGrade {
    VerifiedPass,
    VerifiedFail,
    Partial,
    Unverified,
}

impl VerificationGrade {
    pub fn as_str(self) -> &'static str {
        match self {
            VerificationGrade::VerifiedPass => "verified_pass",
            VerificationGrade::VerifiedFail => "verified_fail",
            VerificationGrade::Partial => "partial",
            VerificationGrade::Unverified => "unverified",
        }
    }
}

/// Per-case verification outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CaseOutcome {
    Passed,
    Failed,
    Partial,
    Unverified,
}

/// One bounded structural or behavioral mismatch discovered during verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FieldDiff {
    pub path: String,
    pub kind: String,
    pub expected: String,
    pub actual: String,
}

impl FieldDiff {
    pub fn new(path: impl Into<String>, kind: impl Into<String>, expected: impl AsRef<str>, actual: impl AsRef<str>) -> Self {
        Self {
            path: truncate_chars(&path.into(), 256),
            kind: truncate_chars(&kind.into(), 64),
            expected: truncate_chars(expected.as_ref(), MAX_DIFF_TEXT_CHARS),
            actual: truncate_chars(actual.as_ref(), MAX_DIFF_TEXT_CHARS),
        }
    }
}

/// Outcome of one differential verifier case.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CaseResult {
    pub id: String,
    pub title: String,
    pub surface: VerifierSurface,
    pub outcome: CaseOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diffs: Vec<FieldDiff>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backing_clause_id: Option<String>,
}

/// Versioned, content-addressed differential verification report (`differential-verification.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct VerificationReport {
    pub version: u32,
    /// `vr_` + 64 lowercase hex SHA-256 of canonical JSON excluding `report_id`.
    pub report_id: String,
    pub surface: VerifierSurface,
    pub grade: VerificationGrade,
    /// Mean of case scores in `0.0..=100.0`, rounded to 2 decimal places (`None` if no case scored).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overall_score: Option<f64>,
    pub threshold: f64,
    pub cases_total: usize,
    pub cases_passed: usize,
    pub cases_failed: usize,
    pub cases_partial: usize,
    pub cases_unverified: usize,
    pub clean_room_safe: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_id: Option<String>,
    #[serde(default)]
    pub cases: Vec<CaseResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remediation_hints: Vec<String>,
}

impl VerificationReport {
    /// Construct a report, computing honest counts, aggregate score, grade, remediation hints,
    /// and canonical `vr_<64 hex>` content ID.
    pub fn build(surface: VerifierSurface, threshold: f64, clean_room_safe: bool, spec_id: Option<String>, cases: Vec<CaseResult>) -> Self {
        let threshold = threshold.clamp(0.0, 100.0);
        let cases_total = cases.len();
        let mut cases_passed = 0usize;
        let mut cases_failed = 0usize;
        let mut cases_partial = 0usize;
        let mut cases_unverified = 0usize;
        let mut score_sum = 0.0f64;
        let mut score_count = 0usize;
        let mut hints = BTreeSet::new();

        for c in &cases {
            match c.outcome {
                CaseOutcome::Passed => cases_passed += 1,
                CaseOutcome::Failed => {
                    cases_failed += 1;
                    if let Some(d) = c.diffs.first() {
                        hints.insert(format!("{}: fix {} mismatch at `{}`", c.id, d.kind, d.path));
                    } else {
                        hints.insert(format!("{}: investigate failed verification case", c.id));
                    }
                }
                CaseOutcome::Partial => {
                    cases_partial += 1;
                    if let Some(l) = c.limitations.first() {
                        hints.insert(format!("{}: partial verification — {}", c.id, truncate_chars(l, 160)));
                    }
                }
                CaseOutcome::Unverified => {
                    cases_unverified += 1;
                    if let Some(l) = c.limitations.first() {
                        hints.insert(format!("{}: unverified — {}", c.id, truncate_chars(l, 160)));
                    }
                }
            }
            if let Some(s) = c.score {
                score_sum += s.clamp(0.0, 100.0);
                score_count += 1;
            }
        }

        let overall_score = (score_count > 0).then(|| round2(score_sum / score_count as f64));
        let safe_threshold = if threshold.is_finite() { threshold.clamp(0.0, 100.0) } else { 100.0 };
        let grade = compute_grade(cases_total, cases_failed, cases_partial, cases_unverified, overall_score, safe_threshold);
        let remediation_hints: Vec<String> = hints.into_iter().take(16).collect();

        let mut report = Self {
            version: VERIFICATION_REPORT_VERSION,
            report_id: String::new(),
            surface,
            grade,
            overall_score,
            threshold: round2(safe_threshold),
            cases_total,
            cases_passed,
            cases_failed,
            cases_partial,
            cases_unverified,
            clean_room_safe,
            spec_id,
            cases,
            remediation_hints,
        };
        report.report_id = report.compute_id();
        report
    }

    /// Compute canonical `vr_<64 hex>` SHA-256 over all fields except `report_id`.
    pub fn compute_id(&self) -> String {
        let mut val = serde_json::to_value(self).unwrap_or_else(|_| json!({}));
        if let Value::Object(map) = &mut val {
            map.remove("report_id");
        }
        format!("vr_{}", sha256_hex(canonical_json(&val).as_bytes()))
    }

    /// True when `report_id` matches the canonical content hash.
    pub fn verify_id(&self) -> bool {
        self.compute_id() == self.report_id
    }
}

fn compute_grade(
    cases_total: usize,
    cases_failed: usize,
    cases_partial: usize,
    cases_unverified: usize,
    overall_score: Option<f64>,
    threshold: f64,
) -> VerificationGrade {
    if cases_total == 0 || cases_unverified == cases_total {
        VerificationGrade::Unverified
    } else if cases_failed > 0 {
        VerificationGrade::VerifiedFail
    } else if cases_partial == 0 && cases_unverified == 0 {
        if overall_score.is_some_and(|s| s >= threshold) { VerificationGrade::VerifiedPass } else { VerificationGrade::VerifiedFail }
    } else {
        VerificationGrade::Partial
    }
}

/// Generate the Draft 2020-12 JSON Schema for [`VerificationReport`].
pub fn differential_verification_schema() -> String {
    let schema = schemars::generate::SchemaSettings::draft2020_12().into_generator().into_root_schema_for::<VerificationReport>();
    serde_json::to_string_pretty(&schema).map(|s| s + "\n").unwrap_or_default()
}

/// Generate the Draft 2020-12 JSON Schema for [`suite::VerifierSuiteConfig`].
pub fn verifier_suite_schema() -> String {
    let schema = schemars::generate::SchemaSettings::draft2020_12().into_generator().into_root_schema_for::<suite::VerifierSuiteConfig>();
    serde_json::to_string_pretty(&schema).map(|s| s + "\n").unwrap_or_default()
}

/// Round a float to 2 decimal places for deterministic reports.
pub(crate) fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// Truncate a string cleanly on a UTF-8 char boundary.
pub(crate) fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// Push a [`FieldDiff`] respecting [`MAX_DIFFS_PER_CASE`].
pub(crate) fn push_diff(diffs: &mut Vec<FieldDiff>, diff: FieldDiff) {
    if diffs.len() < MAX_DIFFS_PER_CASE {
        diffs.push(diff);
    }
}

/// True when `rel` is a safe relative path (non-empty, no root/prefix, no `..` traversal).
pub(crate) fn is_safe_relative_path(rel: &str) -> bool {
    if rel.is_empty() || rel.contains('\0') {
        return false;
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return false;
    }
    let mut saw_normal = false;
    for c in p.components() {
        match c {
            Component::Normal(_) => saw_normal = true,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    saw_normal
}

/// Recursively compare two JSON values structurally (kinds, object keys, array shapes).
pub(crate) fn diff_json_shape(path: &str, expected: &Value, actual: &Value, diffs: &mut Vec<FieldDiff>) {
    if diffs.len() >= MAX_DIFFS_PER_CASE {
        return;
    }
    match (expected, actual) {
        (Value::Null, Value::Null) | (Value::Bool(_), Value::Bool(_)) | (Value::Number(_), Value::Number(_)) | (Value::String(_), Value::String(_)) => {}
        (Value::Array(ea), Value::Array(aa)) => {
            if let Some(e0) = ea.first() {
                if let Some(a0) = aa.first() {
                    diff_json_shape(&format!("{path}[0]"), e0, a0, diffs);
                } else {
                    push_diff(diffs, FieldDiff::new(path, "array_empty", "non-empty array", "[]"));
                }
            }
        }
        (Value::Object(eo), Value::Object(ao)) => {
            for (k, ev) in eo {
                let child = if path == "$" { format!("$.{k}") } else { format!("{path}.{k}") };
                match ao.get(k) {
                    Some(av) => diff_json_shape(&child, ev, av, diffs),
                    None => push_diff(diffs, FieldDiff::new(child, "missing_key", json_type_name(ev), "absent")),
                }
            }
        }
        (e, a) => push_diff(diffs, FieldDiff::new(path, "type_mismatch", json_type_name(e), json_type_name(a))),
    }
}

/// Recursively compare two JSON values for exact equality.
pub(crate) fn diff_json_exact(path: &str, expected: &Value, actual: &Value, diffs: &mut Vec<FieldDiff>) {
    if diffs.len() >= MAX_DIFFS_PER_CASE || expected == actual {
        return;
    }
    match (expected, actual) {
        (Value::Object(eo), Value::Object(ao)) => {
            for (k, ev) in eo {
                let child = if path == "$" { format!("$.{k}") } else { format!("{path}.{k}") };
                match ao.get(k) {
                    Some(av) => diff_json_exact(&child, ev, av, diffs),
                    None => push_diff(diffs, FieldDiff::new(child, "missing_key", ev.to_string(), "absent")),
                }
            }
            for (k, av) in ao {
                if !eo.contains_key(k) {
                    let child = if path == "$" { format!("$.{k}") } else { format!("{path}.{k}") };
                    push_diff(diffs, FieldDiff::new(child, "unexpected_key", "absent", av.to_string()));
                }
            }
        }
        (Value::Array(ea), Value::Array(aa)) => {
            if ea.len() != aa.len() {
                push_diff(diffs, FieldDiff::new(path, "array_len", ea.len().to_string(), aa.len().to_string()));
            }
            for (i, (ev, av)) in ea.iter().zip(aa.iter()).enumerate() {
                diff_json_exact(&format!("{path}[{i}]"), ev, av, diffs);
            }
        }
        (e, a) => push_diff(diffs, FieldDiff::new(path, "value_mismatch", e.to_string(), a.to_string())),
    }
}

/// Produce a deterministic structural JSON outline (types only, no literal values or secrets).
pub(crate) fn json_outline(value: &Value) -> Value {
    match value {
        Value::Null => json!("null"),
        Value::Bool(_) => json!("boolean"),
        Value::Number(_) => json!("number"),
        Value::String(_) => json!("string"),
        Value::Array(items) => {
            if let Some(first) = items.first() {
                json!([json_outline(first)])
            } else {
                json!([])
            }
        }
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                out.insert(k.clone(), json_outline(v));
            }
            Value::Object(out)
        }
    }
}

pub(crate) fn json_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Decode a JSON body into an outline match where `expected` may be either an outline string
/// (`"string"`, `"number"`, etc.) produced by [`json_outline`] or a raw example JSON value.
pub(crate) fn diff_json_outline(path: &str, expected_outline: &Value, actual: &Value, diffs: &mut Vec<FieldDiff>) {
    if diffs.len() >= MAX_DIFFS_PER_CASE {
        return;
    }
    match expected_outline {
        Value::String(kind) if matches!(kind.as_str(), "null" | "boolean" | "number" | "string" | "any") => {
            if kind != "any" && json_type_name(actual) != kind {
                push_diff(diffs, FieldDiff::new(path, "type_mismatch", kind.as_str(), json_type_name(actual)));
            }
        }
        Value::Array(ea) => match actual {
            Value::Array(aa) => {
                if let Some(elem_shape) = ea.first() {
                    if let Some(first) = aa.first() {
                        diff_json_outline(&format!("{path}[0]"), elem_shape, first, diffs);
                    } else {
                        push_diff(diffs, FieldDiff::new(path, "array_empty", "non-empty array", "[]"));
                    }
                }
            }
            _ => push_diff(diffs, FieldDiff::new(path, "type_mismatch", "array", json_type_name(actual))),
        },
        Value::Object(eo) => match actual {
            Value::Object(ao) => {
                for (k, ev) in eo {
                    let child = if path == "$" { format!("$.{k}") } else { format!("{path}.{k}") };
                    match ao.get(k) {
                        Some(av) => diff_json_outline(&child, ev, av, diffs),
                        None => push_diff(diffs, FieldDiff::new(child, "missing_key", ev.to_string(), "absent")),
                    }
                }
            }
            _ => push_diff(diffs, FieldDiff::new(path, "type_mismatch", "object", json_type_name(actual))),
        },
        other => diff_json_shape(path, other, actual, diffs),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case(id: &str, outcome: CaseOutcome, score: Option<f64>) -> CaseResult {
        CaseResult {
            id: id.into(),
            title: id.into(),
            surface: VerifierSurface::CliIo,
            outcome,
            score,
            duration_ms: 5,
            diffs: Vec::new(),
            limitations: if matches!(outcome, CaseOutcome::Partial | CaseOutcome::Unverified) { vec!["missing oracle".into()] } else { Vec::new() },
            backing_clause_id: None,
        }
    }

    #[test]
    fn report_hash_is_deterministic_and_detects_tampering() {
        let cases = vec![case("c1", CaseOutcome::Passed, Some(100.0))];
        let r1 = VerificationReport::build(VerifierSurface::CliIo, 95.0, true, Some("sb_abc".into()), cases.clone());
        let r2 = VerificationReport::build(VerifierSurface::CliIo, 95.0, true, Some("sb_abc".into()), cases);
        assert_eq!(r1.report_id, r2.report_id);
        assert!(r1.report_id.starts_with("vr_") && r1.report_id.len() == 67);
        assert!(r1.verify_id());
        let mut tampered = r1.clone();
        tampered.overall_score = Some(10.0);
        assert!(!tampered.verify_id());
    }

    #[test]
    fn grading_is_honest_for_pass_fail_partial_and_unverified() {
        let pass = VerificationReport::build(VerifierSurface::CliIo, 90.0, true, None, vec![case("c1", CaseOutcome::Passed, Some(95.0))]);
        assert_eq!(pass.grade, VerificationGrade::VerifiedPass);

        let below_bar = VerificationReport::build(VerifierSurface::CliIo, 90.0, true, None, vec![case("c1", CaseOutcome::Passed, Some(80.0))]);
        assert_eq!(below_bar.grade, VerificationGrade::VerifiedFail);

        let fail = VerificationReport::build(
            VerifierSurface::CliIo,
            50.0,
            true,
            None,
            vec![case("c1", CaseOutcome::Passed, Some(100.0)), case("c2", CaseOutcome::Failed, Some(0.0))],
        );
        assert_eq!(fail.grade, VerificationGrade::VerifiedFail);

        let partial = VerificationReport::build(
            VerifierSurface::CliIo,
            50.0,
            true,
            None,
            vec![case("c1", CaseOutcome::Passed, Some(100.0)), case("c2", CaseOutcome::Unverified, None)],
        );
        assert_eq!(partial.grade, VerificationGrade::Partial);

        let unverified_empty = VerificationReport::build(VerifierSurface::CliIo, 50.0, true, None, Vec::new());
        assert_eq!(unverified_empty.grade, VerificationGrade::Unverified);

        let unverified_only = VerificationReport::build(VerifierSurface::CliIo, 50.0, true, None, vec![case("c1", CaseOutcome::Unverified, None)]);
        assert_eq!(unverified_only.grade, VerificationGrade::Unverified);
    }

    #[test]
    fn relative_path_guard_blocks_traversal_and_absolute_paths() {
        assert!(is_safe_relative_path("out/result.json"));
        assert!(is_safe_relative_path("./data.txt"));
        assert!(!is_safe_relative_path(""));
        assert!(!is_safe_relative_path("../escape.txt"));
        assert!(!is_safe_relative_path("a/../../escape.txt"));
        assert!(!is_safe_relative_path("/etc/passwd"));
        assert!(!is_safe_relative_path("a\0b"));
    }
}
