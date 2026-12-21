//! Blueprint-driven multi-surface acceptance suite uniting all four Stage S6 harnesses.
//!
//! Any [`BehavioralBlueprint`] acceptance clause that has no executed verifier case mapped via
//! `backing_clause_id` is emitted explicitly as `CaseOutcome::Unverified` so a suite report never
//! falsely claims `VerifiedPass` on uncovered blueprint requirements.

use crate::cli_io::{CliMatrixRequest, run_cli_cases};
use crate::desktop_a11y::{DesktopVerifyRequest, run_desktop_cases};
use crate::format_codec::{CodecVerifyRequest, run_codec_cases};
use crate::http_protocol::{HttpVerifyRequest, run_http_cases};
use crate::{CaseOutcome, CaseResult, FieldDiff, VERIFIER_SUITE_VERSION, VerificationReport, VerifierSurface};
use breakitdown_spec::BehavioralBlueprint;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

fn default_version() -> u32 {
    VERIFIER_SUITE_VERSION
}

/// Persisted `verifier-suite.json` configuration consumed by `verify_blueprint_suite` and
/// `DifferentialVerifierCheck`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct VerifierSuiteConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli: Option<CliMatrixRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpVerifyRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desktop: Option<DesktopVerifyRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codec: Option<CodecVerifyRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<f64>,
}

/// Execute every configured surface harness and reconcile results against an optional
/// [`BehavioralBlueprint`].
pub fn run_suite(config: &VerifierSuiteConfig, blueprint: Option<&BehavioralBlueprint>, clean_room: bool) -> VerificationReport {
    let mut cases = Vec::new();
    let threshold = config.threshold.unwrap_or(100.0);

    if let Some(cli) = &config.cli {
        let mut req = cli.clone();
        req.clean_room = clean_room || req.clean_room;
        cases.extend(run_cli_cases(&req));
    }
    if let Some(http) = &config.http {
        let mut req = http.clone();
        req.clean_room = clean_room || req.clean_room;
        match run_http_cases(&req) {
            Ok(c) => cases.extend(c),
            Err(e) => cases.push(CaseResult {
                id: "http-suite-error".into(),
                title: "HTTP protocol replay configuration".into(),
                surface: VerifierSurface::HttpProtocol,
                outcome: CaseOutcome::Failed,
                score: Some(0.0),
                duration_ms: 0,
                diffs: vec![FieldDiff::new("http", "config_error", "valid loopback HTTP replay", e)],
                limitations: Vec::new(),
                backing_clause_id: None,
            }),
        }
    }
    if let Some(desktop) = &config.desktop {
        cases.extend(run_desktop_cases(desktop));
    }
    if let Some(codec) = &config.codec {
        let mut req = codec.clone();
        req.clean_room = clean_room || req.clean_room;
        cases.extend(run_codec_cases(&req));
    }

    let spec_id = blueprint.map(|bp| bp.spec_id.clone());
    if let Some(bp) = blueprint {
        let covered: Vec<(String, VerifierSurface)> = cases.iter().filter_map(|c| c.backing_clause_id.as_ref().map(|id| (id.clone(), c.surface))).collect();
        for ac in &bp.acceptance_cases {
            let matching_surface = covered.iter().any(|(id, surf)| id == &ac.id && surf.matches_clause_surface(&ac.surface));
            if !matching_surface {
                cases.push(CaseResult {
                    id: format!("uncovered-{}", ac.id),
                    title: format!("Uncovered blueprint clause `{}` ({})", ac.id, ac.surface),
                    surface: VerifierSurface::BlueprintSuite,
                    outcome: CaseOutcome::Unverified,
                    score: None,
                    duration_ms: 0,
                    diffs: Vec::new(),
                    limitations: vec!["No matching-surface runtime verifier harness case mapped to this blueprint acceptance clause.".into()],
                    backing_clause_id: Some(ac.id.clone()),
                });
            }
        }
        for assumption in &bp.open_assumptions {
            cases.push(CaseResult {
                id: format!("open-assumption-{}", assumption.unknown_id),
                title: format!("Open blueprint assumption `{}`", assumption.unknown_id),
                surface: VerifierSurface::BlueprintSuite,
                outcome: CaseOutcome::Unverified,
                score: None,
                duration_ms: 0,
                diffs: Vec::new(),
                limitations: vec!["Blueprint carries an unresolved assumption; cannot claim full VerifiedPass.".into()],
                backing_clause_id: Some(assumption.unknown_id.clone()),
            });
        }
    }

    VerificationReport::build(VerifierSurface::BlueprintSuite, threshold, clean_room, spec_id, cases)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VerificationGrade;
    use crate::desktop_a11y::DesktopVerifyRequest;
    use breakitdown_evidence_graph::GraphConfidence;
    use breakitdown_spec::{AcceptanceCase, ClauseProvenance, SPEC_BID_VERSION, SanitizationAudit, SpecContracts};
    use serde_json::json;

    #[test]
    fn suite_grades_partial_when_blueprint_has_uncovered_acceptance_clauses() {
        let mut bp = BehavioralBlueprint {
            version: SPEC_BID_VERSION,
            spec_id: String::new(),
            sealed_for_room2: true,
            title: "Test Spec".into(),
            source_graph_id: None,
            state_machines: Vec::new(),
            contracts: SpecContracts::default(),
            data_shapes: Vec::new(),
            error_semantics: Vec::new(),
            invariants: Vec::new(),
            acceptance_cases: vec![AcceptanceCase {
                id: "ac_001".into(),
                surface: "http".into(),
                stimulus: "GET /health".into(),
                expected_outcome: "200 OK".into(),
                provenance: ClauseProvenance {
                    evidence_ids: vec![format!("ev_{}", "a".repeat(64))],
                    unknown_ids: Vec::new(),
                    assumption: None,
                    confidence: GraphConfidence::Observed,
                },
            }],
            open_assumptions: Vec::new(),
            sanitization_audit: SanitizationAudit::default(),
        };
        bp.spec_id = bp.compute_id();

        let cfg = VerifierSuiteConfig {
            desktop: Some(DesktopVerifyRequest {
                baseline_tree: Some(json!({"nodes": [{"depth": 0, "role": "Button", "title": "Go"}]})),
                candidate_tree: Some(json!({"nodes": [{"depth": 0, "role": "AXButton", "title": "Go"}]})),
                ..Default::default()
            }),
            ..Default::default()
        };
        let rep = run_suite(&cfg, Some(&bp), true);
        assert_eq!(rep.cases_passed, 1);
        assert_eq!(rep.cases_unverified, 1);
        assert_eq!(rep.grade, VerificationGrade::Partial);
        assert_eq!(rep.spec_id.as_deref(), Some(bp.spec_id.as_str()));
    }
}
