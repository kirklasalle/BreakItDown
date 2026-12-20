//! Stage S6 universal differential verifier check plugged into `Study -> Build -> Check -> Refine`.
//!
//! Runs automatically when `<workspace>/verifier-suite.json` exists, persisting
//! `checks/round-<N>/differential-verification.json` and mapping honest `VerificationGrade`s into
//! [`CheckResult`] claims, `unknowns`, and refinement guidance.

use super::*;
use breakitdown_engine::project::write_atomic;
use breakitdown_engine::workspace::{Claim, DIFFERENTIAL_REPORT_FILE, TargetRef, may_reach, really_inside};
use breakitdown_platform::fs::read_file_capped;
use breakitdown_spec::BehavioralBlueprint;
use breakitdown_verifier::http_protocol::ProtocolBaselineSource;
use breakitdown_verifier::suite::{VerifierSuiteConfig, run_suite};
use breakitdown_verifier::{CaseOutcome, VerificationGrade, VerificationReport};

const MAX_SUITE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SPEC_BYTES: u64 = 16 * 1024 * 1024;

/// Runs `<workspace>/verifier-suite.json` across CLI, HTTP/RPC, desktop/a11y, and format/codec
/// harnesses, reconciled against `<workspace>/spec.bid.json` when present.
pub struct DifferentialVerifierCheck;

impl DifferentialVerifierCheck {
    pub const ID: &'static str = "differential-verifier";
}

impl Check for DifferentialVerifierCheck {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn applies(&self, cx: &CheckCx) -> bool {
        cx.ws.verifier_suite_path().is_file()
    }

    fn can_refine(&self, result: &CheckResult) -> bool {
        !result.note.starts_with("[unverified]")
    }

    fn run(&self, cx: &mut CheckCx) -> Result<CheckResult, ToolError> {
        let suite_path = cx.ws.verifier_suite_path();
        let bytes = read_file_capped(&suite_path, MAX_SUITE_BYTES)?;
        let mut config: VerifierSuiteConfig =
            serde_json::from_slice(&bytes).map_err(|e| ToolError::new(ErrorCode::BadSettings, format!("{}: {e}", suite_path.display())))?;

        let app_base = if cx.ws.manifest.app_in_root { cx.ws.root.clone() } else { cx.ws.app_dir() };
        resolve_candidate_paths(&mut config, &app_base);

        let clean_room = !cx.deep();
        if clean_room {
            sanitize_clean_room_baselines(&mut config, cx.ws);
        }

        let spec_path = config.spec_path.clone().unwrap_or_else(|| cx.ws.spec_path());
        let blueprint: Option<BehavioralBlueprint> = if spec_path.is_file() {
            let sbytes = read_file_capped(&spec_path, MAX_SPEC_BYTES)?;
            Some(serde_json::from_slice(&sbytes).map_err(|e| ToolError::new(ErrorCode::BadSettings, format!("{}: {e}", spec_path.display())))?)
        } else {
            None
        };

        let report = run_suite(&config, blueprint.as_ref(), clean_room);
        let dir = cx.ws.checks_dir().join(format!("round-{}", cx.round));
        let out_path = dir.join(DIFFERENTIAL_REPORT_FILE);
        let out_bytes = serde_json::to_vec_pretty(&report).map_err(|e| ToolError::internal(e.to_string()))?;
        write_atomic(&out_path, &out_bytes)?;

        let artifacts = out_path.strip_prefix(&cx.ws.root).ok().map(Path::to_path_buf).into_iter().collect();
        Ok(report_to_check_result(cx.round, &report, artifacts))
    }
}

/// Convert a [`VerificationReport`] into an honest [`CheckResult`].
///
/// - `VerifiedPass` -> `passed = true`, empty `unknowns`.
/// - `Partial` -> `passed = true` with populated `unknowns` so [`CheckResult::good`] stays `false`.
/// - `VerifiedFail` -> `passed = false`.
/// - `Unverified` -> `passed = false` with `"[unverified]"` prefix so [`DifferentialVerifierCheck::can_refine`] stops futile turns.
pub fn report_to_check_result(round: u32, report: &VerificationReport, artifacts: Vec<PathBuf>) -> CheckResult {
    let mut claims = Vec::new();
    let mut unknowns = Vec::new();
    for c in &report.cases {
        match c.outcome {
            CaseOutcome::Passed => claims.push(Claim::new(format!("{}: {}", c.id, c.title), true, "")),
            CaseOutcome::Failed => {
                let detail =
                    c.diffs.first().map(|d| format!("{}: expected {}, got {}", d.path, d.expected, d.actual)).unwrap_or_else(|| "verification failed".into());
                claims.push(Claim::new(format!("{}: {}", c.id, c.title), false, detail));
            }
            CaseOutcome::Partial | CaseOutcome::Unverified => {
                let why = c.limitations.first().cloned().unwrap_or_else(|| "verification incomplete".into());
                unknowns.push(format!("{}: {why}", c.id));
            }
        }
    }

    let score_txt = report.overall_score.map(|s| format!("{s:.2}%")).unwrap_or_else(|| "n/a".into());
    let passed = matches!(report.grade, VerificationGrade::VerifiedPass | VerificationGrade::Partial);
    let prefix = if report.grade == VerificationGrade::Unverified { "[unverified] " } else { "" };
    let mut note = format!(
        "{prefix}Differential verification {}: score={score_txt} ({} passed, {} failed, {} partial, {} unverified).",
        report.grade.as_str(),
        report.cases_passed,
        report.cases_failed,
        report.cases_partial,
        report.cases_unverified
    );
    if !report.remediation_hints.is_empty() {
        note.push_str(&format!(" Next: {}", report.remediation_hints.iter().take(3).cloned().collect::<Vec<_>>().join("; ")));
    }

    CheckResult {
        similarity: report.overall_score,
        good_enough: Some(report.threshold),
        artifacts,
        unknowns,
        claims,
        ..CheckResult::new(DifferentialVerifierCheck::ID, round, passed, note)
    }
}

fn resolve_rel(base: &Path, p: &mut PathBuf) {
    if !p.is_absolute() {
        *p = base.join(&*p);
    }
}

fn resolve_candidate_paths(config: &mut VerifierSuiteConfig, app_base: &Path) {
    if let Some(cli) = &mut config.cli {
        resolve_rel(app_base, &mut cli.candidate_executable);
    }
    if let Some(codec) = &mut config.codec {
        resolve_rel(app_base, &mut codec.candidate_executable);
    }
    if let Some(desktop) = &mut config.desktop {
        if let Some(p) = &mut desktop.candidate_tree_path {
            resolve_rel(app_base, p);
        }
        for f in &mut desktop.frames {
            if let Some(p) = &mut f.candidate_image_path {
                resolve_rel(app_base, p);
            }
        }
    }
}

fn is_forbidden_clean_room_path(ws: &Workspace, path: &Path) -> bool {
    if ws.has_sealed_two_room_spec() && ws.is_room1_quarantined(path) {
        return true;
    }
    if let TargetRef::Local { path: target } = &ws.manifest.target {
        let root = if target.is_file() { target.parent().unwrap_or(target) } else { target.as_path() };
        if may_reach(root, path) && !really_inside(&ws.root, path) {
            return true;
        }
    }
    false
}

/// Strip quarantined Room 1 / original-target baseline paths when running in Clean Room so
/// `verifier-suite.json` cannot bypass Two-Room Clean-Room isolation.
fn sanitize_clean_room_baselines(config: &mut VerifierSuiteConfig, ws: &Workspace) {
    if let Some(cli) = &mut config.cli
        && cli.baseline_executable.as_ref().is_some_and(|p| is_forbidden_clean_room_path(ws, p))
    {
        cli.baseline_executable = None;
    }
    if let Some(codec) = &mut config.codec
        && codec.baseline_executable.as_ref().is_some_and(|p| is_forbidden_clean_room_path(ws, p))
    {
        codec.baseline_executable = None;
    }
    if let Some(desktop) = &mut config.desktop {
        if desktop.baseline_tree_path.as_ref().is_some_and(|p| is_forbidden_clean_room_path(ws, p)) {
            desktop.baseline_tree_path = None;
        }
        for f in &mut desktop.frames {
            if f.baseline_image_path.as_ref().is_some_and(|p| is_forbidden_clean_room_path(ws, p)) {
                f.baseline_image_path = None;
            }
        }
    }
    if let Some(http) = &mut config.http {
        let blocked = match &http.baseline {
            ProtocolBaselineSource::HarFile { path, .. } | ProtocolBaselineSource::PcapFile { path, .. } => is_forbidden_clean_room_path(ws, path),
            ProtocolBaselineSource::Steps { .. } => false,
        };
        if blocked {
            http.baseline = ProtocolBaselineSource::Steps { steps: Vec::new() };
        }
    }
}
