//! Stage S6 Universal Differential Behavioral Verifier tools (`L4` wrappers over `breakitdown-verifier`):
//! - `verify_cli_matrix`: sandboxed CLI & native I/O matrix (argv, stdin, env, exit codes, output, fs).
//! - `verify_http_protocol`: loopback-only stateful HTTP / JSON-RPC / HAR / PCAP contract replay.
//! - `verify_desktop_a11y`: cross-platform accessibility tree, walkthrough, and multi-size frame diff.
//! - `verify_format_codec`: differential corpus (`valid`/`boundary`/`hostile`) + round-trip checks.
//! - `verify_blueprint_suite`: runs all configured harnesses reconciled against `spec.bid.json`.

use super::interaction_tools::{inbox, workspace_of};
use super::native_common::{params_json, spec};
use super::{Detail, detailed};
use crate::project::write_atomic;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use crate::workspace::{DIFFERENTIAL_REPORT_FILE, TargetRef, Workspace, may_reach, really_inside};
use breakitdown_evidence::{Authority, Confidence, Coverage, Environment, ErrorCode, EvidenceBuilder, Subject, ToolError};
use breakitdown_platform::fs::read_file_capped;
use breakitdown_spec::BehavioralBlueprint;
use breakitdown_verifier::cli_io::{CliMatrixRequest, verify_cli_matrix as run_cli_matrix};
use breakitdown_verifier::desktop_a11y::{DesktopVerifyRequest, verify_desktop_a11y as run_desktop_a11y};
use breakitdown_verifier::format_codec::{CodecVerifyRequest, verify_format_codec as run_format_codec};
use breakitdown_verifier::http_protocol::{HttpVerifyRequest, ProtocolBaselineSource, verify_http_protocol as run_http_protocol};
use breakitdown_verifier::suite::{VerifierSuiteConfig, run_suite};
use breakitdown_verifier::{VerificationGrade, VerificationReport};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// Re-exported Draft 2020-12 JSON Schema generators for `cargo xtask schemas`.
pub use breakitdown_verifier::{differential_verification_schema, verifier_suite_schema};

const MAX_SPEC_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SUITE_BYTES: u64 = 16 * 1024 * 1024;

pub fn specs() -> Vec<ToolSpec> {
    vec![
        spec(
            "verify_cli_matrix",
            "Verify CLI & I/O behavior",
            "Run a candidate executable (and optional baseline) across a sandboxed argv/stdin/env matrix, comparing exit codes, normalized stdout/stderr (text, JSON shape, JSON exact, or line-set), and bounded filesystem side effects.",
            "Test a rebuilt console program across inputs and compare exit codes, output, and files.",
            Toolset::Application,
            Effects::MUTATES_SESSION | Effects::WRITES_FILESYSTEM | Effects::LAUNCHES_PROCESS | Effects::EXECUTES_FOREIGN_CODE,
            Requires::Nothing,
            schema_of::<CliParams>,
            verify_cli_matrix,
        ),
        spec(
            "verify_http_protocol",
            "Verify HTTP & protocol replay",
            "Replay stateful HTTP or JSON-RPC 2.0 sequences from explicit steps, HAR 1.2 recordings, or PCAP/PCAPNG captures against a loopback-only live server (with persistent Cookie jar) or captured responses. Rejects non-loopback URLs.",
            "Replay recorded API steps against your local rebuild and compare responses.",
            Toolset::Application,
            Effects::MUTATES_SESSION | Effects::WRITES_FILESYSTEM | Effects::ACCESSES_NETWORK,
            Requires::Nothing,
            schema_of::<HttpParams>,
            verify_http_protocol,
        ),
        spec(
            "verify_desktop_a11y",
            "Verify desktop UI & accessibility",
            "Compare cross-platform accessibility trees (macOS AX / Windows UIA), scripted walkthrough step transitions, and multi-size screenshot frames (rejecting blank frames and honestly grading missing captures as partial/unverified).",
            "Check that a rebuilt desktop app exposes the same controls, flows, and screens.",
            Toolset::Application,
            Effects::EVIDENCE | Effects::WRITES_FILESYSTEM,
            Requires::Nothing,
            schema_of::<DesktopParams>,
            verify_desktop_a11y,
        ),
        spec(
            "verify_format_codec",
            "Verify format & codec corpus",
            "Run a candidate decoder/parser (and optional encoder for decode->encode->decode round-trip checks) across valid, boundary, and hostile inputs against an optional baseline, built-in breakitdown-formats oracle, or explicit expectations.",
            "Test a rebuilt parser or codec against good, edge-case, and hostile files.",
            Toolset::Application,
            Effects::MUTATES_SESSION | Effects::WRITES_FILESYSTEM | Effects::LAUNCHES_PROCESS | Effects::EXECUTES_FOREIGN_CODE,
            Requires::Nothing,
            schema_of::<CodecParams>,
            verify_format_codec,
        ),
        spec(
            "verify_blueprint_suite",
            "Verify blueprint acceptance suite",
            "Execute a verifier-suite.json across CLI, HTTP/RPC, desktop/a11y, and format/codec harnesses, reconciling results against spec.bid.json acceptance clauses. Any uncovered blueprint clause is reported honestly as unverified.",
            "Run every check for a project against its sealed behavioral blueprint.",
            Toolset::Application,
            Effects::MUTATES_SESSION | Effects::WRITES_FILESYSTEM | Effects::LAUNCHES_PROCESS | Effects::ACCESSES_NETWORK | Effects::EXECUTES_FOREIGN_CODE,
            Requires::Nothing,
            schema_of::<SuiteParams>,
            verify_blueprint_suite,
        ),
    ]
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CliParams {
    pub request: CliMatrixRequest,
    #[serde(default)]
    pub output_path: Option<PathBuf>,
    #[serde(default)]
    pub detail: Detail,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpParams {
    pub request: HttpVerifyRequest,
    #[serde(default)]
    pub output_path: Option<PathBuf>,
    #[serde(default)]
    pub detail: Detail,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DesktopParams {
    pub request: DesktopVerifyRequest,
    #[serde(default)]
    pub output_path: Option<PathBuf>,
    #[serde(default)]
    pub detail: Detail,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CodecParams {
    pub request: CodecVerifyRequest,
    #[serde(default)]
    pub output_path: Option<PathBuf>,
    #[serde(default)]
    pub detail: Detail,
}

#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SuiteParams {
    #[serde(default)]
    pub workspace: Option<PathBuf>,
    #[serde(default)]
    pub suite_path: Option<PathBuf>,
    #[serde(default)]
    pub suite: Option<VerifierSuiteConfig>,
    #[serde(default)]
    pub spec_path: Option<PathBuf>,
    #[serde(default)]
    pub output_path: Option<PathBuf>,
    #[serde(default)]
    pub detail: Detail,
}

fn active_workspace(ctx: &Ctx<'_>, explicit: Option<&Path>) -> Option<Workspace> {
    if let Some(p) = explicit {
        return Workspace::open(p).ok();
    }
    inbox(ctx).as_ref().and_then(workspace_of)
}

/// Enforce Clean-Room and Two-Room Room 1 quarantine on baseline paths supplied to verifiers.
pub fn guard_clean_room_baseline_path(ctx: &Ctx<'_>, ws: Option<&Workspace>, path: &Path, field: &str) -> Result<(), ToolError> {
    if !ctx.session.clean_room() {
        return Ok(());
    }
    if let Some(w) = ws {
        if w.has_sealed_two_room_spec() && w.is_room1_quarantined(path) {
            return Err(ToolError::new(
                ErrorCode::FeatureMissing,
                format!("Two-Room Clean Room: `{field}` cannot read quarantined Room 1 artifact {}.", path.display()),
            )
            .with_remediation("Supply a clean-room fixture or switch to Room 1 (Deep mode) outside Clean-Room builds.")
            .with_details(json!({"reason": "two_room_clean_room", "field": field})));
        }
        if let TargetRef::Local { path: target } = &w.manifest.target {
            let root = if target.is_file() { target.parent().unwrap_or(target) } else { target.as_path() };
            if may_reach(root, path) && !really_inside(&w.root, path) {
                return Err(crate::clean_room::refusal(ctx.tool));
            }
        }
    }
    if let Ok(active) = ctx.session.active()
        && may_reach(&active.target.path, path)
    {
        return Err(crate::clean_room::refusal(ctx.tool));
    }
    Ok(())
}

fn guard_output_path(ws: Option<&Workspace>, output_path: Option<&Path>) -> Result<(), ToolError> {
    let (Some(w), Some(out)) = (ws, output_path) else { return Ok(()) };
    if w.has_sealed_two_room_spec()
        && (w.is_room1_quarantined(out)
            || crate::workspace::may_reach(&w.spec_path(), out)
            || crate::workspace::may_reach(&w.provenance_path(), out)
            || crate::workspace::may_reach(&w.verifier_suite_path(), out))
    {
        return Err(ToolError::new(ErrorCode::NoPermission, format!("Two-Room Clean Room forbids writing verification output to {}", out.display()))
            .with_remediation("Write verification reports under checks/."));
    }
    Ok(())
}

fn guard_cli_request(ctx: &Ctx<'_>, ws: Option<&Workspace>, req: &CliMatrixRequest) -> Result<bool, ToolError> {
    guard_clean_room_baseline_path(ctx, ws, &req.candidate_executable, "candidate_executable")?;
    if let Some(base) = &req.baseline_executable {
        guard_clean_room_baseline_path(ctx, ws, base, "baseline_executable")?;
        return Ok(true);
    }
    Ok(false)
}

fn guard_http_request(ctx: &Ctx<'_>, ws: Option<&Workspace>, req: &HttpVerifyRequest) -> Result<bool, ToolError> {
    if let breakitdown_verifier::http_protocol::ProtocolCandidateTarget::HarFile { path } = &req.candidate {
        guard_clean_room_baseline_path(ctx, ws, path, "http.candidate.path")?;
    }
    match &req.baseline {
        ProtocolBaselineSource::HarFile { path, .. } => {
            guard_clean_room_baseline_path(ctx, ws, path, "http.baseline.path")?;
            Ok(true)
        }
        ProtocolBaselineSource::PcapFile { path, .. } => {
            guard_clean_room_baseline_path(ctx, ws, path, "http.baseline.path")?;
            Ok(true)
        }
        ProtocolBaselineSource::Steps { .. } => Ok(false),
    }
}

fn guard_desktop_request(ctx: &Ctx<'_>, ws: Option<&Workspace>, req: &DesktopVerifyRequest) -> Result<bool, ToolError> {
    let mut used = false;
    if let Some(p) = &req.candidate_tree_path {
        guard_clean_room_baseline_path(ctx, ws, p, "desktop.candidate_tree_path")?;
    }
    if let Some(p) = &req.baseline_tree_path {
        guard_clean_room_baseline_path(ctx, ws, p, "desktop.baseline_tree_path")?;
        used = true;
    }
    for f in &req.frames {
        if let Some(p) = &f.candidate_image_path {
            guard_clean_room_baseline_path(ctx, ws, p, "desktop.frames.candidate_image_path")?;
        }
        if let Some(p) = &f.baseline_image_path {
            guard_clean_room_baseline_path(ctx, ws, p, "desktop.frames.baseline_image_path")?;
            used = true;
        }
    }
    Ok(used)
}

fn guard_codec_request(ctx: &Ctx<'_>, ws: Option<&Workspace>, req: &CodecVerifyRequest) -> Result<bool, ToolError> {
    guard_clean_room_baseline_path(ctx, ws, &req.candidate_executable, "codec.candidate_executable")?;
    for item in &req.corpus {
        if let Some(p) = &item.input_path {
            guard_clean_room_baseline_path(ctx, ws, p, "codec.corpus.input_path")?;
        }
    }
    if let Some(base) = &req.baseline_executable {
        guard_clean_room_baseline_path(ctx, ws, base, "codec.baseline_executable")?;
        return Ok(true);
    }
    Ok(false)
}

fn maybe_persist(report: &VerificationReport, output_path: Option<&Path>) -> Result<Option<String>, ToolError> {
    let Some(path) = output_path else { return Ok(None) };
    let bytes = serde_json::to_vec_pretty(report).map_err(|e| ToolError::internal(format!("serialising verification report: {e}")))?;
    write_atomic(path, &bytes)?;
    Ok(Some(path.display().to_string()))
}

fn build_report_evidence(
    ctx: &mut Ctx<'_>,
    op: &str,
    params: Value,
    report: &VerificationReport,
    used_baseline: bool,
    saved_path: Option<String>,
    detail: Detail,
) -> Result<ToolOutput, ToolError> {
    let clean_room = ctx.session.clean_room();
    let score_str = report.overall_score.map(|s| format!("{s:.2}%")).unwrap_or_else(|| "n/a".into());
    let summary = format!(
        "{}: grade={} score={score_str} ({} passed, {} failed, {} partial, {} unverified).",
        &report.report_id[..report.report_id.len().min(15)],
        report.grade.as_str(),
        report.cases_passed,
        report.cases_failed,
        report.cases_partial,
        report.cases_unverified
    );
    let mut result = serde_json::to_value(report).map_err(|e| ToolError::internal(e.to_string()))?;
    if let (Value::Object(map), Some(p)) = (&mut result, &saved_path) {
        map.insert("report_path".into(), json!(p));
    }
    let confidence = match report.grade {
        VerificationGrade::VerifiedPass | VerificationGrade::VerifiedFail => Confidence::Observed,
        VerificationGrade::Partial => Confidence::Derived,
        VerificationGrade::Unverified => Confidence::Inferred,
    };
    let ev = EvidenceBuilder::new(
        op,
        Subject { kind: "differential_verification".into(), sha256: Some(report.report_id.trim_start_matches("vr_").to_string()), name: saved_path.clone() },
        Environment::builtin(clean_room),
    )
    .params(params)
    .result(result)
    .summary(summary)
    .confidence(confidence)
    .authority(Authority::OurRun)
    .coverage(Coverage::complete(report.cases_total as u64))
    .target_content(!clean_room && used_baseline)
    .build()?;
    detailed(ctx, ev, detail, json!({"report_id": report.report_id, "grade": report.grade, "overall_score": report.overall_score}))
}

fn verify_cli_matrix(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let mut p: CliParams = parse_params(params)?;
    let ws = active_workspace(ctx, None);
    let used_baseline = guard_cli_request(ctx, ws.as_ref(), &p.request)?;
    guard_output_path(ws.as_ref(), p.output_path.as_deref())?;
    p.request.clean_room = ctx.session.clean_room() || p.request.clean_room;
    let report = run_cli_matrix(&p.request);
    let saved = maybe_persist(&report, p.output_path.as_deref())?;
    build_report_evidence(ctx, "verify_cli_matrix", params_json(&p), &report, used_baseline, saved, p.detail)
}

fn verify_http_protocol(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let mut p: HttpParams = parse_params(params)?;
    let ws = active_workspace(ctx, None);
    let used_baseline = guard_http_request(ctx, ws.as_ref(), &p.request)?;
    guard_output_path(ws.as_ref(), p.output_path.as_deref())?;
    p.request.clean_room = ctx.session.clean_room() || p.request.clean_room;
    let report = run_http_protocol(&p.request).map_err(ToolError::invalid)?;
    let saved = maybe_persist(&report, p.output_path.as_deref())?;
    build_report_evidence(ctx, "verify_http_protocol", params_json(&p), &report, used_baseline, saved, p.detail)
}

fn verify_desktop_a11y(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DesktopParams = parse_params(params)?;
    let ws = active_workspace(ctx, None);
    let used_baseline = guard_desktop_request(ctx, ws.as_ref(), &p.request)?;
    guard_output_path(ws.as_ref(), p.output_path.as_deref())?;
    let report = run_desktop_a11y(&p.request);
    let saved = maybe_persist(&report, p.output_path.as_deref())?;
    build_report_evidence(ctx, "verify_desktop_a11y", params_json(&p), &report, used_baseline, saved, p.detail)
}

fn verify_format_codec(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let mut p: CodecParams = parse_params(params)?;
    let ws = active_workspace(ctx, None);
    let used_baseline = guard_codec_request(ctx, ws.as_ref(), &p.request)?;
    guard_output_path(ws.as_ref(), p.output_path.as_deref())?;
    p.request.clean_room = ctx.session.clean_room() || p.request.clean_room;
    let report = run_format_codec(&p.request);
    let saved = maybe_persist(&report, p.output_path.as_deref())?;
    build_report_evidence(ctx, "verify_format_codec", params_json(&p), &report, used_baseline, saved, p.detail)
}

fn read_blueprint_opt(path: &Path) -> Result<BehavioralBlueprint, ToolError> {
    let bytes = read_file_capped(path, MAX_SPEC_BYTES)?;
    let bp: BehavioralBlueprint = serde_json::from_slice(&bytes).map_err(|e| ToolError::new(ErrorCode::BadSettings, format!("{}: {e}", path.display())))?;
    if !bp.verify_id() {
        return Err(ToolError::new(ErrorCode::BadSettings, format!("{}: blueprint spec_id integrity check failed", path.display())));
    }
    if let Err(err) = bp.validate() {
        return Err(ToolError::new(ErrorCode::BadSettings, format!("{}: invalid blueprint: {err:?}", path.display())));
    }
    Ok(bp)
}

fn verify_blueprint_suite(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SuiteParams = parse_params(params)?;
    let ws = active_workspace(ctx, p.workspace.as_deref());
    if let Some(sp) = p.suite_path.as_deref() {
        guard_clean_room_baseline_path(ctx, ws.as_ref(), sp, "suite_path")?;
    }
    if let Some(sp) = p.spec_path.as_deref() {
        guard_clean_room_baseline_path(ctx, ws.as_ref(), sp, "spec_path")?;
    }
    guard_output_path(ws.as_ref(), p.output_path.as_deref())?;
    let suite_cfg = if let Some(s) = p.suite.clone() {
        s
    } else if let Some(sp) = p.suite_path.as_deref() {
        let bytes = read_file_capped(sp, MAX_SUITE_BYTES)?;
        serde_json::from_slice(&bytes).map_err(|e| ToolError::new(ErrorCode::BadSettings, format!("{}: {e}", sp.display())))?
    } else if let Some(ref w) = ws {
        let sp = w.verifier_suite_path();
        let bytes = read_file_capped(&sp, MAX_SUITE_BYTES)?;
        serde_json::from_slice(&bytes).map_err(|e| ToolError::new(ErrorCode::BadSettings, format!("{}: {e}", sp.display())))?
    } else {
        return Err(ToolError::invalid("No verifier suite config, suite_path, or open workspace provided.")
            .with_remediation("Pass `suite`, `suite_path`, or open a workspace containing verifier-suite.json."));
    };

    let mut used_baseline = false;
    if let Some(ref cli) = suite_cfg.cli {
        used_baseline |= guard_cli_request(ctx, ws.as_ref(), cli)?;
    }
    if let Some(ref http) = suite_cfg.http {
        used_baseline |= guard_http_request(ctx, ws.as_ref(), http)?;
    }
    if let Some(ref desktop) = suite_cfg.desktop {
        used_baseline |= guard_desktop_request(ctx, ws.as_ref(), desktop)?;
    }
    if let Some(ref codec) = suite_cfg.codec {
        used_baseline |= guard_codec_request(ctx, ws.as_ref(), codec)?;
    }

    let spec_path = p.spec_path.clone().or_else(|| suite_cfg.spec_path.clone()).or_else(|| ws.as_ref().map(Workspace::spec_path).filter(|p| p.is_file()));
    let blueprint = match spec_path {
        Some(ref sp) if sp.is_file() => Some(read_blueprint_opt(sp)?),
        _ => None,
    };

    let report = run_suite(&suite_cfg, blueprint.as_ref(), ctx.session.clean_room());
    let default_out = ws.as_ref().map(|w| w.checks_dir().join(DIFFERENTIAL_REPORT_FILE));
    let out_target = p.output_path.as_deref().or(default_out.as_deref());
    let saved = maybe_persist(&report, out_target)?;
    build_report_evidence(ctx, "verify_blueprint_suite", params_json(&p), &report, used_baseline, saved, p.detail)
}
