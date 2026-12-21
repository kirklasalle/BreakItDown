//! Stage S5 Behavioral Blueprints (`spec.bid.json`) & Two-Room Clean-Room Provenance tools:
//! - `spec_compile`: compile a deterministic, sanitized, hash-sealed `spec.bid.json` +
//!   `clean-room-provenance.json` from the session/project evidence graph (Room 1).
//!   In Clean room mode, strictly excludes Deep/target-content records and refuses to overwrite an
//!   already-sealed `spec.bid.json`.
//! - `spec_validate`: verify `spec_id`, schema version, clause grounding, and leak patterns.
//! - `spec_show`: read the workspace `spec.bid.json` safely in Room 2 Clean Room without touching
//!   Room 1 artifacts.
//! - `spec_provenance_verify`: verify `clean-room-provenance.json` hash binding to `spec.bid.json`
//!   and optionally compute/check SHA-256 digests of Room 2 outputs under `app/`.

use super::interaction_tools::{inbox, workspace_of};
use super::native_common::{params_json, spec};
use super::{Detail, detailed};
use crate::project::write_atomic;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use crate::workspace::{PROVENANCE_FILE, SPEC_FILE, TargetRef, Workspace};
use breakitdown_evidence::{Authority, Confidence, Coverage, Environment, ErrorCode, Evidence, EvidenceBuilder, Limitation, Subject, ToolError, Unknown};
use breakitdown_evidence_graph::{EvidenceGraph, is_indexable_operation};
use breakitdown_platform::fs::read_file_capped;
use breakitdown_spec::compile::{CompileOptions, compile_blueprint};
use breakitdown_spec::provenance::{CleanRoomProvenance, IsolationMode, OutputArtifactDigest, PROVENANCE_VERSION};
use breakitdown_spec::sanitize::{ForbiddenLexicon, scan_blueprint_patterns};
use breakitdown_spec::{BehavioralBlueprint, SPEC_BID_VERSION};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Re-exported JSON Schema generators for `cargo xtask schemas`.
pub use breakitdown_spec::provenance::clean_room_provenance_schema;
pub use breakitdown_spec::spec_bid_schema;

const MAX_SPEC_BYTES: u64 = 16 * 1024 * 1024;
const MAX_OUTPUT_FILES: usize = 512;
const MAX_OUTPUT_FILE_BYTES: u64 = 16 * 1024 * 1024;

pub fn specs() -> Vec<ToolSpec> {
    vec![
        spec(
            "spec_compile",
            "Compile behavioral blueprint",
            "Compile a versioned, hash-sealed Behavioral Blueprint (spec.bid.json) and Clean-Room provenance manifest (clean-room-provenance.json) from the project's evidence graph, enforcing constructive sanitization and ForbiddenLexicon zero-leak verification.",
            "Turn what we learned about the original into a clean, sealed blueprint for the builder.",
            Toolset::Application,
            Effects::MUTATES_SESSION | Effects::WRITES_FILESYSTEM | Effects::IDEMPOTENT,
            Requires::Nothing,
            schema_of::<CompileParams>,
            spec_compile,
        ),
        spec(
            "spec_validate",
            "Validate behavioral blueprint",
            "Validate spec.bid.json format version, SHA-256 spec_id integrity, unique grounded clauses (every clause cites an evidence_id or unknown_id), and standalone leak patterns (zero hex addresses, mangled symbols, absolute paths, origin URLs, or credentials).",
            "Check that a blueprint is intact, backed by proof, and free of leaked target details.",
            Toolset::Application,
            Effects::EVIDENCE,
            Requires::Nothing,
            schema_of::<SpecPathParams>,
            spec_validate,
        ),
        spec(
            "spec_show",
            "Show behavioral blueprint",
            "Read the sealed Behavioral Blueprint (spec.bid.json) without touching Room 1 folders (investigation.bid/, capture/, reference/) or the original target.",
            "Read the clean-room blueprint the builder works from.",
            Toolset::Application,
            Effects::EVIDENCE,
            Requires::Nothing,
            schema_of::<ShowParams>,
            spec_show,
        ),
        spec(
            "spec_provenance_verify",
            "Verify clean-room provenance",
            "Verify clean-room-provenance.json hash integrity, cryptographic binding to spec.bid.json, zero-leak attestation status, and optional SHA-256 verification of output files under app/.",
            "Verify the clean-room paper trail proving Room 2 built only from the sealed blueprint.",
            Toolset::Application,
            Effects::EVIDENCE,
            Requires::Nothing,
            schema_of::<ProvenanceParams>,
            spec_provenance_verify,
        ),
    ]
}

#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompileParams {
    /// Optional workspace path (defaults to the active rebuild workspace, if attached).
    #[serde(default)]
    pub workspace: Option<String>,
    /// Optional neutral title for the blueprint.
    #[serde(default)]
    pub title: Option<String>,
    /// When true (default), verify zero leaks against the Room 1 ForbiddenLexicon and seal for Room 2.
    #[serde(default = "default_true")]
    pub seal_for_room2: bool,
    /// Optional extra paths, filenames, or hostnames to add to the ForbiddenLexicon.
    #[serde(default)]
    pub forbidden_terms: Vec<String>,
    #[serde(default)]
    pub detail: Detail,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SpecPathParams {
    /// Optional absolute path to a `spec.bid.json` file (defaults to active workspace).
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub detail: Detail,
}

#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ShowParams {
    /// Optional absolute path to a `spec.bid.json` file (defaults to active workspace).
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub detail: Detail,
}

#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProvenanceParams {
    /// Optional workspace path (defaults to the active rebuild workspace, if attached).
    #[serde(default)]
    pub workspace: Option<String>,
    /// Optional path to `clean-room-provenance.json`.
    #[serde(default)]
    pub provenance_path: Option<String>,
    /// Optional path to `spec.bid.json`.
    #[serde(default)]
    pub spec_path: Option<String>,
    /// When true, include SHA-256 digests of files under `app/` in the verification report.
    #[serde(default)]
    pub hash_app_outputs: bool,
    #[serde(default)]
    pub detail: Detail,
}

fn resolve_workspace(ctx: &Ctx<'_>, explicit: Option<&str>) -> Option<Workspace> {
    if let Some(p) = explicit {
        return Workspace::open(&PathBuf::from(p)).ok();
    }
    inbox(ctx).as_ref().and_then(workspace_of)
}

fn resolve_spec_path(ctx: &Ctx<'_>, explicit: Option<&str>) -> Result<PathBuf, ToolError> {
    if let Some(p) = explicit {
        let pb = PathBuf::from(p);
        if pb.is_dir() {
            return Ok(pb.join(SPEC_FILE));
        }
        return Ok(pb);
    }
    if let Some(ws) = inbox(ctx).as_ref().and_then(workspace_of) {
        return Ok(ws.spec_path());
    }
    if let Some(root) = ctx.session.project_root() {
        return Ok(root.join(SPEC_FILE));
    }
    Err(ToolError::invalid("No spec.bid.json path or open workspace provided.").with_remediation("Pass `path` or run inside a project workspace."))
}

fn read_blueprint(path: &Path) -> Result<(BehavioralBlueprint, Vec<u8>), ToolError> {
    let bytes = read_file_capped(path, MAX_SPEC_BYTES)?;
    let bp: BehavioralBlueprint = serde_json::from_slice(&bytes).map_err(|e| ToolError::new(ErrorCode::BadSettings, format!("{}: {e}", path.display())))?;
    if bp.version > SPEC_BID_VERSION {
        return Err(ToolError::unsupported(format!("spec.bid.json format {} is newer than supported version {SPEC_BID_VERSION}.", bp.version))
            .with_remediation("Update BreakItDown to read this blueprint."));
    }
    Ok((bp, bytes))
}

fn collect_room1_records(ctx: &Ctx<'_>, clean_room: bool) -> (Vec<Evidence>, Vec<Unknown>) {
    let mut by_id: BTreeMap<String, Evidence> = BTreeMap::new();
    for ev in ctx.session.ledger() {
        if !is_indexable_operation(&ev.operation) {
            continue;
        }
        if clean_room && (!ev.environment.clean_room || ev.carries_target_content) {
            continue;
        }
        by_id.insert(ev.id.clone(), ev.clone());
    }
    if let Some(proj) = &ctx.session.project {
        for stored in proj.evidence_files() {
            if by_id.contains_key(&stored.id) {
                continue;
            }
            if let Ok(ev) = proj.load_evidence(&stored.id)
                && is_indexable_operation(&ev.operation)
                && (!clean_room || (ev.environment.clean_room && !ev.carries_target_content))
            {
                by_id.insert(ev.id.clone(), ev);
            }
        }
    }
    let mut unknowns = Vec::new();
    for u in ctx.session.unknowns() {
        if clean_room {
            let cites_tainted = u.evidence_for.iter().chain(u.evidence_against.iter()).any(|id| !by_id.contains_key(id) && id.starts_with("ev_"));
            if cites_tainted {
                continue;
            }
        }
        unknowns.push(u.clone());
    }
    (by_id.into_values().collect(), unknowns)
}

fn hash_app_files(ws: &Workspace) -> Vec<OutputArtifactDigest> {
    let app = ws.app_dir();
    if !app.is_dir() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut stack = vec![app.clone()];
    while let Some(dir) = stack.pop() {
        if out.len() >= MAX_OUTPUT_FILES {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        let mut items: Vec<_> = rd.flatten().collect();
        items.sort_by_key(|e| e.file_name());
        for e in items {
            if out.len() >= MAX_OUTPUT_FILES {
                break;
            }
            let p = e.path();
            if ws.is_own_record(&p) {
                continue;
            }
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                let name = e.file_name().to_string_lossy().into_owned();
                if !matches!(name.as_str(), ".git" | "node_modules" | "target" | "dist") {
                    stack.push(p);
                }
            } else if ft.is_file()
                && let Ok(bytes) = read_file_capped(&p, MAX_OUTPUT_FILE_BYTES)
            {
                let rel = p.strip_prefix(&app).unwrap_or(&p).to_string_lossy().replace('\\', "/");
                out.push(OutputArtifactDigest { rel_path: rel, sha256: breakitdown_evidence::sha256_hex(&bytes), bytes: bytes.len() as u64 });
            }
        }
    }
    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    out
}

fn spec_compile(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: CompileParams = parse_params(params)?;
    let clean_room = ctx.session.clean_room();
    let ws = resolve_workspace(ctx, p.workspace.as_deref());

    // Never allow Clean room Room 2 to overwrite an already-sealed Two-Room blueprint.
    if clean_room && ws.as_ref().is_some_and(Workspace::has_sealed_two_room_spec) {
        return Err(ToolError::new(ErrorCode::FeatureMissing, "spec.bid.json is already sealed for Room 2 Clean Room and cannot be overwritten.")
            .with_remediation("Switch to Room 1 (Deep mode) only when intentionally recompiling a new specification.")
            .with_details(json!({"reason": "two_room_clean_room"})));
    }

    let (evidence, unknowns) = collect_room1_records(ctx, clean_room);
    let (graph, _) = EvidenceGraph::sync(None, clean_room, &evidence, &unknowns);

    let mut forbidden = p.forbidden_terms.clone();
    if let Some(ref w) = ws {
        match &w.manifest.target {
            TargetRef::Local { path } => forbidden.push(path.display().to_string()),
            TargetRef::Website { url } => forbidden.push(url.clone()),
            TargetRef::None => {}
        }
    }
    let lexicon = ForbiddenLexicon::from_room1(&evidence, &graph, &forbidden);
    let opts = CompileOptions {
        title: p.title.clone().unwrap_or_else(|| "Behavioral Blueprint".into()),
        seal_for_room2: p.seal_for_room2,
        ..CompileOptions::default()
    };

    let blueprint = compile_blueprint(&graph, &evidence, &unknowns, &lexicon, &opts)
        .map_err(|e| ToolError::new(ErrorCode::BadInput, e.to_string()).with_details(json!({"reason": "spec_compile_failed"})))?;
    let spec_bytes = serde_json::to_vec_pretty(&blueprint).map_err(|e| ToolError::internal(format!("serialising spec.bid.json: {e}")))?;

    let isolation_mode = if !clean_room && blueprint.sealed_for_room2 { IsolationMode::TwoRoomCleanRoom } else { IsolationMode::SingleRoomCleanRoom };
    let ev_ids: Vec<String> = evidence.iter().map(|e| e.id.clone()).collect();
    let output_artifacts = ws.as_ref().map(hash_app_files).unwrap_or_default();
    let provenance = CleanRoomProvenance::build(&blueprint, &spec_bytes, isolation_mode, &ev_ids, unknowns.len(), output_artifacts);
    let prov_bytes = serde_json::to_vec_pretty(&provenance).map_err(|e| ToolError::internal(format!("serialising clean-room-provenance.json: {e}")))?;

    let (spec_path, prov_path) = if let Some(ref w) = ws {
        write_atomic(&w.spec_path(), &spec_bytes)?;
        write_atomic(&w.provenance_path(), &prov_bytes)?;
        (Some(w.spec_path().display().to_string()), Some(w.provenance_path().display().to_string()))
    } else if let Some(root) = ctx.session.project_root() {
        let sp = root.join(SPEC_FILE);
        let pp = root.join(PROVENANCE_FILE);
        write_atomic(&sp, &spec_bytes)?;
        write_atomic(&pp, &prov_bytes)?;
        (Some(sp.display().to_string()), Some(pp.display().to_string()))
    } else {
        (None, None)
    };

    let summary = format!(
        "Compiled {} ({} clause(s), {} open assumption(s), {} sanitization violation(s), sealed={}).",
        &blueprint.spec_id[..blueprint.spec_id.len().min(15)],
        blueprint.clause_count(),
        blueprint.open_assumptions.len(),
        blueprint.sanitization_audit.violations,
        blueprint.sealed_for_room2
    );
    let ev = EvidenceBuilder::new(
        "spec_compile",
        Subject { kind: "behavioral_blueprint".into(), sha256: Some(provenance.spec_sha256.clone()), name: Some(SPEC_FILE.into()) },
        Environment::builtin(clean_room),
    )
    .params(params_json(&p))
    .result(json!({
        "spec_id": blueprint.spec_id,
        "provenance_id": provenance.provenance_id,
        "sealed_for_room2": blueprint.sealed_for_room2,
        "isolation_mode": isolation_mode,
        "clause_count": blueprint.clause_count(),
        "open_assumptions": blueprint.open_assumptions.len(),
        "sanitization_audit": blueprint.sanitization_audit,
        "spec_path": spec_path,
        "provenance_path": prov_path,
    }))
    .summary(summary)
    .confidence(Confidence::Derived)
    .authority(Authority::Reasoning)
    .coverage(Coverage::complete(blueprint.clause_count() as u64))
    .target_content(false)
    .build()?;
    detailed(ctx, ev, p.detail, json!({"spec_id": blueprint.spec_id, "sealed_for_room2": blueprint.sealed_for_room2}))
}

fn spec_validate(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SpecPathParams = parse_params(params)?;
    let path = resolve_spec_path(ctx, p.path.as_deref())?;
    let (bp, _) = read_blueprint(&path)?;
    let mut errors: Vec<String> = bp.validate().err().unwrap_or_default().into_iter().map(|e| e.to_string()).collect();
    let pattern_audit = scan_blueprint_patterns(&bp);
    if pattern_audit.violations > 0 {
        errors.push(format!("standalone pattern scan found {} violation(s)", pattern_audit.violations));
    }
    let valid = errors.is_empty();
    let summary = if valid {
        format!("spec.bid.json ({}) is valid: {} grounded clause(s), 0 leaks.", &bp.spec_id[..bp.spec_id.len().min(15)], bp.clause_count())
    } else {
        format!("spec.bid.json validation failed with {} error(s).", errors.len())
    };
    let ev = EvidenceBuilder::new(
        "spec_validate",
        Subject { kind: "behavioral_blueprint".into(), sha256: None, name: Some(SPEC_FILE.into()) },
        Environment::builtin(ctx.session.clean_room()),
    )
    .params(params_json(&p))
    .result(json!({
        "valid": valid,
        "spec_id": bp.spec_id,
        "sealed_for_room2": bp.sealed_for_room2,
        "clause_count": bp.clause_count(),
        "errors": errors,
        "pattern_audit": pattern_audit,
    }))
    .summary(summary)
    .confidence(Confidence::Derived)
    .authority(Authority::OurRun)
    .coverage(Coverage::complete(bp.clause_count() as u64))
    .target_content(false)
    .build()?;
    detailed(ctx, ev, p.detail, json!({"valid": valid, "spec_id": bp.spec_id}))
}

fn spec_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ShowParams = parse_params(params)?;
    let path = resolve_spec_path(ctx, p.path.as_deref())?;
    let (bp, bytes) = read_blueprint(&path)?;
    if !bp.verify_id() {
        return Err(ToolError::new(ErrorCode::EvidenceHashMismatch, format!("{} failed spec_id integrity check.", path.display())));
    }
    let sha = breakitdown_evidence::sha256_hex(&bytes);
    let summary = format!(
        "Behavioral blueprint {} (sealed={}, {} clause(s), {} open assumption(s)).",
        &bp.spec_id[..bp.spec_id.len().min(15)],
        bp.sealed_for_room2,
        bp.clause_count(),
        bp.open_assumptions.len()
    );
    let ev = EvidenceBuilder::new(
        "spec_show",
        Subject { kind: "behavioral_blueprint".into(), sha256: Some(sha), name: Some(SPEC_FILE.into()) },
        Environment::builtin(ctx.session.clean_room()),
    )
    .params(params_json(&p))
    .result(serde_json::to_value(&bp).map_err(|e| ToolError::internal(e.to_string()))?)
    .summary(summary)
    .confidence(Confidence::Observed)
    .authority(Authority::OurRun)
    .coverage(Coverage::complete(bp.clause_count() as u64))
    .target_content(false)
    .build()?;
    detailed(ctx, ev, p.detail, json!({"spec_id": bp.spec_id, "sealed_for_room2": bp.sealed_for_room2}))
}

fn spec_provenance_verify(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ProvenanceParams = parse_params(params)?;
    let ws = resolve_workspace(ctx, p.workspace.as_deref());
    let prov_path = p
        .provenance_path
        .as_deref()
        .map(PathBuf::from)
        .or_else(|| ws.as_ref().map(Workspace::provenance_path))
        .or_else(|| ctx.session.project_root().map(|r| r.join(PROVENANCE_FILE)))
        .ok_or_else(|| ToolError::invalid("No clean-room-provenance.json path or workspace provided."))?;
    let spec_path = p
        .spec_path
        .as_deref()
        .map(PathBuf::from)
        .or_else(|| ws.as_ref().map(Workspace::spec_path))
        .or_else(|| prov_path.parent().map(|d| d.join(SPEC_FILE)))
        .ok_or_else(|| ToolError::invalid("No spec.bid.json path or workspace provided."))?;

    let prov_bytes = read_file_capped(&prov_path, MAX_SPEC_BYTES)?;
    let prov: CleanRoomProvenance =
        serde_json::from_slice(&prov_bytes).map_err(|e| ToolError::new(ErrorCode::BadSettings, format!("{}: {e}", prov_path.display())))?;
    if prov.version > PROVENANCE_VERSION {
        return Err(ToolError::unsupported(format!(
            "clean-room-provenance.json format {} is newer than supported version {PROVENANCE_VERSION}.",
            prov.version
        )));
    }
    let (bp, spec_bytes) = read_blueprint(&spec_path)?;
    let actual_spec_sha = breakitdown_evidence::sha256_hex(&spec_bytes);

    let mut errors = Vec::new();
    if !prov.verify_id() {
        errors.push("provenance_id integrity check failed".to_string());
    }
    if !bp.verify_id() {
        errors.push("spec_id integrity check failed".to_string());
    }
    if prov.spec_id != bp.spec_id {
        errors.push(format!("spec_id mismatch between provenance ({}) and spec ({})", prov.spec_id, bp.spec_id));
    }
    if prov.spec_sha256 != actual_spec_sha {
        errors.push("spec_sha256 mismatch: spec.bid.json bytes changed after sealing".to_string());
    }
    if !bp.sealed_for_room2 {
        errors.push("spec.bid.json is not marked sealed_for_room2".to_string());
    }
    if let Err(err) = bp.validate() {
        errors.push(format!("spec.bid.json validation failed: {err:?}"));
    }
    if prov.room1_summary.sanitization_audit.violations > 0 {
        errors.push("provenance records non-zero sanitization violations".to_string());
    }
    if !prov.room2_policy.sealed || !prov.room2_policy.target_access_blocked {
        errors.push("provenance room2_policy is not sealed with target access blocked".to_string());
    }
    for att in &prov.verification_attestations {
        if !att.passed {
            errors.push(format!("verification attestation '{}' did not pass", att.check));
        }
    }
    let pattern_audit = scan_blueprint_patterns(&bp);
    if pattern_audit.violations > 0 {
        errors.push(format!("standalone leak scan found {} violation(s) in spec.bid.json", pattern_audit.violations));
    }

    let app_outputs = if p.hash_app_outputs { ws.as_ref().map(hash_app_files).unwrap_or_default() } else { Vec::new() };
    if p.hash_app_outputs && !prov.output_artifacts.is_empty() {
        let recorded: std::collections::BTreeMap<&str, &str> = prov.output_artifacts.iter().map(|a| (a.rel_path.as_str(), a.sha256.as_str())).collect();
        let actual: std::collections::BTreeMap<&str, &str> = app_outputs.iter().map(|a| (a.rel_path.as_str(), a.sha256.as_str())).collect();
        for (rel, exp_sha) in &recorded {
            match actual.get(rel) {
                Some(act_sha) if act_sha == exp_sha => {}
                Some(_) => errors.push(format!("output artifact hash mismatch for {rel}")),
                None => errors.push(format!("recorded output artifact missing from app/: {rel}")),
            }
        }
    }
    let verified = errors.is_empty();
    let summary = if verified {
        format!(
            "Clean-room provenance {} verified ({:?}, spec {} intact, 0 leaks).",
            &prov.provenance_id[..prov.provenance_id.len().min(16)],
            prov.isolation_mode,
            &bp.spec_id[..bp.spec_id.len().min(15)]
        )
    } else {
        format!("Clean-room provenance verification failed: {}.", errors.join("; "))
    };
    let mut b = EvidenceBuilder::new(
        "spec_provenance_verify",
        Subject { kind: "clean_room_provenance".into(), sha256: Some(actual_spec_sha), name: Some(PROVENANCE_FILE.into()) },
        Environment::builtin(ctx.session.clean_room()),
    )
    .params(params_json(&p))
    .result(json!({
        "verified": verified,
        "provenance_id": prov.provenance_id,
        "spec_id": prov.spec_id,
        "isolation_mode": prov.isolation_mode,
        "room1_evidence_count": prov.room1_summary.evidence_record_count,
        "room2_policy": prov.room2_policy,
        "attestations": prov.verification_attestations,
        "errors": errors,
        "app_outputs": app_outputs,
    }))
    .summary(summary)
    .confidence(Confidence::Derived)
    .authority(Authority::OurRun)
    .coverage(Coverage::complete(prov.verification_attestations.len() as u64))
    .target_content(false);
    if !verified {
        b = b.limitation(Limitation::new("provenance_mismatch", "One or more clean-room provenance invariants failed verification."));
    }
    detailed(ctx, b.build()?, p.detail, json!({"verified": verified, "provenance_id": prov.provenance_id}))
}
