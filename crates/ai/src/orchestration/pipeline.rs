//! End-to-end lock-safe specialist orchestration pipeline (`Analyst -> SpecArchitect -> Builder <-> DifferentialVerifier`).

use crate::agent::{ApiConversation, EngineHost, LoopConfig, ToolHost};
use crate::config::{AiConfig, BackendEntry};
use crate::orchestration::governor::{RefinementGovernor, failure_signature, hash_app_tree};
use crate::orchestration::slicer::{RoleScopedHost, infer_target_domains, slice_for_role};
use crate::{AgentEvent, AiHub, BackendKind, Conversation, cli_agents};
use breakitdown_engine::orchestration_schema::{
    ORCHESTRATION_REPORT_VERSION, OrchestrationReport, RefinementBudgetPolicy, RoleSliceSummary, RoundObservation, SpecialistRole, StageExecutionRecord,
    StopDecision,
};
use breakitdown_engine::project::write_atomic;
use breakitdown_engine::workspace::{ORCHESTRATION_REPORT_FILE, SPEC_FILE, VERIFIER_SUITE_FILE, Workspace};
use breakitdown_engine::{CallOptions, Caller, CancelToken, Engine, Session, Toolset};
use breakitdown_evidence::{ErrorCode, ToolError};
use breakitdown_evidence_graph::EvidenceGraph;
use breakitdown_platform::fs::read_file_capped;
use breakitdown_spec::BehavioralBlueprint;
use breakitdown_verifier::{CaseOutcome, VerificationGrade, suite};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024;
const STAGE_POLL_INTERVAL: Duration = Duration::from_millis(25);
const STAGE_TIMEOUT: Duration = Duration::from_secs(300);

/// Optional backend-name overrides per specialist role.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct SpecialistRouting {
    #[serde(default)]
    pub analyst: Option<String>,
    #[serde(default)]
    pub spec_architect: Option<String>,
    #[serde(default)]
    pub builder: Option<String>,
    #[serde(default)]
    pub differential_verifier: Option<String>,
    #[serde(default)]
    pub default_backend: Option<String>,
}

impl SpecialistRouting {
    pub fn backend_for(&self, role: SpecialistRole) -> Option<&str> {
        let specific = match role {
            SpecialistRole::Analyst => self.analyst.as_deref(),
            SpecialistRole::SpecArchitect => self.spec_architect.as_deref(),
            SpecialistRole::Builder => self.builder.as_deref(),
            SpecialistRole::DifferentialVerifier => self.differential_verifier.as_deref(),
        };
        specific.or(self.default_backend.as_deref())
    }
}

/// Request driving [`run_specialist_pipeline`].
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PipelineRunRequest {
    pub workspace: PathBuf,
    pub request: String,
    #[serde(default = "default_true")]
    pub clean_room: bool,
    #[serde(default)]
    pub policy: RefinementBudgetPolicy,
    #[serde(default)]
    pub routing: SpecialistRouting,
    #[serde(default)]
    pub context_budget_override: Option<u64>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub consent_granted: bool,
}

fn default_true() -> bool {
    true
}

fn read_json_optional<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    if !path.is_file() {
        return None;
    }
    let bytes = read_file_capped(path, MAX_ARTIFACT_BYTES).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Load the mode-appropriate evidence graph for Room 1 without ever leaking Deep state into Clean Room.
pub(crate) fn load_graph_for_mode(workspace: &Path, clean_room: bool) -> Option<EvidenceGraph> {
    let dir = workspace.join("investigation.bid").join("graph");
    let legacy_dir = workspace.join("investigation.cany").join("graph");
    let filename = if clean_room { "clean-evidence-graph.json" } else { "evidence-graph.json" };
    read_json_optional(&dir.join(filename)).or_else(|| read_json_optional(&legacy_dir.join(filename)))
}

/// Load `spec.bid.json` if present and return `(spec, sealed_for_room2)`.
pub(crate) fn load_spec_for_workspace(workspace: &Path) -> (Option<BehavioralBlueprint>, bool) {
    let spec: Option<BehavioralBlueprint> = read_json_optional(&workspace.join(SPEC_FILE));
    let sealed = spec.as_ref().is_some_and(|s| s.sealed_for_room2);
    (spec, sealed)
}

fn select_backend(cfg: &AiConfig, routing: &SpecialistRouting, role: SpecialistRole) -> Result<BackendEntry, ToolError> {
    if let Some(name) = routing.backend_for(role) {
        return cfg
            .get(name)
            .cloned()
            .ok_or_else(|| ToolError::new(ErrorCode::NotFound, format!("Configured AI backend '{name}' not found for role '{}'.", role.as_str())));
    }
    cfg.backends.iter().find(|e| e.config.enabled).cloned().ok_or_else(|| {
        ToolError::unavailable("No enabled AI backend is configured.").with_remediation("Add or enable a backend in Settings -> AI, or pass dry_run: true.")
    })
}

fn room_engine(base: &Engine, workspace: &Path, clean_room: bool, open_room1_investigation: bool) -> Arc<Engine> {
    let mut settings = base.try_session().map(|s| s.settings.clone()).unwrap_or_default();
    settings.deep_mode = !clean_room;
    let mut session = Session::new(settings);
    session.deep_for_run = Some(!clean_room);
    if open_room1_investigation
        && let Ok(ws) = Workspace::open(workspace)
        && let Ok(project) = breakitdown_engine::project::Project::open(&ws.investigation_dir())
    {
        session.project = Some(project);
    }
    Engine::shared(session, crate::tools())
}

fn summarize_slice(plan: &breakitdown_engine::orchestration_schema::RoleSlicePlan) -> RoleSliceSummary {
    RoleSliceSummary {
        role: plan.role,
        tier: plan.tier,
        context_budget_tokens: plan.context_budget_tokens,
        selected_tool_ids: plan.selected_tool_ids.clone(),
        tool_count: plan.selected_tool_ids.len(),
        available_tool_count: plan.available_tool_count,
        estimated_overhead_tokens: plan.estimated_overhead_tokens,
        graph_source: plan.graph_slice.source.clone(),
        graph_slice_bytes: plan.graph_slice.byte_len,
        clean_room: plan.clean_room,
        two_room_sealed: plan.two_room_sealed,
    }
}

struct StageTurnOutcome {
    text: String,
    tool_calls: u32,
    input_tokens: u64,
    output_tokens: u64,
    cost_usd: Option<f64>,
    succeeded: bool,
    error: Option<String>,
}

fn drain_conversation(conv: &mut dyn Conversation, consent_granted: bool, cancel: &CancelToken) -> StageTurnOutcome {
    let deadline = Instant::now() + STAGE_TIMEOUT;
    let mut text = String::new();
    let mut tool_calls = 0u32;
    let mut input_tokens = 0u64;
    let mut output_tokens = 0u64;
    let mut cost_usd: Option<f64> = Some(0.0);
    let mut succeeded = true;
    let mut error: Option<String> = None;
    let mut saw_done = false;

    while !saw_done {
        if cancel.is_cancelled() {
            conv.stop();
            succeeded = false;
            error = Some("Cancelled.".into());
            break;
        }
        if Instant::now() >= deadline {
            conv.stop();
            succeeded = false;
            error = Some("Specialist stage timed out.".into());
            break;
        }
        let events = conv.poll();
        if events.is_empty() && !conv.is_busy() {
            break;
        }
        for ev in events {
            match ev {
                AgentEvent::TextDelta { text: delta } => text.push_str(&delta),
                AgentEvent::ToolStarted { .. } => tool_calls = tool_calls.saturating_add(1),
                AgentEvent::ConsentNeeded { call_id, .. } => {
                    conv.answer_consent(&call_id, consent_granted);
                }
                AgentEvent::TurnDone { input_tokens: inp, output_tokens: out, cost_usd: c, .. } => {
                    input_tokens = input_tokens.saturating_add(inp);
                    output_tokens = output_tokens.saturating_add(out);
                    cost_usd = match (cost_usd, c) {
                        (Some(a), Some(b)) => Some(a + b),
                        _ => None,
                    };
                    saw_done = true;
                }
                AgentEvent::Error { message, .. } => {
                    succeeded = false;
                    error = Some(message);
                    saw_done = true;
                }
                _ => {}
            }
        }
        if !saw_done {
            std::thread::sleep(STAGE_POLL_INTERVAL);
        }
    }

    StageTurnOutcome { text, tool_calls, input_tokens, output_tokens, cost_usd, succeeded, error }
}

fn backend_kind_label(kind: BackendKind) -> &'static str {
    match kind {
        BackendKind::Anthropic => "anthropic",
        BackendKind::Openai => "openai",
        BackendKind::Openrouter => "openrouter",
        BackendKind::Gemini => "gemini",
        BackendKind::OpenaiCompatible => "openai_compatible",
        BackendKind::AgentCli => "agent_cli",
    }
}

/// Run the full graph-guided specialist pipeline and persist `checks/specialist-orchestration.json`.
pub fn run_specialist_pipeline(hub: &AiHub, req: PipelineRunRequest, cancel: CancelToken) -> Result<OrchestrationReport, ToolError> {
    if !req.workspace.is_dir() {
        return Err(ToolError::new(ErrorCode::NotFound, format!("Workspace directory does not exist: {}", req.workspace.display())));
    }

    // Snapshot AI config without holding any engine lock across network or subprocess calls.
    let ai_cfg = hub.engine.try_session().map(|s| AiConfig::from_table(&s.settings.ai)).transpose()?.unwrap_or_default();

    let (spec, two_room_sealed) = load_spec_for_workspace(&req.workspace);
    let room1_graph = load_graph_for_mode(&req.workspace, req.clean_room);
    let domains = infer_target_domains(room1_graph.as_ref(), spec.as_ref(), Some(&req.request));

    // Separate Room 1 and Room 2 engines guarantee zero in-memory cross-room contamination.
    let room1_engine = room_engine(&hub.engine, &req.workspace, req.clean_room, true);
    let mut room2_sealed = two_room_sealed;

    let governor = RefinementGovernor::new(req.policy.clone());
    let mut stages = Vec::new();
    let mut rounds: Vec<RoundObservation> = Vec::new();
    let mut notes = Vec::new();
    let mut final_grade = VerificationGrade::Unverified;
    let stop_decision: StopDecision;

    if req.dry_run {
        let room2_engine = room_engine(&hub.engine, &req.workspace, req.clean_room, !(req.clean_room && two_room_sealed));
        let budget = req.context_budget_override.filter(|&n| n > 0).unwrap_or(16_384);
        for role in SpecialistRole::ALL {
            let eng = if role.is_room1() { &room1_engine } else { &room2_engine };
            let g_ref = if req.clean_room && two_room_sealed && role.is_room2() { None } else { room1_graph.as_ref() };
            let (plan, _) = slice_for_role(eng.registry(), role, budget, req.clean_room, two_room_sealed, &domains, g_ref, spec.as_ref());
            stages.push(StageExecutionRecord {
                role,
                round: 1,
                backend: "dry_run".into(),
                backend_kind: "dry_run".into(),
                slice: summarize_slice(&plan),
                tool_calls: 0,
                input_tokens: 0,
                output_tokens: 0,
                cost_usd: Some(0.0),
                succeeded: true,
                duration_ms: 0,
                summary: format!(
                    "Planned {} tools (tier={}, overhead~{} tok).",
                    plan.selected_tool_ids.len(),
                    plan.tier.as_str(),
                    plan.estimated_overhead_tokens
                ),
                error: None,
            });
        }
        notes.push("Dry run: planned all four specialist slices without invoking any AI backend.".into());
        stop_decision = StopDecision::HaltedUnverifiedOracle { reason: "Dry run does not execute a differential verifier oracle.".into() };
    } else {
        // Room 1: Analyst -> SpecArchitect
        let mut last_summary = String::new();
        for role in [SpecialistRole::Analyst, SpecialistRole::SpecArchitect] {
            let entry = select_backend(&ai_cfg, &req.routing, role)?;
            let started = Instant::now();
            let (plan, stage_out) = execute_stage(
                hub,
                &room1_engine,
                &entry,
                role,
                &req,
                &domains,
                room1_graph.as_ref(),
                spec.as_ref(),
                two_room_sealed,
                &format!("Goal: {}\nPrevious stage summary: {}\nComplete your role cleanly and concisely.", req.request, last_summary),
                &cancel,
            )?;
            last_summary = stage_out.text.chars().take(400).collect();
            stages.push(StageExecutionRecord {
                role,
                round: 1,
                backend: entry.config.name.clone(),
                backend_kind: backend_kind_label(entry.config.kind).into(),
                slice: summarize_slice(&plan),
                tool_calls: stage_out.tool_calls,
                input_tokens: stage_out.input_tokens,
                output_tokens: stage_out.output_tokens,
                cost_usd: stage_out.cost_usd,
                succeeded: stage_out.succeeded,
                duration_ms: started.elapsed().as_millis() as u64,
                summary: stage_out.text.chars().take(240).collect(),
                error: stage_out.error,
            });
        }

        // Deterministically build the evidence graph and best-effort compile spec.bid.json before Room 2.
        if load_graph_for_mode(&req.workspace, req.clean_room).is_none()
            && let Err(e) = room1_engine.call("graph_build", json!({}), CallOptions::new(Caller::Agent))
        {
            notes.push(format!("graph_build failed before Room 2: {}", e.message));
        }
        if !req.workspace.join(SPEC_FILE).is_file()
            && let Err(e) =
                room1_engine.call("spec_compile", json!({"workspace": req.workspace, "seal_for_room2": req.clean_room}), CallOptions::new(Caller::Agent))
        {
            notes.push(format!("spec_compile failed before Room 2: {}", e.message));
        }

        // Reload spec.bid.json after SpecArchitect and build Room 2's engine strictly after sealing.
        let (spec_after, sealed_after) = load_spec_for_workspace(&req.workspace);
        let two_room_now = two_room_sealed || sealed_after;
        room2_sealed = two_room_now;
        let room2_engine = room_engine(&hub.engine, &req.workspace, req.clean_room, !(req.clean_room && two_room_now));
        let verifier_suite_cfg: Option<suite::VerifierSuiteConfig> = read_json_optional(&req.workspace.join(VERIFIER_SUITE_FILE));

        // Clear Room 1 free-text summary before crossing the Two-Room boundary into Room 2.
        if req.clean_room && two_room_now {
            last_summary.clear();
        }

        // Track Room 1 cost so governance budgets account for the entire pipeline.
        let room1_cost_sum: f64 = stages.iter().filter_map(|s| s.cost_usd.filter(|c| c.is_finite() && *c > 0.0)).sum();
        let room1_tokens: u64 = stages.iter().map(|s| s.input_tokens.saturating_add(s.output_tokens)).fold(0u64, u64::saturating_add);
        let _ = (room1_cost_sum, room1_tokens);

        // Room 2 bounded refinement loop: Builder -> DifferentialVerifier
        let mut round = 1u32;
        loop {
            let pre = governor.check_pre_round(round, &rounds);
            if pre.should_stop() {
                stop_decision = pre;
                break;
            }

            let builder_entry = select_backend(&ai_cfg, &req.routing, SpecialistRole::Builder)?;
            let b_started = Instant::now();
            let prev_note = if last_summary.is_empty() { "none" } else { last_summary.as_str() };
            let b_prompt = format!(
                "Round {round}. Goal: {}\nBuild or refine app/ strictly from the behavioral blueprint. Previous verification note: {}",
                req.request, prev_note
            );
            let (b_plan, b_out) = execute_stage(
                hub,
                &room2_engine,
                &builder_entry,
                SpecialistRole::Builder,
                &req,
                &domains,
                if req.clean_room && two_room_now { None } else { room1_graph.as_ref() },
                spec_after.as_ref(),
                two_room_now,
                &b_prompt,
                &cancel,
            )?;
            stages.push(StageExecutionRecord {
                role: SpecialistRole::Builder,
                round,
                backend: builder_entry.config.name.clone(),
                backend_kind: backend_kind_label(builder_entry.config.kind).into(),
                slice: summarize_slice(&b_plan),
                tool_calls: b_out.tool_calls,
                input_tokens: b_out.input_tokens,
                output_tokens: b_out.output_tokens,
                cost_usd: b_out.cost_usd,
                succeeded: b_out.succeeded,
                duration_ms: b_started.elapsed().as_millis() as u64,
                summary: b_out.text.chars().take(240).collect(),
                error: b_out.error,
            });

            let verifier_entry = select_backend(&ai_cfg, &req.routing, SpecialistRole::DifferentialVerifier)?;
            let v_started = Instant::now();
            let v_prompt = format!("Round {round}. Run available differential verification tools against app/ and report exact outcomes honestly.");
            let (v_plan, v_out) = execute_stage(
                hub,
                &room2_engine,
                &verifier_entry,
                SpecialistRole::DifferentialVerifier,
                &req,
                &domains,
                if req.clean_room && two_room_now { None } else { room1_graph.as_ref() },
                spec_after.as_ref(),
                two_room_now,
                &v_prompt,
                &cancel,
            )?;
            last_summary = v_out.text.chars().take(400).collect();
            stages.push(StageExecutionRecord {
                role: SpecialistRole::DifferentialVerifier,
                round,
                backend: verifier_entry.config.name.clone(),
                backend_kind: backend_kind_label(verifier_entry.config.kind).into(),
                slice: summarize_slice(&v_plan),
                tool_calls: v_out.tool_calls,
                input_tokens: v_out.input_tokens,
                output_tokens: v_out.output_tokens,
                cost_usd: v_out.cost_usd,
                succeeded: v_out.succeeded,
                duration_ms: v_started.elapsed().as_millis() as u64,
                summary: v_out.text.chars().take(240).collect(),
                error: v_out.error,
            });

            // Grounded oracle evaluation: only run an executable suite when verifier-suite.json exists.
            let (grade, score, oracle_verified, failed_ids, diffs_summary) = if let Some(ref cfg) = verifier_suite_cfg {
                let report = suite::run_suite(cfg, spec_after.as_ref(), !req.clean_room);
                let failed: Vec<String> =
                    report.cases.iter().filter(|c| matches!(c.outcome, CaseOutcome::Failed | CaseOutcome::Partial)).map(|c| c.id.clone()).collect();
                let summary = format!("{} failed, {} partial", report.cases_failed, report.cases_partial);
                (report.grade, report.overall_score, report.cases_total > 0, failed, summary)
            } else {
                (VerificationGrade::Unverified, None, false, Vec::new(), "no verifier-suite.json".into())
            };

            final_grade = grade;
            let round_tokens = b_out
                .input_tokens
                .saturating_add(b_out.output_tokens)
                .saturating_add(v_out.input_tokens)
                .saturating_add(v_out.output_tokens)
                .saturating_add(if round == 1 { room1_tokens } else { 0 });
            let round_cost = {
                let mut sum = 0.0f64;
                let mut any = false;
                for v in [b_out.cost_usd, v_out.cost_usd, (round == 1 && room1_cost_sum > 0.0).then_some(room1_cost_sum)].into_iter().flatten() {
                    any = true;
                    sum += v;
                }
                any.then_some(sum)
            };
            let obs = RoundObservation {
                round,
                grade,
                score,
                failure_signature: failure_signature(grade, &failed_ids, &diffs_summary),
                workspace_hash: hash_app_tree(&req.workspace.join("app")),
                cost_usd: round_cost,
                tokens_used: round_tokens,
                consent_granted: if req.consent_granted { Some(true) } else { None },
                oracle_verified,
            };
            let decision = governor.evaluate_after_round(&obs, &rounds);
            rounds.push(obs);
            if decision.should_stop() {
                stop_decision = decision;
                break;
            }
            round = round.saturating_add(1);
        }
    }

    let total_input_tokens = stages.iter().map(|s| s.input_tokens).fold(0u64, u64::saturating_add);
    let total_output_tokens = stages.iter().map(|s| s.output_tokens).fold(0u64, u64::saturating_add);
    let total_cost_usd = {
        let mut sum = 0.0f64;
        let mut any = false;
        for s in &stages {
            if let Some(c) = s.cost_usd {
                any = true;
                sum += c;
            }
        }
        any.then_some(sum)
    };

    let mut report = OrchestrationReport {
        version: ORCHESTRATION_REPORT_VERSION,
        report_id: String::new(),
        clean_room: req.clean_room,
        two_room_sealed: room2_sealed,
        domains,
        policy: req.policy,
        final_grade,
        stop_decision,
        stages,
        rounds,
        total_input_tokens,
        total_output_tokens,
        total_cost_usd,
        notes,
    };
    report.finalize();

    let checks_dir = req.workspace.join("checks");
    let _ = std::fs::create_dir_all(&checks_dir);
    let report_path = checks_dir.join(ORCHESTRATION_REPORT_FILE);
    let encoded = serde_json::to_vec_pretty(&report).map_err(|e| ToolError::internal(format!("Failed to serialize orchestration report: {e}")))?;
    write_atomic(&report_path, &encoded)?;

    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn execute_stage(
    hub: &AiHub,
    engine: &Arc<Engine>,
    entry: &BackendEntry,
    role: SpecialistRole,
    req: &PipelineRunRequest,
    domains: &[breakitdown_engine::orchestration_schema::TargetDomain],
    graph: Option<&EvidenceGraph>,
    spec: Option<&BehavioralBlueprint>,
    two_room_sealed: bool,
    user_prompt: &str,
    cancel: &CancelToken,
) -> Result<(breakitdown_engine::orchestration_schema::RoleSlicePlan, StageTurnOutcome), ToolError> {
    let default_budget = entry.options.context_tokens.filter(|&n| n > 0).unwrap_or_else(|| if crate::runs_here(&entry.config) { 16_384 } else { 64_000 });
    let budget = req.context_budget_override.filter(|&n| n > 0).unwrap_or(default_budget);
    let (plan, defs) = slice_for_role(engine.registry(), role, budget, req.clean_room, two_room_sealed, domains, graph, spec);
    let allowed: BTreeSet<String> = plan.selected_tool_ids.iter().cloned().collect();

    if entry.config.kind == BackendKind::AgentCli {
        let cli_project = if req.clean_room && two_room_sealed && role.is_room2() {
            let app_dir = req.workspace.join("app");
            let _ = std::fs::create_dir_all(&app_dir);
            app_dir
        } else {
            req.workspace.clone()
        };
        let mut cli_spec = cli_agents::CliSpec::new(entry.config.clone(), entry.options.clone(), false, Some(cli_project));
        cli_spec.deep = !req.clean_room;
        cli_spec.preamble = Some(plan.system_prompt.clone());
        cli_spec.allowed_tools = Some(allowed.clone());
        let mut conv: Box<dyn Conversation> = if role == SpecialistRole::Builder {
            let inbox_dir = req.workspace.join("inbox");
            cli_spec.builder = Some(cli_agents::Builder {
                investigation: if req.clean_room && two_room_sealed { None } else { Some(req.workspace.join("investigation.bid")) },
                inbox: inbox_dir.clone(),
            });
            let clean_room = req.clean_room;
            let auto_mode = req.consent_granted;
            let cancel_for_approver = cancel.clone();
            let approver: cli_agents::acp::Approver = Arc::new(move |tool: &str, input: &serde_json::Value| {
                let inbox = inbox_dir.is_dir().then(|| breakitdown_engine::inbox::Inbox::new(inbox_dir.clone()));
                matches!(
                    breakitdown_engine::tools::interaction_tools::approve_with(
                        inbox,
                        auto_mode,
                        clean_room,
                        tool,
                        input,
                        &|| cancel_for_approver.is_cancelled(),
                        &mut || {},
                    ),
                    Ok(Ok(()))
                )
            });
            cli_agents::builder_conversation(cli_spec, approver)
        } else {
            cli_agents::conversation(cli_spec)
        };
        conv.send(user_prompt);
        let outcome = drain_conversation(conv.as_mut(), req.consent_granted, cancel);
        return Ok((plan, outcome));
    }

    let slot = hub.build_model(entry)?;
    let scoped: Arc<dyn ToolHost> = Arc::new(RoleScopedHost::new(Arc::new(EngineHost(engine.clone())), role, allowed));
    let loop_cfg = LoopConfig {
        beginner: false,
        deep: !req.clean_room,
        context_tokens: budget,
        project: Some(req.workspace.clone()),
        fixed_tools: Some(defs),
        custom_system_prompt: Some(plan.system_prompt.clone()),
        ..LoopConfig::default()
    };
    let enabled: BTreeSet<Toolset> = Toolset::ALL.into_iter().collect();
    let mut conv = ApiConversation::start_with(scoped, vec![slot], loop_cfg, enabled)?;
    conv.send(user_prompt);
    let outcome = drain_conversation(&mut conv, req.consent_granted, cancel);
    Ok((plan, outcome))
}
