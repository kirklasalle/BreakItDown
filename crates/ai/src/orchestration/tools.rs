//! Headless `ai_specialist_*` tools registered into `breakitdown_ai::tools()`.

use crate::AiHub;
use crate::orchestration::governor::RefinementGovernor;
use crate::orchestration::pipeline::{PipelineRunRequest, SpecialistRouting, load_graph_for_mode, load_spec_for_workspace, run_specialist_pipeline};
use crate::orchestration::slicer::{infer_target_domains, slice_for_role};
use breakitdown_engine::orchestration_schema::{RefinementBudgetPolicy, RoundObservation, SpecialistRole};
use breakitdown_engine::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use breakitdown_evidence::{ErrorCode, ToolError};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::PathBuf;

/// Tool specs for Stage S7 graph-guided specialist orchestration.
pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: "ai_specialist_slice_preview",
            title: "Preview specialist tool slice",
            summary: "Preview the graph-guided, context-budgeted tool allowlist, estimated token overhead, target domains, and bounded context slice for one specialist role (analyst, spec_architect, builder, or differential_verifier) honoring Clean-Room and Two-Room isolation.",
            beginner: "Shows the exact focused tools and context one AI specialist will receive.",
            toolset: Toolset::Setup,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<SlicePreviewParams>,
            run: ai_specialist_slice_preview,
        },
        ToolSpec {
            id: "ai_specialist_budget_evaluate",
            title: "Evaluate refinement budget",
            summary: "Run the deterministic RefinementGovernor over a budget policy and completed round observations to decide whether to continue or halt (converged_verified_pass, halted_unverified_oracle, stuck_score_plateau, stuck_repeated_failures, stuck_no_workspace_edits, cost/token cap, consent_refused, or max_rounds_reached).",
            beginner: "Checks whether the AI should run another refinement round or stop.",
            toolset: Toolset::Setup,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<BudgetEvaluateParams>,
            run: ai_specialist_budget_evaluate,
        },
        ToolSpec {
            id: "ai_specialist_pipeline_run",
            title: "Run specialist orchestration",
            summary: "Execute (or dry_run) the graph-guided specialist pipeline (Analyst -> SpecArchitect -> Builder <-> DifferentialVerifier) with Two-Room Clean-Room isolation and bounded RefinementGovernor stops, persisting checks/specialist-orchestration.json.",
            beginner: "Runs the team of focused AI specialists with strict budget and clean-room guards.",
            toolset: Toolset::Projects,
            effects: Effects::LAUNCHES_PROCESS.union(Effects::ACCESSES_NETWORK).union(Effects::WRITES_FILESYSTEM).union(Effects::EXECUTES_FOREIGN_CODE),
            requires: Requires::Nothing,
            input_schema: schema_of::<PipelineRunParams>,
            run: ai_specialist_pipeline_run,
        },
    ]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SlicePreviewParams {
    role: SpecialistRole,
    #[serde(default = "default_budget")]
    context_budget_tokens: u64,
    #[serde(default)]
    workspace: Option<PathBuf>,
    #[serde(default)]
    request: Option<String>,
    #[serde(default)]
    clean_room: Option<bool>,
}

fn default_budget() -> u64 {
    16_384
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct BudgetEvaluateParams {
    #[serde(default)]
    policy: RefinementBudgetPolicy,
    #[serde(default)]
    observations: Vec<RoundObservation>,
    #[serde(default)]
    next_round: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct PipelineRunParams {
    workspace: PathBuf,
    request: String,
    #[serde(default)]
    clean_room: Option<bool>,
    #[serde(default)]
    policy: RefinementBudgetPolicy,
    #[serde(default)]
    routing: SpecialistRouting,
    #[serde(default)]
    context_budget_override: Option<u64>,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    consent_granted: bool,
}

fn ai_specialist_slice_preview(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SlicePreviewParams = parse_params(params)?;
    if ctx.session.clean_room() && p.clean_room == Some(false) {
        return Err(ToolError::new(ErrorCode::FeatureMissing, "Cannot disable Clean room in a Clean room session.")
            .with_remediation("Turn on Deep mode in Settings or pass --deep on the CLI."));
    }
    let clean_room = p.clean_room.unwrap_or_else(|| ctx.session.clean_room());
    let ws = p.workspace.or_else(|| ctx.session.project.as_ref().map(|pr| pr.root.clone()));
    let (spec, two_room_sealed) = ws.as_deref().map(load_spec_for_workspace).unwrap_or((None, false));
    let graph = ws.as_deref().and_then(|dir| load_graph_for_mode(dir, clean_room));
    let domains = infer_target_domains(graph.as_ref(), spec.as_ref(), p.request.as_deref());
    let reg = breakitdown_engine::Registry::new(crate::tools());
    let engine_reg = breakitdown_engine::Registry::with_all_tools();
    let mut merged = engine_reg.all().to_vec();
    for s in reg.all() {
        merged.push(*s);
    }
    let full_reg = breakitdown_engine::Registry::new(merged);
    let g_ref = if clean_room && two_room_sealed && p.role.is_room2() { None } else { graph.as_ref() };
    let (plan, _) = slice_for_role(&full_reg, p.role, p.context_budget_tokens, clean_room, two_room_sealed, &domains, g_ref, spec.as_ref());
    Ok(ToolOutput::Value(serde_json::to_value(&plan).map_err(|e| ToolError::internal(e.to_string()))?))
}

fn ai_specialist_budget_evaluate(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: BudgetEvaluateParams = parse_params(params)?;
    let gov = RefinementGovernor::new(p.policy);
    let decision = if let Some(next_round) = p.next_round {
        gov.check_pre_round(next_round, &p.observations)
    } else if let Some((last, prior)) = p.observations.split_last() {
        gov.evaluate_after_round(last, prior)
    } else {
        gov.check_pre_round(1, &[])
    };
    Ok(ToolOutput::Value(json!({
        "decision": decision,
        "should_stop": decision.should_stop(),
        "kind": decision.kind_name(),
    })))
}

fn ai_specialist_pipeline_run(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: PipelineRunParams = parse_params(params)?;
    if ctx.session.clean_room() && p.clean_room == Some(false) {
        return Err(ToolError::new(ErrorCode::FeatureMissing, "Cannot disable Clean room in a Clean room session.")
            .with_remediation("Turn on Deep mode in Settings or pass --deep on the CLI."));
    }
    let clean_room = p.clean_room.unwrap_or_else(|| ctx.session.clean_room());
    let settings = ctx.session.settings.clone();
    let mut session = breakitdown_engine::Session::new(settings);
    session.deep_for_run = Some(!clean_room);
    let engine = breakitdown_engine::Engine::shared(session, crate::tools());
    let hub = AiHub::new(engine);
    let req = PipelineRunRequest {
        workspace: p.workspace,
        request: p.request,
        clean_room,
        policy: p.policy,
        routing: p.routing,
        context_budget_override: p.context_budget_override,
        dry_run: p.dry_run,
        consent_granted: p.consent_granted,
    };
    let report = run_specialist_pipeline(&hub, req, ctx.cancel.clone())?;
    Ok(ToolOutput::Value(serde_json::to_value(&report).map_err(|e| ToolError::internal(e.to_string()))?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use breakitdown_engine::{CallOptions, Caller, Engine, Session};

    #[test]
    fn specialist_tools_refuse_disabling_clean_room_in_clean_room_session() {
        let mut session = Session::new(breakitdown_engine::Settings::default());
        session.deep_for_run = Some(false);
        let engine = Engine::shared(session, crate::tools());

        let preview_err =
            engine.call("ai_specialist_slice_preview", json!({"role": "analyst", "clean_room": false}), CallOptions::new(Caller::Mcp)).unwrap_err();
        assert_eq!(preview_err.code, ErrorCode::FeatureMissing);

        let run_err = engine
            .call(
                "ai_specialist_pipeline_run",
                json!({"workspace": ".", "request": "test", "clean_room": false, "dry_run": true}),
                CallOptions::new(Caller::Mcp).with_consent(breakitdown_engine::Consent::Granted),
            )
            .unwrap_err();
        assert_eq!(run_err.code, ErrorCode::FeatureMissing);
    }
}
