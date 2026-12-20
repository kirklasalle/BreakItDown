//! Persisted schema types for Stage S7 Graph-Guided Specialist & Local-Model Orchestration.
//!
//! Lives in `L4` (`breakitdown-engine`) so `xtask schemas` generates
//! `docs/schemas/specialist-orchestration.schema.json` without depending on `breakitdown-ai` (`L5`),
//! and so UI, CLI, MCP, and AI orchestration share one canonical report contract.

use breakitdown_evidence::{canonical_json, sha256_hex};
use breakitdown_verifier::VerificationGrade;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Current persisted format version of `checks/specialist-orchestration.json`.
pub const ORCHESTRATION_REPORT_VERSION: u32 = 1;

/// Specialist role in the graph-guided orchestration pipeline.
///
/// Separation of duties is enforced across rooms:
/// - Room 1 (`Study`): [`SpecialistRole::Analyst`], [`SpecialistRole::SpecArchitect`].
/// - Room 2 (`Clean-Room Build & Verify`): [`SpecialistRole::Builder`], [`SpecialistRole::DifferentialVerifier`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SpecialistRole {
    Analyst,
    SpecArchitect,
    Builder,
    DifferentialVerifier,
}

impl SpecialistRole {
    pub const ALL: [SpecialistRole; 4] =
        [SpecialistRole::Analyst, SpecialistRole::SpecArchitect, SpecialistRole::Builder, SpecialistRole::DifferentialVerifier];

    pub fn as_str(self) -> &'static str {
        match self {
            SpecialistRole::Analyst => "analyst",
            SpecialistRole::SpecArchitect => "spec_architect",
            SpecialistRole::Builder => "builder",
            SpecialistRole::DifferentialVerifier => "differential_verifier",
        }
    }

    pub fn is_room1(self) -> bool {
        matches!(self, SpecialistRole::Analyst | SpecialistRole::SpecArchitect)
    }

    pub fn is_room2(self) -> bool {
        matches!(self, SpecialistRole::Builder | SpecialistRole::DifferentialVerifier)
    }
}

/// Context-budget tier controlling tool-list caps and graph-slice byte budgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ContextBudgetTier {
    /// Local models with `<= 16_384` input-token budget (e.g. Ollama 8k-16k windows).
    CompactLocal,
    /// Local or medium-context models between `16_385` and `49_151` tokens.
    StandardLocal,
    /// Extended/cloud models at or above `49_152` tokens (`FULL_TOOLS_BUDGET`).
    Extended,
}

impl ContextBudgetTier {
    pub fn as_str(self) -> &'static str {
        match self {
            ContextBudgetTier::CompactLocal => "compact_local",
            ContextBudgetTier::StandardLocal => "standard_local",
            ContextBudgetTier::Extended => "extended",
        }
    }

    pub fn max_tools(self) -> usize {
        match self {
            ContextBudgetTier::CompactLocal => 16,
            ContextBudgetTier::StandardLocal => 28,
            ContextBudgetTier::Extended => 96,
        }
    }

    pub fn max_slice_bytes(self) -> usize {
        match self {
            ContextBudgetTier::CompactLocal => 2_048,
            ContextBudgetTier::StandardLocal => 6_144,
            ContextBudgetTier::Extended => 16_384,
        }
    }
}

/// Inferred target family used to rank domain-relevant tools during slicing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TargetDomain {
    Web,
    Cli,
    Desktop,
    HttpApi,
    Format,
    NativeBinary,
    Managed,
    Mobile,
    Firmware,
    Database,
    General,
}

impl TargetDomain {
    pub fn as_str(self) -> &'static str {
        match self {
            TargetDomain::Web => "web",
            TargetDomain::Cli => "cli",
            TargetDomain::Desktop => "desktop",
            TargetDomain::HttpApi => "http_api",
            TargetDomain::Format => "format",
            TargetDomain::NativeBinary => "native_binary",
            TargetDomain::Managed => "managed",
            TargetDomain::Mobile => "mobile",
            TargetDomain::Firmware => "firmware",
            TargetDomain::Database => "database",
            TargetDomain::General => "general",
        }
    }
}

/// Compact digest of a single evidence-graph node included in a role's context slice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GraphNodeDigest {
    pub id: String,
    pub kind: String,
    pub layer: String,
    pub label: String,
    pub confidence: String,
}

/// Compact digest of one cross-layer causal flow path included in a role's context slice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GraphFlowDigest {
    pub story: String,
    pub min_confidence: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers_crossed: Vec<String>,
}

/// Bounded context payload injected into one specialist role prompt.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GraphContextSlice {
    /// `"evidence_graph"`, `"clean_evidence_graph"`, `"sealed_spec_bid"`, or `"none"`.
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    pub clean_room_only: bool,
    pub byte_len: usize,
    pub byte_budget: usize,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<GraphNodeDigest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flows: Vec<GraphFlowDigest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_questions: Vec<String>,
    pub rendered: String,
}

/// Serializable summary of a [`RoleSlicePlan`] stored inside [`OrchestrationReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RoleSliceSummary {
    pub role: SpecialistRole,
    pub tier: ContextBudgetTier,
    pub context_budget_tokens: u64,
    pub selected_tool_ids: Vec<String>,
    pub tool_count: usize,
    pub available_tool_count: usize,
    pub estimated_overhead_tokens: u64,
    pub graph_source: String,
    pub graph_slice_bytes: usize,
    pub clean_room: bool,
    pub two_room_sealed: bool,
}

/// Full role-slice preview returned by `ai_specialist_slice_preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RoleSlicePlan {
    pub role: SpecialistRole,
    pub tier: ContextBudgetTier,
    pub context_budget_tokens: u64,
    pub clean_room: bool,
    pub two_room_sealed: bool,
    pub domains: Vec<TargetDomain>,
    pub selected_tool_ids: Vec<String>,
    pub dropped_tool_count: usize,
    pub available_tool_count: usize,
    pub estimated_overhead_tokens: u64,
    pub system_prompt: String,
    pub graph_slice: GraphContextSlice,
}

/// Consent policy controlling whether the refinement governor may advance into another round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConsentRoundPolicy {
    #[default]
    AutoContinue,
    AskEachRound,
    RefuseAdditional,
}

/// Bounded budget and stuck-loop policy enforced by the `RefinementGovernor`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RefinementBudgetPolicy {
    pub max_rounds: u32,
    pub plateau_rounds: u32,
    pub max_repeated_failures: u32,
    pub max_no_edit_rounds: u32,
    pub min_score_delta: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_total_cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_round_cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_total_tokens: Option<u64>,
    #[serde(default)]
    pub consent_policy: ConsentRoundPolicy,
}

impl Default for RefinementBudgetPolicy {
    fn default() -> Self {
        Self {
            max_rounds: 6,
            plateau_rounds: 2,
            max_repeated_failures: 2,
            max_no_edit_rounds: 2,
            min_score_delta: 0.5,
            max_total_cost_usd: None,
            max_round_cost_usd: None,
            max_total_tokens: None,
            consent_policy: ConsentRoundPolicy::AutoContinue,
        }
    }
}

/// One completed refinement round observed by the `RefinementGovernor`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RoundObservation {
    pub round: u32,
    pub grade: VerificationGrade,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    pub failure_signature: String,
    pub workspace_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<f64>,
    pub tokens_used: u64,
    /// `Some(false)` means consent was explicitly refused; `None` means consent was not yet asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_granted: Option<bool>,
    /// True only when an executable differential verifier oracle actually ran and verified the build.
    pub oracle_verified: bool,
}

/// Deterministic decision emitted by `RefinementGovernor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StopDecision {
    Continue,
    ConvergedVerifiedPass { reason: String },
    HaltedUnverifiedOracle { reason: String },
    StuckScorePlateau { rounds: u32, reason: String },
    StuckRepeatedFailures { signature: String, count: u32, reason: String },
    StuckNoWorkspaceEdits { rounds: u32, reason: String },
    CostBudgetExhausted { spent_millicents: u64, limit_millicents: u64, reason: String },
    RoundCostExceeded { round_millicents: u64, limit_millicents: u64, reason: String },
    TokenBudgetExhausted { used_tokens: u64, limit_tokens: u64, reason: String },
    ConsentRefused { reason: String },
    MaxRoundsReached { max_rounds: u32, reason: String },
}

impl StopDecision {
    pub fn should_stop(&self) -> bool {
        !matches!(self, StopDecision::Continue)
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            StopDecision::Continue => "continue",
            StopDecision::ConvergedVerifiedPass { .. } => "converged_verified_pass",
            StopDecision::HaltedUnverifiedOracle { .. } => "halted_unverified_oracle",
            StopDecision::StuckScorePlateau { .. } => "stuck_score_plateau",
            StopDecision::StuckRepeatedFailures { .. } => "stuck_repeated_failures",
            StopDecision::StuckNoWorkspaceEdits { .. } => "stuck_no_workspace_edits",
            StopDecision::CostBudgetExhausted { .. } => "cost_budget_exhausted",
            StopDecision::RoundCostExceeded { .. } => "round_cost_exceeded",
            StopDecision::TokenBudgetExhausted { .. } => "token_budget_exhausted",
            StopDecision::ConsentRefused { .. } => "consent_refused",
            StopDecision::MaxRoundsReached { .. } => "max_rounds_reached",
        }
    }
}

/// Execution telemetry for one specialist stage invocation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct StageExecutionRecord {
    pub role: SpecialistRole,
    pub round: u32,
    pub backend: String,
    pub backend_kind: String,
    pub slice: RoleSliceSummary,
    pub tool_calls: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<f64>,
    pub succeeded: bool,
    pub duration_ms: u64,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Versioned, content-addressed orchestration report persisted to `checks/specialist-orchestration.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct OrchestrationReport {
    pub version: u32,
    /// Content-addressed `so_<64 hex>` digest over the canonical report payload.
    pub report_id: String,
    pub clean_room: bool,
    pub two_room_sealed: bool,
    pub domains: Vec<TargetDomain>,
    pub policy: RefinementBudgetPolicy,
    pub final_grade: VerificationGrade,
    pub stop_decision: StopDecision,
    pub stages: Vec<StageExecutionRecord>,
    pub rounds: Vec<RoundObservation>,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl OrchestrationReport {
    /// Compute the deterministic `so_<64 hex>` digest excluding `report_id`.
    pub fn compute_id(&self) -> String {
        let payload = json!({
            "version": self.version,
            "clean_room": self.clean_room,
            "two_room_sealed": self.two_room_sealed,
            "domains": self.domains,
            "policy": self.policy,
            "final_grade": self.final_grade,
            "stop_decision": self.stop_decision,
            "stages": self.stages,
            "rounds": self.rounds,
            "total_input_tokens": self.total_input_tokens,
            "total_output_tokens": self.total_output_tokens,
            "total_cost_usd": self.total_cost_usd,
            "notes": self.notes,
        });
        let digest = sha256_hex(canonical_json(&payload).as_bytes());
        format!("so_{digest}")
    }

    /// True when `report_id` matches [`Self::compute_id`].
    pub fn verify_id(&self) -> bool {
        self.report_id == self.compute_id()
    }

    /// Stamp `version` and `report_id` in place.
    pub fn finalize(&mut self) {
        self.version = ORCHESTRATION_REPORT_VERSION;
        self.report_id = self.compute_id();
    }
}

/// Generate the Draft 2020-12 JSON Schema for `checks/specialist-orchestration.json`.
pub fn specialist_orchestration_schema() -> String {
    let schema = schemars::schema_for!(OrchestrationReport);
    serde_json::to_string_pretty(&schema)
        .map(|mut s| {
            s.push('\n');
            s
        })
        .unwrap_or_else(|_| "{}\n".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orchestration_report_id_is_deterministic_and_tamper_evident() {
        let mut r = OrchestrationReport {
            version: 0,
            report_id: String::new(),
            clean_room: true,
            two_room_sealed: true,
            domains: vec![TargetDomain::Cli],
            policy: RefinementBudgetPolicy::default(),
            final_grade: VerificationGrade::Unverified,
            stop_decision: StopDecision::HaltedUnverifiedOracle { reason: "no verifier".into() },
            stages: Vec::new(),
            rounds: Vec::new(),
            total_input_tokens: 120,
            total_output_tokens: 45,
            total_cost_usd: Some(0.0),
            notes: vec!["ok".into()],
        };
        r.finalize();
        assert!(r.report_id.starts_with("so_") && r.report_id.len() == 67);
        assert!(r.verify_id());
        r.total_output_tokens = 46;
        assert!(!r.verify_id());
    }

    #[test]
    fn role_rooms_enforce_separation_of_duties() {
        assert!(SpecialistRole::Analyst.is_room1() && !SpecialistRole::Analyst.is_room2());
        assert!(SpecialistRole::SpecArchitect.is_room1() && !SpecialistRole::SpecArchitect.is_room2());
        assert!(SpecialistRole::Builder.is_room2() && !SpecialistRole::Builder.is_room1());
        assert!(SpecialistRole::DifferentialVerifier.is_room2() && !SpecialistRole::DifferentialVerifier.is_room1());
    }
}
