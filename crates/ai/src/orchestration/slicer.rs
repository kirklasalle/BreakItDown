//! Graph-guided context slicing, budget-tiered tool selection, and `RoleScopedHost`.

use crate::agent::{FULL_TOOLS_BUDGET, ToolHost, clean_schema};
use crate::context;
use crate::model::ToolDef;
use crate::orchestration::roles::{build_role_system_prompt, priority_tools, role_allows_tool};
use breakitdown_engine::orchestration_schema::{
    ContextBudgetTier, GraphContextSlice, GraphFlowDigest, GraphNodeDigest, RoleSlicePlan, SpecialistRole, TargetDomain,
};
use breakitdown_engine::{CancelToken, Registry, ToolOutput, Toolset};
use breakitdown_evidence::{ErrorCode, ToolError};
use breakitdown_evidence_graph::query::{self, TraceFlowOptions};
use breakitdown_evidence_graph::{EvidenceGraph, NodeKind};
use breakitdown_spec::BehavioralBlueprint;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

/// Map an input-token context budget to a deterministic [`ContextBudgetTier`].
pub fn tier_for_budget(budget_tokens: u64) -> ContextBudgetTier {
    if budget_tokens <= 16_384 {
        ContextBudgetTier::CompactLocal
    } else if budget_tokens < FULL_TOOLS_BUDGET {
        ContextBudgetTier::StandardLocal
    } else {
        ContextBudgetTier::Extended
    }
}

/// Infer active target domains from the evidence graph, behavioral blueprint, and user request.
pub fn infer_target_domains(graph: Option<&EvidenceGraph>, spec: Option<&BehavioralBlueprint>, request: Option<&str>) -> Vec<TargetDomain> {
    let mut domains = BTreeSet::new();

    if let Some(g) = graph {
        for n in &g.nodes {
            match n.layer.as_str() {
                "ui" => {
                    domains.insert(TargetDomain::Web);
                    domains.insert(TargetDomain::Desktop);
                }
                "js" => {
                    domains.insert(TargetDomain::Web);
                }
                "api" | "network" | "ipc" => {
                    domains.insert(TargetDomain::HttpApi);
                }
                "storage" => {
                    domains.insert(TargetDomain::Database);
                }
                "native" => {
                    domains.insert(TargetDomain::NativeBinary);
                }
                "firmware" => {
                    domains.insert(TargetDomain::Firmware);
                }
                _ => {}
            }
            if n.kind == NodeKind::Endpoint {
                domains.insert(TargetDomain::HttpApi);
            } else if n.kind == NodeKind::UiState {
                domains.insert(TargetDomain::Web);
            } else if n.kind == NodeKind::DataSchema {
                domains.insert(TargetDomain::Format);
            }
        }
    }

    if let Some(s) = spec {
        if !s.contracts.cli.is_empty() {
            domains.insert(TargetDomain::Cli);
        }
        if !s.contracts.http.is_empty() {
            domains.insert(TargetDomain::HttpApi);
        }
        if !s.contracts.storage.is_empty() {
            domains.insert(TargetDomain::Database);
        }
        if !s.state_machines.is_empty() {
            domains.insert(TargetDomain::Desktop);
        }
    }

    if let Some(req) = request {
        let lower = req.to_ascii_lowercase();
        if lower.contains("website") || lower.contains("web ") || lower.contains("http://") || lower.contains("https://") || lower.contains("browser") {
            domains.insert(TargetDomain::Web);
        }
        if lower.contains("cli") || lower.contains("command-line") || lower.contains("command line") {
            domains.insert(TargetDomain::Cli);
        }
        if lower.contains("api") || lower.contains("rest") || lower.contains("graphql") || lower.contains("json-rpc") {
            domains.insert(TargetDomain::HttpApi);
        }
        if lower.contains("desktop") || lower.contains("gui") || lower.contains("window") {
            domains.insert(TargetDomain::Desktop);
        }
        if lower.contains("apk") || lower.contains("android") || lower.contains("mobile") || lower.contains("ios") {
            domains.insert(TargetDomain::Mobile);
        }
        if lower.contains("firmware") || lower.contains("rom") || lower.contains("embedded") {
            domains.insert(TargetDomain::Firmware);
        }
        if lower.contains("format") || lower.contains("codec") || lower.contains("parser") || lower.contains("binary format") {
            domains.insert(TargetDomain::Format);
        }
        if lower.contains("sqlite") || lower.contains("database") || lower.contains("schema") {
            domains.insert(TargetDomain::Database);
        }
        if lower.contains("dotnet") || lower.contains(".net") || lower.contains("managed") || lower.contains("csharp") {
            domains.insert(TargetDomain::Managed);
        }
    }

    if domains.is_empty() {
        domains.insert(TargetDomain::General);
    }
    domains.into_iter().collect()
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_string(), false);
    }
    let marker = "\n... [slice truncated to budget]";
    let keep = max_bytes.saturating_sub(marker.len());
    let mut cut = keep;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut out = s.get(..cut).unwrap_or_default().to_string();
    out.push_str(marker);
    (out, true)
}

/// Build a bounded [`GraphContextSlice`] honoring strict Two-Room Clean-Room isolation.
pub fn build_graph_context_slice(
    role: SpecialistRole,
    clean_room: bool,
    two_room_sealed: bool,
    tier: ContextBudgetTier,
    graph: Option<&EvidenceGraph>,
    spec: Option<&BehavioralBlueprint>,
) -> GraphContextSlice {
    let byte_budget = tier.max_slice_bytes();

    // Two-Room Clean-Room Guarantee: Room 2 roles (Builder & DifferentialVerifier) NEVER read the
    // Room 1 evidence graph when a sealed spec.bid.json governs the project.
    if clean_room && two_room_sealed && role.is_room2() {
        let Some(s) = spec else {
            return GraphContextSlice {
                source: "sealed_spec_bid".into(),
                source_id: None,
                clean_room_only: true,
                byte_len: 0,
                byte_budget,
                truncated: false,
                nodes: Vec::new(),
                flows: Vec::new(),
                open_questions: Vec::new(),
                rendered: String::new(),
            };
        };
        let mut lines = vec![format!("Blueprint: {} ({})", s.title, s.spec_id)];
        if !s.contracts.cli.is_empty() {
            lines.push(format!("CLI contracts: {}", s.contracts.cli.len()));
            for c in s.contracts.cli.iter().take(6) {
                lines.push(format!("- CLI {}: {}", c.id, c.invocation_pattern));
            }
        }
        if !s.contracts.http.is_empty() {
            lines.push(format!("HTTP contracts: {}", s.contracts.http.len()));
            for h in s.contracts.http.iter().take(6) {
                lines.push(format!("- HTTP {}: {} {}", h.id, h.method, h.path_template));
            }
        }
        if !s.state_machines.is_empty() {
            lines.push(format!("State machines: {}", s.state_machines.len()));
            for sm in s.state_machines.iter().take(4) {
                lines.push(format!("- StateMachine {}: {} ({} states)", sm.id, sm.role, sm.states.len()));
            }
        }
        if !s.acceptance_cases.is_empty() {
            lines.push(format!("Acceptance cases: {}", s.acceptance_cases.len()));
            for ac in s.acceptance_cases.iter().take(6) {
                lines.push(format!("- Case {} [{}]: {}", ac.id, ac.surface, ac.expected_outcome));
            }
        }
        let open_questions: Vec<String> = s.open_assumptions.iter().take(6).map(|a| format!("{}: {}", a.unknown_id, a.question)).collect();
        if !open_questions.is_empty() {
            lines.push("Assumptions / open questions:".into());
            for q in &open_questions {
                lines.push(format!("- {q}"));
            }
        }
        let raw = lines.join("\n");
        let (rendered, truncated) = truncate_utf8_bytes(&raw, byte_budget);
        return GraphContextSlice {
            source: "sealed_spec_bid".into(),
            source_id: Some(s.spec_id.clone()),
            clean_room_only: true,
            byte_len: rendered.len(),
            byte_budget,
            truncated,
            nodes: Vec::new(),
            flows: Vec::new(),
            open_questions,
            rendered,
        };
    }

    let Some(g) = graph else {
        return GraphContextSlice {
            source: "none".into(),
            source_id: None,
            clean_room_only: clean_room,
            byte_len: 0,
            byte_budget,
            truncated: false,
            nodes: Vec::new(),
            flows: Vec::new(),
            open_questions: Vec::new(),
            rendered: String::new(),
        };
    };

    let source = if clean_room || g.clean_room_only { "clean_evidence_graph" } else { "evidence_graph" };
    let clean_only = clean_room || g.clean_room_only;
    let node_limit = match tier {
        ContextBudgetTier::CompactLocal => 6,
        ContextBudgetTier::StandardLocal => 12,
        ContextBudgetTier::Extended => 24,
    };
    let flow_limit = match tier {
        ContextBudgetTier::CompactLocal => 2,
        ContextBudgetTier::StandardLocal => 4,
        ContextBudgetTier::Extended => 8,
    };

    let visible_nodes: Vec<_> = g.nodes.iter().filter(|n| !clean_only || !n.carries_target_content).collect();
    let mut nodes = Vec::new();
    let mut open_questions = Vec::new();
    let mut lines = vec![format!("Graph: {} ({} nodes, {} edges)", g.graph_id, visible_nodes.len(), g.edges.len())];

    for n in visible_nodes.iter().take(node_limit) {
        nodes.push(GraphNodeDigest {
            id: n.id.clone(),
            kind: n.kind.as_str().into(),
            layer: n.layer.clone(),
            label: n.label.clone(),
            confidence: n.confidence.as_str().into(),
        });
        if n.kind == NodeKind::Unknown && open_questions.len() < 8 {
            open_questions.push(n.label.clone());
        }
        lines.push(format!("- [{}|{}] {} ({})", n.kind.as_str(), n.layer, n.label, n.confidence.as_str()));
    }

    let mut flows = Vec::new();
    if let Some(seed) = visible_nodes.iter().find(|n| matches!(n.kind, NodeKind::UiState | NodeKind::Endpoint | NodeKind::Symbol)) {
        let trace =
            query::trace_flow(g, &TraceFlowOptions { from: seed.id.clone(), to: None, max_depth: 4, max_paths: flow_limit, clean_room_only: clean_only });
        for p in trace.paths.into_iter().take(flow_limit) {
            flows.push(GraphFlowDigest { story: p.story.clone(), min_confidence: p.min_confidence.as_str().into(), layers_crossed: p.layers_crossed });
            lines.push(format!("Flow ({}): {}", p.min_confidence.as_str(), p.story));
        }
    }

    if !g.unresolved.is_empty() {
        let count = g.unresolved.iter().filter(|u| !clean_only || !u.carries_target_content).count();
        if count > 0 {
            lines.push(format!("Unresolved references: {count}"));
        }
    }

    let raw = lines.join("\n");
    let (rendered, truncated) = truncate_utf8_bytes(&raw, byte_budget);
    GraphContextSlice {
        source: source.into(),
        source_id: Some(g.graph_id.clone()),
        clean_room_only: clean_only,
        byte_len: rendered.len(),
        byte_budget,
        truncated,
        nodes,
        flows,
        open_questions,
        rendered,
    }
}

/// Deterministically select a focused, context-budgeted tool slice and system prompt for `role`.
#[allow(clippy::too_many_arguments)]
pub fn slice_for_role(
    reg: &Registry,
    role: SpecialistRole,
    context_budget_tokens: u64,
    clean_room: bool,
    two_room_sealed: bool,
    domains: &[TargetDomain],
    graph: Option<&EvidenceGraph>,
    spec: Option<&BehavioralBlueprint>,
) -> (RoleSlicePlan, Vec<ToolDef>) {
    let tier = tier_for_budget(context_budget_tokens);
    let graph_slice = build_graph_context_slice(role, clean_room, two_room_sealed, tier, graph, spec);
    let system_prompt = build_role_system_prompt(role, domains, clean_room, two_room_sealed, &graph_slice);

    let all_specs = reg.all();
    let available_tool_count = all_specs.len();
    let priorities = priority_tools(role, domains);
    let rank_map: HashMap<&str, usize> = priorities.iter().enumerate().map(|(i, id)| (*id, i)).collect();

    let mut eligible: Vec<(usize, &str, ToolDef)> = all_specs
        .iter()
        .filter(|s| role_allows_tool(role, s.id, clean_room, two_room_sealed))
        .map(|s| {
            let rank = rank_map.get(s.id).copied().unwrap_or(usize::MAX);
            let def = ToolDef { name: s.id.to_string(), description: s.summary.to_string(), schema: clean_schema(reg.input_schema(s)) };
            (rank, s.id, def)
        })
        .collect();

    eligible.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    let total_eligible = eligible.len();
    eligible.truncate(tier.max_tools());

    let mut defs: Vec<ToolDef> = eligible.into_iter().map(|(_, _, def)| def).collect();
    // Enforce half-context overhead ceiling by shedding least-priority tools first.
    let overhead_ceiling = (context_budget_tokens / 2).max(256);
    while defs.len() > 1 && context::estimate_overhead(&system_prompt, &defs) > overhead_ceiling {
        defs.pop();
    }

    let estimated_overhead_tokens = context::estimate_overhead(&system_prompt, &defs);
    let selected_tool_ids: Vec<String> = defs.iter().map(|d| d.name.clone()).collect();
    let dropped_tool_count = total_eligible.saturating_sub(selected_tool_ids.len());

    let plan = RoleSlicePlan {
        role,
        tier,
        context_budget_tokens,
        clean_room,
        two_room_sealed,
        domains: domains.to_vec(),
        selected_tool_ids,
        dropped_tool_count,
        available_tool_count,
        estimated_overhead_tokens,
        system_prompt,
        graph_slice,
    };
    (plan, defs)
}

/// [`ToolHost`] wrapper enforcing a role's exact sliced tool allowlist at runtime.
pub struct RoleScopedHost {
    inner: Arc<dyn ToolHost>,
    role: SpecialistRole,
    allowed: BTreeSet<String>,
}

impl RoleScopedHost {
    pub fn new(inner: Arc<dyn ToolHost>, role: SpecialistRole, allowed: BTreeSet<String>) -> Self {
        Self { inner, role, allowed }
    }

    pub fn allows(&self, id: &str) -> bool {
        self.allowed.contains(id)
    }
}

impl ToolHost for RoleScopedHost {
    fn tools(&self, enabled: &BTreeSet<Toolset>) -> Vec<ToolDef> {
        self.inner.tools(enabled).into_iter().filter(|t| self.allowed.contains(&t.name)).collect()
    }

    fn toolset_of(&self, id: &str) -> Option<Toolset> {
        self.inner.toolset_of(id)
    }

    fn toolsets(&self) -> Vec<Toolset> {
        self.inner.toolsets()
    }

    fn call(&self, id: &str, input: Value, consent: bool, cancel: CancelToken) -> Result<ToolOutput, ToolError> {
        if !self.allowed.contains(id) {
            return Err(ToolError::new(ErrorCode::NoPermission, format!("Tool '{id}' is outside specialist role '{}'s allowed slice.", self.role.as_str()))
                .with_remediation("Use only the tools assigned to this specialist stage."));
        }
        self.inner.call(id, input, consent, cancel)
    }

    fn journal(&self, kind: &str, entry: Value) {
        self.inner.journal(kind, entry);
    }

    fn project_root(&self) -> Option<std::path::PathBuf> {
        self.inner.project_root()
    }

    fn investigation(&self) -> String {
        self.inner.investigation()
    }

    fn clean_room(&self) -> bool {
        self.inner.clean_room()
    }

    fn title(&self, id: &str) -> String {
        self.inner.title(id)
    }

    fn detach_workspace_investigation(&self) {
        self.inner.detach_workspace_investigation();
    }

    fn tool_carries_target_content(&self, id: &str) -> bool {
        self.inner.tool_carries_target_content(id)
    }
}
