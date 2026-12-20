//! Deterministic, permutation-invariant compiler from a Room 1 [`EvidenceGraph`] + [`Evidence`] +
//! [`Unknown`] set into a sanitized, grounded [`BehavioralBlueprint`] (`spec.bid.json`).

use crate::sanitize::{ForbiddenLexicon, sanitize_path_template, scrub_slug, scrub_text_with_lexicon, verify_zero_leakage};
use crate::{
    AcceptanceCase, BehavioralBlueprint, ClauseProvenance, CliContract, DataShapeSpec, ErrorRuleSpec, HttpEndpointContract, InvariantSpec, IpcChannelContract,
    SPEC_BID_VERSION, SanitizationAudit, ShapeFieldSpec, SpecAssumption, SpecContracts, StateMachineSpec, StateSpec, StorageContract, TransitionSpec,
};
use breakitdown_evidence::{Evidence, Unknown, UnknownStatus, is_evidence_id};
use breakitdown_evidence_graph::query::{GapOptions, coverage_gaps};
use breakitdown_evidence_graph::{EdgeKind, EvidenceGraph, GraphConfidence, GraphNode, NodeKind};
use std::collections::{BTreeMap, BTreeSet};

/// Options controlling [`compile_blueprint`].
#[derive(Debug, Clone)]
pub struct CompileOptions {
    pub title: String,
    /// When `true`, refuses to return a blueprint if any zero-leak violation remains.
    pub seal_for_room2: bool,
    pub max_clauses_per_section: usize,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self { title: "Behavioral Blueprint".into(), seal_for_room2: true, max_clauses_per_section: 256 }
    }
}

/// Failure returned by [`compile_blueprint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpecCompileError {
    EmptySpec,
    SanitizationFailed { violations: usize, summary: String },
    ValidationFailed(String),
}

impl std::fmt::Display for SpecCompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpecCompileError::EmptySpec => write!(f, "no grounded clauses could be compiled from the provided evidence"),
            SpecCompileError::SanitizationFailed { violations, summary } => {
                write!(f, "refused to seal spec.bid.json: {violations} sanitization violation(s) ({summary})")
            }
            SpecCompileError::ValidationFailed(msg) => write!(f, "blueprint validation failed: {msg}"),
        }
    }
}

impl std::error::Error for SpecCompileError {}

fn prov_from_ids(raw_ids: &[String], conf: GraphConfidence, assumption: Option<String>) -> ClauseProvenance {
    let mut ev_ids = BTreeSet::new();
    let mut unk_ids = BTreeSet::new();
    for id in raw_ids {
        if is_evidence_id(id) {
            ev_ids.insert(id.clone());
        } else if ClauseProvenance::is_valid_unknown_id(id) {
            unk_ids.insert(id.clone());
        }
    }
    ClauseProvenance { evidence_ids: ev_ids.into_iter().collect(), unknown_ids: unk_ids.into_iter().collect(), assumption, confidence: conf }
}

fn short_hash(s: &str) -> String {
    let hex = breakitdown_evidence::sha256_hex(s.as_bytes());
    hex.get(..8).unwrap_or(&hex).to_string()
}

fn safe_role_name(raw: &str, prefix: &str, key: &str, lex: &ForbiddenLexicon) -> String {
    let candidate = scrub_slug(raw, prefix);
    let scrubbed = scrub_text_with_lexicon(&candidate, lex, "");
    if scrubbed.is_empty() || scrubbed.len() < 3 { format!("{prefix}_{}", short_hash(key)) } else { scrubbed }
}

/// Compile a deterministic, constructively sanitized [`BehavioralBlueprint`] from Room 1 inputs.
///
/// When `opts.seal_for_room2 == true`, runs [`verify_zero_leakage`] and refuses to emit if any
/// violation is detected.
pub fn compile_blueprint(
    graph: &EvidenceGraph,
    evidence: &[Evidence],
    unknowns: &[Unknown],
    lexicon: &ForbiddenLexicon,
    opts: &CompileOptions,
) -> Result<BehavioralBlueprint, SpecCompileError> {
    let cap = opts.max_clauses_per_section.clamp(1, 1_024);

    // Map node_id -> &GraphNode for deterministic lookups.
    let node_map: BTreeMap<&str, &GraphNode> = graph.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    // 1. State machines from UiState nodes & outgoing RendersState/TriggersRequest edges.
    let ui_nodes: Vec<&GraphNode> = graph.nodes.iter().filter(|n| n.kind == NodeKind::UiState).take(cap).collect();
    let mut state_machines = Vec::new();
    if !ui_nodes.is_empty() {
        let mut states = Vec::new();
        let mut sm_ev_ids = BTreeSet::new();
        let mut sm_conf = GraphConfidence::Inferred;
        let mut ui_to_state_id: BTreeMap<&str, String> = BTreeMap::new();

        for n in &ui_nodes {
            let sid = format!("state_{}", short_hash(&n.key));
            let role = safe_role_name(&n.label, "view_state", &n.key, lexicon);
            ui_to_state_id.insert(n.id.as_str(), sid.clone());
            for eid in &n.evidence_ids {
                sm_ev_ids.insert(eid.clone());
            }
            sm_conf = sm_conf.stronger(n.confidence);
            states.push(StateSpec { id: sid, role, observable_elements: Vec::new() });
        }
        states.sort_by(|a, b| a.id.cmp(&b.id));

        let mut transitions = Vec::new();
        for e in &graph.edges {
            if let (Some(from_sid), Some(to_sid)) = (ui_to_state_id.get(e.from.as_str()), ui_to_state_id.get(e.to.as_str()))
                && e.kind == EdgeKind::RendersState
            {
                transitions.push(TransitionSpec {
                    from: from_sid.clone(),
                    trigger: "user_navigation_or_toggle".into(),
                    guard: None,
                    to: to_sid.clone(),
                    observable_effect: "renders_target_state".into(),
                });
            }
        }
        transitions.sort_by(|a, b| (&a.from, &a.to, &a.trigger).cmp(&(&b.from, &b.to, &b.trigger)));

        let initial_state = states.first().map(|s| s.id.clone()).unwrap_or_default();
        let ev_vec: Vec<String> = sm_ev_ids.into_iter().collect();
        let prov = prov_from_ids(&ev_vec, sm_conf, None);
        if prov.is_grounded() {
            state_machines.push(StateMachineSpec {
                id: "sm_primary_ui".into(),
                role: "primary_observable_flow".into(),
                initial_state,
                states,
                transitions,
                provenance: prov,
            });
        }
    }

    // 2. Contracts (HTTP, IPC, Storage, CLI) & Data Shapes
    let mut http = Vec::new();
    let mut ipc = Vec::new();
    let mut storage = Vec::new();
    let mut cli = Vec::new();
    let mut data_shapes = Vec::new();
    let mut acceptance_cases = Vec::new();
    let mut invariants = Vec::new();

    // Index schema names for linking endpoints -> request/response shapes.
    let mut schema_id_by_node: BTreeMap<&str, String> = BTreeMap::new();
    for n in graph.nodes.iter().filter(|n| n.kind == NodeKind::DataSchema).take(cap) {
        let shape_id = format!("shape_{}", short_hash(&n.key));
        let clean_name = safe_role_name(&n.label, "entity", &n.key, lexicon);
        let prov = prov_from_ids(&n.evidence_ids, n.confidence, None);
        if !prov.is_grounded() {
            continue;
        }
        schema_id_by_node.insert(n.id.as_str(), shape_id.clone());

        let col_count = n.attributes.get("column_count").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        let fields: Vec<ShapeFieldSpec> = (0..col_count.min(32))
            .map(|idx| ShapeFieldSpec { name: format!("field_{:02}", idx + 1), value_type: "unspecified".into(), required: false, constraints: None })
            .collect();

        if n.layer == "storage" || n.attributes.get("source").and_then(|v| v.as_str()) == Some("sqlite") {
            let store_kind = n.attributes.get("source").and_then(|v| v.as_str()).unwrap_or("storage");
            storage.push(StorageContract {
                id: format!("store_{}", short_hash(&n.key)),
                store_kind: scrub_slug(store_kind, "storage"),
                entity_name: clean_name.clone(),
                fields: fields.clone(),
                mutability: "read_write".into(),
                provenance: prov.clone(),
            });
        }
        data_shapes.push(DataShapeSpec { id: shape_id, name: clean_name, kind: "record".into(), fields, provenance: prov });
    }

    for n in graph.nodes.iter().filter(|n| n.kind == NodeKind::Endpoint).take(cap) {
        let prov = prov_from_ids(&n.evidence_ids, n.confidence, None);
        if !prov.is_grounded() {
            continue;
        }
        if n.key.starts_with("endpoint:http:") {
            let rest = n.key.strip_prefix("endpoint:http:").unwrap_or("");
            let (method, raw_path) = rest.split_once(':').unwrap_or(("GET", "/"));
            let m = match method.to_ascii_uppercase().as_str() {
                "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS" => method.to_ascii_uppercase(),
                _ => "GET".into(),
            };
            let path_template = sanitize_path_template(raw_path);
            let mut req_shape = None;
            let mut resp_shape = None;
            for e in &graph.edges {
                if e.from == n.id
                    && let Some(sid) = schema_id_by_node.get(e.to.as_str())
                {
                    match e.kind {
                        EdgeKind::ValidatesInput => req_shape = Some(sid.clone()),
                        EdgeKind::ReadsSchema => resp_shape = Some(sid.clone()),
                        _ => {}
                    }
                }
            }
            let id = format!("http_{}", short_hash(&format!("{m}:{path_template}")));
            let idempotent = matches!(m.as_str(), "GET" | "PUT" | "DELETE" | "HEAD" | "OPTIONS");
            let status_codes = match m.as_str() {
                "POST" => vec![200, 201, 400],
                _ => vec![200, 404],
            };
            http.push(HttpEndpointContract {
                id: id.clone(),
                method: m.clone(),
                path_template: path_template.clone(),
                request_shape: req_shape,
                response_shape: resp_shape,
                status_codes,
                idempotent,
                provenance: prov.clone(),
            });
            acceptance_cases.push(AcceptanceCase {
                id: format!("ac_{id}"),
                surface: "http".into(),
                stimulus: format!("{m} {path_template}"),
                expected_outcome: "Returns expected status code and schema-conforming response payload.".into(),
                provenance: prov,
            });
        } else if n.key.starts_with("endpoint:ipc:") {
            let role = format!("ipc_channel_{}", short_hash(&n.key));
            let has_in = graph.edges.iter().any(|e| e.to == n.id && e.kind == EdgeKind::TriggersRequest);
            let has_out = graph.edges.iter().any(|e| e.from == n.id && e.kind == EdgeKind::Calls);
            let direction = match (has_in, has_out) {
                (true, true) => "request_response",
                (true, false) => "renderer_to_host",
                _ => "bidirectional",
            };
            let id = format!("ipc_{}", short_hash(&n.key));
            ipc.push(IpcChannelContract {
                id: id.clone(),
                channel_role: role.clone(),
                direction: direction.into(),
                payload_shape: None,
                effect_summary: "Handles abstract IPC message without exposing internal implementation names.".into(),
                provenance: prov.clone(),
            });
            acceptance_cases.push(AcceptanceCase {
                id: format!("ac_{id}"),
                surface: "ipc".into(),
                stimulus: format!("Send valid message on {role}"),
                expected_outcome: "Handler validates payload shape and returns a well-formed result or error.".into(),
                provenance: prov,
            });
        } else if n.key.starts_with("endpoint:export:") || n.key.starts_with("endpoint:grpc:") || n.key.starts_with("endpoint:graphql:") {
            let id = format!("cli_{}", short_hash(&n.key));
            cli.push(CliContract {
                id,
                invocation_pattern: format!("op_{}", short_hash(&n.key)),
                options: Vec::new(),
                stdin_shape: None,
                stdout_shape: None,
                exit_codes: vec![0, 1],
                provenance: prov,
            });
        }
    }

    // 3. Error semantics from unresolved refs & exposed security checks
    let mut error_semantics = Vec::new();
    for u in graph.unresolved.iter().take(cap) {
        let prov = prov_from_ids(&u.evidence_ids, GraphConfidence::Inferred, Some("Observed incomplete boundary in Room 1.".into()));
        if !prov.is_grounded() {
            continue;
        }
        let kind_slug = scrub_slug(&u.reference_kind, "unresolved_boundary");
        error_semantics.push(ErrorRuleSpec {
            id: format!("err_{}", short_hash(&u.id)),
            condition: format!("Unresolved boundary category: {kind_slug}"),
            observable_status: "explicit_error_or_unavailable".into(),
            retryable: false,
            provenance: prov,
        });
    }

    // 4. Observable invariants grounded in capabilities
    for n in graph.nodes.iter().filter(|n| n.kind == NodeKind::Capability).take(32) {
        let prov = prov_from_ids(&n.evidence_ids, n.confidence, None);
        if !prov.is_grounded() {
            continue;
        }
        let cat = scrub_slug(&n.layer, "general");
        invariants.push(InvariantSpec {
            id: format!("inv_{}", short_hash(&n.key)),
            category: cat,
            statement: format!(
                "Preserve observable {} behavior without embedding secrets or unsafe defaults.",
                safe_role_name(&n.label, "capability", &n.key, lexicon)
            ),
            provenance: prov,
        });
    }

    // 5. Open assumptions from Unknowns and coverage gaps
    let mut open_assumptions = Vec::new();
    let mut seen_unk = BTreeSet::new();
    for u in unknowns.iter().filter(|u| u.status != UnknownStatus::Resolved).take(cap) {
        if seen_unk.insert(u.id.clone()) {
            let safe_q = scrub_text_with_lexicon(
                &u.question,
                lexicon,
                &format!("Behavior detail for domain '{}' was withheld during sanitization; verify via black-box tests.", scrub_slug(&u.domain, "general")),
            );
            open_assumptions.push(SpecAssumption {
                unknown_id: u.id.clone(),
                domain: scrub_slug(&u.domain, "general"),
                severity: u.severity.into(),
                question: safe_q,
                fallback_behavior: "Return explicit error or documented safe default until confirmed by differential verifier.".into(),
            });
        }
    }
    let gaps = coverage_gaps(graph, &GapOptions { limit: 32, ..GapOptions::default() });
    for g in gaps.gaps {
        if let Some(u) = g.to_unknown()
            && seen_unk.insert(u.id.clone())
        {
            let dom = scrub_slug(&u.domain, "general");
            open_assumptions.push(SpecAssumption {
                unknown_id: u.id,
                domain: dom.clone(),
                severity: g.severity,
                question: format!("Unverified {dom} coverage gap requires black-box confirmation."),
                fallback_behavior: "Treat behavior as partial/unverified until differential test confirms it.".into(),
            });
        }
    }

    // Sort all collections deterministically so compilation is permutation-invariant.
    state_machines.sort_by(|a, b| a.id.cmp(&b.id));
    cli.sort_by(|a, b| a.id.cmp(&b.id));
    http.sort_by(|a, b| a.id.cmp(&b.id));
    ipc.sort_by(|a, b| a.id.cmp(&b.id));
    storage.sort_by(|a, b| a.id.cmp(&b.id));
    data_shapes.sort_by(|a, b| a.id.cmp(&b.id));
    error_semantics.sort_by(|a, b| a.id.cmp(&b.id));
    invariants.sort_by(|a, b| a.id.cmp(&b.id));
    acceptance_cases.sort_by(|a, b| a.id.cmp(&b.id));
    open_assumptions.sort_by(|a, b| a.unknown_id.cmp(&b.unknown_id));

    // If no specialized clauses were emitted but we have evidence, emit one grounded fallback invariant.
    if state_machines.is_empty()
        && cli.is_empty()
        && http.is_empty()
        && ipc.is_empty()
        && storage.is_empty()
        && data_shapes.is_empty()
        && error_semantics.is_empty()
        && invariants.is_empty()
        && acceptance_cases.is_empty()
    {
        if let Some(first_ev) = evidence.iter().find(|e| is_evidence_id(&e.id)) {
            let prov = prov_from_ids(
                std::slice::from_ref(&first_ev.id),
                first_ev.confidence.into(),
                Some("General behavioral contract synthesized from Room 1 evidence.".into()),
            );
            invariants.push(InvariantSpec {
                id: format!("inv_baseline_{}", short_hash(&first_ev.id)),
                category: "general".into(),
                statement: "Implement clean-room behavior satisfying all recorded acceptance assumptions without copying target internals.".into(),
                provenance: prov,
            });
        } else {
            return Err(SpecCompileError::EmptySpec);
        }
    }

    // Keep unused binding clean if no lookup was needed beyond node_map existence.
    let _ = node_map.len();

    let safe_title = scrub_text_with_lexicon(&opts.title, lexicon, "Behavioral Blueprint");
    let mut blueprint = BehavioralBlueprint {
        version: SPEC_BID_VERSION,
        spec_id: String::new(),
        sealed_for_room2: false,
        title: if safe_title.is_empty() { "Behavioral Blueprint".into() } else { safe_title },
        source_graph_id: Some(graph.graph_id.clone()),
        state_machines,
        contracts: SpecContracts { cli, http, ipc, storage },
        data_shapes,
        error_semantics,
        invariants,
        acceptance_cases,
        open_assumptions,
        sanitization_audit: SanitizationAudit::default(),
    };

    let audit = verify_zero_leakage(&blueprint, lexicon);
    if opts.seal_for_room2 && audit.violations > 0 {
        let summary = audit.findings.iter().take(5).map(|f| format!("{}:{}", f.category, f.location)).collect::<Vec<_>>().join(", ");
        return Err(SpecCompileError::SanitizationFailed { violations: audit.violations, summary });
    }
    blueprint.sealed_for_room2 = opts.seal_for_room2 && audit.violations == 0;
    blueprint.sanitization_audit = audit;
    blueprint.spec_id = blueprint.compute_id();

    if let Err(errs) = blueprint.validate() {
        let msg = errs.into_iter().map(|e| e.to_string()).collect::<Vec<_>>().join("; ");
        return Err(SpecCompileError::ValidationFailed(msg));
    }

    Ok(blueprint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SpecValidationError;
    use crate::provenance::{CleanRoomProvenance, IsolationMode};
    use breakitdown_evidence::{Authority, Confidence, Environment, EvidenceBuilder, Severity, Subject};
    use serde_json::json;

    #[test]
    fn compiles_sanitized_grounded_blueprint_with_permutation_invariance() {
        let secret_sha = "f".repeat(64);
        let e1 = EvidenceBuilder::new(
            "js_app_map",
            Subject { kind: "electron".into(), sha256: Some(secret_sha.clone()), name: Some("SecretCorpDesktop.asar".into()) },
            Environment::builtin(false),
        )
        .result(json!({
            "modules": [{"path": "src/proprietary_billing_core.ts", "functions": ["secretMarginFormula"]}],
            "routes": [{"path": "/checkout", "module": "src/proprietary_billing_core.ts"}],
            "ipc": [{"channel": "secretCorp:chargeCard", "paired": false, "invokers": [{"module": "src/proprietary_billing_core.ts", "line": 42, "method": "invoke"}]}],
            "endpoints": [{"method": "POST", "url": "https://internal.secretcorp.test/api/orders/98765", "module": "src/proprietary_billing_core.ts"}]
        }))
        .confidence(Confidence::Derived)
        .authority(Authority::OriginalFiles)
        .target_content(true)
        .build()
        .unwrap();

        let e2 = EvidenceBuilder::new(
            "api_contract_show",
            Subject { kind: "file".into(), sha256: Some("e".repeat(64)), name: Some("secret_api.json".into()) },
            Environment::builtin(false),
        )
        .result(json!({
            "report": {
                "openapi": "3.1.0",
                "operations": [{"method": "POST", "path": "/api/orders/{id}", "declared_id": "secretMarginCharge", "has_request_body": true}],
                "schemas": [{"name": "Order"}]
            }
        }))
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .target_content(true)
        .build()
        .unwrap();

        let unk = Unknown::new("Does secretMarginFormula round half-up?", "billing", Severity::High);
        let (g_fwd, _) = EvidenceGraph::sync(None, false, &[e1.clone(), e2.clone()], std::slice::from_ref(&unk));
        let (g_rev, _) = EvidenceGraph::sync(None, false, &[e2.clone(), e1.clone()], std::slice::from_ref(&unk));

        let forbidden = vec!["https://internal.secretcorp.test".to_string(), "C:\\Targets\\SecretCorpDesktop.asar".to_string()];
        let lex = ForbiddenLexicon::from_room1(&[e1.clone(), e2.clone()], &g_fwd, &forbidden);
        let opts = CompileOptions { title: "SecretCorp Order Service".into(), seal_for_room2: true, max_clauses_per_section: 64 };

        let bp_fwd = compile_blueprint(&g_fwd, &[e1.clone(), e2.clone()], std::slice::from_ref(&unk), &lex, &opts).unwrap();
        let bp_rev = compile_blueprint(&g_rev, &[e2, e1], &[unk], &lex, &opts).unwrap();
        assert_eq!(bp_fwd.spec_id, bp_rev.spec_id, "spec compilation must be permutation-invariant");
        assert!(bp_fwd.sealed_for_room2);
        assert!(bp_fwd.verify_id());
        assert_eq!(bp_fwd.sanitization_audit.violations, 0);

        let text = serde_json::to_string(&bp_fwd).unwrap();
        for leak in ["secretMarginFormula", "proprietary_billing_core", "secretCorp:chargeCard", "internal.secretcorp.test", "SecretCorpDesktop", &secret_sha] {
            assert!(!text.contains(leak), "forbidden token leaked into spec.bid.json: {leak}");
        }

        // Validation catches ungrounded clauses & tampered spec_id.
        let mut ungrounded = bp_fwd.clone();
        ungrounded.invariants.push(InvariantSpec {
            id: "inv_ungrounded".into(),
            category: "general".into(),
            statement: "Unbacked invariant".into(),
            provenance: ClauseProvenance::default(),
        });
        ungrounded.spec_id = ungrounded.compute_id();
        let errs = ungrounded.validate().unwrap_err();
        assert!(errs.iter().any(|e| matches!(e, SpecValidationError::UngroundedClause { clause_id } if clause_id == "inv_ungrounded")));

        // Provenance hash verification and tamper check.
        let bytes = serde_json::to_vec(&bp_fwd).unwrap();
        let prov = CleanRoomProvenance::build(&bp_fwd, &bytes, IsolationMode::TwoRoomCleanRoom, &[], 1, Vec::new());
        assert!(prov.verify_id());
        let mut bad_prov = prov;
        bad_prov.spec_sha256 = "0".repeat(64);
        assert!(!bad_prov.verify_id());
    }
}
