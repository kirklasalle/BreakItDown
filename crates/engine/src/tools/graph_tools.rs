//! Stage S4 Unified Cross-Layer Evidence Graph engine tools (`L4` wrappers over
//! `breakitdown_evidence_graph`):
//! - `graph_build`: incrementally index project/session `Evidence` and `Unknown` records into
//!   deterministic typed nodes, evidence-backed edges, and unresolved references under `*.bid/graph/`.
//! - `graph_query`: filter and expand bounded node neighborhoods.
//! - `graph_trace_flow`: extract minimal cross-layer causal slices and 1-line flow stories.
//! - `graph_coverage_gaps`: rank dangling references, unbacked endpoints, inferred-only paths,
//!   unlinked schemas, and open unknowns, optionally persisting deterministic `Unknown` records.
//!
//! Clean-room isolation: when `clean_room == true`, reads and writes ONLY
//! `<project>.bid/graph/clean-evidence-graph.json`, strictly excluding any non-clean-room or
//! `carries_target_content == true` evidence and any `Unknown` citing such evidence.

use super::native_common::{params_json, spec};
use super::{Detail, detailed};
use crate::session::Session;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use breakitdown_evidence::{Authority, Confidence, Coverage, Environment, Evidence, EvidenceBuilder, Limitation, Subject, ToolError, Unknown};
use breakitdown_evidence_graph::query::{self, Direction, GapOptions, QueryFilter, TraceFlowOptions};
use breakitdown_evidence_graph::{EdgeKind, EvidenceGraph, GraphConfidence, GraphSeverity, NodeKind, is_indexable_operation};
use breakitdown_platform::sync::Mutex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError};

/// Re-exported JSON Schema generator for `cargo xtask schemas`.
pub use breakitdown_evidence_graph::evidence_graph_schema;

/// Hard cap on project evidence records loaded for a single graph build.
const DEFAULT_MAX_RECORDS: usize = 5_000;
const HARD_MAX_RECORDS: usize = 25_000;

/// Session extension slot caching the most recently built/loaded graph, keyed strictly by
/// `(project_root, clean_room)` so Clean Room and Deep mode never share in-memory state.
#[derive(Default)]
struct CachedGraph {
    entries: BTreeMap<(Option<PathBuf>, bool), EvidenceGraph>,
}

type GraphSlot = Mutex<CachedGraph>;

/// Clear the session's cached evidence graphs (called on project close or switch).
pub(crate) fn clear_cache(session: &mut Session) {
    if let Some(slot) = session.ext.get::<GraphSlot>() {
        slot.lock().unwrap_or_else(PoisonError::into_inner).entries.clear();
    }
}

fn cache_get(session: &Session, key: &(Option<PathBuf>, bool)) -> Option<EvidenceGraph> {
    session.ext.get::<GraphSlot>()?.lock().unwrap_or_else(PoisonError::into_inner).entries.get(key).cloned()
}

fn cache_put(session: &mut Session, key: (Option<PathBuf>, bool), graph: EvidenceGraph) {
    match session.ext.get::<GraphSlot>() {
        Some(slot) => {
            slot.lock().unwrap_or_else(PoisonError::into_inner).entries.insert(key, graph);
        }
        None => {
            let mut c = CachedGraph::default();
            c.entries.insert(key, graph);
            session.ext.insert(Arc::new(Mutex::new(c)));
        }
    }
}

pub fn specs() -> Vec<ToolSpec> {
    vec![
        spec(
            "graph_build",
            "Build evidence graph",
            "Incrementally index all project and session Evidence and Unknown records into a deterministic, tamper-verifiable cross-layer graph under <project>.bid/graph/. Strictly isolates Clean room mode (clean-evidence-graph.json, zero target content) from Deep mode (evidence-graph.json).",
            "Index everything we've found into one connected map of screens, code, endpoints, schemas, and open questions.",
            Toolset::Application,
            Effects::MUTATES_SESSION | Effects::WRITES_FILESYSTEM | Effects::IDEMPOTENT,
            Requires::Nothing,
            schema_of::<BuildParams>,
            graph_build,
        ),
        spec(
            "graph_query",
            "Query evidence graph",
            "Query the unified evidence graph by node id, substring, node kind, edge kind, confidence, layer, or target SHA-256, expanding bounded neighborhood hops in forward, backward, or both directions.",
            "Search the connected map and inspect neighbors around a screen, function, endpoint, or table.",
            Toolset::Application,
            Effects::EVIDENCE,
            Requires::Nothing,
            schema_of::<QueryParams>,
            graph_query,
        ),
        spec(
            "graph_trace_flow",
            "Trace cross-layer flow",
            "Trace minimal cycle-free cross-layer causal paths (e.g. UI state -> JS module -> IPC/HTTP endpoint -> data schema -> native symbol) with backing EvidenceIds and a one-line story.",
            "Follow how one screen or action connects across layers to endpoints, storage, or native code.",
            Toolset::Application,
            Effects::EVIDENCE,
            Requires::Nothing,
            schema_of::<TraceParams>,
            graph_trace_flow,
        ),
        spec(
            "graph_coverage_gaps",
            "Find evidence coverage gaps",
            "Detect and rank dangling references, unbacked endpoints, inferred-only paths, unlinked schemas, and open unknowns across the evidence graph. Optionally records deterministic Unknown items for new gaps.",
            "List what's missing, unverified, or disconnected in our map so we know what to check next.",
            Toolset::Application,
            Effects::MUTATES_SESSION | Effects::IDEMPOTENT,
            Requires::Nothing,
            schema_of::<GapsParams>,
            graph_coverage_gaps,
        ),
    ]
}

#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BuildParams {
    /// Force a full rebuild from scratch instead of incremental delta indexing.
    #[serde(default)]
    pub rebuild: bool,
    /// Maximum evidence records to scan (default 5000, max 25000).
    #[serde(default)]
    pub max_records: Option<usize>,
    /// `complete` (default) or `summary`.
    #[serde(default)]
    pub detail: Detail,
}

#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QueryParams {
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    /// Node kinds: `artifact`, `symbol`, `data_schema`, `endpoint`, `ui_state`, `capability`, `unknown`.
    #[serde(default)]
    pub node_kinds: Vec<NodeKind>,
    /// Edge kinds: `calls`, `reads_schema`, `exposes_endpoint`, `renders_state`, `triggers_request`, `validates_input`, `depends_on`.
    #[serde(default)]
    pub edge_kinds: Vec<EdgeKind>,
    #[serde(default)]
    pub min_confidence: Option<GraphConfidence>,
    #[serde(default)]
    pub target_sha256: Option<String>,
    #[serde(default)]
    pub layer: Option<String>,
    #[serde(default)]
    pub neighborhood_hops: usize,
    #[serde(default)]
    pub direction: Direction,
    #[serde(default)]
    pub offset: usize,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub detail: Detail,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TraceParams {
    /// Exact node id, canonical key, `kind:<node_kind>`, or case-insensitive substring.
    pub from: String,
    /// Optional goal selector (same syntax as `from`).
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub max_depth: Option<usize>,
    #[serde(default)]
    pub max_paths: Option<usize>,
    #[serde(default)]
    pub detail: Detail,
}

#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GapsParams {
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub min_severity: Option<GraphSeverity>,
    #[serde(default)]
    pub limit: Option<usize>,
    /// When true, persist new gap candidates as project/session `Unknown` records (idempotent by id).
    #[serde(default)]
    pub record_unknowns: bool,
    #[serde(default)]
    pub detail: Detail,
}

fn collect_records(session: &Session, max_records: usize) -> (Vec<Evidence>, Vec<Unknown>, bool) {
    let cap = max_records.clamp(1, HARD_MAX_RECORDS);
    let mut by_id: BTreeMap<String, Evidence> = BTreeMap::new();
    let mut truncated = false;

    for ev in session.ledger() {
        if !is_indexable_operation(&ev.operation) {
            continue;
        }
        if by_id.len() >= cap {
            truncated = true;
            break;
        }
        by_id.insert(ev.id.clone(), ev.clone());
    }

    // Load any project evidence left on disk (e.g., when ledger hit MAX_LOADED_EVIDENCE).
    if let Some(proj) = &session.project {
        for stored in proj.evidence_files() {
            if by_id.contains_key(&stored.id) {
                continue;
            }
            if by_id.len() >= cap {
                truncated = true;
                break;
            }
            if let Ok(ev) = proj.load_evidence(&stored.id)
                && is_indexable_operation(&ev.operation)
            {
                by_id.insert(ev.id.clone(), ev);
            }
        }
    }

    let unknowns: Vec<Unknown> = session.unknowns().cloned().collect();
    (by_id.into_values().collect(), unknowns, truncated)
}

fn graph_subject(session: &Session, clean_room: bool) -> Subject {
    let name = session.project.as_ref().map(|p| p.meta.name.clone()).unwrap_or_else(|| "session".into());
    Subject { kind: if clean_room { "clean_room_graph".into() } else { "evidence_graph".into() }, sha256: None, name: Some(name) }
}

fn load_existing_graph(session: &Session, clean_room: bool) -> Result<Option<EvidenceGraph>, ToolError> {
    let key = (session.project_root(), clean_room);
    if let Some(g) = cache_get(session, &key)
        && g.clean_room_only == clean_room
        && g.verify_id()
    {
        return Ok(Some(g));
    }
    if let Some(proj) = &session.project {
        return proj.load_evidence_graph(clean_room);
    }
    Ok(None)
}

fn ensure_graph(
    ctx: &mut Ctx<'_>,
    rebuild: bool,
    persist: bool,
    max_records: usize,
) -> Result<(EvidenceGraph, breakitdown_evidence_graph::BuildStats, bool, Option<String>), ToolError> {
    let clean_room = ctx.session.clean_room();
    let key = (ctx.session.project_root(), clean_room);
    let existing = if rebuild { None } else { load_existing_graph(ctx.session, clean_room)? };
    let (evidence, unknowns, truncated) = collect_records(ctx.session, max_records);
    let (graph, stats) = EvidenceGraph::sync(existing.as_ref(), clean_room, &evidence, &unknowns);

    let saved_path = if persist && let Some(proj) = &ctx.session.project {
        proj.save_evidence_graph(&graph)?;
        Some(proj.graph_path(clean_room).display().to_string())
    } else {
        None
    };
    if persist {
        cache_put(ctx.session, key, graph.clone());
    }
    Ok((graph, stats, truncated, saved_path))
}

fn graph_build(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: BuildParams = parse_params(params)?;
    let clean_room = ctx.session.clean_room();
    let max_records = p.max_records.unwrap_or(DEFAULT_MAX_RECORDS);
    let (graph, stats, truncated, saved_path) = ensure_graph(ctx, p.rebuild, true, max_records)?;
    let taint = !clean_room && graph.carries_target_content();

    let summary = format!(
        "Evidence graph {}: {} node(s), {} edge(s), {} unresolved ({} reused, {} newly indexed, {} skipped by clean room).",
        &graph.graph_id[..graph.graph_id.len().min(15)],
        stats.nodes_total,
        stats.edges_total,
        stats.unresolved_total,
        stats.records_reused,
        stats.records_indexed_now,
        stats.records_skipped_clean_room
    );
    let mut b = EvidenceBuilder::new("graph_build", graph_subject(ctx.session, clean_room), Environment::builtin(clean_room))
        .params(params_json(&p))
        .result(json!({
            "graph_id": graph.graph_id,
            "version": graph.version,
            "clean_room_only": graph.clean_room_only,
            "path": saved_path,
            "stats": stats,
        }))
        .summary(summary)
        .confidence(Confidence::Derived)
        .authority(if clean_room { Authority::OurRun } else { Authority::Reasoning })
        .coverage(Coverage::complete(stats.records_total as u64))
        .target_content(taint);
    if truncated {
        b = b.limitation(Limitation::new("record_limit", format!("Graph build capped at {} evidence record(s).", max_records.clamp(1, HARD_MAX_RECORDS))));
    }
    if clean_room && stats.records_skipped_clean_room > 0 {
        b = b.limitation(Limitation::new(
            "clean_room_filtered",
            format!("Excluded {} non-clean-room or target-content record(s) from the clean-room graph.", stats.records_skipped_clean_room),
        ));
    }
    let ev = b.build()?;
    detailed(ctx, ev, p.detail, json!({"graph_id": graph.graph_id, "nodes": stats.nodes_total, "edges": stats.edges_total}))
}

fn graph_query(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: QueryParams = parse_params(params)?;
    let clean_room = ctx.session.clean_room();
    let (graph, _stats, truncated, _saved) = ensure_graph(ctx, false, false, DEFAULT_MAX_RECORDS)?;
    let filter = QueryFilter {
        node_id: p.node_id.clone(),
        query: p.query.clone(),
        node_kinds: p.node_kinds.clone(),
        edge_kinds: p.edge_kinds.clone(),
        min_confidence: p.min_confidence,
        target_sha256: p.target_sha256.clone(),
        layer: p.layer.clone(),
        neighborhood_hops: p.neighborhood_hops,
        direction: p.direction,
        offset: p.offset,
        limit: p.limit.unwrap_or(50),
    };
    let res = query::query(&graph, &filter);
    let taint = !clean_room && res.carries_target_content;
    let summary = format!("Graph query matched {} node(s) (showing {}, {} edge(s)).", res.total_matching_nodes, res.nodes.len(), res.edges.len());
    let mut b = EvidenceBuilder::new("graph_query", graph_subject(ctx.session, clean_room), Environment::builtin(clean_room))
        .params(params_json(&p))
        .result(serde_json::to_value(&res).map_err(|e| ToolError::internal(e.to_string()))?)
        .summary(summary)
        .confidence(Confidence::Derived)
        .authority(if clean_room { Authority::OurRun } else { Authority::Reasoning })
        .coverage(Coverage::page(res.nodes.len() as u64, res.total_matching_nodes as u64, p.offset as u64))
        .target_content(taint);
    if truncated {
        b = b.limitation(Limitation::new("record_limit", format!("Graph view capped at {DEFAULT_MAX_RECORDS} evidence record(s).")));
    }
    let ev = b.build()?;
    detailed(ctx, ev, p.detail, json!({"graph_id": res.graph_id, "total_matching_nodes": res.total_matching_nodes}))
}

fn graph_trace_flow(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: TraceParams = parse_params(params)?;
    if p.from.trim().is_empty() {
        return Err(ToolError::invalid("from selector is empty"));
    }
    let clean_room = ctx.session.clean_room();
    let (graph, _stats, truncated, _saved) = ensure_graph(ctx, false, false, DEFAULT_MAX_RECORDS)?;
    let opts = TraceFlowOptions {
        from: p.from.clone(),
        to: p.to.clone(),
        max_depth: p.max_depth.unwrap_or(8),
        max_paths: p.max_paths.unwrap_or(10),
        clean_room_only: clean_room,
    };
    let res = query::trace_flow(&graph, &opts);
    let taint = !clean_room && res.carries_target_content;
    let summary = format!(
        "Flow trace from {:?}: {} path(s) across {} slice node(s) and {} edge(s).",
        p.from,
        res.paths.len(),
        res.slice.nodes.len(),
        res.slice.edges.len()
    );
    let mut b = EvidenceBuilder::new("graph_trace_flow", graph_subject(ctx.session, clean_room), Environment::builtin(clean_room))
        .params(params_json(&p))
        .result(serde_json::to_value(&res).map_err(|e| ToolError::internal(e.to_string()))?)
        .summary(summary)
        .confidence(Confidence::Derived)
        .authority(if clean_room { Authority::OurRun } else { Authority::Reasoning })
        .coverage(Coverage::complete(res.paths.len() as u64))
        .target_content(taint);
    if truncated {
        b = b.limitation(Limitation::new("record_limit", format!("Graph view capped at {DEFAULT_MAX_RECORDS} evidence record(s).")));
    }
    let ev = b.build()?;
    detailed(ctx, ev, p.detail, json!({"graph_id": res.graph_id, "paths": res.paths.len()}))
}

fn graph_coverage_gaps(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: GapsParams = parse_params(params)?;
    let clean_room = ctx.session.clean_room();
    let (graph, _stats, truncated, _saved) = ensure_graph(ctx, false, false, DEFAULT_MAX_RECORDS)?;
    let opts = GapOptions { domain: p.domain.clone(), min_severity: p.min_severity, limit: p.limit.unwrap_or(50) };
    let res = query::coverage_gaps(&graph, &opts);
    let taint = !clean_room && res.carries_target_content;

    let mut recorded_unknowns = Vec::new();
    if p.record_unknowns {
        for gap in &res.gaps {
            if let Some(u) = gap.to_unknown()
                && ctx.session.unknown(&u.id).is_none()
            {
                let id = u.id.clone();
                ctx.session.put_unknown(u)?;
                recorded_unknowns.push(id);
            }
        }
    }

    let summary = format!("Coverage gaps: {} total (showing {}, {} new unknown(s) recorded).", res.total_gaps, res.gaps.len(), recorded_unknowns.len());
    let mut b = EvidenceBuilder::new("graph_coverage_gaps", graph_subject(ctx.session, clean_room), Environment::builtin(clean_room))
        .params(params_json(&p))
        .result(json!({
            "graph_id": res.graph_id,
            "total_gaps": res.total_gaps,
            "gaps": res.gaps,
            "recorded_unknowns": recorded_unknowns,
        }))
        .summary(summary)
        .confidence(Confidence::Derived)
        .authority(if clean_room { Authority::OurRun } else { Authority::Reasoning })
        .coverage(Coverage::complete(res.gaps.len() as u64))
        .target_content(taint);
    if truncated {
        b = b.limitation(Limitation::new("record_limit", format!("Graph view capped at {DEFAULT_MAX_RECORDS} evidence record(s).")));
    }
    let ev = b.build()?;
    detailed(ctx, ev, p.detail, json!({"graph_id": res.graph_id, "total_gaps": res.total_gaps, "recorded": recorded_unknowns.len()}))
}
