//! Deterministic adjacency index, neighborhood querying, cross-layer flow slicing, and
//! coverage-gap ranking over an [`EvidenceGraph`].

use crate::{EdgeKind, EvidenceGraph, GraphConfidence, GraphEdge, GraphNode, GraphSeverity, NodeKind};
use breakitdown_evidence::{Severity, Unknown};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Traversal direction for graph queries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Forward,
    Backward,
    #[default]
    Both,
}

/// Filter parameters for [`query`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct QueryFilter {
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub node_kinds: Vec<NodeKind>,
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
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_limit() -> usize {
    50
}

/// Result of [`query`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct QueryResult {
    pub graph_id: String,
    pub total_matching_nodes: usize,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub carries_target_content: bool,
}

/// Options for [`trace_flow`].
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TraceFlowOptions {
    /// Exact node id, exact key, `kind:<node_kind>`, or case-insensitive substring on label/key.
    pub from: String,
    /// Optional goal selector (same syntax as `from`). When omitted, traces cross-layer chains.
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default = "default_max_depth")]
    pub max_depth: usize,
    #[serde(default = "default_max_paths")]
    pub max_paths: usize,
    /// When true, skip nodes and edges carrying raw target content.
    #[serde(default)]
    pub clean_room_only: bool,
}

fn default_max_depth() -> usize {
    8
}

fn default_max_paths() -> usize {
    10
}

/// One directed step along a traced cross-layer flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FlowStep {
    pub from_id: String,
    pub from_label: String,
    pub from_layer: String,
    pub edge_kind: EdgeKind,
    pub to_id: String,
    pub to_label: String,
    pub to_layer: String,
    pub confidence: GraphConfidence,
    pub evidence_ids: Vec<String>,
}

/// One ranked cycle-free causal flow across graph nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FlowPath {
    pub steps: Vec<FlowStep>,
    pub layers_crossed: Vec<String>,
    pub min_confidence: GraphConfidence,
    pub evidence_ids: Vec<String>,
    pub story: String,
}

/// Minimal induced subgraph covering all returned flow paths.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GraphSlice {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

/// Result of [`trace_flow`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TraceFlowResult {
    pub graph_id: String,
    pub from_seeds: usize,
    pub to_goals: usize,
    pub paths: Vec<FlowPath>,
    pub slice: GraphSlice,
    pub carries_target_content: bool,
}

/// Categories of gaps detected by [`coverage_gaps`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GapCategory {
    DanglingReference,
    UnbackedEndpoint,
    InferredOnlyPath,
    UnlinkedSchema,
    OpenUnknown,
}

/// Options for [`coverage_gaps`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct GapOptions {
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub min_severity: Option<GraphSeverity>,
    #[serde(default = "default_gap_limit")]
    pub limit: usize,
}

fn default_gap_limit() -> usize {
    50
}

/// One ranked coverage gap with deterministic integer score (`0..=10_000` basis points).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CoverageGap {
    pub id: String,
    pub category: GapCategory,
    pub severity: GraphSeverity,
    pub score_bps: u32,
    pub domain: String,
    pub node_id: Option<String>,
    pub question: String,
    pub reason: String,
    pub suggested_probe: String,
    pub evidence_ids: Vec<String>,
    pub carries_target_content: bool,
}

/// Result of [`coverage_gaps`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CoverageGapsResult {
    pub graph_id: String,
    pub total_gaps: usize,
    pub gaps: Vec<CoverageGap>,
    pub carries_target_content: bool,
}

impl CoverageGap {
    /// Convert a non-`OpenUnknown` gap into a deterministic [`Unknown`] record for the project store.
    pub fn to_unknown(&self) -> Option<Unknown> {
        if self.category == GapCategory::OpenUnknown {
            return None;
        }
        let mut u = Unknown::new(&self.question, &self.domain, Severity::from(self.severity));
        u.probes = vec![self.suggested_probe.clone()];
        u.evidence_for = self.evidence_ids.clone();
        Some(u)
    }
}

struct Adjacency<'a> {
    node_idx: BTreeMap<&'a str, usize>,
    outgoing: Vec<Vec<usize>>,
    incoming: Vec<Vec<usize>>,
}

impl<'a> Adjacency<'a> {
    fn build(graph: &'a EvidenceGraph) -> Self {
        let mut node_idx = BTreeMap::new();
        for (i, n) in graph.nodes.iter().enumerate() {
            node_idx.insert(n.id.as_str(), i);
        }
        let mut outgoing = vec![Vec::new(); graph.nodes.len()];
        let mut incoming = vec![Vec::new(); graph.nodes.len()];
        for (ei, e) in graph.edges.iter().enumerate() {
            if let (Some(&fi), Some(&ti)) = (node_idx.get(e.from.as_str()), node_idx.get(e.to.as_str())) {
                if let Some(slot) = outgoing.get_mut(fi) {
                    slot.push(ei);
                }
                if let Some(slot) = incoming.get_mut(ti) {
                    slot.push(ei);
                }
            }
        }
        Self { node_idx, outgoing, incoming }
    }
}

fn node_matches(n: &GraphNode, filter: &QueryFilter, needle: Option<&str>, target_sha: Option<&str>, layer: Option<&str>) -> bool {
    if let Some(id) = filter.node_id.as_deref()
        && n.id != id
    {
        return false;
    }
    if !filter.node_kinds.is_empty() && !filter.node_kinds.contains(&n.kind) {
        return false;
    }
    if let Some(min_c) = filter.min_confidence
        && n.confidence.rank() < min_c.rank()
    {
        return false;
    }
    if let Some(sha) = target_sha
        && !n.target_sha256s.iter().any(|s| s == sha)
    {
        return false;
    }
    if let Some(ly) = layer
        && !n.layer.eq_ignore_ascii_case(ly)
    {
        return false;
    }
    if let Some(q) = needle {
        let hit = n.label.to_ascii_lowercase().contains(q)
            || n.key.to_ascii_lowercase().contains(q)
            || n.locations.iter().any(|l| l.value.to_ascii_lowercase().contains(q) || l.label.as_deref().is_some_and(|lb| lb.to_ascii_lowercase().contains(q)));
        if !hit {
            return false;
        }
    }
    true
}

/// Filter nodes and expand their bounded `neighborhood_hops` subgraph deterministically.
pub fn query(graph: &EvidenceGraph, filter: &QueryFilter) -> QueryResult {
    let adj = Adjacency::build(graph);
    let needle = filter.query.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
    let target_sha = filter.target_sha256.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
    let layer = filter.layer.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let hops = filter.neighborhood_hops.min(6);
    let limit = filter.limit.clamp(1, 500);

    let mut selected: BTreeSet<usize> = BTreeSet::new();
    let mut frontier: VecDeque<(usize, usize)> = VecDeque::new();
    for (idx, n) in graph.nodes.iter().enumerate() {
        if node_matches(n, filter, needle.as_deref(), target_sha.as_deref(), layer) {
            selected.insert(idx);
            if hops > 0 {
                frontier.push_back((idx, 0));
            }
        }
    }

    while let Some((cur, d)) = frontier.pop_front() {
        if d >= hops {
            continue;
        }
        let follow_out = matches!(filter.direction, Direction::Forward | Direction::Both);
        let follow_in = matches!(filter.direction, Direction::Backward | Direction::Both);
        let edge_iter = follow_out
            .then(|| adj.outgoing.get(cur).into_iter().flatten())
            .into_iter()
            .flatten()
            .chain(follow_in.then(|| adj.incoming.get(cur).into_iter().flatten()).into_iter().flatten());

        for &ei in edge_iter {
            let Some(e) = graph.edges.get(ei) else { continue };
            if !filter.edge_kinds.is_empty() && !filter.edge_kinds.contains(&e.kind) {
                continue;
            }
            if let Some(min_c) = filter.min_confidence
                && e.confidence.rank() < min_c.rank()
            {
                continue;
            }
            let next_id = if e.from == graph.nodes.get(cur).map_or("", |n| n.id.as_str()) { e.to.as_str() } else { e.from.as_str() };
            if let Some(&ni) = adj.node_idx.get(next_id)
                && selected.insert(ni)
            {
                frontier.push_back((ni, d + 1));
            }
        }
    }

    let total_matching_nodes = selected.len();
    let nodes: Vec<GraphNode> = selected.iter().skip(filter.offset).take(limit).filter_map(|&i| graph.nodes.get(i).cloned()).collect();
    let shown_ids: BTreeSet<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
    let edges: Vec<GraphEdge> = graph
        .edges
        .iter()
        .filter(|e| shown_ids.contains(e.from.as_str()) && shown_ids.contains(e.to.as_str()))
        .filter(|e| filter.edge_kinds.is_empty() || filter.edge_kinds.contains(&e.kind))
        .filter(|e| filter.min_confidence.is_none_or(|c| e.confidence.rank() >= c.rank()))
        .cloned()
        .collect();
    let carries_target_content = nodes.iter().any(|n| n.carries_target_content) || edges.iter().any(|e| e.carries_target_content);

    QueryResult { graph_id: graph.graph_id.clone(), total_matching_nodes, nodes, edges, carries_target_content }
}

fn select_nodes(graph: &EvidenceGraph, selector: &str) -> Vec<usize> {
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if let Some(kind_str) = trimmed.strip_prefix("kind:") {
        return match NodeKind::parse_id(kind_str) {
            Some(k) => graph.nodes.iter().enumerate().filter(|(_, n)| n.kind == k).map(|(i, _)| i).collect(),
            None => Vec::new(),
        };
    }
    let exact: Vec<usize> = graph.nodes.iter().enumerate().filter(|(_, n)| n.id == trimmed || n.key == trimmed).map(|(i, _)| i).collect();
    if !exact.is_empty() {
        return exact;
    }
    let lower = trimmed.to_ascii_lowercase();
    graph
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| n.label.to_ascii_lowercase().contains(&lower) || n.key.to_ascii_lowercase().contains(&lower))
        .map(|(i, _)| i)
        .collect()
}

/// Trace cycle-free cross-layer causal flows from `opts.from` to `opts.to` (or to leaf/cross-layer sinks).
pub fn trace_flow(graph: &EvidenceGraph, opts: &TraceFlowOptions) -> TraceFlowResult {
    let adj = Adjacency::build(graph);
    let max_depth = opts.max_depth.clamp(1, 16);
    let max_paths = opts.max_paths.clamp(1, 50);
    let from_seeds: Vec<usize> = select_nodes(graph, &opts.from)
        .into_iter()
        .filter(|&i| !opts.clean_room_only || !graph.nodes.get(i).is_some_and(|n| n.carries_target_content))
        .collect();
    let to_goals: BTreeSet<usize> = opts
        .to
        .as_deref()
        .map(|s| {
            select_nodes(graph, s).into_iter().filter(|&i| !opts.clean_room_only || !graph.nodes.get(i).is_some_and(|n| n.carries_target_content)).collect()
        })
        .unwrap_or_default();
    let has_goal = opts.to.is_some();

    let mut raw_paths: Vec<Vec<(usize, usize)>> = Vec::new(); // Vec<(edge_idx, next_node_idx)>
    let mut start_of_path: Vec<usize> = Vec::new();
    type QueueState = (usize, usize, Vec<(usize, usize)>);
    let mut queue: VecDeque<QueueState> = VecDeque::new(); // (start_idx, cur_idx, steps)
    let mut visited_expansions = 0usize;
    let mut enqueued = 0usize;
    const MAX_EXPANSIONS: usize = 8_000;
    const MAX_ENQUEUED: usize = 32_000;

    for &s in from_seeds.iter().take(32) {
        if has_goal && to_goals.len() == 1 && to_goals.contains(&s) {
            continue;
        }
        queue.push_back((s, s, Vec::new()));
        enqueued += 1;
    }

    while let Some((start, cur, path)) = queue.pop_front() {
        if visited_expansions >= MAX_EXPANSIONS || raw_paths.len() >= max_paths.saturating_mul(4) {
            break;
        }
        visited_expansions += 1;

        if path.len() >= max_depth {
            if !has_goal && !path.is_empty() {
                start_of_path.push(start);
                raw_paths.push(path);
            }
            continue;
        }

        let mut expanded = false;
        if let Some(outs) = adj.outgoing.get(cur) {
            for &ei in outs {
                if enqueued >= MAX_ENQUEUED {
                    break;
                }
                let Some(e) = graph.edges.get(ei) else { continue };
                if opts.clean_room_only && e.carries_target_content {
                    continue;
                }
                let Some(&ni) = adj.node_idx.get(e.to.as_str()) else { continue };
                if opts.clean_room_only && graph.nodes.get(ni).is_some_and(|n| n.carries_target_content) {
                    continue;
                }
                if ni == start || path.iter().any(|&(_, visited)| visited == ni) {
                    continue;
                }
                expanded = true;
                let mut next_path = path.clone();
                next_path.push((ei, ni));
                if has_goal && to_goals.contains(&ni) {
                    start_of_path.push(start);
                    raw_paths.push(next_path);
                } else {
                    queue.push_back((start, ni, next_path));
                    enqueued += 1;
                }
            }
        }
        if !expanded && !has_goal && !path.is_empty() {
            start_of_path.push(start);
            raw_paths.push(path);
        }
    }

    let mut ranked: Vec<(FlowPath, Vec<usize>, Vec<usize>)> = Vec::new();
    for (start, edges_and_nodes) in start_of_path.into_iter().zip(raw_paths) {
        let Some(first_node) = graph.nodes.get(start) else { continue };
        let mut steps = Vec::new();
        let mut layers: Vec<String> = vec![first_node.layer.clone()];
        let mut min_conf = GraphConfidence::Observed;
        let mut ev_set: BTreeSet<String> = BTreeSet::new();
        let mut node_indices = vec![start];
        let mut edge_indices = Vec::new();
        let mut story = format!("[{}] {}", first_node.layer, first_node.label);

        let mut cur_node = first_node;
        for (ei, ni) in edges_and_nodes {
            let (Some(e), Some(next_node)) = (graph.edges.get(ei), graph.nodes.get(ni)) else { continue };
            min_conf = min_conf.weaker(e.confidence);
            for id in &e.evidence_ids {
                ev_set.insert(id.clone());
            }
            if !layers.iter().any(|l| l == &next_node.layer) {
                layers.push(next_node.layer.clone());
            }
            story.push_str(&format!(" —({})→ [{}] {}", e.kind.as_str(), next_node.layer, next_node.label));
            steps.push(FlowStep {
                from_id: cur_node.id.clone(),
                from_label: cur_node.label.clone(),
                from_layer: cur_node.layer.clone(),
                edge_kind: e.kind,
                to_id: next_node.id.clone(),
                to_label: next_node.label.clone(),
                to_layer: next_node.layer.clone(),
                confidence: e.confidence,
                evidence_ids: e.evidence_ids.clone(),
            });
            node_indices.push(ni);
            edge_indices.push(ei);
            cur_node = next_node;
        }
        if steps.is_empty() {
            continue;
        }
        ranked.push((
            FlowPath { steps, layers_crossed: layers, min_confidence: min_conf, evidence_ids: ev_set.into_iter().collect(), story },
            node_indices,
            edge_indices,
        ));
    }

    ranked.sort_by(|(a, _, _), (b, _, _)| {
        Reverse(a.layers_crossed.len())
            .cmp(&Reverse(b.layers_crossed.len()))
            .then_with(|| a.steps.len().cmp(&b.steps.len()))
            .then_with(|| Reverse(a.min_confidence.rank()).cmp(&Reverse(b.min_confidence.rank())))
            .then_with(|| a.story.cmp(&b.story))
    });
    ranked.truncate(max_paths);

    let mut slice_nodes: BTreeSet<usize> = BTreeSet::new();
    let mut slice_edges: BTreeSet<usize> = BTreeSet::new();
    let mut paths = Vec::with_capacity(ranked.len());
    for (p, ns, es) in ranked {
        slice_nodes.extend(ns);
        slice_edges.extend(es);
        paths.push(p);
    }

    let nodes: Vec<GraphNode> = slice_nodes.into_iter().filter_map(|i| graph.nodes.get(i).cloned()).collect();
    let edges: Vec<GraphEdge> = slice_edges.into_iter().filter_map(|i| graph.edges.get(i).cloned()).collect();
    let carries_target_content = nodes.iter().any(|n| n.carries_target_content) || edges.iter().any(|e| e.carries_target_content);

    TraceFlowResult {
        graph_id: graph.graph_id.clone(),
        from_seeds: from_seeds.len(),
        to_goals: to_goals.len(),
        paths,
        slice: GraphSlice { nodes, edges },
        carries_target_content,
    }
}

/// Detect and deterministically rank coverage gaps across all 5 categories.
pub fn coverage_gaps(graph: &EvidenceGraph, opts: &GapOptions) -> CoverageGapsResult {
    let adj = Adjacency::build(graph);
    let degree = |id: &str| -> usize { adj.node_idx.get(id).map_or(0, |&i| adj.outgoing.get(i).map_or(0, Vec::len) + adj.incoming.get(i).map_or(0, Vec::len)) };

    let mut gaps: Vec<CoverageGap> = Vec::new();

    // 1. Dangling references
    for u in &graph.unresolved {
        let (base, sev, probe) = match u.reference_kind.as_str() {
            "exposed_release_check" => (8_500u32, GraphSeverity::High, "security_release_audit"),
            "unresolved_indirect_call" => (7_000, GraphSeverity::High, "native_function_study"),
            "unpaired_ipc_channel" => (7_000, GraphSeverity::High, "app_feature_follow"),
            "unresolved_schema_ref" => (6_200, GraphSeverity::Medium, "api_contract_show"),
            _ => (5_500, GraphSeverity::Medium, "core_evidence_show"),
        };
        let bonus = (degree(&u.from_node).min(15) as u32) * 100;
        gaps.push(CoverageGap {
            id: format!("gap_{}", u.id),
            category: GapCategory::DanglingReference,
            severity: sev,
            score_bps: base.saturating_add(bonus).min(10_000),
            domain: u.domain.clone(),
            node_id: Some(u.from_node.clone()),
            question: format!("Resolve {} '{}' ({})", u.reference_kind, u.target_hint, u.domain),
            reason: u.reason.clone(),
            suggested_probe: probe.into(),
            evidence_ids: u.evidence_ids.clone(),
            carries_target_content: u.carries_target_content,
        });
    }

    // 2. Unbacked endpoints, 4. Unlinked schemas, 5. Open unknowns
    for (idx, n) in graph.nodes.iter().enumerate() {
        let outs = adj.outgoing.get(idx).map(Vec::as_slice).unwrap_or(&[]);
        let ins = adj.incoming.get(idx).map(Vec::as_slice).unwrap_or(&[]);
        let deg = outs.len() + ins.len();
        let bonus = (deg.min(15) as u32) * 100;

        match n.kind {
            NodeKind::Endpoint => {
                let has_trigger = ins.iter().any(|&ei| graph.edges.get(ei).is_some_and(|e| e.kind == EdgeKind::TriggersRequest));
                let has_expose = ins.iter().any(|&ei| graph.edges.get(ei).is_some_and(|e| e.kind == EdgeKind::ExposesEndpoint));
                if has_trigger && !has_expose {
                    gaps.push(CoverageGap {
                        id: format!("gap_ep_trigger_{}", n.id),
                        category: GapCategory::UnbackedEndpoint,
                        severity: GraphSeverity::High,
                        score_bps: 7_000u32.saturating_add(bonus).min(10_000),
                        domain: n.layer.clone(),
                        node_id: Some(n.id.clone()),
                        question: format!("Which handler or service exposes endpoint '{}'?", n.label),
                        reason: "Endpoint is triggered by a caller but has no ExposesEndpoint edge.".into(),
                        suggested_probe: "api_contract_show".into(),
                        evidence_ids: n.evidence_ids.clone(),
                        carries_target_content: n.carries_target_content,
                    });
                } else if has_expose && !has_trigger {
                    gaps.push(CoverageGap {
                        id: format!("gap_ep_expose_{}", n.id),
                        category: GapCategory::UnbackedEndpoint,
                        severity: GraphSeverity::Medium,
                        score_bps: 6_000u32.saturating_add(bonus).min(10_000),
                        domain: n.layer.clone(),
                        node_id: Some(n.id.clone()),
                        question: format!("What client or UI flow calls exposed endpoint '{}'?", n.label),
                        reason: "Endpoint is exposed in a contract or binary but has no observed caller.".into(),
                        suggested_probe: "web_har_show".into(),
                        evidence_ids: n.evidence_ids.clone(),
                        carries_target_content: n.carries_target_content,
                    });
                }
            }
            NodeKind::DataSchema => {
                let linked = ins
                    .iter()
                    .chain(outs.iter())
                    .any(|&ei| graph.edges.get(ei).is_some_and(|e| matches!(e.kind, EdgeKind::ReadsSchema | EdgeKind::ValidatesInput)));
                if !linked {
                    gaps.push(CoverageGap {
                        id: format!("gap_schema_{}", n.id),
                        category: GapCategory::UnlinkedSchema,
                        severity: GraphSeverity::Low,
                        score_bps: 4_000u32.saturating_add(bonus).min(10_000),
                        domain: n.layer.clone(),
                        node_id: Some(n.id.clone()),
                        question: format!("Which endpoints or symbols read/validate schema '{}'?", n.label),
                        reason: "DataSchema node has no ReadsSchema or ValidatesInput edges.".into(),
                        suggested_probe: "db_sqlite_show".into(),
                        evidence_ids: n.evidence_ids.clone(),
                        carries_target_content: n.carries_target_content,
                    });
                }
            }
            NodeKind::Unknown => {
                let status = n.attributes.get("status").and_then(serde_json::Value::as_str).unwrap_or("open");
                if status != "resolved" {
                    let sev = match n.attributes.get("severity").and_then(serde_json::Value::as_str).unwrap_or("medium") {
                        "critical" => GraphSeverity::Critical,
                        "high" => GraphSeverity::High,
                        "low" => GraphSeverity::Low,
                        _ => GraphSeverity::Medium,
                    };
                    let base = match sev {
                        GraphSeverity::Critical => 8_500u32,
                        GraphSeverity::High => 7_200,
                        GraphSeverity::Medium => 5_500,
                        GraphSeverity::Low => 3_500,
                    };
                    let domain = n.attributes.get("domain").and_then(serde_json::Value::as_str).unwrap_or("epistemic");
                    gaps.push(CoverageGap {
                        id: format!("gap_unk_{}", n.id),
                        category: GapCategory::OpenUnknown,
                        severity: sev,
                        score_bps: base.saturating_add(bonus).min(10_000),
                        domain: domain.to_string(),
                        node_id: Some(n.id.clone()),
                        question: n.label.clone(),
                        reason: format!("Recorded unknown remains '{status}'."),
                        suggested_probe: "core_unknown_verify".into(),
                        evidence_ids: n.evidence_ids.clone(),
                        carries_target_content: n.carries_target_content,
                    });
                }
            }
            _ => {}
        }
    }

    // 3. Inferred-only edges
    for e in &graph.edges {
        if e.confidence == GraphConfidence::Inferred
            && let (Some(fn_), Some(tn_)) =
                (adj.node_idx.get(e.from.as_str()).and_then(|&i| graph.nodes.get(i)), adj.node_idx.get(e.to.as_str()).and_then(|&i| graph.nodes.get(i)))
            && fn_.kind != NodeKind::Unknown
            && tn_.kind != NodeKind::Unknown
        {
            let bonus = ((degree(&e.from) + degree(&e.to)).min(15) as u32) * 100;
            gaps.push(CoverageGap {
                id: format!("gap_inf_{}", e.id),
                category: GapCategory::InferredOnlyPath,
                severity: GraphSeverity::Medium,
                score_bps: 5_000u32.saturating_add(bonus).min(10_000),
                domain: tn_.layer.clone(),
                node_id: Some(tn_.id.clone()),
                question: format!("Verify inferred {} edge from '{}' to '{}'", e.kind.as_str(), fn_.label, tn_.label),
                reason: "Relationship rests only on Inferred evidence.".into(),
                suggested_probe: "core_evidence_show".into(),
                evidence_ids: e.evidence_ids.clone(),
                carries_target_content: e.carries_target_content,
            });
        }
    }

    if let Some(dom) = opts.domain.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        gaps.retain(|g| g.domain.eq_ignore_ascii_case(dom));
    }
    if let Some(min_sev) = opts.min_severity {
        gaps.retain(|g| g.severity >= min_sev);
    }

    gaps.sort_by(|a, b| {
        Reverse(a.severity).cmp(&Reverse(b.severity)).then_with(|| Reverse(a.score_bps).cmp(&Reverse(b.score_bps))).then_with(|| a.id.cmp(&b.id))
    });
    let total_gaps = gaps.len();
    let limit = if opts.limit == 0 { default_gap_limit() } else { opts.limit.min(500) };
    gaps.truncate(limit);
    let carries_target_content = gaps.iter().any(|g| g.carries_target_content);

    CoverageGapsResult { graph_id: graph.graph_id.clone(), total_gaps, gaps, carries_target_content }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EvidenceGraph;
    use breakitdown_evidence::{Authority, Confidence, Environment, EvidenceBuilder, Subject};
    use serde_json::json;

    fn build_cross_layer_graph() -> EvidenceGraph {
        let js = EvidenceBuilder::new(
            "js_app_map",
            Subject { kind: "electron".into(), sha256: Some("a".repeat(64)), name: Some("app.asar".into()) },
            Environment::builtin(false),
        )
        .result(json!({
            "modules": [{"path": "src/orders.ts", "functions": ["submitOrder"]}],
            "routes": [{"path": "/orders", "module": "src/orders.ts"}],
            "ipc": [{"channel": "orders:create", "paired": false, "invokers": [{"module": "src/orders.ts", "line": 12, "method": "invoke"}]}],
            "endpoints": [{"method": "POST", "url": "https://api.example.com/api/orders/99", "module": "src/orders.ts"}]
        }))
        .confidence(Confidence::Derived)
        .authority(Authority::OriginalFiles)
        .target_content(true)
        .build()
        .unwrap();

        let api = EvidenceBuilder::new(
            "api_contract_show",
            Subject { kind: "file".into(), sha256: Some("b".repeat(64)), name: Some("openapi.json".into()) },
            Environment::builtin(false),
        )
        .result(json!({
            "report": {
                "openapi": "3.1.0",
                "operations": [{"method": "POST", "path": "/api/orders/{id}", "declared_id": "createOrder", "has_request_body": true}],
                "schemas": [{"name": "Order"}, {"name": "UnusedAuditLog"}]
            }
        }))
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .target_content(true)
        .build()
        .unwrap();

        EvidenceGraph::sync(None, false, &[js, api], &[]).0
    }

    #[test]
    fn traces_cross_layer_flow_from_ui_to_schema_and_ranks_gaps() {
        let g = build_cross_layer_graph();
        let flow = trace_flow(
            &g,
            &TraceFlowOptions { from: "/orders".into(), to: Some("kind:data_schema".into()), max_depth: 8, max_paths: 5, clean_room_only: false },
        );
        assert!(!flow.paths.is_empty(), "expected path from /orders to Order schema");
        let p = &flow.paths[0];
        assert!(p.layers_crossed.contains(&"ui".to_string()));
        assert!(p.layers_crossed.contains(&"js".to_string()));
        assert!(p.layers_crossed.contains(&"api".to_string()));
        assert!(p.story.contains("POST /api/orders/{id}"));
        assert!(flow.carries_target_content);

        // Neighborhood query finds API endpoint from JS module.
        let q = query(&g, &QueryFilter { query: Some("src/orders.ts".into()), neighborhood_hops: 1, limit: 50, ..QueryFilter::default() });
        assert!(q.nodes.iter().any(|n| n.label.contains("orders:create")));

        // Coverage gaps detect unpaired IPC channel and unlinked schema.
        let gaps = coverage_gaps(&g, &GapOptions::default());
        assert!(gaps.gaps.iter().any(|g| g.category == GapCategory::DanglingReference && g.domain == "ipc"));
        assert!(gaps.gaps.iter().any(|g| g.category == GapCategory::UnlinkedSchema && g.question.contains("UnusedAuditLog")));
        // Gaps sorted descending by severity, then score_bps.
        for w in gaps.gaps.windows(2) {
            assert!(
                (Reverse(w[0].severity), Reverse(w[0].score_bps), &w[0].id) <= (Reverse(w[1].severity), Reverse(w[1].score_bps), &w[1].id),
                "gaps must be deterministically ranked"
            );
        }
    }

    #[test]
    fn trace_flow_terminates_cleanly_on_cycles_and_hostile_inputs() {
        let e_cyc = EvidenceBuilder::new(
            "native_call_graph_show",
            Subject { kind: "native".into(), sha256: Some("c".repeat(64)), name: Some("loop.bin".into()) },
            Environment::builtin(false),
        )
        .result(json!({
            "edges": [
                {"from": "0x1000", "to": "0x2000", "site": "0x1004"},
                {"from": "0x2000", "to": "0x1000", "site": "0x2004"}
            ]
        }))
        .confidence(Confidence::Derived)
        .authority(Authority::OriginalFiles)
        .build()
        .unwrap();
        let hostile = EvidenceBuilder::new("api_contract_show", Subject { kind: "file".into(), sha256: None, name: None }, Environment::builtin(true))
            .result(json!({"report": {"operations": "not-an-array", "schemas": [123, null, {}]}}))
            .confidence(Confidence::Inferred)
            .authority(Authority::OriginalFiles)
            .build()
            .unwrap();

        let (g, _) = EvidenceGraph::sync(None, false, &[e_cyc, hostile], &[]);
        let flow = trace_flow(&g, &TraceFlowOptions { from: "0x1000".into(), to: None, max_depth: 10, max_paths: 5, clean_room_only: false });
        assert_eq!(flow.paths.len(), 1);
        assert_eq!(flow.paths[0].steps.len(), 1);
    }
}
