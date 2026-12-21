//! Unified Cross-Layer Evidence Graph (`L2`, pure Rust, `wasm32-unknown-unknown`-compatible).
//!
//! Indexes content-addressed [`Evidence`] and [`Unknown`] records into a deterministic,
//! tamper-verifiable graph of typed nodes (`Artifact`, `Symbol`, `DataSchema`, `Endpoint`,
//! `UiState`, `Capability`, `Unknown`) connected by evidence-backed edges (`Calls`,
//! `ReadsSchema`, `ExposesEndpoint`, `RendersState`, `TriggersRequest`, `ValidatesInput`,
//! `DependsOn`).
//!
//! No filesystem, network, process, or `unsafe` code lives here. Persistence lives in `L4`.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unimplemented, clippy::todo, clippy::unreachable)]

pub mod extract;
pub mod query;

use breakitdown_evidence::{Confidence, Evidence, Location, Severity, Unknown, canonical_json, sha256_hex};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Persisted schema version for `evidence-graph.json` and `clean-evidence-graph.json`.
pub const EVIDENCE_GRAPH_VERSION: u32 = 1;

/// Maximum locations retained on any single node, edge, or unresolved reference.
pub const MAX_LOCATIONS_PER_ENTITY: usize = 16;

/// Maximum attribute entries retained on any single node.
pub const MAX_ATTRS_PER_NODE: usize = 16;

/// Confidence level mirroring [`breakitdown_evidence::Confidence`] with `JsonSchema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum GraphConfidence {
    #[default]
    Inferred,
    Derived,
    Observed,
}

impl GraphConfidence {
    pub fn rank(self) -> u8 {
        match self {
            GraphConfidence::Inferred => 1,
            GraphConfidence::Derived => 2,
            GraphConfidence::Observed => 3,
        }
    }

    pub fn stronger(self, other: Self) -> Self {
        if self.rank() >= other.rank() { self } else { other }
    }

    pub fn weaker(self, other: Self) -> Self {
        if self.rank() <= other.rank() { self } else { other }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            GraphConfidence::Observed => "observed",
            GraphConfidence::Derived => "derived",
            GraphConfidence::Inferred => "inferred",
        }
    }
}

impl From<Confidence> for GraphConfidence {
    fn from(c: Confidence) -> Self {
        match c {
            Confidence::Observed => GraphConfidence::Observed,
            Confidence::Derived => GraphConfidence::Derived,
            Confidence::Inferred => GraphConfidence::Inferred,
        }
    }
}

impl From<GraphConfidence> for Confidence {
    fn from(c: GraphConfidence) -> Self {
        match c {
            GraphConfidence::Observed => Confidence::Observed,
            GraphConfidence::Derived => Confidence::Derived,
            GraphConfidence::Inferred => Confidence::Inferred,
        }
    }
}

/// Severity level mirroring [`breakitdown_evidence::Severity`] with `JsonSchema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum GraphSeverity {
    Low,
    #[default]
    Medium,
    High,
    Critical,
}

impl From<Severity> for GraphSeverity {
    fn from(s: Severity) -> Self {
        match s {
            Severity::Low => GraphSeverity::Low,
            Severity::Medium => GraphSeverity::Medium,
            Severity::High => GraphSeverity::High,
            Severity::Critical => GraphSeverity::Critical,
        }
    }
}

impl From<GraphSeverity> for Severity {
    fn from(s: GraphSeverity) -> Self {
        match s {
            GraphSeverity::Low => Severity::Low,
            GraphSeverity::Medium => Severity::Medium,
            GraphSeverity::High => Severity::High,
            GraphSeverity::Critical => Severity::Critical,
        }
    }
}

/// Target location span mirroring [`breakitdown_evidence::Location`] with `JsonSchema`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
pub struct GraphLocation {
    pub kind: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl GraphLocation {
    pub fn new(kind: impl Into<String>, value: impl Into<String>) -> Self {
        Self { kind: kind.into(), value: value.into(), label: None }
    }

    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }
}

impl From<&Location> for GraphLocation {
    fn from(loc: &Location) -> Self {
        Self { kind: loc.kind.clone(), value: loc.value.clone(), label: loc.label.clone() }
    }
}

/// Numeric rank for [`breakitdown_evidence::Confidence`] (`Observed=3 > Derived=2 > Inferred=1`).
pub fn confidence_rank(c: Confidence) -> u8 {
    GraphConfidence::from(c).rank()
}

/// Prevent graph tools and capability-registry snapshots from feeding back into future builds.
pub fn is_indexable_operation(op: &str) -> bool {
    !op.starts_with("graph_") && !op.starts_with("spec_") && !op.starts_with("verify_") && op != "plugins_capability_registry_show"
}

/// Node categories in the unified cross-layer evidence graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Artifact,
    Symbol,
    DataSchema,
    Endpoint,
    UiState,
    Capability,
    Unknown,
}

impl NodeKind {
    pub const ALL: [NodeKind; 7] =
        [NodeKind::Artifact, NodeKind::Symbol, NodeKind::DataSchema, NodeKind::Endpoint, NodeKind::UiState, NodeKind::Capability, NodeKind::Unknown];

    pub fn as_str(self) -> &'static str {
        match self {
            NodeKind::Artifact => "artifact",
            NodeKind::Symbol => "symbol",
            NodeKind::DataSchema => "data_schema",
            NodeKind::Endpoint => "endpoint",
            NodeKind::UiState => "ui_state",
            NodeKind::Capability => "capability",
            NodeKind::Unknown => "unknown",
        }
    }

    pub fn parse_id(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "artifact" => Some(NodeKind::Artifact),
            "symbol" => Some(NodeKind::Symbol),
            "data_schema" | "schema" => Some(NodeKind::DataSchema),
            "endpoint" => Some(NodeKind::Endpoint),
            "ui_state" | "ui" => Some(NodeKind::UiState),
            "capability" => Some(NodeKind::Capability),
            "unknown" => Some(NodeKind::Unknown),
            _ => None,
        }
    }
}

/// Edge categories connecting typed nodes in the unified evidence graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Calls,
    ReadsSchema,
    ExposesEndpoint,
    RendersState,
    TriggersRequest,
    ValidatesInput,
    DependsOn,
}

impl EdgeKind {
    pub const ALL: [EdgeKind; 7] = [
        EdgeKind::Calls,
        EdgeKind::ReadsSchema,
        EdgeKind::ExposesEndpoint,
        EdgeKind::RendersState,
        EdgeKind::TriggersRequest,
        EdgeKind::ValidatesInput,
        EdgeKind::DependsOn,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            EdgeKind::Calls => "calls",
            EdgeKind::ReadsSchema => "reads_schema",
            EdgeKind::ExposesEndpoint => "exposes_endpoint",
            EdgeKind::RendersState => "renders_state",
            EdgeKind::TriggersRequest => "triggers_request",
            EdgeKind::ValidatesInput => "validates_input",
            EdgeKind::DependsOn => "depends_on",
        }
    }

    pub fn parse_id(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "calls" => Some(EdgeKind::Calls),
            "reads_schema" => Some(EdgeKind::ReadsSchema),
            "exposes_endpoint" => Some(EdgeKind::ExposesEndpoint),
            "renders_state" => Some(EdgeKind::RendersState),
            "triggers_request" => Some(EdgeKind::TriggersRequest),
            "validates_input" => Some(EdgeKind::ValidatesInput),
            "depends_on" => Some(EdgeKind::DependsOn),
            _ => None,
        }
    }
}

/// Compute a deterministic `gn_<24 hex>` node identifier from canonical `(kind, key)`.
pub fn node_id_for(kind: NodeKind, key: &str) -> String {
    let digest = sha256_hex(canonical_json(&json!({"kind": kind, "key": key})).as_bytes());
    format!("gn_{}", digest.get(..24).unwrap_or(&digest))
}

/// Compute a deterministic `ge_<24 hex>` edge identifier from canonical `(from, to, kind)`.
pub fn edge_id_for(from: &str, to: &str, kind: EdgeKind) -> String {
    let digest = sha256_hex(canonical_json(&json!({"from": from, "to": to, "kind": kind})).as_bytes());
    format!("ge_{}", digest.get(..24).unwrap_or(&digest))
}

/// Compute a deterministic `gr_<24 hex>` unresolved-reference identifier.
pub fn unresolved_id_for(from_node: &str, reference_kind: &str, target_hint: &str) -> String {
    let digest = sha256_hex(canonical_json(&json!({"from_node": from_node, "reference_kind": reference_kind, "target_hint": target_hint})).as_bytes());
    format!("gr_{}", digest.get(..24).unwrap_or(&digest))
}

/// One typed node in the unified cross-layer evidence graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GraphNode {
    pub id: String,
    pub kind: NodeKind,
    /// Canonical deduplication key (e.g. `endpoint:http:POST:/api/orders/{}`).
    pub key: String,
    /// Readable label shown in queries and flow stories.
    pub label: String,
    /// Logical architectural layer (`ui`, `js`, `ipc`, `api`, `network`, `storage`, `native`, `firmware`, `security`, `epistemic`).
    pub layer: String,
    pub confidence: GraphConfidence,
    /// Sorted, deduplicated backing `ev_...` or `unk_...` IDs.
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    /// Sorted, deduplicated subject SHA-256 digests associated with this node.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_sha256s: Vec<String>,
    /// Bounded, sorted, deduplicated target locations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<GraphLocation>,
    /// Bounded, deterministic metadata attributes merged across observations.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, Value>,
    /// True if any backing observation carried target-derived content.
    #[serde(default, skip_serializing_if = "is_false")]
    pub carries_target_content: bool,
}

/// One directed, evidence-backed relationship in the unified evidence graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GraphEdge {
    pub id: String,
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
    pub confidence: GraphConfidence,
    /// Non-empty sorted, deduplicated list of backing `ev_...` or `unk_...` IDs.
    pub evidence_ids: Vec<String>,
    /// Bounded, sorted, deduplicated call/reference locations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<GraphLocation>,
    /// True if any backing observation carried target-derived content.
    #[serde(default, skip_serializing_if = "is_false")]
    pub carries_target_content: bool,
}

/// A dangling reference, unpaired IPC channel, unresolved indirect call, or exposed security check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UnresolvedReference {
    pub id: String,
    pub from_node: String,
    pub reference_kind: String,
    pub target_hint: String,
    pub domain: String,
    pub reason: String,
    pub evidence_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<GraphLocation>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub carries_target_content: bool,
}

/// Fingerprint of an indexed `Evidence` (`revision = None`) or `Unknown` (`revision = Some(r)`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
pub struct IndexedRecord {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
}

/// Summary statistics returned by [`EvidenceGraph::sync`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BuildStats {
    pub records_total: usize,
    pub records_reused: usize,
    pub records_indexed_now: usize,
    pub records_skipped_clean_room: usize,
    pub nodes_total: usize,
    pub edges_total: usize,
    pub unresolved_total: usize,
    pub nodes_by_kind: BTreeMap<String, usize>,
    pub edges_by_kind: BTreeMap<String, usize>,
}

/// Versioned, content-addressed cross-layer evidence graph persisted under `*.bid/graph/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EvidenceGraph {
    pub version: u32,
    /// `eg_` + 64 lowercase hex SHA-256 of canonical `(version, clean_room_only, nodes, edges, unresolved)`.
    pub graph_id: String,
    /// True when built strictly from clean-room, non-target-content records (`clean-evidence-graph.json`).
    pub clean_room_only: bool,
    /// Sorted list of indexed `Evidence` and `Unknown` records (used for incremental delta updates).
    #[serde(default)]
    pub indexed_records: Vec<IndexedRecord>,
    /// Nodes sorted strictly by `id`.
    #[serde(default)]
    pub nodes: Vec<GraphNode>,
    /// Edges sorted strictly by `id`. Every edge cites `>= 1` evidence ID and connects existing nodes.
    #[serde(default)]
    pub edges: Vec<GraphEdge>,
    /// Unresolved references sorted strictly by `id`.
    #[serde(default)]
    pub unresolved: Vec<UnresolvedReference>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl EvidenceGraph {
    /// Compute the canonical `eg_<64 hex>` digest for the graph contents.
    pub fn compute_id(&self) -> String {
        let payload = json!({
            "version": self.version,
            "clean_room_only": self.clean_room_only,
            "indexed_records": &self.indexed_records,
            "nodes": &self.nodes,
            "edges": &self.edges,
            "unresolved": &self.unresolved,
        });
        format!("eg_{}", sha256_hex(canonical_json(&payload).as_bytes()))
    }

    /// True when `graph_id` matches the canonical SHA-256 of the graph contents.
    pub fn verify_id(&self) -> bool {
        self.compute_id() == self.graph_id
    }

    /// True if any node, edge, or unresolved reference carries target-derived content.
    pub fn carries_target_content(&self) -> bool {
        self.nodes.iter().any(|n| n.carries_target_content)
            || self.edges.iter().any(|e| e.carries_target_content)
            || self.unresolved.iter().any(|u| u.carries_target_content)
    }

    /// Return aggregate counts for summaries and diagnostics.
    pub fn stats(&self, records_total: usize, records_reused: usize, records_indexed_now: usize, records_skipped_clean_room: usize) -> BuildStats {
        let mut nodes_by_kind: BTreeMap<String, usize> = BTreeMap::new();
        for n in &self.nodes {
            *nodes_by_kind.entry(n.kind.as_str().to_string()).or_insert(0) += 1;
        }
        let mut edges_by_kind: BTreeMap<String, usize> = BTreeMap::new();
        for e in &self.edges {
            *edges_by_kind.entry(e.kind.as_str().to_string()).or_insert(0) += 1;
        }
        BuildStats {
            records_total,
            records_reused,
            records_indexed_now,
            records_skipped_clean_room,
            nodes_total: self.nodes.len(),
            edges_total: self.edges.len(),
            unresolved_total: self.unresolved.len(),
            nodes_by_kind,
            edges_by_kind,
        }
    }

    /// Incrementally update (or cleanly rebuild) the graph from `evidence` and `unknowns`.
    ///
    /// - Skips non-indexable operations (`graph_*`, `plugins_capability_registry_show`).
    /// - When `clean_room_only == true`, excludes any `Evidence` where
    ///   `!ev.environment.clean_room || ev.carries_target_content`, and any `Unknown` citing a
    ///   non-clean-room evidence ID.
    /// - Uses the fast incremental append path when `existing` matches version, taint mode,
    ///   integrity (`verify_id()`), and every previously indexed record still exists unchanged.
    ///   Otherwise performs a full deterministic rebuild so removed/edited records leave no stale state.
    pub fn sync(existing: Option<&EvidenceGraph>, clean_room_only: bool, evidence: &[Evidence], unknowns: &[Unknown]) -> (Self, BuildStats) {
        let mut skipped_clean_room = 0usize;

        // Collect clean-room eligibility map for evidence IDs so Unknowns referencing tainted evidence are excluded too.
        let mut clean_ev_ids: BTreeSet<&str> = BTreeSet::new();
        let mut active_ev: BTreeMap<&str, &Evidence> = BTreeMap::new();
        let mut all_ev_ids: BTreeSet<&str> = BTreeSet::new();
        for ev in evidence {
            if !is_indexable_operation(&ev.operation) {
                continue;
            }
            all_ev_ids.insert(ev.id.as_str());
            let clean_ok = ev.environment.clean_room && !ev.carries_target_content;
            if clean_room_only && !clean_ok {
                skipped_clean_room += 1;
                continue;
            }
            if clean_ok {
                clean_ev_ids.insert(ev.id.as_str());
            }
            active_ev.insert(ev.id.as_str(), ev);
        }

        let mut active_unk: BTreeMap<&str, &Unknown> = BTreeMap::new();
        for u in unknowns {
            if clean_room_only {
                let cites_tainted = u.evidence_for.iter().chain(u.evidence_against.iter()).any(|id| {
                    (all_ev_ids.contains(id.as_str()) && !clean_ev_ids.contains(id.as_str())) || (id.starts_with("ev_") && !clean_ev_ids.contains(id.as_str()))
                });
                if cites_tainted {
                    skipped_clean_room += 1;
                    continue;
                }
            }
            active_unk.insert(u.id.as_str(), u);
        }

        // Build canonical record index fingerprint for the active input set.
        let mut current_records: BTreeMap<String, Option<u64>> = BTreeMap::new();
        for id in active_ev.keys() {
            current_records.insert((*id).to_string(), None);
        }
        for (id, u) in &active_unk {
            current_records.insert((*id).to_string(), Some(u.revision));
        }

        let can_increment = existing.is_some_and(|ex| {
            ex.version == EVIDENCE_GRAPH_VERSION
                && ex.clean_room_only == clean_room_only
                && ex.verify_id()
                && ex.indexed_records.iter().all(|rec| current_records.get(&rec.id).copied() == Some(rec.revision))
        });

        let mut builder = GraphBuilder::new(clean_room_only);
        let (reused_count, indexed_now) = if can_increment && let Some(ex) = existing {
            builder.seed_from(ex);
            let prev: BTreeSet<&str> = ex.indexed_records.iter().map(|r| r.id.as_str()).collect();
            let mut delta_count = 0usize;
            let mut added_ev = false;
            for (id, ev) in &active_ev {
                if !prev.contains(*id) {
                    extract::extract_evidence(&mut builder, ev);
                    delta_count += 1;
                    added_ev = true;
                }
            }
            for (id, u) in &active_unk {
                if !prev.contains(*id) || (added_ev && (!u.evidence_for.is_empty() || !u.evidence_against.is_empty())) {
                    extract::extract_unknown(&mut builder, u);
                    if !prev.contains(*id) {
                        delta_count += 1;
                    }
                }
            }
            (prev.len(), delta_count)
        } else {
            for ev in active_ev.values() {
                extract::extract_evidence(&mut builder, ev);
            }
            for u in active_unk.values() {
                extract::extract_unknown(&mut builder, u);
            }
            (0, active_ev.len() + active_unk.len())
        };

        let indexed_records: Vec<IndexedRecord> = current_records.into_iter().map(|(id, revision)| IndexedRecord { id, revision }).collect();
        let graph = builder.finish(indexed_records);
        let records_total = active_ev.len() + active_unk.len();
        let stats = graph.stats(records_total, reused_count, indexed_now, skipped_clean_room);
        (graph, stats)
    }
}

/// Generate the Draft 2020-12 JSON Schema for [`EvidenceGraph`].
pub fn evidence_graph_schema() -> String {
    let schema = schemars::generate::SchemaSettings::draft2020_12().into_generator().into_root_schema_for::<EvidenceGraph>();
    serde_json::to_string_pretty(&schema).map(|s| s + "\n").unwrap_or_default()
}

/// Mutable deterministic accumulator used during graph construction and extraction.
#[derive(Debug, Default)]
pub struct GraphBuilder {
    clean_room_only: bool,
    nodes: BTreeMap<String, GraphNode>,
    edges: BTreeMap<String, GraphEdge>,
    unresolved: BTreeMap<String, UnresolvedReference>,
    /// Tracks which nodes cite each evidence ID (for linking `Unknown` records to their backing nodes).
    nodes_by_evidence: BTreeMap<String, BTreeSet<String>>,
}

impl GraphBuilder {
    pub fn new(clean_room_only: bool) -> Self {
        Self { clean_room_only, ..Self::default() }
    }

    pub fn clean_room_only(&self) -> bool {
        self.clean_room_only
    }

    fn seed_from(&mut self, ex: &EvidenceGraph) {
        for n in &ex.nodes {
            for eid in &n.evidence_ids {
                self.nodes_by_evidence.entry(eid.clone()).or_default().insert(n.id.clone());
            }
            self.nodes.insert(n.id.clone(), n.clone());
        }
        for e in &ex.edges {
            self.edges.insert(e.id.clone(), e.clone());
        }
        for u in &ex.unresolved {
            self.unresolved.insert(u.id.clone(), u.clone());
        }
    }

    pub fn nodes_for_evidence(&self, evidence_id: &str) -> Vec<String> {
        self.nodes_by_evidence.get(evidence_id).map(|s| s.iter().cloned().collect()).unwrap_or_default()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_node(
        &mut self,
        kind: NodeKind,
        key: &str,
        label: &str,
        layer: &str,
        confidence: GraphConfidence,
        evidence_id: &str,
        target_sha256: Option<&str>,
        locations: &[GraphLocation],
        attributes: BTreeMap<String, Value>,
        carries_target_content: bool,
    ) -> String {
        let id = node_id_for(kind, key);
        let safe_label = truncate_str(label, 256);
        let safe_key = truncate_str(key, 512);
        let taint = !self.clean_room_only && carries_target_content;
        self.nodes_by_evidence.entry(evidence_id.to_string()).or_default().insert(id.clone());

        let node = self.nodes.entry(id.clone()).or_insert_with(|| GraphNode {
            id: id.clone(),
            kind,
            key: safe_key,
            label: safe_label.clone(),
            layer: layer.to_string(),
            confidence,
            evidence_ids: Vec::new(),
            target_sha256s: Vec::new(),
            locations: Vec::new(),
            attributes: BTreeMap::new(),
            carries_target_content: taint,
        });

        // Commutative, associative, idempotent merge (join-semilattice):
        // label, layer, and attributes converge identically regardless of arrival or incremental order.
        let better_label = if safe_label.is_empty() {
            false
        } else if node.label.is_empty() || confidence.rank() > node.confidence.rank() {
            true
        } else if confidence.rank() == node.confidence.rank() {
            let new_tmpl = safe_label.contains('{');
            let old_tmpl = node.label.contains('{');
            match (new_tmpl, old_tmpl) {
                (true, false) => true,
                (false, true) => false,
                _ => safe_label < node.label,
            }
        } else {
            false
        };
        if better_label {
            node.label = safe_label;
        }
        let better_layer = if layer.is_empty() {
            false
        } else if node.layer.is_empty() || confidence.rank() > node.confidence.rank() {
            true
        } else {
            confidence.rank() == node.confidence.rank() && layer < node.layer.as_str()
        };
        if better_layer {
            node.layer = layer.to_string();
        }
        node.confidence = node.confidence.stronger(confidence);
        node.carries_target_content |= taint;
        push_sorted_unique(&mut node.evidence_ids, evidence_id.to_string());
        if let Some(sha) = target_sha256
            && !sha.is_empty()
        {
            push_sorted_unique(&mut node.target_sha256s, sha.to_ascii_lowercase());
        }
        merge_locations(&mut node.locations, locations);
        for (k, v) in attributes {
            match node.attributes.get(&k) {
                Some(existing) => {
                    if canonical_json(&v) < canonical_json(existing) {
                        node.attributes.insert(k, v);
                    }
                }
                None if node.attributes.len() < MAX_ATTRS_PER_NODE => {
                    node.attributes.insert(k, v);
                }
                None => {}
            }
        }
        id
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_edge(
        &mut self,
        from: &str,
        to: &str,
        kind: EdgeKind,
        confidence: GraphConfidence,
        evidence_id: &str,
        locations: &[GraphLocation],
        carries_target_content: bool,
    ) -> Option<String> {
        if from.is_empty() || to.is_empty() || evidence_id.is_empty() || from == to {
            return None;
        }
        if !self.nodes.contains_key(from) || !self.nodes.contains_key(to) {
            return None;
        }
        let id = edge_id_for(from, to, kind);
        let taint = !self.clean_room_only && carries_target_content;
        let edge = self.edges.entry(id.clone()).or_insert_with(|| GraphEdge {
            id: id.clone(),
            from: from.to_string(),
            to: to.to_string(),
            kind,
            confidence,
            evidence_ids: Vec::new(),
            locations: Vec::new(),
            carries_target_content: taint,
        });
        edge.confidence = edge.confidence.stronger(confidence);
        edge.carries_target_content |= taint;
        push_sorted_unique(&mut edge.evidence_ids, evidence_id.to_string());
        merge_locations(&mut edge.locations, locations);
        Some(id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_unresolved(
        &mut self,
        from_node: &str,
        reference_kind: &str,
        target_hint: &str,
        domain: &str,
        reason: &str,
        evidence_id: &str,
        locations: &[GraphLocation],
        carries_target_content: bool,
    ) -> String {
        let hint = truncate_str(target_hint, 256);
        let id = unresolved_id_for(from_node, reference_kind, &hint);
        let taint = !self.clean_room_only && carries_target_content;
        let rec = self.unresolved.entry(id.clone()).or_insert_with(|| UnresolvedReference {
            id: id.clone(),
            from_node: from_node.to_string(),
            reference_kind: reference_kind.to_string(),
            target_hint: hint,
            domain: domain.to_string(),
            reason: truncate_str(reason, 512),
            evidence_ids: Vec::new(),
            locations: Vec::new(),
            carries_target_content: taint,
        });
        rec.carries_target_content |= taint;
        push_sorted_unique(&mut rec.evidence_ids, evidence_id.to_string());
        merge_locations(&mut rec.locations, locations);
        id
    }

    pub fn finish(self, mut indexed_records: Vec<IndexedRecord>) -> EvidenceGraph {
        indexed_records.sort();
        indexed_records.dedup();
        let nodes: Vec<GraphNode> = self.nodes.into_values().collect();
        let valid_ids: BTreeSet<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
        let edges: Vec<GraphEdge> = self
            .edges
            .into_values()
            .filter(|e| !e.evidence_ids.is_empty() && valid_ids.contains(e.from.as_str()) && valid_ids.contains(e.to.as_str()))
            .collect();
        let unresolved: Vec<UnresolvedReference> = self.unresolved.into_values().filter(|u| !u.evidence_ids.is_empty()).collect();

        let mut graph = EvidenceGraph {
            version: EVIDENCE_GRAPH_VERSION,
            graph_id: String::new(),
            clean_room_only: self.clean_room_only,
            indexed_records,
            nodes,
            edges,
            unresolved,
        };
        graph.graph_id = graph.compute_id();
        graph
    }
}

fn push_sorted_unique(vec: &mut Vec<String>, item: String) {
    if let Err(idx) = vec.binary_search(&item) {
        vec.insert(idx, item);
    }
}

fn merge_locations(dst: &mut Vec<GraphLocation>, incoming: &[GraphLocation]) {
    if incoming.is_empty() {
        return;
    }
    let mut set: BTreeSet<GraphLocation> = dst.drain(..).collect();
    for loc in incoming {
        set.insert(loc.clone());
    }
    *dst = set.into_iter().take(MAX_LOCATIONS_PER_ENTITY).collect();
}

pub(crate) fn truncate_str(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use breakitdown_evidence::{Authority, Environment, EvidenceBuilder, Severity, Subject};

    fn ev(op: &str, kind: &str, sha: &str, result: Value, clean_room: bool, carries: bool) -> Evidence {
        EvidenceBuilder::new(op, Subject { kind: kind.into(), sha256: Some(sha.into()), name: Some("demo".into()) }, Environment::builtin(clean_room))
            .result(result)
            .confidence(Confidence::Observed)
            .authority(Authority::OriginalFiles)
            .target_content(carries)
            .build()
            .unwrap()
    }

    #[test]
    fn permutation_and_incremental_determinism_and_tamper_detection() {
        let e1 = ev(
            "api_contract_show",
            "file",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            json!({
                "report": {
                    "openapi": "3.1.0",
                    "operations": [{"method": "post", "path": "/api/orders/{id}", "declared_id": "updateOrder", "has_request_body": true}],
                    "schemas": [{"name": "Order"}],
                    "unresolved_ref_count": 1
                }
            }),
            false,
            true,
        );
        let e2 = ev(
            "db_sqlite_show",
            "database",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            json!({"tables": [{"name": "order"}]}),
            false,
            true,
        );
        let e3 = ev(
            "web_har_show",
            "capture",
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            json!({"endpoints": [{"method": "POST", "url": "https://example.com/api/orders/12345?verbose=1"}]}),
            false,
            true,
        );
        let u1 = Unknown::new("Does updateOrder accept partial patches?", "api", Severity::High);

        let (g_fwd, stats_fwd) = EvidenceGraph::sync(None, false, &[e1.clone(), e2.clone(), e3.clone()], std::slice::from_ref(&u1));
        let (g_rev, _) = EvidenceGraph::sync(None, false, &[e3.clone(), e1.clone(), e2.clone()], std::slice::from_ref(&u1));
        assert_eq!(g_fwd.graph_id, g_rev.graph_id, "graph_id must be permutation-invariant");
        assert!(g_fwd.verify_id());
        assert_eq!(stats_fwd.records_reused, 0);
        assert_eq!(stats_fwd.records_indexed_now, 4);

        // Incremental build from [e1, e2] then adding [e3, u1] converges to identical graph_id.
        let (g_part, _) = EvidenceGraph::sync(None, false, &[e1.clone(), e2.clone()], &[]);
        let (g_inc, stats_inc) = EvidenceGraph::sync(Some(&g_part), false, &[e1.clone(), e2.clone(), e3.clone()], std::slice::from_ref(&u1));
        assert_eq!(g_inc.graph_id, g_fwd.graph_id, "incremental graph must match full rebuild");
        assert_eq!(stats_inc.records_reused, 2);
        assert_eq!(stats_inc.records_indexed_now, 2);

        // Re-running with zero changes reuses every record.
        let (g_same, stats_same) = EvidenceGraph::sync(Some(&g_inc), false, &[e1.clone(), e2.clone(), e3.clone()], std::slice::from_ref(&u1));
        assert_eq!(g_same.graph_id, g_fwd.graph_id);
        assert_eq!(stats_same.records_indexed_now, 0);

        // Removing an evidence record triggers a clean rebuild with zero stale nodes.
        let (g_small, stats_small) = EvidenceGraph::sync(Some(&g_inc), false, std::slice::from_ref(&e2), &[]);
        assert_eq!(stats_small.records_reused, 0);
        assert_ne!(g_small.graph_id, g_fwd.graph_id);

        // Tamper detection.
        let mut tampered = g_fwd.clone();
        tampered.nodes[0].label = "tampered".into();
        assert!(!tampered.verify_id());

        // Self-indexing prevention.
        let self_ev = ev("graph_build", "project", "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", json!({}), true, false);
        let (g_after_self, stats_self) = EvidenceGraph::sync(Some(&g_same), false, &[e1, e2, e3, self_ev], &[u1]);
        assert_eq!(g_after_self.graph_id, g_same.graph_id);
        assert_eq!(stats_self.records_indexed_now, 0);

        // Clean schema serialization round-trip.
        let schema = evidence_graph_schema();
        assert!(schema.contains("EvidenceGraph") && schema.contains("graph_id"));
    }

    #[test]
    fn clean_room_mode_excludes_target_content_and_tainted_unknowns() {
        let deep = ev(
            "native_functions_list",
            "native",
            "1111111111111111111111111111111111111111111111111111111111111111",
            json!({"functions": [{"name": "secret_internal_fn", "address": "0x1000"}]}),
            false,
            true,
        );
        let clean = ev(
            "web_site_capture",
            "website",
            "2222222222222222222222222222222222222222222222222222222222222222",
            json!({"url": "https://example.com/pricing", "states": [{"label": "Menu open"}]}),
            true,
            false,
        );
        let mut tainted_u = Unknown::new("What does secret_internal_fn do?", "native", Severity::High);
        tainted_u.evidence_for.push(deep.id.clone());
        let clean_u = Unknown::new("How does the pricing toggle behave?", "ui", Severity::Medium);

        let (g, stats) = EvidenceGraph::sync(None, true, &[deep, clean], &[tainted_u, clean_u]);
        assert!(g.clean_room_only);
        assert!(!g.carries_target_content());
        assert_eq!(stats.records_skipped_clean_room, 2);
        let serialized = serde_json::to_string(&g).unwrap();
        assert!(!serialized.contains("secret_internal_fn"));
        assert!(serialized.contains("pricing"));
    }
}
