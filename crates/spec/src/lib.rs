//! Behavioral Blueprint IR (`spec.bid.json`), zero-leak sanitizer, and Two-Room Clean-Room
//! provenance manifest (`L2`, pure Rust, `wasm32-unknown-unknown`-compatible).
//!
//! Zero `unsafe`, zero `std::fs` / `std::process`. Persistence and workspace enforcement live in `L4`.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unimplemented, clippy::todo, clippy::unreachable)]

pub mod compile;
pub mod provenance;
pub mod sanitize;

use breakitdown_evidence::{canonical_json, is_evidence_id, sha256_hex};
use breakitdown_evidence_graph::{GraphConfidence, GraphSeverity};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// Current persisted format version of `spec.bid.json`.
pub const SPEC_BID_VERSION: u32 = 1;

/// Provenance grounding required on every clause inside a [`BehavioralBlueprint`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClauseProvenance {
    /// Backing content-addressed evidence IDs (`ev_<64 hex>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_ids: Vec<String>,
    /// Backing open-question IDs (`unk_<16 hex>`) when behavior is not yet fully established.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown_ids: Vec<String>,
    /// Optional explicit assumption note when relying on an `Unknown`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assumption: Option<String>,
    pub confidence: GraphConfidence,
}

impl ClauseProvenance {
    pub fn is_valid_unknown_id(id: &str) -> bool {
        id.len() == 20 && id.starts_with("unk_") && id.bytes().skip(4).all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    }

    pub fn is_grounded(&self) -> bool {
        let valid_ev = self.evidence_ids.iter().any(|id| is_evidence_id(id));
        let valid_unk = self.unknown_ids.iter().any(|id| Self::is_valid_unknown_id(id));
        valid_ev || valid_unk
    }
}

/// One observable UI or behavioral state inside a [`StateMachineSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StateSpec {
    pub id: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observable_elements: Vec<String>,
}

/// One observable transition between two states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TransitionSpec {
    pub from: String,
    pub trigger: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<String>,
    pub to: String,
    pub observable_effect: String,
}

/// Abstract state machine capturing observable user/system flows without target identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StateMachineSpec {
    pub id: String,
    pub role: String,
    pub initial_state: String,
    pub states: Vec<StateSpec>,
    #[serde(default)]
    pub transitions: Vec<TransitionSpec>,
    pub provenance: ClauseProvenance,
}

/// Typed field inside a normalized behavioral data shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ShapeFieldSpec {
    pub name: String,
    pub value_type: String,
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constraints: Option<String>,
}

/// Version-stable data shape contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DataShapeSpec {
    pub id: String,
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub fields: Vec<ShapeFieldSpec>,
    pub provenance: ClauseProvenance,
}

/// Abstract CLI invocation contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CliContract {
    pub id: String,
    pub invocation_pattern: String,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin_shape: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout_shape: Option<String>,
    #[serde(default)]
    pub exit_codes: Vec<i32>,
    pub provenance: ClauseProvenance,
}

/// Relative HTTP/API contract with target hosts, domains, and query values stripped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HttpEndpointContract {
    pub id: String,
    pub method: String,
    pub path_template: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_shape: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_shape: Option<String>,
    #[serde(default)]
    pub status_codes: Vec<u16>,
    pub idempotent: bool,
    pub provenance: ClauseProvenance,
}

/// Abstract IPC / bridge channel contract (target channel names scrubbed to role IDs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IpcChannelContract {
    pub id: String,
    pub channel_role: String,
    pub direction: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_shape: Option<String>,
    pub effect_summary: String,
    pub provenance: ClauseProvenance,
}

/// Abstract storage entity contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StorageContract {
    pub id: String,
    pub store_kind: String,
    pub entity_name: String,
    #[serde(default)]
    pub fields: Vec<ShapeFieldSpec>,
    pub mutability: String,
    pub provenance: ClauseProvenance,
}

/// Grouped behavioral interface contracts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SpecContracts {
    #[serde(default)]
    pub cli: Vec<CliContract>,
    #[serde(default)]
    pub http: Vec<HttpEndpointContract>,
    #[serde(default)]
    pub ipc: Vec<IpcChannelContract>,
    #[serde(default)]
    pub storage: Vec<StorageContract>,
}

/// Observable error handling contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ErrorRuleSpec {
    pub id: String,
    pub condition: String,
    pub observable_status: String,
    pub retryable: bool,
    pub provenance: ClauseProvenance,
}

/// Observable invariant that any clean-room implementation must preserve.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InvariantSpec {
    pub id: String,
    pub category: String,
    pub statement: String,
    pub provenance: ClauseProvenance,
}

/// Black-box acceptance case usable by Stage S6 differential verifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AcceptanceCase {
    pub id: String,
    pub surface: String,
    pub stimulus: String,
    pub expected_outcome: String,
    pub provenance: ClauseProvenance,
}

/// Open question or fallback assumption recorded when Room 1 evidence was incomplete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SpecAssumption {
    pub unknown_id: String,
    pub domain: String,
    pub severity: GraphSeverity,
    pub question: String,
    pub fallback_behavior: String,
}

/// Zero-leakage sanitization audit finding (category + JSON pointer only; never echoes leaked text).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SanitizationFinding {
    pub category: String,
    pub location: String,
    pub detail: String,
}

/// Result of running the independent zero-leak verifier over a [`BehavioralBlueprint`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SanitizationAudit {
    pub checked_strings: usize,
    pub lexicon_entries_checked: usize,
    pub violations: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<SanitizationFinding>,
}

/// Validation failure returned by [`BehavioralBlueprint::validate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum SpecValidationError {
    UnsupportedVersion { found: u32, max_supported: u32 },
    IdMismatch { expected: String, found: String },
    UngroundedClause { clause_id: String },
    SanitizationViolation { count: usize },
    DuplicateClauseId { clause_id: String },
}

impl std::fmt::Display for SpecValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpecValidationError::UnsupportedVersion { found, max_supported } => {
                write!(f, "spec.bid.json version {found} is newer than supported version {max_supported}")
            }
            SpecValidationError::IdMismatch { expected, found } => {
                write!(f, "spec_id mismatch: expected {expected}, found {found}")
            }
            SpecValidationError::UngroundedClause { clause_id } => {
                write!(f, "clause '{clause_id}' has no valid backing evidence_id or unknown_id")
            }
            SpecValidationError::SanitizationViolation { count } => {
                write!(f, "behavioral blueprint failed sanitization audit with {count} violation(s)")
            }
            SpecValidationError::DuplicateClauseId { clause_id } => {
                write!(f, "duplicate clause id '{clause_id}'")
            }
        }
    }
}

impl std::error::Error for SpecValidationError {}

/// Versioned, content-addressed Behavioral Blueprint (`spec.bid.json`) bridging Room 1 and Room 2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BehavioralBlueprint {
    pub version: u32,
    /// `sb_` + 64 lowercase hex SHA-256 of canonical JSON excluding `spec_id`.
    pub spec_id: String,
    /// True when verified leak-free and sealed for Room 2 clean-room synthesis.
    pub sealed_for_room2: bool,
    pub title: String,
    /// Opaque `eg_<64 hex>` digest of the Room 1 evidence graph, when compiled from one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_graph_id: Option<String>,
    #[serde(default)]
    pub state_machines: Vec<StateMachineSpec>,
    #[serde(default)]
    pub contracts: SpecContracts,
    #[serde(default)]
    pub data_shapes: Vec<DataShapeSpec>,
    #[serde(default)]
    pub error_semantics: Vec<ErrorRuleSpec>,
    #[serde(default)]
    pub invariants: Vec<InvariantSpec>,
    #[serde(default)]
    pub acceptance_cases: Vec<AcceptanceCase>,
    #[serde(default)]
    pub open_assumptions: Vec<SpecAssumption>,
    pub sanitization_audit: SanitizationAudit,
}

impl BehavioralBlueprint {
    /// Compute canonical `sb_<64 hex>` SHA-256 over all fields except `spec_id`.
    pub fn compute_id(&self) -> String {
        let mut val = serde_json::to_value(self).unwrap_or_else(|_| json!({}));
        if let Value::Object(map) = &mut val {
            map.remove("spec_id");
        }
        format!("sb_{}", sha256_hex(canonical_json(&val).as_bytes()))
    }

    /// True when `spec_id` matches the canonical content hash.
    pub fn verify_id(&self) -> bool {
        self.compute_id() == self.spec_id
    }

    /// Total number of grounded specification clauses (excluding open assumptions).
    pub fn clause_count(&self) -> usize {
        self.state_machines.len()
            + self.contracts.cli.len()
            + self.contracts.http.len()
            + self.contracts.ipc.len()
            + self.contracts.storage.len()
            + self.data_shapes.len()
            + self.error_semantics.len()
            + self.invariants.len()
            + self.acceptance_cases.len()
    }

    /// Validate version, content hash, unique clause IDs, epistemic grounding, and zero-leak audit.
    pub fn validate(&self) -> Result<(), Vec<SpecValidationError>> {
        let mut errors = Vec::new();
        if self.version > SPEC_BID_VERSION {
            errors.push(SpecValidationError::UnsupportedVersion { found: self.version, max_supported: SPEC_BID_VERSION });
        }
        let expected = self.compute_id();
        if self.spec_id != expected {
            errors.push(SpecValidationError::IdMismatch { expected, found: self.spec_id.clone() });
        }

        let mut seen = BTreeSet::new();
        let mut check = |id: &str, prov: &ClauseProvenance| {
            if !seen.insert(id.to_string()) {
                errors.push(SpecValidationError::DuplicateClauseId { clause_id: id.to_string() });
            }
            if !prov.is_grounded() {
                errors.push(SpecValidationError::UngroundedClause { clause_id: id.to_string() });
            }
        };

        for sm in &self.state_machines {
            check(&sm.id, &sm.provenance);
        }
        for c in &self.contracts.cli {
            check(&c.id, &c.provenance);
        }
        for h in &self.contracts.http {
            check(&h.id, &h.provenance);
        }
        for i in &self.contracts.ipc {
            check(&i.id, &i.provenance);
        }
        for s in &self.contracts.storage {
            check(&s.id, &s.provenance);
        }
        for d in &self.data_shapes {
            check(&d.id, &d.provenance);
        }
        for e in &self.error_semantics {
            check(&e.id, &e.provenance);
        }
        for inv in &self.invariants {
            check(&inv.id, &inv.provenance);
        }
        for ac in &self.acceptance_cases {
            check(&ac.id, &ac.provenance);
        }

        if self.sanitization_audit.violations > 0 {
            errors.push(SpecValidationError::SanitizationViolation { count: self.sanitization_audit.violations });
        }

        if errors.is_empty() { Ok(()) } else { Err(errors) }
    }
}

/// Generate the Draft 2020-12 JSON Schema for [`BehavioralBlueprint`] (`spec.bid.json`).
pub fn spec_bid_schema() -> String {
    let schema = schemars::generate::SchemaSettings::draft2020_12().into_generator().into_root_schema_for::<BehavioralBlueprint>();
    serde_json::to_string_pretty(&schema).map(|s| s + "\n").unwrap_or_default()
}
