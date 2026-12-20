//! Auditable Clean-Room Provenance Manifest (`clean-room-provenance.json`, `PROVENANCE_VERSION = 1`).
//!
//! Records **counts and opaque cryptographic digests only** — never target paths, symbols, strings,
//! or raw bytes — proving that Room 2 received only a sanitized, sealed `spec.bid.json`.

use crate::{BehavioralBlueprint, SanitizationAudit};
use breakitdown_evidence::{canonical_json, sha256_hex};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Current persisted format version of `clean-room-provenance.json`.
pub const PROVENANCE_VERSION: u32 = 1;

/// Mode under which Room 1 and Room 2 executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IsolationMode {
    TwoRoomCleanRoom,
    SingleRoomCleanRoom,
}

/// Opaque digest-only summary of Room 1 inputs (zero target names/paths/bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Room1Summary {
    pub evidence_record_count: usize,
    pub unknown_record_count: usize,
    pub evidence_set_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_graph_id: Option<String>,
    pub sanitization_audit: SanitizationAudit,
}

/// Enforced workspace isolation policy governing Room 2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Room2Policy {
    pub sealed: bool,
    pub target_access_blocked: bool,
    pub investigation_store_blocked: bool,
    pub deep_capture_blocked: bool,
    pub allowed_workspace_paths: Vec<String>,
    pub blocked_workspace_paths: Vec<String>,
}

impl Default for Room2Policy {
    fn default() -> Self {
        Self {
            sealed: true,
            target_access_blocked: true,
            investigation_store_blocked: true,
            deep_capture_blocked: true,
            allowed_workspace_paths: vec!["spec.bid.json".into(), "app/".into(), "checks/".into()],
            blocked_workspace_paths: vec![
                "investigation.bid/".into(),
                "investigation.cany/".into(),
                "capture/".into(),
                "reference/".into(),
                "attachments/".into(),
                "transcript.json".into(),
                "extract-transcript.json".into(),
            ],
        }
    }
}

/// One attestation confirming a clean-room or sanitization invariant held.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VerificationAttestation {
    pub check: String,
    pub passed: bool,
    pub detail: String,
}

/// Content-addressed digest of one Room 2 output file under `app/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OutputArtifactDigest {
    pub rel_path: String,
    pub sha256: String,
    pub bytes: u64,
}

/// Versioned, content-addressed Clean-Room Provenance Manifest (`clean-room-provenance.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CleanRoomProvenance {
    pub version: u32,
    /// `crp_` + 64 lowercase hex SHA-256 of canonical JSON excluding `provenance_id`.
    pub provenance_id: String,
    pub isolation_mode: IsolationMode,
    pub spec_id: String,
    pub spec_sha256: String,
    pub room1_summary: Room1Summary,
    pub room2_policy: Room2Policy,
    #[serde(default)]
    pub verification_attestations: Vec<VerificationAttestation>,
    #[serde(default)]
    pub output_artifacts: Vec<OutputArtifactDigest>,
}

impl CleanRoomProvenance {
    /// Build a provenance manifest bound cryptographically to `spec` and `spec_bytes`.
    pub fn build(
        spec: &BehavioralBlueprint,
        spec_bytes: &[u8],
        isolation_mode: IsolationMode,
        evidence_ids: &[String],
        unknown_count: usize,
        output_artifacts: Vec<OutputArtifactDigest>,
    ) -> Self {
        let mut sorted_ev = evidence_ids.to_vec();
        sorted_ev.sort();
        sorted_ev.dedup();
        let evidence_set_digest = sha256_hex(canonical_json(&json!(sorted_ev)).as_bytes());
        let spec_sha256 = sha256_hex(spec_bytes);

        let attestations = vec![
            VerificationAttestation {
                check: "spec_hash_integrity".into(),
                passed: spec.verify_id(),
                detail: "spec_id matches canonical SHA-256 digest of blueprint contents.".into(),
            },
            VerificationAttestation {
                check: "zero_leak_sanitization".into(),
                passed: spec.sanitization_audit.violations == 0,
                detail: format!(
                    "Checked {} string(s) against {} Room 1 lexicon token(s); {} violation(s).",
                    spec.sanitization_audit.checked_strings, spec.sanitization_audit.lexicon_entries_checked, spec.sanitization_audit.violations
                ),
            },
            VerificationAttestation {
                check: "room2_seal_active".into(),
                passed: spec.sealed_for_room2,
                detail: "Workspace quarantine blocks target, investigation store, and Room 1 capture paths.".into(),
            },
        ];

        let mut prov = Self {
            version: PROVENANCE_VERSION,
            provenance_id: String::new(),
            isolation_mode,
            spec_id: spec.spec_id.clone(),
            spec_sha256,
            room1_summary: Room1Summary {
                evidence_record_count: sorted_ev.len(),
                unknown_record_count: unknown_count,
                evidence_set_digest,
                source_graph_id: spec.source_graph_id.clone(),
                sanitization_audit: spec.sanitization_audit.clone(),
            },
            room2_policy: Room2Policy::default(),
            verification_attestations: attestations,
            output_artifacts,
        };
        prov.provenance_id = prov.compute_id();
        prov
    }

    /// Compute canonical `crp_<64 hex>` SHA-256 over all fields except `provenance_id`.
    pub fn compute_id(&self) -> String {
        let mut val = serde_json::to_value(self).unwrap_or_else(|_| json!({}));
        if let Value::Object(map) = &mut val {
            map.remove("provenance_id");
        }
        format!("crp_{}", sha256_hex(canonical_json(&val).as_bytes()))
    }

    /// True when `provenance_id` matches the canonical content hash.
    pub fn verify_id(&self) -> bool {
        self.compute_id() == self.provenance_id
    }
}

/// Generate the Draft 2020-12 JSON Schema for [`CleanRoomProvenance`].
pub fn clean_room_provenance_schema() -> String {
    let schema = schemars::generate::SchemaSettings::draft2020_12().into_generator().into_root_schema_for::<CleanRoomProvenance>();
    serde_json::to_string_pretty(&schema).map(|s| s + "\n").unwrap_or_default()
}
