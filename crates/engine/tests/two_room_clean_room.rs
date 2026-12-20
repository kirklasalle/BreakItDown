//! End-to-end integration tests for Stage S5 Behavioral Blueprints (`spec.bid.json`) and
//! Provable Two-Room Clean-Room Isolation ("Chinese Wall"):
//! - Room 1 (Deep) compiles a sealed `spec.bid.json` + `clean-room-provenance.json` with zero
//!   target symbols, strings, paths, hosts, or binary hashes.
//! - Room 2 (Clean Room) reads `spec.bid.json`, is HARD-BLOCKED from Room 1 artifacts
//!   (`investigation.bid/`, `capture/`, `reference/`) and from mutating `spec.bid.json` or
//!   `clean-room-provenance.json`, builds cleanly in `app/`, and verifies provenance.
//! - Tampering with `spec.bid.json` fails both `spec_validate` and `spec_provenance_verify`.
//! - Published Draft 2020-12 schemas are up to date.

use breakitdown_engine::inbox::InboxDir;
use breakitdown_engine::project::{Project, Purpose};
use breakitdown_engine::tools::interaction_tools::off_limits;
use breakitdown_engine::workspace::{PROVENANCE_FILE, SPEC_FILE, TargetRef, Workspace};
use breakitdown_engine::{CallOptions, Caller, Engine, Session};
use breakitdown_evidence::{Authority, Confidence, Environment, ErrorCode, EvidenceBuilder, Severity, Subject, Unknown};
use serde_json::{Value, json};
use std::path::Path;

fn call(engine: &Engine, tool: &str, params: Value) -> Value {
    engine.call(tool, params, CallOptions::new(Caller::Cli)).unwrap_or_else(|e| panic!("{tool} failed: {e}")).to_json()
}

fn engine_for_workspace(cfg: &Path, ws: &Workspace, deep: bool) -> Engine {
    let mut sess = Session::isolated(cfg);
    sess.settings.deep_mode = deep;
    let inv_dir = ws.investigation_dir();
    let proj = if inv_dir.join("project.toml").is_file() {
        Project::open(&inv_dir).unwrap()
    } else {
        Project::create(&inv_dir, "TwoRoomStudy", Purpose::OwnOrAuthorized).unwrap()
    };
    sess.open_project(proj).unwrap();
    sess.ext.insert(std::sync::Arc::new(InboxDir(ws.inbox_dir())));
    Engine::new(sess)
}

#[test]
fn two_room_clean_room_quarantines_room1_and_verifies_provenance() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("cfg");
    let target_dir = tmp.path().join("original_secret_app");
    std::fs::create_dir_all(&target_dir).unwrap();
    std::fs::write(target_dir.join("secret.bin"), b"MZ_proprietary_binary_bytes").unwrap();

    let ws = Workspace::create(&tmp.path().join("projects"), "clean-rebuild", "Rebuild the order API cleanly", TargetRef::Local { path: target_dir.clone() })
        .unwrap();
    std::fs::create_dir_all(ws.capture_dir()).unwrap();
    std::fs::write(ws.capture_dir().join("README.md"), "# Secret Room 1 Capture\ninternal_symbol_xyz").unwrap();
    std::fs::create_dir_all(ws.reference_dir()).unwrap();
    std::fs::write(ws.reference_dir().join("ref.txt"), "room 1 reference note").unwrap();

    // ---- Room 1 (Deep study -> sealed spec.bid.json + clean-room-provenance.json) ----
    let room1 = engine_for_workspace(&cfg, &ws, true);
    let deep_ev = EvidenceBuilder::new(
        "js_app_map",
        Subject { kind: "electron".into(), sha256: Some("a".repeat(64)), name: Some("original_secret_app.asar".into()) },
        Environment::builtin(false),
    )
    .result(json!({
        "modules": [{"path": "src/proprietary_engine.ts", "functions": ["secretPricingAlgorithm"]}],
        "routes": [{"path": "/orders", "module": "src/proprietary_engine.ts"}],
        "ipc": [{"channel": "secretApp:submitOrder", "paired": false, "invokers": [{"module": "src/proprietary_engine.ts", "line": 7, "method": "invoke"}]}],
        "endpoints": [{"method": "POST", "url": "https://private.orig.test/api/orders/123", "module": "src/proprietary_engine.ts"}]
    }))
    .confidence(Confidence::Derived)
    .authority(Authority::OriginalFiles)
    .target_content(true)
    .build()
    .unwrap();
    let unk = Unknown::new("Does secretPricingAlgorithm apply discounts before tax?", "pricing", Severity::High);
    room1.session().record(deep_ev).unwrap();
    room1.session().put_unknown(unk).unwrap();

    let _g = call(&room1, "graph_build", json!({}));
    let compiled = call(&room1, "spec_compile", json!({"title": "Order Workflow"}));
    assert_eq!(compiled["result"]["sealed_for_room2"], true);
    assert_eq!(compiled["result"]["isolation_mode"], "two_room_clean_room");
    assert_eq!(compiled["result"]["sanitization_audit"]["violations"], 0);
    assert!(ws.spec_path().is_file());
    assert!(ws.provenance_path().is_file());
    assert!(ws.has_sealed_two_room_spec());

    // Verify zero leaks on disk.
    let spec_disk = std::fs::read_to_string(ws.spec_path()).unwrap();
    for leak in ["secretPricingAlgorithm", "proprietary_engine", "secretApp:submitOrder", "private.orig.test", "original_secret_app"] {
        assert!(!spec_disk.contains(leak), "Room 1 secret leaked into spec.bid.json: {leak}");
    }

    // ---- Room 2 (Clean-Room synthesis strictly from spec.bid.json) ----
    let room2 = engine_for_workspace(&cfg, &ws, false);
    assert!(ws.has_sealed_two_room_spec());

    // Room 2 can read/validate spec.bid.json and verify provenance.
    let shown = call(&room2, "spec_show", json!({}));
    assert_eq!(shown["result"]["sealed_for_room2"], true);
    let val = call(&room2, "spec_validate", json!({}));
    assert_eq!(val["result"]["valid"], true);

    // Room 2 MUST be blocked from reading/listing/searching Room 1 folders.
    for blocked in ["capture/README.md", "investigation.bid/project.toml", "reference/ref.txt"] {
        let err = room2.call("build_file_read", json!({"path": blocked}), CallOptions::new(Caller::Cli)).unwrap_err();
        assert_eq!(err.code, ErrorCode::FeatureMissing, "expected block on {blocked}: {err}");
        assert_eq!(err.details.as_ref().and_then(|d| d["reason"].as_str()), Some("two_room_clean_room"));
    }
    for dir in ["capture", "investigation.bid", "reference"] {
        assert!(room2.call("build_files_list", json!({"path": dir}), CallOptions::new(Caller::Cli)).is_err());
        assert!(room2.call("build_files_search", json!({"path": dir, "text": "a"}), CallOptions::new(Caller::Cli)).is_err());
    }
    // Listing workspace root hides Room 1 folders.
    let root_list = call(&room2, "build_files_list", json!({"path": "."}));
    let paths: Vec<&str> = root_list["result"]["entries"].as_array().unwrap().iter().filter_map(|e| e["path"].as_str()).collect();
    for hidden in ["capture/", "investigation.bid/", "reference/"] {
        assert!(!paths.contains(&hidden), "Room 1 path visible in Room 2 listing: {paths:?}");
    }

    // Room 2 MUST be blocked from overwriting sealed spec.bid.json via spec_compile.
    let recomp_err = room2.call("spec_compile", json!({"title": "Overwrite Attempt"}), CallOptions::new(Caller::Cli)).unwrap_err();
    assert_eq!(recomp_err.code, ErrorCode::FeatureMissing);

    // External coding-agent off_limits guard blocks Room 1 paths, spec edits, and shell commands.
    assert!(off_limits(Some(&ws), "Read", &json!({"file_path": ws.capture_dir().join("README.md").display().to_string()})).is_some());
    assert!(off_limits(Some(&ws), "Read", &json!({"file_path": ws.investigation_dir().join("project.toml").display().to_string()})).is_some());
    assert!(off_limits(Some(&ws), "Write", &json!({"file_path": ws.spec_path().display().to_string()})).is_some());
    assert!(off_limits(Some(&ws), "Write", &json!({"file_path": ws.provenance_path().display().to_string()})).is_some());
    assert!(off_limits(Some(&ws), "Bash", &json!({"command": "cat capture/README.md"})).is_some());
    assert!(off_limits(Some(&ws), "Bash", &json!({"command": "type investigation.bid/project.toml"})).is_some());
    assert!(off_limits(Some(&ws), "Bash", &json!({"command": "rm spec.bid.json"})).is_some());

    // Room 2 writes original clean-room code inside app/.
    let _ = call(&room2, "build_file_write", json!({"path": "app/src/main.rs", "content": "fn main() { println!(\"clean\"); }\n"}));
    let pv = call(&room2, "spec_provenance_verify", json!({"hash_app_outputs": true}));
    assert_eq!(pv["result"]["verified"], true);
    assert_eq!(pv["result"]["app_outputs"].as_array().unwrap().len(), 1);

    // Tampering with spec.bid.json breaks both spec_validate and spec_provenance_verify.
    let mut tampered: Value = serde_json::from_str(&spec_disk).unwrap();
    tampered["title"] = json!("Tampered Title");
    std::fs::write(ws.spec_path(), serde_json::to_vec_pretty(&tampered).unwrap()).unwrap();
    let bad_val = call(&room2, "spec_validate", json!({}));
    assert_eq!(bad_val["result"]["valid"], false);
    let bad_pv = call(&room2, "spec_provenance_verify", json!({}));
    assert_eq!(bad_pv["result"]["verified"], false);
}

#[test]
fn published_stage_s5_schemas_are_current() {
    for (filename, expected) in [
        ("spec-bid.schema.json", breakitdown_engine::tools::spec_tools::spec_bid_schema()),
        ("clean-room-provenance.schema.json", breakitdown_engine::tools::spec_tools::clean_room_provenance_schema()),
    ] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/schemas").join(filename);
        let published = std::fs::read_to_string(&path).unwrap_or_default().replace("\r\n", "\n");
        assert!(published == expected, "docs/schemas/{filename} is stale: run `cargo xtask schemas`");
    }
    let _ = (SPEC_FILE, PROVENANCE_FILE);
}
