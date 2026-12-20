//! End-to-end integration tests for Stage S4 Unified Cross-Layer Evidence Graph:
//! - Persistence under `<project>.bid/graph/evidence-graph.json` and fresh-session reload
//! - Incremental delta indexing and self-indexing idempotency
//! - Cross-layer `graph_trace_flow`, `graph_query`, and idempotent `graph_coverage_gaps`
//! - Strict Clean-Room taint isolation (`clean-evidence-graph.json` never leaks Deep records)
//! - Tamper detection on disk and `docs/schemas/evidence-graph.schema.json` freshness

use breakitdown_engine::project::{Project, Purpose};
use breakitdown_engine::{CallOptions, Caller, Engine};
use breakitdown_evidence::{Authority, Confidence, Environment, ErrorCode, EvidenceBuilder, Severity, Subject, Unknown};
use serde_json::{Value, json};
use std::path::Path;

fn call(engine: &Engine, tool: &str, params: Value) -> Value {
    engine.call(tool, params, CallOptions::new(Caller::Cli)).unwrap_or_else(|e| panic!("{tool} failed: {e}")).to_json()
}

fn new_engine(cfg_dir: &Path, project_root: &Path, deep: bool, create: bool) -> Engine {
    let mut sess = breakitdown_engine::Session::isolated(cfg_dir);
    sess.settings.deep_mode = deep;
    let proj = if create { Project::create(project_root, "GraphDemo", Purpose::OwnOrAuthorized).unwrap() } else { Project::open(project_root).unwrap() };
    sess.open_project(proj).unwrap();
    Engine::new(sess)
}

#[test]
fn persists_incrementally_traces_cross_layer_and_stays_idempotent() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("cfg");
    let proj_dir = tmp.path().join("demo.bid");
    let engine = new_engine(&cfg, &proj_dir, true, true);

    let js_ev = EvidenceBuilder::new(
        "js_app_map",
        Subject { kind: "electron".into(), sha256: Some("a".repeat(64)), name: Some("app.asar".into()) },
        Environment::builtin(false),
    )
    .result(json!({
        "modules": [{"path": "src/orders.ts", "functions": ["createOrder"]}],
        "routes": [{"path": "/orders", "module": "src/orders.ts"}],
        "ipc": [{"channel": "orders:submit", "paired": false, "invokers": [{"module": "src/orders.ts", "line": 10, "method": "invoke"}]}],
        "endpoints": [{"method": "POST", "url": "https://example.test/api/orders/42", "module": "src/orders.ts"}]
    }))
    .confidence(Confidence::Derived)
    .authority(Authority::OriginalFiles)
    .target_content(true)
    .build()
    .unwrap();

    let api_ev = EvidenceBuilder::new(
        "api_contract_show",
        Subject { kind: "file".into(), sha256: Some("b".repeat(64)), name: Some("openapi.json".into()) },
        Environment::builtin(false),
    )
    .result(json!({
        "report": {
            "openapi": "3.1.0",
            "operations": [{"method": "POST", "path": "/api/orders/{id}", "declared_id": "createOrder", "has_request_body": true}],
            "schemas": [{"name": "Order"}, {"name": "OrphanSchema"}]
        }
    }))
    .confidence(Confidence::Observed)
    .authority(Authority::OriginalFiles)
    .target_content(true)
    .build()
    .unwrap();

    engine.session().record(js_ev).unwrap();
    let b1 = call(&engine, "graph_build", json!({}));
    assert_eq!(b1["result"]["stats"]["records_reused"], 0);
    assert_eq!(b1["result"]["stats"]["records_indexed_now"], 1);
    assert_eq!(b1["carries_target_content"], true);
    let gid1 = b1["result"]["graph_id"].as_str().unwrap().to_string();

    // Repeated call with no changes reuses everything and does not self-index graph_build.
    let b2 = call(&engine, "graph_build", json!({}));
    assert_eq!(b2["result"]["graph_id"], gid1);
    assert_eq!(b2["result"]["stats"]["records_reused"], 1);
    assert_eq!(b2["result"]["stats"]["records_indexed_now"], 0);

    // Add second record -> incremental delta indexing of 1 record.
    engine.session().record(api_ev).unwrap();
    let b3 = call(&engine, "graph_build", json!({}));
    assert_eq!(b3["result"]["stats"]["records_reused"], 1);
    assert_eq!(b3["result"]["stats"]["records_indexed_now"], 1);
    let gid3 = b3["result"]["graph_id"].as_str().unwrap().to_string();
    assert_ne!(gid3, gid1);

    // Graph file exists under .bid/graph/evidence-graph.json.
    let graph_file = proj_dir.join("graph").join("evidence-graph.json");
    assert!(graph_file.is_file());

    // Fresh session loads identical persisted graph and supports query / trace / gaps.
    let engine2 = new_engine(&cfg, &proj_dir, true, false);
    let q = call(&engine2, "graph_query", json!({"query": "src/orders.ts", "neighborhood_hops": 1}));
    assert_eq!(q["result"]["graph_id"], gid3);
    assert!(q["result"]["nodes"].as_array().unwrap().iter().any(|n| n["label"] == "ipc:orders:submit"));

    let flow = call(&engine2, "graph_trace_flow", json!({"from": "/orders", "to": "kind:data_schema"}));
    assert!(!flow["result"]["paths"].as_array().unwrap().is_empty());
    let story = flow["result"]["paths"][0]["story"].as_str().unwrap();
    assert!(story.contains("[ui]") && story.contains("[js]") && story.contains("[api]"), "{story}");

    // Gaps recording is idempotent.
    let g1 = call(&engine2, "graph_coverage_gaps", json!({"record_unknowns": true}));
    let rec1 = g1["result"]["recorded_unknowns"].as_array().unwrap().len();
    assert!(rec1 > 0);
    let g2 = call(&engine2, "graph_coverage_gaps", json!({"record_unknowns": true}));
    assert_eq!(g2["result"]["recorded_unknowns"].as_array().unwrap().len(), 0);

    // Tampered persisted graph is rejected.
    let mut raw: Value = serde_json::from_slice(&std::fs::read(&graph_file).unwrap()).unwrap();
    raw["nodes"][0]["label"] = json!("tampered");
    std::fs::write(&graph_file, serde_json::to_vec(&raw).unwrap()).unwrap();
    let engine3 = new_engine(&cfg, &proj_dir, true, false);
    let err = engine3.call("graph_build", json!({}), CallOptions::new(Caller::Cli)).unwrap_err();
    assert_eq!(err.code, ErrorCode::EvidenceHashMismatch);
}

#[test]
fn clean_room_graph_never_leaks_deep_mode_target_content() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("cfg");
    let proj_dir = tmp.path().join("taint.bid");

    // Populate project in Deep mode with sensitive target-derived evidence + tainted unknown.
    let deep_engine = new_engine(&cfg, &proj_dir, true, true);
    let deep_ev = EvidenceBuilder::new(
        "native_functions_list",
        Subject { kind: "native".into(), sha256: Some("1".repeat(64)), name: Some("secret.bin".into()) },
        Environment::builtin(false),
    )
    .result(json!({"functions": [{"name": "proprietary_secret_func", "address": "0x401000"}]}))
    .confidence(Confidence::Observed)
    .authority(Authority::OriginalFiles)
    .target_content(true)
    .build()
    .unwrap();
    let deep_id = deep_ev.id.clone();
    deep_engine.session().record(deep_ev).unwrap();

    let mut tainted_unk = Unknown::new("What does proprietary_secret_func compute?", "native", Severity::High);
    tainted_unk.evidence_for.push(deep_id);
    deep_engine.session().put_unknown(tainted_unk).unwrap();

    let deep_build = call(&deep_engine, "graph_build", json!({}));
    assert_eq!(deep_build["carries_target_content"], true);
    assert!(proj_dir.join("graph").join("evidence-graph.json").is_file());

    // Now open the SAME project in Clean Room mode and add one outside-observer capture.
    let clean_engine = new_engine(&cfg, &proj_dir, false, false);
    let clean_ev = EvidenceBuilder::new(
        "web_site_capture",
        Subject { kind: "website".into(), sha256: Some("2".repeat(64)), name: Some("https://example.test".into()) },
        Environment::builtin(true),
    )
    .result(json!({"url": "https://example.test/home", "states": [{"label": "Settings drawer"}]}))
    .confidence(Confidence::Observed)
    .authority(Authority::OurRun)
    .target_content(false)
    .build()
    .unwrap();
    clean_engine.session().record(clean_ev).unwrap();

    let cb = call(&clean_engine, "graph_build", json!({}));
    assert_eq!(cb["result"]["clean_room_only"], true);
    assert!(!cb["carries_target_content"].as_bool().unwrap_or(false));
    assert_eq!(cb["result"]["stats"]["records_skipped_clean_room"], 2);
    assert!(proj_dir.join("graph").join("clean-evidence-graph.json").is_file());

    let cq = call(&clean_engine, "graph_query", json!({}));
    let cf = call(&clean_engine, "graph_trace_flow", json!({"from": "home"}));
    let cg = call(&clean_engine, "graph_coverage_gaps", json!({}));
    for out in [&cb, &cq, &cf, &cg] {
        assert!(!out["carries_target_content"].as_bool().unwrap_or(false));
        let text = serde_json::to_string(out).unwrap();
        assert!(!text.contains("proprietary_secret_func"), "Deep content leaked into Clean Room output: {text}");
    }
    let clean_disk = std::fs::read_to_string(proj_dir.join("graph").join("clean-evidence-graph.json")).unwrap();
    assert!(!clean_disk.contains("proprietary_secret_func"));
}

#[test]
fn published_evidence_graph_schema_is_current() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/schemas/evidence-graph.schema.json");
    let published = std::fs::read_to_string(path).unwrap_or_default().replace("\r\n", "\n");
    let expected = breakitdown_engine::tools::graph_tools::evidence_graph_schema();
    assert!(published == expected, "docs/schemas/evidence-graph.schema.json is stale: run `cargo xtask schemas`");
}
