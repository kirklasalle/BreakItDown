//! Integration tests for Stage S7 Graph-Guided Specialist & Local-Model Orchestration.

use breakitdown_ai::agent::ToolHost;
use breakitdown_ai::config::{AiConfig, BackendEntry, BackendOptions};
use breakitdown_ai::orchestration::governor::{RefinementGovernor, failure_signature, hash_app_tree};
use breakitdown_ai::orchestration::pipeline::{PipelineRunRequest, SpecialistRouting, run_specialist_pipeline};
use breakitdown_ai::orchestration::roles::role_allows_tool;
use breakitdown_ai::orchestration::slicer::{RoleScopedHost, slice_for_role, tier_for_budget};
use breakitdown_ai::{AiHub, BackendConfig, BackendKind, KeyStore};
use breakitdown_engine::orchestration_schema::{
    ConsentRoundPolicy, ContextBudgetTier, OrchestrationReport, RefinementBudgetPolicy, RoundObservation, SpecialistRole, StopDecision, TargetDomain,
};
use breakitdown_engine::workspace::{ORCHESTRATION_REPORT_FILE, SPEC_FILE, VERIFIER_SUITE_FILE};
use breakitdown_engine::{CancelToken, Engine, Registry};
use breakitdown_evidence::{Authority, Confidence, Environment, ErrorCode, EvidenceBuilder, Subject};
use breakitdown_evidence_graph::EvidenceGraph;
use breakitdown_platform::sync::Mutex;
use breakitdown_spec::compile::{CompileOptions, compile_blueprint};
use breakitdown_spec::sanitize::ForbiddenLexicon;
use breakitdown_verifier::VerificationGrade;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError};
use std::thread;

fn sample_graph_and_spec(clean_room: bool) -> (EvidenceGraph, breakitdown_spec::BehavioralBlueprint) {
    let ev = EvidenceBuilder::new(
        "api_contract_show",
        Subject { kind: "file".into(), sha256: Some("a".repeat(64)), name: Some("api.json".into()) },
        Environment::builtin(clean_room),
    )
    .result(json!({
        "report": {
            "openapi": "3.1.0",
            "operations": [{"method": "POST", "path": "/api/orders/{id}", "declared_id": "createOrder", "has_request_body": true}],
            "schemas": [{"name": "Order"}]
        }
    }))
    .confidence(Confidence::Observed)
    .authority(Authority::OriginalFiles)
    .build()
    .unwrap();
    let (g, _) = EvidenceGraph::sync(None, clean_room, std::slice::from_ref(&ev), &[]);
    let lex = ForbiddenLexicon::from_room1(std::slice::from_ref(&ev), &g, &[]);
    let bp = compile_blueprint(&g, &[ev], &[], &lex, &CompileOptions { title: "Sample Web App".into(), seal_for_room2: true, max_clauses_per_section: 64 })
        .expect("compile blueprint");
    (g, bp)
}

#[allow(clippy::too_many_arguments)]
fn round_obs(
    round: u32,
    grade: VerificationGrade,
    score: Option<f64>,
    sig: &str,
    hash: &str,
    cost: Option<f64>,
    tokens: u64,
    consent: Option<bool>,
    oracle: bool,
) -> RoundObservation {
    RoundObservation {
        round,
        grade,
        score,
        failure_signature: sig.into(),
        workspace_hash: hash.into(),
        cost_usd: cost,
        tokens_used: tokens,
        consent_granted: consent,
        oracle_verified: oracle,
    }
}

#[test]
fn context_budget_slicing_prevents_local_model_overflow_and_enforces_two_room() {
    let reg = Registry::new({
        let mut v = Registry::with_all_tools().all().to_vec();
        v.extend(breakitdown_ai::tools());
        v
    });
    let (graph, spec) = sample_graph_and_spec(true);
    let domains = vec![TargetDomain::Web, TargetDomain::HttpApi];

    assert_eq!(tier_for_budget(8_192), ContextBudgetTier::CompactLocal);
    assert_eq!(tier_for_budget(16_384), ContextBudgetTier::CompactLocal);
    assert_eq!(tier_for_budget(32_768), ContextBudgetTier::StandardLocal);
    assert_eq!(tier_for_budget(49_152), ContextBudgetTier::Extended);

    // Compact local budget stays strictly <= 16 tools and <= 50% overhead.
    for role in SpecialistRole::ALL {
        let g_ref = if role.is_room2() { None } else { Some(&graph) };
        let (plan, defs) = slice_for_role(&reg, role, 12_000, true, true, &domains, g_ref, Some(&spec));
        assert_eq!(plan.tier, ContextBudgetTier::CompactLocal);
        assert!(plan.selected_tool_ids.len() <= 16, "role {:?} exceeded 16 tools: {}", role, plan.selected_tool_ids.len());
        assert_eq!(defs.len(), plan.selected_tool_ids.len());
        assert!(plan.estimated_overhead_tokens <= 6_000, "overhead too large: {}", plan.estimated_overhead_tokens);
        assert!(plan.graph_slice.byte_len <= ContextBudgetTier::CompactLocal.max_slice_bytes());
    }

    // Two-Room isolation: Room 2 roles (Builder & DifferentialVerifier) NEVER see Room 1 tools or graph.
    let (builder_plan, _) = slice_for_role(&reg, SpecialistRole::Builder, 64_000, true, true, &domains, Some(&graph), Some(&spec));
    assert_eq!(builder_plan.graph_slice.source, "sealed_spec_bid");
    assert!(!builder_plan.selected_tool_ids.iter().any(|id| id.starts_with("graph_") || id.starts_with("core_evidence_") || id == "core_investigation_show"));

    let (verifier_plan, _) = slice_for_role(&reg, SpecialistRole::DifferentialVerifier, 64_000, true, true, &domains, Some(&graph), Some(&spec));
    assert_eq!(verifier_plan.graph_slice.source, "sealed_spec_bid");
    assert!(!verifier_plan.selected_tool_ids.iter().any(|id| id == "build_file_write" || id == "build_command_run" || id.starts_with("graph_")));

    // Separation of duties on Analyst & SpecArchitect.
    assert!(!role_allows_tool(SpecialistRole::Analyst, "build_file_write", false, false));
    assert!(!role_allows_tool(SpecialistRole::Analyst, "spec_compile", false, false));
    assert!(!role_allows_tool(SpecialistRole::SpecArchitect, "build_file_write", false, false));
    assert!(!role_allows_tool(SpecialistRole::DifferentialVerifier, "build_file_write", false, false));
    assert!(!role_allows_tool(SpecialistRole::Builder, "native_function_pseudocode", false, true));

    // RoleScopedHost refuses out-of-slice tool calls with NoPermission.
    let session = breakitdown_engine::testing::session();
    let engine = Engine::shared(session, breakitdown_ai::tools());
    let host =
        RoleScopedHost::new(Arc::new(breakitdown_ai::agent::EngineHost(engine)), SpecialistRole::DifferentialVerifier, BTreeSet::from(["spec_show".into()]));
    let err = host.call("build_file_write", json!({}), true, CancelToken::default()).unwrap_err();
    assert_eq!(err.code, ErrorCode::NoPermission);
}

#[test]
fn refinement_governor_terminates_on_all_stuck_loop_and_budget_conditions() {
    let gov = RefinementGovernor::new(RefinementBudgetPolicy {
        max_rounds: 6,
        plateau_rounds: 2,
        max_repeated_failures: 2,
        max_no_edit_rounds: 2,
        min_score_delta: 0.5,
        max_total_cost_usd: Some(1.0),
        max_round_cost_usd: Some(0.6),
        max_total_tokens: Some(10_000),
        consent_policy: ConsentRoundPolicy::AutoContinue,
    });

    // 1. ConvergedVerifiedPass (only when oracle_verified == true).
    let pass = round_obs(1, VerificationGrade::VerifiedPass, Some(100.0), "ok", "ws_a", Some(0.1), 500, Some(true), true);
    assert!(matches!(gov.evaluate_after_round(&pass, &[]), StopDecision::ConvergedVerifiedPass { .. }));

    // 2. HaltedUnverifiedOracle (never accept VerifiedPass without an active oracle).
    let fake_pass = round_obs(1, VerificationGrade::VerifiedPass, Some(100.0), "ok", "ws_a", Some(0.1), 500, Some(true), false);
    assert!(matches!(gov.evaluate_after_round(&fake_pass, &[]), StopDecision::HaltedUnverifiedOracle { .. }));

    let unverified = round_obs(1, VerificationGrade::Unverified, None, "none", "ws_a", Some(0.0), 100, Some(true), false);
    assert!(matches!(gov.evaluate_after_round(&unverified, &[]), StopDecision::HaltedUnverifiedOracle { .. }));

    // 3. ConsentRefused.
    let refused = round_obs(1, VerificationGrade::VerifiedFail, Some(20.0), "fs_1", "ws_a", Some(0.1), 100, Some(false), true);
    assert!(matches!(gov.evaluate_after_round(&refused, &[]), StopDecision::ConsentRefused { .. }));

    // 4. RoundCostExceeded.
    let pricey_round = round_obs(1, VerificationGrade::VerifiedFail, Some(20.0), "fs_1", "ws_a", Some(0.75), 100, Some(true), true);
    assert!(matches!(gov.evaluate_after_round(&pricey_round, &[]), StopDecision::RoundCostExceeded { .. }));

    // 5. CostBudgetExhausted.
    let r1 = round_obs(1, VerificationGrade::VerifiedFail, Some(20.0), "fs_1", "ws_a", Some(0.55), 100, Some(true), true);
    let r2 = round_obs(2, VerificationGrade::VerifiedFail, Some(40.0), "fs_2", "ws_b", Some(0.50), 100, Some(true), true);
    assert!(matches!(gov.evaluate_after_round(&r2, &[r1]), StopDecision::CostBudgetExhausted { .. }));

    // 6. TokenBudgetExhausted.
    let t1 = round_obs(1, VerificationGrade::VerifiedFail, Some(20.0), "fs_1", "ws_a", Some(0.1), 6_000, Some(true), true);
    let t2 = round_obs(2, VerificationGrade::VerifiedFail, Some(40.0), "fs_2", "ws_b", Some(0.1), 5_000, Some(true), true);
    assert!(matches!(gov.evaluate_after_round(&t2, &[t1]), StopDecision::TokenBudgetExhausted { .. }));

    // 7. StuckRepeatedFailures (including non-adjacent A -> B -> A oscillation).
    let sig_a = failure_signature(VerificationGrade::VerifiedFail, &["c1".into()], "mismatch");
    let sig_b = failure_signature(VerificationGrade::VerifiedFail, &["c2".into()], "timeout");
    let o1 = round_obs(1, VerificationGrade::VerifiedFail, Some(20.0), &sig_a, "ws_1", Some(0.05), 100, Some(true), true);
    let o2 = round_obs(2, VerificationGrade::VerifiedFail, Some(30.0), &sig_b, "ws_2", Some(0.05), 100, Some(true), true);
    let o3 = round_obs(3, VerificationGrade::VerifiedFail, Some(40.0), &sig_a, "ws_3", Some(0.05), 100, Some(true), true);
    assert!(matches!(gov.evaluate_after_round(&o3, &[o1, o2]), StopDecision::StuckRepeatedFailures { .. }));

    // 8. StuckNoWorkspaceEdits.
    let e1 = round_obs(1, VerificationGrade::VerifiedFail, Some(20.0), "fs_1", "ws_same", Some(0.05), 100, Some(true), true);
    let e2 = round_obs(2, VerificationGrade::VerifiedFail, Some(30.0), "fs_2", "ws_same", Some(0.05), 100, Some(true), true);
    let e3 = round_obs(3, VerificationGrade::VerifiedFail, Some(40.0), "fs_3", "ws_same", Some(0.05), 100, Some(true), true);
    assert!(matches!(gov.evaluate_after_round(&e3, &[e1, e2]), StopDecision::StuckNoWorkspaceEdits { .. }));

    // 9. StuckScorePlateau.
    let p1 = round_obs(1, VerificationGrade::VerifiedFail, Some(50.0), "fs_1", "ws_1", Some(0.05), 100, Some(true), true);
    let p2 = round_obs(2, VerificationGrade::VerifiedFail, Some(50.2), "fs_2", "ws_2", Some(0.05), 100, Some(true), true);
    let p3 = round_obs(3, VerificationGrade::VerifiedFail, Some(50.4), "fs_3", "ws_3", Some(0.05), 100, Some(true), true);
    assert!(matches!(gov.evaluate_after_round(&p3, &[p1, p2]), StopDecision::StuckScorePlateau { .. }));

    // 10. MaxRoundsReached.
    let gov_max = RefinementGovernor::new(RefinementBudgetPolicy {
        max_rounds: 2,
        plateau_rounds: 0,
        max_repeated_failures: 0,
        max_no_edit_rounds: 0,
        ..RefinementBudgetPolicy::default()
    });
    let m1 = round_obs(1, VerificationGrade::VerifiedFail, Some(10.0), "fs_1", "ws_1", Some(0.0), 100, Some(true), true);
    let m2 = round_obs(2, VerificationGrade::VerifiedFail, Some(20.0), "fs_2", "ws_2", Some(0.0), 100, Some(true), true);
    assert!(matches!(gov_max.evaluate_after_round(&m2, std::slice::from_ref(&m1)), StopDecision::MaxRoundsReached { max_rounds: 2, .. }));
    assert!(matches!(gov_max.check_pre_round(3, &[m1, m2]), StopDecision::MaxRoundsReached { max_rounds: 2, .. }));

    // RefuseAdditional consent policy blocks round 2.
    let gov_refuse =
        RefinementGovernor::new(RefinementBudgetPolicy { consent_policy: ConsentRoundPolicy::RefuseAdditional, ..RefinementBudgetPolicy::default() });
    assert!(matches!(gov_refuse.check_pre_round(2, &[]), StopDecision::ConsentRefused { .. }));

    // Workspace hash changes when a file changes.
    let tmp = tempfile::tempdir().unwrap();
    let h0 = hash_app_tree(tmp.path());
    std::fs::write(tmp.path().join("a.txt"), "one").unwrap();
    let h1 = hash_app_tree(tmp.path());
    std::fs::write(tmp.path().join("a.txt"), "two").unwrap();
    let h2 = hash_app_tree(tmp.path());
    assert_ne!(h0, h1);
    assert_ne!(h1, h2);
}

#[test]
fn live_local_openai_compatible_specialist_pipeline_smoke() {
    // Minimal loopback OpenAI-compatible SSE server handling GET probes and POST chat turns.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();
    let seen_tool_counts: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::new()));
    let shutdown = Arc::new(AtomicBool::new(false));
    let counts_bg = seen_tool_counts.clone();
    let shutdown_bg = shutdown.clone();

    let server = thread::spawn(move || {
        while !shutdown_bg.load(Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else { break };
            if shutdown_bg.load(Ordering::SeqCst) {
                break;
            }
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut content_len = None;
            let mut header_end = None;
            loop {
                let n = stream.read(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none()
                    && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let headers = String::from_utf8_lossy(&buf[..pos]);
                    for line in headers.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse::<usize>().ok();
                        }
                    }
                }
                if let (Some(he), Some(cl)) = (header_end, content_len)
                    && buf.len() >= he + cl
                {
                    break;
                }
                if header_end.is_some() && content_len.is_none() {
                    break;
                }
            }
            let request_head = header_end.map(|he| String::from_utf8_lossy(&buf[..he]).into_owned()).unwrap_or_default();
            if request_head.starts_with("GET ") {
                let models_json = r#"{"data":[{"id":"local-test","context_window":16000}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                    models_json.len(),
                    models_json
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                continue;
            }
            if request_head.starts_with("POST ") {
                if let Some(he) = header_end
                    && let Ok(body) = serde_json::from_slice::<Value>(&buf[he..])
                {
                    let tool_count = body.get("tools").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0);
                    counts_bg.lock().unwrap_or_else(PoisonError::into_inner).push(tool_count);
                }
                let sse = concat!(
                    "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"model\":\"local-test\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Stage done.\"},\"finish_reason\":null}]}\n\n",
                    "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"model\":\"local-test\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":40,\"completion_tokens\":8}}\n\n",
                    "data: [DONE]\n\n"
                );
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}", sse.len(), sse);
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        }
    });

    let ws_dir = tempfile::tempdir().unwrap();
    let (graph, spec) = sample_graph_and_spec(true);
    let graph_dir = ws_dir.path().join("investigation.bid").join("graph");
    std::fs::create_dir_all(&graph_dir).unwrap();
    std::fs::write(graph_dir.join("clean-evidence-graph.json"), serde_json::to_vec(&graph).unwrap()).unwrap();
    std::fs::write(ws_dir.path().join(SPEC_FILE), serde_json::to_vec(&spec).unwrap()).unwrap();
    // Ensure no verifier-suite.json exists -> honest HaltedUnverifiedOracle stop.
    assert!(!ws_dir.path().join(VERIFIER_SUITE_FILE).exists());

    let mut session = breakitdown_engine::testing::session();
    let cfg_path = session.config_dir().join("config.toml");
    let mut ai_cfg = AiConfig::default();
    ai_cfg.upsert(BackendEntry {
        config: BackendConfig {
            name: "LocalMock".into(),
            kind: BackendKind::OpenaiCompatible,
            model: "local-test".into(),
            base_url: Some(format!("http://{addr}/v1")),
            ssh_host: None,
            enabled: true,
        },
        options: BackendOptions { context_tokens: Some(12_000), ..Default::default() },
    });
    session.settings.ai = ai_cfg.to_table().unwrap();
    session.settings.save_to(&cfg_path).unwrap();
    let engine = Engine::shared(session, breakitdown_ai::tools());
    let hub = AiHub::with_stores(engine, cfg_path.clone(), KeyStore::file_only(cfg_path.with_file_name("keys.toml")));

    let report = run_specialist_pipeline(
        &hub,
        PipelineRunRequest {
            workspace: ws_dir.path().to_path_buf(),
            request: "Build a clean-room web checkout demo".into(),
            clean_room: true,
            policy: RefinementBudgetPolicy::default(),
            routing: SpecialistRouting { default_backend: Some("LocalMock".into()), ..Default::default() },
            context_budget_override: Some(12_000),
            dry_run: false,
            consent_granted: true,
        },
        CancelToken::default(),
    )
    .expect("run pipeline");

    shutdown.store(true, Ordering::SeqCst);
    let _ = TcpStream::connect(addr);
    let _ = server.join();

    assert_eq!(report.stages.len(), 4);
    assert!(report.verify_id());
    assert_eq!(report.final_grade, VerificationGrade::Unverified);
    assert!(matches!(report.stop_decision, StopDecision::HaltedUnverifiedOracle { .. }));
    assert!(ws_dir.path().join("checks").join(ORCHESTRATION_REPORT_FILE).is_file());

    // Verify wire tool counts stayed compact (<= 16 tools per specialist turn).
    let wire_counts = seen_tool_counts.lock().unwrap_or_else(PoisonError::into_inner).clone();
    assert_eq!(wire_counts.len(), 4, "expected 4 live HTTP turns, got {wire_counts:?}");
    for c in wire_counts {
        assert!((1..=16).contains(&c), "wire tool count out of compact local budget: {c}");
    }
}

#[test]
fn published_stage_s7_schema_is_current() {
    let schema_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/schemas/specialist-orchestration.schema.json");
    let on_disk = std::fs::read_to_string(&schema_path).expect("read specialist-orchestration.schema.json").replace("\r\n", "\n");
    let generated = breakitdown_engine::orchestration_schema::specialist_orchestration_schema();
    assert_eq!(on_disk, generated, "docs/schemas/specialist-orchestration.schema.json is stale; run `cargo xtask schemas`");
}

#[test]
fn orchestration_report_roundtrip_preserves_integrity() {
    let mut report = OrchestrationReport {
        version: 1,
        report_id: String::new(),
        clean_room: true,
        two_room_sealed: true,
        domains: vec![TargetDomain::Cli],
        policy: RefinementBudgetPolicy::default(),
        final_grade: VerificationGrade::Unverified,
        stop_decision: StopDecision::HaltedUnverifiedOracle { reason: "test".into() },
        stages: Vec::new(),
        rounds: Vec::new(),
        total_input_tokens: 10,
        total_output_tokens: 5,
        total_cost_usd: Some(0.0),
        notes: vec![],
    };
    report.finalize();
    let json_text = serde_json::to_string(&report).unwrap();
    let decoded: OrchestrationReport = serde_json::from_str(&json_text).unwrap();
    assert!(decoded.verify_id());
}

#[test]
fn live_cli_agent_specialist_pipeline_smoke() {
    // Compile a tiny standalone fake `claude-code` binary emitting valid stream-json NDJSON.
    let bin_dir = tempfile::tempdir().unwrap();
    let src_path = bin_dir.path().join("fake_claude.rs");
    let exe_name = if cfg!(windows) { "fake_claude.exe" } else { "fake_claude" };
    let exe_path = bin_dir.path().join(exe_name);
    let src = r##"
use std::io::{Read, Write};
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") {
        println!("fake-claude 1.0.0");
        return;
    }
    if args.iter().any(|a| a == "--help") {
        println!("--output-format stream-json --verbose --mcp-config");
        return;
    }
    let mut _stdin_buf = String::new();
    let _ = std::io::stdin().read_to_string(&mut _stdin_buf);
    let out = std::io::stdout();
    let mut w = out.lock();
    let _ = writeln!(w, r#"{{"type":"system","subtype":"init","session_id":"s7-cli","mcp_servers":[{{"name":"breakitdown","status":"connected"}}]}}"#);
    let _ = writeln!(w, r#"{{"type":"assistant","message":{{"content":[{{"type":"text","text":"CLI stage complete."}}]}}}}"#);
    let _ = writeln!(w, r#"{{"type":"result","subtype":"success","session_id":"s7-cli","result":"CLI stage complete.","usage":{{"input_tokens":15,"output_tokens":4}},"total_cost_usd":0.0}}"#);
    let _ = w.flush();
}
"##;
    std::fs::write(&src_path, src).unwrap();
    let status = breakitdown_platform::process::Process::new("rustc")
        .args([src_path.to_string_lossy().as_ref(), "-o", exe_path.to_string_lossy().as_ref()])
        .run_checked()
        .expect("compile fake claude-code CLI fixture");
    let _ = status;

    let ws_dir = tempfile::tempdir().unwrap();
    let (graph, spec) = sample_graph_and_spec(true);
    let graph_dir = ws_dir.path().join("investigation.bid").join("graph");
    std::fs::create_dir_all(&graph_dir).unwrap();
    std::fs::write(graph_dir.join("clean-evidence-graph.json"), serde_json::to_vec(&graph).unwrap()).unwrap();
    std::fs::write(ws_dir.path().join(SPEC_FILE), serde_json::to_vec(&spec).unwrap()).unwrap();

    let mut session = breakitdown_engine::testing::session();
    let cfg_path = session.config_dir().join("config.toml");
    let mut ai_cfg = AiConfig::default();
    ai_cfg.upsert(BackendEntry {
        config: BackendConfig {
            name: "FakeClaude".into(),
            kind: BackendKind::AgentCli,
            model: "claude-code".into(),
            base_url: None,
            ssh_host: None,
            enabled: true,
        },
        options: BackendOptions { command: Some(exe_path.to_string_lossy().into_owned()), context_tokens: Some(32_768), ..Default::default() },
    });
    session.settings.ai = ai_cfg.to_table().unwrap();
    session.settings.save_to(&cfg_path).unwrap();
    let engine = Engine::shared(session, breakitdown_ai::tools());
    let hub = AiHub::with_stores(engine, cfg_path.clone(), KeyStore::file_only(cfg_path.with_file_name("keys.toml")));

    let report = run_specialist_pipeline(
        &hub,
        PipelineRunRequest {
            workspace: ws_dir.path().to_path_buf(),
            request: "Build a clean-room CLI helper".into(),
            clean_room: true,
            policy: RefinementBudgetPolicy::default(),
            routing: SpecialistRouting { default_backend: Some("FakeClaude".into()), ..Default::default() },
            context_budget_override: Some(32_768),
            dry_run: false,
            consent_granted: true,
        },
        CancelToken::default(),
    )
    .expect("run CLI-agent pipeline");

    assert_eq!(report.stages.len(), 4);
    assert!(report.verify_id());
    assert!(report.stages.iter().all(|s| s.backend_kind == "agent_cli"), "all stages should use agent_cli");
    assert!(report.stages.iter().all(|s| s.slice.tier == ContextBudgetTier::StandardLocal));
    assert_eq!(report.final_grade, VerificationGrade::Unverified);
    assert!(matches!(report.stop_decision, StopDecision::HaltedUnverifiedOracle { .. }));
    assert!(ws_dir.path().join("checks").join(ORCHESTRATION_REPORT_FILE).is_file());
}

#[test]
fn rebuild_start_with_specialist_orchestrator_runs_end_to_end() {
    use breakitdown_engine::{CallOptions, Caller, Consent};
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();
    let seen_posts = Arc::new(Mutex::new(0usize));
    let shutdown = Arc::new(AtomicBool::new(false));
    let posts_bg = seen_posts.clone();
    let shutdown_bg = shutdown.clone();

    let server = thread::spawn(move || {
        while !shutdown_bg.load(Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else { break };
            if shutdown_bg.load(Ordering::SeqCst) {
                break;
            }
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut content_len = None;
            let mut header_end = None;
            loop {
                let n = stream.read(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none()
                    && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let headers = String::from_utf8_lossy(&buf[..pos]);
                    for line in headers.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse::<usize>().ok();
                        }
                    }
                }
                if let (Some(he), Some(cl)) = (header_end, content_len)
                    && buf.len() >= he + cl
                {
                    break;
                }
                if header_end.is_some() && content_len.is_none() {
                    break;
                }
            }
            let request_head = header_end.map(|he| String::from_utf8_lossy(&buf[..he]).into_owned()).unwrap_or_default();
            if request_head.starts_with("GET ") {
                let models_json = r#"{"data":[{"id":"local-test","context_window":16000}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                    models_json.len(),
                    models_json
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                continue;
            }
            if request_head.starts_with("POST ") {
                *posts_bg.lock().unwrap_or_else(PoisonError::into_inner) += 1;
                let sse = concat!(
                    "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"model\":\"local-test\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Stage done.\"},\"finish_reason\":null}]}\n\n",
                    "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"model\":\"local-test\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":30,\"completion_tokens\":6}}\n\n",
                    "data: [DONE]\n\n"
                );
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}", sse.len(), sse);
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        }
    });

    let projects_dir = tempfile::tempdir().unwrap();
    let mut session = breakitdown_engine::testing::session();
    let cfg_path = session.config_dir().join("config.toml");
    let mut ai_cfg = AiConfig::default();
    ai_cfg.upsert(BackendEntry {
        config: BackendConfig {
            name: "LocalMock".into(),
            kind: BackendKind::OpenaiCompatible,
            model: "local-test".into(),
            base_url: Some(format!("http://{addr}/v1")),
            ssh_host: None,
            enabled: true,
        },
        options: BackendOptions { context_tokens: Some(12_000), ..Default::default() },
    });
    session.settings.ai = ai_cfg.to_table().unwrap();
    session.settings.save_to(&cfg_path).unwrap();
    let engine = Engine::shared(session, breakitdown_ai::tools());

    let started = engine
        .call(
            "rebuild_start",
            json!({
                "request": "Build a clean-room CLI helper",
                "target": "-",
                "projects_dir": projects_dir.path(),
                "backend": "LocalMock",
                "orchestrator": "specialist",
                "rounds": 1
            }),
            CallOptions::new(Caller::Ui).with_consent(Consent::Granted),
        )
        .expect("rebuild_start specialist")
        .to_json();
    let project_path = PathBuf::from(started["result"]["project"].as_str().expect("project path"));

    // Poll rebuild_status until the background run completes.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let status = engine.call("rebuild_status", json!({"project": project_path}), CallOptions::new(Caller::Ui)).expect("rebuild_status").to_json();
        if status["result"]["running"] == json!(false) {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "specialist rebuild timed out: {status}");
        thread::sleep(std::time::Duration::from_millis(50));
    }

    shutdown.store(true, Ordering::SeqCst);
    let _ = TcpStream::connect(addr);
    let _ = server.join();

    let report_path = project_path.join("checks").join(ORCHESTRATION_REPORT_FILE);
    assert!(report_path.is_file(), "expected checks/{ORCHESTRATION_REPORT_FILE} at {}", report_path.display());
    let report: OrchestrationReport = serde_json::from_slice(&std::fs::read(&report_path).unwrap()).unwrap();
    assert!(report.verify_id());
    assert_eq!(report.stages.len(), 4);
    assert!(*seen_posts.lock().unwrap_or_else(PoisonError::into_inner) >= 4);
}
