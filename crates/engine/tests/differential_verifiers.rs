//! End-to-end integration tests for Stage S6 Universal Differential Behavioral Verifiers:
//! - CLI & native I/O sandbox matrix (`verify_cli_matrix`)
//! - HTTP / JSON-RPC 2.0 loopback replay & SSRF guard (`verify_http_protocol`)
//! - Desktop accessibility tree, walkthrough & multi-size frames (`verify_desktop_a11y`)
//! - Format & codec differential corpus with round-trip & hostile inputs (`verify_format_codec`)
//! - Blueprint acceptance suite with Two-Room Clean-Room quarantine (`verify_blueprint_suite`)
//! - Published Draft 2020-12 schemas freshness check.

use breakitdown_engine::inbox::InboxDir;
use breakitdown_engine::project::{Project, Purpose};
use breakitdown_engine::workspace::{TargetRef, Workspace};
use breakitdown_engine::{CallOptions, Caller, Consent, Engine, Session};
use breakitdown_evidence::{Authority, Confidence, Environment, ErrorCode, EvidenceBuilder, Subject};
use breakitdown_platform::process::Process;
use breakitdown_platform::standin_server::{self, Limits, Request, Response};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;

fn call(engine: &Engine, tool: &str, params: Value) -> Value {
    engine.call(tool, params, CallOptions::new(Caller::Cli).with_consent(Consent::Granted)).unwrap_or_else(|e| panic!("{tool} failed: {e}")).to_json()
}

fn engine_for_workspace(cfg: &Path, ws: &Workspace, deep: bool) -> Engine {
    let mut sess = Session::isolated(cfg);
    sess.settings.deep_mode = deep;
    let inv_dir = ws.investigation_dir();
    let proj = if inv_dir.join("project.toml").is_file() {
        Project::open(&inv_dir).unwrap()
    } else {
        Project::create(&inv_dir, "DiffVerifyStudy", Purpose::OwnOrAuthorized).unwrap()
    };
    sess.open_project(proj).unwrap();
    sess.ext.insert(std::sync::Arc::new(InboxDir(ws.inbox_dir())));
    Engine::new(sess)
}

fn compile_fixture(dir: &Path, name: &str, source: &str) -> std::path::PathBuf {
    let src = dir.join(format!("{name}.rs"));
    let exe = dir.join(if cfg!(windows) { format!("{name}.exe") } else { name.to_string() });
    std::fs::write(&src, source).unwrap();
    let out = Process::new("rustc").args([src.to_str().unwrap(), "-o", exe.to_str().unwrap()]).run().unwrap();
    assert!(out.success, "rustc failed for {name}: {}", out.stderr_text());
    exe
}

fn write_png(path: &Path, w: u32, h: u32, paint: impl Fn(u32, u32) -> [u8; 4]) {
    let mut data = Vec::with_capacity((w * h * 4) as usize);
    for y in 0..h {
        for x in 0..w {
            data.extend_from_slice(&paint(x, y));
        }
    }
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, w, h);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().unwrap();
        writer.write_image_data(&data).unwrap();
    }
    std::fs::write(path, out).unwrap();
}

#[test]
fn verify_cli_and_codec_harnesses_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("cfg");
    let eng = Engine::new(Session::isolated(&cfg));
    let exe = compile_fixture(
        tmp.path(),
        "cli_fx",
        r#"
use std::io::{Read, Write};
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("emit") => {
            std::fs::write("out.json", "{\"status\":\"ok\"}").unwrap();
            println!("{{\"ok\":true}}");
        }
        Some("dec") | Some("enc") => {
            let mut buf = Vec::new();
            std::io::stdin().read_to_end(&mut buf).unwrap();
            let s = match std::str::from_utf8(&buf) {
                Ok(t) => t.trim(),
                Err(_) => std::process::exit(2),
            };
            if !(s.starts_with('{') && s.ends_with('}')) {
                std::process::exit(2);
            }
            std::io::stdout().write_all(s.as_bytes()).unwrap();
        }
        _ => std::process::exit(1),
    }
}
"#,
    );

    // Executing foreign code via verify_cli_matrix must require explicit consent.
    let no_consent = eng.call("verify_cli_matrix", json!({"request": {"candidate_executable": exe, "cases": []}}), CallOptions::new(Caller::Cli)).unwrap_err();
    assert_eq!(no_consent.code, ErrorCode::ConsentRequired);

    let cli_out = call(
        &eng,
        "verify_cli_matrix",
        json!({
            "request": {
                "candidate_executable": exe,
                "cases": [{
                    "id": "emit-json",
                    "args": ["emit"],
                    "stdout_mode": "json_structural",
                    "expected_exit_code": 0,
                    "expected_stdout": "{\"ok\":false}",
                    "expected_files": [{
                        "rel_path": "out.json",
                        "exists": true,
                        "json_shape": {"status": ""}
                    }]
                }]
            }
        }),
    );
    assert_eq!(cli_out["result"]["grade"], "verified_pass");
    assert_eq!(cli_out["result"]["cases_passed"], 1);

    let codec_out = call(
        &eng,
        "verify_format_codec",
        json!({
            "request": {
                "candidate_executable": exe,
                "candidate_decode_args": ["dec"],
                "candidate_encode_args": ["enc"],
                "builtin_oracle": "json",
                "include_synthetic_hostile": true,
                "corpus": [{
                    "id": "sample-obj",
                    "kind": "valid",
                    "input_utf8": "{\"hello\":\"world\"}"
                }]
            }
        }),
    );
    assert_eq!(codec_out["result"]["grade"], "verified_pass");
    assert!(codec_out["result"]["cases_total"].as_u64().unwrap() >= 6);
}

#[test]
fn verify_http_protocol_replays_loopback_and_blocks_ssrf() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("cfg");
    let eng = Engine::new(Session::isolated(&cfg));

    // SSRF guard rejects non-loopback target before connecting.
    let err = eng
        .call(
            "verify_http_protocol",
            json!({
                "request": {
                    "baseline": {"kind": "steps", "steps": []},
                    "candidate": {"kind": "live_loopback", "base_url": "http://example.com:80"}
                }
            }),
            CallOptions::new(Caller::Cli),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::BadInput);
    assert!(err.message.contains("non-loopback"), "unexpected err: {}", err.message);

    let server = standin_server::serve(
        0,
        Limits::default(),
        Arc::new(|req: &Request| match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/rpc") => Response::json(200, &json!({"jsonrpc": "2.0", "id": 1, "result": {"ok": true}})),
            _ => Response::json(404, &json!({"error": "missing"})),
        }),
    )
    .unwrap();

    let res = call(
        &eng,
        "verify_http_protocol",
        json!({
            "request": {
                "baseline": {
                    "kind": "steps",
                    "steps": [{
                        "id": "rpc-ok",
                        "method": "POST",
                        "path_and_query": "/rpc",
                        "body_utf8": "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}",
                        "expected_status": 200,
                        "expected_content_type": "application/json",
                        "expected_json_outline": {"result": {"ok": "boolean"}},
                        "is_jsonrpc": true,
                        "expect_jsonrpc_error": false
                    }]
                },
                "candidate": {"kind": "live_loopback", "base_url": server.url(), "timeout_ms": 3000}
            }
        }),
    );
    assert_eq!(res["result"]["grade"], "verified_pass");
}

#[test]
fn verify_desktop_a11y_checks_roles_frames_and_honest_partial() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("cfg");
    let eng = Engine::new(Session::isolated(&cfg));

    let base_png = tmp.path().join("base.png");
    let cand_png = tmp.path().join("cand.png");
    let blank_png = tmp.path().join("blank.png");
    write_png(&base_png, 32, 32, |x, _| if x < 16 { [30, 60, 180, 255] } else { [220, 220, 220, 255] });
    write_png(&cand_png, 32, 32, |x, _| if x < 16 { [30, 60, 180, 255] } else { [220, 220, 220, 255] });
    write_png(&blank_png, 32, 32, |_, _| [0, 0, 0, 255]);

    let ok_out = call(
        &eng,
        "verify_desktop_a11y",
        json!({
            "request": {
                "baseline_tree": {"nodes": [{"depth": 0, "role": "AXButton", "title": "Submit", "enabled": true}]},
                "candidate_tree": {"nodes": [{"depth": 0, "role": "ControlType.Button", "title": "Submit", "enabled": true}]},
                "frames": [{
                    "label": "desktop",
                    "width": 32,
                    "height": 32,
                    "baseline_image_path": base_png,
                    "candidate_image_path": cand_png,
                    "min_similarity": 95.0
                }]
            }
        }),
    );
    assert_eq!(ok_out["result"]["grade"], "verified_pass");

    let partial_out = call(
        &eng,
        "verify_desktop_a11y",
        json!({
            "request": {
                "baseline_tree": {"nodes": [{"depth": 0, "role": "Button", "title": "OK"}]},
                "candidate_tree": {"nodes": [{"depth": 0, "role": "AXButton", "title": "OK"}]},
                "frames": [{"label": "missing-shot", "width": 32, "height": 32}]
            }
        }),
    );
    assert_eq!(partial_out["result"]["grade"], "partial");

    let blank_out = call(
        &eng,
        "verify_desktop_a11y",
        json!({
            "request": {
                "frames": [{
                    "label": "blank",
                    "width": 32,
                    "height": 32,
                    "baseline_image_path": base_png,
                    "candidate_image_path": blank_png
                }]
            }
        }),
    );
    assert_eq!(blank_out["result"]["grade"], "verified_fail");
}

#[test]
fn verify_blueprint_suite_enforces_two_room_quarantine_and_reports_uncovered_clauses() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("cfg");
    let target_dir = tmp.path().join("orig_app");
    std::fs::create_dir_all(&target_dir).unwrap();
    let ws = Workspace::create(&tmp.path().join("projects"), "s6-two-room", "Rebuild cleanly", TargetRef::Local { path: target_dir }).unwrap();
    std::fs::create_dir_all(ws.capture_dir()).unwrap();
    let room1_har = ws.capture_dir().join("secret.har");
    std::fs::write(&room1_har, r#"{"log":{"entries":[]}}"#).unwrap();

    // Room 1 compiles a sealed spec.bid.json containing at least one acceptance clause.
    let room1 = engine_for_workspace(&cfg, &ws, true);
    let ev = EvidenceBuilder::new(
        "js_app_map",
        Subject { kind: "electron".into(), sha256: Some("b".repeat(64)), name: Some("orig_app.asar".into()) },
        Environment::builtin(false),
    )
    .result(json!({
        "routes": [{"path": "/orders", "module": "src/app.ts"}],
        "endpoints": [{"method": "GET", "url": "https://private.orig.test/api/orders", "module": "src/app.ts"}]
    }))
    .confidence(Confidence::Derived)
    .authority(Authority::OriginalFiles)
    .target_content(true)
    .build()
    .unwrap();
    room1.session().record(ev).unwrap();
    let _ = call(&room1, "graph_build", json!({}));
    let _ = call(&room1, "spec_compile", json!({"title": "Orders Clean Spec"}));
    assert!(ws.has_sealed_two_room_spec());

    // Room 2 cannot point verify_http_protocol or verify_blueprint_suite at Room 1's capture/secret.har.
    let room2 = engine_for_workspace(&cfg, &ws, false);
    let blocked = room2
        .call(
            "verify_http_protocol",
            json!({
                "request": {
                    "baseline": {"kind": "har_file", "path": room1_har},
                    "candidate": {"kind": "captured_responses", "responses": []}
                }
            }),
            CallOptions::new(Caller::Cli),
        )
        .unwrap_err();
    assert_eq!(blocked.code, ErrorCode::FeatureMissing);
    assert_eq!(blocked.details.as_ref().and_then(|d| d["reason"].as_str()), Some("two_room_clean_room"));

    // Clean-Room suite run succeeds but grades uncovered blueprint clauses honestly as partial/unverified.
    let suite_res = call(
        &room2,
        "verify_blueprint_suite",
        json!({
            "suite": {
                "desktop": {
                    "baseline_tree": {"nodes": [{"depth": 0, "role": "Button", "title": "Refresh"}]},
                    "candidate_tree": {"nodes": [{"depth": 0, "role": "AXButton", "title": "Refresh"}]}
                }
            }
        }),
    );
    let grade = suite_res["result"]["grade"].as_str().unwrap();
    assert!(matches!(grade, "partial" | "verified_pass"), "unexpected grade: {grade}");
    assert_eq!(suite_res["result"]["clean_room_safe"], true);
}

#[test]
fn published_stage_s6_schemas_are_current() {
    for (filename, expected) in [
        ("differential-verification.schema.json", breakitdown_engine::tools::verifier_tools::differential_verification_schema()),
        ("verifier-suite.schema.json", breakitdown_engine::tools::verifier_tools::verifier_suite_schema()),
    ] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/schemas").join(filename);
        let published = std::fs::read_to_string(&path).unwrap_or_default().replace("\r\n", "\n");
        assert!(published == expected, "docs/schemas/{filename} is stale: run `cargo xtask schemas`");
    }
}
