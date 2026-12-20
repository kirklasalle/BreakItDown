//! Cross-target acceptance tests for BreakItDown's deduplicated combined capability catalog
//! (built-in Rust engine + pinned `rea-agents@7.2.0` external MCP provider).

use breakitdown_engine::capability_registry;
use breakitdown_engine::plugins;
use breakitdown_engine::{CallOptions, Caller, Consent, Engine, ToolOutput, clean_room};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;

fn find_local_rea() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("BREAKITDOWN_TEST_REA").or_else(|| std::env::var_os("CRAFT_ANYTHING_TEST_REA")) {
        let path = PathBuf::from(p);
        if path.is_file() {
            return Some(path);
        }
    }
    let workspace_rea =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../log/rea-7.2.0/node_modules/.bin").join(if cfg!(windows) { "rea.cmd" } else { "rea" });
    workspace_rea.is_file().then_some(workspace_rea)
}

fn engine_with_rea(rea_path: Option<PathBuf>, deep: bool, expose_overlaps: bool) -> Arc<Engine> {
    let mut s = breakitdown_engine::testing::session();
    s.settings.deep_mode = deep;
    s.settings.engines.tools.rea = rea_path;
    s.settings.plugins.rea_expose_overlaps = expose_overlaps;
    let runtime = plugins::install(&mut s);
    Engine::shared_with(s, Vec::new(), runtime)
}

fn minimal_fdt_v17() -> Vec<u8> {
    let mut out = Vec::with_capacity(72);
    // FDT header (40 bytes, big-endian)
    for field in [
        0xd00d_feedu32, // magic
        72,             // totalsize
        56,             // off_dt_struct
        72,             // off_dt_strings
        40,             // off_mem_rsvmap
        17,             // version
        16,             // last_comp_version
        0,              // boot_cpuid_phys
        0,              // size_dt_strings
        16,             // size_dt_struct
    ] {
        out.extend_from_slice(&field.to_be_bytes());
    }
    // mem_rsvmap terminator (16 zero bytes)
    out.extend_from_slice(&[0u8; 16]);
    // dt_struct: FDT_BEGIN_NODE, empty root name (padded to 4 bytes), FDT_END_NODE, FDT_END
    for word in [1u32, 0u32, 2u32, 9u32] {
        out.extend_from_slice(&word.to_be_bytes());
    }
    out
}

fn minimal_zip_bytes() -> Vec<u8> {
    let name = b"hello.txt";
    let data = b"breakitdown";
    let crc = breakitdown_testkit::firmware::crc32(data);
    let mut out = Vec::new();
    // Local file header
    out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // stored
    out.extend_from_slice(&0u16.to_le_bytes()); // time
    out.extend_from_slice(&0u16.to_le_bytes()); // date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(name);
    out.extend_from_slice(data);
    let cd_offset = out.len() as u32;
    // Central directory header
    out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(name);
    let cd_size = (out.len() as u32) - cd_offset;
    // End of central directory
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn capability_registry_reports_deduplicated_union_in_both_modes() {
    let fake_rea = PathBuf::from("/nonexistent/rea-for-registry");
    for deep in [false, true] {
        let engine = engine_with_rea(Some(fake_rea.clone()), deep, false);
        let out = engine.call("plugins_capability_registry_show", json!({}), CallOptions::new(Caller::Cli)).unwrap().to_json();
        let res = &out["result"];
        assert_eq!(res["upstream"]["craft_anything"], capability_registry::CRAFT_ANYTHING_VERSION);
        assert_eq!(res["upstream"]["rea"], format!("rea-agents@{}", capability_registry::REA_VERSION));
        assert_eq!(res["counts"]["builtin_tools"], 338);
        assert_eq!(res["counts"]["rea_total_audited"], 289);
        assert_eq!(res["counts"]["rea_exposed_unique"], 49);
        assert_eq!(res["counts"]["rea_retained_distinct"], 13);
        assert_eq!(res["counts"]["rea_suppressed_duplicates"], 227);
        assert_eq!(res["counts"]["combined_exposed_total"], 400);

        let reg = engine.registry();
        assert!(reg.get("db_sqlite_show").is_some());
        assert!(reg.get("adb_devices_find").is_some());
        assert!(reg.get("native_hardening_show").is_some());
        assert!(reg.get("core_entropy_show").is_some());
        assert!(reg.get("native_unwind_and_debug_show").is_some());
        assert!(reg.get("firmware_devicetree_show").is_some());
        assert!(reg.get("firmware_uefi_show").is_some());
        assert!(reg.get("firmware_uefi_extract").is_some());
        assert!(reg.get("firmware_container_show").is_some());
        assert!(reg.get("api_contract_show").is_some());
        assert!(reg.get("runtime_bundle_show").is_some());
        assert!(reg.get("mobile_apk_signing_show").is_some());
        assert!(reg.get("security_release_audit").is_some());
        assert!(reg.get("graph_build").is_some());
        assert!(reg.get("graph_query").is_some());
        assert!(reg.get("graph_trace_flow").is_some());
        assert!(reg.get("graph_coverage_gaps").is_some());
        assert!(reg.get("spec_compile").is_some());
        assert!(reg.get("spec_validate").is_some());
        assert!(reg.get("spec_show").is_some());
        assert!(reg.get("spec_provenance_verify").is_some());
        assert!(reg.get("verify_cli_matrix").is_some());
        assert!(reg.get("verify_http_protocol").is_some());
        assert!(reg.get("verify_desktop_a11y").is_some());
        assert!(reg.get("verify_format_codec").is_some());
        assert!(reg.get("verify_blueprint_suite").is_some());
        assert!(reg.get("rea_inspect_sqlite_database").is_none());
        assert!(reg.get("rea_list_adb_devices").is_none());
        assert!(reg.get("rea_inspect_binary_hardening").is_none());
        assert!(reg.get("rea_inspect_byte_entropy").is_none());
        assert!(reg.get("rea_inspect_devicetree").is_none());
        assert!(reg.get("rea_inspect_uefi_firmware").is_none());
        assert!(reg.get("rea_inspect_uefi_nvram").is_none());
        assert!(reg.get("rea_extract_uefi_firmware").is_none());
        assert!(reg.get("rea_inspect_esp_nvs").is_none());
        assert!(reg.get("rea_inspect_kernel_build_config").is_none());
        assert!(reg.get("rea_inspect_kernel_module").is_none());
        assert!(reg.get("rea_inspect_api_contract").is_none());
        assert!(reg.get("rea_inspect_v8_code_cache").is_none());
        assert!(reg.get("rea_inspect_erlang_beam").is_none());
        assert!(reg.get("rea_inspect_apk_signature").is_none());
        assert!(reg.get("rea_audit_release_exposure").is_none());
        for exposed in ["rea_inspect_firmware_mmio", "rea_inspect_maven_gradle_metadata", "rea_inspect_artifact"] {
            assert!(reg.get(exposed).is_some(), "{exposed} must be registered");
        }
    }

    // Filtered query check: all 3 UEFI tools graduated in Stage S3 Wave 2.
    let engine = engine_with_rea(Some(fake_rea.clone()), true, false);
    let uefi_exposed = engine
        .call("plugins_capability_registry_show", json!({"family": "uefi", "disposition": "exposed_unique"}), CallOptions::new(Caller::Cli))
        .unwrap()
        .to_json();
    assert_eq!(uefi_exposed["result"]["entries"].as_array().map(Vec::len), Some(0));
    let uefi_suppressed = engine
        .call("plugins_capability_registry_show", json!({"family": "uefi", "disposition": "suppressed_duplicate"}), CallOptions::new(Caller::Cli))
        .unwrap()
        .to_json();
    assert_eq!(uefi_suppressed["result"]["entries"].as_array().map(Vec::len), Some(3));

    // When a user refreshes REA with overlaps and enables rea_expose_overlaps, duplicates appear.
    let mut s = breakitdown_engine::testing::session();
    s.settings.plugins.rea_expose_overlaps = true;
    let p = plugins::McpPlugin {
        id: "rea".into(),
        name: Some("REA".into()),
        command: fake_rea.display().to_string(),
        args: vec!["--mcp".into()],
        env: Default::default(),
        cwd: None,
        url: None,
        headers: Default::default(),
        enabled: true,
        consent: true,
    };
    let cache = p.cache_path(&s.config_dir());
    std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
    let cached = json!([
        {"name": "inspect_sqlite_database", "inputSchema": {"type": "object"}},
        {"name": "list_adb_devices", "inputSchema": {"type": "object"}}
    ]);
    std::fs::write(&cache, serde_json::to_vec(&cached).unwrap()).unwrap();
    s.settings.plugins.mcp = vec![p];
    let runtime = plugins::install(&mut s);
    let overlap_engine = Engine::shared_with(s, Vec::new(), runtime);
    assert!(overlap_engine.registry().get("rea_inspect_sqlite_database").is_some());
    assert!(overlap_engine.registry().get("rea_list_adb_devices").is_some());
}

#[test]
fn clean_room_and_missing_rea_boundaries_are_enforced() {
    let missing = PathBuf::from("/nonexistent/rea-missing-binary");
    let clean_engine = engine_with_rea(Some(missing.clone()), false, false);
    for tool in [
        "native_hardening_show",
        "core_entropy_show",
        "native_unwind_and_debug_show",
        "firmware_devicetree_show",
        "firmware_uefi_show",
        "firmware_uefi_extract",
        "firmware_container_show",
        "api_contract_show",
        "runtime_bundle_show",
        "mobile_apk_signing_show",
        "security_release_audit",
        "rea_inspect_maven_gradle_metadata",
    ] {
        let err = clean_engine.call(tool, json!({"path": "/tmp/x"}), CallOptions::new(Caller::Cli).with_consent(Consent::Granted)).unwrap_err();
        assert!(clean_room::is_refusal(&err), "Clean room must refuse {tool}: {err:?}");
    }

    let deep_engine = engine_with_rea(Some(missing), true, false);
    let spec = deep_engine.registry().get("rea_inspect_maven_gradle_metadata").unwrap();
    let avail = deep_engine.availability(spec, &deep_engine.session());
    assert!(!avail.available);
    assert!(avail.reason.as_deref().unwrap_or_default().contains("REA (rea-agents)"), "{avail:?}");
}

#[test]
fn live_dual_engine_cross_target_acceptance_suite() {
    let Some(rea_path) = find_local_rea() else {
        eprintln!("skipping live REA acceptance checks: rea-agents@7.2.0 not installed in log/rea-7.2.0 or CRAFT_ANYTHING_TEST_REA");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_with_rea(Some(rea_path), true, false);
    let opts = || CallOptions::new(Caller::Cli).with_consent(Consent::Granted);
    let expect_evidence = |tool: &str, params: Value, expect_untrusted: bool| {
        let out = engine.call(tool, params, opts()).unwrap_or_else(|e| panic!("{tool} failed: {e:?}"));
        let ToolOutput::Evidence(ev) = out else { panic!("{tool} did not return Evidence") };
        assert!(ev.verify(), "{tool} evidence failed integrity verification");
        if expect_untrusted {
            assert!(ev.carries_target_content, "{tool} must mark target content untrusted");
            assert!(ev.result.get("structuredContent").is_none(), "{tool} must unwrap structuredContent");
        }
        ev
    };

    // 1. Native binary (ELF64 x86-64): built-in + live REA.
    let (elf_bytes, _) = breakitdown_testkit::elf64(breakitdown_testkit::ElfArch::X86_64, true);
    let elf_path = dir.path().join("sample.elf");
    std::fs::write(&elf_path, elf_bytes).unwrap();
    engine.call("core_target_open", json!({"path": elf_path}), opts()).unwrap();
    let _ = expect_evidence("core_target_triage", json!({}), false);
    let _ = expect_evidence("native_functions_list", json!({}), false);
    engine.call("core_target_close", json!({}), opts()).unwrap();
    let hardening = expect_evidence("native_hardening_show", json!({"path": elf_path}), true);
    assert!(hardening.result.is_object());
    let entropy = expect_evidence("core_entropy_show", json!({"path": elf_path}), true);
    assert!(entropy.result.is_object());
    let unwind = expect_evidence("native_unwind_and_debug_show", json!({"path": elf_path}), true);
    assert!(unwind.result.is_object());

    // 2. API contract & desktop release exposure + archive.
    let openapi_path = dir.path().join("openapi.json");
    std::fs::write(
        &openapi_path,
        r#"{"openapi":"3.1.0","info":{"title":"Test API","version":"1.0.0"},"paths":{"/items":{"get":{"operationId":"listItems","responses":{"200":{"description":"ok"}}}}}}"#,
    )
    .unwrap();
    let _ = expect_evidence("api_contract_show", json!({"path": openapi_path}), true);

    let app_dir = dir.path().join("sample-app");
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::write(app_dir.join("package.json"), r#"{"name":"sample-app","version":"1.0.0"}"#).unwrap();
    let _ = expect_evidence("app_folder_explain", json!({"path": app_dir}), false);
    let _ = expect_evidence("security_release_audit", json!({"path": app_dir}), true);

    let pom_path = dir.path().join("pom.xml");
    std::fs::write(
        &pom_path,
        r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>dev.breakitdown</groupId><artifactId>sample</artifactId><version>1.0.0</version></project>"#,
    )
    .unwrap();
    let _ = expect_evidence("rea_inspect_maven_gradle_metadata", json!({"path": pom_path}), true);

    let zip_path = dir.path().join("sample.zip");
    std::fs::write(&zip_path, minimal_zip_bytes()).unwrap();
    engine.call("core_target_open", json!({"path": zip_path}), opts()).unwrap();
    let _ = expect_evidence("core_archive_show", json!({}), false);
    engine.call("core_target_close", json!({}), opts()).unwrap();

    // 3. Firmware / DeviceTree + SQLite + Managed .NET.
    let (fw_bytes, _) = breakitdown_testkit::firmware::image();
    let fw_path = dir.path().join("sample.fw");
    std::fs::write(&fw_path, fw_bytes).unwrap();
    engine.call("core_target_open", json!({"path": fw_path}), opts()).unwrap();
    let _ = expect_evidence("firmware_regions_list", json!({}), false);
    engine.call("core_target_close", json!({}), opts()).unwrap();

    let db_path = dir.path().join("sample.sqlite");
    std::fs::write(&db_path, breakitdown_testkit::sqlite::simple_db()).unwrap();
    engine.call("core_target_open", json!({"path": db_path}), opts()).unwrap();
    let _ = expect_evidence("db_sqlite_show", json!({}), false);
    engine.call("core_target_close", json!({}), opts()).unwrap();

    let dll_path = dir.path().join("sample.dll");
    std::fs::write(&dll_path, breakitdown_testkit::managed::managed_assembly(4)).unwrap();
    engine.call("core_target_open", json!({"path": dll_path}), opts()).unwrap();
    let _ = expect_evidence("managed_assembly_show", json!({}), false);
    engine.call("core_target_close", json!({}), opts()).unwrap();

    let dtb_path = dir.path().join("board.dtb");
    std::fs::write(&dtb_path, minimal_fdt_v17()).unwrap();
    let _ = expect_evidence("firmware_devicetree_show", json!({"path": dtb_path}), true);

    // 4. Structured error bridging on a missing file (no panic, clean ToolError).
    let missing = dir.path().join("does-not-exist-pom.xml");
    let err = engine.call("rea_inspect_maven_gradle_metadata", json!({"path": missing}), opts()).unwrap_err();
    assert!(!err.message.is_empty(), "{err:?}");
}

fn synthetic_pe64_with_pdata_and_overlay() -> Vec<u8> {
    let mut b = breakitdown_testkit::Buf::with_len(0x500);
    b.put(0, b"MZ");
    b.u32(0x3c, 0x80);
    b.put(0x80, b"PE\0\0");
    b.u16(0x84, 0x8664); // AMD64
    b.u16(0x86, 1); // 1 section
    b.u16(0x94, 0xf0); // SizeOfOptionalHeader
    b.u16(0x96, 0x0022);
    let opt = 0x98;
    b.u16(opt, 0x20b); // PE32+
    b.u64(opt + 24, 0x1_4000_0000);
    b.u32(opt + 60, 0x200); // SizeOfHeaders
    // DYNAMIC_BASE | HIGH_ENTROPY_VA | NX_COMPAT | GUARD_CF
    b.u16(opt + 70, 0x0040 | 0x0020 | 0x0100 | 0x4000);
    b.u32(opt + 108, 16);
    // DataDirectory[3] exception table (.pdata): rva 0x1000, size 12
    b.u32(opt + 112 + 3 * 8, 0x1000);
    b.u32(opt + 112 + 3 * 8 + 4, 12);
    let sec = opt + 0xf0;
    b.put(sec, b".pdata\0\0");
    b.u32(sec + 8, 0x300);
    b.u32(sec + 12, 0x1000);
    b.u32(sec + 16, 0x300);
    b.u32(sec + 20, 0x200);
    // RUNTIME_FUNCTION[0]: begin 0x100, end 0x180, unwind_info rva 0x1100 (file 0x300)
    b.u32(0x200, 0x100);
    b.u32(0x204, 0x180);
    b.u32(0x208, 0x1100);
    b.u8(0x300, 1); // UNWIND_INFO version 1, flags 0
    // Appended overlay (256 bytes) starting at 0x500
    let mut bytes = b.into_vec();
    bytes.extend_from_slice(b"PK\x03\x04");
    bytes.resize(0x600, 0x5a);
    bytes
}

#[test]
fn wave1_native_analyzers_match_rea_7_2_0_oracle() {
    let Some(rea_path) = find_local_rea() else {
        eprintln!("skipping Wave 1 differential oracle: rea-agents@7.2.0 not installed in log/rea-7.2.0");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    // Temporarily enable overlaps so suppressed Wave 1 REA tools act as differential oracle.
    let mut s = breakitdown_engine::testing::session();
    s.settings.deep_mode = true;
    s.settings.engines.tools.rea = Some(rea_path.clone());
    s.settings.plugins.rea_expose_overlaps = true;
    let p = plugins::McpPlugin {
        id: "rea".into(),
        name: Some("REA".into()),
        command: rea_path.display().to_string(),
        args: vec!["--mcp".into()],
        env: Default::default(),
        cwd: None,
        url: None,
        headers: Default::default(),
        enabled: true,
        consent: true,
    };
    let cache = p.cache_path(&s.config_dir());
    std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
    let oracle_tools = json!([
        {"name": "inspect_byte_entropy", "inputSchema": {"type": "object"}},
        {"name": "inspect_binary_hardening", "inputSchema": {"type": "object"}},
        {"name": "inspect_pe_overlay", "inputSchema": {"type": "object"}},
        {"name": "inspect_pe_unwind_ranges", "inputSchema": {"type": "object"}}
    ]);
    std::fs::write(&cache, serde_json::to_vec(&oracle_tools).unwrap()).unwrap();
    s.settings.plugins.mcp = vec![p];
    let runtime = plugins::install(&mut s);
    let engine = Engine::shared_with(s, Vec::new(), runtime);
    let opts = || CallOptions::new(Caller::Cli).with_consent(Consent::Granted);
    let call_ev = |tool: &str, params: Value| {
        let out = engine.call(tool, params, opts()).unwrap_or_else(|e| panic!("{tool} failed: {e:?}"));
        let ToolOutput::Evidence(ev) = out else { panic!("{tool} did not return Evidence") };
        assert!(ev.verify(), "{tool} evidence failed integrity verification");
        ev.result
    };

    // 1. Entropy oracle: 4096 zero bytes + 4096 uniform 0..=255 bytes.
    let mut entropy_data = vec![0u8; 4096];
    entropy_data.extend((0..4096usize).map(|i| (i % 256) as u8));
    let entropy_path = dir.path().join("entropy_fixture.bin");
    std::fs::write(&entropy_path, &entropy_data).unwrap();
    let our_ent = call_ev("core_entropy_show", json!({"path": entropy_path, "block_size": 4096}));
    let rea_ent = call_ev("rea_inspect_byte_entropy", json!({"path": entropy_path, "block_size": 4096, "detail": "complete"}));
    let rea_en = &rea_ent["normalized_result"];
    assert_eq!(our_ent["report"]["sha256"], rea_en["artifact"]["sha256"], "SHA-256 must match REA");
    let our_fe = our_ent["report"]["file_entropy"].as_f64().unwrap();
    let rea_fe = rea_en["file_entropy"].as_f64().unwrap();
    assert!((our_fe - rea_fe).abs() < 0.01, "file_entropy mismatch: ours={our_fe} rea={rea_fe}");
    assert_eq!(our_ent["report"]["block_count"], rea_en["blocks"].as_array().unwrap().len());
    assert_eq!(our_ent["report"]["run_count"], rea_en["runs"].as_array().unwrap().len());
    assert_eq!(our_ent["report"]["runs"][0]["kind"], rea_en["runs"][0]["classification"]);
    assert_eq!(our_ent["report"]["runs"][0]["start_offset"], rea_en["runs"][0]["offset"]);
    assert_eq!(our_ent["report"]["runs"][0]["byte_length"], rea_en["runs"][0]["length"]);
    assert_eq!(our_ent["report"]["runs"][1]["kind"], rea_en["runs"][1]["classification"]);
    assert_eq!(our_ent["report"]["runs"][1]["start_offset"], rea_en["runs"][1]["offset"]);
    assert_eq!(our_ent["report"]["runs"][1]["byte_length"], rea_en["runs"][1]["length"]);

    // 2. Hardening + overlay + .pdata unwind oracle on ELF64 and PE64.
    let (elf_bytes, _) = breakitdown_testkit::elf64(breakitdown_testkit::ElfArch::X86_64, true);
    let elf_path = dir.path().join("oracle.elf");
    std::fs::write(&elf_path, elf_bytes).unwrap();
    let our_elf_h = call_ev("native_hardening_show", json!({"path": elf_path}));
    let rea_elf_h = call_ev("rea_inspect_binary_hardening", json!({"path": elf_path}));
    assert_eq!(our_elf_h["report"]["container"], "elf");
    assert!(rea_elf_h["normalized_result"].is_object());

    let pe_path = dir.path().join("oracle.exe");
    std::fs::write(&pe_path, synthetic_pe64_with_pdata_and_overlay()).unwrap();
    let our_pe_h = call_ev("native_hardening_show", json!({"path": pe_path}));
    let _rea_pe_h = call_ev("rea_inspect_binary_hardening", json!({"path": pe_path}));
    assert_eq!(our_pe_h["report"]["slices"][0]["mitigations"]["pie_aslr"]["status"], "enabled");
    assert_eq!(our_pe_h["report"]["slices"][0]["mitigations"]["high_entropy_aslr"]["status"], "enabled");
    assert_eq!(our_pe_h["report"]["slices"][0]["mitigations"]["nx_dep"]["status"], "enabled");
    assert_eq!(our_pe_h["report"]["slices"][0]["mitigations"]["control_flow_guard"]["status"], "enabled");

    let our_pe_ov = call_ev("core_entropy_show", json!({"path": pe_path}));
    let rea_pe_ov = call_ev("rea_inspect_pe_overlay", json!({"path": pe_path}));
    let rea_ovn = &rea_pe_ov["normalized_result"];
    assert_eq!(our_pe_ov["report"]["pe_overlay"]["present"], rea_ovn["present"]);
    assert_eq!(our_pe_ov["report"]["pe_overlay"]["overlay_offset"], rea_ovn["image_end"]);
    assert_eq!(our_pe_ov["report"]["pe_overlay"]["overlay_size"], rea_ovn["ranges"][0]["size"]);
    assert_eq!(our_pe_ov["report"]["pe_overlay"]["ranges"][0]["sha256"], rea_ovn["ranges"][0]["sha256"]);
    assert_eq!(our_pe_ov["report"]["pe_overlay"]["ranges"][0]["leading_format"], rea_ovn["ranges"][0]["leading_format"]);

    let our_pe_uw = call_ev("native_unwind_and_debug_show", json!({"path": pe_path}));
    let rea_pe_uw = call_ev("rea_inspect_pe_unwind_ranges", json!({"path": pe_path}));
    let rea_uwn = &rea_pe_uw["normalized_result"];
    assert_eq!(our_pe_uw["report"]["pe_unwind"]["total_entries"], rea_uwn["coverage"]["total_entries"]);
    assert_eq!(our_pe_uw["report"]["pe_unwind"]["primary_count"], rea_uwn["coverage"]["primary_entries"]);
    assert_eq!(our_pe_uw["report"]["pe_unwind"]["entries"][0]["begin_rva"], rea_uwn["entries"][0]["begin_rva"]);
    assert_eq!(our_pe_uw["report"]["pe_unwind"]["entries"][0]["end_rva"], rea_uwn["entries"][0]["end_rva"]);
}

fn hex_decode_test(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        out.push(u8::from_str_radix(std::str::from_utf8(&b[i..i + 2]).unwrap(), 16).unwrap());
        i += 2;
    }
    out
}

fn synthetic_uefi_with_edk2_nvram() -> Vec<u8> {
    let ffs2 = hex_decode_test("78e58c8c3d8a1c4f9935896185c32dd3");
    let mut ui = Vec::new();
    for u in "SampleDxe\0".encode_utf16() {
        ui.extend_from_slice(&u.to_le_bytes());
    }
    let mut sec_ui = (((0x15u32) << 24) | (4 + ui.len() as u32)).to_le_bytes().to_vec();
    sec_ui.extend_from_slice(&ui);
    while !sec_ui.len().is_multiple_of(4) {
        sec_ui.push(0);
    }
    let raw_payload = b"HELLO_UEFI_PAYLOAD";
    let mut sec_raw = (((0x19u32) << 24) | (4 + raw_payload.len() as u32)).to_le_bytes().to_vec();
    sec_raw.extend_from_slice(raw_payload);
    let mut body = sec_ui;
    body.extend_from_slice(&sec_raw);

    let file_guid = hex_decode_test("112233445566778899aabbccddeeff00");
    let total_ffs_len = 24 + body.len();
    let mut hdr = Vec::with_capacity(24);
    hdr.extend_from_slice(&file_guid);
    hdr.extend_from_slice(&[0, 0, 0x07, 0x00, (total_ffs_len & 0xff) as u8, ((total_ffs_len >> 8) & 0xff) as u8, ((total_ffs_len >> 16) & 0xff) as u8]);
    let h_sum = 0u8.wrapping_sub(hdr.iter().fold(0u8, |a, &b| a.wrapping_add(b)));
    hdr[16] = h_sum;
    hdr[17] = 0xaa;
    hdr.push(0xf8);

    let mut img = vec![0xffu8; 0x1000];
    img[..0x48].fill(0);
    img[16..32].copy_from_slice(&ffs2);
    img[32..40].copy_from_slice(&0x1000u64.to_le_bytes());
    img[40..44].copy_from_slice(b"_FVH");
    img[44..48].copy_from_slice(&0x0000_0800u32.to_le_bytes());
    img[48..50].copy_from_slice(&0x48u16.to_le_bytes());
    img[55] = 2;
    img[56..60].copy_from_slice(&1u32.to_le_bytes());
    img[60..64].copy_from_slice(&0x1000u32.to_le_bytes());
    let sum16 = img[..0x48].as_chunks::<2>().0.iter().fold(0u16, |a, &c| a.wrapping_add(u16::from_le_bytes(c)));
    img[50..52].copy_from_slice(&0u16.wrapping_sub(sum16).to_le_bytes());
    img[0x48..0x48 + hdr.len()].copy_from_slice(&hdr);
    img[0x48 + hdr.len()..0x48 + hdr.len() + body.len()].copy_from_slice(&body);

    let store_guid = hex_decode_test("1636cfdd7532644198b6fe85707ffe7d");
    let vendor_guid = hex_decode_test("61dfbe841193d211aa0d00e098032b8c");
    let mut vname = Vec::new();
    for u in "BootOrder\0".encode_utf16() {
        vname.extend_from_slice(&u.to_le_bytes());
    }
    let vdata = [1u8, 0, 2, 0];
    let mut entry = Vec::new();
    entry.extend_from_slice(&0x55aau16.to_le_bytes());
    entry.extend_from_slice(&[0x3f, 0]);
    entry.extend_from_slice(&7u32.to_le_bytes());
    entry.extend_from_slice(&(vname.len() as u32).to_le_bytes());
    entry.extend_from_slice(&(vdata.len() as u32).to_le_bytes());
    entry.extend_from_slice(&vendor_guid);
    entry.extend_from_slice(&vname);
    entry.extend_from_slice(&vdata);
    while !entry.len().is_multiple_of(4) {
        entry.push(0xff);
    }
    let store_size = 28 + entry.len() + 32;
    let mut store = vec![0xffu8; store_size];
    store[0..16].copy_from_slice(&store_guid);
    store[16..20].copy_from_slice(&(store_size as u32).to_le_bytes());
    store[20] = 0x5a;
    store[21] = 0xfe;
    store[22..24].copy_from_slice(&0u16.to_le_bytes());
    store[24..28].copy_from_slice(&0u32.to_le_bytes());
    store[28..28 + entry.len()].copy_from_slice(&entry);
    img.extend_from_slice(&store);
    img
}

fn synthetic_esp_nvs_v2() -> Vec<u8> {
    use breakitdown_formats::fw_container::esp_nvs_crc32;
    let mut page = vec![0xffu8; 4096];
    page[0..4].copy_from_slice(&0xffff_fffeu32.to_le_bytes());
    page[4..8].copy_from_slice(&1u32.to_le_bytes());
    page[8] = 0xfe;
    let hcrc = esp_nvs_crc32(&page[4..28]);
    page[28..32].copy_from_slice(&hcrc.to_le_bytes());
    page[32] = 0xaa;
    let make_item = |ns: u8, ty: u8, span: u8, chunk: u8, key: &str, data8: &[u8]| -> [u8; 32] {
        let mut it = [0xffu8; 32];
        it[0] = ns;
        it[1] = ty;
        it[2] = span;
        it[3] = chunk;
        it[8..24].fill(0);
        let kb = key.as_bytes();
        it[8..8 + kb.len().min(15)].copy_from_slice(&kb[..kb.len().min(15)]);
        it[24..24 + data8.len().min(8)].copy_from_slice(&data8[..data8.len().min(8)]);
        let mut ci = [0u8; 28];
        ci[..4].copy_from_slice(&it[..4]);
        ci[4..28].copy_from_slice(&it[8..32]);
        it[4..8].copy_from_slice(&esp_nvs_crc32(&ci).to_le_bytes());
        it
    };
    page[64..96].copy_from_slice(&make_item(0, 0x01, 1, 0xff, "wifi", &[1]));
    page[96..128].copy_from_slice(&make_item(1, 0x04, 1, 0xff, "channel", &6u32.to_le_bytes()));
    let sbytes = b"my-ssid\0";
    let mut d8 = [0xffu8; 8];
    d8[0..2].copy_from_slice(&(sbytes.len() as u16).to_le_bytes());
    d8[4..8].copy_from_slice(&esp_nvs_crc32(sbytes).to_le_bytes());
    page[128..160].copy_from_slice(&make_item(1, 0x21, 2, 0xff, "ssid", &d8));
    page[160..160 + sbytes.len()].copy_from_slice(sbytes);
    page
}

fn synthetic_linux_kernel() -> Vec<u8> {
    let cfg = b"CONFIG_64BIT=y\nCONFIG_HZ=250\n# CONFIG_DEBUG_INFO is not set\n";
    let mut gz = Vec::new();
    // Use testkit firmware gzip helper.
    gz.extend_from_slice(&breakitdown_testkit::firmware::gzip(cfg, None));
    let mut out = vec![0u8; 64];
    out.extend_from_slice(b"Linux version 6.8.0-breakitdown (builder@host) (gcc 13.2.0) #1 SMP PREEMPT_DYNAMIC\0");
    out.extend_from_slice(&[0u8; 32]);
    out.extend_from_slice(b"IKCFG_ST");
    out.extend_from_slice(&gz);
    out.extend_from_slice(b"IKCFG_ED");
    out.extend_from_slice(&[0u8; 32]);
    out
}

fn synthetic_linux_kmod() -> Vec<u8> {
    let shstr = b"\0.shstrtab\0.modinfo\0__versions\0__ksymtab_strings\0";
    let modinfo = b"license=GPL\0description=BreakItDown test module\0vermagic=6.8.0 SMP mod_unload\0";
    let mut ver = [0u8; 64];
    ver[0..8].copy_from_slice(&0x1234_5678u64.to_le_bytes());
    ver[8..14].copy_from_slice(b"printk");
    let ksym = b"my_exported_fn\0";
    let mut ko = vec![0u8; 0x200];
    ko[0..4].copy_from_slice(b"\x7fELF");
    ko[4] = 2;
    ko[5] = 1;
    ko[6] = 1;
    ko[16..18].copy_from_slice(&1u16.to_le_bytes());
    ko[18..20].copy_from_slice(&62u16.to_le_bytes());
    ko[20..24].copy_from_slice(&1u32.to_le_bytes());
    ko[40..48].copy_from_slice(&0x200u64.to_le_bytes());
    ko[52..54].copy_from_slice(&64u16.to_le_bytes());
    ko[58..60].copy_from_slice(&64u16.to_le_bytes());
    ko[60..62].copy_from_slice(&5u16.to_le_bytes());
    ko[62..64].copy_from_slice(&1u16.to_le_bytes());
    let off_sh = 0x40usize;
    let off_mi = 0x80usize;
    let off_ver = 0xd0usize;
    let off_ks = 0x110usize;
    ko[off_sh..off_sh + shstr.len()].copy_from_slice(shstr);
    ko[off_mi..off_mi + modinfo.len()].copy_from_slice(modinfo);
    ko[off_ver..off_ver + 64].copy_from_slice(&ver);
    ko[off_ks..off_ks + ksym.len()].copy_from_slice(ksym);
    let shdr = |name: u32, ty: u32, flags: u64, off: u64, sz: u64, align: u64| -> Vec<u8> {
        let mut s = vec![0u8; 64];
        s[0..4].copy_from_slice(&name.to_le_bytes());
        s[4..8].copy_from_slice(&ty.to_le_bytes());
        s[8..16].copy_from_slice(&flags.to_le_bytes());
        s[24..32].copy_from_slice(&off.to_le_bytes());
        s[32..40].copy_from_slice(&sz.to_le_bytes());
        s[48..56].copy_from_slice(&align.to_le_bytes());
        s
    };
    ko.extend_from_slice(&shdr(0, 0, 0, 0, 0, 0));
    ko.extend_from_slice(&shdr(1, 3, 0, off_sh as u64, shstr.len() as u64, 1));
    ko.extend_from_slice(&shdr(11, 1, 2, off_mi as u64, modinfo.len() as u64, 1));
    ko.extend_from_slice(&shdr(20, 1, 2, off_ver as u64, 64, 8));
    ko.extend_from_slice(&shdr(31, 1, 2, off_ks as u64, ksym.len() as u64, 1));
    ko.extend_from_slice(b"TestKey");
    ko.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
    ko.extend_from_slice(&[0x11; 16]);
    let mut msig = [0u8; 12];
    msig[0] = 1;
    msig[1] = 4;
    msig[2] = 2;
    msig[3] = 7;
    msig[4] = 4;
    msig[8..12].copy_from_slice(&16u32.to_be_bytes());
    ko.extend_from_slice(&msig);
    ko.extend_from_slice(b"~Module signature appended~\n");
    ko
}

#[test]
fn wave2_firmware_analyzers_match_rea_7_2_0_oracle() {
    let Some(rea_path) = find_local_rea() else {
        eprintln!("skipping Wave 2 differential oracle: rea-agents@7.2.0 not installed in log/rea-7.2.0");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let mut s = breakitdown_engine::testing::session();
    s.settings.deep_mode = true;
    s.settings.engines.tools.rea = Some(rea_path.clone());
    s.settings.plugins.rea_expose_overlaps = true;
    let p = plugins::McpPlugin {
        id: "rea".into(),
        name: Some("REA".into()),
        command: rea_path.display().to_string(),
        args: vec!["--mcp".into()],
        env: Default::default(),
        cwd: None,
        url: None,
        headers: Default::default(),
        enabled: true,
        consent: true,
    };
    let cache = p.cache_path(&s.config_dir());
    std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
    let oracle_tools = json!([
        {"name": "inspect_devicetree", "inputSchema": {"type": "object"}},
        {"name": "inspect_uefi_firmware", "inputSchema": {"type": "object"}},
        {"name": "inspect_uefi_nvram", "inputSchema": {"type": "object"}},
        {"name": "extract_uefi_firmware", "inputSchema": {"type": "object"}},
        {"name": "inspect_esp_nvs", "inputSchema": {"type": "object"}},
        {"name": "inspect_kernel_build_config", "inputSchema": {"type": "object"}},
        {"name": "inspect_kernel_module", "inputSchema": {"type": "object"}}
    ]);
    std::fs::write(&cache, serde_json::to_vec(&oracle_tools).unwrap()).unwrap();
    s.settings.plugins.mcp = vec![p];
    let runtime = plugins::install(&mut s);
    let engine = Engine::shared_with(s, Vec::new(), runtime);
    let opts = || CallOptions::new(Caller::Cli).with_consent(Consent::Granted);
    let call_ev = |tool: &str, params: Value| {
        let out = engine.call(tool, params, opts()).unwrap_or_else(|e| panic!("{tool} failed: {e:?}"));
        let ToolOutput::Evidence(ev) = out else { panic!("{tool} did not return Evidence") };
        assert!(ev.verify(), "{tool} evidence failed integrity verification");
        ev.result
    };

    // 1. DeviceTree (.dtb) oracle.
    let dtb_path = dir.path().join("oracle.dtb");
    std::fs::write(&dtb_path, minimal_fdt_v17()).unwrap();
    let our_dt = call_ev("firmware_devicetree_show", json!({"path": dtb_path}));
    let rea_dt = call_ev("rea_inspect_devicetree", json!({"path": dtb_path, "detail": "complete"}));
    let rea_dtn = &rea_dt["normalized_result"];
    assert_eq!(our_dt["report"]["sha256"], rea_dtn["artifact"]["sha256"]);
    assert_eq!(our_dt["report"]["header"]["totalsize"], rea_dtn["header"]["totalsize"]);
    assert_eq!(our_dt["report"]["header"]["version"], rea_dtn["header"]["version"]);
    assert_eq!(our_dt["report"]["nodes"].as_array().unwrap().len(), rea_dtn["nodes"].as_array().unwrap().len());

    // 2. UEFI firmware + EDK2 NVRAM + extraction oracle.
    let uefi_path = dir.path().join("oracle_uefi.bin");
    std::fs::write(&uefi_path, synthetic_uefi_with_edk2_nvram()).unwrap();
    let our_u = call_ev("firmware_uefi_show", json!({"path": uefi_path}));
    let rea_uf = call_ev("rea_inspect_uefi_firmware", json!({"path": uefi_path, "detail": "complete"}));
    let rea_ufn = &rea_uf["normalized_result"];
    assert_eq!(our_u["report"]["image_sha256"], rea_ufn["flash_image"]["sha256"]);
    assert_eq!(our_u["report"]["entry_basis"], rea_ufn["flash_image"]["entry_basis"]);
    assert_eq!(our_u["report"]["firmware_volumes"][0]["ffs_files"][0]["guid"], rea_ufn["firmware_volumes"][0]["ffs_files"][0]["guid"]);
    assert_eq!(our_u["report"]["firmware_volumes"][0]["ffs_files"][0]["ui_string"], rea_ufn["firmware_volumes"][0]["ffs_files"][0]["ui_string"]);

    let rea_nv = call_ev("rea_inspect_uefi_nvram", json!({"path": uefi_path}));
    let rea_nvn = &rea_nv["normalized_result"];
    assert_eq!(our_u["report"]["edk2_stores"][0]["store_guid"], rea_nvn["edk2_stores"][0]["store_guid"]);
    assert_eq!(our_u["report"]["edk2_stores"][0]["variables"][0]["name"], rea_nvn["edk2_stores"][0]["variables"][0]["name"]);
    assert_eq!(our_u["report"]["edk2_stores"][0]["variables"][0]["data_sha256"], rea_nvn["edk2_stores"][0]["variables"][0]["data_sha256"]);

    let our_out = dir.path().join("our_uefi_ext");
    let rea_out = dir.path().join("rea_uefi_ext");
    let our_ex = call_ev("firmware_uefi_extract", json!({"path": uefi_path, "output_directory": our_out}));
    let rea_ex = call_ev("rea_extract_uefi_firmware", json!({"path": uefi_path, "output_directory": rea_out, "detail": "complete"}));
    let rea_exn = &rea_ex["normalized_result"];
    assert_eq!(our_ex["files_written"], rea_exn["files"].as_array().unwrap().len());
    assert_eq!(our_ex["files"][0]["sha256"], rea_exn["files"][0]["sha256"]);
    assert_eq!(our_ex["files"][1]["sha256"], rea_exn["files"][1]["sha256"]);

    // 3. ESP-IDF v2 NVS oracle.
    let nvs_path = dir.path().join("oracle_nvs.bin");
    std::fs::write(&nvs_path, synthetic_esp_nvs_v2()).unwrap();
    let our_nvs = call_ev("firmware_container_show", json!({"path": nvs_path, "format": "esp_nvs"}));
    let rea_nvs = call_ev("rea_inspect_esp_nvs", json!({"path": nvs_path, "detail": "complete"}));
    let rea_nvsn = &rea_nvs["normalized_result"];
    assert_eq!(our_nvs["report"]["sha256"], rea_nvsn["artifact"]["sha256"]);
    assert_eq!(our_nvs["report"]["namespaces"][0]["name"], rea_nvsn["namespaces"][0]["name"]);
    assert_eq!(our_nvs["report"]["entries"][0]["value_integer"], rea_nvsn["entries"][0]["value_integer"]);
    assert_eq!(our_nvs["report"]["entries"][1]["value_text"], rea_nvsn["entries"][1]["value_text"]);
    assert_eq!(our_nvs["report"]["corrupt_entry_count"], rea_nvsn["corrupt_entry_count"]);

    // 4. Linux kernel banner & IKCONFIG oracle.
    let kern_path = dir.path().join("oracle_vmlinux.bin");
    std::fs::write(&kern_path, synthetic_linux_kernel()).unwrap();
    let our_k = call_ev("firmware_container_show", json!({"path": kern_path, "format": "linux_kernel"}));
    let rea_k = call_ev("rea_inspect_kernel_build_config", json!({"path": kern_path}));
    let rea_kn = &rea_k["normalized_result"];
    assert_eq!(our_k["report"]["banner"]["version"], rea_kn["banner"]["version"]);
    assert_eq!(our_k["report"]["banner"]["compiler"], rea_kn["banner"]["compiler"]);
    assert_eq!(our_k["report"]["config"]["sha256"], rea_kn["config"]["sha256"]);
    assert_eq!(our_k["report"]["config"]["option_count"], rea_kn["config"]["option_count"]);
    assert_eq!(our_k["report"]["config"]["entries"][0]["name"], rea_kn["config"]["entries"][0]["name"]);
    assert_eq!(our_k["report"]["config"]["entries"][2]["kind"], rea_kn["config"]["entries"][2]["kind"]);

    // 5. Linux kernel module (.ko) oracle.
    let ko_path = dir.path().join("oracle.ko");
    std::fs::write(&ko_path, synthetic_linux_kmod()).unwrap();
    let our_ko = call_ev("firmware_container_show", json!({"path": ko_path, "format": "linux_kmod"}));
    let rea_ko = call_ev("rea_inspect_kernel_module", json!({"path": ko_path}));
    let rea_kon = &rea_ko["normalized_result"];
    assert_eq!(our_ko["report"]["applicability"], rea_kon["applicability"]);
    assert_eq!(our_ko["report"]["modinfo"][0]["key"], rea_kon["modinfo"]["entries"][0]["key"]);
    assert_eq!(our_ko["report"]["modinfo"][0]["value"], rea_kon["modinfo"]["entries"][0]["value"]);
    assert_eq!(our_ko["report"]["versions"][0]["name"], rea_kon["versions"]["entries"][0]["name"]);
}

fn synthetic_beam_module() -> Vec<u8> {
    let chunk = |tag: &[u8; 4], body: &[u8]| -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(tag);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(body);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out
    };
    let mut atu8 = 2u32.to_be_bytes().to_vec();
    atu8.push(8);
    atu8.extend_from_slice(b"demo_mod");
    atu8.push(5);
    atu8.extend_from_slice(b"hello");
    let mut code = Vec::new();
    for w in [16u32, 0, 182, 3, 1] {
        code.extend_from_slice(&w.to_be_bytes());
    }
    code.extend_from_slice(&[1, 2, 3, 4]);
    let mut expt = Vec::new();
    for w in [1u32, 2, 1, 2] {
        expt.extend_from_slice(&w.to_be_bytes());
    }
    let mut impt = Vec::new();
    for w in [1u32, 1, 2, 0] {
        impt.extend_from_slice(&w.to_be_bytes());
    }
    let mut inner = b"BEAM".to_vec();
    inner.extend_from_slice(&chunk(b"AtU8", &atu8));
    inner.extend_from_slice(&chunk(b"Code", &code));
    inner.extend_from_slice(&chunk(b"ExpT", &expt));
    inner.extend_from_slice(&chunk(b"ImpT", &impt));
    let mut out = b"FOR1".to_vec();
    out.extend_from_slice(&(inner.len() as u32).to_be_bytes());
    out.extend_from_slice(&inner);
    out
}

fn synthetic_v8_cache() -> Vec<u8> {
    let payload = b"hello_v8_cache!!";
    let mut v8 = Vec::new();
    for w in [0xc0de_0010u32, 0x1122_3344, 42, 0x5566_7788, payload.len() as u32, 0] {
        v8.extend_from_slice(&w.to_le_bytes());
    }
    v8.extend_from_slice(payload);
    v8
}

#[test]
fn wave3_analyzers_match_rea_7_2_0_oracle() {
    let Some(rea_path) = find_local_rea() else {
        eprintln!("skipping Wave 3 differential oracle: rea-agents@7.2.0 not installed in log/rea-7.2.0");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let mut s = breakitdown_engine::testing::session();
    s.settings.deep_mode = true;
    s.settings.engines.tools.rea = Some(rea_path.clone());
    s.settings.plugins.rea_expose_overlaps = true;
    let p = plugins::McpPlugin {
        id: "rea".into(),
        name: Some("REA".into()),
        command: rea_path.display().to_string(),
        args: vec!["--mcp".into()],
        env: Default::default(),
        cwd: None,
        url: None,
        headers: Default::default(),
        enabled: true,
        consent: true,
    };
    let cache = p.cache_path(&s.config_dir());
    std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
    let oracle_tools = json!([
        {"name": "inspect_api_contract", "inputSchema": {"type": "object"}},
        {"name": "inspect_v8_code_cache", "inputSchema": {"type": "object"}},
        {"name": "inspect_erlang_beam", "inputSchema": {"type": "object"}},
        {"name": "inspect_apk_signature", "inputSchema": {"type": "object"}},
        {"name": "audit_release_exposure", "inputSchema": {"type": "object"}}
    ]);
    std::fs::write(&cache, serde_json::to_vec(&oracle_tools).unwrap()).unwrap();
    s.settings.plugins.mcp = vec![p];
    let runtime = plugins::install(&mut s);
    let engine = Engine::shared_with(s, Vec::new(), runtime);
    let opts = || CallOptions::new(Caller::Cli).with_consent(Consent::Granted);
    let call_ev = |tool: &str, params: Value| {
        let out = engine.call(tool, params, opts()).unwrap_or_else(|e| panic!("{tool} failed: {e:?}"));
        let ToolOutput::Evidence(ev) = out else { panic!("{tool} did not return Evidence") };
        assert!(ev.verify(), "{tool} evidence failed integrity verification");
        ev.result
    };

    // 1. OpenAPI 3.1 ($ref) + GraphQL SDL oracle.
    let oa_path = dir.path().join("oracle_openapi.json");
    std::fs::write(
        &oa_path,
        r##"{"openapi":"3.1.0","info":{"title":"Orders API","version":"2.0.0"},"paths":{"/orders":{"get":{"operationId":"listOrders","responses":{"200":{"description":"ok"}}},"post":{"operationId":"createOrder","responses":{"201":{"description":"created"}}}},"\/orders\/legacy":{"$ref":"#/paths/~1orders"}}}"##,
    )
    .unwrap();
    let our_oa = call_ev("api_contract_show", json!({"path": oa_path}));
    let rea_oa = call_ev("rea_inspect_api_contract", json!({"path": oa_path, "detail": "complete"}));
    let rea_oan = &rea_oa["normalized_result"];
    assert_eq!(our_oa["report"]["sha256"], rea_oan["artifact"]["sha256"]);
    assert_eq!(our_oa["report"]["openapi"], rea_oan["openapi"]);
    assert_eq!(our_oa["report"]["operations"].as_array().unwrap().len(), rea_oan["operations"].as_array().unwrap().len());
    assert_eq!(our_oa["report"]["operations"][0]["declared_id"], rea_oan["operations"][0]["declared_id"]);
    assert_eq!(our_oa["report"]["operations"][2]["source_pointer"], rea_oan["operations"][2]["source_pointer"]);

    let gql_path = dir.path().join("oracle.graphql");
    std::fs::write(&gql_path, "type Query { order(id: ID!): Order }\ntype Order { id: ID! total: Int! }\n").unwrap();
    let our_gql = call_ev("api_contract_show", json!({"path": gql_path, "format": "graphql_sdl"}));
    let rea_gql = call_ev("rea_inspect_api_contract", json!({"path": gql_path, "format": "graphql-sdl", "detail": "complete"}));
    let rea_gqln = &rea_gql["normalized_result"];
    assert_eq!(our_gql["report"]["model_roots"]["query"], rea_gqln["model_roots"]["query"]);
    assert_eq!(our_gql["report"]["types"].as_array().unwrap().len(), rea_gqln["types"].as_array().unwrap().len());
    assert_eq!(our_gql["report"]["types"][0]["name"], rea_gqln["types"][0]["name"]);

    // 2. V8 code cache (.jsc) oracle.
    let jsc_path = dir.path().join("oracle.jsc");
    std::fs::write(&jsc_path, synthetic_v8_cache()).unwrap();
    let our_v8 = call_ev("runtime_bundle_show", json!({"path": jsc_path}));
    let rea_v8 = call_ev("rea_inspect_v8_code_cache", json!({"path": jsc_path}));
    let rea_v8n = &rea_v8["normalized_result"];
    assert_eq!(our_v8["report"]["sha256"], rea_v8n["artifact"]["sha256"]);
    assert_eq!(our_v8["report"]["magic"], rea_v8n["header"]["magic"]);
    assert_eq!(our_v8["report"]["magic_build_stable"], rea_v8n["header"]["magic_build_stable"]);

    // 3. Erlang BEAM oracle.
    let beam_path = dir.path().join("oracle.beam");
    std::fs::write(&beam_path, synthetic_beam_module()).unwrap();
    let our_b = call_ev("runtime_bundle_show", json!({"path": beam_path}));
    let rea_b = call_ev("rea_inspect_erlang_beam", json!({"path": beam_path, "detail": "complete"}));
    let rea_bn = &rea_b["normalized_result"];
    assert_eq!(our_b["report"]["sha256"], rea_bn["artifact"]["sha256"]);
    assert_eq!(our_b["report"]["atom_encoding"], rea_bn["atom_encoding"]);
    assert_eq!(our_b["report"]["atoms"][0]["name"], rea_bn["atoms"][0]["name"]);
    assert_eq!(our_b["report"]["exports"][0]["function"], rea_bn["exports"][0]["function"]);
    assert_eq!(our_b["report"]["imports"][0]["module"], rea_bn["imports"][0]["module"]);
    assert_eq!(our_b["report"]["code"]["opcode_max"], rea_bn["code"]["opcode_max"]);

    // 4. APK signature oracle.
    let apk_bytes = breakitdown_testkit::android::signed_apk(false);
    let apk_path = dir.path().join("oracle.apk");
    std::fs::write(&apk_path, apk_bytes).unwrap();
    let our_apk = call_ev("mobile_apk_signing_show", json!({"path": apk_path}));
    let rea_apk = call_ev("rea_inspect_apk_signature", json!({"path": apk_path, "detail": "complete"}));
    let rea_apkn = &rea_apk["normalized_result"];
    assert_eq!(our_apk["report"]["sha256"], rea_apkn["artifact"]["sha256"]);
    assert_eq!(our_apk["report"]["schemes"]["v2"]["present"], rea_apkn["schemes"]["v2"]["present"]);
    assert_eq!(
        our_apk["report"]["schemes"]["v2"]["signers"][0]["certificate"]["sha256_fingerprint"],
        rea_apkn["schemes"]["v2"]["signers"][0]["certificate"]["sha256_fingerprint"]
    );
    assert_eq!(our_apk["report"]["posture"]["strongest_scheme"], rea_apkn["posture"]["strongest_scheme"]);

    // 5. Release exposure audit oracle.
    let rel_dir = dir.path().join("release_app");
    std::fs::create_dir_all(&rel_dir).unwrap();
    std::fs::write(rel_dir.join("package.json"), r#"{"name":"rel-app","version":"1.2.3"}"#).unwrap();
    std::fs::write(rel_dir.join("app.js"), "console.log('hi');\n//# sourceMappingURL=app.js.map\n").unwrap();
    std::fs::write(rel_dir.join("app.js.map"), r#"{"version":3,"sources":["src/app.ts"],"sourcesContent":["const x = 1;"],"names":[],"mappings":"AAAA"}"#)
        .unwrap();
    let our_rel = call_ev("security_release_audit", json!({"path": rel_dir}));
    let rea_rel = call_ev("rea_audit_release_exposure", json!({"path": rel_dir}));
    let rea_reln = &rea_rel["normalized_result"];
    let our_sm = our_rel["report"]["checks"].as_array().unwrap().iter().find(|c| c["id"] == "javascript.source_map_sources").unwrap();
    let rea_sm = rea_reln["checks"].as_array().unwrap().iter().find(|c| c["id"] == "javascript.source_map_sources").unwrap();
    assert_eq!(our_sm["status"], rea_sm["status"]);
    assert_eq!(our_sm["severity"], rea_sm["severity"]);
}
