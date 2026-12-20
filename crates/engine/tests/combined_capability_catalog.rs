//! Cross-target acceptance tests for BreakItDown's deduplicated combined capability catalog
//! (built-in Rust engine + pinned `rea-agents@7.2.0` external MCP provider).

use craft_anything_engine::capability_registry;
use craft_anything_engine::plugins;
use craft_anything_engine::{CallOptions, Caller, Consent, Engine, ToolOutput, clean_room};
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
    let mut s = craft_anything_engine::testing::session();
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
    let crc = craft_anything_testkit::firmware::crc32(data);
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
        assert_eq!(res["counts"]["builtin_tools"], 314);
        assert_eq!(res["counts"]["rea_total_audited"], 289);
        assert_eq!(res["counts"]["rea_exposed_unique"], 70);
        assert_eq!(res["counts"]["rea_retained_distinct"], 13);
        assert_eq!(res["counts"]["rea_suppressed_duplicates"], 206);
        assert_eq!(res["counts"]["combined_exposed_total"], 397);

        let reg = engine.registry();
        assert!(reg.get("db_sqlite_show").is_some());
        assert!(reg.get("adb_devices_find").is_some());
        assert!(reg.get("rea_inspect_sqlite_database").is_none());
        assert!(reg.get("rea_list_adb_devices").is_none());
        for exposed in ["rea_inspect_binary_hardening", "rea_inspect_devicetree", "rea_inspect_api_contract", "rea_inspect_artifact"] {
            assert!(reg.get(exposed).is_some(), "{exposed} must be registered");
        }
    }

    // Filtered query check.
    let engine = engine_with_rea(Some(fake_rea.clone()), true, false);
    let uefi = engine
        .call("plugins_capability_registry_show", json!({"family": "uefi", "disposition": "exposed_unique"}), CallOptions::new(Caller::Cli))
        .unwrap()
        .to_json();
    assert_eq!(uefi["result"]["entries"].as_array().map(Vec::len), Some(3));

    // When a user refreshes REA with overlaps and enables rea_expose_overlaps, duplicates appear.
    let mut s = craft_anything_engine::testing::session();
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
    let err =
        clean_engine.call("rea_inspect_byte_entropy", json!({"path": "/tmp/x"}), CallOptions::new(Caller::Cli).with_consent(Consent::Granted)).unwrap_err();
    assert!(clean_room::is_refusal(&err), "Clean room must refuse REA tools: {err:?}");

    let deep_engine = engine_with_rea(Some(missing), true, false);
    let spec = deep_engine.registry().get("rea_inspect_byte_entropy").unwrap();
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
    let (elf_bytes, _) = craft_anything_testkit::elf64(craft_anything_testkit::ElfArch::X86_64, true);
    let elf_path = dir.path().join("sample.elf");
    std::fs::write(&elf_path, elf_bytes).unwrap();
    engine.call("core_target_open", json!({"path": elf_path}), opts()).unwrap();
    let _ = expect_evidence("core_target_triage", json!({}), false);
    let _ = expect_evidence("native_functions_list", json!({}), false);
    engine.call("core_target_close", json!({}), opts()).unwrap();
    let hardening = expect_evidence("rea_inspect_binary_hardening", json!({"path": elf_path}), true);
    assert!(hardening.result.is_object());
    let entropy = expect_evidence("rea_inspect_byte_entropy", json!({"path": elf_path}), true);
    assert!(entropy.result.is_object());

    // 2. API contract & desktop release exposure + archive.
    let openapi_path = dir.path().join("openapi.json");
    std::fs::write(
        &openapi_path,
        r#"{"openapi":"3.1.0","info":{"title":"Test API","version":"1.0.0"},"paths":{"/items":{"get":{"operationId":"listItems","responses":{"200":{"description":"ok"}}}}}}"#,
    )
    .unwrap();
    let _ = expect_evidence("rea_inspect_api_contract", json!({"path": openapi_path}), true);

    let app_dir = dir.path().join("sample-app");
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::write(app_dir.join("package.json"), r#"{"name":"sample-app","version":"1.0.0"}"#).unwrap();
    let _ = expect_evidence("app_folder_explain", json!({"path": app_dir}), false);
    let _ = expect_evidence("rea_audit_release_exposure", json!({"path": app_dir}), true);

    let zip_path = dir.path().join("sample.zip");
    std::fs::write(&zip_path, minimal_zip_bytes()).unwrap();
    engine.call("core_target_open", json!({"path": zip_path}), opts()).unwrap();
    let _ = expect_evidence("core_archive_show", json!({}), false);
    engine.call("core_target_close", json!({}), opts()).unwrap();

    // 3. Firmware / DeviceTree + SQLite + Managed .NET.
    let (fw_bytes, _) = craft_anything_testkit::firmware::image();
    let fw_path = dir.path().join("sample.fw");
    std::fs::write(&fw_path, fw_bytes).unwrap();
    engine.call("core_target_open", json!({"path": fw_path}), opts()).unwrap();
    let _ = expect_evidence("firmware_regions_list", json!({}), false);
    engine.call("core_target_close", json!({}), opts()).unwrap();

    let db_path = dir.path().join("sample.sqlite");
    std::fs::write(&db_path, craft_anything_testkit::sqlite::simple_db()).unwrap();
    engine.call("core_target_open", json!({"path": db_path}), opts()).unwrap();
    let _ = expect_evidence("db_sqlite_show", json!({}), false);
    engine.call("core_target_close", json!({}), opts()).unwrap();

    let dll_path = dir.path().join("sample.dll");
    std::fs::write(&dll_path, craft_anything_testkit::managed::managed_assembly(4)).unwrap();
    engine.call("core_target_open", json!({"path": dll_path}), opts()).unwrap();
    let _ = expect_evidence("managed_assembly_show", json!({}), false);
    engine.call("core_target_close", json!({}), opts()).unwrap();

    let dtb_path = dir.path().join("board.dtb");
    std::fs::write(&dtb_path, minimal_fdt_v17()).unwrap();
    let _ = expect_evidence("rea_inspect_devicetree", json!({"path": dtb_path}), true);

    // 4. Structured error bridging on a missing file (no panic, clean ToolError).
    let missing = dir.path().join("does-not-exist.dtb");
    let err = engine.call("rea_inspect_devicetree", json!({"path": missing}), opts()).unwrap_err();
    assert!(!err.message.is_empty(), "{err:?}");
}
