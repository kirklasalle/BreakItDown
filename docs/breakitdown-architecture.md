# BreakItDown Architecture, Capability Registry, and Security Model

BreakItDown builds on **Craft Anything** (`v0.7.0`, commit `147ae6fe`, `MIT OR Apache-2.0`) as its
native Rust product/workflow foundation and **REA** (`rea-agents@7.2.0`, `MIT`) as an external
stdio MCP analysis provider. This dual-engine integration is checkpointed as BreakItDown's
foundation baseline (`2170ac39`). BreakItDown is now diverging permanently as a standalone platform
with its own dependency ownership, identity, native Rust analyzer migrations, evidence graph, and
clean-room synthesis pipeline — see [standalone-roadmap.md](standalone-roadmap.md).

See [NOTICE.md](../NOTICE.md) for upstream attribution and license provenance.

## Dual-Upstream Audit Baseline

| Component | Version | License | Role | Tool Inventory |
|---|---|---|---|---|
| Craft Anything | `v0.7.0` (`147ae6fe`) | `MIT OR Apache-2.0` | Native Rust engine, desktop UI, CLI, MCP server, rebuild loop | **338** built-in engine tools (incl. S3 analyzers, S4 `graph_*`, S5 `spec_*`, S6 `verify_*` & `plugins_capability_registry_show`) |
| REA (`rea-agents`) | `7.2.0` | `MIT` | External local MCP stdio provider (`rea --mcp`) | **289** audited entries (`288` live full-profile + `1` hot-cold `discover_tools` meta-tool) |
| **Combined default catalog** | — | — | Single deduplicated UI/CLI/MCP registry | **400** exposed engine tools (`338` built-in + `49` unique REA + `13` distinct REA; `227` 1:1 overlaps suppressed) + Stage S7 `ai_specialist_*` orchestration tools in `breakitdown-ai` |

### Host Prerequisites

- **Building from source:** Rust toolchain `1.97+` (tested on Windows x64 with `stable` `1.100.1`).
- **Running REA tools:** Node.js `^22.23.4 || ^24.22.1 || >=26.12.1` plus npm. Install pinned
  `rea-agents@7.2.0` with `engines_install {"engine": "rea"}` or point `Settings → Engines → REA`
  at an existing install. Without REA installed, all 338 built-in Rust tools continue to work, and
  REA tools report `available: false` with actionable setup guidance.

## Canonical Capability Registry & Deduplication

All 289 audited `rea-agents@7.2.0` tools are recorded in
[`crates/engine/src/capability_registry.rs`](../crates/engine/src/capability_registry.rs) with
exact live-captured schemas in
[`crates/engine/src/rea_catalog_seed.json`](../crates/engine/src/rea_catalog_seed.json):

- **`exposed_unique` (49 tools):** No built-in equivalent. Exposed in the `rea` toolset with
  verification tier and host/provider requirements appended to the summary.
- **`retained_distinct` (13 tools):** Related to a built-in tool, but materially distinct in format
  coverage (Bun/Deno standalone executables, Flash SWF, Amiga Hunk, Unix `ar`, `.NET` `.resources`)
  or REA provider-session mechanics (`open_binary`, `close_binary`, `binary_session`,
  `inspect_analysis_view`, evidence bundle import/export, provider analysis settings). Exposed with
  a `[Distinct from <built-in>: …]` badge.
- **`suppressed_duplicate` (227 tools):** 1:1 overlap with a canonical built-in Rust tool (ADB,
  Frida, GDB, Rizin, Cutter, Apktool, JEB, PCAP/Signal, SQLite, Browser/Electron/JS-runtime CDP,
  core native disassembler/annotation operations, Stage S3 Waves 1–3 pure-Rust analyzers (hardening,
  entropy/overlay, unwind/DWARF/debuglink, devicetree, UEFI/NVRAM, firmware/boot/kernel containers,
  API contracts, runtime bundles/bytecode, APK v1–v4 signing, release exposure audit), and single-format parsers). Suppressed by default
  so every equivalent operation routes to one canonical tool. Set `plugins.rea_expose_overlaps = true`
  in `config.toml` only when explicitly comparing or inspecting suppressed REA tools.

Inspect the live registry, upstream versions, counts, and host REA availability anytime via:

```sh
breakitdown-cli plugins-capability-registry-show
breakitdown-cli plugins-capability-registry-show --family uefi
breakitdown-cli plugins-capability-registry-show --disposition retained_distinct
```

## Protocol, Evidence, and Error Bridging

- **Transport & lazy startup:** REA runs over stdio JSON-RPC 2.0 (`rea --mcp`) through
  `breakitdown_platform::process`. Tool discovery uses the audited seed (or cached
  `plugins_refresh` output) without spawning Node.js until a REA tool is actually called.
- **Structured Evidence:** `plugins::bridge_mcp_result` unwraps `structuredContent` (avoiding 2×
  payload duplication against the MCP response budget) and maps `subject.sha256`, `subject.kind`,
  `confidence`, `coverage`, `limitations`, and `locations` into BreakItDown's content-addressed
  `Evidence` records.
- **Untrusted target content:** Per REA's `returnsTargetContent` contract and
  `_meta.provenance.untrusted_content`, target-derived outputs set `Effects::CARRIES_TARGET_CONTENT`
  and `Evidence::carries_target_content = true`, instructing agents and UI consumers to treat
  target text as untrusted data rather than instructions.
- **Structured errors & cancellation:** `mcp_client::parse_remote_tool_error` preserves typed
  error codes (`cancelled`, `provider_timeout`, `invalid_request`, `provider_missing`, `not_found`,
  `permission_denied`, `unsupported`), remediation hints, and `details` (including partial
  observations).

## Threat Model & Security Boundaries

1. **Clean room is a policy rule, not an OS sandbox:** With Deep mode off (default), Clean room
   refuses all REA tools and all built-in tools that read target internals, and blocks coding-agent
   actions that reach a local original's folder or fetch a target website. It does **not** isolate
   the operating system; running an external coding agent or installing dependencies executes code
   under the user's OS account.
2. **External tool approvals (`other_tools`):** Every REA tool carries `consent = true` by default.
   - In API-backed rebuilds, `Worker::approve_tool` routes non-`Build` `ConsentNeeded` events
     through the project's `other_tools` approval policy and Inbox, forwarding the actual
     `ToolStarted` arguments (never `null`) and emitting the permission card before blocking. In
     manual mode the default is **Ask**; in Auto mode the default is **Refuse** unless the project
     explicitly allows or asks for `other_tools`.
   - In ACP builds, Copilot Deep builds allowlist registered runtime MCP plugin tools only when
     `deep && builder && !question`. Clean room builds and non-build chats never receive them.
3. **Restricted MCP mode (`--restricted`):** Hides host-mutating tools and gates web/capture tools
   for shared-host deployments.
4. **Hostile inputs & bounded parsing:** Both engines enforce bounded reads, output caps, and
   explicit timeouts. External programs never run through raw `std::process::Command`.
5. **Responsible use:** BreakItDown is for learning, software preservation, and authorized
   interoperability on software the user owns or is authorized to examine. It must not be used to
   bypass DRM, authentication, anti-cheat, or license controls, or to copy protected code, text,
   branding, or assets.

## Cross-Target Support Matrix (Honest Status)

A broad catalog does not imply universal verified reconstruction fidelity. Every exposed REA tool
prints its tier (`verified`, `partial`, or `unverified`) and requirements directly in its summary.

| Target Family | Built-in Rust Tools | REA 7.2.0 Extension | Status & Key Requirements |
|---|---|---|---|
| Websites & web apps | `web_*` (24 tools), `WebsiteKind` multi-viewport/state study → build → check → refine | `rea_inspect_api_contract`, `rea_compare_static_and_observed_endpoints`, `rea_inspect_playwright_trace` | **Verified** for local multi-route/state/size checks and static API/trace parsing; live Chromium/Edge required for browser capture |
| Native binaries (PE/ELF/Mach-O) | `native_*` (57 incl. `native_hardening_show`, `native_unwind_and_debug_show`), `core_entropy_show`, `apple_*` (14) | `rea_identify_native_toolchain`, `rea_inspect_elf_dependencies`, `rea_inspect_elf_notes`, `rea_inspect_native_initializers`, `rea_inspect_uniffi_library` | **Verified** for pure-Rust Wave 1 hardening/entropy/overlay/unwind/DWARF/debuglink (oracle-tested vs REA `7.2.0`); **Unverified** for external Hopper/IDA/Kuna/Ghidra provider sessions |
| Desktop apps, bundles & packages | `core_archive_*`, `js_*`, `app_folder_explain`, `game_*` | `rea_inspect_artifact`, `rea_extract_artifact`, `rea_compare_artifacts`, `rea_audit_release_exposure`, `rea_inspect_deb_package`, `rea_inspect_nuget_nupkg`, `rea_inspect_oci_image_layout`, `rea_inspect_python_wheel`, `rea_inspect_vsix_package`, `rea_inspect_maven_gradle_metadata` | **Verified** for static archive/package/exposure inspection; Electron/JS runtime attach requires a debuggable target |
| Firmware, UEFI & kernels | `firmware_*`, `formats_*` | `rea_inspect_devicetree`, `rea_inspect_esp_nvs`, `rea_inspect_uefi_firmware`, `rea_extract_uefi_firmware`, `rea_inspect_uefi_nvram`, `rea_inspect_firmware_*`, `rea_inspect_kernel_*` | **Verified** for static FDT/UEFI/NVS/kernel metadata; carving via binwalk/unblob depends on host tools |
| .NET, Android, Java & mobile | `managed_*` (8), `android_*` (14), `java_*` (6), `adb_*` (24) | `rea_inventory_managed_features`, `rea_recover_protobuf_descriptors`, `rea_inspect_baml`, `rea_inspect_apk_signature`, `rea_inspect_android_jni_bindings` | **Verified** for static parsers; device/JADX/Apktool/JEB/Frida workflows **Unverified** without attached device/engines |
| Diagnostics, logs & specialty formats | `db_sqlite_show`, `packets_*`, `radio_*` | `rea_inspect_evtx_archive`, `rea_inspect_ntfs_journal`, `rea_inspect_windows_shortcut`, `rea_inspect_apple_ips`, `rea_inspect_v8_code_cache`, `rea_inspect_erlang_beam`, `rea_inspect_gpu_code_objects`, `rea_inspect_labview_artifact`, `rea_inspect_yara_matches` | **Verified** for static offline parsing; `rea_sample_windows_process` and `rea_*_build_*` VM tools **Unverified** |
| Build verification / VM capture | `project_*`, `rebuild_*`, `build_*` | `rea_start_build_computer`, `rea_act_on_build_computer`, `rea_close_build_computer`, `rea_start_build_capture`, `rea_stop_build_capture`, `rea_check_build_task`, `rea_measure_build_task`, `rea_mark_build_checkpoint`, `rea_record_build_consent`, `rea_export_environment_bundle`, `rea_export_build_environment` | **Unverified** — requires isolated build host / VM setup |
