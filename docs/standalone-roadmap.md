# BreakItDown Standalone Decoupling & Next-Gen Roadmap

BreakItDown is transitioning from its dual-engine fork checkpoint (`2170ac39`) into an **independent,
standalone reverse-engineering and clean-room synthesis platform**. This document records the
licensing boundaries, technical invariants, supply-chain decoupling steps, identity migration, and
next-generation architecture milestones (`S1`–`S8`).

> **Foundation Baseline:** BreakItDown starts from the verified checkpoint combining
> **Craft Anything** (`v0.7.0`, commit `147ae6fe`, `MIT OR Apache-2.0`) and **REA**
> (`rea-agents@7.2.0`, `MIT`) over local stdio MCP (`rea --mcp`). See
> [breakitdown-architecture.md](breakitdown-architecture.md) and [../NOTICE.md](../NOTICE.md).

## 1. Strategic Charter & Licensing Foundation

### Why Diverge Permanently

Maintaining ongoing merge compatibility with `storytold/craft-anything` forces BreakItDown to carry
`craft-anything-*` crate and binary names, `.cany` / `craft.json` conventions, ArtCraft Launcher
distribution plumbing (`craft-nightly`, `craft-update`), and upstream-specific repository rules.
Diverging cleanly lets BreakItDown:

1. Own its crate graph, desktop/CLI/MCP/web identity, project format, and release pipeline.
2. Replace dual-runtime Node.js + Rust wrappers over time with native, `wasm32`-compatible Rust
   analyzers while using REA as an immediate capability multiplier and differential test oracle.
3. Build capabilities neither upstream provides: a unified cross-layer evidence graph,
   specification-first two-room clean-room synthesis, universal differential behavioral verifiers,
   and graph-guided specialist/local-model orchestration.

### License, Provenance & Trademark Separation

- **Permissive source licenses (preserved permanently):**
  - Craft Anything (`v0.7.0`, `147ae6fe`): `MIT OR Apache-2.0`
  - `storytold/craft-libs` (`32764922248316a8888aa68721cda80c368d505b`): `MIT OR Apache-2.0`
    (root `Cargo.toml` license declaration; GitHub license detector reports `Apache-2.0`)
  - REA (`rea-agents@7.2.0`): `MIT`
  - Full copyright and license notices remain preserved in [../NOTICE.md](../NOTICE.md),
    [../LICENSE-MIT](../LICENSE-MIT), [../LICENSE-APACHE](../LICENSE-APACHE), and
    [../ATTRIBUTION.md](../ATTRIBUTION.md).
- **Trademark separation rule (mandatory in Stage S2):**
  The ArtCraft names, wordmarks, and logos under `docs/brand/` are explicitly **excluded** from the
  `MIT OR Apache-2.0` grant (see `README.md` and `ATTRIBUTION.md`). They must be deleted and
  replaced with original BreakItDown artwork during Stage S2.

### Non-Negotiable Technical Invariants

BreakItDown retains and strengthens the engineering guarantees that make the engine trustworthy:

- **Memory safety:** `unsafe_code = "forbid"` workspace-wide; no module opts into `unsafe`.
- **Layered architecture:** `L0`–`L6` enforced by `cargo xtask layers`; `L0`–`L2` remain
  `wasm32-unknown-unknown` compatible (`cargo xtask wasm`).
- **Headless parity:** Every user-visible capability is a registered `ToolSpec` reachable through
  the desktop UI, CLI, MCP server, and AI orchestration.
- **Process & lock discipline:** External programs run through `platform::process`; locks use
  `platform::sync::Mutex` (verified by `cargo xtask locks`).
- **Evidence integrity & untrusted content:** Content-addressed `Evidence` + first-class `Unknown`
  records; target-derived text carries `Effects::CARRIES_TARGET_CONTENT` and is treated as data,
  never instructions.
- **Honest status reporting:** Unsupported, partial, and unverified paths are labelled explicitly
  across the UI, CLI, MCP responses, and documentation.

## 2. Milestone Dependency Graph

```mermaid
flowchart LR
    Base["Checkpoint Baseline (2170ac39)"] --> S1["S1: Dependency Independence"]
    S1 --> S2["S2: Standalone Identity & Formats"]
    S2 --> S3["S3: Native Rust Analyzer Graduation"]
    S2 --> S4["S4: Unified Evidence Graph"]
    S3 --> S5["S5: Behavioral Blueprints & Two-Room Clean Room"]
    S4 --> S5
    S5 --> S6["S6: Universal Differential Verifiers"]
    S6 --> S7["S7: Specialist & Local-Model Orchestration"]
    S7 --> S8["S8: Polish, Packaging & First-Class Specialist Mode"]
```

## 3. Stage S1 — Supply-Chain & Dependency Independence *(Completed in `v0.8.0`)*

Status: **Completed** — BreakItDown `v0.8.0` has **zero `github.com/storytold` git URLs** in
`Cargo.toml` or `Cargo.lock`. All **27** `MIT OR Apache-2.0` `craft-libs` crates are vendored under
`vendor/craft-libs/crates/` (see [../vendor/craft-libs/PROVENANCE.md](../vendor/craft-libs/PROVENANCE.md)),
and `craft-nightly` / `craft-update` were replaced with standalone BreakItDown implementations.

Currently `Cargo.lock` contains **29** git-sourced crates from
`https://github.com/storytold/craft-libs` pinned at `rev = "32764922248316a8888aa68721cda80c368d505b"`
(**25** declared directly in `Cargo.toml` plus **4** transitive).

### Complete Disposition of All 29 `craft-libs` Crates

| Disposition | Count | Crates | Migration Action |
|---|---|---|---|
| **Remove (Storytold distribution)** | 2 | `craft-nightly`, `craft-update` | Replace `craft-nightly` in `apps/craft-anything` (`Cargo.toml`, `src/main.rs`, `src/build_flavor.rs`) with native `--version` and `--config-dir` flags without ArtCraft Launcher profile coupling. Replace `craft-update` in `crates/ui-egui` (`Cargo.toml`, `src/updates.rs`) with an opt-in, vendor-neutral release checker pointed at BreakItDown releases (disabled by default in offline/packaged builds). |
| **Vendor (direct `Cargo.toml` deps)** | 23 | `craft-android-res`, `craft-dds`, `craft-dex`, `craft-elf`, `craft-evm`, `craft-har`, `craft-image-codecs`, `craft-java-class`, `craft-jsonc`, `craft-jsonrpc`, `craft-macho`, `craft-mcp-server`, `craft-mime`, `craft-pcap`, `craft-pe`, `craft-pkcs7`, `craft-plist`, `craft-sniff`, `craft-sourcemap`, `craft-sqlite`, `craft-tar`, `craft-wasm`, `craft-zip` | Copy unmodified source at commit `32764922248316a8888aa68721cda80c368d505b` into `vendor/craft-libs/crates/<name>`, switch `[workspace.dependencies]` to `path = "vendor/craft-libs/crates/..."`, and record commit/license details in `vendor/craft-libs/PROVENANCE.md` and `NOTICE.md`. |
| **Vendor (transitive `Cargo.lock` deps)** | 4 | `craft-codepage`, `craft-jpeg`, `craft-metadata`, `craft-tiff` | Vendor alongside the direct crates above under `vendor/craft-libs/crates/` (verify no nested git dependencies leak into `Cargo.lock`, such as `storytold/egui` or `storytold/winit`). |

### Additional S1 Cleanup

- Decouple from `craft-upstream` as an active sync constraint (keep tag/SHA notes in `NOTICE.md`).
- Address workspace manifest warnings (`unused_workspace_dependencies` for `proptest`/`rayon`, or
  keep documented as needed) without weakening checks.

**S1 Exit Gate:** Zero `github.com/storytold` references in `Cargo.toml` or `Cargo.lock`;
`cargo xtask layers`, `cargo xtask locks`, `cargo xtask wasm`, `cargo clippy --all-targets -- -D warnings`,
and full workspace tests pass with `--offline` (once crates.io dependencies are cached).

## 4. Stage S2 — Standalone Identity, Charter & Storage Migration *(Completed in `v0.9.0`)*

Status: **Completed** — ArtCraft trademark assets (`docs/brand/` and raven icons) were deleted and
replaced with BreakItDown's original `MIT OR Apache-2.0` isometric prism icon suite; all 16 workspace
crates and 3 apps were renamed to `breakitdown-*` (`dev.breakitdown.app`); `BREAKITDOWN_*` env vars
and `breakitdown` MCP/setup identities were adopted with legacy `CRAFT_ANYTHING_*` /
`craft-anything-cli` fallbacks; and `breakitdown.json` / `*.bid` (`investigation.bid/`) became the
primary storage format with full backward read/save/guard compatibility for `craft.json` / `*.cany`.

### S2.1 Engineering Charter & Self-Contained CI

- Replace Storytold's synced `AGENTS.md` with BreakItDown's own engineering charter (preserving
  `unsafe_code = "forbid"`, clean-room rules, headless parity, test quality, and secret scanning).
- Replace `.github/workflows/*` calls to `storytold/craft-common-actions` with self-contained
  Linux, Windows, and macOS CI and release workflows running `xtask` gates directly.

### S2.2 App, CLI, MCP & Brand Identity

- **Brand assets:** Delete `docs/brand/` ArtCraft trademark files; replace `assets/app-icon/` and
  README imagery with original BreakItDown artwork; update `language/README.*.md` branding.
- **Binaries & identifiers:**
  - `apps/craft-anything` → `apps/breakitdown` (bundle id `dev.breakitdown.app`)
  - `apps/craft-anything-cli` → `apps/breakitdown-cli` (MCP server id `breakitdown`)
  - `apps/craft-anything-web` → `apps/breakitdown-web`
- **Environment variables:** Promote `BREAKITDOWN_*` env vars with a one-release read fallback to
  legacy `CRAFT_ANYTHING_*` variables (emitting a deprecation notice when the legacy name is used).

### S2.3 Internal Crates & Versioned On-Disk Formats

- Rename `craft-anything-*` workspace crates → `breakitdown-*` in a single mechanical move PR/commit
  and update `xtask/src/main.rs` layer tables.
- Promote `breakitdown.json` as the primary workspace manifest and `*.bid` (`investigation.bid/`) as
  the primary project directory while preserving transparent read/open compatibility for legacy
  `craft.json` and `*.cany` projects.
- Regenerate all persisted JSON schemas (`cargo xtask schemas`) and verify `cargo xtask tools --check`,
  `cargo xtask i18n-coverage`, and headless parity.

**S2 Exit Gate:** Clean brand audit (no ArtCraft trademark files remaining), legacy `.cany` /
`craft.json` open tests pass, and all `xtask` + desktop/CLI/MCP/web builds succeed under BreakItDown
naming.

## 5. Stage S3 — Oracle-Driven Native Pure-Rust Analyzer Graduation (`L0`–`L2`, WASM-Safe) *(Completed in `v0.10.0`)*

**Methodology:** Keep the `rea-agents@7.2.0` MCP bridge active as both a Day-1 capability provider
and a **differential conformance oracle**. For each capability family below:

1. Implement a bounded, zero-`unsafe`, `wasm32-unknown-unknown`-compatible Rust analyzer in `L0`–`L2`.
2. Add synthetic + hostile-input corpus tests and compare outputs against `rea-agents@7.2.0` via
   `crates/engine/tests/combined_capability_catalog.rs`.
3. Once parity and bounds pass, register the native Rust `ToolSpec` as canonical built-in and
   reclassify the corresponding REA entry to `Disposition::SuppressedDuplicate`.

| Wave | Native Tool Family | Capabilities Graduated |
|---|---|---|
| **Wave 1** *(Completed in `v0.9.1`)* | Binary hardening, entropy & strip-resilient metadata | `native_hardening_show` (ELF/PE/Mach-O NX, PIE, RELRO, canary, CFG, CET/SHSTK, PAC/BTI, signing, PE TLS/LoadConfig — graduates `inspect_binary_hardening`, `inspect_pe_load_config`), `core_entropy_show` (windowed entropy, packing indicators & PE overlay split — graduates `inspect_byte_entropy`, `inspect_pe_overlay`), `native_unwind_and_debug_show` (`.pdata`, `.eh_frame`, `LC_FUNCTION_STARTS`/`LC_DATA_IN_CODE`, DWARF v2–v5, ELF debuglink/build-id, Go `.gopclntab`, Rust `.dep-v0` — graduates `inspect_pe_unwind_ranges`, `inspect_elf_unwind_ranges`, `inspect_macho_function_starts`, `inspect_dwarf_units`, `inspect_elf_debug_link`). |
| **Wave 2** *(Completed in `v0.9.2`)* | Firmware, boot & embedded containers | `firmware_devicetree_show` (FDT v16/v17+ tree, reservations, `compatible`/reg/aliases/chosen/phandles — graduates `inspect_devicetree`), `firmware_uefi_show` (FV/FFS/section chains, TE, DEPEX, LZMA/LZMAF86/CRC32/zlib, PSP candidates, EDK2 & AMI NVAR NVRAM — graduates `inspect_uefi_firmware`, `inspect_uefi_nvram`), `firmware_uefi_extract` (safe FFS/section payload extraction with manifest — graduates `extract_uefi_firmware`), `firmware_container_show` (U-Boot `uImage`/FIT, Android boot, UF2, Intel HEX, S-Record, ESP-IDF v1/v2 NVS, Linux kernel banner/`IKCONFIG`, ELF `.ko` modules — graduates `inspect_esp_nvs`, `inspect_kernel_build_config`, `inspect_kernel_module`). |
| **Wave 3** *(Completed in `v0.10.0`)* | API contracts, modern runtimes & release security | `api_contract_show` (OpenAPI 3.0–3.2/Swagger 2.0 JSON, AsyncAPI 2.x/3.x, GraphQL SDL + operations bindings, JSON Schema, Protobuf/gRPC wire & `.proto` IDL — graduates `inspect_api_contract`), `runtime_bundle_show` (Erlang BEAM, V8 code cache `.jsc`, Bun/Node SEA/Deno standalone, Hermes `.hbc`, QuickJS, `.pyc`, Lua/LuaJIT/Luau, `.NET` `.resources` — graduates `inspect_v8_code_cache`, `inspect_erlang_beam`), `mobile_apk_signing_show` (APK v1/v2/v3/v3.1/v4 `.idsig`, v3 Proof-of-Rotation lineage, Source Stamp v1/v2 — graduates `inspect_apk_signature`), `security_release_audit` (15 static exposure checks incl. source maps, Electron fuses, debug/PDB, Go/Rust metadata, hardening, AndroidManifest & redacted secret markers — graduates `audit_release_exposure`). |

**S3 Outcome:** Node.js becomes strictly optional (needed only for arbitrary user-configured MCP
servers); BreakItDown ships 380+ native capabilities inside one static Rust binary and in the
browser WASM build.

## 6. Stage S4 — Unified Cross-Layer Evidence Graph (`crates/evidence-graph`, `L2`) *(Completed in `v0.11.0`)*

Status: **Completed (`v0.11.0`)** — Pure-Rust, zero-`unsafe`, `wasm32-unknown-unknown`-compatible
`breakitdown-evidence-graph` (`crates/evidence-graph`) deterministically indexes project and session
`Evidence` and `Unknown` records into persistent, SHA-256 tamper-verifiable graphs under
`*.bid/graph/`, with strict Clean-Room taint isolation (`clean-evidence-graph.json` vs
`evidence-graph.json`), published Draft 2020-12 schema
[`docs/schemas/evidence-graph.schema.json`](schemas/evidence-graph.schema.json), and four engine tools:

- **Typed nodes:** `Artifact`, `Symbol`, `DataSchema`, `Endpoint`, `UiState`, `Capability`, `Unknown`.
- **Evidence-backed edges:** `Calls`, `ReadsSchema`, `ExposesEndpoint`, `RendersState`,
  `TriggersRequest`, `ValidatesInput`, `DependsOn` — every edge carries one or more `EvidenceId`s
  and optional `Location` spans.
- **Engine tools (`ToolSpec`):**
  - `graph_build`: incrementally indexes all project `Evidence` records into deterministic nodes/edges.
  - `graph_query`: structured traversal and neighborhood filtering by node kind, confidence, or target.
  - `graph_trace_flow`: extracts minimal cross-layer slices (e.g., UI control → handler → IPC/HTTP
    endpoint → storage/binary symbol).
  - `graph_coverage_gaps`: identifies dangling references and unverified paths, emitting ranked
    `Unknown` records.

## 7. Stage S5 — Specification-First Clean-Room Synthesis (`crates/spec`, `L2`/`L4`) *(Completed in `v0.12.0`)*

Status: **Completed (`v0.12.0`)** — Pure-Rust, zero-`unsafe`, `wasm32-unknown-unknown`-compatible
`breakitdown-spec` (`crates/spec`, `L2`, with `breakitdown-evidence-graph` promoted to `L1`) compiles
versioned, content-addressed Behavioral Blueprints (`spec.bid.json`) and Clean-Room provenance
manifests (`clean-room-provenance.json`) with published Draft 2020-12 schemas
([`spec-bid.schema.json`](schemas/spec-bid.schema.json),
[`clean-room-provenance.schema.json`](schemas/clean-room-provenance.schema.json)), zero-leak
`ForbiddenLexicon` verification, four engine tools (`spec_compile`, `spec_validate`, `spec_show`,
`spec_provenance_verify`), and runtime Room 1/Room 2 quarantine across `Workspace`, `build_tools`,
`interaction_tools::off_limits`, and `brief.rs`.

Insert a versioned **Behavioral Blueprint (`spec.bid.json`)** IR between **Study** and **Build**:

- Captures state machines, CLI/HTTP/IPC/storage contracts, data shapes, error semantics, and
  observable invariants.
- Every clause cites backing `EvidenceId`s or an explicit `Unknown` assumption.
- **Provable Two-Room Clean-Room Mode:**
  - *Room 1 (Study):* inspects the original target and emits **only** the sanitized Behavioral
    Blueprint plus black-box acceptance specifications (stripping target symbols, verbatim strings,
    and proprietary assets).
  - *Room 2 (Build):* the coding agent operates strictly from `spec.bid.json` and verifier feedback
    with zero visibility into target files, producing an auditable clean-room provenance manifest.

## 8. Stage S6 — Universal Differential Behavioral Verification (`crates/verifier`, `L3`/`L4`) *(Completed in `v0.13.0`)*

Status: **Completed (`v0.13.0`)** — Pure-Rust, zero-`unsafe` `L3` crate `breakitdown-verifier`
(`crates/verifier`) ships all four differential harnesses (`cli_io`, `http_protocol`, `desktop_a11y`,
`format_codec`) plus the blueprint-reconciled `suite` runner, published Draft 2020-12 schemas
([`differential-verification.schema.json`](schemas/differential-verification.schema.json),
[`verifier-suite.schema.json`](schemas/verifier-suite.schema.json)), five `verify_*` engine tools
with Two-Room Clean-Room quarantine and SSRF loopback-only enforcement, and `DifferentialVerifierCheck`
integrated into the `Study → Build → Check → Refine` loop.

Generalize the repeatable website `Study → Build → Check → Refine` loop across four additional
verifier harnesses:

1. **CLI & Native I/O Sandbox Verifier:** argv/stdin/env matrix, exit codes, normalized
   stdout/stderr structural diffs, and bounded filesystem side-effect checks.
2. **HTTP / RPC / Protocol Contract Replay Verifier:** stateful request-sequence replay with
   status/header/JSON-schema diffing against live or captured HAR/PCAP baselines.
3. **Desktop & Interactive App Verifier:** scripted input playback, accessibility-tree structural
   equivalence, and multi-size frame/visual comparisons.
4. **Format & Codec Differential Corpus Verifier:** round-trip fidelity and boundary/hostile input
   equivalence between original and rebuilt implementations.

## 9. Stage S7 — Graph-Guided Specialist & Local-Model Orchestration (`crates/ai`, `L5`) *(Completed in `v0.14.0`)*

Status: **Completed (`v0.14.0`)** — `breakitdown_engine::orchestration_schema` (`L4`) defines the
persisted `OrchestrationReport` contract and published Draft 2020-12 schema
([`specialist-orchestration.schema.json`](schemas/specialist-orchestration.schema.json)).
`crates/ai/src/orchestration/` (`L5`) implements role separation of duties (`Analyst` →
`SpecArchitect` → `Builder` ↔ `DifferentialVerifier`), context-budgeted graph & tool slicing
(`CompactLocal` ≤16 tools / 2 KiB, `StandardLocal` ≤28 tools / 6 KiB, `Extended` ≤96 tools / 16 KiB)
with strict Two-Room Clean-Room isolation, `RoleScopedHost` runtime allowlist enforcement,
`RefinementGovernor` stuck-loop/plateau/cost/token/consent/oracle stopping rules, and three
headless tools (`ai_specialist_slice_preview`, `ai_specialist_budget_evaluate`,
`ai_specialist_pipeline_run`) supporting both local/API (`OpenaiCompatible`, etc.) and `AgentCli`
backends.

## 10. Stage S8 — Standalone Polish, Cross-Platform Packaging & First-Class Specialist Mode *(Completed in `v0.15.0`)*

Status: **Completed (`v0.15.0`)** — Completed the full user-facing standalone transition,
cross-platform installer migration, and first-class Specialist orchestrator wiring:

- **`S8.1` — Version, hygiene, attribution & user-facing rebrand:** Bumped the workspace to
  `0.15.0`, eliminated all workspace Cargo manifest warnings (removed unused `rayon`, `proptest`,
  and `sha1`; added `rust-version.workspace = true` to `apps/breakitdown` and
  `apps/breakitdown-cli`; gated `texture2ddecoder` off `wasm32`; moved `breakitdown-setup` to
  `[dev-dependencies]`), documented patched `vendor/{egui-wgpu,wgpu-hal,winit}` crates in
  `NOTICE.md` / `ATTRIBUTION.md`, switched the default projects folder to `Documents/BreakItDown`
  with automatic legacy `Documents/Craft Anything` discovery
  ([`docs/changes/s8-default-projects-folder.md`](changes/s8-default-projects-folder.md)), and
  rebranded user-facing strings across `crates/ui-egui`, all 16 `core.tsv` locale files plus
  `awaiting.txt`, `crates/engine`, `crates/ai`, `apps/breakitdown-web`, issue templates, and docs
  while preserving persisted compatibility identifiers (`craft.json`, `*.cany`,
  `CRAFT_ANYTHING_AGENT`, etc.).
- **`S8.2` — Cross-platform packaging & release workflow:** Migrated `packaging/` scripts (Windows
  `.wx*` with new GUIDs, Linux AppImage/Flatpak/nfpm, macOS DMG/plist, FreeBSD, web, and nightly
  scripts) to `breakitdown` / `dev.breakitdown.app`, and expanded `.github/workflows/release.yml`
  to build combined Desktop (`breakitdown`) + CLI (`breakitdown-cli`) archives and verify
  `breakitdown-web` for `wasm32-unknown-unknown`.
- **`S8.3` — First-class Specialist mode & genuine screenshots:** Added `OrchestratorMode`
  (`Classic` | `Specialist`) to `BuildSettings`, Settings UI, `rebuild_start`, and
  `breakitdown-cli rebuild --orchestrator`; wired deterministic Room 1 (`graph_build` →
  `spec_compile`) and `run_specialist_pipeline` into `Worker::run` and `pipeline.rs` with
  end-to-end test `rebuild_start_with_specialist_orchestrator_runs_end_to_end`; rendered genuine
  BreakItDown screenshots (`docs/screenshots/breakitdown-{home,workbench}.png`) via
  `crates/ui-egui/tests/readme_screenshots.rs`, embedded them in `README.md`, and extended the
  `xtask` standalone README guard.

## 11. Milestone Acceptance & Verification Matrix

| Stage | Primary Layers / Crates | Key Deliverable | Required Automated Gates |
|---|---|---|---|
| **S1** | Workspace root, `vendor/craft-libs`, `apps/*`, `crates/ui-egui` | Zero `storytold` git deps; `craft-nightly`/`craft-update` replaced; 27 crates vendored | No `github.com/storytold` in `Cargo.toml`/`Cargo.lock`; `xtask layers/locks/wasm`; `clippy -D warnings`; full offline workspace tests |
| **S2** | Repo-wide, `.github/workflows`, `docs/brand`, `assets/app-icon` | Standalone `AGENTS.md`, CI, BreakItDown branding/crate names, `.bid`/`breakitdown.json` with `.cany`/`craft.json` read compat | Brand/trademark audit clean; legacy `.cany` open tests; `xtask schemas/tools/i18n-coverage`; desktop/CLI/MCP/web builds |
| **S3** | `L0`–`L2` (`formats`, `analysis`, `disasm`), `engine` | Waves 1–3 pure-Rust WASM-safe analyzers promoted over REA duplicates | Hostile-input sweeps; differential parity vs `rea-agents@7.2.0`; `xtask wasm`; updated `capability_registry` counts |
| **S4** | `L2` (`crates/evidence-graph`), `engine` | Persistent cross-layer evidence graph & 4 `graph_*` tools | Determinism tests (same evidence → same graph hash); flow-trace & gap-ranking tests; `xtask wasm` |
| **S5** | `L2`/`L4` (`crates/spec`, `engine`) | `spec.bid.json` IR + provable Two-Room Clean-Room isolation | Schema validation; sanitization tests verifying zero target-bytes/symbol leakage to Room 2; provenance manifest checks |
| **S6** | `L3`/`L4` (`crates/verifier`, `engine`) | CLI, HTTP/RPC, desktop/a11y, and format differential verifiers | Deterministic pass/fail fixture suites per target family; honest `partial`/`unverified` grading; bounded timeouts |
| **S7** | `L5` (`crates/ai`) | Role-sliced specialist pipeline for local & CLI agents | Context-budget slicing tests; stuck-loop termination tests; live smoke tests against at least one local & one CLI backend |
| **S8** | Workspace-wide, `packaging/`, `.github/`, `crates/ui-egui`, `crates/ai` | `v0.15.0` standalone rebrand, zero manifest warnings, `Documents/BreakItDown` default + legacy discovery, `packaging/` migration, Desktop+CLI `release.yml`, `OrchestratorMode` (`Classic` \| `Specialist`), genuine README screenshots | `xtask fmt/layers/locks/i18n-coverage/tools/schemas/changes/secrets/wasm`; `clippy -D warnings`; full workspace tests; `readme_screenshots` & `rebuild_start_with_specialist_orchestrator_runs_end_to_end` |
