<p align="center">
  <img src="assets/app-icon/hicolor/256x256/apps/dev.breakitdown.app.png" width="128" height="128" alt="BreakItDown icon">
</p>

<h1 align="center">BreakItDown</h1>

<p align="center">
  <b>Standalone pure-Rust software reverse-engineering, behavioral specification, clean-room synthesis, and differential verification platform.</b>
</p>

<p align="center">
  <img alt="Workspace safe Rust" src="https://img.shields.io/badge/workspace-unsafe__code%20forbid-b7410e?style=flat-square&logo=rust">
  <img alt="unsafe_code = forbid" src="https://img.shields.io/badge/unsafe__code-forbid-1f6feb?style=flat-square">
  <img alt="License: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-3a3a3a?style=flat-square">
  <img alt="Release: v0.15.0" src="https://img.shields.io/badge/release-v0.15.0-2da44e?style=flat-square">
</p>

<p align="center">
  <a href="#four-surfaces-one-engine">Surfaces</a> ·
  <a href="#architecture--two-room-clean-room-pipeline">Architecture</a> ·
  <a href="#capabilities-s1s8">Capabilities</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#status">Status</a> ·
  <a href="#documentation">Docs</a> ·
  <a href="#foundations-attribution--license">Attribution</a>
</p>

---

BreakItDown is an independent, pure-Rust platform for inspecting software with content-addressed
evidence, compiling sanitized behavioral blueprints, synthesizing original clean-room
implementations, and verifying behavioral parity with repeatable differential harnesses.

Every tool, workflow, and clean-room boundary runs through one layered engine (`L0`–`L6`) with
`unsafe_code = "forbid"` enforced workspace-wide, zero third-party git dependencies, and honest
`verified` / `partial` / `unverified` reporting.

## Four Surfaces, One Engine

| Surface | Binary / Crate | Purpose |
|---|---|---|
| **Desktop workbench** | `breakitdown` (`crates/ui-egui`) | Native `egui` desktop app with Simple and Advanced modes, evidence ledger, and project views |
| **Command-line tool** | `breakitdown-cli` (`apps/breakitdown-cli`) | Every registered `ToolSpec` as a kebab-case subcommand, plus `doctor`, `setup`, and `rebuild` |
| **Confined MCP server** | `breakitdown-cli mcp` (`crates/mcp`) | Stdio JSON-RPC 2.0 server requiring explicit `--automation-read-root` and `--automation-write-root` |
| **Browser viewer (WASM)** | `breakitdown-web` (`apps/breakitdown-web`) | Local `wasm32-unknown-unknown` file and binary inspector; files never leave the browser |

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/screenshots/breakitdown-home.png" alt="BreakItDown Simple Home workbench view" width="100%"><br>
      <sub><b>Simple mode:</b> start a study, clean-room synthesis, or specialist pipeline from one workspace.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="docs/screenshots/breakitdown-workbench.png" alt="BreakItDown Advanced Workbench view" width="100%"><br>
      <sub><b>Advanced workbench:</b> functions, pseudo-C, evidence ledger, and cross-layer inspection.</sub>
    </td>
  </tr>
</table>

## Architecture & Two-Room Clean-Room Pipeline

```mermaid
flowchart LR
    T["Target (Binary / Web / App / Firmware / Capture)"] --> R1["Room 1: Study<br/>338 Built-in + 62 REA MCP Tools"]
    R1 --> EG["Unified Evidence Graph<br/>*.bid/graph/ (eg_ hash)"]
    EG --> SAN["ForbiddenLexicon<br/>Zero-Leak Compiler"]
    SAN --> BP["Sealed spec.bid.json +<br/>clean-room-provenance.json"]
    BP -->|"Two-Room Quarantine"| R2["Room 2: Specialists<br/>Builder <-> DifferentialVerifier"]
    R2 --> OUT["Original app/ +<br/>differential-verification.json +<br/>specialist-orchestration.json"]
```

### Layered Crate Graph (`cargo xtask layers`)

| Layer | Crates | Role |
|---|---|---|
| **L0** | `breakitdown-evidence`, `breakitdown-formats` | Content-addressed `Evidence`/`Unknown` contract and pure-Rust parsers (27 vendored `craft-libs` crates; `wasm32`-safe) |
| **L1** | `breakitdown-disasm`, `breakitdown-evidence-graph`, `breakitdown-js` | Disassembly/pseudo-C, typed cross-layer evidence graph, and JS/source-map analysis (`wasm32`-safe) |
| **L2** | `breakitdown-analysis`, `breakitdown-spec`, `breakitdown-platform` | Static analyzers, `spec.bid.json` compiler & zero-leak verifier, owned process/sync primitives |
| **L3** | `breakitdown-verifier`, `breakitdown-engines` | Universal differential verifiers (CLI/I/O, HTTP/RPC/HAR/PCAP, desktop/a11y, codecs) & external engine adapters |
| **L4** | `breakitdown-engine` | Session, projects, capability registry, clean-room policy, orchestration schema, and `ToolSpec` registry |
| **L5** | `breakitdown-ai`, `breakitdown-mcp`, `breakitdown-setup` | Specialist orchestration, AI backends/agent loop, confined MCP server, and client setup |
| **L6** | `breakitdown-ui-egui` | Pure-Rust `egui` desktop interface with 16 localized `core.tsv` catalogs |

## Capabilities (`S1`–`S8`)

- **Supply-Chain Independence (`S1`, `v0.8.0`):** Zero external `storytold` git dependencies in `Cargo.toml` or `Cargo.lock`. All 27 `MIT OR Apache-2.0` format, codec, and protocol crates are vendored under `vendor/craft-libs/`.
- **Standalone Identity & Storage (`S2`, `v0.9.0`):** Original BreakItDown isometric prism icon suite (`assets/app-icon/`), `dev.breakitdown.app`, `BREAKITDOWN_*` env vars, and `*.bid` / `breakitdown.json` primary workspaces (with transparent backward read/open compatibility for legacy `*.cany` / `craft.json`).
- **Deduplicated 400-Tool Engine Catalog (`S3`, `v0.9.1`–`v0.10.0`):** **338** built-in pure-Rust tools plus **49** unique and **13** distinct `rea-agents@7.2.0` tools audited across **289** REA entries (**227** 1:1 overlaps suppressed). **21** static analyzers were graduated into `wasm32`-safe pure Rust covering binary hardening, entropy/overlay, unwind/DWARF/debuglink, devicetree, UEFI/NVRAM, firmware/boot/kernel containers, API contracts, runtime bundles, APK v1–v4 signing, and release exposure audits.
- **Unified Cross-Layer Evidence Graph (`S4`, `v0.11.0`):** Deterministic `eg_<64 hex>` graph (`graph_build`, `graph_query`, `graph_trace_flow`, `graph_coverage_gaps`) with strict Clean-Room taint partitioning (`clean-evidence-graph.json` vs `evidence-graph.json`).
- **Behavioral Blueprints & Two-Room Clean Room (`S5`, `v0.12.0`):** Versioned `spec.bid.json` IR, SHA-256 content-addressed `clean-room-provenance.json`, `ForbiddenLexicon` zero-leak verifier (`spec_compile`, `spec_validate`, `spec_show`, `spec_provenance_verify`), and runtime Room 2 path/tool quarantine.
- **Universal Differential Behavioral Verifiers (`S6`, `v0.13.0`):** `verify_cli_matrix`, `verify_http_protocol` (loopback-only SSRF guard, stateful Cookie jar, HAR 1.2 / PCAP replay), `verify_desktop_a11y` (cross-platform AX/UIA roles, walkthroughs, multi-size frame diff, blank-frame rejection), `verify_format_codec` (`valid`/`boundary`/`hostile` + round-trip), and `verify_blueprint_suite` reconciled against `spec.bid.json` with honest `verified_pass` / `verified_fail` / `partial` / `unverified` grading.
- **Graph-Guided Specialist & Local-Model Orchestration (`S7`, `v0.14.0`):** Role-separated `Analyst -> SpecArchitect -> Builder <-> DifferentialVerifier` pipeline (`ai_specialist_slice_preview`, `ai_specialist_budget_evaluate`, `ai_specialist_pipeline_run`) with context-budget tiers (`CompactLocal` ≤16 tools / 2 KiB, `StandardLocal` ≤28 tools / 6 KiB, `Extended` ≤96 tools / 16 KiB), separate Room 1 / Room 2 engine sessions, `RoleScopedHost`, and `RefinementGovernor` stuck-loop, plateau, cost, token, consent, and oracle stopping rules. Supports local/API backends (`Ollama`, `llama.cpp`, OpenAI-compatible, Anthropic, OpenAI, Gemini, OpenRouter) and `AgentCli` adapters (`Claude Code`, `Copilot`, `Gemini CLI`, `OpenCode`, etc.).
- **Standalone Polish, Cross-Platform Packaging & First-Class Specialist Mode (`S8`, `v0.15.0`):** Full user-facing BreakItDown identity across desktop UI, 16 localized `core.tsv` catalogs, CLI, web viewer, and cross-platform installers (`dev.breakitdown.app`, `Documents/BreakItDown` with automatic legacy `Documents/Craft Anything` project discovery); zero workspace Cargo manifest warnings; first-class `OrchestratorMode` (`Classic` | `Specialist`) across Settings UI, `rebuild_start`, and `breakitdown-cli rebuild --orchestrator`; and combined Desktop + CLI release archives.

## Quick Start

### Prerequisites

- **Rust `1.97+`** (tested with `stable` on Windows x64).
- **Linux desktop dependencies (for `breakitdown` GUI):**
  `build-essential libxkbcommon-dev libxkbcommon-x11-0 libwayland-dev libx11-dev libxrandr-dev libxi-dev libgl1-mesa-dev libgtk-3-dev`
- **Optional external REA provider:** Node.js `^22.23.4 || ^24.22.1 || >=26.12.1` and `npm` to install/run `rea-agents@7.2.0` (`breakitdown-cli engines-install --engine rea`). Without REA installed, all **338** built-in Rust tools continue to work.

### Build & Run

```sh
git clone https://github.com/kirklasalle/BreakItDown.git && cd BreakItDown

# Desktop workbench
cargo run --release -p breakitdown

# Command-line tool
cargo build --release -p breakitdown-cli

# List all registered tools
./target/release/breakitdown-cli commands

# Inspect the deduplicated 400-tool engine capability registry
./target/release/breakitdown-cli plugins-capability-registry-show

# Preview a compact local-model specialist tool slice (Stage S7)
./target/release/breakitdown-cli ai-specialist-slice-preview --role builder --context-budget-tokens 12000

# Run the confined MCP server (explicit read/write roots are mandatory)
./target/release/breakitdown-cli mcp \
  --automation-read-root /path/to/targets \
  --automation-write-root /path/to/projects
```

### Workspace Layout

Each BreakItDown project directory keeps versioned, schema-validated records:

- `breakitdown.json` — workspace manifest (reads legacy `craft.json` transparently)
- `investigation.bid/` — evidence store, unknowns, and `graph/` (`clean-evidence-graph.json` / `evidence-graph.json`)
- `spec.bid.json` & `clean-room-provenance.json` — sealed Room 1 -> Room 2 behavioral blueprint and provenance manifest
- `verifier-suite.json` — differential verifier harness configuration
- `app/` — generated clean-room project (Room 2 workspace)
- `checks/round-N/differential-verification.json` — per-round differential verification report
- `checks/specialist-orchestration.json` — content-addressed (`so_<64 hex>`) specialist orchestration report

## Status

> [!NOTE]
> **Status (`v0.15.0`):** All eight standalone roadmap milestones (**Stages `S1`–`S8`**) are
> complete (`v0.8.0`–`v0.15.0`):
>
> - **Verified offline in pure Rust:** 338 built-in tools (incl. 21 graduated `wasm32`-safe static
>   analyzers), 289-entry audited REA capability registry, unified cross-layer evidence graph,
>   Two-Room Clean-Room `spec.bid.json` & provenance verifier, all 4 differential verifier harnesses
>   plus blueprint-reconciled `suite`, and graph-guided specialist orchestration with loopback
>   OpenAI-compatible SSE and fake `claude-code` NDJSON CLI smoke tests.
> - **Depends on optional host tools/engines:** Live browser capture requires Chromium/Edge; Deep
>   external decompiler/device workflows require Ghidra, JADX, Apktool, JEB, Frida, ADB, or
>   `rea-agents@7.2.0`; live cloud/local AI builds require a configured API key, local LLM server,
>   or signed-in coding agent CLI.
> - **Current release artifact:** Prebuilt `breakitdown` desktop + `breakitdown-cli` Windows x64 archive published on the
>   repository's Releases page. See [docs/standalone-roadmap.md](docs/standalone-roadmap.md) and
>   [docs/breakitdown-architecture.md](docs/breakitdown-architecture.md) for the complete support
>   matrix and honest per-target verification tiers.

**Responsible use.** Use BreakItDown only on software you own or are authorized to examine. It is
built for learning, software preservation, and authorized interoperability — never to bypass DRM,
authentication, anti-cheat, or license controls, and never to copy protected code, assets, text, or
trademarks. Clean room is an engine policy boundary (refusing internals tools and quarantining Room 2
paths), not an OS sandbox. Installing dependencies or running a coding agent executes commands under
your OS account; BreakItDown gates host-mutating and `EXECUTES_FOREIGN_CODE` actions behind explicit
consent and confines `breakitdown-cli mcp` to declared read/write roots.

## Documentation

- [AGENTS.md](AGENTS.md) — Engineering charter, security boundaries, and verification rules
- [docs/standalone-roadmap.md](docs/standalone-roadmap.md) — Full `S1`–`S8` milestone record
- [docs/breakitdown-architecture.md](docs/breakitdown-architecture.md) — Architecture, REA capability registry, threat model, and support matrix
- [docs/tools.md](docs/tools.md) — Generated engine tool catalog (`cargo xtask tools`)
- [docs/file-formats.md](docs/file-formats.md) — Versioned file formats and migration rules
- [docs/schemas/](docs/schemas/) — 12 generated Draft 2020-12 JSON Schemas (`cargo xtask schemas`)
- [docs/wiki/Home.md](docs/wiki/Home.md) — Wiki source pages

## Foundations, Attribution & License

BreakItDown is dual-licensed under **[MIT](LICENSE-MIT)** or **[Apache-2.0](LICENSE-APACHE)**, at
your option.

BreakItDown is an independent standalone project that gratefully credits the open-source
foundations it builds upon:

- **[Craft Anything](https://github.com/storytold/craft-anything)** (`v0.7.0`, commit `147ae6fe`, `MIT OR Apache-2.0`, Copyright © 2026 ArtCraft Team and the Craft Anything contributors) — foundational Rust engine architecture, desktop/CLI/MCP workflow, and the 27 vendored format/codec/protocol crates from [`craft-libs`](https://github.com/storytold/craft-libs) (`32764922248316a8888aa68721cda80c368d505b`, `MIT OR Apache-2.0`; see [vendor/craft-libs/PROVENANCE.md](vendor/craft-libs/PROVENANCE.md)). Upstream ArtCraft trademarks and brand imagery (`docs/brand/`, upstream screenshots, and raven icons) were removed in favor of original BreakItDown assets.
- **[REA (`rea-agents`)](https://github.com/morluto/rea)** (`7.2.0`, `MIT`) — integrated strictly across its local stdio MCP protocol boundary (`rea --mcp`) and audited in BreakItDown's capability registry without copying REA implementation source code.

Complete notices, upstream copyright statements, and third-party asset attributions remain
preserved in [NOTICE.md](NOTICE.md), [NOTICE](NOTICE), [ATTRIBUTION.md](ATTRIBUTION.md), and
[CONTRIBUTORS.md](CONTRIBUTORS.md).
