# Architecture & Layers

BreakItDown enforces a strict layered workspace (`L0`–`L6`) checked automatically by
`cargo xtask layers`:

```mermaid
flowchart TB
    L7["Apps: desktop (egui), CLI/MCP, web (WASM)"] --> L6["L6: ui-egui"]
    L6 --> L5["L5: ai, mcp, setup"]
    L5 --> L4["L4: engine (Registry, ToolSpec, Evidence, Plugins, Orchestration Schema)"]
    L4 --> L3["L3: engines (Ghidra, JADX, REA MCP, CDP, Rizin...), verifier"]
    L3 --> L2["L2: analysis, spec, platform (process, sync)"]
    L2 --> L1["L1: disasm, evidence-graph, js (oxc)"]
    L1 --> L0["L0: evidence, formats (27 vendored craft-libs crates)"]
```

## Key Invariants

- **Memory safety:** `unsafe_code = "forbid"` workspace-wide; no module allows `unsafe`.
- **WASM-safe static core:** `L0`–`L2` (`evidence`, `formats`, `disasm`, `js`, `analysis`, `evidence-graph`, `spec`) build for
  `wasm32-unknown-unknown` (`cargo xtask wasm`).
- **Self-contained dependencies (Stage S1):** Zero external `storytold` git dependencies. All 27
  `MIT OR Apache-2.0` format, codec, and protocol crates live under `vendor/craft-libs/crates/`.
- **Process & lock discipline:** All external executables run through
  `breakitdown_platform::process`, and locks use `breakitdown_platform::sync::Mutex`.
- **Content-addressed Evidence:** Every tool returns structured `Evidence` (subject SHA-256,
  confidence, authority, coverage, limitations, locations) plus explicit `Unknown` records when
  something cannot be proved.
- **Headless parity:** Every user-visible action dispatches through `ToolSpec` so UI, CLI, MCP, and
  AI agents share one contract. Stage S7 (`breakitdown-ai::orchestration`) replaces monolithic
  prompts with graph-guided, role-sliced specialist pipelines (`Analyst → SpecArchitect → Builder ↔ DifferentialVerifier`).
