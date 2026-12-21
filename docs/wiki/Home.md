# BreakItDown Wiki

Welcome to the **BreakItDown** documentation wiki (`v0.15.0`).

BreakItDown is a standalone, pure-Rust software reverse-engineering, behavioral specification, and
clean-room synthesis platform (`MIT OR Apache-2.0`). It ships a desktop app (`egui`), CLI, MCP
server, and Web/WASM browser viewer powered by one layered engine (`L0`–`L6`).

## At a Glance (`v0.15.0`)

| Metric | Value |
|---|---|
| Built-in pure-Rust tools | **338** (S3 graduated 21 static REA analyzers; S4 `graph_*`; S5 `spec_*`; S6 `verify_*`) |
| Audited REA `7.2.0` MCP tools | **289** (`49` unique + `13` distinct exposed; `227` 1:1 overlaps suppressed) |
| Combined deduplicated engine catalog | **400** engine tools + **3** Stage S7 `ai_specialist_*` orchestration tools |
| External Storytold git dependencies | **0** (Stage S1 completed; 27 crates vendored in `vendor/craft-libs/`) |
| License | `MIT OR Apache-2.0` (REA external provider: `MIT`) |

## Navigation

- [[Getting-Started]] — Build from source, optional REA setup, CLI/MCP/Desktop usage.
- [[Architecture-and-Layers]] — `L0`–`L6` crate layering, `Evidence` model, and vendored libraries.
- [[Capability-Registry-and-REA-Provider]] — Deduplication policy, schemas, and protocol bridging.
- [[Clean-Room-and-Security-Model]] — Clean room vs Deep mode, `other_tools` consent, and sandboxing.
- [[Standalone-Roadmap-S1-S7]] — Completed `S1`–`S8` roadmap (`v0.8.0`–`v0.15.0`).

## Upstream Attribution

BreakItDown builds on the foundations of **Craft Anything** (`v0.7.0`, `MIT OR Apache-2.0`),
vendored **craft-libs** (`32764922248316a8888aa68721cda80c368d505b`, `MIT OR Apache-2.0`), and
integrates **REA** (`rea-agents@7.2.0`, `MIT`) strictly across its MCP stdio protocol boundary.
See `NOTICE.md` and `vendor/craft-libs/PROVENANCE.md` in the repository.
