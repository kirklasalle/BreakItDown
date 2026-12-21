# Standalone Roadmap (`S1`–`S8`)

Full technical details live in
[`docs/standalone-roadmap.md`](https://github.com/kirklasalle/BreakItDown/blob/main/docs/standalone-roadmap.md).

## Milestone Status

| Stage | Goal | Status |
|---|---|---|
| **S1 — Supply-Chain Independence** | Vendor 27 `MIT OR Apache-2.0` `craft-libs` crates; remove `craft-nightly` & `craft-update`; zero external `storytold` git deps | **Completed (`v0.8.0`)** |
| **S2 — Standalone Identity & Formats** | Standalone `AGENTS.md`/CI; ArtCraft trademarks removed & replaced with original geometric icon suite; crates/apps renamed to `breakitdown*` (`dev.breakitdown.app`); `*.bid` & `breakitdown.json` primary with legacy `*.cany`/`craft.json` read compat | **Completed (`v0.9.0`)** |
| **S3 — Native Rust Analyzer Graduation** | Graduated Waves 1–3 to WASM-safe pure Rust using `rea-agents@7.2.0` as differential oracle (`21` REA tools graduated across `11` new built-in tools in `v0.9.1`–`v0.10.0`) | **Completed (`v0.10.0`)** |
| **S4 — Unified Evidence Graph (`L1`)** | Persistent `*.bid/graph/` with typed nodes/edges, Clean-Room taint partition, Draft 2020-12 schema & `EvidenceId` provenance; `graph_build`, `graph_query`, `graph_trace_flow`, `graph_coverage_gaps` | **Completed (`v0.11.0`)** |
| **S5 — Behavioral Blueprints (`L2`/`L4`)** | Versioned `spec.bid.json` IR, `ForbiddenLexicon` zero-leak sanitizer, `clean-room-provenance.json`, `spec_*` tools & provable Two-Room Clean-Room quarantine | **Completed (`v0.12.0`)** |
| **S6 — Universal Differential Verifiers (`L3`/`L4`)** | Repeatable CLI/native I/O, HTTP/RPC/HAR/PCAP replay, desktop/a11y, and format/codec differential verifiers (`verify_*` + `DifferentialVerifierCheck`) | **Completed (`v0.13.0`)** |
| **S7 — Specialist & Local-Model Orchestration (`L5`)** | Graph-sliced `Analyst → SpecArchitect → Builder ↔ DifferentialVerifier` pipeline with `RoleScopedHost`, `RefinementGovernor` stop rules, Two-Room engine isolation, and `ai_specialist_*` tools supporting local/API and CLI backends | **Completed (`v0.14.0`)** |
| **S8 — Standalone Polish, Packaging & Specialist Mode (`L0`–`L6`)** | `0.15.0` bump, zero manifest warnings, `Documents/BreakItDown` default with legacy discovery, full user-facing rebrand across UI + 16 locales, `packaging/` migration & Desktop+CLI+WASM `release.yml`, `OrchestratorMode` (`Classic` \| `Specialist`) across UI/CLI/rebuild, and genuine BreakItDown screenshots | **Completed (`v0.15.0`)** |
