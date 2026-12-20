# Standalone Roadmap (`S1`–`S7`)

Full technical details live in
[`docs/standalone-roadmap.md`](https://github.com/kirklasalle/BreakItDown/blob/main/docs/standalone-roadmap.md).

## Milestone Status

| Stage | Goal | Status |
|---|---|---|
| **S1 — Supply-Chain Independence** | Vendor 27 `MIT OR Apache-2.0` `craft-libs` crates; remove `craft-nightly` & `craft-update`; zero external `storytold` git deps | **Completed (`v0.8.0`)** |
| **S2 — Standalone Identity & Formats** | Standalone `AGENTS.md`/CI; ArtCraft trademarks removed & replaced with original geometric icon suite; crates/apps renamed to `breakitdown*` (`dev.breakitdown.app`); `*.bid` & `breakitdown.json` primary with legacy `*.cany`/`craft.json` read compat | **Completed (`v0.9.0`)** |
| **S3 — Native Rust Analyzer Graduation** | Graduate Waves 1–3 to WASM-safe Rust using `rea-agents@7.2.0` as differential oracle (Wave 1 completed in `v0.9.1`: 9 REA tools graduated; Wave 2 completed in `v0.9.2`: `firmware_devicetree_show`, `firmware_uefi_show`, `firmware_uefi_extract`, `firmware_container_show` graduating 7 REA tools) | **In Progress (Waves 1–2 done)** |
| **S4 — Unified Evidence Graph (`L2`)** | Persistent `*.bid/graph/` with typed nodes/edges and `EvidenceId` provenance; `graph_build`, `graph_query`, `graph_trace_flow`, `graph_coverage_gaps` | **Planned** |
| **S5 — Behavioral Blueprints (`L2`/`L4`)** | Versioned `spec.bid.json` IR + provable Two-Room Clean-Room isolation (Room 2 sees only sanitized spec & verifier feedback) | **Planned** |
| **S6 — Universal Differential Verifiers (`L3`/`L4`)** | Repeatable CLI/native I/O, HTTP/RPC/HAR/PCAP replay, desktop/a11y, and format/codec differential verifiers | **Planned** |
| **S7 — Specialist & Local-Model Orchestration (`L5`)** | Graph-sliced `Analyst → Spec Architect → Builder → Differential Verifier` pipeline supporting local models without full-catalog context overflow | **Planned** |
