# Capability Registry & REA Provider

BreakItDown integrates **REA** (`rea-agents@7.2.0`, `MIT`) over its local stdio MCP interface
(`rea --mcp`) without copying or reimplementing REA source code.

## Deduplication Summary

All **289** REA tools (`288` live full-profile + `1` hot-cold `discover_tools` meta-tool) are audited
in `crates/engine/src/capability_registry.rs` with live-captured schemas in
`crates/engine/src/rea_catalog_seed.json`:

| Disposition | Count | Behavior |
|---|---|---|
| **Built-in Rust (`ToolSpec`)** | **338** | Canonical native provider (runs even without Node.js/REA) |
| **`exposed_unique` (REA)** | **49** | No built-in equivalent; exposed in `rea` toolset with status badge |
| **`retained_distinct` (REA)** | **13** | Distinct format or session mechanics; labelled `[Distinct from <built-in>: …]` |
| **`suppressed_duplicate` (REA)** | **227** | 1:1 overlap with a built-in tool; suppressed by default |
| **Total default engine catalog** | **400** | Single deduplicated UI/CLI/MCP registry (plus **3** Stage S7 `ai_specialist_*` orchestration tools) |

## Protocol, Evidence & Error Bridging

- **Lazy startup:** Tools are registered from the audited seed without spawning Node.js until a REA
  tool is actually invoked.
- **Structured `Evidence`:** `plugins::bridge_mcp_result` unwraps `structuredContent` and maps
  `subject`, `confidence`, `coverage`, `limitations`, and `locations` into BreakItDown's
  content-addressed `Evidence` format.
- **Typed error preservation:** `mcp_client::parse_remote_tool_error` preserves error codes
  (`cancelled`, `provider_timeout`, `invalid_request`, `provider_missing`, `not_found`,
  `permission_denied`, `unsupported`), remediation hints, and partial observations.
- **Honest status tiers:** Every exposed REA tool carries its verification tier (`verified`,
  `partial`, or `unverified`) and host requirements directly in its summary.

To inspect or filter the registry:

```sh
breakitdown-cli plugins-capability-registry-show
breakitdown-cli plugins-capability-registry-show --disposition retained_distinct
```

To expose suppressed overlaps strictly for comparison testing, set `plugins.rea_expose_overlaps = true`
in `config.toml`.
