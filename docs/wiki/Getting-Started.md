# Getting Started

## Prerequisites

- **Building from source:** Rust toolchain `1.97+` (`stable` recommended).
- **Linux desktop dependencies:** `libxkbcommon-dev libx11-dev libxrandr-dev libxi-dev libgl1-mesa-dev libwayland-dev libgtk-3-dev`.
- **Optional REA MCP provider:** Node.js `^22.23.4 || ^24.22.1 || >=26.12.1` and `npm`. Without REA installed, all **338** built-in Rust tools still work.

## Build & Run

```sh
# Desktop application
cargo run --release -p breakitdown

# CLI tool
cargo build --release -p breakitdown-cli

# Inspect combined capability registry (400 deduplicated engine tools)
./target/release/breakitdown-cli plugins-capability-registry-show
./target/release/breakitdown-cli plugins-capability-registry-show --family uefi

# Preview a compact local-model specialist tool slice (Stage S7)
./target/release/breakitdown-cli ai-specialist-slice-preview --role builder --context-budget-tokens 12000
```

## Optional: Install the Pinned REA Provider

```sh
./target/release/breakitdown-cli engines-install --engine rea
```

Or configure an existing `rea` executable under **Settings → Engines → REA**.

## Running as an MCP Server

BreakItDown's MCP server refuses to start without explicit read and write roots:

```sh
./target/release/breakitdown-cli mcp \
  --automation-read-root /path/to/targets \
  --automation-write-root /path/to/projects
```

Every registered `ToolSpec` is exposed uniformly across the desktop UI, CLI, MCP server, and AI orchestration.
