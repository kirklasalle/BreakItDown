# Getting Started

## Prerequisites

- **Building from source:** Rust toolchain `1.97+` (`stable` recommended).
- **Linux desktop dependencies:** `libxkbcommon-dev libx11-dev libxrandr-dev libxi-dev libgl1-mesa-dev libwayland-dev libgtk-3-dev`.
- **Optional REA MCP provider:** Node.js `^22.23.4 || ^24.22.1 || >=26.12.1` and `npm`. Without REA installed, all **314** built-in Rust tools still work.

## Build & Run

```sh
# Desktop application
cargo run --release -p craft-anything

# CLI tool
cargo build --release -p craft-anything-cli

# Inspect combined capability registry (397 deduplicated tools)
./target/release/craft-anything-cli plugins-capability-registry-show
./target/release/craft-anything-cli plugins-capability-registry-show --family uefi
```

> **Note:** Internal crate/binary names remain `craft-anything-*` until Stage `S2` renames them to
> `breakitdown-*` (release packages already include a `breakitdown-cli` convenience binary).

## Optional: Install the Pinned REA Provider

```sh
./target/release/craft-anything-cli engines-install --engine rea
```

Or configure an existing `rea` executable under **Settings → Engines → REA**.

## Running as an MCP Server

BreakItDown's MCP server refuses to start without explicit read and write roots:

```sh
./target/release/craft-anything-cli mcp \
  --automation-read-root /path/to/targets \
  --automation-write-root /path/to/projects
```

Every registered `ToolSpec` is exposed uniformly across the desktop UI, CLI, MCP server, and AI orchestration.
