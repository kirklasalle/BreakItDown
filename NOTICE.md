# Third-Party Notices and Upstream Provenance

BreakItDown is a standalone clean-room analysis and synthesis platform built from the Craft Anything
(`v0.7.0`, `MIT OR Apache-2.0`) and `craft-libs` (`32764922248316a8888aa68721cda80c368d505b`,
`MIT OR Apache-2.0`) foundations, and integrates REA (`rea-agents@7.2.0`, `MIT`) as an external
analysis provider across its supported CLI/MCP protocol boundary. No REA source code is copied
into this repository, and no proprietary target code, assets, or wording are included.

## Craft Anything (Foundation Baseline)

- **Repository:** https://github.com/storytold/craft-anything
- **Pinned baseline:** tag `v0.7.0` (commit `147ae6fe`)
- **License:** `MIT OR Apache-2.0` (see [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE))
- **Relationship:** Standalone derivative work preserving upstream copyright/license notices and
  legacy `.cany` / `craft.json` compatibility.

## Vendored `craft-libs` (27 Format, Codec & Protocol Crates)

- **Repository:** https://github.com/storytold/craft-libs
- **Pinned revision:** `32764922248316a8888aa68721cda80c368d505b`
- **License:** `MIT OR Apache-2.0` (see [vendor/craft-libs/PROVENANCE.md](vendor/craft-libs/PROVENANCE.md),
  `vendor/craft-libs/LICENSE-MIT`, `vendor/craft-libs/LICENSE-APACHE`, and `vendor/craft-libs/NOTICE`)
- **Relationship:** Internalized under `vendor/craft-libs/crates/` in Stage S1 so BreakItDown builds
  with zero external git dependencies. `craft-nightly` and `craft-update` were removed and replaced.

## REA (`rea-agents`, External CLI/MCP Analysis Provider)

- **Repository:** https://github.com/morluto/rea
- **Package:** `rea-agents@7.2.0` (npm tarball integrity: `sha512-cI5q3PhNHIhvpKtY3tqkIDcdfo79S2gcM3xtzzkkz1YYqEyfk7uvu20niLCqvMqyS4Eel03cEfxzg3xj8Ku4pg==`)
- **License:** `MIT` (third-party tools invoked by REA keep their own licenses and terms)
- **Relationship:** Invoked as an external local process over MCP stdio (`rea --mcp`) or managed
  engine install (`<engine_store>/rea`). BreakItDown embeds only the audited MCP tool catalog
  metadata (`crates/engine/src/rea_catalog_seed.json`) and disposition mapping
  (`crates/engine/src/capability_registry.rs`); it does not copy or reimplement REA's analysis
  implementations.

## Responsible Use & Third-Party Dependencies

- BreakItDown supports learning, software preservation, and authorized interoperability for software
  the user owns or is authorized to examine. It must not be used to bypass DRM, authentication,
  anti-cheat, or license restrictions, or to copy protected code, text, branding, or assets.
- Rust crate dependencies keep their own licenses as recorded in `Cargo.lock` and checked by
  `cargo xtask licenses` / `deny.toml`.
- Optional external engines (Ghidra, JADX, Apktool, Vineflower, Rizin, adb, Frida, GDB, tshark,
  rtl_433, Hopper, IDA, Kuna, etc.) remain governed by their respective publishers' licenses.

## Patched Upstream Graphics & Windowing Crates (`vendor/`)

- `vendor/egui-wgpu` (`0.36.2`, `MIT OR Apache-2.0`) — software WARP texture filtering patch
  (`vendor/egui-wgpu/LICENSE-MIT`, `vendor/egui-wgpu/LICENSE-APACHE`).
- `vendor/wgpu-hal` (`30.0.1`, `MIT OR Apache-2.0`) — macOS Metal shader-language probe patch
  (`vendor/wgpu-hal/LICENSE.MIT`, `vendor/wgpu-hal/LICENSE.APACHE`).
- `vendor/winit` (`0.30.13`, `Apache-2.0`) — Windows 11 mixed-DPI scale change patch
  (`vendor/winit/LICENSE`).
