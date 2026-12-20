# Third-Party Notices and Upstream Provenance

BreakItDown maintains an attributable fork of Craft Anything and integrates REA as an external
analysis provider across its supported CLI/MCP protocol boundary. No REA source code is copied
into this repository, and no proprietary target code, assets, or wording are included.

## Craft Anything (Product & Engine Foundation)

- **Repository:** https://github.com/storytold/craft-anything
- **Pinned baseline:** tag `v0.7.0` (commit `147ae6fe`)
- **Upstream remote:** `craft-upstream`
- **License:** `MIT OR Apache-2.0` (see [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE))
- **Relationship:** Maintained fork preserving commit history, workspace crate layout, internal
  `craft-anything-*` identifiers, versioned `.cany` / `craft.json` schemas, and license notices.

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
