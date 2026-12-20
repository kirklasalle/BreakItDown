# Vendored `craft-libs` Provenance

This directory contains 27 pure-Rust parser, codec, and protocol crates internalized by BreakItDown
to eliminate external git dependencies (Stage S1 of `docs/standalone-roadmap.md`).

- **Upstream repository:** https://github.com/storytold/craft-libs
- **Pinned commit:** `32764922248316a8888aa68721cda80c368d505b`
- **License:** `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`, and `NOTICE` preserved in this directory)

## Vendored Crates (27)

- `android-res` (`craft-android-res`)
- `codepage` (`craft-codepage`)
- `dds` (`craft-dds`)
- `dex` (`craft-dex`)
- `elf` (`craft-elf`)
- `evm` (`craft-evm`)
- `har` (`craft-har`)
- `image-codecs` (`craft-image-codecs`)
- `java-class` (`craft-java-class`)
- `jpeg` (`craft-jpeg`)
- `jsonc` (`craft-jsonc`)
- `jsonrpc` (`craft-jsonrpc`)
- `macho` (`craft-macho`)
- `mcp-server` (`craft-mcp-server`)
- `metadata` (`craft-metadata`)
- `mime` (`craft-mime`)
- `pcap` (`craft-pcap`)
- `pe` (`craft-pe`)
- `pkcs7` (`craft-pkcs7`)
- `plist` (`craft-plist`)
- `sniff` (`craft-sniff`)
- `sourcemap` (`craft-sourcemap`)
- `sqlite` (`craft-sqlite`)
- `tar` (`craft-tar`)
- `tiff` (`craft-tiff`)
- `wasm` (`craft-wasm`)
- `zip` (`craft-zip`)

## Manifest Normalization Notes

No Rust source code inside `src/` was modified. Only `Cargo.toml` manifests and directory layout
were normalized so each crate compiles standalone without the upstream workspace root:

1. Workspace-inherited `[package]`, `[lints]`, and `[dependencies]` fields were expanded to explicit
   values (`edition = "2024"`, `license = "MIT OR Apache-2.0"`, `[lints.rust] unsafe_code = "forbid"`).
2. `[dev-dependencies]`, `tests/`, `benches/`, and `fuzz/` were omitted to keep the vendored footprint
   lean and self-contained.
3. In `crates/image-codecs/Cargo.toml`, unused optional internal features (`cms`, `heif`, `jxl`,
   `avif-decode`) were converted to no-op feature stubs (`[]`) so no unused path dependencies are pulled in.
4. `craft-nightly` and `craft-update` were **not** vendored; they were replaced directly in BreakItDown.
