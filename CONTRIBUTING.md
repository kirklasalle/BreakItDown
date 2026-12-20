# Contributing

Thank you for contributing to BreakItDown. Every change follows the engineering charter and
security boundaries in [AGENTS.md](AGENTS.md).

## Guidelines

- **Scope & architecture:** Follow the layered crate architecture (`L0`–`L6`, enforced by
  `cargo xtask layers`). Keep `L0`–`L2` crates `wasm32-unknown-unknown` compatible
  (`cargo xtask wasm`) and `unsafe_code = "forbid"` workspace-wide.
- **Process & lock discipline:** Run external programs only through `breakitdown_platform::process`
  and use `breakitdown_platform::sync::Mutex` (enforced by `cargo xtask locks`).
- **Headless parity & evidence integrity:** New user-visible capabilities belong behind a
  registered `ToolSpec` reachable via UI, CLI, MCP, and AI orchestration. Return content-addressed
  `Evidence` + `Unknown` records and tag target-derived output with
  `Effects::CARRIES_TARGET_CONTENT`.
- **Clean room & licensing:** Do not copy proprietary code, assets, trademarks, or wording, and do
  not read GPL/LGPL/AGPL source. Keep upstream notices intact in [NOTICE.md](NOTICE.md),
  [NOTICE](NOTICE), [ATTRIBUTION.md](ATTRIBUTION.md), and `vendor/craft-libs/PROVENANCE.md`.
- **Where things go:** See [docs/extending.md](docs/extending.md) and
  [docs/standalone-roadmap.md](docs/standalone-roadmap.md).

## Before Submitting Changes

```sh
cargo xtask fmt --check
cargo xtask layers
cargo xtask locks
cargo xtask status
cargo xtask i18n-coverage
cargo xtask tools --check
cargo xtask schemas --check
cargo xtask secrets
cargo xtask wasm
cargo clippy -p <crates> --all-targets -- -D warnings
cargo test -p <crates>
```

Enable the secret-scan hook once per clone: `git config core.hooksPath .githooks`.

Code is dual-licensed under **MIT** or **Apache-2.0** ([LICENSE-MIT](LICENSE-MIT),
[LICENSE-APACHE](LICENSE-APACHE)); by contributing you agree your work is licensed the same way.
