# Security Policy

BreakItDown reads untrusted binaries, archives, websites, and captures and invokes optional external
engines (such as REA over MCP), so security reports are taken seriously.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's **Security** tab:
https://github.com/kirklasalle/BreakItDown/security/advisories/new

Do **not** open a public issue for security bugs. Include what is affected, minimal reproduction
steps, and the security impact.

## What counts as a security vulnerability

- A crash, hang, or unbounded memory allocation on any input file, archive, capture, or website.
- Target code executing without explicit user consent, or a tool exceeding its declared effects.
- A path allowing a coding agent or MCP client to read/write outside its authorized root without approval.
- Secrets, tokens, or local user home paths leaking into logs, tool outputs, evidence, or the repository.
- A plugin escaping its sandbox (WASM plugins import nothing; MCP plugins require explicit consent).
- Untrusted target content bypassing `Effects::CARRIES_TARGET_CONTENT` provenance tagging.

## Supported versions

Security fixes apply to the latest BreakItDown release (`0.14.x`).
