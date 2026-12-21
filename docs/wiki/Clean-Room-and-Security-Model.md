# Clean Room & Security Model

## Core Boundaries

1. **Clean room is a policy rule, not an OS sandbox:** With Deep mode off (default), Clean room
   refuses all REA tools and all built-in tools that read target internals, and blocks coding-agent
   actions that reach a local original's folder or fetch a target website. It does **not** isolate
   the host OS from external coding agents or installed package scripts.
2. **Untrusted target content tagging & graph isolation:** Target-derived outputs set `Effects::CARRIES_TARGET_CONTENT`
   and `Evidence::carries_target_content = true`, instructing agents and UI consumers to treat target
   strings and metadata as untrusted data rather than instructions. The Stage S4 evidence graph
   strictly partitions `<project>.bid/graph/clean-evidence-graph.json` from
   `evidence-graph.json` so Clean room never reads Deep-mode or target-content records. Stage S5
   adds **Two-Room Clean-Room isolation**: when `spec.bid.json` is sealed for Room 2, builders are
   quarantined to `spec.bid.json`, `app/`, and `checks/` (blocking Room 1 folders, target paths, and
   blueprint edits) with content-addressed SHA-256 tamper-evident provenance recorded in `clean-room-provenance.json`. Stage S6
   extends this quarantine to all differential verifiers (`verify_*` and `DifferentialVerifierCheck`),
   refusing Room 1 baselines in Clean Room and enforcing loopback-only HTTP replay against SSRF. Stage S7
   enforces Two-Room isolation inside the specialist orchestrator: Room 1 (`Analyst`, `SpecArchitect`) and
   Room 2 (`Builder`, `DifferentialVerifier`) execute in separate engine sessions, Room 2 never receives the
   Room 1 evidence graph or internals tools when `spec.bid.json` is sealed, and `RoleScopedHost` rejects
   out-of-slice tool calls with `ErrorCode::NoPermission`.
3. **External tool approvals (`other_tools`):** Every REA tool requires consent (`consent = true`).
   - API-backed rebuilds route `ConsentNeeded` events through `Worker::approve_tool` and Inbox
     permission cards with real `ToolStarted` arguments (never `null`).
   - Manual mode defaults to **Ask**; Auto mode defaults to **Refuse** unless explicitly allowed.
   - Copilot ACP Deep builds allowlist runtime MCP plugin tools only when `deep && builder && !question`.
4. **MCP root confinement:** `<app>-cli mcp` refuses to start without `--automation-read-root` and
   `--automation-write-root` and denies file access outside them.
5. **Restricted mode (`--restricted`):** Hides host-mutating tools and gates capture tools for
   shared-host deployments.
6. **Secret scanning:** `cargo xtask secrets` blocks API keys, private keys, and local home paths
   from entering commits.

## Responsible Use

BreakItDown is built for learning, software preservation, and authorized interoperability on
software you own or are permitted to examine. Do not use it to bypass DRM, authentication,
anti-cheat, or license controls, or to copy protected code, assets, or trademarks.

See `SECURITY.md` to report vulnerabilities privately via GitHub Security Advisories.
