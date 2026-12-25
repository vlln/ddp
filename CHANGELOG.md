# Changelog

All notable changes to DDP are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Repository governance suite: `CONTRIBUTING.md`, `AGENTS.md`, `SECURITY.md`, `CHANGELOG.md`, `LICENSE` (MIT), and GitHub Actions CI/Release workflow.

## [0.1.1] - 2026-12-25

### Added
- `--rules-dir <DIR>` flag and `DDP_RULES_DIR` support for offline `ddp verify` and `ddp unpack` when verifying bundles pinned to external Layer 3b checkers (preserving Fail-Closed default when omitted).
- `--note <TEXT>` option on `ddp approve` to store human approval/rejection notes in `deliver.meta.note`.
- Strict-mode guard in `ddp_deliver` refusing to close a parent delegation scope while a direct child human approval gate remains `pending`.
- Complete JSON Schema definitions in MCP `tools/list` (`ddp_register.item`, `ddp_exec.inputs`, `ddp_submit`) and OODA predecessor transition matrix in generated `SKILL.md`.

## [0.1.0] - 2026-12-25

### Added
- Clean-room Rust implementation of DDP v2 (`docs/01`–`05`):
  - Layer 1: `DDP2` binary `SignFrame`, RFC 8032 strict Ed25519 verification, SQLite WAL+FULL store, CAS blobs, offline `delivery.ddp` export.
  - Layer 2: `submit` / `register` / `deliver` state machine, dynamic `origin_in_scope`, monotone `rule_pins`, human approval gates, idempotency conflict detection.
  - Layer 3: Built-in TOML rule micro-engine (`ooda`, `execution`) and external Layer 3b checker ABI with Linux FD-based execution (`/proc/self/fd`), `PR_SET_NO_NEW_PRIVS`, `RLIMIT_CORE=0`, `RLIMIT_NOFILE=64`, and best-effort Landlock probing.
  - Executor: `wrapper-cow` sandbox (`dev-same-uid` honest claim) with `SIGKILL`-resilient execution fence (`ddp fence list|resolve`).
  - Interfaces: 6-tool stdio MCP server (`ddp mcp serve`), `ddp init --strict` (Claude Code / Gemini CLI / Codex / Cursor), `ddp ui` (SVG DAG, safe `/api/blob/<hash>` preview, side-by-side Diff, encrypted `human.key` unlock modal), `ddp approve`, `ddp doctor`, `ddp gc`, `ddp verify`, and hardened `ddp unpack`.
- 5 rounds of independent adversarial verification and anti-false-green test curation.
