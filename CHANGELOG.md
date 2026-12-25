# Changelog

All notable changes to DDP are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.1] - 2026-12-25

### Added
- **External Checker Contracts in `SKILL.md`**: `ddp init` now reads optional `summary` and `slot_patterns` from `.ddp/rules/<checker>/manifest.json` (updated `plugins/paper-repro/manifest.json`) and renders an `## External Checker Contracts` section alongside an explicit OODA `ddp_exec` (`external:*`) iterative loop tip.
- **MCP Ergonomics**:
  - `ddp_list` supports optional `kind` and `exclude_logs: true` filters to suppress `.ddp_logs/` noise on long runs.
  - `ddp_read` returns `total_chars`, `truncated`, and `next_offset` pagination helpers.
  - Consistent `#N` reference fields added alongside existing integer fields: `seq_ref` in `ddp_list(scope="gates")` and `submit_ref` / `deliver_ref` / `registered_refs` in `ddp_exec`.
- Added `.tex` / `.bib` → `text/x-tex` MIME inference in `guess_mime`.

## [0.2.0] - 2026-12-25

### Added
- **Causal Slicing (`spine`) per Spec 01 §3.2**:
  - `ddp export --targets <#seq|hash>...` computes the exact 6-rule reverse-BFS causal closure $C(T)$, keeping only causal ancestor records and their blobs in `records`/`blobs` while placing stripped sequence headers `(seq, record_hash, prev)` into the `spine` table.
  - Offline `ddp verify` enforces disjoint `records ∪ spine = {1..head_seq}`, `#1 ∈ records`, `spine = ∅` for non-slice/runtime stores, per-hop `prev` hash continuity up to `head_hash`, and strict closure of `refs` inside `records` (rejecting any reference to a stripped `spine` hash).
  - `ddp verify` JSON output reports `export_mode` (`full` | `slice` | `runtime`), `spine` count, and true `head_seq`/`head_hash` even when the chain head resides in `spine`.
  - Adversarial test suite (`tests/v020_causal_slice_spine.rs`) covering multi-branch blob stripping, rejected human-gate pruning, tail-in-spine verification, and 6 Fail-Closed `spine` tamper cases.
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
