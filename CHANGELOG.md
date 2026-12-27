# Changelog

All notable changes to DDP are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed
- **Pi Harness Adapter**: `ddp init --agent pi --strict` now persists `.ddp/managed_manifest.json` `strict: true`, so the MCP `ddp_deliver` server-side gate refuses to close a scope while a child human approval gate is pending (previously Pi reported `Strict mode: true` in `SKILL.md` but never enabled enforcement), and `--uninstall` clears it. Generated Pi `.pi/skills/ddp/SKILL.md` and `AGENTS.md` now reference the namespaced MCP tool names Pi actually exposes (`mcp__ddp__ddp_list`, `mcp__ddp__ddp_read`, `mcp__ddp__ddp_register`, `mcp__ddp__ddp_submit`, `mcp__ddp__ddp_exec`, `mcp__ddp__ddp_deliver`) instead of bare names; `ddp doctor` reports Pi capabilities honestly (`soft_rule_only`, no pre-tool hard hook, MCP strict delivery gate when `--strict`); docs/README agent tables and quick-start `--agent` selection updated.
- **Post-merge Sandbox & Test Hardening**: Fixed an SBPL policy bug where a blanket `(deny file-read* (subpath ".ddp"))` overrode `allow` rules for `agent.key`, `chain.ddp`, `blobs` and `rules` (in SBPL `deny` always beats `allow`); `.ddp` secrets are now denied via regex backstops (`human.key*`, `env_*.key*`) plus exact `literal` denies on existing non-allowlisted `keys/` files, while allowlisted `agent.key` and `*.pub` remain readable and `human.key`/`env_*.key` stay denied. Fixed Linux Landlock checker execution after narrowing checker `TMPDIR` away from broad `/tmp` rw by explicitly adding the verified checker inode (`exe_path`) to Landlock read/execute rules instead of re-opening `/tmp` writes. Restored fail-closed validation on unsafe top-level workspace filename characters and `start_project` doc comment placement. Updated `keychain status` tests for spec'd `--verify-key` semantics, made `layer3_02` blob_dir cleanup assertion deterministic under checker private TMPDIR isolation, and applied `rustfmt` across bundle files. Added positive `agent.key`/`chain.ddp` read assertions to `scripts/verify-seatbelt-macos.sh`.

### Changed
- **Bilingual README**: `README.md` is now English by default and cross-linked with `README.zh-CN.md` (Simplified Chinese).
- **Local-First CI & Release Verification Policy**: `ci.yml` no longer runs macOS jobs on push/PR or `v*` tags (only Ubuntu test gates plus TLA+/trace-check on push/PR to `master` and via manual `workflow_dispatch`), eliminating duplicate macOS jobs competing with `release.yml` for GitHub's shared macOS runner quota. Added concurrency groups and explicit `timeout-minutes` across CI and Release workflows, pinned `tla2tools.jar` SHA-256 verification, and `scripts/pre-release-check.sh` as the local pre-tag gate (`release-check.py --release`, fmt/clippy/tests/release build, live macOS Seatbelt verification, TLC model + Rust trace checking, optional OrbStack Linux clippy/tests/musl verification via `--with-linux-vm`, and `--tag` version/clean-tree checks).

## [0.4.1] - 2026-12-26

### Added
- **macOS OS Keychain `human` Key Custody (`--keychain`, `ddp keychain status|import|delete`)**: Added zero-dependency Security.framework / CoreFoundation storage for the `human` private key (`kSecClassGenericPassword`, `WhenUnlockedThisDeviceOnly`, per-project service `ddp-v2:<sha256(canon_root)[:16]>`). Custody is gated by a non-secret marker `.ddp/keys/human.keychain` so `offline-external` projects never touch `securityd` during `doctor` or UI `/api/graph` polling. `human.pub` stays on disk; Keychain custody never upgrades `tcb_claim`.
- **macOS Seatbelt Zero-Privilege Wrap Backend (`ddp wrap --require-seatbelt` / `--require-sandbox`)**: Added fail-closed SBPL profile generation (`(deny default)`) and a cached live `sandbox-exec` probe. Wrapped child processes cannot read `human.key` / `env_*.key` (explicit `deny` on `.ddp/keys/*.key` literals plus a regex backstop) or write/modify/utimes `.ddp/` (explicit `deny` overriding workspace `file-write*` and `file-write-times`), cannot make outbound TCP connections, and can create/touch/read back normal workspace files. Child processes report honest `tcb_claim: "seatbelt-wrapped"` via the embedded daemon over a local Unix socket (`network-outbound` restricted to that socket only; `seatbelt-wrapped` / `landlock-wrapped` unified under `--require-sandbox`). Added `scripts/verify-seatbelt-macos.sh` for live end-to-end verification in a normal Terminal (verified 8/8 checks on macOS).
- **Seatbelt dyld Boot & Path Canonicalization**: SBPL explicitly grants `file-map-executable`, `file-test-existence`, `(literal "/")` read, `/dev/null` & `/dev/fd` access, `file-read-metadata` on `path-ancestors`/`project_root`/`ok.txt` (newly created files), canonicalizes `sock_dir` under canonical `temp_dir` (`/private/var/...` not `/var/...`), sets child `TMPDIR` to the private `sock_dir`, resolves relative `cmd_args[0]` via `PATH`, and propagates signal exits as `128+signal` instead of a bare `1`.

### Fixed
- **musl libc FICLONE ioctl Portability & RTK-Style Distribution Pipeline**: Changed the `FICLONE` request constant type from `libc::c_ulong` to cross-libc `libc::Ioctl` so `ddp` compiles for static musl targets (`aarch64-unknown-linux-musl` verified locally with zero `INTERP`/`NEEDED`). Added RTK-modeled release distribution: `.github/workflows/release.yml` (full test/clippy/release-check/TLC/trace-check gate before publishing; macOS arm64+x86_64 and Linux musl arm64+x86_64 tarballs + `cargo-deb`/`cargo generate-rpm` `.deb`/`.rpm` packages + `checksums.txt` + `softprops/action-gh-release` + auto-updated `Formula/ddp.rb`) and `install.sh` (pinned/latest version, mandatory SHA-256 check, tar traversal guard, post-install `--version` check).
- **Closed Linux Landlock Wrap Escapes (verified on OrbStack Landlock ABI 8)**: `ddp wrap` now canonicalizes and adds `cmd_args[0]` (`O_NOFOLLOW`) to the read-only Landlock set so non-system binaries execute, and stops granting blanket `/tmp` read-write when the project lives under a temp directory (granting only sibling temp entries instead), closing wrapped reads of environment keys and writes to `chain.ddp`.
- **Eliminated Keychain GUI Password Prompt Storms in Tests and Polling**: Keychain item label (`kSecAttrLabel`) and non-secret marker gating avoid unlabeled securityd lookups; tests keep each item's lifecycle (including Drop cleanup) inside a single binary/process to respect ad-hoc creator-only ACLs. `keychain_macos` dropped from ~139 s (stacked GUI dialogs) to <1 s with zero prompts.
- **Platform & Test Hygiene**: Aligned macOS `ddp doctor` APFS CoW assertion (`cow_clone_supported` vs Linux `ficlone_supported`), isolated `layer3_02` blob-dir marker checks, and added cfg-gated imports, clippy 1.99/1.101 compatibility, and rustfmt cleanups.

## [0.4.0] - 2026-12-26

### Added
- **Zero-Privilege Landlock Wrapper (`ddp wrap [--require-landlock] -- <cmd...>`)**: Spawns an embedded private `ddp daemon` and executes the agent process inside a Linux Landlock LSM sandbox that denies direct filesystem access to `.ddp/keys` and `.ddp/chain.ddp` without requiring root or extra system UIDs, reporting honest `tcb_claim: "landlock-wrapped"` only when Landlock actually activates (and failing closed when `--require-landlock` is set).
- **macOS APFS Native CoW (`fclonefileat`) & `ddp doctor` Capability Probes**: Added zero-dependency `fclonefileat` CoW materialization for sandbox inputs on macOS APFS (tightening permissions to `0o600` before RW open) and extended `ddp doctor` with live probes for Landlock ABI, `FICLONE` / APFS CoW, and user/net namespace support.
- **5D Adversarial Security Observers (`tests/suite/exec_fence/phi_r7_adversarial.rs`)**: Added 7 new adversarial regression observers covering IPC reserved-prefix blocking, GC fail-closed guards, MCP space isolation and payload exclusivity, Layer 3b large-stdin timeout & symlink rejection, client anti-confused-deputy verification, harness marker/traversal hardening, and non-default `env_profile` + pre-sign validation (107/107 tests passing).

### Changed
- **Sunset All 3 `v0.4.0` Compatibility Shims**: Removed legacy compatibility shims in MCP and harness code and unified `#N` coordinate formatting (Active compatibility shims: `0`).

### Security
- **Architectural Audit Hardening (Phi Round 7, `F-01..F-18`)**:
  - Blocked `allow_reserved_idemp_prefix` over daemon IPC; hardened `ddp daemon` socket cleanup to refuse unlinking non-socket paths; expanded client-side anti-confused-deputy verification to check `to != agent_pk`, `rule == ["execution"]`, `contract`, `argv`, `env_profile`, and `idempotency_key`.
  - Upgraded Linux Landlock enforcement to `O_PATH | O_CLOEXEC | O_NOFOLLOW` + `fstat` (blocking symlink escapes and distinguishing file vs. directory Landlock access masks) with fail-closed error propagation; added `setgroups(0, NULL)` before `setgid`/`setuid` in `pre_exec`; refactored `executor` Step E into a 5-attempt OCC loop invoking `sign_agent_submit` outside `CommitLock` and SQLite write transactions.
  - Enforced `agent_pk` space visibility in `ddp_read`, mutually exclusive payloads in `ddp_register`, `net_isolated` schema exposure in `ddp_exec`, strict error propagation in `gc_orphan_blobs`, `O_NOFOLLOW` + dedicated stdin writer thread in Layer 3b, pre-sign L2/L3 dry-run in `append_record_with_signer`, reversed/duplicate `DDP:BEGIN`/`DDP:END` marker rejection and normalized path-traversal blocking in `harness`, and `gemini-cli` init rollback symmetry.
  - Added zero-dependency RAII `ZeroizeGuard` (`write_volatile` + `SeqCst` compiler fence) in `src/crypto.rs` to zeroize derived KDF keys, plaintext secret keys, and raw keyfile buffers on drop across normal and error paths.

### Performance
- **Pareto Round 5 Algorithmic & Structural Optimizations**:
  - Reduced `unpack` prefix-conflict detection from $O(M^2)$ to $O(M \cdot D)$ via single-pass `seen_files`/`seen_dirs` maps, causal-slice BFS prefix scans from $O(M^2)$ to strictly $O(M)$ via per-key `partition_point` watermarks, and `verify_layer1` record/spine reconciliation to an $O(N)$ two-pointer merge.
  - Replaced `StateView.spaces` `SpaceEntry` clones with `HashSet<Hash32>` references into `entries_by_coord`, switched `delivered_names` to `HashSet<&str>`, added zero-alloc fast paths + 1D rolling DP to `glob_match`, shared `Arc<TomlRule>` in `RuleRegistry`, eliminated heap allocations in Layer 3a predecessor matching via `split_once(':')`, unified full/sliced bundle export with prepared `INSERT` statements and zero-copy `get_ref()`, removed redundant `sync_all()` on ephemeral sandbox/checker directories, and replaced fixed `try_wait` polling with exponential backoff (`1→2→4→…ms`).

## [0.3.0] - 2026-12-26

### Added
- **Separate-UID TCB Signer & Executor Daemon (`ddp daemon`, `DDP_DAEMON_SOCK`)**: Added a zero-new-dependency Unix domain socket daemon (`src/daemon.rs`) that isolates `env_<profile>.key` (`0600`) and `.ddp/chain.ddp` writes (`0644` read/write separation) from the Agent process while keeping local direct mode unchanged when `DDP_DAEMON_SOCK` is unset.
- **Bidirectional Non-Repudiation 2-Phase Handshake (No Blind Signing Oracle)**: Daemon exposes only 3 controlled verbs (`ping`, `append_record`, `exec_and_attest`) with 16 MiB frame caps, 10s handshake timeouts, and bounded concurrency (`MAX_DAEMON_CONCURRENT_CLIENTS = 32`). Agent never touches `env.key`; daemon never touches `agent.key`; clients verify `body_hash`, `op == "submit"`, `parent_scope`, and `argv` before signing to block confused-deputy attacks.
- **Kernel Peer-Credential Auth & Honest 4-Proof `tcb_claim: "isolated-uid"` Gate**: Enforces `SO_PEERCRED` (Linux) / `getpeereid` (macOS) against explicit `--allow-uid` allowlists (fail-closed) and only reports `tcb_claim: "isolated-uid"` when all 4 runtime isolation proofs hold (`peer_uid != daemon_uid`, `env.key` owned by daemon with `mode & 0o077 == 0`, `chain.ddp` owned by daemon with `mode & 0o022 == 0`, and `--exec-uid != daemon_uid`); otherwise degrades honestly to `"dev-same-uid"`.
- **`ddp doctor` Daemon Probing & Production Deployment Docs**: `ddp doctor` probes `DDP_DAEMON_SOCK` via `client_ping` and reports effective `tcb_claim`; synced Specs `04` and `05` with the 3-UID permission matrix (`ddp-tcb` / `ddp-agent` / `ddp-exec`) and `systemd` + `tmpfiles.d` deployment recipe.
- **Daemon Integration, Adversarial & Concurrency Observers**: Added `obs_daemon_e2e_ping_doctor_append_and_exec_attest`, `obs_daemon_adversarial_peercred_frame_dos_and_tcb_claim_gates`, and `obs_daemon_concurrent_clients_occ_and_slowloris_isolation` (98/98 tests passing).

### Fixed
- Propagated `override_tcb_claim` on the normal execution path in `src/executor.rs` so daemon-evaluated `tcb_claim` is accurately recorded in persisted `deliver.meta.exec_witness`.

## [0.2.4] - 2026-12-25

### Performance
- **Verified Incremental `RuntimeStateCache` & UI Delta Graph Cache ($O(N) \to O(1)$)**: Added bounded in-process `RuntimeStateCache` with exact `(chain_id, head_seq, head_hash)` hit reuse and cryptographically verified forward-delta catch-up (`load_records_after` + `verify_delta_records_l1` + `replay_records_into_state`), pre-parsed built-in `ooda`/`execution` TOML rules once per `RuleRegistry`, and added incremental `/api/graph` delta caching in `ddp ui`. Persistent MCP 999-record append dropped **41.1×** (43,858 ms → 1,068 ms; tail per-record latency **84.5×** from 83.6 ms → 0.99 ms), warm UI `/api/graph` dropped **19.8×** (91.0 ms → 4.59 ms), while `ddp verify` and offline bundles strictly bypass the cache for full cold verification.
- **Constant-Memory Streaming Blob I/O ($O(1)$ RSS) & Parallel L1 Ed25519 Verification**: Enabled `rusqlite` bundled `blob` incremental I/O (zero new crates) with 128 KiB streaming SHA-256 verification and materialization across `verify` (runtime & bundle), `unpack`, `export`, and `executor` sandbox input mounting—holding 32 MiB blob `verify`/`unpack` peak RSS at **6.25–6.38 MiB**. Parallelized stateless L1 Ed25519 strict signature verification via `std::thread::scope` for chains with $N \ge 32$ (deterministic minimum-`seq` error reporting), reducing 1,000-record cold `ddp verify` from 67.2 ms → **43.9 ms** on 2 vCPUs.
- **Eliminate $O(N^2 \log N)$ Layer 3a Declarative `slots` Scans & Zero-Copy Record Loading**: Added `StateView::entries_by_scope` index, $O(\log k)$ `binary_search` on ascending `input_refs`, zero-allocation `compute_declarative_slot_refs`, per-registry SHA-256-pinned external TOML cache, and zero-copy SQLite `get_ref().as_blob()` record loading—accelerating 1,000-record `slots` `verify` by **4.88×** (214.4 ms → 43.95 ms) and `register` by **1.22×**.

### Changed
- **Structural Entropy Compression**: Unified all 5 write-path L2/L3 commit sites onto zero-clone `validate_and_apply_l2_l3_in_tx`, removed residual write-path `StateView::clone()` (5 → 0) and dead helpers, and tightened 60 internal-only `pub` symbols to `pub(crate)` (-31.3% exported API surface).

### Fixed
- Eliminated global `/tmp` directory snapshot race in `layer3_02_blob_dir_cleaned_on_nonzero_exit_and_timeout` using a per-test marker file, and added end-to-end observers for cross-process `RuntimeStateCache`/UI delta catch-up, 5 MiB streaming CAS/bundle roundtrips, and parallel Ed25519 tamper rejection (95/95 tests passing).

## [0.2.3] - 2026-12-25

### Security
- **Block Intermediate Directory-Symlink & FIFO Escapes in `ddp exec`**: Replaced `symlink_metadata` + `File::open` output ingestion with component-wise `open_sandbox_output_nofollow` (`openat` with `O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and `fstat` `is_file()` + `nlink == 1` checks) across both `OutputPolicy::Explicit` and `OutputPolicy::ObservedDiff`, closing host-file exfiltration via intermediate directory symlinks and FIFO hangs (`open_workspace_file_nofollow` also hardened with `O_NONBLOCK`).
- **Validate Local UI Approval Decisions**: `POST /api/approve` now strictly enforces `decision ∈ {"approved", "rejected"}` (rejecting invalid strings with `400`) and validates/persists optional `note` in `meta.note`.

### Added
- **Linux Unprivileged Network-Namespace Isolation**: Added `--net-isolated` on `ddp exec`, `DDP_EXEC_NET_ISOLATED=1|true`, MCP `ddp_exec(..., net_isolated?)`, `ExecWitness.net_isolated`, fail-closed `CLONE_NEWUSER | CLONE_NEWNET` in `pre_exec`, and `userns_netns_supported` probe in `ddp doctor` (keeping `tcb_claim: "dev-same-uid"` honest under same-UID execution).
- **Offline UI Bundle External-Checker Verification**: Added `--rules-dir <dir>` on `ddp ui` (`serve_ui_with_rules`) with fail-closed verification when external checkers are missing.

### Performance
- **Linear-Time Chain Replay ($O(N^2) \to O(N)$)**: Eliminated per-record `StateView::clone()` in `replay_and_verify_l2_l3` via zero-clone `validate_and_apply_layer2_with_hook` and indexed `child_delivered_by_parent` in $O(1)$, accelerating 1,002-record `verify` by **3.75×** (252.3 ms → 67.2 ms), `ui_graph` by **3.41×** (310.6 ms → 91.0 ms), and `append` tail latency by **6.18×** (516.9 ms → 83.6 ms).

### Fixed
- Defaulted `ddp export [ROOT]` to `.`, fixed stray backticks and added Human Gate predecessor guidance in managed `SKILL.md`, clarified `ddp start --checker` help not to pass `execution`, and documented `--input` genesis registration in `plugins/code-audit/SKILL.md`.


## [0.2.2] - 2026-12-25

### Added
- **Zero-Trust Off-Host Human Approval**: `ddp approve --prepare | ddp approve --sign - --key <human.key> | ddp approve --apply-sig -` and an offline-signing modal in `ddp ui`, allowing compute nodes to store only `human.pub` (`ddp doctor` reports `offline-external`) while keeping `human.key` strictly off-host.
- **Native Zero-Dependency Hook Binary**: `ddp hook claude|gemini|deny-gate` replaces the legacy `.ddp/hooks/deny-gate.sh` shell script; `ddp init` auto-detects project agents (`.claude`, `.gemini`, `.codex`, `.cursor`) and migrates legacy shell hooks cleanly.
- **Pure Layer 3a `code-audit` Plugin**: Declarative audit-workflow plugin under `plugins/code-audit/` with zero kernel modifications.
- **Formal Guarantees & Trace Checking**: `docs/06-formal-guarantees.md` unbounded structural induction proofs, TLA+ / TLC specifications (`formal/DDPLayer2Slice.tla`, `formal/DDPFenceCrash.tla`), randomized property test suite (`tests/prop_causal_slice_and_l2.rs`), Rust-to-TLC trace checker (`scripts/trace-check.py`), and `scripts/release-check.py` positive-invariant gate.
- **UI Verification & Ephemeral Port**: `ddp ui --port 0` auto-selects an available localhost port and prints the bound URL; top header displays live L1/L2/L3 verification status and slice badge.

### Changed
- **Agent-First Revision Discipline & Default Unpack**: Managed `SKILL.md` guides multi-round revision and clean final delivery; `ddp unpack` defaults to unpacking target artifacts cleanly without noisy internal logs.
- **CLI Help & Flag Validation**: Complete `--help` documentation across all 13 subcommands with mutual-exclusion flag checks, aligned with `docs/05-harness-cli-mcp-ui.md`.
- **UI/UX Two-Round Polish (`assets/ui.html`)**: Calm graphite audit palette, fixed-width Compare A/B diff table (`Changes only` toggle + `A`/`B` DAG tags), wider collision-free SVG DAG nodes (`168px`) with basename-preserving truncation, WCAG 2.1 contrast improvements, SSE preview/scroll preservation, monotonic request race guards, non-blocking `#uiBanner` alerts, 2-step inline unencrypted approval confirmation, `Hide logs` filter, and keyboard/ARIA accessibility.
- **Repository & Test Organization**: Extracted `harness.rs`, `slice.rs`, and `assets/ui.html`; grouped integration tests by domain under `tests/suite/`.

### Fixed
- Resolved 7 causal-slice, MCP pagination/image-mode, harness manifest sanitization, and sliced-bundle UI read-only defects (with locked regression observers).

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
