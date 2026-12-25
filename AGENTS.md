# AGENTS.md — Repository Guardrails for AI Coding Agents

Read this before modifying any file in this repository.

## Layout
- `docs/01`–`05`: Frozen protocol specifications (authoritative contract).
- `src/layer1.rs`: Cryptographic envelope (`DDP2` SignFrame, Ed25519 strict), SQLite store, CAS blobs.
- `src/layer2.rs`: 3-op semantic state machine (`submit`, `register`, `deliver`), visibility, gates.
- `src/layer3.rs`: Built-in TOML rule micro-engine (3a) and external JSONL Filter ABI (3b).
- `src/executor.rs`: `wrapper-cow` sandbox + execution fence.
- `src/mcp.rs` / `src/cli.rs` / `src/ui.rs` / `src/unpack.rs` / `src/ops.rs`: External interfaces and operational primitives.
- `tests/`: Integration, E2E, and adversarial observers.

## Hard Invariants (Do Not Break)
1. **Layer 1 stays JSON-free**: Never parse business JSON or check roles in `src/layer1.rs`.
2. **No hardlinks into CAS**: `.ddp/blobs/` must only receive CoW reflinks or fresh-inode copies.
3. **Fail-Closed offline verification**: `ddp verify` / `ddp unpack` on offline bundles must never execute code from inside the bundle; external Layer 3b checkers come only from explicit `--rules-dir`, `DDP_RULES_DIR`, or `~/.ddp/rules` and must match `rule_pins` SHA-256.
4. **Symlink & key hygiene**: Use `openat(..., O_NOFOLLOW | O_NONBLOCK)` for key files and reject symlinks across `.ddp/` and its subdirectories.
5. **No `adr/` or nested doc folders**: Keep `docs/` flat.
6. **No false-green tests**: Every new test must assert observable behavior or failure modes, never restate implementation or grep static HTML templates.

## Verification Before Finishing
Always run and pass with zero warnings:
```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --offline
```

## Compatibility Sunset Rule

- Every backward-compatibility shim in `src/` or `plugins/` must include `// DDP-COMPAT(remove-in: X.Y.Z): <reason>`.
- Run `python3 scripts/release-check.py` before committing or tagging; expired shims (`version >= remove-in`) must be deleted rather than bumped silently.
