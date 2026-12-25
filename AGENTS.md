# AGENTS.md — Repository Guide for Coding Agents

## Repository Map
- `docs/01`–`05`: Authoritative protocol, TCB, and interface specifications.
- `src/layer1.rs`: Cryptographic envelope (`DDP2` SignFrame, Ed25519), SQLite store, CAS blobs.
- `src/layer2.rs`: 3-op semantic state machine (`submit`, `register`, `deliver`), visibility, gates.
- `src/layer3.rs`: Built-in TOML rule micro-engine (3a) and external JSONL Filter ABI (3b).
- `src/executor.rs`: Controlled execution backend and execution fence.
- `src/mcp.rs` / `src/cli.rs` / `src/harness.rs` / `src/ui.rs` (`assets/ui.html`) / `src/unpack.rs` / `src/ops.rs` / `src/slice.rs`: Interfaces, host integrations, UI asset, and operations.
- `plugins/`: Standalone external Layer 3b checker plugins (`manifest.json` + executable `checker`).
- `tests/`: Integration, E2E, and adversarial behavioral test suites.

## Working Principles
1. **Spec as Single Source of Truth**: Consult `docs/01`–`05` before changing protocol behavior; update the corresponding spec alongside any intentional contract change.
2. **Unidirectional Layering**: Keep `src/layer1.rs` domain-agnostic, depending only on foundational modules (`crypto`, `error`, `path_safety`). Keep `src/layer2.rs` a pure state machine. Outer interfaces (`cli`, `mcp`, `ui`, `executor`, `ops`) depend inward on the core.
3. **Behavioral Verification**: Cover every new feature or bug fix with tests that assert observable behavior and failure modes.
4. **Compatibility Sunset Tags**: Mark every transitional compatibility shim in `src/` or `plugins/` with `// DDP-COMPAT(remove-in: X.Y.Z): <reason>`, and remove it when that version arrives.

## Verification Before Finishing
```bash
python3 scripts/release-check.py
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --offline
```
