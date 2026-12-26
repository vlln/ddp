# Contributing to DDP

DDP follows a minimalist, spec-first engineering standard: small surface area, honest security boundaries, and high-resolution behavioral tests.

## 1. Architecture & Development Rules

- **Spec-First**: `docs/01`–`05` are the single source of truth for protocol behavior. Any wire-format, SQLite schema, Layer 2 state-machine, or Layer 3 ABI change must update the corresponding spec first.
- **Layer 1 Freeze**: `src/layer1.rs` must remain domain-agnostic—never parse JSON, interpret filenames, or inspect roles inside Layer 1.
- **Human/Agent Lane Isolation**: The MCP server (`ddp mcp serve`) is strictly `agent`-only. Never expose `human.key` signing or `ddp approve` over MCP.
- **Honest Security Boundaries**: Never overstate isolation guarantees. If a backend runs under the same OS UID as the agent, it must report `dev-same-uid`.
- **Pre-Push Gate (Local-First CI Policy)**: GitHub Actions `ci.yml` is **manual-only** (`workflow_dispatch`), and `release.yml` runs **only** on `v*` tags or manual dispatch. Everyday commits and PRs do not automatically consume GitHub runners (especially macOS quota). Every commit must instead pass locally with zero warnings:
  ```bash
  cargo fmt --all -- --check
  cargo clippy --all-targets -- -D warnings
  cargo test --offline
  ```
  Use `python3 scripts/release-check.py` for the architecture / compatibility-sunset gate, and trigger `CI` manually from the Actions tab only when you want a clean-runner cross-check.

## 2. Testing Policy (Anti-False-Green)

- **No code-restating tests**: Do not add tests that merely mirror internal implementation details or grep static HTML/template strings without exercising real behavior.
- **Behavior & Adversarial First**: Every bug fix or new feature must ship with an external or fault-injecting test that fails when the invariant is broken and passes only when the contract holds.
- **Never weaken locked assertions**: When a test fails after a change, fix the implementation—only adjust an assertion when the spec itself intentionally changed.

## 3. Commit Convention

Use [Conventional Commits](https://www.conventionalcommits.org/):

```text
<type>(<scope>): <concise imperative summary>
```

- **Types**: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `chore`, `ci`
- **Common scopes**: `layer1`, `layer2`, `layer3`, `executor`, `mcp`, `cli`, `ui`, `unpack`, `ops`, `spec`
- Keep each commit focused on one logical change. Never commit `.ddp/`, `target/`, or `*.bak` files.

## 4. Documentation Rules

- Keep `docs/` **flat** (`docs/01`–`05` and `docs/README.md`). Do not create `docs/adr/` or nested scratch/plan folders.
- Update `README.md` whenever CLI flags, supported hosts, or security boundaries change.
- Update `CHANGELOG.md` under `[Unreleased]` for every user-visible change.

## 5. Compatibility Sunset Policy (Anti-Bloat)

To prevent compatibility shims from accumulating indefinitely:
- Every backward-compatibility shim or legacy fallback in `src/` or `plugins/` **must** carry a machine-parseable sunset tag:
  ```rust
  // DDP-COMPAT(remove-in: X.Y.Z): <concise reason and replacement>
  ```
- During `0.x`, `remove-in` should be at most `+2` minor versions ahead.
- `scripts/release-check.py` runs in CI and before every release; it fails closed on any malformed marker or any shim where `current_version >= remove-in`.

## 6. Release Process (SemVer)

During `0.x.y`, patch releases (`0.1.x`) must preserve Layer 1 `SignFrame` and `.ddp` SQLite schema compatibility.

1. Move `[Unreleased]` entries in `CHANGELOG.md` into `[X.Y.Z] - YYYY-MM-DD`.
2. Bump `version` in `Cargo.toml` and refresh `Cargo.lock`.
3. Commit the release prep (`chore(release): vX.Y.Z`), ensure the working tree is clean, and run the local pre-release gate **in a normal Terminal** (so nested `sandbox-exec` works for Seatbelt checks):
   ```bash
   scripts/pre-release-check.sh --tag vX.Y.Z
   ```
   This checks clean git state + tag/version match, `release-check.py --release`, fmt, clippy, full tests, release build, live Seatbelt enforcement (`scripts/verify-seatbelt-macos.sh`), and TLC + Rust trace checking. Optional flags:
   - `--with-linux-vm` (optionally `--vm ddp-linux`): also sync a clean snapshot into the OrbStack VM and run Linux tests plus static musl binary verification (`readelf` zero `INTERP`/`NEEDED`).
   - `--skip-formal` / `--skip-seatbelt`: explicit escape hatches when local prerequisites are unavailable (CI release gates will still enforce them).
4. Create and push the annotated tag (push the commit first or together):
   ```bash
   git tag -a vX.Y.Z -m "vX.Y.Z"
   git push origin master
   git push origin vX.Y.Z
   ```
   Pushing the tag triggers **only** `release.yml`, which rebuilds all 9 release assets in clean runners, writes `checksums.txt`, publishes the GitHub Release, and updates `Formula/ddp.rb` on `master`. Afterward, pull `master` locally to pick up the bot's Formula commit.
