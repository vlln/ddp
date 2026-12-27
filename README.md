<div align="center">

# ddp

**Verifiable decision–execution provenance for AI coding agents.**

[![CI](https://github.com/vlln/ddp/actions/workflows/ci.yml/badge.svg)](https://github.com/vlln/ddp/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/vlln/ddp)](https://github.com/vlln/ddp/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey)

**English** · [简体中文](README.zh-CN.md)

[Install](#install) · [Quick start](#quick-start) · [Isolation boundaries](#isolation-boundaries) · [Documentation](#documentation)

</div>

An agent says "tests passed" — how do you prove it actually ran them, and that the rationale wasn't written after the fact? `ddp` is a single-binary provenance ledger for Claude Code, Gemini CLI, Codex, Cursor, and Pi: it writes inputs, decisions, sandboxed executions, and human approvals into one Ed25519-signed causal chain, with offline verification and causal-slice export. Built for high-stakes changes and auditable handoffs (usually overkill for throwaway scripts).

- **Forgery- and tamper-resistant:** the agent and execution environment use separate keys; changing a single byte fails signature verification.
- **No retroactive rationalization:** with `ooda` enabled, a decision must be registered before execution, and later content cannot be back-referenced into earlier records.
- **Consistent offline verdicts:** verification rules are pure functions, so `ddp verify` replays a slice outside the original project and reaches the exact same conclusion.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/vlln/ddp/master/install.sh | sh
```

```bash
brew install https://raw.githubusercontent.com/vlln/ddp/master/Formula/ddp.rb
```

After installing, run `ddp --version` and `ddp doctor` to check the binary, key permissions, and sandbox capabilities.

<details>
<summary>More install options, tips, and platform notes</summary>

```bash
# Pin version and install directory (pass env vars to sh, not curl)
curl -fsSL https://raw.githubusercontent.com/vlln/ddp/master/install.sh \
  | DDP_VERSION=v0.4.1 DDP_INSTALL_DIR=~/.local/bin sh

# Build from source (the crates.io `ddp` package is an unrelated namesake — do NOT run `cargo install ddp`)
cargo install --git https://github.com/vlln/ddp --tag v0.4.1 --locked
```

- If newer Homebrew versions block direct URL installs, download `Formula/ddp.rb` first and run `brew install ./ddp.rb`.
- GitHub Releases provides macOS (`aarch64`/`x86_64`) tarballs and statically linked Linux musl tarballs, plus `.deb`/`.rpm` packages and `checksums.txt`. Windows users should use WSL2.
- After manually extracting on macOS, run `xattr -d com.apple.quarantine ddp` to clear quarantine. Recompiling the binary triggers a one-time macOS Keychain access prompt.

</details>

## Quick start

```bash
# 1. Set up and start (auto-creates .bak backups and merges config preserving formatting; GUI clients like Cursor use MCP directly)
ddp init --strict --agent claude             # Inject MCP / SKILL.md / Hooks (agents: claude, gemini, pi, codex, cursor)
ddp start --input README.md --checker ooda  # Import initial inputs into the CAS and enable ooda
ddp wrap -- claude                          # Launch the CLI agent inside the isolation boundary

# 2. After collaborating, inspect, export, and verify offline (#seq can be found in ddp ui or ddp_list)
ddp ui --port 0 .                           # Start local decision-graph UI on a random port (strictly read-only when opening a .ddp bundle)
ddp export . --targets "#2" -o slice.ddp    # Export a causal slice (--full exports the entire chain)
ddp verify slice.ddp                        # Verify offline (unpack automatically runs verify first)
ddp unpack slice.ddp -o ./verified-out      # Safely unpack deliverables (--all-records unpacks every #seq)
```

Once running, the agent collaborates through 6 MCP tools: `ddp_list`, `ddp_read`, `ddp_register`, `ddp_exec`, `ddp_submit`, and `ddp_deliver`. Reference plugins (`code-audit`, `paper-repro`) live in `plugins/`; copy one to `.ddp/rules/<name>/` and enable it with `--checker <name>`. `ddp init` also supports a Pi adapter (`.pi/mcp.json`, `.pi/skills/ddp/SKILL.md`, `AGENTS.md`). Pi has no native pre-tool hard hook (labeled `soft_rule_only`), but `--strict` is still enforced by the MCP `ddp_deliver` gate; Pi exposes the tools as `mcp__ddp__ddp_list`, `mcp__ddp__ddp_read`, `mcp__ddp__ddp_register`, `mcp__ddp__ddp_submit`, `mcp__ddp__ddp_exec`, `mcp__ddp__ddp_deliver`, and the generated instructions use those names. Trust the project folder in Pi so `.pi/mcp.json` and the skill load.

## Isolation boundaries

```mermaid
flowchart LR
  U["User / Reviewer"] --> A["AI Agent"]
  A -->|"MCP"| D["ddp"]
  U -.->|"ui / approve"| D
  D -->|"Sandboxed exec"| W["Sandboxed workspace"]
  D -->|"Writes"| L[".ddp ledger & keys"]
  A -.->|"wrap blocks direct access"| L
```

| Mode | How to start | Protection boundary |
| :--- | :--- | :--- |
| `dev-same-uid` | Run the agent directly / `ddp exec` | Guards against mistakes and gives full-chain provenance; does not block same-UID direct reads, and actions bypassing `ddp_exec` are not recorded |
| `landlock-wrapped` | `ddp wrap -- <cmd>` (Linux 5.13+) | Rootless; Landlock blocks the agent from directly reading private keys and `.ddp` |
| `seatbelt-wrapped` | `ddp wrap -- <cmd>` (macOS) | Rootless; Seatbelt blocks private-key reads and `.ddp` writes |
| `isolated-uid` | `ddp daemon --socket ... --allow-uid ... --exec-uid ...` | Cross-UID privilege separation with mutual handshake to prevent blind signing |
| `offline-external` | `ddp approve --prepare \| --sign \| --apply-sig` | The human private key never leaves the trusted device; compute nodes hold only public keys |

On hard-hook hosts (Claude Code / Gemini CLI), `--strict` intercepts native Bash writes and compute commands. On Linux you can stack network isolation on `ddp exec` with `--net-isolated` (MCP: `net_isolated`). On macOS you can custody the human private key in Keychain via `ddp start --keychain` or `ddp keychain import` (`ddp keychain status --verify-key` checks key readability without changing the runtime isolation tier).

## Documentation

| Path | Contents |
| :--- | :--- |
| [`docs/01-layer1-envelope-and-store.md`](docs/01-layer1-envelope-and-store.md) | Binary envelope, strict Ed25519 verification, slices, and `.ddp` storage |
| [`docs/02-layer2-semantic-protocol.md`](docs/02-layer2-semantic-protocol.md) | Semantic payloads, spatial visibility, and delegation scopes |
| [`docs/03-layer3-checker-plugins.md`](docs/03-layer3-checker-plugins.md) | Declarative rule engine, external checkers, and `rule_pins` |
| [`docs/04-tcb-and-executors.md`](docs/04-tcb-and-executors.md) | Executor interface, crash fences, `ddp daemon`, and `ddp wrap` |
| [`docs/05-harness-cli-mcp-ui.md`](docs/05-harness-cli-mcp-ui.md) | `ddp init`, MCP tools, offline approval, `ddp ui`, `ddp keychain`, and unpacking |
| [`docs/06-formal-guarantees.md`](docs/06-formal-guarantees.md) | Threat model, structural inductive proofs, and non-goals |
| [`formal/README.md`](formal/README.md) | TLA+ specifications, TLC model checking, and trace checking |

For local development, run `cargo test --locked`. See [CONTRIBUTING.md](CONTRIBUTING.md) for CI and release gates.

<div align="center">
<sub><a href="LICENSE">MIT</a> · <a href="CHANGELOG.md">CHANGELOG</a> · <a href="CONTRIBUTING.md">CONTRIBUTING</a> · <a href="SECURITY.md">SECURITY</a></sub>
</div>
