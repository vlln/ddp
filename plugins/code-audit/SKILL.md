# Code Audit Workflow (`code-audit`, Pure Layer 3a)

This plugin enforces a tamper-evident security audit lifecycle using only DDP's built-in declarative micro-engine (zero external processes). Start the session with target source files registered as genesis inputs (`ddp start --input <path>... --checker code-audit`) so `audit/threat-model.md` can cite them as predecessors:

1. **Threat Model (`audit/threat-model.md`)** — `writer_role = agent`, `cardinality = once`, `lock_after = audit/findings.json`.
   Define assets, trust boundaries, and attacker capabilities first. Once `audit/findings.json` is recorded, the threat model is permanently locked against retroactive edits.
2. **Findings (`audit/findings.json`)** — `writer_role = agent`, `cardinality = many`, `requires = [audit/threat-model.md]`.
   Record structured findings (`id`, `severity`, `location`, `repro_cmd`). May be updated iteratively as findings are verified.
3. **Environment-Witnessed PoC Logs (`audit/repro-*.log`)** — `writer_role = environment`, `cardinality = many`, `requires = [audit/findings.json]`.
   Run PoC commands via `ddp_exec` so reproduction logs are signed by the `environment` key; `agent`-forged repro logs are rejected.
4. **Sign-off (`audit/signoff.md`)** — `writer_role = agent`, `cardinality = once`, `requires = [audit/findings.json]`.
   Summarize verified findings and residual risk, then call `ddp_deliver` covering `audit/threat-model.md`, `audit/findings.json`, and `audit/signoff.md` (plus any `audit/repro-*.log` artifacts).
