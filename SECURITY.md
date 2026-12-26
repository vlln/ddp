# Security Policy

## Threat Model & Known Boundaries

DDP is a verifiable decision–execution provenance system. Security claims are strictly scoped to the active TCB backend:

- **Guaranteed in `v0.4.x` (`wrapper-cow` / `dev-same-uid` baseline)**:
  - Offline cryptographic integrity of `DDP2` envelopes, strict RFC 8032 Ed25519 verification, and Layer 2/3 deterministic replay.
  - Fail-Closed offline `ddp verify` and `ddp unpack` (never executes code from inside a `.ddp` bundle; resists path traversal, symlink/hardlink attacks, WAL sidecars, and disk-exhaustion quotas).
  - Localhost-only `ddp ui` with Host/Origin/CSRF checks and sandboxed `nosniff` blob previews.
  - Protection against accidental misuse and cooperative white-box agent drift.
- **Explicitly Out of Scope under Same-UID (`dev-same-uid`)**:
  - When running directly under the **same OS UID** without `ddp wrap` / `ddp daemon`, a malicious process can read unencrypted `.ddp/keys/` files or bypass shell-level hooks. `ddp wrap` (Linux Landlock / macOS Seatbelt), `ddp daemon` (`isolated-uid`), and macOS OS Keychain custody for `human` keys are available in `v0.4.x`; `overlayfs-ns` and `oci-isolated` backends are planned for `v0.5+`.

## Reporting a Vulnerability

If you discover a security bug **within** the guaranteed boundaries above (for example: signature malleability bypass, `ddp unpack` directory escape, `ddp ui` CSRF/XSS/Origin bypass, Layer 3b sandbox/pin bypass, or shell injection in generated hooks):

1. **Do not** open a public issue with exploit details before triage.
2. Report privately via GitHub Security Advisories (or direct contact with the repository maintainers) with:
   - Affected version / commit hash,
   - Minimal reproducible steps or failing test case,
   - Impact assessment.
3. We aim to acknowledge reports within 72 hours and release a patched version with a regression test once verified.
