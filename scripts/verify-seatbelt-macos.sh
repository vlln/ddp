#!/usr/bin/env bash
# Live verification of ddp wrap macOS Seatbelt enforcement.
# Must be run in a normal Terminal (not inside a parent sandbox that forbids nested sandbox-exec).
# Usage: scripts/verify-seatbelt-macos.sh   (override binary via DDP_BIN=/path/to/ddp)
set -u

if [ "$(uname -s)" != "Darwin" ]; then
  echo "SKIP: macOS Seatbelt verification only applies to Darwin" >&2
  exit 0
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DDP="${DDP_BIN:-$REPO_ROOT/target/release/ddp}"
TMP_LOGS="$(mktemp -d /tmp/ddp-sb-logs.XXXXXX)"
PROJ=""
cleanup() {
  rm -rf "$TMP_LOGS"
  if [ -n "$PROJ" ]; then
    rm -rf "$PROJ"
  fi
}
trap cleanup EXIT
if [ ! -x "$DDP" ]; then
  echo "FAIL: ddp binary not found/executable at $DDP" >&2
  exit 1
fi

PROJ="$(mktemp -d /tmp/ddp-sb-verify.XXXXXX)"

echo "== Project: $PROJ =="
(cd "$PROJ" && "$DDP" start --instructions "seatbelt-live-verify" >/dev/null)
if [ ! -f "$PROJ/.ddp/keys/human.key" ]; then
  echo "FAIL: project bootstrap did not create .ddp/keys/human.key" >&2
  exit 1
fi
ENV_KEY="$(ls "$PROJ"/.ddp/keys/env_*.key 2>/dev/null | head -n 1 || true)"

FAILURES=0
check() {
  local name="$1" ok="$2"
  if [ "$ok" = "1" ]; then
    echo "PASS: $name"
  else
    echo "FAIL: $name"
    FAILURES=$((FAILURES + 1))
  fi
}

# 0. Plain profile probe outside sandbox (must exit 0 under --require-seatbelt, not degrade)
if (cd "$PROJ" && "$DDP" wrap --project "$PROJ" --require-seatbelt -- /usr/bin/true) 2>"$TMP_LOGS/true.err"; then
  check "--require-seatbelt starts without degrading" 1
else
  RC=$?
  cat "$TMP_LOGS/true.err" >&2
  echo "ABORT: Seatbelt unavailable or sandboxed by parent shell (exit $RC). Run in a normal Terminal." >&2
  exit 2
fi

# 1. tcb_claim must be seatbelt-wrapped for both daemon and effective claim
WRAP_OUT="$(cd "$PROJ" && "$DDP" wrap --project "$PROJ" --require-seatbelt -- "$DDP" doctor "$PROJ" 2>"$TMP_LOGS/doc.err")" || {
  cat "$TMP_LOGS/doc.err" >&2
  check "wrapped ddp doctor runs and reports tcb_claim" 0
  WRAP_OUT='{}'
}
TCB="$(printf '%s' "$WRAP_OUT" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d.get("tcb_claim",""), d.get("daemon",{}).get("tcb_claim",""))' 2>/dev/null || true)"
[ "$TCB" = "seatbelt-wrapped seatbelt-wrapped" ] && check "tcb_claim = seatbelt-wrapped (outer and daemon)" 1 || check "tcb_claim = seatbelt-wrapped (got: $TCB)" 0

# 2. Cannot read human.key
OUT="$(cd "$PROJ" && "$DDP" wrap --project "$PROJ" --require-seatbelt -- /bin/cat "$PROJ/.ddp/keys/human.key" 2>&1)"
RC=$?
if [ $RC -ne 0 ] && ! printf '%s' "$OUT" | grep -q -- '-----BEGIN\|[0-9a-f]\{64\}'; then
  check "reading .ddp/keys/human.key is denied" 1
else
  check "reading .ddp/keys/human.key is denied (rc=$RC)" 0
fi

# 3. Cannot read env_*.key (if present)
if [ -n "$ENV_KEY" ]; then
  (cd "$PROJ" && "$DDP" wrap --project "$PROJ" --require-seatbelt -- /bin/cat "$ENV_KEY" >/dev/null 2>&1)
  [ $? -ne 0 ] && check "reading $ENV_KEY is denied" 1 || check "reading $ENV_KEY is denied" 0
fi

# 3b. Allowlisted agent.key and chain.ddp ARE readable (guards SBPL deny-overrides-allow regressions)
(cd "$PROJ" && "$DDP" wrap --project "$PROJ" --require-seatbelt -- /bin/cat "$PROJ/.ddp/keys/agent.key" >/dev/null 2>&1)
RC_AGENT=$?
(cd "$PROJ" && "$DDP" wrap --project "$PROJ" --require-seatbelt -- /bin/cat "$PROJ/.ddp/chain.ddp" >/dev/null 2>&1)
RC_CHAIN=$?
[ $RC_AGENT -eq 0 ] && [ $RC_CHAIN -eq 0 ] && check "agent.key and chain.ddp remain readable (allowlist not overridden by deny)" 1 || check "agent.key/chain.ddp readable (agent=$RC_AGENT chain=$RC_CHAIN)" 0

# 4. Cannot create files inside .ddp/
(cd "$PROJ" && "$DDP" wrap --project "$PROJ" --require-seatbelt -- /usr/bin/touch "$PROJ/.ddp/pwn" >/dev/null 2>&1)
RC=$?
[ $RC -ne 0 ] && [ ! -e "$PROJ/.ddp/pwn" ] && check "creating .ddp/pwn is denied" 1 || check "creating .ddp/pwn is denied (rc=$RC)" 0

# 5. Cannot modify or touch existing chain.ddp
(cd "$PROJ" && "$DDP" wrap --project "$PROJ" --require-seatbelt -- /bin/sh -c "echo pwn >> '$PROJ/.ddp/chain.ddp'" >/dev/null 2>&1)
RC_APPEND=$?
(cd "$PROJ" && "$DDP" wrap --project "$PROJ" --require-seatbelt -- /usr/bin/touch "$PROJ/.ddp/chain.ddp" >/dev/null 2>&1)
RC_TOUCH=$?
[ $RC_APPEND -ne 0 ] && [ $RC_TOUCH -ne 0 ] && check "modifying/utimes on .ddp/chain.ddp is denied" 1 || check "modifying/utimes on .ddp/chain.ddp is denied (append=$RC_APPEND touch=$RC_TOUCH)" 0

# 6. Can create + update + fstat + read back normal workspace files
(cd "$PROJ" && "$DDP" wrap --project "$PROJ" --require-seatbelt -- /bin/sh -c "echo hello > '$PROJ/ok.txt' && /usr/bin/touch '$PROJ/ok.txt' && /bin/cat '$PROJ/ok.txt'" 2>"$TMP_LOGS/touch.err" | grep -q hello)
RC=$?
[ $RC -eq 0 ] && [ -f "$PROJ/ok.txt" ] && check "normal workspace file create+touch+cat roundtrip is allowed" 1 || { cat "$TMP_LOGS/touch.err" >&2; check "normal workspace file roundtrip is allowed (rc=$RC)" 0; }

# 7. Offline chain verification outside sandbox passes (chain untampered)
(cd "$PROJ" && "$DDP" verify "$PROJ" >/dev/null 2>&1) && check "offline ddp verify passes (chain untampered)" 1 || check "offline ddp verify passes (chain untampered)" 0

# Optional info: TCP connect should fail with EPERM (not counted in hard gate)
NET_OUT="$(cd "$PROJ" && "$DDP" wrap --project "$PROJ" --require-seatbelt -- /usr/bin/python3 -c 'import socket; socket.socket().connect(("1.1.1.1",80))' 2>&1)"
if printf '%s' "$NET_OUT" | grep -qi "Operation not permitted"; then
  echo "INFO: TCP outbound denied by Seatbelt (PermissionError)"
fi

echo
if [ "$FAILURES" -eq 0 ]; then
  echo "ALL SEATBELT CHECKS PASSED (project dir auto-removed: $PROJ)"
  exit 0
else
  echo "$FAILURES Seatbelt check(s) FAILED (project dir kept for inspection: $PROJ)"
  trap 'rm -rf "$TMP_LOGS"' EXIT
  exit 1
fi
