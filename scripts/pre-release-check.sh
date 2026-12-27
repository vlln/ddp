#!/usr/bin/env bash
# Local pre-release verification gate. Run in a normal Terminal before pushing a v* tag.
#
# CI policy: ci.yml runs ubuntu-latest on master push/PR (macos-latest manual-only); release.yml runs on v* tags or manual dispatch.
# This script proves locally everything it can prove without cloud runners, leaving
# CI responsible only for clean-runner multi-arch packaging and release publishing.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

TAG=""
SKIP_FORMAL=0
SKIP_SEATBELT=0
WITH_LINUX_VM=0
ALLOW_DIRTY=0
VM_NAME="${DDP_LINUX_VM:-ddp-linux}"
START_TS="$(date +%s)"

usage() {
  cat <<'EOF'
Usage: scripts/pre-release-check.sh [options]

Options:
  --tag vX.Y.Z      Require tag format vX.Y.Z and match Cargo.toml version (and CHANGELOG via release-check)
  --with-linux-vm   Also sync a clean source snapshot to an OrbStack Linux VM and run Linux tests + static musl checks
  --vm NAME         OrbStack VM name for --with-linux-vm (default: ddp-linux, or env DDP_LINUX_VM)
  --skip-formal     Skip TLC model checks and Rust -> TLC trace checking
  --skip-seatbelt   Skip live macOS Seatbelt verification (not recommended on macOS)
  --allow-dirty     Allow uncommitted or untracked files (for testing the script itself, NOT before tagging)
  -h, --help        Show this help

Environment:
  JAVA_HOME         Optional JDK path used for TLC (otherwise auto-detected from PATH or macOS java_home)
  TLA2TOOLS_JAR     Optional path to tla2tools.jar (otherwise checked in formal/, /tmp, or downloaded to ${TMPDIR:-/tmp})

Examples:
  # Full local gate on macOS, run in a normal Terminal:
  scripts/pre-release-check.sh --tag v0.4.2

  # Include Linux tests + musl static binary verification in OrbStack VM:
  scripts/pre-release-check.sh --tag v0.4.2 --with-linux-vm
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --tag)
      [ $# -ge 2 ] || { echo "ERROR: --tag requires a value" >&2; exit 64; }
      TAG="$2"; shift 2 ;;
    --vm)
      [ $# -ge 2 ] || { echo "ERROR: --vm requires a value" >&2; exit 64; }
      VM_NAME="$2"; shift 2 ;;
    --skip-formal) SKIP_FORMAL=1; shift ;;
    --skip-seatbelt) SKIP_SEATBELT=1; shift ;;
    --with-linux-vm) WITH_LINUX_VM=1; shift ;;
    --allow-dirty) ALLOW_DIRTY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown option '$1'" >&2; usage >&2; exit 64 ;;
  esac
done

step() { printf '\n==> %s\n' "$*"; }

# Temp dirs cleaned up on any exit.
TMP_DIRS=""
cleanup() {
  for d in $TMP_DIRS; do
    [ -d "$d" ] && rm -rf "$d"
  done
}
trap cleanup EXIT

TMP_DIRS="$(mktemp -d "${TMPDIR:-/tmp}/ddp-pre-release.XXXXXX")"
mkdir -p "$TMP_DIRS/logs"

# 1. Git cleanliness & tag/version consistency
step "1/8 Git tree & tag consistency"
if [ "$ALLOW_DIRTY" -eq 0 ]; then
  if ! git diff --quiet || ! git diff --cached --quiet; then
    echo "ERROR: working tree or index has uncommitted changes. Commit first (or pass --allow-dirty to test)." >&2
    git status --short >&2
    exit 1
  fi
  UNTRACKED="$(git ls-files --others --exclude-standard)"
  if [ -n "$UNTRACKED" ]; then
    echo "ERROR: untracked files exist locally (they would NOT be included in a pushed tag):" >&2
    printf '%s\n' "$UNTRACKED" >&2
    exit 1
  fi
  echo "OK: clean working tree, index, and no untracked files"
else
  echo "WARN: --allow-dirty set; skipping git cleanliness enforcement"
fi

CARGO_VER="$(grep -m1 '^version = ' Cargo.toml | cut -d'"' -f2)"
if [ -n "$TAG" ]; then
  if ! printf '%s' "$TAG" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$'; then
    echo "ERROR: --tag must match vX.Y.Z (got '$TAG')" >&2
    exit 64
  fi
  if [ "$TAG" != "v$CARGO_VER" ]; then
    echo "ERROR: tag '$TAG' != Cargo.toml version 'v$CARGO_VER'" >&2
    exit 1
  fi
  echo "OK: tag $TAG matches Cargo.toml version $CARGO_VER"
fi

# 2. Release & compatibility sunset gate
step "2/8 release-check.py --release"
python3 scripts/release-check.py --release

# 3. Format, clippy, tests, release build
step "3/8 cargo fmt --all -- --check"
cargo fmt --all -- --check

step "4/8 cargo clippy --all-targets --locked -- -D warnings"
cargo clippy --all-targets --locked -- -D warnings

step "5/8 cargo test --locked"
cargo test --locked

step "6/8 cargo build --release --locked"
cargo build --release --locked

# 7. Live macOS Seatbelt verification
step "7/8 Live macOS Seatbelt verification"
if [ "$(uname -s)" != "Darwin" ]; then
  echo "SKIP: not on macOS"
elif [ "$SKIP_SEATBELT" -eq 1 ]; then
  echo "SKIP: --skip-seatbelt passed"
else
  if DDP_BIN="$REPO_ROOT/target/release/ddp" bash scripts/verify-seatbelt-macos.sh; then
    :
  else
    RC=$?
    if [ "$RC" -eq 2 ]; then
      echo "ERROR: Seatbelt could not be probed because this shell is itself sandboxed (nested sandbox-exec denied)." >&2
      echo "Re-run this script in a normal Terminal app, or explicitly pass --skip-seatbelt." >&2
    else
      echo "ERROR: live Seatbelt verification failed (exit $RC)" >&2
    fi
    exit "$RC"
  fi
fi

# 8. Formal TLC model check + Rust trace check
step "8/8 Formal TLC model checks & Rust trace check"
if [ "$SKIP_FORMAL" -eq 1 ]; then
  echo "SKIP: --skip-formal passed"
else
  JAVA_BIN=""
  if [ -n "${JAVA_HOME:-}" ] && [ -x "${JAVA_HOME}/bin/java" ]; then
    JAVA_BIN="${JAVA_HOME}/bin/java"
  elif command -v java >/dev/null 2>&1 && java -version >/dev/null 2>&1; then
    JAVA_BIN="$(command -v java)"
  elif [ "$(uname -s)" = "Darwin" ] && /usr/libexec/java_home >/dev/null 2>&1; then
    JAVA_BIN="$(/usr/libexec/java_home)/bin/java"
  fi

  if [ -z "$JAVA_BIN" ] || [ ! -x "$JAVA_BIN" ]; then
    echo "ERROR: Java runtime not found. Install JDK 17+ (e.g. 'brew install openjdk@17') or pass --skip-formal." >&2
    exit 1
  fi
  JAVA_DIR="$(cd "$(dirname "$JAVA_BIN")" && pwd)"
  export PATH="$JAVA_DIR:$PATH"
  echo "Using Java: $JAVA_DIR/java"

  TLA_VERSION="${TLA2TOOLS_VERSION:-v1.8.0}"
  TLA_SHA256="${TLA2TOOLS_SHA256:-9b36e67cd0e1200c7c9cb7cb33ee3b23ace9df55d15e90a9a939f04a5a771ea1}"
  DOWNLOADED_JAR=0
  JAR="${TLA2TOOLS_JAR:-}"
  if [ -z "$JAR" ] || [ ! -f "$JAR" ]; then
    if [ -f formal/tla2tools.jar ]; then
      JAR="$REPO_ROOT/formal/tla2tools.jar"
    elif [ -f /tmp/tla2tools.jar ]; then
      JAR="/tmp/tla2tools.jar"
    else
      JAR="${TMPDIR:-/tmp}/tla2tools.jar"
      if [ ! -f "$JAR" ]; then
        echo "Downloading tla2tools.jar (${TLA_VERSION}) to $JAR ..."
        curl -fsSL -o "$JAR" \
          "https://github.com/tlaplus/tlaplus/releases/download/${TLA_VERSION}/tla2tools.jar"
        DOWNLOADED_JAR=1
      fi
    fi
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_SHA="$(sha256sum "$JAR" | awk '{print $1}')"
  else
    ACTUAL_SHA="$(shasum -a 256 "$JAR" | awk '{print $1}')"
  fi
  if [ "$ACTUAL_SHA" != "$TLA_SHA256" ]; then
    if [ "$DOWNLOADED_JAR" -eq 1 ]; then
      rm -f "$JAR"
    fi
    echo "ERROR: tla2tools.jar SHA-256 mismatch at $JAR (expected $TLA_SHA256, got $ACTUAL_SHA)" >&2
    exit 1
  fi
  export TLA2TOOLS_JAR="$JAR"
  echo "Using tla2tools.jar: $JAR"

  # Run TLC in an isolated scratch dir so formal/states/ never dirties the repo.
  TLC_WORK="$TMP_DIRS/tlc"
  mkdir -p "$TLC_WORK"
  cp formal/*.tla formal/*.cfg "$TLC_WORK/"
  (
    cd "$TLC_WORK"
    "$JAVA_BIN" -XX:+UseParallelGC -cp "$JAR" tlc2.TLC \
      -workers auto -cleanup -config DDPLayer2Slice.cfg DDPLayer2Slice.tla \
      > "$TMP_DIRS/logs/tlc-slice.log" 2>&1 || {
        tail -n 40 "$TMP_DIRS/logs/tlc-slice.log" >&2
        echo "ERROR: DDPLayer2Slice TLC check failed" >&2
        exit 1
      }
    grep -E "Model checking completed|states generated|distinct states found" "$TMP_DIRS/logs/tlc-slice.log" | tail -n 3 || true

    "$JAVA_BIN" -XX:+UseParallelGC -cp "$JAR" tlc2.TLC \
      -workers auto -cleanup -config DDPFenceCrash.cfg DDPFenceCrash.tla \
      > "$TMP_DIRS/logs/tlc-fence.log" 2>&1 || {
        tail -n 40 "$TMP_DIRS/logs/tlc-fence.log" >&2
        echo "ERROR: DDPFenceCrash TLC check failed" >&2
        exit 1
      }
    grep -E "Model checking completed|states generated|distinct states found" "$TMP_DIRS/logs/tlc-fence.log" | tail -n 3 || true
  )
  echo "PASS: TLC exhaustive model checks (DDPLayer2Slice, DDPFenceCrash)"

  python3 scripts/trace-check.py
fi

# Optional: Linux tests + static musl binary verification in an OrbStack VM
if [ "$WITH_LINUX_VM" -eq 1 ]; then
  step "Extra: OrbStack Linux VM tests & static musl check ($VM_NAME)"
  if ! command -v orb >/dev/null 2>&1; then
    echo "ERROR: 'orb' CLI not found on host; cannot run --with-linux-vm" >&2
    exit 1
  fi
  MAC_SRC="/mnt/mac$REPO_ROOT"
  orb -m "$VM_NAME" bash -s -- "$MAC_SRC" <<'VMEOF'
set -euo pipefail
SRC="$1"
DEST="${DDP_VM_DEST:-$HOME/.cache/ddp-pre-release/src}"
if [ ! -f "$SRC/Cargo.toml" ]; then
  echo "ERROR: repo not visible inside VM at $SRC" >&2
  exit 1
fi
mkdir -p "$DEST"
echo "Syncing clean source snapshot from $SRC to $DEST ..."
(cd "$SRC" && tar --exclude=./target --exclude=./.git --exclude=./.ddp --exclude=./formal/states -cf - .) \
  | (cd "$DEST" && tar --warning=no-timestamp -xf -)
cd "$DEST"
export PATH="$HOME/.cargo/bin:$PATH"
python3 scripts/release-check.py --release
cargo clippy --offline --all-targets --locked -- -D warnings
cargo test --offline --locked

case "$(uname -m)" in
  aarch64) MUSL="aarch64-unknown-linux-musl" ;;
  x86_64)  MUSL="x86_64-unknown-linux-musl" ;;
  *) echo "ERROR: unsupported VM arch $(uname -m)" >&2; exit 1 ;;
esac
if ! rustup target list --installed | grep -qx "$MUSL"; then
  rustup target add "$MUSL"
fi
cargo build --release --locked --target "$MUSL"
BIN="target/$MUSL/release/ddp"
readelf -h "$BIN" >/dev/null
if readelf -lW "$BIN" | grep -q INTERP || readelf -dW "$BIN" 2>/dev/null | grep -q NEEDED; then
  echo "ERROR: $MUSL binary is not statically linked" >&2
  exit 1
fi
"$BIN" --version
echo "PASS: Linux tests and static $MUSL binary (zero INTERP / zero NEEDED)"
VMEOF
fi

END_TS="$(date +%s)"
printf '\nALL LOCAL PRE-RELEASE CHECKS PASSED in %d min %d sec.\n' \
  "$(( (END_TS - START_TS) / 60 ))" "$(( (END_TS - START_TS) % 60 ))"
if [ -n "$TAG" ]; then
  cat <<EOF
Next steps (only after committing and confirming git status is clean):
  git tag -a "$TAG" -m "$TAG"
  git push origin master
  git push origin "$TAG"
EOF
fi
