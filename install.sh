#!/usr/bin/env sh
# ddp installer (modeled on RTK's install.sh)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/vlln/ddp/master/install.sh | sh
# Env:
#   DDP_VERSION=v0.4.1       pin release tag (default: latest GitHub release)
#   DDP_INSTALL_DIR=...      install directory (default: $HOME/.local/bin)
#   DDP_SKIP_CHECKSUM=1      skip SHA-256 verification (NOT RECOMMENDED)
set -eu

REPO="${DDP_REPO:-vlln/ddp}"
BINARY_NAME="ddp"
INSTALL_DIR="${DDP_INSTALL_DIR:-$HOME/.local/bin}"
RELEASE_BASE="${DDP_RELEASE_BASE_URL:-https://github.com/${REPO}/releases}"

info() { printf '\033[0;32m[INFO]\033[0m %s\n' "$1"; }
warn() { printf '\033[0;33m[WARN]\033[0m %s\n' "$1"; }
error() { printf '\033[0;31m[ERROR]\033[0m %s\n' "$1" >&2; exit 1; }

detect_target() {
    case "$(uname -s)" in
        Linux*)  os="linux" ;;
        Darwin*) os="darwin" ;;
        *)       error "Unsupported OS: $(uname -s) (use cargo install --git https://github.com/${REPO} on other platforms)" ;;
    esac
    case "$(uname -m)" in
        x86_64|amd64)  arch="x86_64" ;;
        arm64|aarch64) arch="aarch64" ;;
        *)             error "Unsupported architecture: $(uname -m)" ;;
    esac

    # All Linux release tarballs are built statically against musl (zero glibc version dependency).
    if [ "$os" = "linux" ]; then
        TARGET="${arch}-unknown-linux-musl"
    else
        TARGET="${arch}-apple-darwin"
    fi
    ARCHIVE_EXT="tar.gz"
}

is_valid_version() {
    printf '%s\n' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$'
}

get_latest_version() {
    # Prefer the 302 redirect on /releases/latest (does not consume GitHub API quota).
    VERSION="$(curl -fsSI "${RELEASE_BASE}/latest" 2>/dev/null \
        | grep -i '^location:' | sed -E 's|.*/tag/([^[:space:]]+).*|\1|' | tr -d '\r' | tail -n 1 || true)"
    if [ -z "$VERSION" ]; then
        VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
            | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1 || true)"
    fi
    [ -n "$VERSION" ] || error "Cannot determine latest version (set DDP_VERSION=vX.Y.Z explicitly)"
    is_valid_version "$VERSION" || error "Invalid release version returned by remote: ${VERSION}"
}

verify_checksum() {
    file="$1"
    name="$2"
    if [ "${DDP_SKIP_CHECKSUM:-0}" = "1" ]; then
        warn "DDP_SKIP_CHECKSUM=1 set — SKIPPING checksum verification (NOT RECOMMENDED)"
        return 0
    fi
    expected="$(awk -v n="$name" '($2 == n || $2 == "*"n) {print $1; exit}' "${CHECKSUMS}" || true)"
    [ -n "$expected" ] || error "checksum for ${name} not found in checksums.txt — refusing to install"
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$file" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$file" | awk '{print $1}')"
    else
        error "Neither sha256sum nor shasum is available — cannot verify checksum"
    fi
    [ "$expected" = "$actual" ] || error "checksum mismatch for ${name}! expected=${expected} actual=${actual}"
    info "SHA-256 checksum verified."
}

main() {
    detect_target
    if [ "${DDP_VERSION:-}" != "" ]; then
        if ! is_valid_version "$DDP_VERSION"; then
            error "Invalid DDP_VERSION format: ${DDP_VERSION} (expected vX.Y.Z)"
        fi
        VERSION="$DDP_VERSION" 
        info "Pinned version: $VERSION"
    else
        get_latest_version
        info "Latest version: $VERSION"
    fi
    info "Target: ${TARGET}"

    TEMP_DIR="$(mktemp -d)"
    trap 'rm -rf "$TEMP_DIR"' EXIT INT TERM

    ASSET_NAME="ddp-${TARGET}.${ARCHIVE_EXT}"
    CHECKSUMS="${TEMP_DIR}/checksums.txt"
    ARCHIVE="${TEMP_DIR}/${ASSET_NAME}"

    info "Downloading checksums.txt..."
    curl -fsSL "${RELEASE_BASE}/download/${VERSION}/checksums.txt" -o "$CHECKSUMS" \
        || error "Failed to download checksums.txt (release may still be building)"

    info "Downloading ${ASSET_NAME}..."
    curl -fsSL "${RELEASE_BASE}/download/${VERSION}/${ASSET_NAME}" -o "$ARCHIVE" \
        || error "Failed to download ${ASSET_NAME}"

    verify_checksum "$ARCHIVE" "$ASSET_NAME"

    # CWE-22 path traversal guard: reject absolute or parent-escaping archive members.
    if tar -tzf "$ARCHIVE" | grep -qE '^/|(^|/)\.\.(/|$)'; then
        error "Archive contains unsafe paths — refusing to extract"
    fi

    tar -xzf "$ARCHIVE" -C "$TEMP_DIR" "$BINARY_NAME"
    [ -f "${TEMP_DIR}/${BINARY_NAME}" ] && [ ! -L "${TEMP_DIR}/${BINARY_NAME}" ] \
        || error "Archive does not contain regular file '${BINARY_NAME}'"

    mkdir -p "$INSTALL_DIR"
    DEST_TMP="$(mktemp "${INSTALL_DIR}/.${BINARY_NAME}.tmp.XXXXXX")"
    cp "${TEMP_DIR}/${BINARY_NAME}" "$DEST_TMP"
    chmod 755 "$DEST_TMP"
    mv -f "$DEST_TMP" "${INSTALL_DIR}/${BINARY_NAME}"

    info "Installed to ${INSTALL_DIR}/${BINARY_NAME}"
    "${INSTALL_DIR}/${BINARY_NAME}" --version >/dev/null \
        || error "Installed binary failed to run on this system"

    case ":$PATH:" in
        *":${INSTALL_DIR}:"*) info "Done. Run 'ddp --help' to get started." ;;
        *)
            warn "${INSTALL_DIR} is not in your PATH. Add it with:"
            warn "  export PATH=\"${INSTALL_DIR}:\$PATH\""
            info "Done. Run '${INSTALL_DIR}/ddp --help' to get started."
            ;;
    esac
}

main "$@"
