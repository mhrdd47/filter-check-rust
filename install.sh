#!/usr/bin/env bash
# filter-check-rust installer
# One-line install (after the repo is published):
#   curl -fsSL https://raw.githubusercontent.com/mhrdd47/filter-check-rust/main/install.sh | sudo bash
set -euo pipefail
REPO="mhrdd47/filter-check-rust"
BIN_NAME="filter-check"
INSTALL_PATH="/usr/local/bin/${BIN_NAME}"
if [ "$(id -u)" -ne 0 ]; then echo "Please run as root (sudo)." >&2; exit 1; fi
command -v curl >/dev/null || { echo "curl is required: apt install curl" >&2; exit 1; }
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ASSET="filter-check-linux-amd64" ;;
  aarch64|arm64) ASSET="filter-check-linux-arm64" ;;
  *) ASSET="" ;;
esac
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
installed=0
if [ -n "$ASSET" ]; then
  echo "Looking for prebuilt binary (${ASSET}) in the latest release..."
  if curl -fsSL -o "$TMP/$ASSET" "https://github.com/${REPO}/releases/latest/download/${ASSET}"; then
    # A prebuilt was downloaded: verification is fail-closed. Any failure
    # below aborts; we never install an unverified binary and never fall
    # back to source after a verification failure.
    if ! curl -fsSL -o "$TMP/checksums.txt" "https://github.com/${REPO}/releases/latest/download/checksums.txt"; then
      echo "Error: checksums.txt missing from release - refusing to install unverified binary." >&2; exit 1
    fi
    if [ ! -s "$TMP/checksums.txt" ]; then
      echo "Error: checksums.txt is empty - aborting." >&2; exit 1
    fi
    expected="$(awk -v f="$ASSET" '$2 == f || $2 == "*"f {print $1}' "$TMP/checksums.txt" | head -n1)"
    if [ -z "$expected" ]; then
      echo "Error: ${ASSET} not found in checksums.txt - aborting." >&2; exit 1
    fi
    case "$expected" in
      *[!0-9a-fA-F]*|"") echo "Error: malformed checksum entry - aborting." >&2; exit 1 ;;
    esac
    if [ "${#expected}" -ne 64 ]; then
      echo "Error: malformed checksum (not sha256) - aborting." >&2; exit 1
    fi
    if command -v sha256sum >/dev/null; then
      actual="$(sha256sum "$TMP/$ASSET" | awk '{print $1}')"
    elif command -v shasum >/dev/null; then
      actual="$(shasum -a 256 "$TMP/$ASSET" | awk '{print $1}')"
    else
      echo "Error: no sha256sum/shasum available to verify download - aborting." >&2; exit 1
    fi
    if [ "$actual" != "$expected" ]; then echo "Checksum mismatch - aborting." >&2; exit 1; fi
    echo "Checksum verified (sha256)."
    install -m 755 "$TMP/$ASSET" "$INSTALL_PATH"; installed=1
  else
    echo "No prebuilt binary in latest release; will build from source."
  fi
fi
if [ "$installed" -eq 0 ]; then
  echo "No prebuilt binary; building from source (needs cargo/rustc)..."
  command -v cargo >/dev/null || { echo "cargo not found. Install Rust: https://rustup.rs" >&2; exit 1; }
  curl -fsSL "https://github.com/${REPO}/archive/refs/heads/main.tar.gz" -o "$TMP/src.tar.gz"
  tar -xzf "$TMP/src.tar.gz" -C "$TMP"
  (cd "$TMP/filter-check-rust-main" && cargo build --release)
  install -m 755 "$TMP/filter-check-rust-main/target/release/filter-check-rust" "$INSTALL_PATH"
fi
echo "Installed: ${INSTALL_PATH}"
echo "Run: sudo filter-check"
