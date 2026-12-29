#!/usr/bin/env bash
# Install the native Rust Beszel hub binary from GitHub release assets.
# Usage: install-hub.sh [--version vX.Y.Z] [--bin-dir DIR]
set -euo pipefail
REPO="${BESZEL_REPO:-henrygd/beszel}"
RELEASES_BASE="${BESZEL_DOWNLOAD_BASE:-https://github.com/$REPO/releases}"
VERSION="${BESZEL_VERSION:-latest}"
BIN_DIR="${BIN_DIR:-/usr/local/bin}"
while [[ $# -gt 0 ]]; do
	case "$1" in
	--version) VERSION="$2"; shift 2 ;;
	--bin-dir) BIN_DIR="$2"; shift 2 ;;
	*) echo "unknown argument: $1" >&2; exit 1 ;;
	esac
done
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$OS" in
	linux) TARGET="x86_64-unknown-linux-gnu" ;;
	darwin) TARGET="aarch64-apple-darwin" ;;
	*) echo "unsupported OS: $OS" >&2; exit 1 ;;
esac
if [[ "$OS" == "linux" && "$ARCH" == "aarch64" ]]; then TARGET="aarch64-unknown-linux-gnu"; fi
if [[ "$OS" == "darwin" && "$ARCH" == "x86_64" ]]; then TARGET="x86_64-apple-darwin"; fi
if [[ "$VERSION" == "latest" ]]; then
	URL="$RELEASES_BASE/latest/download/beszel-${TARGET}.tar.gz"
else
	URL="$RELEASES_BASE/download/$VERSION/beszel-${TARGET}.tar.gz"
fi
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
curl -fsSL "$URL" -o "$TMP/hub.tar.gz"
tar -xzf "$TMP/hub.tar.gz" -C "$TMP"
mkdir -p "$BIN_DIR"
install -m 0755 "$TMP/beszel-${TARGET}" "$BIN_DIR/beszel"
echo "installed beszel hub to $BIN_DIR/beszel"
