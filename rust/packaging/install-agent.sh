#!/usr/bin/env bash
# Install the native Rust Beszel agent from GitHub release assets.
# Usage: install-agent.sh [--version vX.Y.Z] [--bin-dir DIR] [--service]
set -euo pipefail
REPO="${BESZEL_REPO:-henrygd/beszel}"
RELEASES_BASE="${BESZEL_DOWNLOAD_BASE:-https://github.com/$REPO/releases}"
VERSION="${BESZEL_VERSION:-latest}"
BIN_DIR="${BIN_DIR:-/usr/local/bin}"
INSTALL_SERVICE=0
while [[ $# -gt 0 ]]; do
	case "$1" in
	--version) VERSION="$2"; shift 2 ;;
	--bin-dir) BIN_DIR="$2"; shift 2 ;;
	--service) INSTALL_SERVICE=1; shift ;;
	*) echo "unknown argument: $1" >&2; exit 1 ;;
	esac
done
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$OS:$ARCH" in
	linux:x86_64|linux:amd64) TARGET="x86_64-unknown-linux-gnu" ;;
	linux:aarch64|linux:arm64) TARGET="aarch64-unknown-linux-gnu" ;;
	darwin:arm64) TARGET="aarch64-apple-darwin" ;;
	darwin:x86_64) TARGET="x86_64-apple-darwin" ;;
	*) echo "unsupported platform: $OS/$ARCH (use the PowerShell/Go install scripts on Windows)" >&2; exit 1 ;;
esac
if [[ "$VERSION" == "latest" ]]; then
	URL="$RELEASES_BASE/latest/download/beszel-agent-${TARGET}.tar.gz"
else
	URL="$RELEASES_BASE/download/$VERSION/beszel-agent-${TARGET}.tar.gz"
fi
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
curl -fsSL "$URL" -o "$TMP/agent.tar.gz"
tar -xzf "$TMP/agent.tar.gz" -C "$TMP"
mkdir -p "$BIN_DIR"
install -m 0755 "$TMP/beszel-agent-${TARGET}" "$BIN_DIR/beszel-agent"
if [[ "$INSTALL_SERVICE" == "1" ]] && command -v systemctl >/dev/null 2>&1; then
	useradd --system --home-dir /var/lib/beszel-agent --shell /usr/sbin/nologin beszel-agent 2>/dev/null || true
	install -d -o beszel-agent -g beszel-agent /var/lib/beszel-agent
	cat > /etc/systemd/system/beszel-agent.service <<EOF
[Unit]
Description=Beszel Agent (Rust)
After=network-online.target
Wants=network-online.target
[Service]
User=beszel-agent
EnvironmentFile=/etc/beszel-agent.env
ExecStart=$BIN_DIR/beszel-agent
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
	systemctl daemon-reload
	systemctl enable --now beszel-agent.service
fi
echo "installed beszel-agent to $BIN_DIR/beszel-agent"
