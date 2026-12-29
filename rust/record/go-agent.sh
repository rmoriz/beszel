#!/usr/bin/env bash
# Runs the Go reference agent binary for CLI recordings.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIN="${BESZEL_AGENT_BIN:-$ROOT/build/beszel-agent}"
if [[ ! -x "$BIN" ]]; then
	(cd "$ROOT" && mkdir -p build && go build -o "$BIN" ./internal/cmd/agent) >&2
fi
exec "$BIN" "$@"
