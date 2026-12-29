#!/usr/bin/env bash
# Runs the Go reference hub binary for CLI recordings.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIN="${BESZEL_HUB_BIN:-$ROOT/build/beszel}"
if [[ ! -x "$BIN" ]]; then
	if [[ ! -f "$ROOT/internal/site/dist/index.html" ]]; then
		(cd "$ROOT/internal/site" && bun install && bun run build) >&2
	fi
	(cd "$ROOT" && mkdir -p build && go build -o "$BIN" ./internal/cmd/hub) >&2
fi
exec "$BIN" "$@"
