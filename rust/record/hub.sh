#!/usr/bin/env bash
# Starts the original Beszel hub for recording and replay of whole-app cases.
# The recorder provides the port in PORT; the data directory comes from
# BESZEL_DATA_DIR or the --fresh snapshot copied into the working directory.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

BIN="${BESZEL_HUB_BIN:-$ROOT/build/beszel}"
if [[ ! -x "$BIN" ]]; then
	if [[ ! -f "$ROOT/internal/site/dist/index.html" ]]; then
		(cd "$ROOT/internal/site" && bun install && bun run build) >&2
	fi
	(cd "$ROOT" && mkdir -p build && go build -o "$BIN" ./internal/cmd/hub) >&2
fi

DIR="${BESZEL_DATA_DIR:-rust/record/hub-data}"
exec bash "$SCRIPT_DIR/with-smtp-forward.sh" "$BIN" --dir "$DIR" serve --http "127.0.0.1:${PORT:-8090}"
