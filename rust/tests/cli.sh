#!/usr/bin/env bash
# Smoke tests for the native hub/agent CLIs. Uses release binaries from
# rust/{app,agent}/target/release (builds if Cargo.toml is newer).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HUB="$ROOT/rust/app/target/release/hub"
AGENT="$ROOT/rust/agent/target/release/beszel-agent"
FETCH="$ROOT/rust/agent/target/release/fetchsmartctl"

if [[ ! -x "$HUB" ]]; then
	cargo build --release --manifest-path "$ROOT/rust/app/Cargo.toml"
fi
if [[ ! -x "$AGENT" || ! -x "$FETCH" ]]; then
	cargo build --release --manifest-path "$ROOT/rust/agent/Cargo.toml"
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/beszel-cli-test-XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

out="$("$HUB" --version)"
[[ "$out" == beszel\ version* ]]
out="$("$HUB" --help)"
[[ "$out" == *superuser* ]]
[[ "$out" == *migrate* ]]

[[ "$("$HUB" --dir "$TMP/hub" superuser create admin@example.com password123)" == *"Successfully created new superuser"* ]]
[[ "$("$HUB" --dir "$TMP/hub" superuser update admin@example.com password456)" == *"Successfully changed superuser"* ]]
[[ "$("$HUB" --dir "$TMP/hub" superuser upsert other@example.com password789)" == *"Successfully saved superuser"* ]]
[[ "$("$HUB" --dir "$TMP/hub" superuser delete other@example.com)" == *"Successfully deleted superuser"* ]]
[[ "$("$HUB" --dir "$TMP/hub" migrate status)" == *"migrations recorded"* ]]
test "$(sqlite3 "$TMP/hub/data.db" "SELECT COUNT(*) FROM _superusers WHERE email='admin@example.com'")" = "1"

out="$("$AGENT" --version)"
[[ "$out" == beszel-agent\ * ]]
out="$("$AGENT" --help)"
[[ "$out" == *fingerprint* ]]
out="$("$AGENT" help)"
[[ "$out" == *health* ]]
BESZEL_AGENT_DATA_DIR="$TMP/agent" "$AGENT" fingerprint view >/dev/null
[[ "$(BESZEL_AGENT_DATA_DIR="$TMP/agent" "$AGENT" fingerprint reset)" == *"Fingerprint reset"* ]]

# fetchsmartctl skips an existing non-empty destination.
printf 'existing' > "$TMP/smartctl.exe"
[[ "$("$FETCH" -url https://invalid.example/smartctl.exe -out "$TMP/smartctl.exe")" == *"already present"* ]]
if "$FETCH" -out "$TMP/missing.exe" >/dev/null 2>&1; then
	echo "fetchsmartctl should fail without -url" >&2
	exit 1
fi

echo "PASS cli smoke tests"
