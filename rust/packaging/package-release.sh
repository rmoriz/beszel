#!/usr/bin/env bash
# Package hub/agent release binaries for one target and write SHA256SUMS.
# Usage:
#   package-release.sh --target TARGET --hub-bin PATH --agent-bin PATH --out DIR
set -euo pipefail
TARGET=""
HUB_BIN=""
AGENT_BIN=""
OUT=""
while [[ $# -gt 0 ]]; do
	case "$1" in
	--target) TARGET="$2"; shift 2 ;;
	--hub-bin) HUB_BIN="$2"; shift 2 ;;
	--agent-bin) AGENT_BIN="$2"; shift 2 ;;
	--out) OUT="$2"; shift 2 ;;
	*) echo "unknown argument: $1" >&2; exit 1 ;;
	esac
done
if [[ -z "$TARGET" || -z "$OUT" ]]; then
	echo "--target and --out are required" >&2
	exit 1
fi
mkdir -p "$OUT"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
EXT=""
IS_ZIP=0
if [[ "$TARGET" == *windows* ]]; then EXT=".exe"; IS_ZIP=1; fi
package_one() {
	local src="$1" name="$2"
	[[ -n "$src" && -f "$src" ]] || { echo "missing binary: $src" >&2; exit 1; }
	local staged="$TMP/$name$EXT"
	cp "$src" "$staged"
	chmod +x "$staged"
	if [[ "$IS_ZIP" == "1" ]]; then
		python3 - "$staged" "$OUT/$name.zip" "$name$EXT" <<'PY'
import sys, zipfile
src, dst, arc = sys.argv[1:]
with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as z:
    z.write(src, arc)
PY
	else
		tar -czf "$OUT/$name.tar.gz" -C "$TMP" "$name$EXT"
	fi
}
[[ -n "$HUB_BIN" ]] && package_one "$HUB_BIN" "beszel-$TARGET"
[[ -n "$AGENT_BIN" ]] && package_one "$AGENT_BIN" "beszel-agent-$TARGET"
cd "$OUT"
if command -v sha256sum >/dev/null 2>&1; then
	sha256sum *.tar.gz *.zip 2>/dev/null > SHA256SUMS || true
else
	shasum -a 256 *.tar.gz *.zip 2>/dev/null > SHA256SUMS || true
fi
ls -1
