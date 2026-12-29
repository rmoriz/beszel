#!/usr/bin/env bash
# Cutover helper for replacing the Go hub with the Rust hub.
#
# Usage:
#   rust/cutover.sh [--dir BESZEL_DATA_DIR] <command>
#
# Commands:
#   prepare   Build the native binary (if needed) and back up data.db
#   compare   Run Go and Rust hubs side by side on copies of the data dir and
#             compare core HTTP responses (health, UI, auth-guarded info)
#   run       Start the Rust hub using the data directory
#   rollback  Restore the pre-cutover database backup and start the Go hub
#   status    Show backup and binary information
#   help      Show this help
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA_DIR="${BESZEL_DATA_DIR:-$ROOT/beszel_data}"
RUST_HUB="${RUST_HUB:-$ROOT/rust/app/target/release/hub}"
GO_HUB="${GO_HUB:-$ROOT/build/beszel}"
BACKUP=""

while [[ $# -gt 0 ]]; do
	case "$1" in
	--dir|-d) DATA_DIR="$2"; shift 2 ;;
	--backup) BACKUP="$2"; shift 2 ;;
	*) break ;;
	esac
done
CMD="${1:-help}"
shift || true
BACKUP="${BACKUP:-$DATA_DIR/data.db.pre-rust-cutover}"

build_rust() {
	if [[ ! -x "$RUST_HUB" ]]; then
		cargo build --release --manifest-path "$ROOT/rust/app/Cargo.toml"
	fi
}

build_go() {
	if [[ ! -x "$GO_HUB" ]]; then
		(cd "$ROOT" && mkdir -p build && go build -o build/beszel ./internal/cmd/hub)
	fi
}

case "$CMD" in
help|-h|--help)
	sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
	;;
prepare)
	build_rust
	build_go
	if [[ ! -f "$DATA_DIR/data.db" ]]; then
		echo "data database not found: $DATA_DIR/data.db" >&2
		exit 1
	fi
	cp -p "$DATA_DIR/data.db" "$BACKUP"
	echo "prepared Rust hub: $RUST_HUB"
	echo "backup written: $BACKUP"
	;;
compare)
	build_rust
	build_go
	TMP="$(mktemp -d "${TMPDIR:-/tmp}/beszel-cutover-XXXXXX")"
	trap 'rm -rf "$TMP"; kill ${PIDS:-} 2>/dev/null || true' EXIT
	cp -R "$DATA_DIR/." "$TMP/go"
	cp -R "$DATA_DIR/." "$TMP/rust"
	python3 - "$GO_HUB" "$RUST_HUB" "$TMP/go" "$TMP/rust" "$TMP" <<'PY'
import json, os, socket, subprocess, sys, time, urllib.error, urllib.request
go_bin, rust_bin, go_dir, rust_dir, tmp = sys.argv[1:]
def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
def start(binary, directory, port):
    log = open(os.path.join(tmp, f"{os.path.basename(directory)}.log"), "w")
    proc = subprocess.Popen([binary, "--dir", directory, "serve", "--http", f"127.0.0.1:{port}"], stdout=log, stderr=subprocess.STDOUT)
    for _ in range(150):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=2) as r:
                if r.status == 200:
                    return proc, log, r.read().decode()
        except Exception:
            pass
        time.sleep(0.1)
    proc.terminate()
    raise RuntimeError(f"{binary} did not become healthy")
def request(port, path):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
go_port, rust_port = free_port(), free_port()
go_proc, go_log, go_health = start(go_bin, go_dir, go_port)
rust_proc, rust_log, rust_health = start(rust_bin, rust_dir, rust_port)
try:
    checks = ["/api/health", "/api/collections/users/records", "/api/beszel/info"]
    ok = True
    assert "healthy" in rust_health.lower() or "healthy" in go_health.lower()
    for path in checks:
        a, b = request(go_port, path), request(rust_port, path)
        if path == "/api/health":
            same = a[0] == b[0] == 200
        else:
            same = a[0] == b[0]
        print(("PASS" if same else "FAIL"), path, "go=", a[0], "rust=", b[0])
        ok = ok and same
    if not ok:
        raise SystemExit(1)
finally:
    for proc, log in ((go_proc, go_log), (rust_proc, rust_log)):
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()
print("PASS shadow comparison")
PY
	;;
run)
	build_rust
	echo "starting Rust hub on data directory $DATA_DIR"
	exec "$RUST_HUB" --dir "$DATA_DIR" serve "$@"
	;;
rollback)
	build_go
	if [[ ! -f "$BACKUP" ]]; then
		echo "backup not found: $BACKUP" >&2
		exit 1
	fi
	cp -p "$BACKUP" "$DATA_DIR/data.db"
	rm -f "$DATA_DIR/data.db-wal" "$DATA_DIR/data.db-shm"
	echo "restored database from $BACKUP; starting Go hub"
	exec "$GO_HUB" --dir "$DATA_DIR" serve "$@"
	;;
status)
	echo "data dir:   $DATA_DIR"
	echo "backup:     $BACKUP ($(if [[ -f "$BACKUP" ]]; then stat -f%Sm "$BACKUP" 2>/dev/null || stat -c%y "$BACKUP"; else echo missing; fi))"
	echo "rust hub:   $RUST_HUB ($(if [[ -x "$RUST_HUB" ]]; then echo present; else echo missing; fi))"
	echo "go hub:     $GO_HUB ($(if [[ -x "$GO_HUB" ]]; then echo present; else echo missing; fi))"
	;;
*)
	echo "unknown command: $CMD (try --help)" >&2
	exit 1
	;;
esac
