#!/usr/bin/env bash
# Build missing binaries and run the Go <-> Rust interop matrix.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ ! -x "$ROOT/build/beszel" ]]; then
	(cd "$ROOT" && go build -o build/beszel ./internal/cmd/hub)
fi
if [[ ! -x "$ROOT/build/beszel-agent" ]]; then
	(cd "$ROOT" && go build -o build/beszel-agent ./internal/cmd/agent)
fi
if [[ ! -x "$ROOT/rust/app/target/release/hub" ]]; then
	cargo build --release --manifest-path "$ROOT/rust/app/Cargo.toml"
fi
if [[ ! -x "$ROOT/rust/agent/target/release/beszel-agent" ]]; then
	cargo build --release --manifest-path "$ROOT/rust/agent/Cargo.toml"
fi
exec python3 "$ROOT/rust/interop.py"
