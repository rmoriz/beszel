# Native Rust Beszel

The Rust workspace is the native port of the Beszel hub, agent and
`fetchsmartctl` build tool.

## Build and test

```sh
# Web UI assets embedded by the hub
bun install --no-save --cwd internal/site
bun run --cwd internal/site build
mkdir -p rust/app/dist && cp -R internal/site/dist/. rust/app/dist/

cargo fmt --manifest-path rust/app/Cargo.toml -- --check
cargo clippy --manifest-path rust/app/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path rust/app/Cargo.toml
cargo build --release --manifest-path rust/app/Cargo.toml

cargo test --manifest-path rust/agent/Cargo.toml
cargo build --release --manifest-path rust/agent/Cargo.toml

rust-anything app replay . --build "bash rust/record/with-smtp-forward.sh $PWD/rust/app/target/release/hub"
rust-anything app drift . --build "bash rust/record/with-smtp-forward.sh $PWD/rust/app/target/release/hub"
rust-anything app replay rust/cli-cases/hub --build "$PWD/rust/app/target/release/hub"
rust-anything app replay rust/cli-cases/agent --build "$PWD/rust/agent/target/release/beszel-agent"
GOOS=linux rust-anything obligations . --check
```

Additional verification scripts:

- `rust/interop.sh` — Go <-> Rust hub/agent WebSocket + SSH interop and Go data
  directory migration.
- `rust/tests/cli.sh` — hub/agent/fetchsmartctl CLI smoke tests.
- `rust/cutover.sh` — prepare/compare/run/rollback helper for replacing a Go hub.

## Packaging

- `rust/packaging/Dockerfile.hub`, `Dockerfile.agent`
- `rust/packaging/install-agent.sh`, `install-hub.sh`
- Release workflow: `.github/workflows/rust-release.yml` (binaries, checksums,
  container images).
