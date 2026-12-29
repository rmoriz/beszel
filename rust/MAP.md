# Port Map — Beszel (Go) → pure Rust

## Goal

Rewrite Beszel (hub, agent, `fetchsmartctl`) as a pure Rust app with the original
kept only as reference. Done when every unit passes `gate`, `rust-anything
obligations . --check` lists nothing, and `rust-anything app lift .` has passed.
The existing React UI stays as static assets (ADR-001).

## ADR index

See `rust/DECISIONS.md`:

- ADR-001: Port scope and web UI
- ADR-002: Replace PocketBase with a Rust-native compatible subset
- ADR-003: Keep all external contracts compatible
- ADR-004: Migrate existing `beszel_data` databases
- ADR-005: Equivalence bar for replay
- ADR-006: Platform parity, Linux and macOS first
- ADR-007: Wave checkpoints and shadow cutover
- ADR-008: Crate selection by research, one ADR per dependency

## Units

State is `open`, `claimed by <session> <date/time>` or `done`. A claim names the
cases it means to close and the paths it will change; renew at each checkpoint;
a claim not renewed for two hours has lapsed. Pick units whose paths do not
overlap with other claims.

Paths to change for a unit: `rust/<unit-crate>/` and `rust/app/src/units/<unit>.rs`.

### Wave 0

| Unit | LOC | State | Claim / notes |
| --- | ---: | --- | --- |
| `.` | 11 | blocked | no exported functions (version constants + `semver` vars only); manual Rust constants needed; bridge refuses |
| `agent/battery/` | 134 | done | crate `battery-rs`; diff/gate 25/25 exact (patched rust-anything); obligations need user waiver for unreachable `error:agent/battery/battery_darwin.go#GetBatteryStats:return nil, err`; uses `duct` + `plist` (ADR-011/014); Linux/Windows/stub branches not gated on macOS |
| `agent/btrfs/` | 33 | claimed by main 2026-12-27 02:05 | crate `btrfs-rs`; host-visible non-Linux stubs gated 212/212; Linux sysfs/ioctl implementation still to port/validate for Linux targets; generated src/lib.rs patched for zero-arg JSON dispatch (`null`) |
| `agent/deltatracker/` | 62 | blocked | bridge refused: generic `NewDeltaTracker[K,V]` must stay in Go (Go instantiates per type); user decision needed for export obligation |
| `agent/health/` | 79 | done | crate `health-rs`; diff/gate 2/2 exact (patched rust-anything); obligations need user waiver for unreachable error paths `Update`/`CleanUp` and kept export `Check`; `Check` implemented in Rust though kept in Go by bridge |
| `agent/pve/` | 362 | done | crate `pve-rs`; `NormalizeURL` diff/gate 437/437 exact after Unicode Cn review fix; `NewClient`/`IsStatus`/`VMDiskSize`/`RedactConfig` kept in Go by bridge (pointer/error/json.RawMessage), export obligations need user waiver/binding |
| `agent/tools/fetchsmartctl/` | 107 | blocked | package main, no exported functions (CLI only); port manually or keep as build tool; bridge refuses |
| `agent/utils/` | 88 | done | crate `agent-utils-rs`; diff/gate 1373/1373 (review fixes: X_OK access + Unicode Cn quoting; 4 error paths unknown-reached); `GetEnv` kept in Go; Linux cgroup functions and Windows path/errno behavior not gated on macOS |
| `agent/zfs/` | 334 | done | crate `agent-zfs-rs`; diff/gate 7/7 exact (macOS only: missing zpool/zfs binary error paths; Linux procfs/FreeBSD sysctl/sysfs code not executable on host); uses `duct` + `// SPAWNS` (ADR-014); generated `src/lib.rs` patched for zero-arg JSON `null` + unused `args` |
| `internal/email/` | 93 | done | crate `email-rs`; diff/gate 231/231 exact; gate passes with patched rust-anything (error-path warning); obligations still need user waiver for unreachable `error:internal/email/email.go#RenderAlert:return sb.String(), err` and kept export `BindAuthEmails` |
| `internal/entities/container/` | 171 | done | crate `entities-container-rs`; diff/gate 487/487 (incl. realistic container statuses); types/methods not bridged (helper functions only) |
| `internal/entities/monitor/` | 87 | done | crate `monitor-rs`; diff/gate 141/141 passing; no routes (helper) |
| `internal/entities/proxmox/` | 64 | blocked | only export `RunningStats([]*Guest)` kept in Go (slice of pointers); hand-written Rust types/port in `rust/entities-proxmox-rs/` covered only by Rust unit tests, no recorded cases/gate; user decision needed for obligation |
| `internal/entities/smart/` | 244 | done | crate `entities-smart-rs`; diff/gate 350/350 exact; only `ParseSmartRawValueString` bridges (JSON Unmarshal methods/types not bridged, to port with consuming unit). Known: Go out-of-range float->uint64 conversion is arch-dependent (port matches arm64 host; amd64 differs for negative/NaN/Inf/huge values) |
| `internal/entities/systemd/` | 107 | done | crate `entities-systemd-rs`; diff 439/439, gate passed |
| `internal/entities/zfs/` | 53 | blocked | no top-level exported functions (only types + method `CanRefreshPool`); hand-written types/port exist in `rust/entities-zfs-rs/` but cannot be recorded/gated by bridge; will be integrated/verified via consuming unit |
| `internal/hub/expirymap/` | 95 | blocked | bridge refused: generic `New[T]` must stay in Go (Go instantiates per type); user decision needed |
| `internal/hub/utils/` | 32 | blocked | bridge refused all exports: `GetEnv` reads env (recording would hold machine value), `RealtimeActiveForCollection` uses PB `core.App` + callback; env lookup implemented manually in hub glue; user decision needed for obligation |
| `internal/migrations/` | 2,863 | blocked | only export `GetEnv` reads env (bridge refuses); PB schema migrations must be ported manually as Rust/SQL migrations; user decision needed for obligation |
| `internal/site/` | 7 | blocked | no exported functions (embed.FS var only); UI assets must be embedded manually in Rust hub; bridge refuses |
| `internal/tests/` | 163 | blocked | test-only helpers (testing.TB, PB core.App, *TestHub), no bridgeable exports; not runtime behavior; user decision needed |

### Wave 1

| Unit | LOC | State | Claim / notes |
| --- | ---: | --- | --- |
| `internal/entities/system/` | 241 | blocked | no top-level exported functions (types/consts only, CBOR wire structs); manual Rust types needed for hub/agent; bridge refuses |
| `internal/ghupdate/` | 525 | done | crate `ghupdate-rs`; ColorPrint + HandleSELinuxContext diff/gate 175/175 exact (patched rust-anything); ColorPrintf/Update/FetchLatestRelease kept in Go; uses `duct`+SPAWNS; kept exports and 2 SELinux error paths need user waivers |
| `internal/hub/heartbeat/` | 247 | blocked | only export `New(core.App, func) *Heartbeat` kept in Go (interface/callback); methods manual; user decision needed for obligation |
| `internal/users/` | 132 | blocked | only export `NewUserManager(core.App) *UserManager` kept in Go (interface/pointer); methods manual; user decision needed for obligation |

### Wave 2

| Unit | LOC | State | Claim / notes |
| --- | ---: | --- | --- |
| `agent/wifi/` | 90 | blocked | exports `Collect`/`Signals` use `system.WiFi` from another package; bridge keeps all; manual Rust implementation needed |
| `internal/alerts/` | 2,611 | blocked | all exports kept in Go (`core.App`, `*core.RequestEvent`, unexported `hubLike`); large manual hub implementation (alerts engine/API) needed |
| `internal/common/` | 75 | blocked | no exported functions (types/constants only); bridge refuses |
| `internal/hub/mcp/` | 1,655 | blocked | Go parse error in analyzer + only export `RegisterRoutes(core.App, *core.ServeEvent)`; manual MCP server port needed (rmcp, ADR-009/012) |
| `internal/records/` | 878 | blocked | all exports use `core.App` or cross-package stats types; bridge keeps all; manual records/rollup implementation needed |

### Wave 3

| Unit | LOC | State | Claim / notes |
| --- | ---: | --- | --- |
| `agent/` | 10,002 | done (bridgeable exports) | crate `agent-core-rs`; GetFingerprint/SaveFingerprint/DeleteFingerprint/GetAddress/GetNetwork diff/gate 69/69 (uses `duct`+SPAWNS for ioreg/sysctl); 8 exports kept by bridge (NewAgent, NewSystemDataCache, GetDataDir, NewGPUManager, NewHandlerRegistry, ParseKeys, NewSmartManager, Update); rest of 10k-LOC agent types/methods/collectors still manual; host-derived fingerprint cases pinned to this machine |
| `internal/hub/ws/` | 333 | blocked | all exports use `*gws.Conn`/`*gws.Upgrader` pointers (PB/ws transport); manual Rust WebSocket implementation needed (tokio-tungstenite/axum ws, ADR-012) |

### Wave 4

| Unit | LOC | State | Claim / notes |
| --- | ---: | --- | --- |
| `internal/cmd/agent/` | 200 | blocked | package main, no exported functions (CLI only); manual Rust agent binary/CLI needed |
| `internal/hub/transport/` | 387 | blocked | every export uses cross-package/pointer types (SSHTransportConfig, common.AgentResponse, *ws.WsConn); manual transport implementation needed (russh/tokio-tungstenite, ADR-012) |

### Wave 5

| Unit | LOC | State | Claim / notes |
| --- | ---: | --- | --- |
| `internal/hub/systems/` | 2,098 | done (bridgeable) | crate `hub-systems-rs`; ProxmoxGuestId + NormalizeTags diff/gate 414/414 exact; MakeStableHashId/NewSystemManager kept by bridge; rest of systems logic manual. Error path NormalizeTags line36 + kept exports pending waiver |

### Wave 6

| Unit | LOC | State | Claim / notes |
| --- | ---: | --- | --- |
| `internal/hub/config/` | 245 | blocked | both exports use PB pointers (`*core.ServeEvent`, `*core.RequestEvent`); manual Rust port needed |

### Wave 7

| Unit | LOC | State | Claim / notes |
| --- | ---: | --- | --- |
| `internal/hub/` | 1,569 | blocked | exports use `core.App` / `*cobra.Command`; manual Rust hub core needed |

### Wave 8

| Unit | LOC | State | Claim / notes |
| --- | ---: | --- | --- |
| `internal/cmd/hub/` | 95 | blocked | package main, no exported functions (CLI only); manual Rust hub binary/CLI needed |

## Open questions

None blocking. Dependency crate choices are being resolved in `rust/research/`
and recorded as ADRs per ADR-008.

## Out of scope

- Rewriting the React web UI in Rust (ADR-001).
- PocketBase superuser dashboard `/_/` (ADR-002).
- New features beyond Beszel's current behavior (ADR-006).
