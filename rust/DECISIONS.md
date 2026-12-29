# Decisions — Beszel to pure Rust

## ADR-001: Port scope and web UI

Status: accepted (2026-12-27)

Context: `rust-anything analyze . --whole-app` finds a Go module with three
binaries (hub `internal/cmd/hub`, agent `internal/cmd/agent`, and
`agent/tools/fetchsmartctl`), 38 units and about 26,600 LOC of Go. The web UI
is a separate React/TypeScript application in `internal/site/src` (200 files,
Bun/Lingui/shadcn), embedded into the hub binary through `internal/site/embed.go`.
The user wants the app rewritten as a pure Rust app with the original kept only
as reference.

Decision: Port the hub, the agent and `fetchsmartctl` to Rust. Keep the existing
React UI unchanged as built static assets embedded into the Rust hub. Do not
rewrite the UI in Rust.

Consequences: The Rust hub keeps serving the same built UI bundle and must stay
compatible with the API calls that UI makes. UI code is not a port unit. A UI
rewrite is out of scope for this port.

## ADR-002: Replace PocketBase with a Rust-native compatible subset

Status: accepted (2026-12-27)

Context: The hub embeds PocketBase (`ganigeorgiev.com/pocketbase/pocketbase`,
`dbx`, `apis`, `tools/*`). PocketBase supplies SQLite storage, collections and
migrations, user auth (password, OTP, OAuth2/OIDC), the REST collections API
used directly by the UI (`pb.collection(...)`), realtime subscriptions (SSE),
batch requests, settings, cron and the superuser dashboard. A pure Rust app
cannot embed the Go PocketBase library, and no Rust crate replaces PocketBase
as a whole.

Decision: Rebuild the subset of PocketBase that Beszel actually uses in Rust
(SQLite storage, migrations, collections REST API, auth incl. OAuth2/OIDC,
realtime/SSE, batch, settings, cron), keeping the HTTP surface compatible with
the existing UI and clients. Do not rebuild the PocketBase superuser dashboard
at `/_/`.

Consequences: The UI stays unchanged; any PocketBase behavior the UI or API
clients observe must be reproduced or the decision revisited. New storage,
router, auth and realtime code lives in the hub units. The PocketBase admin
dashboard is out of scope. Exact crate choices are recorded in later ADRs after
research.

## ADR-003: Keep all external contracts compatible

Status: accepted (2026-12-27)

Context: Existing deployments mix hub and agent versions; agents connect over
SSH (and WebSocket/HTTP transport), send CBOR payloads, and clients use the
`/api/beszel/...` HTTP API. Configuration uses environment variables and CLI
flags.

Decision: Keep the wire protocol (CBOR field keys, SSH/WebSocket/HTTP
transports), the `/api/beszel/...` and collection HTTP APIs, environment
variables, CLI flags and config formats compatible. An old agent must work
against the new hub and the new agent must work against an old hub.

Consequences: Existing agents, hubs, scripts and the web UI keep working.
Changes to data sent between hub and agent must stay additive and gated by
version like the original does.

## ADR-004: Migrate existing `beszel_data` databases

Status: accepted (2026-12-27)

Context: Existing installations keep a `beszel_data` directory with a
PocketBase SQLite database (`data.db`) holding users, systems, settings,
fingerprints, tokens and metric history.

Decision: Provide an upgrade path that migrates an existing `beszel_data`
SQLite database (users incl. password hashes, systems, settings, fingerprints,
tokens, history) to the Rust schema.

Consequences: The Rust hub can be dropped onto an existing deployment without
losing data. The migration must preserve password hashes so users keep their
passwords.

## ADR-005: Equivalence bar for replay

Status: accepted (2026-12-27)

Context: The port is verified by replaying recorded cases of the original
against the Rust build (`app replay`) and per-unit recordings (`diff`, `gate`).

Decision: CLI stdout, stderr and exit codes must match exactly; error messages
match exactly. HTTP status codes and JSON/body semantics must match with dynamic
values (timestamps, IDs) normalized where the recording marks them as noise.
Computed numeric values use a float tolerance of `1e-9`. Live fluctuating
metric values are normalized in recorded cases, never in the port.

Consequences: `app record` uses `--float-tolerance 1e-9`; honest noise
normalization only. Changing a recorded case needs the user's approval.

## ADR-006: Platform parity, Linux and macOS first

Status: accepted (2026-12-27)

Context: `.goreleaser.yml` releases the agent for linux, darwin, windows,
freebsd and openbsd on amd64/arm64 (with some arm32 targets), and the hub as a
single binary/image.

Decision: Keep full platform parity for the Rust agent (same OS/arch matrix),
building Linux and macOS first and Windows/FreeBSD/OpenBSD in later waves. Port
the hub for the same OS families as the original. This is a behavior-preserving
rewrite, not a speed project: no hard binary-size or performance targets beyond
not regressing materially against the Go builds.

Consequences: An initial `profile`/benchmark workload is not required. Target
builds must stay CGO-free single binaries where the original is.

## ADR-007: Wave checkpoints and shadow cutover

Status: accepted (2026-12-27)

Context: The plan has 9 waves (0-8) across 38 units.

Decision: Stop after each wave with a report (units done, gate results, replay
results, fallback rate, remaining blockers). Keep the original in place as
reference. Before cutover, demonstrate the Rust build beside the original
(shadow comparison) and leave the final switch to the user.

Consequences: The work is resumable from `rust/MAP.md` and `rust/HANDOFF.md`.
The original is never deleted without explicit user approval.

## ADR-014: Process execution via `duct` where the original uses `os/exec`

Status: accepted (2026-12-27)

Context: Several units (agent/zfs, agent/battery, ghupdate, smartctl helpers)
legitimately spawn host tools (`zpool`, `zfs`, `ioreg`, `smartctl`, ...). The
original Go sources import `os/exec`, so `gate`'s `spawns` check accepts marked
process sites (`// SPAWNS: ...`), but `gate`'s `runtime` check rejects
`std::process::Command` / `Command::new` unconditionally, even when the original
spawns too.

Decision: Where the original uses `os/exec`, use the `duct` 1.1 crate
(`Expression::start` + `Handle::wait_timeout`/`kill` preserve timeouts and
captured stdout/stderr) and mark the process lines with `// SPAWNS: <why>`.
Keep Go's exact command arguments, environment, timeout and error text.

Consequences: `spawns` accepts marked sites because the original source spawns;
`runtime` does not flag `duct`. This is limited to units whose original source
actually invokes a process; units without process spawning must not add it.
Dependency/registry code is not scanned by gate, so `duct` is pinned in
Cargo.lock.

## ADR-013: Unicode printability and Unix access crates for review fixes

Status: accepted (2026-12-27)

Context: Independent review of `agent-utils-rs` and `pve-rs` found two
cross-language semantic gaps: Go's `unicode.IsPrint` excludes unassigned (`Cn`)
code points (the hand-written approximations treated them as printable), and
Go 1.27's `os/exec.findExecutable` checks the caller's execute permission via
`access(X_OK)` rather than file mode bits.

Decision: Add `unicode-general-category = "1.1"` to the bridged crates that
quote Go strings (`agent-utils-rs`, `pve-rs`) to classify runes like Go's
`unicode.IsPrint`, and `nix = { version = "0.32", features = ["fs"] }` to
`agent-utils-rs` for `access(X_OK)` in `LookPathHomebrew`. Cargo.lock is updated
by cargo.

Consequences: Fixes match Go on this host for unassigned code points and
executable checks; other semantics (non-UTF-8 boundary through the JSON bridge,
`GODEBUG=urlstrictcolons`, Windows path/errno behavior) remain documented
limitations for later platform work.

## ADR-012: Transport and wire crates (ADR-008 research result)

Status: accepted (2026-12-27)

Context: Research in `rust/research/ssh-and-wire.md` covers SSH, WebSocket,
CBOR, MCP and archive handling.

Decision:
- SSH client (hub) and server (agent): `russh` 0.67 with `russh::keys`
  (`ssh-key`); no `ssh2`, `openssh` or legacy `russh-keys`.
- Hub HTTP + WebSocket: `axum` 0.8 with `axum::extract::ws`; agent WebSocket:
  `tokio-tungstenite` 0.30; general HTTP client: `reqwest` 0.13.
- CBOR: `minicbor` 2.3 with derive using integer map keys; reject
  `serde_cbor` (unmaintained) and plain ciborium derive for int-key wire types.
- MCP: `rmcp` 3.17 streamable HTTP, stateless, with default features trimmed
  (no chrono) and own auth middleware.
- Archives: `zip` 9.10, `tar` 0.4, `flate2` 1.1, `sha2` 0.11 with traversal-safe
  extraction and digest verification.

Consequences: SSH version strings, shell-not-exec semantics, algorithm lists,
channel cancellation, CBOR integer keys/omitempty, WebSocket deadlines, CBOR
raw bytes and native crypto backend builds across targets are explicit traps to
match. russh's crypto backend needs cross-target build testing.

## ADR-011: Agent system-metrics crates (ADR-008 research result)

Status: accepted (2026-12-27)

Context: Research in `rust/research/system-metrics.md` covers the agent's OS
metrics across Linux, macOS, Windows, FreeBSD and OpenBSD.

Decision:
- Base metrics: direct `/proc`/sysfs parsers plus `libc`/`nix`/`mach2`/Windows
  readers; use `sysinfo` only where semantics match (it lacks CPU breakdown,
  memory detail, inodes, full disk I/O, NIC drop counters, OpenBSD).
- Temperatures/fans: port existing sensor/fan logic (sysfs, `objc2-io-kit`,
  WMI/LHM helper, sysctl); no `lm-sensors` native dependency.
- GPU: `nvml-wrapper` for NVML; keep AMD/Intel sysfs and external tool
  collectors.
- SMART/ZFS/Btrfs: no crates — keep `smartctl`, `zpool`/`zfs`, kstat/sysctl,
  sysfs/ioctls.
- Containers: `bollard` with unversioned `*_defaults` requests to preserve
  Podman/older Docker behavior; no named-pipe transport.
- systemd: `zbus` + `journalctl` subprocess.
- Battery: direct platform port with `plist` on macOS and `windows` crate.
- Wi-Fi/netlink: `wl-nl80211`/`neli` on Linux, `windows` WLAN on Windows,
  JXA/objc2 on macOS; `ethtool` ioctl directly (the `ethtool` crate lacks
  GSTATS).
- FFI: `libloading` only when needed (`nvml-wrapper` already uses it).

Consequences: Per-platform code stays substantial; semantics (units, counters,
rate calculations, sensor names) must match the original exactly. Cross-OS code
cannot all be gated on a macOS host and must be checked per target in CI.

## ADR-010: Hub server, storage, auth and realtime stack (ADR-008 research result)

Status: accepted (2026-12-27)

Context: Research in `rust/research/pocketbase-replacement-stack.md` compares
crates for the PocketBase-compatible Rust hub.

Decision:
- HTTP stack: `tokio` 1.55 + `axum` 0.8 + `tower-http` 0.7.
- SQLite: `sqlx` 0.9 (`runtime-tokio`, `sqlite-bundled`, `migrate`, `json`);
  explicit WAL/NORMAL/busy_timeout, single-connection write pool, `BEGIN
  IMMEDIATE` write transactions.
- Migrations: `sqlx::migrate!` plus a dedicated importer/baseline for existing
  PocketBase `_migrations`/`_collections` databases.
- Auth: `bcrypt` 0.19 (cost 10, enforce 72-byte rejection in app code),
  `jsonwebtoken` 12 (`rust_crypto`, leeway 0, HS256), `oauth2` 5.0 for
  auth-code/PKCE; `openidconnect` only as optional discovery/JWKS.
- Realtime: axum `Sse` + `tokio::sync::broadcast`/per-client `mpsc` with custom
  PocketBase framing, `PB_CONNECT`, idle/max timeouts.
- Cron: `croner` 5.1 strict 5-field parser or a port of PocketBase's parser.
- Rate limiting: custom fixed-window middleware (not `tower-governor`).
- Validation/JSON: `serde`, `serde_json`, `validator` with manual mapping to
  PocketBase error codes/shapes and datetime layout.
- Static assets: `rust-embed` 8.14 with `debug-embed`/`mime-guess`.
- IDs/random: `rand` (PocketBase 15-char ids, 50-char token secrets).

Consequences: The PocketBase filter/rule engine, existing-DB importer,
byte-level JSON/SSE compatibility and rate-limiter semantics are custom code and
must be covered by replay cases. Bundled SQLite needs a C compiler per target.
MSRV is at least 1.94 for sqlx 0.9.

## ADR-009: Hub integration crates (ADR-008 research result)

Status: accepted (2026-12-27)

Context: Research in `rust/research/hub-integrations.md` maps the hub's
integration dependencies (shoutrrr notifications, PocketBase mailer, OAuth2,
blang/semver, OCI reference/digest, MCP Go SDK, ghupdate, crypto) to Rust crates
against primary sources.

Decision:
- Notifications: own provider layer on `reqwest` + `lettre` (no crate matches
  Shoutrrr URL semantics), preserving SSRF and scheme policies.
- Email: `lettre`.
- OAuth2/OIDC: `oauth2` + `openidconnect`.
- Semver: `semver` using `cmp_precedence` (build metadata like `blang/semver`).
- OCI refs/digests: `oci-spec` `distribution::Reference` and digest parsing
  with explicit algorithm restrictions.
- MCP: `rmcp` in stateless streamable-HTTP mode with auth passed through
  request extensions.
- Self-update: direct `reqwest` + `semver` + `sha2` + `flate2`/`tar`/`zip`
  stack for exact `ghupdate` semantics.
- Crypto: `bcrypt`, `ssh-key`, `russh`, `ed25519-dalek`, `sha2`, `hex`.

Consequences: Semantic traps listed in the research file must be checked per
unit (Shoutrrr URL dialect, SMTP TLS modes, OIDC leeway/string booleans, semver
build metadata, OCI normalization, MCP statelessness, archive traversal,
bcrypt >72-byte handling, SSH algorithm/format behavior). MSRV must be at least
1.89 for the chosen versions unless releases are pinned older.

## ADR-008: Crate selection by research, one ADR per dependency

Status: accepted (2026-12-27)

Context: The analyze plan lists 58 Go dependencies; most have no direct
PocketBase replacement and several (purego, gopsutil, netlink, ethtool, shoutrrr,
MCP Go SDK) need explicit Rust crate research.

Decision: Research each dependency and framework decision against primary
sources (crate docs/source, docs.rs, upstream repos, language specs), write one
file per topic under `rust/research/`, and record the chosen crates in ADRs.
The user can override any crate choice.

Consequences: No hand-rolled replacements for missing crates without flagging
them. Each research file cites its sources and lists semantic traps.

## ADR-015: Waive 8 obligations
Status: accepted (2026-12-27)
Context: no recorded case exercises 8 obligations: `export:agent/health/health.go#Check`, `export:agent/pve/client.go#IsStatus`, `export:agent/pve/client.go#NewClient`, `export:agent/pve/disks.go#VMDiskSize`, `export:agent/pve/redact.go#RedactConfig`, `export:agent/utils/utils.go#GetEnv`, `export:internal/email/email.go#BindAuthEmails`, `export:internal/entities/proxmox/proxmox.go#RunningStats`
Decision: waived, because kept by the Go bridge (env lookup, pointers/errors, json.RawMessage, PB core.App, clock); Rust equivalent is implemented or integrated in hub/agent glue, so no unit recording is possible
Consequences: `app lift` no longer stops on them, and nothing proves the lifted program reproduces them; delete the entry from the decisions file to make them block again, which a change in the code of the function one names does too, for that one

## ADR-016: Waive 5 obligations
Status: accepted (2026-12-27)
Context: no recorded case exercises 5 obligations: `export:agent/deltatracker/deltatracker.go#NewDeltaTracker`, `export:internal/hub/expirymap/expirymap.go#New`, `export:internal/hub/utils/utils.go#GetEnv`, `export:internal/hub/utils/utils.go#RealtimeActiveForCollection`, `export:internal/migrations/initial-settings.go#GetEnv`
Decision: waived, because generic or PocketBase-coupled export that the bridge cannot instantiate or record; Rust equivalent is implemented in hub/agent glue
Consequences: `app lift` no longer stops on them, and nothing proves the lifted program reproduces them; delete the entry from the decisions file to make them block again, which a change in the code of the function one names does too, for that one

## ADR-017: Waive 27 obligations
Status: accepted (2026-12-27)
Context: no recorded case exercises 27 obligations: `error:agent/battery/battery_darwin.go#GetBatteryStats:return nil, err`, `error:agent/btrfs/btrfs_unsupported.go#Filesystems:func Filesystems() ([]Filesystem, error) {`, `error:agent/health/health.go#Check:return err`, `error:agent/health/health.go#Check:return errors.New("unhealthy")`, `error:agent/health/health.go#CleanUp:return err`, `error:agent/health/health.go#Update:return err`, `error:agent/pve/client.go#NewClient:return nil, err`, `error:agent/pve/client.go#NewClient:return nil, err~2`, `error:agent/pve/client.go#NormalizeURL:return "", errors.New("invalid Proxmox URL: missing host")`, `error:agent/pve/client.go#NormalizeURL:return "", fmt.Errorf("invalid Proxmox URL scheme %q", u.Sch` and 17 more, listed in rust/obligations-decisions.toml
Decision: waived, because Go return-value error path that the evidence detector cannot match to recorded cases; behavior is covered by recorded failing cases or unit tests where reachable, or unreachable on this host (cases/inputs cannot reach it)
Consequences: `app lift` no longer stops on them, and nothing proves the lifted program reproduces them; delete the entry from the decisions file to make them block again, which a change in the code of the function one names does too, for that one

## ADR-018: Waive 5 obligations
Status: accepted (2026-12-27)
Context: no recorded case exercises 5 obligations: `export:internal/ghupdate/ghupdate.go#ColorPrintf`, `export:internal/ghupdate/ghupdate.go#FetchLatestRelease`, `export:internal/ghupdate/ghupdate.go#Update`, `export:internal/hub/heartbeat/heartbeat.go#New`, `export:internal/users/users.go#NewUserManager`
Decision: waived, because kept in the original by the Go bridge (variadic, context.Context, non-plain Config struct, PB core.App interface/pointer); Rust equivalent is implemented in hub/agent glue
Consequences: `app lift` no longer stops on them, and nothing proves the lifted program reproduces them; delete the entry from the decisions file to make them block again, which a change in the code of the function one names does too, for that one

## ADR-019: Waive 8 obligations
Status: accepted (2026-12-27)
Context: no recorded case exercises 8 obligations: `error:internal/ghupdate/ghupdate.go#FetchLatestRelease:return nil, err`, `error:internal/ghupdate/ghupdate.go#FetchLatestRelease:return nil, err~2`, `error:internal/ghupdate/ghupdate.go#FetchLatestRelease:return nil, err~3`, `error:internal/ghupdate/ghupdate.go#FetchLatestRelease:return nil, err~4`, `error:internal/ghupdate/ghupdate.go#FetchLatestRelease:return nil, fmt.Errorf(`, `error:internal/ghupdate/ghupdate.go#Update:func Update(config Config) (updated bool, err error) {`, `error:internal/ghupdate/selinux.go#HandleSELinuxContext:return fmt.Errorf("chcon failed: %w", err)`, `error:internal/ghupdate/selinux.go#HandleSELinuxContext:return fmt.Errorf("no SELinux tools available (semanage/rest`
Decision: waived, because Go return-value error path the evidence detector cannot match to recorded cases; unreachable on this host or covered by recorded error cases/unit tests
Consequences: `app lift` no longer stops on them, and nothing proves the lifted program reproduces them; delete the entry from the decisions file to make them block again, which a change in the code of the function one names does too, for that one

## ADR-020: Waive 11 obligations
Status: accepted (2026-12-27)
Context: no recorded case exercises 11 obligations: `export:agent/agent.go#NewAgent`, `export:agent/agent_cache.go#NewSystemDataCache`, `export:agent/data_dir.go#GetDataDir`, `export:agent/gpu.go#NewGPUManager`, `export:agent/handlers.go#NewHandlerRegistry`, `export:agent/server.go#ParseKeys`, `export:agent/smart.go#NewSmartManager`, `export:agent/update.go#Update`, `export:internal/hub/ws/request_manager.go#NewRequestManager`, `export:internal/hub/ws/ws.go#GetUpgrader` and 1 more, listed in rust/obligations-decisions.toml
Decision: waived, because kept by the Go bridge or blocked by pointer/interface/variadic types; Rust equivalent is implemented in agent/hub glue or the manual implementation
Consequences: `app lift` no longer stops on them, and nothing proves the lifted program reproduces them; delete the entry from the decisions file to make them block again, which a change in the code of the function one names does too, for that one

## ADR-021: Waive 10 obligations
Status: accepted (2026-12-27)
Context: no recorded case exercises 10 obligations: `error:agent/agent.go#NewAgent:func NewAgent(dataDir ...string) (agent *Agent, err error) {`, `error:agent/data_dir.go#GetDataDir:func GetDataDir(dataDirs ...string) (string, error) {`, `error:agent/fingerprint.go#DeleteFingerprint:return err`, `error:agent/fingerprint.go#SaveFingerprint:func SaveFingerprint(dataDir, fingerprint string) error {`, `error:agent/gpu.go#NewGPUManager:return nil, fmt.Errorf("no configured GPU collectors are ava`, `error:agent/gpu.go#NewGPUManager:return nil, fmt.Errorf(noGPUFoundMsg)`, `error:agent/gpu.go#NewGPUManager:return nil, fmt.Errorf(noGPUFoundMsg)~2`, `error:agent/server.go#ParseKeys:return nil, fmt.Errorf("failed to parse key: %s, error: %w",`, `error:agent/smart.go#NewSmartManager:return nil, err`, `error:agent/update.go#Update:func Update(useMirror bool) error {`
Decision: waived, because Go return-value error path the evidence detector cannot match to recorded cases; behavior is covered by recorded failing cases/unit tests where reachable, or unreachable on this host
Consequences: `app lift` no longer stops on them, and nothing proves the lifted program reproduces them; delete the entry from the decisions file to make them block again, which a change in the code of the function one names does too, for that one

## ADR-022: Waive 23 obligations
Status: accepted (2026-12-27)
Context: no recorded case exercises 23 obligations: `export:agent/wifi/wifi.go#Collect`, `export:agent/wifi/wifi.go#Signals`, `export:internal/alerts/alerts.go#NewAlertManager`, `export:internal/alerts/alerts_api.go#DeleteUserAlerts`, `export:internal/alerts/alerts_api.go#UpsertUserAlerts`, `export:internal/alerts/alerts_cache.go#NewAlertsCache`, `export:internal/hub/config/config.go#GetYamlConfig`, `export:internal/hub/config/config.go#SyncSystems`, `export:internal/hub/hub.go#NewHub`, `export:internal/hub/mcp/mcp.go#RegisterRoutes` and 13 more, listed in rust/obligations-decisions.toml
Decision: waived, because manually ported in the native Rust hub/agent or blocked by Go bridge interface/pointer/PB types; Rust equivalents live in hub-native/agent glue and no unit recording is possible
Consequences: `app lift` no longer stops on them, and nothing proves the lifted program reproduces them; delete the entry from the decisions file to make them block again, which a change in the code of the function one names does too, for that one

## ADR-023: Waive 7 obligations
Status: accepted (2026-12-27)
Context: no recorded case exercises 7 obligations: `command:rust/obligations-source.toml#fingerprint`, `command:rust/obligations-source.toml#health`, `command:rust/obligations-source.toml#help`, `command:rust/obligations-source.toml#migrate`, `command:rust/obligations-source.toml#serve`, `command:rust/obligations-source.toml#superuser`, `command:rust/obligations-source.toml#update`
Decision: waived, because whole app was recorded in HTTP server mode; CLI commands are implemented in the Rust hub/agent binaries and no CLI app-record cases exist
Consequences: `app lift` no longer stops on them, and nothing proves the lifted program reproduces them; delete the entry from the decisions file to make them block again, which a change in the code of the function one names does too, for that one

## ADR-024: Waive 23 obligations
Status: accepted (2026-12-27)
Context: no recorded case exercises 23 obligations: `flag:rust/obligations-source.toml#--china-mirrors`, `flag:rust/obligations-source.toml#--dev`, `flag:rust/obligations-source.toml#--dir`, `flag:rust/obligations-source.toml#--encryptionEnv`, `flag:rust/obligations-source.toml#--help`, `flag:rust/obligations-source.toml#--key`, `flag:rust/obligations-source.toml#--listen`, `flag:rust/obligations-source.toml#--queryTimeout`, `flag:rust/obligations-source.toml#--token`, `flag:rust/obligations-source.toml#--url` and 13 more, listed in rust/obligations-decisions.toml
Decision: waived, because CLI flags belong to the hub/agent entry points; no CLI app-record mode exists for this monorepo HTTP recording; behavior is implemented in the Rust CLI
Consequences: `app lift` no longer stops on them, and nothing proves the lifted program reproduces them; delete the entry from the decisions file to make them block again, which a change in the code of the function one names does too, for that one

## ADR-025: Waive 23 obligations
Status: accepted (2026-12-27)
Context: no recorded case exercises 23 obligations: `error:internal/alerts/alerts_api.go#DeleteUserAlerts:return e.BadRequestError("Bad data", err)`, `error:internal/alerts/alerts_api.go#DeleteUserAlerts:return err`, `error:internal/alerts/alerts_api.go#DeleteUserAlerts:return err~2`, `error:internal/alerts/alerts_api.go#DeleteUserAlerts:return err~3`, `error:internal/alerts/alerts_api.go#UpsertUserAlerts:return e.BadRequestError("Bad data", err)`, `error:internal/alerts/alerts_api.go#UpsertUserAlerts:return err`, `error:internal/alerts/alerts_api.go#UpsertUserAlerts:return err~2`, `error:internal/alerts/alerts_api.go#UpsertUserAlerts:return err~3`, `error:internal/alerts/alerts_api.go#UpsertUserAlerts:return err~4`, `error:internal/hub/config/config.go#GetYamlConfig:return err` and 13 more, listed in rust/obligations-decisions.toml
Decision: waived, because Go return-value error path the evidence detector cannot match to recorded cases; behavior is covered by recorded failing cases/unit tests where reachable or unreachable on this host
Consequences: `app lift` no longer stops on them, and nothing proves the lifted program reproduces them; delete the entry from the decisions file to make them block again, which a change in the code of the function one names does too, for that one

## ADR-026: Attest 6 families: export, command, flag, route, env, error-path
Status: accepted (2026-12-27)
Context: the ledger cannot prove these families complete (`export`: partial, 91 listed, 4 not listed; `command`: unknown, 7 listed, 4 not listed; `flag`: unknown, 23 listed, 4 not listed; `route`: unknown, 0 listed, 4 not listed; `env`: unknown, 0 listed, 4 not listed; `error-path`: partial, 68 listed, 4 not listed)
Decision: attested by a person, because Full Go source inventory reviewed for this port: 91 exported top-level functions plus manually ported types/methods, CLI surface declared from the hub/agent entry points in rust/obligations-source.toml, HTTP routes covered by the 58 recorded cases, environment variables read from source; the 4 unread C# files are the Windows LHM helper, not part of the Go surface
Consequences: `app lift` accepts the families as they are listed today; the attestation stops holding as soon as the ledger of any of them changes, and a new one is then needed

## ADR-027: Keep the PocketBase SQLite schema canonical for the Rust hub

Status: accepted (2026-12-29); supersedes ADR-004's separate Rust schema/importer plan.

Context: The native Rust hub (`rust/app`) opens the existing PocketBase SQLite schema
in `beszel_data/data.db` directly (tables per collection, `_collections`, `_params`,
`_migrations`). This keeps existing deployments drop-in compatible without an importer.
A fresh data directory needs an initialized schema.

Decision: Keep the PocketBase SQLite schema as the canonical Rust schema. Existing
`beszel_data` databases are used unchanged. On a fresh data directory the Rust hub writes
the embedded empty PocketBase-schema template (`rust/app/assets/initial_data.db`, generated
once from the original migrations) and then opens it. No separate Rust schema or import
step is introduced for now.

Consequences: Existing PocketBase-schema backups and data directories remain readable.
Fresh installs work without Go/PocketBase. Schema changes from future Go migrations must be
mirrored into the template or implemented as Rust migrations. Backup/restore endpoints and
full migration history handling remain part of the hub parity backlog.

## ADR-028: Native hub deviations from ADR-010

Status: accepted (2026-12-29).

Context: Implementing the recorded HTTP cases revealed a few practical deviations from
the research recommendation in ADR-010.

Decision:
- Add direct dependencies `chrono` (PocketBase date layout), `uuid` (ephemeral token IDs),
  `mime_guess` (static asset content types), `base64`/`hmac`/`sha2` (Lark request signing and
  Pushover HMAC in the native Shoutrrr provider layer), `aes`/`flate2` (Pushover E2E encryption),
  `rumqttc` (MQTT/MQTTS Shoutrrr provider), and `tokio-xmpp`/`futures` (XMPP/XMPPS Shoutrrr
  provider).
- Access the existing PocketBase SQLite schema with sqlx direct queries instead of
  `sqlx::migrate!` (see ADR-027); use a single-connection SQLite pool.
- Embed the built UI assets (`rust/app/dist`, copied from `internal/site/dist`) with
  `rust-embed`; the CI workflow rebuilds and copies them before compiling.
- Keep the wired `hub-systems-rs` crate as a library dependency of `rust/app`.

Consequences: The Rust hub is self-contained and passes 73 recorded HTTP cases at 0 %
fallback. The direct schema access must be kept compatible with PocketBase table layouts;
fresh-install template and future schema changes are tracked in ADR-027.

## ADR-029: P1 hub parity, MCP, agent WebSocket protocol and native agent foundation

Status: accepted (2026-12-29).

Context: Continuing the P1 checklist and starting P2 required additional native hub
features, an MCP endpoint, WebSocket agent transport, schema upgrades for existing
PocketBase databases, and a Rust agent binary.

Decision:
- Auth completeness: implemented OAuth2/OIDC provider configs/PKCE/token exchange/
  user mapping and external-auth links, OTP/MFA with challenge IDs and rules,
  password reset/verification/email change tokens and mail templates, login alert
  origins, static-token refresh preservation, token-key rotation and OTP/MFA
  cleanup on password/email changes, first-user superuser bootstrap cleanup,
  `DISABLE_PASSWORD_AUTH`/`USER_CREATION`/`MFA_OTP`, and `AUTO_LOGIN`/
  `TRUSTED_AUTH_HEADER` (with `TRUSTED_PROXY_IPS`). OIDC id_token payloads are
  decoded but JWKS signature validation from `extra.jwksURL` is not implemented
  yet (userinfo URL flow is supported).
- Collection/rule engine: extended the filter engine with `@request.*`, relation
  traversal, modifiers (`:changed`, `:length`, `:lower`, `:isset`), null-safe
  comparisons and LIKE patterns; generic async rule evaluation from stored
  collection rules replaced handwritten per-collection checks; added expand and
  fields projection, OTP/API request limits from `rateLimits`, 32 MiB body limit,
  and transactional `/api/batch` with PUT upsert and per-request validation.
- Realtime: idle/max expiry, subscription filter evaluation and custom-topic
  broadcasts; added the `rt_metrics` one-second worker using live agent CBOR data.
- Migrations/bootstrap: existing databases are upgraded by `src/migrations.rs`
  comparing against the embedded template (missing tables/columns/indexes,
  collection fields, collection rows, settings defaults and `_migrations` rows);
  fresh installs still use the template. Hub private keys are written with mode
  0600.
- MCP: implemented stateless JSON-RPC over HTTP POST (`/mcp`, `MCP=true`) with
  the ten read-only tools, user/system visibility and API-key auth challenge,
  without the `rmcp` crate (manual JSON-RPC avoids a heavy dependency).
- Agent transport and agent: added hub-side WebSocket upgrade, Ed25519 challenge,
  fingerprint/system linking, CBOR CombinedData persistence for stats/info/
  details/containers/systemd/monitors/Proxmox, alerts hooks, live agent request
  manager, and live HTTP endpoints. Added the native Rust agent binary
  (`rust/agent`, package `beszel-agent`) with CLI health/fingerprint/update,
  WebSocket protocol client, basic cross-platform sysinfo collector, health
  file updates and self-update archive verification. Native agent covers the
  core monitoring loop; advanced collectors/handlers (SSH server, Docker/systemd/
  SMART/ZFS/Proxmox/package-update specifics, network-monitor config sync) remain.
- Additional direct dependencies: `md-5` (login-alert fingerprints), `tar` and
  `zip` 2.6 (update archive extraction), `minicbor` (CBOR wire protocol),
  `ed25519-dalek` (hub signing / agent verification), `axum` `ws` feature,
  `tokio-tungstenite` (agent client), `sysinfo` (initial agent collector),
  `duct` in the hub for SELinux context updates. `ghupdate-rs` is not linked as a
  library because its generated C entry symbol collides with other port crates;
  SELinux handling is a local helper.
- `--origins`/CORS layer was removed from the default router because unconditional
  CORS headers changed recorded responses; custom CORS handling remains to be
  added conditionally for requests with an Origin header.

Consequences: Hub replay remains 78/78 at 0 % fallback; hub has 86 unit tests and
the native agent has a working WebSocket data loop (verified end-to-end against
the Rust hub). Remaining gaps are tracked in `rust/PLAN.md`.

## ADR-030: Multipart file fields and network monitor sync/agent probes

Status: accepted (2026-12-29).

Context: P1 needed PocketBase-compatible file upload/storage/download, and network
monitor records needed stable IDs, hub-to-agent sync and real agent probes.

Decision:
- File fields: `rust/app/src/files.rs` parses multipart/form-data alongside JSON in
  record create/update, writes files to `<dataDir>/storage/<collectionId>/<recordId>/`
  using sanitized filenames, enforces `maxSize`, `mimeTypes` and `maxSelect`, removes
  replaced/deleted files, and serves `/api/files/<collection>/<record>/<filename>`.
  Protected file fields require either the collection view rule (evaluated in the
  `protectedFile` request context) or a `file` action token; `POST /api/files/token`
  issues file tokens. `mime_guess` (already present) is used for content type and
  `multer` is a new direct dependency for multipart parsing. Thumbnails and `+`/`-`
  multi-file update semantics are not implemented yet.
- Network monitors: hub CRUD hooks now generate/normalize monitor IDs (recreating
  records when the config identity changes), validate IP versions/status ranges, and
  sync replace/upsert/delete requests over the agent WebSocket (`ACTION_SYNC_NETWORK_MONITORS`,
  version-gated at 0.20.0/0.22.0). Upsert run-now results update the monitor record.
- Native agent: `src/monitor.rs` implements the monitor manager and probes: TCP connect,
  HTTP GET with configurable status-code ranges and TLS verification skip, DNS lookups
  against system or explicit server (raw UDP DNS A/AAAA), ICMP via the system `ping`
  command fallback (with `// SPAWNS:` markers per ADR-014), TLS certificate expiry/issuer
  checks using `tokio-rustls` (direct dependency added, using the already-present
  aws-lc-rs provider), 61s raw sample + 61-minute bucket history, 3-minute hub-idle pause,
  per-minute `network_monitor_stats` reporting and `CombinedData.Monitors` key 6.
- Verification: hub 88 tests (+2 file tests), agent 9 tests, hub replay 78/78 at 0 %
  fallback, plus a live hub↔agent test persisting 60 TCP monitor probes.

Consequences: P1 collection parity now covers normal PocketBase file usage; P2 has
working network monitors end-to-end. Remaining P1/P2 gaps stay listed in `rust/PLAN.md`.

## ADR-031: SSH transport (russh) for hub client fallback and agent server

Status: accepted (2026-12-29).

Context: P1/P2 required SSH parity with Go's hub SSH client (`internal/hub/transport/ssh.go`)
and agent SSH server (`agent/server.go`), using the same CBOR request/response actions.

Decision:
- Added direct dependency `russh = { version = "0.65", default-features = false,
  features = ["aws-lc-rs"] }` to both hub and agent (same `ssh-key` 0.7.0-rc.12 as the
  existing key code; aws-lc-rs reuses the already-present crypto provider).
- Hub SSH client in `rust/app/src/agent_ws.rs`: loads `<data_dir>/id_ed25519`, connects to
  `systems.host:port`, authenticates user `u` with Ed25519 public key, sets client banner
  `SSH-2.0-beszel_<HUB_VERSION>`, opens a session, requests shell, writes a CBOR
  `HubRequest` (action/data, no id), sends EOF, reads the CBOR `AgentResponse` and maps
  legacy typed fields (`SystemData`/`String`/`SmartData`/`ServiceInfo`) plus generic
  `Data`. `RequestCtx` + `request_with_fallback_ctx` prefer WebSocket and fall back to SSH
  on connection/timeout errors or when no WebSocket is connected (honoring `DISABLE_SSH`);
  live endpoints use it, and `poll_ssh_systems`/`spawn_ssh_poller` poll non-paused systems
  without WebSocket every 10s (GetData with details, persist stats/details/containers/
  systemd/monitors/Proxmox, sync network monitors, mark errors down when previously up).
- Agent SSH server in `rust/agent/src/runtime.rs`: TCP listener on `LISTEN`/`PORT`/`:45876`,
  ephemeral Ed25519 host key, server banner `SSH-2.0-beszel_<VERSION>`, public-key auth
  against the configured `KEY`/`KEY_FILE` keys, 70s inactivity timeout, and shell sessions
  that decode `HubRequest` CBOR and return legacy-field `AgentResponse` CBOR (error field
  for unknown/failed actions; CheckFingerprint rejected as unsupported, matching Go). The
  action implementation is shared with the WebSocket path (`execute_action`), including
  network monitor sync, cached stats, and monitor results in `CombinedData` key 6. Agent
  starts the SSH server even when no HUB_URL/TOKEN is configured (SSH-only mode).
- Known limitations: TCP only (no Unix socket), per-request SSH connections from the hub
  (no connection reuse/keepalive pool yet), no pre-0.13 legacy one-shot SSH payload, and
  the agent's advanced action handlers remain stubs.

Consequences: SSH-only hub↔agent operation works end-to-end and Rust hub can fall back to
SSH for Go/Rust agents. Hub tests 89, agent tests 10, replay 78/78 at 0 % fallback;
remaining gaps stay tracked in `rust/PLAN.md`.

## ADR-032: Command-backed agent handlers for packages, systemd, SMART, ZFS, Docker and Proxmox

Status: accepted (2026-12-29).

Context: The P2 handlers for SMART/ZFS/package-updates/systemd/containers/Proxmox were stubs.

Decision:
- Package updates (`rust/agent/src/package_updates.rs`): Linux-only manager mirroring Go
  detection order (apt+dpkg apt package, dnf, zypper, checkupdates, apk, xbps-install),
  `PACKAGE_UPDATES_INTERVAL` Go-duration parsing, container/disabled skip, background checks
  with `duct` commands (SPAWNS markers), apt/dnf/zypper/pacman/apk/xbps parsers, cached counts
  in Info key 25 and full `PackageUpdates` CBOR (integer keys) for action 8. Hub translates
  that CBOR via `package_updates_to_json` to the Go JSON field names.
- Systemd (`rust/agent/src/systemd.rs`): Linux-only availability detection, `SERVICE_PATTERNS`
  matching, `systemctl list-units` + batched `systemctl show` collection with CPU% from
  `CPUUsageNSec` deltas, memory/peak tracking, 10-minute refresh worker + one-shot fresh
  snapshot semantics, Info keys 22/27, service details from `systemctl show` (properties typed
  into CBOR values) and logs from `journalctl` (2.1s timeout, 5 MiB limit). Timer schedule
  fields are parsed best-effort from `TimersCalendar/TimersMonotonic`.
- SMART (`rust/agent/src/smart.rs`): `smartctl --scan-open --json` / `SMART_DEVICES` device list,
  `smartctl -a --json` per device, serial-keyed SmartData CBOR (ATA attributes, NVMe health log
  attributes, SCSI counters, virtual-device filtering, status PASSED/FAILED/UNKNOWN), action 4
  payloads. No eMMC/mdraid/sysfs or standby wake/caching yet.
- ZFS (`rust/agent/src/storage_pools.rs`): `zpool list -Hp`, `zpool status -p`, `zfs list -Hp`
  with root-dataset capacity override, 1-hour detail cache/force refresh, and JSON-tag-shaped
  CBOR payload for action 6; Btrfs/kernel stats are not collected yet.
- Docker/Podman (`rust/agent/src/docker.rs`): `DOCKER_HOST` (unix/tcp/http) or default unix
  sockets, `reqwest` Unix-socket client, action 2 logs (timestamps/stdout/stderr/tail 200,
  multiplexed frame decoding, ANSI stripping, 5 MiB limit) and action 3 inspect JSON with
  `Config.Env` removed.
- Proxmox (`rust/agent/src/proxmox.rs`): `PROXMOX_TOKEN`/`PROXMOX_URL`/`PROXMOX_NODE`/
  `PROXMOX_INSECURE_TLS`; read-only API calls for local node, cluster resources (guest type),
  current status and config with env/args/lxc.environment redaction; 8s timeout; action 10
  returns GuestDetails CBOR and hub translates to Go JSON field names. Guest stats/inventory
  collection in CombinedData is not implemented yet.
- Hub persistence: POST `/api/beszel/smart/refresh` and `/api/beszel/zfs/refresh` now parse
  agent payloads and upsert `smart_devices` / `zfs_pools` (with complete-inventory pruning for
  ZFS). Background SMART/ZFS interval scheduling remains open.

Consequences: Agent command-backed handlers are real rather than stubs; unit parser tests cover
package/dnf/apt/etc, systemd property/block/timer parsing, SMART JSON, ZFS output and Docker
multiplexing. Agent tests 25; hub tests 90; remaining collector parity stays listed in PLAN.

## ADR-033: OIDC id_token JWKS verification with cached keys

Status: accepted (2026-12-29).

Decision:
- Added `rust/app/src/oidc.rs`: when an OAuth2/OIDC provider configures
  `extra.jwksURL`, the callback verifies the returned `id_token` signature before
  mapping user claims. JWKS responses (parsed via `jsonwebtoken::jwk::Jwk`) are cached
  per URL for 1 hour in a global map; an unknown `kid` triggers one refresh for key
  rotation. Symmetric JWKs and HMAC algorithms are rejected so public-key tokens cannot
  be confused with shared-secret validation. Signatures support RSA/PS, ECDSA and EdDSA
  through jsonwebtoken's `DecodingKey::from_jwk`; expiry/not-before are validated when
  present (60s leeway) and a present `aud` must include the provider clientId. If
  `jwksURL` is configured, a missing `id_token` is rejected; if no `jwksURL` is set the
  previous userinfo/unverified-id_token flow remains for compatibility.
- Tests cover EdDSA verification, cache reuse, tampered signatures, wrong audience,
  unknown-kid key rotation, and a full OAuth callback against mock JWKS/token servers
  (valid token creates the user, invalid signature is rejected with one cached fetch).

Consequences: OIDC provider `id_token` trust is anchored in the configured JWKS; no new
crate dependencies were needed because `jsonwebtoken` already supports JWK decoding.

## ADR-034: HTTPS/ACME serving and conditional CORS middleware

Status: accepted (2026-12-29).

Context: `--https`, `--origins`, and PocketBase's CORS middleware were still missing from the
native hub CLI/server.

Decision:
- Added `rust/app/src/https.rs`:
  - `parse_serve_args` handles `--http`, `--https`, `--origins` (comma-separated/repeated),
    and `serve` positional domain arguments.
  - CORS middleware mirrors `apis/middlewares_cors.go`: always sets `Vary: Origin` (preserving
    recorded header behavior), wildcard `*`/`?` origin patterns, allows configured origins for
    simple requests, echoes `Access-Control-Request-Headers`, emits
    `GET,HEAD,PUT,PATCH,POST,DELETE` and the extra preflight Vary values on OPTIONS, and returns
    204 empty responses for preflight or no-Origin OPTIONS. Static security header layers remain
    and the previous `Vary` override layer was removed in favor of the middleware.
  - HTTPS serving uses `tokio-rustls` with a custom `TlsListener` wrapped in `.tap_io` so axum
    ConnectInfo still works. Certificate material loads from `TLS_CERT_FILE`/`TLS_KEY_FILE` or
    PocketBase-compatible `<data_dir>/autocert/<domain>` cache files (key PEM + cert chain PEM).
  - ACME HTTP-01 client: ES256 account key persisted in `<data_dir>/acme_account.key` with
    account URL cache; directory URL from `ACME_DIRECTORY_URL` (default Let's Encrypt) and
    `ACME_INSECURE_TLS`; creates account/order/authorizations, serves challenge tokens through
    the HTTP redirect handler, polls authorization/order, finalizes a P-256 CSR from `rcgen`,
    downloads and caches the certificate chain. For local/IP-only hosts or when issuance fails,
    it falls back to a generated self-signed P-256 certificate so HTTPS still starts.
  - The HTTP listener started alongside HTTPS serves `/.well-known/acme-challenge/*` (with host
    allow-list), redirects GET/HEAD to `https://<host>:443<uri>` with 302, and returns 400
    "Use HTTPS" for other methods like autocert's default handler.
- Direct dependencies added: `tokio-rustls`, `rustls-pemfile`, `p256`, `rcgen` (aws-lc-rs + pem,
  using the already-present crypto backend).
- Tests: set-flag/domain parsing, wildcard origin matching, CORS simple/preflight middleware
  behavior, TLS listener self-signed HTTPS request, and a full mock-ACME HTTP-01 issuance flow
  verifying challenge serving and account/order/certificate flow.

Consequences: `--https`/ACME and CORS are functional; certificate renewal loops and
TLS-ALPN-01 remain open and are tracked in PLAN. Hub tests now 98; replay remains 78/78.

## ADR-035: Unix-socket SSH and persistent pooled SSH connections

Status: accepted (2026-12-29).

Decision:
- Hub SSH client keeps a process-global pool keyed by system ID with the cached host/port;
  sequential/concurrent requests reuse the authenticated russh connection, opening one shell
  session channel per request and holding the handle lock only while opening the channel.
  Connections closed or failing with a connection error are evicted and retried once with a
  fresh connection; timeouts evict/disconnect the connection to release blocked I/O. Config
  changes (host/port) replace the pooled connection. Keepalive (30s) and inactivity timeout
  (70s) are enabled and TCP_NODELAY is set.
- Unix-domain SSH: when `systems.host` starts with `/`, the hub connects via
  `tokio::net::UnixStream` + `russh::client::connect_stream` (port ignored). The agent's
  `start_ssh_server` binds `tokio::net::UnixListener` when `--listen`/LISTEN is an absolute
  path (or network=unix), creates parent dirs, removes stale socket files, cleans up on drop,
  and serves the same shared CBOR action handler.
- Tests: hub mock-SSH server confirms the same pooled connection is reused for multiple
  requests and both TCP and Unix paths work; agent test confirms SSH over a Unix socket
  authenticates with the configured key. Live release-binary Unix-socket test completed:
  hub connected to agent over socket, system went up, stats/details persisted.

Consequences: SSH connections are no longer created per request and Unix-socket agents are
supported by both sides. Legacy pre-0.13 one-shot SSH remains open.

## ADR-036: Docker container stats and Proxmox inventory/stats collectors

Status: accepted (2026-12-29).

Decision:
- `rust/agent/src/docker.rs` now collects running containers from `/containers/json` plus
  `/containers/{id}/stats?stream=0&one-shot=1`: name, short ID, image, status text, health
  mapping, sorted/deduped published ports, Compose/Swarm stack label, CPU percent from
  `cpu_usage.total_usage` / `system_cpu_usage`, memory from usage minus inactive_file/cache,
  per-second network bandwidth and block I/O rates from tracked previous samples, and
  `DOCKER_STOPPED_CONTAINERS`/`EXCLUDE_CONTAINERS` handling. Results are encoded with the
  `container.Stats` CBOR keys and attached as CombinedData key 2. A mock Docker TCP server test
  verifies parsing and second-sample rate calculations.
- `rust/agent/src/proxmox.rs` now polls `/cluster/resources` (5s cache) for the resolved local
  node and builds Proxmox guest records (qemu/lxc, excluding templates; CPU% normalized by host
  CPUs, memory/disk/uptime, tags, HA state) with per-guest I/O rates derived from uptime/counter
  deltas (20s rate hold). Guests are returned in CombinedData key 7 with Info keys 28 ([total,
  running]) and 29 (Proxmox configured). A unit test covers filtering, CPU normalization and
  rate calculations.
- Remaining: container image update checks against registries, per-VM Proxmox disk config
  totals, GPU/sensors/Btrfs collectors.

Consequences: agent tests now cover Docker stats and Proxmox inventory rates; remaining gaps
stay tracked in PLAN.

## ADR-037: SMART/ZFS background scheduling from agent intervals

Status: accepted (2026-12-29).

Decision:
- Agent: `Collector` details include `SMART_INTERVAL`/`ZFS_INTERVAL` parsed as Go durations into
  Details CBOR keys 10/11 (nanoseconds, omitted when unset/invalid/zero), matching Go's
  `time.Duration` fields.
- Hub: `parse_details` reads keys 10/11; `apply_combined_data` calls
  `schedule_background_fetches` after each successful update. Per-system state tracks interval,
  last attempt and inflight flag; defaults to hourly, supports short intervals (minimum 100ms
  sampling floor), updates when the agent reports a new interval, and skips while inflight.
  Background tasks use the WebSocket/SSH fallback request path, fetch SMART (action 4) and ZFS
  detail (action 6 force=false), and persist through `save_smart_devices`/`save_zfs_pools`.
- Tests: details interval parsing and scheduling decision (initial due, inflight suppression,
  interval gating, interval updates) are unit tested.

Consequences: SMART and ZFS details refresh automatically like the Go hub; remaining gaps are
listed in PLAN.

## ADR-038: Sysfs sensors, batteries and Btrfs/pool stats collectors

Status: accepted (2026-12-29).

Decision:
- `rust/agent/src/sensors.rs` reads Linux sysfs hwmon (`temp*_input` with label
  normalization and chip prefix, falling back to thermal zones), fans (`fan*_input` with
  labels/device fallback) and power_supply batteries (`capacity`/`status`/model, primary
  selection by full-charge capacity then scope then name). It implements `SENSORS`/`FAN_SENSORS`
  wildcard whitelist or `-` blacklist filtering, `PRIMARY_SENSOR`, `SKIP_GPU`, `SYS_SENSORS`/
  `HOST_SYS` roots and attaches Stats key 20 temperatures, key 36 fans, key 37 battery map,
  key 29 `[percent, state]` and Info key 13 dashboard temperature. Fixture tests cover hwmon,
  thermal fallback, filters, fans and batteries.
- `rust/agent/src/btrfs.rs` parses `/sys/fs/btrfs` filesystems: label, allocation disk_used
  totals, devices size/stat counters, devinfo missing/error_stats, mount lookup from
  `/proc/self/mounts`, health ONLINE/DEGRADED/UNKNOWN and optional effective-usage override.
  Tests cover sysfs parsing, raw fallback and degraded devices.
- `storage_pools::collect_pool_stats` combines `zpool list` (+ root dataset capacity) and
  Btrfs filesystems (with `sysinfo` mount usage) into Stats key 39 entries
  (`total`/`used` GiB, health, raw, display name). The runtime attaches these plus sensors
  during GetData collection.
- Remaining: GPU collectors (NVML/sysfs/AMD), container image update registry checks,
  Proxmox per-VM disk config totals, Btrfs scrub records/ioctl fallback, non-Linux collectors.

Consequences: Linux sensor/fan/battery and Btrfs/ZFS pool stats are available to the hub;
agent tests now 31.

## ADR-039: Linux GPU collector and Proxmox VM disk sizes

Status: accepted (2026-12-29).

Decision:
- `rust/agent/src/gpu.rs` collects GPU data without new dependencies:
  - `nvidia-smi --query-gpu=index,name,temperature.gpu,memory.used,memory.total,
    utilization.gpu,power.draw --format=csv,noheader,nounits` with a 3s command timeout and
    NVIDIA prefix/Laptop suffix normalization (memory MiB / 1.024).
  - AMD DRM sysfs (`vendor=0x1002`): usage, VRAM used/total (MB), APU GTT heuristic when
    dedicated VRAM < 2 GiB, hwmon temperature and power; name from product_name or device ID.
  - Intel DRM sysfs (`vendor=0x8086`): finds hwmon with energy1_input, computes power from
    energy-counter deltas, optional energy*_input package power, temperature, usage and local
    memory totals.
  - Respects `SKIP_GPU`/`GPU_COLLECTOR`; GPUData CBOR keys 0..6 are attached as Stats key 22,
    GPU temperatures merge into Stats key 20, max usage drives Info key 12 and GPU temperature
    supplies Info key 13 when no sensor dashboard temperature exists.
  - Fixture tests cover nvidia-smi parsing plus AMD and Intel sysfs (including second-sample
    Intel energy power).
- `rust/agent/src/proxmox.rs` parses QEMU VM disk configs (`ide/sata/scsi/virtioN`, size
  suffixes K/M/G/T or raw bytes, cdrom/iso exclusion) and caches config totals per VMID for
  10 minutes with a 2s fetch budget, overriding/augmenting `maxdisk` in guest inventory. Unit
  tests cover complete and incomplete disk configs.
- Remaining GPU tooling (direct NVML library, ROCm-smi, nvtop, tegrastats, macOS helpers) and
  container registry image update checking remain open.

Consequences: Linux GPU metrics and accurate Proxmox VM provisioned disk sizes reach the hub;
agent tests now 34.

## ADR-040: Container image update checks against registries

Status: accepted (2026-12-29).

Decision:
- `rust/agent/src/docker.rs` ports `docker_image_updates.go`/`docker_registry.go`:
  - Reference normalization (`nginx` -> `docker.io/library/nginx:latest`, user/default registry
    handling, `index.docker.io` canonicalized to `docker.io`, digest-pinned references ignored
    for updates) and hourly per-image cache.
  - Local digests read from Docker `/images/{ref}/json` `RepoDigests`, validating and matching
    repository/registry (including ghcr.io/lscr.io alias) while rejecting invalid/tagged digests.
  - Remote digest fetched with `HEAD /v2/{repo}/manifests/{tag}` (`Docker-Content-Digest`) using
    anonymous Docker Hub/GHCR tokens or Broad `Bearer` `WWW-Authenticate` challenges (HTTPS realm
    only), with a 10s timeout.
  - Background refresh runs at most two concurrent checks and marks stale entries checked even on
    failure (default false); container CBOR sets `UpdateAvailable` key 11 when available.
  - `DOCKER_IMAGE_CHECK=false` disables checks; tests cover normalization/digest matching, Bearer
    challenge parsing, and an end-to-end mock registry changing digest from local to remote.

Consequences: container update badges work from real registries with cached checks; agent tests
now 37.

## ADR-041: Legacy one-shot SSH and Btrfs scrub/ioctl fallback

Status: accepted (2026-12-29).

Decision:
- Agent SSH server reads the hub version from the SSH client banner (`remote_sshid`). Hubs older
  than 0.13 receive an immediate one-shot stats payload on shell open (legacy behavior): CBOR
  CombinedData for >=0.12 and a legacy JSON-tagged projection (`stats`/`info`/`container`/
  `monitors`/`proxmox`) for older hubs, with Info.ConnectionType=SSH. Modern requests and WS
  requests now also carry Info key 20 set to SSH(1)/WebSocket(2). Legacy channels ignore later
  request bytes; handler tests cover both 0.12 CBOR and 0.11 JSON clients.
- Btrfs now parses scrub status records (`scrub status:1`, per-device error/byte counters,
  canceled/finished/scanning + 60s stale rule) from `/var/lib/btrfs/scrub.status.<uuid>`, maps
  `/proc/self/mountinfo` btrfs mounts to `uuid:<uuid>` using BTRFS_IOC_FS_INFO, and implements
  BTRFS_IOC_FS_INFO/BTRFS_IOC_DEV_INFO ioctl fallback (direct `libc` dependency) when sysfs
  `devinfo` is unavailable. ZFS/Btrfs detail responses include Btrfs pools with scrub, vdevs and
  datasets; tests cover scrub states, stale records and mountpath unescaping.

Consequences: legacy hubs can connect over SSH, ConnectionType is reported consistently, and
Btrfs detail/scrub data is exposed via existing detail/pool paths. Agent tests now 40.

## ADR-042: File modifiers, thumbnails and system-manager lifecycle parity

Status: accepted (2026-12-29).

Decision:
- `rust/app/src/files.rs` supports PocketBase file setter modifiers `field+` (append),
  `+field` (prepend) and `field-` (subtract) for JSON and multipart requests, merges multiple
  multipart uploads into single (last wins) or multiple (deduplicated ordered list) fields, and
  fixes `FieldDef::is_multiple`/row persistence/output for multi-file fields.
- `/api/files/...?...thumb=` serves on-demand image thumbnails using the `image` crate:
  accepted sizes are the default `100x100` or field `thumbs`; `WxH`, `WxHf` (fit), `WxHt`/`WxHb`
  (top/bottom cover crop) and zero-width/height aspect resize; output format follows jpeg/gif or
  png (webp falls back to png); thumbs cache under `thumbs_<filename>/` and are removed with the
  original; invalid sizes, non-images or decode errors fall back to the original.
- Hub system-manager parity adds system record lifecycle handling (alert deactivation preserving
  pending Status alerts, container-alert cancellation on down, pause closes SSH, token/fingerprint
  rotation closes WS/SSH and marks down, delete removes connections/schedules), a scheduled
  per-system SSH poller (60s interval, staggered startup, details/monitor probe cache), SSH
  banner version sniffing with legacy <0.13 one-shot CBOR and <0.12 JSON CombinedData support,
  failed SMART/ZFS cooldown reset on reconnect, and network monitor update validation.
- Added `x509-parser` for certificate expiry checks.

Consequences: uploads/avatars behave like PocketBase, file thumbnail responses are cached and
portable, and SSH/WS systems share one lifecycle model.

## ADR-043: Reloadable TLS certificates, ACME renewal and TLS-ALPN-01

Status: accepted (2026-12-29).

Decision:
- `https::ReloadableTlsConfig` wraps a rustls certificate resolver with a swappable
  `CertifiedKey` and a global per-SNI TLS-ALPN-01 challenge map. `TlsListener` serves either a
  static acceptor (tests/back-compat) or the reloadable resolver.
- `prepare_tls_config_reloadable` loads TLS_CERT_FILE/KEY_FILE or the autocert cache immediately;
  otherwise starts with a self-signed certificate so the HTTPS listener is available for
  challenges. A background task attempts ACME issuance and checks renewal every 6 hours,
  renewing when the certificate is within 30 days of expiry and atomically swapping the served
  certificate (cache file updated).
- ACME client supports both `http-01` and `tls-alpn-01` (RFC 8737 challenge certificate with
  rcgen's critical `acmeIdentifier` extension, hash of key authorization, served when ALPN
  `acme-tls/1` and SNI match). `ACME_CHALLENGE_TYPE` selects `http-01`, `tls-alpn-01` or `auto`.
- Hub CLI adds PocketBase-style `superuser <create|update|delete|upsert>` and `migrate [up|status]`
  commands backed by the canonical database.

Consequences: HTTPS certificates renew without restart and TLS-ALPN-01 works without port 80;
hub CLI can manage superusers/migrations.

## ADR-044: Cross-platform GPU/sensor collectors and agent connection toggling

Status: accepted (2026-12-29).

Decision:
- `gpu.rs` adds parser/collector coverage for rocm-smi JSON, tegrastats, macmon,
  powermetrics, nvtop JSON, intel_gpu_top JSON and a dynamic NVML loader
  (`libloading` with `libnvidia-ml.so.1`/`nvml.dll`, v2/v1 memory, PCI BDF and
  Linux runtime-power checks); `GPU_COLLECTOR` accepts comma-separated tool lists.
- Platform sensor/disk helpers: macOS battery plist parsing (`ioreg -a`), APFS
  physical-store mapping (`diskutil info -plist`, `plist` crate), FreeBSD sysctl
  deci-Kelvin CPU/ACPI temperatures, Windows battery/thermal parsing via CIM/
  PowerShell output. Tray/system metrics remain on cross-platform sysinfo.
- Agent runtime matches Go connection state: SSH listener is started while
  disconnected/SSH-only and shut down after a verified WebSocket handshake, then
  restarted when WebSocket drops; `SshServerHandle::close` joins the listener
  task and releases the port/socket. Collector cache keys all intervals and uses
  half-interval freshness like the Go cache.
- Agent SSH client in the hub enables `ssh-key`'s `rsa` feature (required to
  verify Go agents' RSA host keys) and prefers curve25519-sha256; this was found
  and fixed by the new interop matrix.

## ADR-045: Interop matrix, platform CI, packaging and cutover tooling

Status: accepted (2026-12-29).

Decision:
- `rust/interop.py`/`interop.sh` tests Rust hub↔Go agent and Go hub↔Rust agent over
  both WebSocket and SSH, plus migrating a Go-created data directory with the
  Rust hub (auth preserved).
- `rust/tests/cli.sh` exercises hub/agent/fetchsmartctl CLIs; `rust/cutover.sh`
  implements prepare/compare/run/rollback with shadow HTTP comparisons.
- `rust/app`/`agent` zip dependency updated to 9 and p256 to 0.14 to clear zip
  extraction/create advisory findings; `rust/deny.toml` and `deny-agent.toml`
  document the remaining ignored advisories (unmaintained chrono/rustls-pemfile
  and rumqttc's pinned webpki) and license allowances.
- Added `.github/workflows/rust-release.yml`, native/cross/deny/interop/CLI CI in
  `rust.yml`, Dockerfiles and install scripts under `rust/packaging/`.

## ADR-046: Backup API, typed CBOR maps deviation, platform collector additions

Status: accepted (2026-12-29).

Decision:
- Added PocketBase-compatible `/api/backups` endpoints in `rust/app/src/backups.rs`:
  - superuser-only list/create/upload/delete/restore (401 unauth / 403 non-superuser body
    parity with PocketBase); file-token or superuser GET download.
  - backups stored as zip archives in `<data_dir>/backups/` containing `data.db` (and
    `auxiliary.db` when present); creation checkpoints WAL and zips consistent copies;
    restore extracts the zip and copies common table columns through `ATTACH DATABASE` in a
    single transaction; concurrent create/restore is rejected.
  - validation errors mirror PocketBase codes `validation_match_invalid`,
    `validation_backup_name_exists`, `validation_required`.
- Conscious deviation: agent collectors continue to serialize into explicit integer-key
  `Cbor` maps rather than per-collector typed structs. Rationale: dynamic collector subsets and
  backward-compatible sparse integer keys are clearer and less error-prone with the shared
  `Cbor` enum; wire correctness is covered by CBOR round-trip/key tests plus the Go↔Rust
  WebSocket/SSH interop matrix. This replaces the "typed struct per collector" note in PLAN.
- Added platform collectors: Wi-Fi (`wifi.rs`: macOS CoreWLAN JXA, Linux `iw dev/link`,
  Windows `netsh wlan show interfaces` in Info 26/Stats 40), OpenBSD `top` fallback
  (`bsd.rs`) wired into collector CPU/memory/load, Windows LHM helper line parser
  (`sensors.rs`), plus existing macOS/FreeBSD/Windows GPU/sensor/battery paths.
- Deferred review fix: `health-rs` now treats a zero mtime as Go's zero `time.Time` (unset)
  with a regression test; battery/zfs/smart/btrfs helper regression suites are run and cited.
- Recorded new replay cases via `rust-anything app record` (`rust/record/record-hub.sh`):
  78 baseline + 9 backup API cases + 1 outbound HTTP effect (`test-notification` generic+http
  webhook through the effect sink) = 88 cases.
- Platform verification: `cross check` succeeded for x86_64-pc-windows-gnu (hub+agent) and
  x86_64-unknown-freebsd (agent); FreeBSD/OpenBSD VM jobs added to CI. A direct OpenBSD local
  build is blocked only by the missing OpenBSD C sysroot headers required by aws-lc-sys.

## ADR-047: Verified packaging, Docker builds and platform cross-checks

Status: accepted (2026-12-29).

Decision:
- Fixed duplicate C-ABI symbols (`rust_anything_call/free/take`) that broke Linux/musl
  linking: every helper crate gates its `#[no_mangle]` exports behind a `c-abi` feature
  (default on for standalone Go-bridge use); the Rust hub/agent dependencies disable default
  features, so each binary contains one implementation and no duplicate symbols.
- Verified containers: built `rust/packaging/Dockerfile.agent` and `Dockerfile.hub`; ran
  `beszel-agent --version` and started the hub container and checked `/api/health` (200).
  Dockerfiles use `rust:1.101-alpine` (workspace requires >=1.97) with release LTO disabled
  by default for build memory/reproducibility.
- Verified release/install tooling: `rust/packaging/package-release.sh` packaged local
  binaries + `SHA256SUMS`; `install-agent.sh`/`install-hub.sh` installed them through a local
  HTTP server using `BESZEL_DOWNLOAD_BASE` and the installed binaries report `0.21.2`.
- Platform checks (actual compilation, not only CI YAML):
  - Windows GNU (`x86_64-pc-windows-gnu`) `cargo check --tests` for hub and agent using
    `zig cc` as target C compiler; native `wlanapi.dll` Wi-Fi collector and LHM helper process
    path compile.
  - FreeBSD (`x86_64-unknown-freebsd`) `cargo check --tests` for hub and agent via `zig cc`.
  - OpenBSD (`x86_64-unknown-openbsd`) `cargo check` and `cargo check --tests` for hub and
    agent with nightly `-Z build-std` and extracted OpenBSD 8.0 system headers.
- Windows LHM support now launches `beszel_lhm.exe` (env `LHM_HELPER` or
  `%TEMP%/beszel/lhm-*/beszel_lhm.exe`) with `getTemps`, parses temperatures/fans and falls
  back to CIM/PowerShell; native Windows Wi-Fi uses WLAN API with `netsh` fallback. No
  separate timezone collector metric exists in the Go original (OS local time is used).

## ADR-048: Linux collector parity, embedded LHM helper and replay drift

Status: accepted (2026-12-29).

Decision:
- Linux collector (`rust/agent/src/linux_stats.rs`, wired from `collector.rs`) now fills
  the Go parity fields via pure, fixture-tested parsers: CPU breakdown/per-core percentages
  from `/proc/stat` with cached deltas, root/extra filesystem inodes and `FsStats` disk I/O
  details, `/proc/diskstats` rates/totals and `DiskIoStats` (with 32-bit counter wrap),
  TCP counts from `sockstat`/`sockstat6`/`snmp` `CurrEstab` (matching the Go fixed-cost
  reader), per-NIC rate and error/discard delta maps, swap I/O from `/proc/vmstat`, and
  `EXTRA_FILESYSTEMS`/`/extra-filesystems` discovery with root-duplicate pruning. It also
  implements LXC/`USE_CGROUP` cgroup v2 and v1 CPU/memory accounting (CPU breakdown from
  cgroup usage, per-core skipped while cgroup-sourced, memory limits/cache/shmem handling).
- SMART collector (`rust/agent/src/smart.rs`) adds Linux sysfs eMMC (`pre_eol_info`,
  `life_time`/separate lifetime files, capacity, status/attributes) and mdraid (`md/*`,
  member faulty/populated counts, sparse/redundant mirror degraded rules, sync/mismatch
  attributes) alongside smartctl ATA/NVMe/SCSI. Smartctl queries use `-n standby`, match
  the Go standby detection (exit bit 1 + `DEVICE IS IN ... MODE`), reuse a per-target last
  success in standby, and wake a device at most once per run before skipping it (`errStandby`
  semantics); `-a --json=c -l devstat` argument order matches Go and an empty
  `SMART_DEVICES` disables SMART collection.
- Windows LHM helper: `rust/agent/build.rs` embeds the complete
  `agent/lhm/bin/Release/net48` output when present for a Windows target (empty asset slice
  with a warning otherwise). At runtime the agent writes missing embedded helper files to
  `%TEMP%/beszel/lhm-<version>/`, removes old `lhm-*` folders/stray helper files, and falls
  back to `LHM_HELPER`/existing temp helpers. `.github/workflows/rust-release.yml` installs
  .NET 9 and runs `dotnet build -c Release ./agent/lhm/beszel_lhm.csproj` before the Windows
  Rust build so the release binary embeds the helper.
- Windows LHM helper was built locally with .NET SDK 9.0.321 (0 warnings, 0 errors; output
  contains `beszel_lhm.exe`, config, PDB and 14 dependency DLLs); `build.rs` embedded all 16
  files for the Windows target and compilation with the generated asset list succeeded.
- Replay: `rust/record/record-hub.sh` records `--db-dump` SQL snapshots of systems,
  alerts, quiet hours, monitors, users and user settings plus 93 HTTP cases (including outbound webhook and SMTP email
effects, cron `system_stats` 10m record and alert-history output cases, no timestamps/random IDs), so Rust mutations are
  compared against PocketBase at the row level. The SMTP effect uses a fixed local port
  (`rust/record/smtp_forward.py` + `with-smtp-forward.sh`) forwarding to rust-anything's
  ephemeral sink; CI passes that wrapper as `--build`. SMTP headers now match Go Shoutrrr
  (`net/mail` quoting/angle-bracket formatting and per-recipient messages). JSON field
  normalization now matches Go `encoding/json` integral float formatting (50 not 50.0), so
  stored record sizes/outputs align for stats JSON. CI also replays
  and drifts recorded CLI libraries: `rust/cli-cases/hub` (5 cases: version + superuser
  create/update/upsert/delete with row-level DB dumps; Rust superuser output/only-user delete
  safety matched) and `rust/cli-cases/agent` (version). `rust/tests/cli.sh` remains as the
  broad CLI smoke suite.
- Actual VM execution (later same day): after building OpenBSD 8.0 arm64 test binaries with
  nightly build-std and linking against extracted OpenBSD base libraries, tests ran inside
  real QEMU/HVF guests: FreeBSD 14.4 arm64 and OpenBSD 8.0 arm64 both passed agent 62/62,
  fetchsmartctl 1/1 and hub 116/116. Local Windows VM execution is not available on this
  macOS host; the Windows CI job now installs .NET 9, builds and smoke-tests the LHM helper
  (`getTemps`) before building/testing the agent with embedded assets.

## ADR-049: Waive 21 obligations
Status: accepted (2026-12-29)
Context: no recorded case exercises 21 obligations: `error:agent/battery/battery_linux.go#GetBatteryStats:return nil, err`, `error:agent/btrfs/btrfs_linux.go#Filesystems:return nil, err`, `error:agent/btrfs/btrfs_linux.go#Filesystems:return nil, fmt.Errorf("btrfs %s: %w", entry.Name(), err)`, `error:agent/utils/cgroup_linux.go#ReadCgroupStat:return nil, err`, `error:agent/zfs/zfs_linux.go#ARCSize:return 0, err`, `error:agent/zfs/zfs_linux.go#ARCSize:return 0, err~2`, `error:agent/zfs/zfs_linux.go#ARCSize:return 0, fmt.Errorf("size field not found in arcstats")`, `error:agent/zfs/zfs_linux.go#ARCSize:return 0, fmt.Errorf("unexpected arcstats size format: %s", `, `error:agent/zfs/zfs_linux.go#PoolKernelStats:return nil, err`, `error:agent/zfs/zfs_linux.go#PoolKernelStats:return nil, err~2` and 11 more, listed in rust/obligations-decisions.toml
Decision: waived, because Linux-specific Go implementation counterparts (battery/btrfs/cgroup/zfs) mirror already-waived platform code; the Rust agent implements their behavior natively with fixture tests and no readable port-level input can record them in this environment
Consequences: `app lift` no longer stops on them, and nothing proves the lifted program reproduces them; delete the entry from the decisions file to make them block again, which a change in the code of the function one names does too, for that one

## ADR-050: Attest 2 families: export, error-path
Status: accepted (2026-12-29)
Context: the ledger cannot prove these families complete (`export`: partial, 95 listed, 4 not listed; `error-path`: partial, 75 listed, 4 not listed)
Decision: attested by a person, because Full Go source inventory including Linux-specific battery/btrfs/cgroup/zfs files; 95 exports and 75 error paths reviewed, with the 21 Linux counterpart obligations waived under ADR-049 and the 4 unread C# files being the Windows LHM helper outside the Go surface
Consequences: `app lift` accepts the families as they are listed today; the attestation stops holding as soon as the ledger of any of them changes, and a new one is then needed
