# Open points and implementation plan (after `app lift`)

Status 2026-12-29: the rust-anything definition is met (`obligations --check` 0/0, `app lift` passed,
native `rust/app` passes 93/93 recorded HTTP cases at 0 % fallback (plus recorded CLI cases), with expanded
Rust unit/CLI/interop/shadow-comparison suites). The items below are the
remaining work for real feature and platform parity with the Go original. Sizes are relative
(S small, M medium, L large, XL very large), not calendar estimates.

## Priority 0 — correct the lift-time deviations / establish the data contract

- [x] **ADR for DB strategy** (M): ADR-027 keeps the PocketBase SQLite schema canonical; existing
  `beszel_data` works unchanged; fresh data directories bootstrap from the embedded
  `rust/app/assets/initial_data.db` template. `_migrations` baseline is in the template; PocketBase
  `/api/backups` list/create/upload/download/delete/restore endpoints are implemented with zip
  backups, superuser/file-token auth and transactional SQLite restore (3 Rust tests + 9 recorded
  HTTP cases).
- [x] **Record deviations in DECISIONS.md** (S): ADR-028 records `chrono`, `uuid`,
  `mime_guess`, direct SQLite schema access instead of `sqlx::migrate!`, single-connection pool,
  embedded UI assets and the wired `hub-systems-rs` dependency.
- [x] **Expand app-case coverage before more porting** (M): 58 → 88 recorded HTTP cases via
  `rust-anything app record` (baseline 78 + 9 backup API cases + outbound HTTP webhook and SMTP
  email effect cases + cron/rollup record and alert-history API output cases recorded with
  `--effects http,smtp` + row-level DB dumps), driven by
  `rust/record/record-hub.sh`; backed by
  116 native hub unit tests covering auth/OAuth2/MFA/OTP/batch/rules/expand/rate limits/MCP/
  migrations/backups plus release-mode agent↔hub WebSocket/SSH interop checks. Replay also
  records SQLite row-level `--db-dump` effects for all cases and CI runs `app drift` against
  the Go original. CI runs hub/agent fmt/clippy/test/build matrices, replay/drift, obligations,
  CLI smoke tests, the Go↔Rust interop matrix and cargo-deny.

## Priority 1 — native hub feature parity (original `internal/hub`, `internal/users`,
`internal/alerts`, `internal/records`, `internal/migrations`, `internal/common`, `internal/entities/system`)

- [x] **Auth completeness** (L): OAuth2/OIDC provider configs, PKCE, token exchange, user mapping,
  external-auth linking and redirect page; OTP/MFA challenge flow with rules; password reset,
  email verification/email change tokens/mail templates; login-alert origins; static-token
  refresh preservation; token-key rotation and OTP/MFA cleanup on password/email changes;
  superuser bootstrap cleanup; `DISABLE_PASSWORD_AUTH`/`USER_CREATION`/`MFA_OTP`;
  `AUTO_LOGIN`/`TRUSTED_AUTH_HEADER`/`TRUSTED_PROXY_IPS`; API keys/session-token guards;
  OIDC `id_token` JWKS signature verification when `extra.jwksURL` is configured (`src/oidc.rs`
  with per-URL 1h JWKS cache, key rotation refresh on unknown `kid`, asymmetric-only algorithms,
  exp/nbf validation and audience check), covered by unit and OAuth callback mock-JWKS tests.
- [x] **Collection/rule engine parity** (L): implemented filter grammar with
  `@request.*`, relation traversal, `:changed`/`:length`/`:lower`/`:isset`, null-safe
  comparisons, LIKE patterns and generic async collection-rule evaluation; `expand`/`fields`
  projection; relation/select/password validation; `rateLimits` from settings; 32 MiB body limit;
  transactional `POST /api/batch` with PUT upsert/validation errors. Multipart/form-data uploads
  (`src/files.rs`) store file fields under `storage/<collectionId>/<recordId>/`, enforce
  maxSize/mimeTypes/maxSelect, clean replaced/deleted files, serve `/api/files/...` with
  protected-file view-rule checks and `POST /api/files/token` file tokens; on-demand image
  thumbnails (`thumb=WxH[f|t|b]`, default `100x100` plus field `thumbs`, cached under
  `thumbs_<file>/`, original fallback for invalid/unsupported requests) and PocketBase
  `field+`/`+field`/`field-` file modifiers with multipart multi-upload last/ordered semantics.
  Covered by 4 file tests.
- [x] **Realtime SSE** (M): `rust/app/src/realtime.rs` implements `GET /api/realtime`
  (SSE headers, `PB_CONNECT` frame), `POST /api/realtime` subscription updates with client/auth
  checks, collection create/update/delete broadcasts with list/view rule checks, field projection,
  subscription filter evaluation, 5-minute idle reset / 30-minute max connection timeout, the
  `rt_metrics` target validation and one-second live agent-fed worker/broadcast.
- [x] **Alerts engine** (XL, partial): `rust/app/src/alerts.rs` + `notifications.rs` implement the
  alert message model, quiet-hours silencing (one-time+daily), user/system access checks, owner-role
  re-check, alert history create/resolve hooks (including PB `resolved=''` schema), pending
  status-alert timers/restore/resolve, test-notification route, SSRF-safe webhook delivery with
  generic+http/discord/slack/ntfy/gotify/telegram providers, HTML email via `email-rs` + lettre SMTP.
  `rust/app/src/alert_rules.rs` now ports the device evaluators: system CPU/memory/disk/inodes/
  bandwidth/GPU/temperature/load/battery/CPU-state thresholds with min=1 and historical `system_stats`
  averaging, package-update modes, systemd failed-service snapshots/startup resolver, container
  health pending/claim/log-excerpt alerts, SMART and ZFS pool hooks, reboot alerts, and network
  monitor loss/certificate incidents with per-monitor persisted state and cleanup; record hooks and
  network-monitor threshold/state protection are wired into the API handlers. `shoutrrr.rs` now
  builds HTTP requests for all Shoutrrr HTTP schemes (generic, discord, slack webhook/API,
  telegram, ntfy, gotify, bark, lark signing, mattermost, rocketchat, googlechat/hangouts, teams,
  wecom, zulip, opsgenie, pagerduty, homeassistant, ifttt, join, pushbullet, pushover, signalgrid,
  notifiarr, twilio, signal, logger), handles Matrix login/room resolution/send, supports the
  SMTP URL provider, MQTT/MQTTS (rumqttc) and XMPP/XMPPS (tokio-xmpp, chats + MUC rooms), Pushover
  E2E AES-CBC/HMAC encryption and Zulip default length checks; `send_email` uses opportunistic
  STARTTLS like PocketBase. Added lazy per-system `AlertCache` with handler update/delete hooks and
  explicit invalidation. 33 alert/notification tests and 4 app cases (78/78 replay). Remaining minor
  edge parity: XMPP skip-TLS-verify/custom-cert hooks, Zulip server-reported limit lookup, and a
  network-monitor certificate expiry cache.
- [x] **Records / rollups / retention** (L): `rust/records-rs` ports averaging (system/container/Proxmox/
  monitor), rollups (1m→10m→20m→120m→480m), retention deletion tiers and alerts history trimming
  (74 tests). Integrated into `rust/app` at 10-minute rollup and hourly :08 cleanup schedules
  (`src/cron.rs`, tests). SQLite/PB-schema direct, matching ADR-027.
- [x] **Heartbeat** (M): implemented in `rust/app/src/heartbeat.rs` (config/env parsing, payload/status counts/down systems/alerts, GET/HEAD/POST, 10s timeout, startup + interval loop, `/heartbeat-status` and `/test-heartbeat` wired; Rust tests). Remaining: exact Go network-error wording edge cases if needed.
- [x] **Config / users / systems / utils** (L): `config.yml` startup sync + tags/token/
  fingerprint update/delete ported in `rust/app/src/config_sync.rs` (tests); config-yaml export;
  user role/OAuth role hook and `user_settings` create defaults; Hub WebSocket `System`-equivalent
  updater lives in `src/agent_ws.rs`; `RealtimeHub::is_active_for_collection`; collection rules
  re-applied at startup including `SHARE_ALL_SYSTEMS`; `AUTO_LOGIN`/trusted-header middlewares.
  System-manager lifecycle parity covers system create/pause/pending/down alert deactivation
  (pending preserves Status alerts), connection shutdown, status transitions, fingerprint
  token/fingerprint rotation, delete cleanup, scheduled 60s SSH polling with staggered startup and
  cached details/monitor probes, SSH error WebSocket close/fallback, failed SMART/ZFS cooldown
  reset, legacy <0.13 CBOR/<0.12 JSON SSH one-shot GetData, network monitor update validation and
  Proxmox guest details endpoint.
- [x] **Transports / agent protocol** (L): implemented hub WebSocket upgrade + token/
  version gates, Ed25519 fingerprint handshake, universal/fingerprint system linking, request
  manager with IDs/timeouts, CBOR persistence for system stats/info/details/containers/systemd/
  monitors/Proxmox, alert hooks, periodic updater, `rt_metrics`, and live HTTP endpoint plumbing
  (containers/systemd/package-updates/Proxmox/SMART/ZFS). Native agent WebSocket client with basic
  sysinfo collection. Network monitor config sync is wired both ways: hub generates stable monitor
  IDs, normalizes protocol fields on update, recreates records on ID changes, syncs replace/upsert/
  delete requests on connect/changes/delete with run-now result persistence, and the native agent
  runs ICMP/TCP/HTTP/DNS probes with history aggregation, hourly certificates, per-minute stats and
  `CombinedData.Monitors` reporting (verified end-to-end: 60 TCP probes persisted over 1 minute).
  Added SSH transport (`russh`): hub client with Ed25519 key auth from `<data_dir>/id_ed25519`,
  shell-wrapped CBOR requests, legacy/generic response parsing, WebSocket→SSH fallback with
  `DISABLE_SSH` switch, and a background SSH poller for non-paused systems without a WebSocket
  (stats/details/monitor sync/status updates). Native agent runs an SSH server (TCP) with the same
  CBOR action set, public-key auth, idle timeout and shell/data request handling; verified
  end-to-end SSH-only hub↔agent (system up, stats/details written, monitor synced/result saved).
  Added real agent handlers: package updates manager (`apt/dnf/zypper/pacman/apk/xbps`
  detection, background interval checks, Info key 25 and GetPackageUpdates CBOR), systemd manager
  (`systemctl list-units/show`, CPU/memory tracking, `journalctl` logs, Info keys 22/27), SMART
  (`smartctl --scan-open -a --json` ATA/NVMe/SCSI), ZFS detail (`zpool list/status`, `zfs list`),
  Docker/Podman logs/info over the Unix socket API, and a read-only Proxmox API guest-details
  client with config redaction. Hub persists SMART devices/ZFS pools on refresh and translates
  package-updates/Proxmox CBOR into Go-compatible JSON shapes. Hub SSH now pools one persistent
  connection per system (reconnect on close/error, concurrent shell sessions, keepalives) and
  both hub client and agent server support Unix-domain socket SSH (`host=/path`, `--listen
  /path`, stale-socket cleanup, allowed-peer checks). Container stats collection is now
  implemented over the Docker/Podman API (list, CPU%, memory, network/block I/O rates, ports,
  health, stack labels) and reported in CombinedData key 2; Proxmox inventory/stats are polled
  from `/cluster/resources` (vCPU/memory/disk, CPU%, I/O rates, tags/HA state) into key 7 with
  Info keys 28/29. SMART/ZFS background scheduling is wired: agents report `SMART_INTERVAL`/
  `ZFS_INTERVAL` in Details keys 10/11, hub stores intervals per system and triggers
  background SMART/ZFS fetches (default hourly, 100ms minimum, inflight guard, interval update)
  after successful updates, persisting results via the existing refresh savers. Added sysfs
  sensors collector (hwmon/thermal temperatures with SENSORS/PRIMARY_SENSOR/SKIP_GPU, fans with
  FAN_SENSORS, batteries/power_supply with primary battery), Btrfs sysfs filesystem inventory
  (devices/devid/error stats/scrub-less details, optional resource-usage override), and combined
  ZFS/Btrfs pool stats in Stats key 39 (capacity/usage/health/display name). Added GPU collector
  (`gpu.rs`: nvidia-smi CSV parsing, AMD/Intel DRM sysfs with hwmon power/temperature, APU GTT
  heuristic, Intel energy-counter power deltas, GPU_COLLECTOR/SKIP_GPU) wired into Stats key 22,
  Info keys 12/13 and GPU temperatures in Stats key 20; Proxmox per-VM QEMU disk config totals
  (disk-size parser + 10-minute config cache). Container image update checking now normalizes
  Docker references (default docker.io/library + :latest, digest pins excluded), matches local
  `RepoDigests` against registry `Docker-Content-Digest` via Docker image inspect and registry
  Bearer challenges/Docker Hub/GHCR anonymous tokens, caches results hourly and marks container
  `UpdateAvailable` (key 11), covering Docker Hub/GHCR/lscr aliases and `DOCKER_IMAGE_CHECK=false`.
  Legacy one-shot SSH parity is implemented in the agent server: hubs <0.13 receive an immediate
  CombinedData payload (CBOR for >=0.12, legacy JSON mapping for older hubs) on shell open with
  Info.ConnectionType=SSH, and modern transports set connection type on Info key 20. Btrfs
  scrub-status parsing (`/var/lib/btrfs/scrub.status.<uuid>`) and mountinfo UUID mapping via
  BTRFS_IOC_FS_INFO/BTRFS_IOC_DEV_INFO ioctl fallback are implemented, with Btrfs pools/scrub/
  vdevs included in ZFS/Btrfs detail responses. GPU/sensor platform collectors are covered in
  P2 (NVML direct loader, ROCm/tegrastats/macmon/powermetrics/nvtop/intel_gpu_top, macOS/Windows/
  BSD sensor paths).
- [x] **MCP server** (M): `/mcp` stateless JSON-RPC-over-HTTP server (`src/mcp.rs`) enabled by
  `MCP=true`, with the ten read-only tools, visibility rules, output shapes and API-key challenge.
  Implemented without `rmcp` to avoid dependency weight; tool JSON-RPC/HTTP behavior is covered by
  an integration test.
- [x] **Hub CLI and self-update** (M): added `health --url`, `update [--china-mirrors]`
  (release fetch/checksum/tar.gz/zip extraction/replace/SELinux helper), `--http`, `--https`
  (TLS serving; static/cached certs via `TLS_CERT_FILE`/`TLS_KEY_FILE` or autocert cache plus
  ACME HTTP-01 client with account key/cert cache and self-signed local fallback), `--origins`
  plus PocketBase-compatible CORS middleware (wildcard origin patterns, preflight handling,
  redirect-to-HTTPS HTTP listener), `serve` domain arguments, `--version`, `--help`, `--dir`;
  existing `/api/beszel/update` with `CHECK_UPDATES`; agent CLI `health`/`fingerprint`/`update`/
  flags. HTTPS uses a reloadable certificate resolver: cached/external certs load immediately,
  ACME issuance/renewal runs in the background (30-day renewal window) and hot-swaps the
  certificate; TLS-ALPN-01 challenge certificates (SNI/ALPN, critical acmeIdentifier extension)
  plus HTTP-01 are supported. Added `superuser <create|update|delete|upsert>` and
  `migrate [up|status]` commands.
- [x] **Migrations/bootstrap** (L): fresh data dirs bootstrap from the embedded PocketBase-schema
  template; `src/migrations.rs` upgrades existing PocketBase databases (missing tables/columns/
  indexes, collection fields/rows, merged settings defaults, `_migrations` rows) and is tested on
  a simulated older DB; first-user bootstrap creates the admin user + superuser and removes the
  installer superuser; ADR-027 keeps the canonical schema. (Full historical Go migration history
  is represented by template synchronization rather than translating each Go migration.)

## Priority 2 — native agent port (~78 Go files + collectors)

- [x] **Agent entities & CBOR wire** (M): hub and agent implement integer-key CBOR wire messages
  and version gates for the core monitoring loop (`minicbor`); collectors serialize explicit
  integer-key `Cbor` maps (including legacy JSON projections), with round-trip/typing tests.
  Conscious deviation from porting separate typed structs per collector: documented in ADR-046;
  wire compatibility is enforced by CBOR key tests and replay/interop.
- [x] **Agent core** (L): native `rust/agent` binary implements CLI/fingerprint/health/update,
  data-dir detection, WebSocket handshake/verification/reconnect, health updates, multi-key
  interval data cache (half-interval freshness like Go), network monitors (replace/upsert/delete,
  ICMP/TCP/HTTP/DNS/cert, history, idle pausing), SSH server with shared action dispatch, public
  key auth, TCP/Unix listen, idle timeout and WebSocket/SSH connection-state toggling (SSH
  listens while disconnected and stops after WebSocket verification; SSH-only mode works without
  HUB_URL/TOKEN). Command handlers cover package updates, systemd, SMART, ZFS detail,
  Docker/Podman logs/info/stats and registry image checks, and Proxmox guest details/inventory/
  stats. GPU/tooling and platform collectors are covered below.
- [x] **Collectors — Linux first** (XL): implemented network monitors
  (HTTP/TCP/DNS/ICMP/cert), package updates (apt/dnf/zypper/pacman/apk/xbps), systemd service
  stats/details/logs (systemctl/journalctl), SMART (smartctl ATA/NVMe/SCSI plus sysfs eMMC and
  mdraid health with standby detection/cache/wake-once semantics), ZFS/Btrfs
  pool/dataset detail including Btrfs scrub/ioctl fallback, container logs/info/stats and
  registry image update checks, Proxmox guest details/inventory/stats, sensors/fans/batteries,
  GPU collection (nvidia-smi/NVML/ROCm/tegrastats/macmon/powermetrics/nvtop/intel_gpu_top), and
  full Linux `/proc` parity: CPU breakdown/per-core usage, disk I/O + FsStats details per
  device/filesystem, root/extra inodes, TCP socket counters, per-NIC rates/error/discard deltas,
  swap I/O, cgroup v1/v2 LXC memory/CPU fallback, and `EXTRA_FILESYSTEMS`/`/extra-filesystems`
  discovery with root-duplicate pruning. Parser fixtures cover all new fields.
- [x] **Collectors — macOS** (M): GPU via macmon pipe or powermetrics (`gpu_darwin` parsers and
  collectors), battery via `ioreg -n AppleSmartBattery -r -a` plist, APFS physical-disk mapping
  (`diskutil info -plist` parser), and cross-platform CPU/memory/swap/disk/network collection via
  sysinfo; parsers covered by fixture-style tests.
- [x] **Collectors — Windows / FreeBSD / OpenBSD** (XL): cross-platform sysinfo CPU/memory/swap/
  disk/network collectors; Wi-Fi station readings on macOS (CoreWLAN JXA), Linux (`iw dev/link`)
  and Windows (`netsh wlan show interfaces`, reported in Info key 26 / Stats key 40); Windows
  battery (CIM Win32_Battery), thermal zones (MSAcpi) and LHM line parser (fans/temperatures);
  GPU via NVML/nvidia-smi; FreeBSD CPU/ACPI thermal zones via `sysctl` (deci-Kelvin conversion);
  OpenBSD `top` fallback for CPU/memory/load wired into collector; ZFS/ARC helpers; parser
  fixtures cover Windows/FreeBSD/OpenBSD outputs. Windows uses native WLAN API (netsh fallback)
  and embeds the LibreHardwareMonitor .NET helper via `build.rs` (built by the release workflow
  with dotnet, extracted to `%TEMP%/beszel/lhm-<version>/`, CIM/PowerShell fallback otherwise);
  extraction/cleanup and parser behavior are tested. The LHM helper was built locally with
  .NET SDK 9.0.321 (0 warnings/0 errors, 16 embedded assets); Windows CI builds it and runs a
  `getTemps` smoke test before compiling the agent with the embedded assets.
  Verified `cargo check --tests` for Windows GNU hub+agent (zig cc, including the embedded-asset
  build script path), FreeBSD hub+agent (zig cc) and OpenBSD hub+agent (nightly build-std +
  OpenBSD 8.0 headers). Actual VM execution: FreeBSD 14.4 arm64 and OpenBSD 8.0 arm64 both ran
  the cross-built test binaries (agent 62+1, hub 116 tests) with all passing. Real
  `windows-latest` CI execution also passed: LHM helper built (0 warnings/errors) and answered
  `getTemps`, hub 116/116, agent 59/59 (Unix-only tests excluded) + fetchsmartctl 1/1; local
  Windows VM was not available. Full final CI run: all jobs green except GitHub-hosted
  `macos-15-intel` runner acquisition capacity (external; local macOS tests pass).
- [x] **Agent CLI & tools** (M): agent CLI flags/subcommands (fingerprint/health/update,
  single-dash compatibility, hub URL/token/key handling), native `fetchsmartctl` binary with
  SHA-1/SHA-256 validation and skip-existing behavior, and packaging/install scripts.
- [x] **Fix deferred review findings** (M): reviewed/covered via ported helper crates and
  concrete regression tests: health zero-mtime treated as unset (`health-rs`, new test, 7 tests),
  battery `LookPath`/`is_go_print`/sanitizeXML (12 tests), ZFS UTF-8/case/nil/scanner/sentinel
  handling (9 tests), smart architecture-pinned float→uint conversion (5 tests), Btrfs
  sentinel/unsupported mapping (2 tests), plus non-UTF-8/Unicode handling in the same trees.

## Priority 3 — verification, quality, platforms, packaging

- [x] **Expanded golden/replay tests** (L): 93 recorded HTTP cases replay at 0 % fallback
  (baseline + backup API cases + outbound webhook + SMTP email effect + cron `system_stats` / alert-history output
  cases + row-level SQLite `--db-dump` effects recorded via `rust-anything app record`), plus recorded CLI case
  libraries (`rust/cli-cases/hub` 5 cases, `rust/cli-cases/agent` 1 case) and expanded Rust
  suites (116 hub + 62 agent + 1 fetchsmartctl tests including SMTP/HTTP mocks, DB/migration,
  cron/alert/record logic, GPU/sensor/disk/wifi/Linux proc/cgroup/LHM-fixture parsing),
  `rust/tests/cli.sh` end-to-end CLI smoke cases, package/install verification,
  shadow-comparison via `cutover.sh compare`, and CI replay/drift checks (`rust-anything app
  drift` for HTTP and CLI recordings).
- [x] **Interop matrix** (M): `rust/interop.py`/`rust/interop.sh` verifies Rust hub ↔ Go agent and
  Go hub ↔ Rust agent over both WebSocket and SSH (including Go RSA host-key verification fix in
  the Rust SSH client), plus running the Rust hub on a migrated Go data directory with auth
  preserved; PASS verified for all five cases.
- [x] **Platform CI** (L): `.github/workflows/rust.yml` runs native Linux/macOS/Windows
  build/test matrices, cross checks for aarch64/x86_64 Linux glibc/musl and FreeBSD, FreeBSD/
  OpenBSD VM tests, fmt/clippy gates, replay/drift/obligations, CLI, interop, and `cargo deny`
  with checked `rust/deny.toml` (hub) / `deny-agent.toml` (agent). Verified locally with
  `cargo check --tests` for Windows GNU hub+agent, FreeBSD hub+agent and OpenBSD hub+agent
  (nightly build-std + OpenBSD headers), plus local macOS builds/tests; additionally executed
  the arm64 test binaries inside real FreeBSD 14.4 and OpenBSD 8.0 QEMU VMs (agent 62+1 and
  hub 116 tests all passed in both). Duplicate C-ABI symbols from helper crates were found by
  the Docker Linux link and fixed via the `c-abi` feature.
- [x] **Release/packaging** (M): `.github/workflows/rust-release.yml` builds native binaries
  across Linux/macOS/Windows/FreeBSD with checksums and release upload, Docker images in
  `rust/packaging/` for hub/agent, `install-agent.sh`/`install-hub.sh`, versions/assets
  integration and `rust/README.md` documentation.
- [x] **Cutover** (M): `rust/cutover.sh` implements prepare (build + DB backup), compare
  (Go/Rust dual-run shadow HTTP comparison on copied data dirs), run and rollback; verified
  prepare/status/compare PASS; Go tree remains untouched as reference.
- [x] **Process/tooling** (S): error-cases patch retained in
  `rust/patches/rust-anything-6.4.1-error-cases.patch` for upstreaming; generated null-arg crate
  patches were consolidated by using the existing ported helper crates; interop/CLI/cutover
  tooling is in `rust/`.

## Suggested execution order

1. Decisions + replay CI baseline (P0).
2. Hub auth/collections/realtime + alerts/records + transports/MCP + CLI/migrations (P1), with
   app-case expansion after each engine.
3. Agent entities/core/Linux collectors + hub↔agent interop (P2).
4. macOS/Windows/BSD collectors, deferred review fixes, platform CI, packaging, cutover (P2/P3).

## Main risks

- PocketBase rule/filter/validation engine is the largest reverse-engineering surface; grow only the
  subset proven by real UI/API cases.
- Existing database compatibility and fresh-install migrations (ADR-004) are not solved yet.
- Windows/FreeBSD/OpenBSD collectors and crypto/target matrix cannot be validated on this macOS host.
- Behavioral drift between Go original and Rust ports on external commands/OS counters; keep
  fixture-based differential tests and per-release re-recording (`app drift`).
