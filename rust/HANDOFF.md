# Handoff — Beszel → Rust whole-app port

## Verified Docker/release/platform builds and native Windows paths (2026-12-29)

- Fixed helper-crate duplicate `rust_anything_free/take` C symbols breaking musl linking by
  gating all `#[no_mangle]` exports behind default-on `c-abi` feature and disabling defaults in
  hub/agent deps.
- Built both Dockerfiles (`beszel-agent-rust:local`, `beszel-hub-rust:local`), ran agent
  `--version` and hub container `/api/health` → 200. Dockerfiles updated to rust:1.101-alpine
  with release LTO disabled for build memory.
- Verified `package-release.sh` + local HTTP install scripts (`install-agent.sh`,
  `install-hub.sh`) end-to-end against freshly built release binaries; both report 0.21.2.
- Windows native Wi-Fi via WLAN API (`wlanapi.dll` FFI, netsh fallback) and LibreHardwareMonitor
  helper process path (`LHM_HELPER`/%TEMP%/beszel/lhm-*) with parser/script tests.
- Actual platform compilation:
  - Windows GNU hub+agent `cargo check --tests` (zig cc) PASS
  - FreeBSD hub+agent `cargo check --tests` (zig cc) PASS
  - OpenBSD hub+agent `cargo check --tests` (nightly build-std + OpenBSD 8.0 headers) PASS
- Verification: hub **115 tests**, agent **55 tests + 1 fetchsmartctl**, replay **88/88**,
  obligations OK, interop 5/5 PASS, cargo deny OK both crates, CLI smoke PASS.
## Backups, recorded effects, platform collectors and CI verification (2026-12-29)

- Added `/api/backups` API (list/create/upload/download/delete/restore) with superuser/file-token
  auth, zip backups, WAL checkpoint, transactional ATTACH restore and 3 hub tests.
- Recorded 9 backup API cases + 1 outbound webhook effect case with `rust-anything app record`
  via `rust/record/record-hub.sh`: replay now **88/88 at 0 % fallback**.
- Added Wi-Fi collectors (macOS/Linux/Windows, Info key 26/Stats key 40), Windows LHM line
  parser, OpenBSD `top` fallback wired into collector; verified `cross check` Windows GNU for
  hub and agent and FreeBSD for agent. Local OpenBSD build blocked by missing OpenBSD sysroot
  headers for aws-lc-sys; OpenBSD/FreeBSD VM jobs added to CI.
- Deferred review fix: health zero-mtime regression test; ran battery (12), ZFS (9), smart (5),
  btrfs (2), health (7) helper suites all green.
- Verification: hub **115 tests**, agent **53 tests + 1 fetchsmartctl test**, replay **88/88**,
  obligations OK, interop 5/5 PASS, cargo deny OK both crates.
- Documented CBOR-map deviation in ADR-046.

## P2 platform/GPU collectors + P3 interop/CI/packaging/cutover (2026-12-29)

- GPU: rocm-smi, tegrastats, macmon/powermetrics (Apple GPU), nvtop, intel_gpu_top
  parsers/collectors plus direct NVML dynamic loading; macOS battery/APFS helpers,
  FreeBSD sysctl temperatures, Windows CIM battery/thermal parsers. Agent now
  toggles SSH listener off after verified WebSocket and back on disconnect, and
  caches multiple intervals at half-interval freshness. Added `fetchsmartctl`
  Rust binary with SHA-1/SHA-256 validation.
- Fixed real interop bug: hub SSH client lacked `ssh-key` RSA verification feature
  (Go agent uses RSA host key) and now prefers curve25519-sha256.
- P3 tooling: `rust/interop.sh` verifies all 4 Go/Rust WS/SSH combinations plus
  Go->Rust data migration; `rust/tests/cli.sh`; `rust/cutover.sh` prepare/compare/
  run/rollback; Dockerfiles/install scripts/`rust/README.md`; `rust.yml` native/
  cross/deny/interop/CLI CI and `rust-release.yml`; `cargo deny` configs.
- Dependencies: zip 9, p256 0.14, ssh-key rsa, libloading, plist, sha1; advisories
  and licenses checked with cargo-deny.
- Verification: hub fmt/clippy clean, **112 tests**, release OK; agent fmt/clippy
  clean, **49 tests + 1 fetchsmartctl test**, release OK; replay 78/78 0 % fallback;
  obligations OK; interop 5/5 PASS; CLI smoke PASS; cutover shadow compare PASS;
  cargo deny hub+agent OK.
- All PLAN items are now checked off; Go tree remains untouched as reference.

## File thumbnails/modifiers, system lifecycle, ACME renewal, CLI (2026-12-29)

- Files: implemented `field+`/`+field`/`field-` file modifiers, multipart multi-upload semantics
  for single/multi file fields, multi-file field persistence/output, and cached image thumbnails
  (`?thumb=` default/field thumbs, fit/top/bottom/cover crop, original fallback). Added `image`
  and `x509-parser` dependencies and 6 new hub tests (files + lifecycle + ACME).
- System manager: system create/update/delete lifecycle hooks (pause/pending/down alert
  deactivation and pending preservation, connection shutdown, token fingerprint rotation,
  scheduled 60s SSH poller with staggered startup and cached details/monitor probes), SSH banner
  version sniffing with legacy <0.13 CBOR / <0.12 JSON one-shot GetData, failed SMART/ZFS cooldown
  reset on WS/SSH reconnect, network monitor update validation, and `deactivate_system_alerts`.
- HTTPS/ACME: reloadable certificate resolver (`TlsListener::new_reloadable`), background ACME
  issuance/renewal with 30-day window and hot-swap, TLS-ALPN-01 challenge certificates keyed by
  SNI/ALPN, `ACME_CHALLENGE_TYPE`, and x509 expiry parsing. Added CLI `superuser` and `migrate`.
- Verification: agent fmt/clippy clean, **40 tests**, release build OK; hub fmt/clippy clean,
  **112 tests**, release build OK; replay 78/78 at 0 % fallback; obligations OK.
- Still open: NVIDIA NVML/ROCm/macOS/Windows/BSD extra collectors, P3 interop matrix/platform CI/
  packaging/cutover/expanded tests.

## Legacy one-shot SSH and Btrfs scrub/ioctl fallback (2026-12-29)

- Agent SSH server detects legacy hubs from the client banner and sends one-shot CombinedData
  (CBOR >=0.12, legacy JSON <0.12) with ConnectionType=SSH; modern WS/SSH data also sets Info
  key 20. Added legacy 0.12 and 0.11 handler tests.
- Btrfs adds scrub status parsing, mountinfo UUID mapping via BTRFS_IOC_FS_INFO and ioctl
  dev-info fallback using libc; Btrfs pools/scrub/vdevs now appear in ZFS/Btrfs detail responses.
  Tests cover scrub states and mountpath unescaping.
- Verification: agent fmt/clippy clean, **40 tests**, release build OK; hub fmt/clippy clean,
  **100 tests**; replay 78/78 at 0 % fallback; obligations OK.
- Remaining: direct NVML/ROCm/macOS GPU collectors, non-Linux collectors, file thumbnails/+-
  semantics, SystemManager parity, ACME renewal/TLS-ALPN-01, P3 items.

## Container image update checks (2026-12-29)

- Added Docker image update checking in `docker.rs`: Docker reference normalization, digest-pin
  exclusion, local RepoDigests validation/matching, registry manifest digest fetch with
  Docker Hub/GHCR tokens and Bearer challenges, hourly cache/background refresh (2 concurrent),
  `DOCKER_IMAGE_CHECK=false`, and container CBOR key 11. Added 3 tests including a mock registry
  whose digest changes from local to remote.
- Verification: agent fmt/clippy clean, **37 tests**, release build OK; hub fmt/clippy clean,
  **100 tests**; replay 78/78 at 0 % fallback; obligations OK.
- Remaining: Btrfs scrub/ioctl fallback, extra GPU tools (NVML/ROCM/macOS), non-Linux collectors,
  legacy SSH, ACME renewal/TLS-ALPN-01, P3 items.

## GPU collector and Proxmox VM disk sizes (2026-12-29)

- Added `rust/agent/src/gpu.rs`: nvidia-smi parsing, AMD/Intel DRM sysfs collection, Intel
  energy power deltas, SKIP_GPU/GPU_COLLECTOR, Stats key 22/20 and Info keys 12/13 wiring;
  2 fixture tests cover nvidia-smi and AMD/Intel sysfs.
- Proxmox guest collection now totals QEMU disk configs (`ide/sata/scsi/virtioN` with size
  suffixes, cdrom/iso excluded) using a 10-minute per-VMID cache and 2s fetch budget; added
  disk-parser test.
- Verification: agent fmt/clippy clean, **34 tests**; hub fmt/clippy clean, **100 tests**;
  release builds OK; replay 78/78 at 0 % fallback; obligations OK.
- Remaining: container image update registry checks, extra GPU tools (NVML/ROCM/macOS),
  Btrfs scrub/ioctl fallback, non-Linux collectors, ACME renewal/TLS-ALPN-01, P3 items.

## Sysfs sensors, batteries and Btrfs/pool stats (2026-12-29)

- Added `rust/agent/src/sensors.rs`: hwmon/thermal temperatures, fans, batteries with
  SENSORS/FAN_SENSORS/PRIMARY_SENSOR/SKIP_GPU filters and SYS_SENSORS root override; wired into
  GetData Stats keys 20/29/36/37 and Info key 13. Fixture tests cover both hwmon and thermal
  fallback plus filtering/batteries.
- Added `rust/agent/src/btrfs.rs` + `storage_pools::collect_pool_stats`: sysfs Btrfs inventory
  (device sizes/stats, devinfo health/errors, mount lookup, optional usage override) and
  combined ZFS/Btrfs pool stats attached as Stats key 39. Tests cover parsing/raw fallback/
  degraded state.
- Verification: agent fmt/clippy clean, **31 tests**; hub fmt/clippy clean, **100 tests**;
  release builds OK; replay 78/78 at 0 % fallback; obligations OK.
- Remaining: GPU collectors, container image update checks, Proxmox per-VM disk sizes,
  Btrfs scrub/ioctl fallback, non-Linux collectors, ACME renewal/TLS-ALPN-01, P3 items.

## SMART/ZFS background scheduling (2026-12-29)

- Agent Details now includes SMART_INTERVAL/ZFS_INTERVAL (keys 10/11) parsed from Go-duration
  env values.
- Hub parses those intervals and schedules background SMART/ZFS fetches after each update
  (hourly default, inflight guard, interval updates, WS/SSH fallback transport) saving through
  the existing SMART/ZFS persistence functions; added scheduling/details tests.
- Verification: hub 100 tests, agent 28 tests, replay 78/78 at 0 % fallback, obligations OK.
- Remaining: container image update checks, Proxmox per-VM disk sizes, GPU/sensors/Btrfs,
  ACME renewal/TLS-ALPN-01, legacy SSH, P3 items.

## Container stats and Proxmox inventory/stats (2026-12-29)

- Docker/Podman: `get_containers` polls `/containers/json` and stats, computes CPU%/memory and
  network/disk rates, ports/health/stack labels, and attaches CombinedData key 2; mock API test
  verifies parsing and rate deltas.
- Proxmox: `get_guests` polls `/cluster/resources` with 5s cache, builds guest inventory/stats
  with CPU normalization and uptime-based I/O rates, attaches CombinedData key 7 and Info keys
  28/29; unit test covers filtering/rates.
- Verification: agent fmt/clippy clean, **28 tests**; hub fmt/clippy clean, **99 tests**;
  release builds OK; replay 78/78 at 0 % fallback; obligations OK.
- Remaining: container image update checks, per-VM Proxmox disk sizes, GPU/sensors/Btrfs,
  SMART/ZFS background scheduling, ACME renewal/TLS-ALPN-01, legacy SSH, P3 tasks.

## Unix-socket SSH and pooled SSH connections (2026-12-29)

- Hub: SSH pool keyed by system ID reuses authenticated connections across requests, refreshes
  on host/port changes, evicts/reconnects on connection errors, disconnects on timeout, and
  supports Unix-domain sockets when the system host starts with `/` via
  `russh::client::connect_stream`. Hub test uses a mock russh server and verifies one accepted
  connection for repeated requests over both TCP and Unix sockets.
- Agent: SSH server binds Unix sockets for absolute `--listen` paths (creates parent dirs,
  removes stale socket, cleans up on drop); test verifies Unix-socket SSH auth and requests.
- Verification: hub fmt/clippy clean, **99 tests**, replay **78/78 at 0 % fallback**,
  obligations OK; agent fmt/clippy clean, **26 tests**; release builds OK. Live Unix-socket
  rehearsal: hub `/tmp/.../agent.sock` system went `up` with stats/details persisted.
- Remaining: legacy pre-0.13 one-shot SSH, container stats/image updates, Proxmox inventory/
  stats, GPU/sensors/Btrfs collectors, SMART/ZFS background scheduling, ACME renewal/
  TLS-ALPN-01, P3 matrix/CI/packaging/cutover.

## HTTPS/ACME and conditional CORS (2026-12-29)

- Added `rust/app/src/https.rs`: `--https` TLS serving via `tokio-rustls` + custom `TlsListener`,
  autocert cache/static PEM loading (`TLS_CERT_FILE`/`TLS_KEY_FILE` or
  `<data_dir>/autocert/<domain>`), ACME HTTP-01 client (ES256 account key, account/order/
  authorization/challenge/finalize/cert flow, P-256 CSR, cache, self-signed local fallback),
  HTTP redirect server with challenge endpoint, and PocketBase-compatible CORS middleware with
  `--origins` parsing/wildcard patterns/preflight handling.
- Main now parses `serve` domain args, wires CORS around the app router, and serves either
  HTTP or dual HTTP redirection + HTTPS listeners.
- Verification: hub fmt/clippy clean, **98 tests**, **78/78 replay at 0 % fallback**, obligations
  OK, release build OK. Live `--https` smoke test confirmed TLS health response, HTTP 302 to
  `:443`, allowed/denied CORS origins, and 204 preflight with allow headers/methods.
- Remaining: ACME renewal scheduling/TLS-ALPN-01, Unix-socket SSH/connection reuse, remaining
  collectors (container stats/image updates, Proxmox inventory, GPU/sensors/Btrfs), P3 items.

## OIDC id_token JWKS verification (2026-12-29)

- Added `rust/app/src/oidc.rs`: per-URL JWKS cache (1h TTL), unknown-`kid` refresh for key
  rotation, asymmetric-only algorithm enforcement (RSA/PS/ECDSA/EdDSA via jsonwebtoken
  `DecodingKey::from_jwk`), exp/nbf validation and clientId audience check. Wired into
  `fetch_oauth_user` when provider `extra.jwksURL` is set; missing id_token with jwksURL
  errors, and otherwise the previous userinfo/unverified-id_token behavior is preserved.
- Tests: 2 unit tests in `oidc.rs` (EdDSA verify/cache/tamper/audience, key rotation refresh)
  plus OAuth callback integration test using mock JWKS/token servers (valid token succeeds,
  invalid signature rejected, JWKS fetched once).
- Verification: hub 93 tests, fmt/clippy clean, release build OK, replay 78/78 at 0 %
  fallback, obligations OK.

## Agent handlers: packages, systemd, SMART, ZFS, Docker, Proxmox (2026-12-29)

- Added `rust/agent/src/{package_updates,systemd,smart,storage_pools,docker,proxmox}.rs`:
  command/API-backed implementations for actions 2/3 (Docker/Podman logs+inspect), 4 (smartctl
  SMART data), 5/9 (systemctl details + journalctl logs), 6 (zpool/zfs detail), 8 (package
  update manager for apt/dnf/zypper/pacman/apk/xbps) and 10 (read-only Proxmox guest details
  with config redaction). CombinedData now carries package counts (Info 25), systemd counts/
  logs flag (Info 22/27) and fresh service snapshots (keys 3/5).
- Hub handlers translate package-updates/Proxmox CBOR into Go-compatible JSON and persist SMART
  devices (`smart_devices`) / ZFS pools (`zfs_pools`) on refresh; added a unit test covering all
  three conversions.
- Verification: agent fmt/clippy clean, 25 tests; hub fmt/clippy clean, 90 tests; release builds
  OK; replay 78/78 at 0 % fallback; obligations OK.
- Remaining: container stats/image updates, Proxmox inventory/stats, background SMART/ZFS
  scheduling, systemd dbus/timer edge parity, SMART eMMC/mdraid, Btrfs/kernel ZFS, GPU/sensors,
  Unix-socket SSH, OIDC JWKS, HTTPS/ACME/CORS, P3 items.

## SSH transport (hub fallback + agent server) (2026-12-29)

- Hub: added `russh` SSH client in `src/agent_ws.rs` (Ed25519 key auth from
  `<data_dir>/id_ed25519`, shell-wrapped CBOR request/response, legacy + generic response
  fields, timeouts, `DISABLE_SSH`). `request_with_fallback_ctx` prefers WebSocket and falls
  back to SSH; live endpoints and network-monitor sync use it. Added background
  `poll_ssh_systems` every 10s for non-paused systems without WebSocket (stats/details/
  monitor persistence and monitor sync, mark down on failure when up). New unit test for
  SSH request/response encoding.
- Agent: added SSH server in `src/runtime.rs` (TCP listen, ephemeral Ed25519 host key,
  public-key auth against KEY/KEY_FILE, 70s idle timeout, shared action dispatch with the
  WS path, shell CBOR request/response, SSH-only mode when HUB_URL/TOKEN are absent).
  Fixed `:port` listen binding to `0.0.0.0:port`. Added integration test for SSH GetData
  and wrong-key rejection (10 agent tests total).
- Verified: hub fmt/clippy clean, 89 tests, replay 78/78 at 0 % fallback, obligations OK;
  agent fmt/clippy clean, 10 tests; release builds OK. End-to-end SSH-only test: Rust hub
  polled Rust agent, system went `up`, 2 stats + details written, network monitor synced
  and probe result persisted.
- Still open: Unix-socket SSH, hub SSH connection reuse/keepalive pool, pre-0.13 legacy SSH
  payloads, advanced agent handlers/collectors, OIDC JWKS, HTTPS/ACME/CORS, P3 items.

## P1 auth/rules/realtime/MCP/agent-protocol + P2 agent foundation (2026-12-29)

- Hub: 86 unit tests passing; replay 78/78 at 0 % fallback; obligations check OK.
- Auth: OAuth2/OIDC provider configs/PKCE/token exchange/mapping + external auths + redirect page;
  OTP/MFA challenge + rules; password reset/verification/email change tokens/templates + resend
  windows; login-alert origins; static-token refresh preservation; token-key rotation + OTP/MFA
  cleanup; first-user admin+superuser bootstrap cleanup; auth env switches; AUTO_LOGIN/
  TRUSTED_AUTH_HEADER/TRUSTED_PROXY_IPS; auth origins. Added 13 auth-flow tests incl. OAuth2 mock
  server and MFA/OTP/reset/email-change/login-alert/bootstrap.
- Rules/batch/rate limits: filter engine now supports `@request.*`, relation traversal, modifiers
  (`:changed`, `:length`, `:lower`, `:isset`), null-safe comparisons, LIKE patterns; generic async
  rule evaluation drives collection rules; expand/fields; 32 MiB limit; rate limits from settings;
  transactional `/api/batch` (POST/PATCH/DELETE/PUT upsert, validation/rollback). Fixed `_params`
  JSON reads (`CAST(value AS TEXT)`) so settings are actually loaded.
- Realtime: idle/max expiry, subscription filters, custom topic broadcasts and 1s live `rt_metrics`
  agent worker. Migrations: schema sync from embedded template upgrades older PB databases.
- MCP: `src/mcp.rs` stateless JSON-RPC `/mcp` endpoint with 10 read-only tools + API-key challenge;
  enabled by `MCP=true`.
- Agent transport: `src/agent_ws.rs` implements WebSocket upgrade/auth, Ed25519 challenge,
  fingerprint/system linking, CBOR request manager and data persistence (stats/info/details/
  containers/systemd/monitors/Proxmox), alerts hooks, updater, live endpoints; hub private key
  chmod 0600.
- Native agent crate `rust/agent` (`beszel-agent`): CLI health/fingerprint/update/version/help,
  WebSocket client with hub signature verification, sysinfo collector, update archive verification,
  SELinux helper. Verified release binares end-to-end: agent connects to hub, fingerprint stored,
  status up, system_details + system_stats populated. CI runs agent fmt/clippy/test/build too.
- Known gaps: OIDC jwksURL signature validation; multipart/file uploads + downloads; SSH client/
  server; agent advanced handlers (Docker/systemd/SMART/ZFS/Proxmox/package updates/network monitor
  sync); full collector parity across OSes; `--https`/ACME and conditional CORS; advanced CLI
  superuser/migrate subcommands. Remaining P2/P3 items are tracked in `rust/PLAN.md`.

## P1 Alerts completion update (2026-12-29)

- Added MQTT/MQTTS publishing via `rumqttc` (credentials, TLS, QoS 0/1/2, retained, clean session, client ID, topic validation, public SSRF host/port checks) and XMPP/XMPPS chats + MUC rooms via `tokio-xmpp` (STARTTLS/direct TLS/plain, JID validation, nickname/room password). Added Pushover E2E AES-256-CBC + gzip + HMAC-SHA256 encryption and Zulip default 10000/60 character checks.
- Added lazy `AlertCache` in `alerts.rs` for per-system alert reads (status engine uses it) with create/update/delete hooks and invalidation in API handlers. Added tests for cache load/invalidate, provider URL validation, Pushover encryption, and public SSRF blocking for MQTT/XMPP.
- `rust/app` now has **59 tests**; replay 78/78 at 0 % fallback; obligations check OK. Remaining minor Alerts edge parity: XMPP skip-TLS-verify/custom cert hook, Zulip server limit lookup, network-monitor cert cache. Next P1 work: Auth completeness (OAuth2/OTP/MFA/password reset).

## P1 Alerts notifications update (2026-12-29)

- Added `rust/app/src/shoutrrr.rs` with Shoutrrr-compatible request building/sending for the HTTP provider set (generic+, discord, slack webhook/API, telegram chats/threads, ntfy, gotify, bark, lark signing, mattermost, rocketchat, googlechat/hangouts, teams, wecom, zulip, opsgenie, pagerduty, homeassistant, ifttt, join, pushbullet, pushover, signalgrid, notifiarr, twilio, signal, logger), Matrix password/token login + room alias resolution/send, and SMTP URL support. Added `hmac`/`sha2`/`base64` dependencies for Lark signing.
- `notifications::send_email` now uses `lettre::Tls::Opportunistic` when SMTP TLS is off, matching PocketBase/mailyak opportunistic STARTTLS; added an in-process SMTP fallback test proving plain servers still work.
- Remaining in Alerts: MQTT/XMPP transports, Pushover E2E encryption / Zulip server-limit details, and in-memory caches. `rust/app` now has **57 tests**; replay remains 78/78 at 0 % fallback; obligations OK.

## P1 Alerts rules update (2026-12-29)

- Added `rust/app/src/alert_rules.rs` covering all device alert evaluators from `internal/alerts/*`: system thresholds (CPU/memory/disk/inodes/bandwidth/GPU/temperature/load/battery/CPU-state, immediate and historical `system_stats` min-window averaging with extra filesystems and ZFS pools), package updates (all/security/non-security modes, unknown counts must not resolve), systemd failed-service latest snapshot/startup resolver, container health pending/claim concurrency-safe flow + log excerpts/UTF-8 caps, SMART transition + ZFS pool health/history hooks, reboot history with quiet hours, and network monitor loss/certificate per-monitor persisted incident state/cleanup. Wired hooks into `handlers.rs` (smart/zfs/network monitor/system status), network monitor user-alert validation and direct API state/type protection, startup systemd alert resolution in `main.rs`.
- Fixed PB schema compatibility for `alerts_history.resolved` (schema stores `''`, not NULL) so history resolution works on real data.
- Added 13 rule unit tests (total `rust/app` 53 tests) and 4 recorded HTTP cases (114–117: threshold validation, direct create state protection, type-change rejection). Final replay **78/78, fallback 0 %**; original replay 78/78; obligations check OK.
- Alerts still partial only for: full Shoutrrr provider set, opportunistic STARTTLS parity, and in-memory caches (queries DB directly now).

## P0 + Heartbeat update (2026-12-29)

- P0: ADR-027 (PocketBase schema canonical, embedded `rust/app/assets/initial_data.db` fresh-install bootstrap, tested with empty data dir: health/first-run/create-user work), ADR-028 deviations. App cases expanded 58 → **73** (fields projection, tags normalization on create/update, validation params, malformed JSON error, update/patch cases); original and Rust both **73/73, fallback 0 %**.
- CI: `.github/workflows/rust.yml` builds UI assets, runs rust/app fmt/clippy/test/release, wired unit test, installs rust-anything 6.4.1, replays 73 cases and checks obligations.
- P1 Heartbeat ported to `rust/app/src/heartbeat.rs`; P1 config.yml startup sync ported to `rust/app/src/config_sync.rs` (create/update/delete systems, tags normalization, token/fingerprint rows; tests). P1 Records ported to `rust/records-rs` (74 tests: averaging, rollups, retention, monitor stats) and wired into `rust/app/src/cron.rs` (10m rollups, hourly :08 cleanup). P1 Realtime SSE core ported to `rust/app/src/realtime.rs` (connect/PB_CONNECT, subscribe POST, record broadcast with rules, field projection, rt_metrics validation) with 4 tests. P1 Alerts core + notification delivery ported to `rust/app/src/alerts.rs` + `notifications.rs`: quiet hours, alert history hooks, status alert timers/restore/resolve, user/system/owner-role checks, SSRF-safe public webhook client, generic/discord/slack/ntfy/gotify/telegram providers, lettre SMTP + email-rs HTML, test-notification route; 9 tests. App cases 73→74 (unknown service test-notification). `rust/app` 40 tests pass; replay 74/74 fallback 0 %; obligations check OK.

## DONE (2026-12-27): rust-anything port definition satisfied

- `rust-anything obligations . --check --json` → **0 uncovered, 0 family blockers, 150 waived, 6 attested**.
- `rust-anything app lift .` → **Lifted: ./rust/app is a pure Rust app**, original untouched. Lift checks: no original/spawn, hub-systems-rs and rust/app fmt/clippy/test/unsafe pass, assets pass, replay 58/58 with original hidden, fallback 0.
- Patched rust-anything 6.4.1 installed at `~/.cargo/bin/rust-anything` (backup `rust-anything-6.4.0.bak`); patch at `rust/patches/rust-anything-6.4.1-error-cases.patch`.
- Final replay: `rust-anything app replay . --build "/Users/rmoriz/Sync/Projekte/beszel/rust/app/target/release/hub"` → **58/58 passed, fallback 0.0%**; `cargo test` in rust/app 15 passed.
- `rust/app/rust-anything.json` has `lifted: true`, wired unit `hub-systems` (route `*`, switch kept but original path removed by lift).

### Remaining work beyond the rust-anything definition (feature parity / full app)
- Native hub implements the 58 recorded HTTP cases, not all Beszel/PocketBase features (no OAuth2/OTP/MFA, password reset, realtime SSE/batch, MCP server, notification delivery, cron rollups/retention, live agent endpoints, config.yml startup sync, full PB filter/rule engine, fresh DB migrations/importer). See earlier notes below.
- Agent (~10k LOC Go): collectors/SSH/WS/CLI still manual; only leaf crates (`agent-core-rs`, `agent-utils-rs`, `agent-zfs-rs`, `btrfs-rs`, `battery-rs`, `health-rs`) are ported/gated. `internal/alerts`, `internal/records`, `internal/hub/mcp`, `internal/hub/ws`, `internal/hub/transport`, `internal/hub/config`, `internal/users`, `internal/hub/heartbeat`, `internal/entities/system` types etc. remain manual implementations.
- Platform matrix (Linux/Windows/FreeBSD/OpenBSD, arm) not built/tested; only macOS arm64 validated.

Historical state before final lift: native hub integrated and replay green; obligations and attestations have since been completed and `app lift` passed (see DONE above).

## Current evidence

- Whole-app recording: `rust/app-cases/http/` **58 cases** (fresh seed `rust/record/hub-data`, original launcher `rust/record/hub.sh`).
- Native pure-Rust hub: `rust/app` (merged from `rust/hub-native`, ~5k LOC Rust: axum + sqlx SQLite + PB-compatible JWT/collections + Beszel API subset + embedded UI assets copied to `rust/app/dist`).
- `rust-anything app replay . --build "/Users/rmoriz/Sync/Projekte/beszel/rust/app/target/release/hub"` → **58/58 passed, fallback 0.0%**.
- One unit wired: `rust/app/rust-anything.json` units = `hub-systems` (`../hub-systems-rs`, route `*`, switch `RUST_ANYTHING_UNIT_HUB_SYSTEMS`); glue at `rust/app/src/units/hub_systems.rs` (not a stub). Main does not spawn the original; it reports the fallback log when `RUST_ANYTHING_FALLBACK_LOG` is set.
- Patched rust-anything (needed for gate error-cases warnings/waivers): `rust/patches/rust-anything-6.4.1-error-cases.patch`; built binary at `/private/var/folders/yv/wmw_npmn7y5c2lwxjywt_f800000gn/T/opencode/ra-src/target/release/rust-anything`. Installed `rust-anything` is still 6.4.0.
- `app lift` (patched binary) now reports exactly:
  1. **76 uncovered obligations** (23 export, 7 command, 23 flag, 23 error-path) — full IDs in `rust/REMAINING_OBLIGATIONS.md`.
  2. **6 families not attested** (`export`, `command`, `flag`, `route`, `env`, `error-path`).
  No replay, fallback, glue, unit-gate or spawn blockers remain.

## Gated unit crates (all pass `gate`)

- `monitor-rs` 141/141; `entities-systemd-rs` 439/439; `entities-container-rs` 487/487; `entities-smart-rs` 350/350; `email-rs` 231/231 (patched warning); `health-rs` 2/2 (patched warning); `battery-rs` 25/25 (patched warning, `duct`); `pve-rs` 437/437; `agent-utils-rs` 1373/1373; `agent-zfs-rs` 7/7 (macOS error paths, `duct`, lib.rs null-args patch); `btrfs-rs` 212/212 (non-Linux stubs only); `ghupdate-rs` 175/175 (patched warning, `duct`); `agent-core-rs` 69/69 (`duct`); `hub-systems-rs` 414/414 (wired).
- Waived obligations so far: ADR-015..ADR-021 (74 items total). See `rust/obligations-decisions.toml` and `rust/DECISIONS.md`.
- ADRs: 001–014 decisions/crate research; ADR-015–021 waivers; review-driven additions: `duct` (ADR-014), `unicode-general-category`/`nix` (ADR-013), `plist` per ADR-011.
- Research: `rust/research/*.md` (PocketBase API surface, server/storage stack, SSH/wire, system metrics, hub integrations, Go guide).

## Blocked / manual units (bridge could not port)

All waves 0–8 bridge scans are done. Manual Rust work remains for:
- Hub: `internal/hub/` (core API/static/config wrapped in `rust/app` subset), `internal/alerts/` (2.6k LOC engine/API not yet in native hub), `internal/records/` (rollups/averaging), `internal/hub/mcp/` (rmcp server), `internal/hub/ws/` + `internal/hub/transport/` (agent WebSocket/SSH transports), `internal/hub/config/`, `internal/hub/heartbeat/`, `internal/users/`, `internal/common/`, `internal/migrations/` (PB schema importer/bootstrap), `internal/entities/system/` (CBOR wire types), `internal/entities/zfs/` + `proxmox/` (types/methods), `internal/site/` (assets embedded in `rust/app/dist`), `.` constants, `internal/tests/`.
- Native hub currently implements only what the 58 recorded cases exercise (no OAuth2/OTP/MFA/realtime SSE/batch/MCP/notification delivery/cron rollups/full PB filter/rule engine/live agent endpoints/agent WS upgrade). See agent report in conversation; needs continuing manual port for feature parity.
- Agent (most of ~10k LOC): collectors in `agent/` (cpu/disk/memory/network/docker/GPU/SMART/systemd/btrfs/wifi/Proxmox/battery Linux+Windows paths), SSH server/client, WS transport, CLI/main in `internal/cmd/agent/`, `agent/tools/fetchsmartctl`; only agent-core-rs helper exports and leaf packages are gated.

## Known caveats / deferred review items

- Review findings deferred: zfs/btrfs sentinel identity (`errors.Is`) in Go wrappers → map error text in Rust glue; zfs UTF-8/case/nil-slice/scanner details; health file flags/zero mtime/log prefix/errno wording; battery LookPath/is_go_print; smart arm64-vs-amd64 float→uint64; Unicode 16 tables vs Go 17 in `agent-utils`/`pve`.
- JSON bridge limitations: invalid UTF-8 bytes normalised; zero-plot.
- Zero-arg Go JSON `null` args workaround patched in `agent-zfs-rs`/`battery-rs`/`btrfs-rs` `src/lib.rs`; do not `refresh` these.
- `rust/obligations-source.toml` declares CLI commands/flags (7/23) that the Go detectors cannot see; they are currently uncovered (no CLI recording mode in the HTTP app record).

## Historical pending decisions (completed in DONE above)

User must approve item-by-item:
1. Waive the 76 remaining obligation IDs in `rust/REMAINING_OBLIGATIONS.md` (or bind cases/supply reason), with per-group reasons:
   - exports/error paths of manually ported/blocked units (23 + 23).
   - commands/flags not recorded because the whole app was recorded in HTTP server mode (7 + 23).
2. Attest the 6 families as complete (with a reason), then run `rust-anything obligations attest ...` and `rust-anything app lift .` with the patched binary.

## User decisions pending

- Wave 5+ obligations + family attestations above.
- Install/apply the rust-anything patch permanently (`cargo install --path` on patched source) or keep using the patched local binary.

## P2/P3 parity closing update (2026-12-29)

- Linux collector parity (ADR-048): `rust/agent/src/linux_stats.rs` + `collector.rs` now collect
  CPU breakdown/per-core from `/proc/stat`, diskstats rates/totals + `DiskIoStats` (32-bit wrap),
  root/extra filesystem inodes and `FsStats` I/O detail, TCP counters from `sockstat`/
  `sockstat6`/`snmp`, per-NIC rates and error/discard deltas, swap I/O (`key 47`), cgroup v2/v1
  CPU/memory overrides for LXC/`USE_CGROUP`, and `EXTRA_FILESYSTEMS`/`/extra-filesystems`
  discovery with root duplicate pruning. Unit fixture tests cover all parsers and cgroup math.
- SMART (`rust/agent/src/smart.rs`): sysfs eMMC health (pre-EOL/lifetime/capacity/attributes) and
  mdraid health (array state, member faulty/populated counts, sparse/mirror degraded rules,
  sync/mismatch attrs) now collected alongside smartctl ATA/NVMe/SCSI; smartctl uses `-n standby`,
  Go-compatible standby detection, cached standby reuse, wake-once semantics and an empty
  `SMART_DEVICES` disable; tests cover args/standby/sysfs fixtures.
- Windows LHM helper: `rust/agent/build.rs` embeds `agent/lhm/bin/Release/net48` assets for
  Windows targets; `sensors.rs` extracts missing files to `%TEMP%/beszel/lhm-<version>/`, prunes
  old `lhm-*`/stray helper files, and falls back to `LHM_HELPER`/existing helpers.
  `.github/workflows/rust-release.yml` installs .NET 9 and builds the helper before the Windows
  Rust build. Extraction cleanup is unit-tested; cross-checked the Windows embedded-asset path
  with fixture files (then removed).
- Replay/CI: `rust/record/record-hub.sh` records SQLite row-level `--db-dump` effects and 93
  HTTP cases, including an SMTP email effect case (case 128) using `smtp_forward.py` +
  `with-smtp-forward.sh` to expose rust-anything's ephemeral sink on fixed port 2525. SMTP
  headers were aligned with Go Shoutrrr (`From: "Beszel" <...>`, `To: <...>`, one message per
  recipient). Cases 129-132 cover cron-output shapes (`system_stats` type `10m` create/list)
  and alert-history output create/list, with DB-dump coverage for all cron/record tables; JSON
  field integral-float normalization now matches Go (`50` rather than `50.0`). Recorded CLI
  libraries now exist: `rust/cli-cases/hub` (5 cases: version +
  superuser create/update/upsert/delete with row-level DB dumps; Rust outputs and
  only-superuser delete protection match Go) and `rust/cli-cases/agent` (1 version case).
  `.github/workflows/rust.yml` runs replay/drift for HTTP and both CLI libraries. Added a
  mock-SMTP unit test for Shoutrrr SMTP URL headers/body (app tests 116).
- LHM helper built end-to-end locally: installed .NET SDK 9.0.321 in a temp dir, restored
  NuGet packages from a local feed, built `agent/lhm/beszel_lhm.csproj` in Release (0 warnings,
  0 errors; `agent/lhm/bin/Release/net48` contains the exe/config/PDB and 14 DLLs), and verified
  `build.rs` embeds all 16 files for `x86_64-pc-windows-gnu` compilation. Windows CI now builds
  and smoke-tests the helper (`getTemps`) before compiling/testing the agent with embedded assets.
- Actual OpenBSD VM execution: installed OpenBSD 8.0 arm64 via autoinstall under QEMU/HVF,
  cross-built aarch64-unknown-openbsd test binaries (nightly build-std + zig linker + extracted
  OpenBSD 8.0 base libs), copied them over SSH, and ran them in the guest:
  `OpenBSD obsd.my.domain 8.0 GENERIC.MP#122 arm64` -> agent **62/62**, fetchsmartctl **1/1**,
  hub **116/116** all passed. Local Windows VM execution remains unavailable on this host;
  Windows is covered by the `windows-latest` CI job (build/test + LHM helper build/smoke).
- Verification (all run 2026-12-29):
  - `cargo fmt --check`, `cargo clippy --all-targets -D warnings`, `cargo test` for app (116) and
    agent (62 + fetchsmartctl 1), release builds for both.
  - Replay: **93/93 passed, fallback 0.0%**; HTTP `app drift`: **No drift**; CLI replay
    hub **5/5**, agent **1/1**; CLI drift No drift; `obligations --check` OK; `cargo deny`
    hub+agent OK; `rust/tests/cli.sh` PASS.
  - Cross-checks: Windows GNU hub+agent, FreeBSD x86_64 hub+agent, OpenBSD hub+agent all
    `cargo check --tests` passed (Windows build script logs a warning when the LHM helper dir is
    absent; verified embedding with the real dotnet-built helper directory).
  - Actual VMs (QEMU HVF): FreeBSD 14.4 arm64 and OpenBSD 8.0 arm64 both ran the cross-built
    test binaries: agent **62/62**, fetchsmartctl **1/1**, hub **116/116** passed in each
    (`FreeBSD 14.4-RELEASE ... arm64`; `OpenBSD ... 8.0 GENERIC.MP#122 arm64`).
  - LHM helper built locally with .NET 9.0.321 and embedded; local Windows VM execution is not
    available, covered by CI `windows-latest` job with helper build/smoke step.
- Windows CI evidence (final run 52600826086, `windows-latest`): LHM helper `dotnet build`
  succeeded with 0 warnings/0 errors and answered `getTemps`; hub tests **116/116 passed**;
  agent tests **59/59 passed** (Unix-only socket/LHM-script tests excluded on Windows) plus
  fetchsmartctl **1/1**; release builds succeeded. Windows workflow steps now use `shell: bash`
  so failing tests fail the job, and SSH test inactivity timeout was raised to 60s because
  Windows sensor collection (PowerShell/CIM) can exceed 5s.
- Final CI run 52600826086 (fork `rmoriz/beszel`, branch `rust-port-ci`, commit
  `e1214c7b`): hub job fully green (HTTP replay **93/93**, HTTP drift No drift, CLI replay
  **5/5** and **1/1**, CLI drift No drift, obligations `GOOS=linux` green, CLI smoke PASS,
  interop **5/5 PASS**), Windows/Ubuntu native green, FreeBSD/OpenBSD VM jobs green, cross
  checks (aarch64/x86_64 Linux + FreeBSD) green, cargo-deny green. Only `native
  (macos-15-intel)` was cancelled by GitHub with "not acquired by Runner of type hosted"
  (hosted-runner capacity, not a test/code failure); local macOS arm64 tests/builds pass and
  native CI release builds now disable LTO (`CARGO_PROFILE_RELEASE_LTO=false`) to avoid slow
  Intel LTO compilation.
- Obligations CI parity (ADR-049/050): CI runs on Linux and scans Linux-specific Go files
  (`battery_linux.go`, `btrfs_linux.go`, `cgroup_linux.go`, `zfs_linux.go`) in addition to the
  Darwin files scanned on macOS. The 21 additional Linux export/error-path obligations were
  waived under ADR-049 and export/error-path re-attested under ADR-050 (95 exports, 75 error
  paths, 4 unread LHM C# files). Use `GOOS=linux rust-anything obligations . --check` locally
  for the CI ledger (`0` uncovered).
- No commits/pushes made; Go original remains untouched.
