# PocketBase API surface used by Beszel

Scope: Beszel hub (`internal/hub`, `internal/alerts`, `internal/records`, `internal/users`, `internal/email`, `internal/migrations`, `internal/hub/mcp`) and the unchanged PocketBase JS SDK 0.26.2 client in `internal/site/src`.

Versions: Go module `ganigeorgiev.com/pocketbase/pocketbase v0.43.1` and `dbx v1.14.0` (`go.mod:6-8`); UI SDK `pocketbase ^0.26.2` (`internal/site/package.json:44`). The server is PocketBase's built-in HTTP server + router, SQLite DB, auth/collections API, batch API, realtime SSE, settings, cron and migrations; Beszel adds custom routes, hooks, rules and collection schemas (`internal/cmd/hub/hub.go:50-78`, `internal/hub/hub.go:80-149`).

References below are `path:line` from this repository. Upstream PocketBase behavior is called out explicitly where the repo only shows it through the SDK or comments.

---

## 1. Collections

### 1.1 Complete collection list

Base snapshot is `internal/migrations/0_collections_snapshot_0_20_0.go` (imported with `app.ImportCollectionsByMarshaledJSON`, lines 2305-2308). Later migrations add fields/collections. Access rules in the snapshot are mostly overwritten at every hub startup by `setCollectionAuthSettings` (`internal/hub/hub.go:131-149`, `internal/hub/collections.go:16-195`), so the effective rules are the ones computed in Go, not only the initial JSON.

| Collection | Kind | Fields (type) | Indexes / constraints | Main readers / writers |
|---|---|---|---|---|
| `users` | auth collection, id `_pb_users_auth_` (`snapshot:770-906`) | `id`, `password` (hidden, bcrypt cost 10, min 8), `tokenKey` (hidden, 30-60 random), `email` (required), `emailVisibility`, `verified`, `username` (autogenerate `users[0-9]{6}`, max 150), `role` select `user|admin|readonly`, `created`, `updated` | unique username NOCASE, unique `email WHERE email != ''`, unique `tokenKey` (`snapshot:895-903`) | UI auth/login/OAuth; `e.Auth` on API routes; Go creates/reads/updates role/tokenKey; admin UI `/ _/` for user management |
| `systems` | base (`snapshot:645-769`) | `id`, `name` (required), `status` select `up|down|paused|pending`, `host` (required), `port` (text), `info` JSON, `users` multi-relation -> `users` (`maxSelect` 2147483647, cascade, required), `tags` JSON (max 4000, added `1797617042_systems_tags.go:10-19`), `created`, `updated` | index `status` (`snapshot:761-763`) | UI creates/edits/pauses/deletes and subscribes; SystemManager reads/writes status/info; config sync; agent self-registration/universal token creates system; alerts join via `users` |
| `fingerprints` | base (`snapshot:400-480`) | `id` (9-15 chars), `system` relation -> `systems` (cascade, required), `token` text (required, max 255), `fingerprint` text (max 255), `updated` autodate | index `token`; unique `system` (`snapshot:472-475`) | UI tokens & fingerprints page, add-system; agent connect validates token/fingerprint; config sync; system manager invalidates websocket on token rotation |
| `user_settings` | base (`snapshot:572-643`) | `id`, `user` relation -> `users` (cascade, required), `settings` JSON, `created`, `updated` | unique `user` (`snapshot:638`) | UI loads/creates/updates own settings (`api.ts`); alerts read `settings.emails`/`settings.webhooks`; hook initializes defaults |
| `alerts` | base (`snapshot:12-170`) | `id`, `user` relation -> `users` (required, cascade), `system` relation -> `systems` (required, cascade), `name` select, `value` number, `min` int max 60, `triggered` bool, `state` JSON (hidden), `pending_since` date (hidden), `created`, `updated` | index `(system,name)`; unique `(user,system,name)` (`snapshot:165-168`) | UI subscribes/reads via `alerts` collection, configures via `/api/beszel/user-alerts`; AlertManager caches and saves triggered/state/pending_since; network monitor alert hooks |
| `alerts_history` | base (`snapshot:171-307`) | `id`, `user` relation -> `users` (cascade), `system` relation -> `systems` (cascade), `alert_id` text, `name` text required, `monitor_name` text, `value` number, `created` autodate, `resolved` date | indexes `user`, `created` (`snapshot:298-301`) | UI history table + realtime subscribe + batch delete; Go creates on trigger and resolves on update/delete |
| `network_monitors` | base (`snapshot:2141-2296` + migrations) | `id` (max 10), `system` relation -> `systems` (required, cascade), `target` text required max 500, `protocol` select `icmp|tcp|http|dns`, `port` int max 65535, `interval` int required max 3600, `res` number, `resAvg1h`, `resMin1h`, `resMax1h`, `loss1h` numbers, `enabled` bool, `created` autodate, `updated` date; added `certInfo` JSON (`1790193183`), `server` text max 260 (`1790273174`), `skipTlsVerify` bool (`1790964708`), `ipVersion` int (`1793436207`), `statusCodes` text max 200 with regex `^[1-5]\d{2}(-[1-5]\d{2})?(,[1-5]\d{2}(-[1-5]\d{2})?)*$` (`1794376974`), `name` text max 100 (`1797180326`) | index `(system,enabled)` (`snapshot:2138`); unique `(system,name) WHERE name != ''` (`1797180326_network_monitor_name.go:15-17`) | UI CRUD/batch CRUD/subscribe; hooks generate deterministic ID, validate IP version/status code ranges, sync config to agent, save probe results; alerts cache reads enabled interval + certInfo |
| `network_monitor_stats` | base (`snapshot:2298-2310`) | `id` (max 10), `system` relation -> `systems` (required, cascade), `monitor` relation -> `network_monitors` (cascade), `total_count`, `success_count`, `res_sum`, `res_min`, `res_max` numbers, `type` select `1m|10m|20m|120m|480m`, `created` **number** (unix ms) | indexes `(system,type,created)`, `(monitor,type,created)`, `(type,created)` (`snapshot:2290-2295`) | UI charts fetch/subscribe; hub writes 1m rows; rollup job writes 10m/20m/120m/480m rows; retention delete |
| `system_stats` | base (`snapshot:482-570`) | `id`, `system` relation -> `systems` (required, cascade), `stats` JSON required max 2 MiB, `type` select `1m|10m|20m|120m|480m` required, `created` autodate, `updated` autodate | index `(system,type,created)` (`snapshot:562-565`) | UI charts fetch; hub writes 1m and rollup writes longer; MCP tools read; retention delete |
| `container_stats` | base (`snapshot:310-398`) | same shape as `system_stats` (`stats` JSON array) | index `(system,type,created)` (`snapshot:391-394`) | UI charts fetch; hub writes running containers; MCP; rollup/retention |
| `containers` | base (`snapshot:915-1211` + migrations) | `id` text min 6 max 12 pattern `^[a-f0-9]+$`, `system` relation -> `systems`, `name`, `status`, `health` number, `cpu` number max 100, `memory`, `net`, `image`, `ports`, `updated` number required int, `updatable` bool; added `stack` text (`1797178357`), `diskIo` bool + `diskRead`/`diskWrite` numbers (`1798110033`) | indexes `updated`, `system` (`snapshot:1203-1206`) | UI containers table/list (getList 0,2000) + system data stack query + container log/info route checks existence; hub raw SQL upserts; retention deletes stale; MCP lists |
| `systemd_services` | base (`snapshot:1213-1304`) | `id` (max 10), `system` relation -> `systems` (cascade), `name`, `state` int, `sub` int, `cpu`, `cpuPeak`, `memory`, `memPeak` numbers, `updated` number | indexes `system`, `updated` (`snapshot:1296-1299`) | UI systemd table getList 0,2000 + systemd route checks existence; hub raw SQL upsert/delete stale; retention; MCP |
| `smart_devices` | base (`snapshot:1501-1676`) | `id` (max 10), `system` relation -> `systems` (required, cascade), `name`, `model`, `state`, `capacity` number, `temp` number, `firmware`, `serial`, `type`, `hours` int, `cycles` int, `attributes` JSON, `updated` autodate | index `system` (`snapshot:1670`) | UI smart table fetch/subscribe/delete; hub saves/deletes; SMART alert hooks; MCP |
| `zfs_pools` | base (`snapshot:1941-2134` + `1790924727`) | `id`, `system` relation -> `systems` (required, cascade), `name`, `health`, `size` int, `alloc` int, `free` int, `scrub` JSON, `vdevs` JSON, `datasets` JSON, `details_updated` date, `updated` autodate, `display_name`, `raw` bool, `status` text | index `system` (`snapshot:1937`) | UI ZFS table fetch/subscribe + refresh route; hub saves health/details, deletes missing; alert hooks; MCP |
| `system_details` | base (`snapshot:1678-1745` + `1792309602`) | `id` (= relation id), `system` relation -> `systems` (required, cascade), `hostname`, `os` number, `os_name`, `kernel`, `cpu`, `arch`, `cores`, `threads`, `memory` number, `podman` bool, added `sockets` int, `updated` autodate | none unique beyond id | UI OS column fetch + system details query; hub raw SQL update-or-insert; MCP |
| `quiet_hours` | base (`snapshot:1306-1499`) | `id` (max 10), `user` relation -> `users` (cascade), `system` relation -> `systems` (cascade), `type` select `one-time|daily` required, `start` date required, `end` date required | indexes `(user,system)`, `(type,end)` (`snapshot:1488-1492`) | UI settings CRUD/subscribe; alert silencing reads windows; retention deletes expired one-time windows |
| `universal_tokens` | base (`snapshot:1747-1934`) | `id` (max 10), `user` relation -> `users` (required, cascade), `token` text, `created` autodate | index `token`; unique `user` (`snapshot:1921-1925`) | Only Go: `/api/beszel/universal-token` upsert/delete/read; agent connect checks token -> owner user |
| `pve_stats` | base, created `1795826022_proxmox.go:30-41` | `id`, `system` relation -> `systems` (required, cascade), `stats` JSON required max 2,000,000, `type` select `1m|10m|20m|120m|480m`, `created`, `updated` autodate | index `(system,type,created)` | UI Proxmox charts fetch; hub writes 1m; rollup/retention; MCP |
| `pve_guests` | base, created `1795826022_proxmox.go:43-72` | `id` max 15 (stable hash of system+vmid), `system` relation -> `systems` (required, cascade), `vmid` int required, `name`, `type`, `status`, `cpu` number, `maxcpu`, `mem` int, `maxmem` int, `disk` int, `maxdisk` int, `netSent` int, `netRecv` int, `diskRead` int, `diskWrite` int, `uptime` int, `tags`, `hastate`, `updated` number required (unix ms) | indexes `system`, `updated` | UI Proxmox table fetch; `/api/beszel/proxmox/guest` existence check; hub replaces rows via raw SQL on successful poll; retention deletes stale |

`alerts.name` select starts with `Status, CPU, Memory, Disk, Temperature, Bandwidth, GPU, LoadAvg1, LoadAvg5, LoadAvg15, Battery, ContainerHealth, SystemdFailed, CPUIOWait, CPUSteal, NetworkMonitorLoss` (`snapshot:62-89`), then migrations append `NetworkMonitorCert` (`1791926360`), `Inodes` (`1791955800`), `Reboot` (`1797606010`), `PackageUpdates` (`1797940039`).

PocketBase system collections also exist implicitly: `_superusers` (auth collection; `core.CollectionNameSuperusers`), plus PB's internal auth tables. Beszel never defines custom rules for `_superusers`; it relies on PB's superuser auth/dashboard. The UI still links admins to the PB dashboard at `/_/` for users, systems, logs, backups, mail settings (`internal/site/src/components/navbar.tsx:290-314`, `internal/site/src/components/routes/settings/notifications.tsx:103`, `internal/site/src/components/command-palette.tsx:258-295`).

### 1.2 Effective access rules (reapplied on every startup)

`setCollectionAuthSettings` runs from `Hub.initialize` on `OnServe` (`internal/hub/hub.go:132-149`, `internal/hub/collections.go:16-177`). It computes:

- `authenticatedRule = "@request.auth.id != \"\""`
- `systemsMemberRule = authenticatedRule + " && users.id ?= @request.auth.id"`
- `systemMemberRule = authenticatedRule + " && system.users.id ?= @request.auth.id"`
- With `SHARE_ALL_SYSTEMS=true`, read rules become just `authenticatedRule` (`collections.go:54-67`)
- `systemsWriteRule = systemsReadRule + " && @request.auth.role != \"readonly\""`; `systemScopedWriteRule` similarly.
- `systemsUpdateRule` additionally requires `@request.body.users:changed = false || @request.auth.role = "admin"` (`collections.go:71-75`)
- `systemsCreateRule` additionally requires `@request.auth.role = "admin" || (users.id ?= @request.auth.id && @request.body.users:length = 1)` (`collections.go:73-76`)
- `fingerprints` update requires `@request.body.system:changed = false` (`collections.go:107-117`)
- `alerts` owner is `user = @request.auth.id`; create/update additionally require system membership unless `SHARE_ALL_SYSTEMS=true`; update forbids changing `user` or `system` (`collections.go:129-146`)
- `user_settings` / `quiet_hours` owner is `user = @request.auth.id`; update forbids changing `user` (`collections.go:155-174`)

Applied matrix (`collections.go:77-174`; asserted in `internal/hub/collections_test.go:21-188`):

| Collection | list | view | create | update | delete |
|---|---|---|---|---|---|
| `systems` | member read | member read | write + admin/self-only | write + admin for sharing | write |
| `containers`, `container_stats`, `system_stats`, `systemd_services`, `network_monitor_stats`, `pve_stats`, `pve_guests` | system-scoped read | null | null | null | null |
| `smart_devices` | system-scoped read | system-scoped read | null | null | system-scoped write |
| `zfs_pools` | system-scoped read | system-scoped read | null | null | null |
| `fingerprints` | system-scoped write | system-scoped write | system-scoped write | system-scoped write + system immutable | system-scoped write |
| `network_monitors` | system-scoped read | system-scoped read | system-scoped write | system-scoped write | system-scoped write |
| `alerts` | owner | null | owner + system member | owner + system member + user/system immutable | owner |
| `system_details` | system-scoped read | system-scoped read | null | null | null |
| `user_settings` | owner | null | owner | owner + user immutable | null |
| `quiet_hours` | owner | owner | owner | owner + user immutable | owner |
| `alerts_history` | snapshot owner rule `@request.auth.id != "" && user = @request.auth.id` | null | null | null | same owner rule (`snapshot:173-177`) |
| `universal_tokens` | snapshot null (not exposed via record API) | null | null | null | null |

`users` keeps snapshot rules: list/view `id = @request.auth.id`; create/update/delete null (superuser only), with `authRule: "verified=true"` (`snapshot:770-773`, `snapshot:905`). `users.CreateRule` is set to `@request.context = 'oauth2'` only when `USER_CREATION=true`, otherwise nil (`collections.go:31-37`). `users.PasswordAuth.Enabled = DISABLE_PASSWORD_AUTH != "true"`, identity fields `["email"]`; OTP/MFA enabled by `MFA_OTP` (`collections.go:27-52`).

### 1.3 Collection-specific server-side behaviors

- `systems`: validate hook normalizes `tags` (trim/collapse whitespace, drop empty/dupe case-insensitive, max 20 tags, max 32 chars, reject comma; returns PB `validation.Errors` with codes `validation_tags_invalid`, `validation_tag_too_long`, `validation_tag_comma`, `validation_too_many_tags`) (`internal/hub/systems/tags.go:18-62`). Create hook defaults `info={}` and `status=pending` (`system_manager.go:176-182`). Pause update resets info except AgentVersion/LastSeen/PackageUpdates (`system_manager.go:193-203`). After create/update/delete syncs SystemManager; status changes drive connection lifecycle and alerts (`system_manager.go:184-287`). After update/delete also propagated to realtime by PB.
- `fingerprints`: update triggers `onTokenRotated`, which closes the system websocket (`system_manager.go:145`, `158-174`). `SetFingerprint` uses `SaveNoValidate` so it still triggers hooks/SSE (comment at `agent_connect.go:294-311`).
- `alerts`: hidden fields are writable by record API unless protected; hooks `OnRecordCreateRequest`/`OnRecordUpdateRequest` force `state` to original, preserve `triggered` for network monitor alerts, forbid changing network-monitor alert type/system, validate thresholds, force `min=0` (`internal/alerts/alerts_network_monitors.go:52-79`). After update/delete hooks create/resolve `alerts_history` (`internal/alerts/alerts_history.go:11-90`). Cache hooks update in-memory cache on create/update/delete (`alerts_cache.go:64-81`). `user-alerts` route bypasses validation with `SaveNoValidate` (`alerts_api.go:74`).
- `network_monitors`: validate hook checks `ipVersion` (`monitor.ValidIPVersion`) and status code range ordering (`network_monitors.go:37-48`, `164-179`). Create hook sets deterministic ID = stable hash of system + target + protocol (+port for tcp, +server for dns, +ipVersion if non-auto), padded to >=6 chars (`network_monitors.go:15-33`, `50-57`). Update-request hook may delete+recreate with a new ID in a transaction when config changes, clears irrelevant protocol fields (`port`, `server`, `skipTlsVerify`, `statusCodes`), checks access when moving systems via `CanAccessRecord` (`network_monitors.go:77-153`). After create/update/delete syncs with agent in background (`network_monitors.go:59-75`, `133-161`). Changes fire alerts cleanup hooks (`alerts/alerts_network_monitors.go:86-92`).
- `network_monitor_stats`: `created` is Unix milliseconds, not PB date string (`records.go:255-262`, `systems/system.go:547-556`, UI uses number timestamp in `getPbTimestamp(..., true)` at `api.ts:114-126`).
- `pve_guests`, `containers`, `systemd_services`: rows are written with raw SQL upserts, deliberately only using records when realtime subscribers exist for `network_monitors`/`network_monitor_stats`; raw SQL does not fire SSE (`systems/system.go:547-680`, `system_proxmox.go:44-85`). `pve_guests` id collision uses `ON CONFLICT(id) DO NOTHING` (`system_proxmox.go:40-53`). Containers/systemd/pve guest upserts guard against taking over a row of another system (`system.go:715-723`, `system.go:520-527`, `system_proxmox.go:42-46`).
- `user_settings`: create hook initializes `settings` JSON with `chartTime: "1h"` and `emails: [user.Email]` (`internal/users/users.go:65-90`).
- `system_details`: id = system id (`system.go:466-490`), written with raw SQL update-or-insert.
- `alerts_history`: raw queries for unresolved find use `resolved=null` (`alerts_history.go:57-60`), while Go also writes `resolved` date; UI requests `state` even though the current schema has no `state` field (`internal/site/src/components/routes/settings/alerts-history-data-table.tsx:74-76`), PB simply omits unknown fields.

---

## 2. HTTP endpoints and SDK usage

### 2.1 SDK client setup

`internal/site/src/lib/api.ts:2,10-11`: `new PocketBase(basePath)` where `basePath` comes from router/injected `BESZEL.BASE_PATH`. It stores token/record in browser localStorage under SDK key (`pocketbase_auth`), sends the token raw in `Authorization` header (SDK does not prefix `Bearer`; the Beszel API keys page also shows `curl -H "Authorization: $BESZEL_API_KEY" ... /api/collections/systems/records` at `internal/site/src/components/routes/settings/api-keys.tsx:144`). Go `requireSessionToken` strips an optional `Bearer ` prefix (`internal/hub/api_keys.go:34`). `pb.afterSend` on 401/403 with a token triggers debounced `users.authRefresh()`, except for auth-refresh itself (`api.ts:16-43`). `logOut()` clears auth store and calls `pb.realtime.unsubscribe()` (`api.ts:45-54`).

RecordService paths from SDK 0.26.2 (`internal/site/node_modules/pocketbase/dist/pocketbase.es.js`): `/api/collections/{collection}/records` with GET list/one, POST create, PATCH update, DELETE delete; list query params `page`, `perPage`, `filter`, `sort`, `fields`, `expand`, `skipTotal`. `getFirstListItem` uses `GET .../records?filter=...&skipTotal=1` page=1 perPage=1 and throws 404 when empty. `getFullList` pages 500 at a time with `skipTotal=1`. List response shape required by SDK: `{items: [...], page, perPage, totalItems?, totalPages?}`; records include `id`, `collectionId`, `collectionName`, timestamps as needed.

### 2.2 Collection CRUD observed in UI

| Collection | Operations | Evidence |
|---|---|---|
| `users` | `listAuthMethods`, `authWithPassword`, `authRefresh`, `authWithOAuth2`, `authWithOAuth2Code`, `requestOTP`, `authWithOTP`, `requestPasswordReset` | `components/login/load-login.ts:26-43`, `auth-form.tsx:108-170,189-216`, `otp-forms.tsx:16-24,52-62`, `forgot-pass-form.tsx:25-35`, `lib/api.ts:16-27` |
| `systems` | `getFullList({sort:"+name", fields:"id,name,host,port,info,status,tags"})`, create `{...data, users: [userId]}`, update (edit, status pause/pending), delete, subscribe `*` with fields | `lib/systemsManager.ts:15-16,68-75,125-141`, `components/add-system.tsx:100-122`, `components/system-actions-button.tsx:58-70,122-132`, `components/tags/manage-tags-dialog.tsx:252-263` |
| `fingerprints` | `getFirstListItem('system = "<id>"', {fields:"token"})`, create `{system, token}`, `getFullList` with expand `system`, subscribe `*`, update `{fingerprint:"", token}` (rotate/reset) | `add-system.tsx:80-125`, `settings/tokens-fingerprints.tsx:45-105,388-398` |
| `user_settings` | `getFirstListItem("", {fields:"id,settings"})`, update `{settings}`, create `{user}` | `lib/api.ts:60-72,94-112` |
| `alerts` | `getFullList({fields:"id,name,system,value,min,triggered", sort:"updated"})`, subscribe `*` with fields | `lib/alerts.ts:220-233,287-289` |
| `alerts_history` | `getList(0,200,{expand:"system", fields:"id,name,monitor_name,value,state,created,resolved,expand.system.name", sort:"-created"})`, subscribe `*`, batch delete | `settings/alerts-history-data-table.tsx:73-106,160-178` |
| `quiet_hours` | `getList(0,200,{expand:"system", fields:"id,user,system,type,start,end,expand.system.name", sort:"system"})`, subscribe `*`, create/update/delete | `settings/quiet-hours.tsx:54-97,378-390` |
| `systems` tags | batched partial updates `{tags}` (20/batch) | `components/tags/manage-tags-dialog.tsx:240-263` |
| `network_monitors` | `getFullList` with fields/filter, subscribe `*` with fields/filter, create/update/delete, batch create (20/batch), batch delete, batch enable toggle | `lib/use-network-monitors.ts:128-150,344-370`, `network-monitors-table/monitor-dialog.tsx:604-635,886-895`, `network-monitors-table/network-monitors-table.tsx:174-188,205-246` |
| `network_monitor_stats` | `getFullList` with filter `(monitor=... || ...) && created>{:created} && type={:type}`, fields, sort created; subscribe `*` with fields/filter | `lib/use-network-monitors.ts:67-80,227-273` |
| `system_stats`, `container_stats`, `pve_stats` | generic `getFullList` by collection name, filter `system={:id} && created>{:created} && type={:type}`, fields `created,stats`, sort `created` | `components/routes/system/chart-data.ts:60-75` |
| `containers` | `getList(0,2000,{fields: "...", filter:"system={:system}"})`, `getFullList({fields:"name,stack", filter:"system={:system} && stack!=''"})` | `containers-table/containers-table.tsx:88-100`, `routes/system/use-system-data.ts:190-204` |
| `systemd_services` | `getList(0,2000,{fields:"name,state,sub,cpu,cpuPeak,memory,memPeak,updated", filter:"system={:system}"})` | `systemd-table/systemd-table.tsx:70-84` |
| `system_details` | `getFullList({fields:"id,os,os_name"})`, `getList`/fetch with fields `hostname,kernel,cores,threads,sockets,cpu,os,os_name,arch,memory,podman` | `systems-table-columns.tsx:94-100`, `routes/system/use-system-data.ts:155-168` |
| `smart_devices` | `getFullList` with filter/fields, subscribe `*`, delete | `routes/system/smart-table.tsx:340-430,727-740` |
| `zfs_pools` | `getFullList` with filter/sort/fields, subscribe `*` with filter/fields, delete? (only read + refresh; row delete not shown) | `routes/system/storage-pools-table.tsx:465-500,520-535` |
| `pve_guests` | `getFullList` filter `system={:system}` (optional sort/fields) | `components/proxmox-table/proxmox-table.tsx:43-55` |
| `alerts_history`, `quiet_hours`, `fingerprints`, `systems`, `alerts`, `smart_devices`, `zfs_pools`, `network_monitors`, `network_monitor_stats` | realtime subscription topics `<collection>/*` | listed above + `lib/use-network-monitors.ts` |

UI with `expand: "system"` expects PB relation expansion shape `{expand: {system: {id, ...fields, name}}}` with `expand.system.name` in `fields` (`alerts-history-data-table.tsx:73-76`, `quiet-hours.tsx:54-57`, `tokens-fingerprints.tsx:45-48`). `fields` subsetting must preserve requested fields and expand paths (SDK sends `fields=...`).

### 2.3 Auth endpoints (users collection)

SDK methods map to these PB routes (SDK code in `internal/site/node_modules/pocketbase/dist/pocketbase.es.js`; tests also hit auth-with-password at `internal/hub/rate_limit_test.go:141-147`):

- `GET /api/collections/users/auth-methods` -> `{mfa:{enabled,duration}, otp:{enabled,duration}, password:{enabled,identityFields}, oauth2:{enabled,providers:[{name,authURL,codeVerifier,state}]}}`; UI reads `.password.enabled`, `.otp.enabled`, `.mfa.enabled`, `.oauth2.providers` (`auth-form.tsx:138-142`, `load-login.ts:13-18`).
- `POST /api/collections/users/auth-with-password` body `{identity,password}` -> `{token, record}`; MFA response includes `mfaId` (`auth-form.tsx:112-125`).
- `POST /api/collections/users/request-otp` body `{email}` -> `{otpId}`; `POST /api/collections/users/auth-with-otp` body `{otpId,password,mfaId}` -> `{token,record}` (`otp-forms.tsx:16-24`, `auth-form.tsx:125`; SDK `authWithOTP` merges options body including `mfaId`).
- `POST /api/collections/users/auth-refresh` with current token -> `{token, record}`; with static API key returns the same static token (`internal/hub/api_keys_test.go:131-138`). Used by UI auth verification and auto-login probe (`api.ts:16-27`, `load-login.ts:85-92`).
- `POST /api/collections/users/request-password-reset` body `{email}` (`forgot-pass-form.tsx:31`); reset link points to UI `/forgot-password` flow.
- `POST /api/collections/users/auth-with-oauth2` body `{provider, code, codeVerifier, redirectURL, createData?}` -> `{token,record}` (`auth-form.tsx:202-204`). Provider config is PB OAuth2 settings; UI only holds provider info from `auth-methods`. Popup flow: SDK subscribes realtime topic `@oauth2`, opens `provider.authURL + /api/oauth2-redirect` with `state=<clientId>` and optional `scope`, receives `{state,code}` event (`node_modules/pocketbase/dist/pocketbase.es.js` `authWithOAuth2`). Non-popup redirect flow builds `provider.authURL` with `redirect_uri=origin+basePath`, saves provider in localStorage, on callback calls `authWithOAuth2Code` (`auth-form.tsx:182-207`). `OAUTH_DISABLE_POPUP=true` enables redirect mode (`hub/server.go:60-69`).
- `GET /api/oauth2-redirect` is the shared PB OAuth2 callback page referenced by SDK and UI (`auth-form.tsx:203`; SDK).
- `POST /api/collections/users/impersonate/{id}` not directly used by UI, but PB admin dashboard uses; API key test mentions static impersonation tokens (`api_keys_test.go:145-150`).

### 2.4 Custom `/api/beszel` routes

Registered in `internal/hub/api.go:173-239` (group prefix `/api/beszel`). Auth middleware: `apiAuth` uses `apis.RequireAuth()` (`api.go:176-178`); `apiNoAuth` has no auth. `requireAdminRole` requires `e.Auth.GetString("role") == "admin"` (401 if auth nil, 403 if not allowed) (`api.go:41-63`); `excludeReadOnlyRole` allows all authenticated except `role == "readonly"` (`api.go:46-49`).

| Method + path | Auth / role | Request / response | Evidence |
|---|---|---|---|
| `POST /api/beszel/create-user` | none; route registered **only if `CountRecords("users") == 0`** at serve startup | body `{email,password}`; validates nonempty, password <=72 bytes; transaction requires still 0 users and exactly one superuser with email `_@b.b`; creates verified `users` record with role `admin`, creates superuser with same email/password, deletes temp superuser. `{msg:"User created"}` or errors `{err:...}`; 403 if bootstrap unavailable, 404 if route absent | `api.go:181-184`, `users/users.go:92-164`, `migrations/initial-settings.go:10-12,25-61` |
| `GET /api/beszel/first-run` | none | `{firstRun: bool}` (`CountRecords("users") == 0`) | `api.go:185-189` |
| `GET /api/beszel/info` | auth | `{key: sshPubKey, v: version, cu: bool}` (`cu` true iff `CHECK_UPDATES=true`) | `api.go:190-192,242-260` |
| `GET /api/beszel/getkey` | auth | deprecated alias of `/info` | `api.go:192` |
| `GET /api/beszel/update` | auth; only registered when `CHECK_UPDATES=true` | cached 6h GitHub latest release `{v,url}` (fields `v`, `url`; empty when no newer) | `api.go:193-197,262-285` |
| `POST /api/beszel/test-notification` | auth | body `{url}`; admin/superuser may use unrestricted Shoutrrr services; non-admin uses restricted public client; returns 200 `{err:false}` or `{err:"..."}` (403 for blocked destination/service) | `api.go:199`, `alerts/alerts_api.go:146-167`, `alerts/notification_client.go:20-21,57-62` |
| `GET /api/beszel/heartbeat-status` | auth + admin | `{enabled:false,msg}` or `{enabled:true,url,interval,method}` | `api.go:201,407-422` |
| `POST /api/beszel/test-heartbeat` | auth + admin | `{err:false}` or `{err:"..."}` | `api.go:202,424-435` |
| `GET /api/beszel/config-yaml` | auth + admin | `{config: yaml}` generated from systems/users/fingerprints | `api.go:204`, `hub/config/config.go:193-268,314-321` |
| `GET /api/beszel/agent-connect` | none (WebSocket upgrade) | headers `X-Token`, `X-Beszel` (agent semver); validates token length <=64, fingerprint by token or active/permanent universal token; upgrades to websocket; fingerprint handshake; registers socket system | `api.go:206`, `agent_connect.go:51-148` |
| `GET` and `POST /api/beszel/universal-token` | auth, exclude readonly; superusers 403 | GET legacy query params; POST JSON `{token,enable,permanent}` (`-1` unset, `0` disable, `1` enable); returns `{token,active,permanent}`; permanent persisted in `universal_tokens` (one per user), ephemeral in in-memory 1h TTL map; random uuid if token empty; `Cache-Control: no-store` | `api.go:207-209,287-405` |
| `POST /api/beszel/api-keys` | auth + `requireSessionToken` (users collection only, token from Authorization, must verify as `TokenTypeAuth` and belong to same auth record, JWT claim `refreshable` must be true; rejects static key/impersonation tokens) | body `{duration seconds, noExpiry}`; duration must be 1h..366d unless noExpiry; returns `{token,expires}` (empty expires for noExpiry); token generated with `e.Auth.NewStaticAuthToken(duration)` (`refreshable=false`), noExpiry ~100y | `api.go:210-211`, `api_keys.go:13-81` |
| `POST /api/beszel/api-keys/revoke` | auth + `requireSessionToken` | loads user record, `user.RefreshTokenKey()`, saves (invalidates all existing auth tokens/API keys), returns new session `{token}` via `NewAuthToken()` | `api.go:212`, `api_keys.go:84-102` |
| `POST /api/beszel/user-alerts` | auth (including readonly) | body `{name,value,min,systems:[],overwrite:bool}`; transaction per system the user can access; validates network monitor alert thresholds; finds existing by `(system,name,user)`; if exists and `!overwrite` skip; else create/update `value`,`min` via `SaveNoValidate`; `{success:true}` | `api.go:213-214`, `alerts/alerts_api.go:15-86` |
| `DELETE /api/beszel/user-alerts` | auth | body `{name,systems:[]}` (sent in DELETE body by UI); deletes matching per user in transaction, `{success:true,count:n}` | `api.go:215`, `alerts/alerts_api.go:88-135`, `alerts-sheet.tsx:82-90` |
| `POST /api/beszel/smart/refresh` | auth, exclude readonly | query `system`; checks system access; fetches agent SMART data, saves `smart_devices`; `{status:"ok"}` | `api.go:216-217`, `api.go:601-619` |
| `POST /api/beszel/zfs/refresh` | auth, exclude readonly | query `system`; checks access; force-fetches ZFS details; `{status:"ok"}` | `api.go:218-219`, `api.go:621-639` |
| `GET /api/beszel/systemd/info` | auth | query `system`, `service`; checks system access and `systemd_services` record `system && name`; returns `{details}`; sets `Cache-Control: private, max-age=60`, `Vary: Authorization` | `api.go:220-221`, `api.go:481-509` |
| `GET /api/beszel/systemd/logs` | auth | query `system`, `service`; checks access and service exists; checks `systems.info.jl` JSON (`systemd logs` capability) else `{logs:""}`; returns `{logs}` | `api.go:222-223`, `api.go:540-582` |
| `GET /api/beszel/package-updates` | auth | query `system`; returns agent package updates JSON | `api.go:224-225`, `api.go:584-599` |
| `GET /api/beszel/proxmox/guest` | auth | query `system`, `vmid` (uint32 >0); checks access and `pve_guests` record by id `ProxmoxGuestId(system,vmid)`; returns guest details directly (or agent error as 500 message); sets `Cache-Control: private, max-age=60`, `Vary: Authorization` | `api.go:226-227`, `api.go:511-538`, `systems/system_proxmox.go:20-22` |
| `GET /api/beszel/containers/logs` | auth; routes only registered if `CONTAINER_DETAILS != "false"` | query `system`, `container` (must match `^[a-fA-F0-9]{12,64}$`); checks system access; checks `containers` record `system && id = first 12 chars`; returns `{logs}` | `api.go:228-233`, `api.go:437-479` |
| `GET /api/beszel/containers/info` | auth; same env gate | same checks; returns `{info}` | `api.go:233`, `api.go:437-479` |
| `POST/GET/DELETE /mcp` | auth (custom `requireAuth` returns 401 + `WWW-Authenticate: Bearer realm="beszel"` with usage/error text; route registered only if `MCP=true`) | stateless streamable HTTP MCP server; uses `e.Auth` as the tool caller (API key from Authorization header); only read-only tools; GET/DELETE return 405 from MCP handler | `api.go:235-238`, `hub/mcp/mcp.go:25-88` |

Custom error envelope via PB: `UnauthorizedError` produces 401 with message "The request requires valid record authorization token."; `ForbiddenError` 403 "The authorized record is not allowed to perform this action." when role middleware fails (`api.go:53-62`, asserted in `api_test.go:91-105`). UI relies on PB JSON error `{status, message, data:{...}}` (`ClientResponseError`), e.g. `err.response?.data?.name?.code === "validation_not_unique"` for duplicate monitor names (`monitor-dialog.tsx:900`). PB validation errors return `data` keyed by field with code `validation_not_unique` for unique index violations; UI expects this exact shape.

### 2.5 Realtime, batch, built-ins

- Realtime SSE: `GET /api/realtime` and `POST /api/realtime` (details in section 5). UI subscribes via `pb.collection(name).subscribe("*", cb, opts)` -> topic `"<collection>/*"`; raw `pb.realtime.subscribe("rt_metrics", cb, {query:{system}})` -> topic `"rt_metrics?options=..."` (`lib/use-network-monitors.ts:296-316`, `routes/system/use-system-data.ts:235-252`).
- Batch: `POST /api/batch`, multipart form with field `@jsonPayload` JSON `{requests:[{method,url,headers,body}]}` (SDK `BatchService`). Beszel enables batch and sets `MaxRequests=100`, `MaxBodySize=1 MiB` (`hub/hub.go:135-138`). UI uses batch for creating/deleting/toggling `network_monitors`, deleting `alerts_history`, updating `systems` tags (`monitor-dialog.tsx:620-632`, `network-monitors-table.tsx:174-188`, `alerts-history-data-table.tsx:166-177`, `manage-tags-dialog.tsx:257-262`). Batch operations must run in a transaction; code notes batch holds the only write connection (`network_monitors.go:133-135`).
- `GET /api/health`: PB health endpoint; used by `beszel health` CLI (`cmd/hub/hub.go:22-28,105-119`). The custom health command checks status 200 on `<base>/api/health`.
- Static/UI: production catches all `GET /{path...}` after API routes; `/static/` and `/assets/` served from embedded `internal/site` FS via `apis.Static` with `Cache-Control: public, max-age=2592000`; other paths return modified `index.html` with `__BESZEL__` info (`BESZEL.BASE_PATH`, `HUB_URL`, `HUB_VERSION`, `OAUTH_DISABLE_POPUP`, `AUTO_LOGIN`) substituted for `"{info}"`; known SPA routes get 200, unknown paths get 404 status but same HTML; optional `CSP` env removes `X-Frame-Options` and sets CSP (`hub/server_production.go:17-49`, `hub/server.go:12-73`). Dev build proxies everything to `localhost:5173` and rewrites HTML responses (`server_development.go:17-65`).
- PB superuser/static admin assets made available at `/_/` by PB itself (UI links at `navbar.tsx:290-314`).

---

## 3. PocketBase framework features used in Go

### 3.1 App construction, CLI and lifecycle

- `pocketbase.NewWithConfig(pocketbase.Config{DefaultDataDir: beszel.AppName + "_data", DefaultDev: isDev})` where `isDev = ENV == "dev"` (`cmd/hub/hub.go:49-57`). Default SQLite data dir is `beszel_data` (env override via PB standard config likely).
- `baseApp.RootCmd` is a Cobra command; sets `Use = beszel.AppName`, `Version`, adds hidden/visible `update` command (`--china-mirrors`) and `health` command. `update` runs before bootstrapping PB because it must not create data dir/open DB as updater user (`cmd/hub/hub.go:31-46,60-103`).
- `migratecmd.MustRegister(baseApp, baseApp.RootCmd, migratecmd.Config{Automigrate: ENV=="dev", Dir:"../../migrations"})` enables PB's `migrate`/`superuser` CLI etc and auto migration creation in dev (`cmd/hub/hub.go:72-76`).
- `hub.NewHub(baseApp)` wraps `core.App` + `*pocketbase.PocketBase`; `Hub.StartHub` binds `OnServe` callbacks and calls `pb.Start()` (`hub/hub.go:29-129`). `Hub` embeds `core.App` so all components call App methods directly.
- `OnServe()` ordering: `config.SyncSystems` -> middleware -> custom routes -> cron -> static server -> system manager init -> agent-only listener -> heartbeat; then `e.Next()`. Initialization `Hub.initialize` also runs in an `OnServe` hook (or immediately if `app.IsBootstrapped()` for tests) because PB `OnBootstrap` runs before migrations (`hub/hub.go:60-77,79-113`).
- `OnTerminate()` hook shuts down extra agent server and cancels system contexts/realtime worker (`agent_server.go:78-83`, `systems/system_manager.go:148-156`).
- Extra agent listener: `AGENT_LISTEN` starts a separate `net/http` server exposing only `GET /api/beszel/agent-connect` and 404 elsewhere (`agent_server.go:18-84`).

### 3.2 Hooks (complete list in repo)

Hooks use `app.OnX(...).BindFunc(func(e *Event) error { ...; return e.Next() })`. Wildcard collection omitted means all collections; collection name string scopes.

| Hook | Collection / scope | Purpose | Evidence |
|---|---|---|---|
| `OnServe` | app | initialize settings/rules; start components/routes/cron/server; alert cache populate; config sync | `hub/hub.go:56,70,81,132-149`; `alerts/alerts.go:134-148` |
| `OnRecordAuthWithOAuth2Request` | `"users"` | on `IsNewRecord`, strip `+role`/`role+`/`role-` modifiers from `CreateData` and force `role = OAUTH_DEFAULT_USER_ROLE` (`readonly` accepted, else `user`) | `hub/hub.go:117`; `users/users.go:28-55` |
| `OnRecordCreate` | `"users"` | default role `user` if empty | `hub/hub.go:118`; `users/users.go:57-63` |
| `OnRecordCreate` | `"user_settings"` | default JSON settings with `chartTime:"1h"`, `emails:[SELECT email FROM users WHERE id={:id}]` via raw query | `hub/hub.go:119`; `users/users.go:65-90` |
| `OnRecordValidate` | `"systems"` | normalize/validate `tags` (PB validation error map) | `systems/system_manager.go:139`; `systems/tags.go:18-62` |
| `OnRecordCreate` | `"systems"` | set `info={}`, `status="pending"` | `system_manager.go:140,176-182` |
| `OnRecordAfterCreateSuccess` | `"systems"` | add new system to SystemManager | `system_manager.go:141,184-191` |
| `OnRecordUpdate` | `"systems"` | clear info unless status paused preserving AgentVersion/LastSeen/PackageUpdates | `system_manager.go:142,193-203` |
| `OnRecordAfterUpdateSuccess` | `"systems"` | lifecycle on status changes (pause/pending/up/down), alerts, reconnect | `system_manager.go:143,205-280` |
| `OnRecordAfterDeleteSuccess` | `"systems"` | remove system from manager | `system_manager.go:144,282-287` |
| `OnRecordAfterUpdateSuccess` | `"fingerprints"` | close websocket when token rotated | `system_manager.go:145,158-174` |
| `OnRecordAfterCreateSuccess/UpdateSuccess/DeleteSuccess` | `"alerts"` | update alert cache; history create/resolve | `alerts/alerts_cache.go:64-81`; `alerts/alerts.go:127-128`; `alerts/alerts_history.go:11-90` |
| `OnRecordCreateRequest` / `OnRecordUpdateRequest` | `"alerts"` | protect hidden `state`, network monitor alert type/system/triggered/threshold/min | `alerts/alerts_network_monitors.go:52-79` |
| `OnRecordAfterUpdateSuccess` | `"smart_devices"` | SMART alert state transitions | `alerts/alerts.go:129`; `alerts/alerts_smart.go:12-66` |
| `OnRecordAfterCreateSuccess/UpdateSuccess/DeleteSuccess` | `"zfs_pools"` | ZFS health alerts and history resolution | `alerts/alerts.go:130-132`; `alerts/alerts_zfs.go:12-87` |
| `OnRecordAfterCreateSuccess/DeleteSuccess/UpdateSuccess` | `"network_monitors"` | invalidate network monitor cache; cleanup/re-evaluate network monitor alerts on disable/delete | `alerts/network_monitor_cache.go:35-52`; `alerts/alerts_network_monitors.go:86-92` |
| `OnRecordAfterDeleteSuccess` | `"systems"` | invalidate network monitor cache | `alerts/network_monitor_cache.go:50-52` |
| `OnRecordValidate` | `"network_monitors"` | validate `ipVersion` and status code range order | `hub/network_monitors.go:38-48` |
| `OnRecordCreate` | `"network_monitors"` | set stable hash ID | `hub/network_monitors.go:51-57` |
| `OnRecordAfterCreateSuccess` | `"network_monitors"` | upsert monitor to agent; persist first result | `hub/network_monitors.go:60-75` |
| `OnRecordUpdateRequest` | `"network_monitors"` | possibly recreate record with new ID in transaction; clear irrelevant protocol fields; sync agent | `hub/network_monitors.go:79-153` |
| `OnRecordAfterDeleteSuccess` | `"network_monitors"` | delete monitor from agent | `hub/network_monitors.go:156-161` |
| `OnRealtimeConnectRequest` | app | after disconnect? (actually `e.Next()` blocks until connection ends in PB) clean up tracked `rt_metrics` subscriptions | `system_manager.go:147`; `systems/system_realtime.go:37-47` |
| `OnRealtimeSubscribeRequest` | app | validate `rt_metrics` system access, track add/remove subscriptions and worker | `system_manager.go:146`; `systems/system_realtime.go:49-86` |
| `OnTerminate` | app | cancel system manager context/worker; extra server shutdown | `system_manager.go:148-156`; `agent_server.go:78-83` |
| `OnMailerRecordVerificationSend`, `OnMailerRecordPasswordResetSend`, `OnMailerRecordEmailChangeSend`, `OnMailerRecordOTPSend`, `OnMailerRecordAuthAlertSend` | app | restyle PB auth emails with Beszel HTML layout while preserving PB template body content (`e.Message.HTML = ...`) | `email/email.go:80-118` |

Hooks rely on `e.Next()` chaining, `e.App`, `e.Record`, `e.Record.Original()`, `e.Record.Set/Get*`, `e.RequestInfo()`, `e.Request`, `e.Response`, `e.Auth`, `e.BindBody`, `e.BadRequestError`, `e.ForbiddenError`, `e.UnauthorizedError`, `e.NotFoundError`, `e.InternalServerError`, `e.JSON`, `e.HTML`, `e.Next` (`internal/hub/api.go`, `internal/hub/users/users.go`, etc.).

### 3.3 Cron

Two PB cron jobs (`hub/hub.go:151-157`):
- `h.Cron().MustAdd("delete old records", "8 * * * *", h.rm.DeleteOldRecords)` — hourly at minute 8; deletes old stats by tier, stale containers/systemd/pve guest rows, trims alerts_history to 200 per user when count >250, deletes expired one-time quiet hours (`records/records_deletion.go:13-42`).
- `h.Cron().MustAdd("create longer records", "*/10 * * * *", h.rm.CreateLongerRecords)` — every 10 minutes; averages 1m ->10m ->20m ->120m ->480m in transaction, per system for `system_stats/container_stats/pve_stats` and per monitor for `network_monitor_stats`; leverages `CountRecords` with dbx expressions and skips if a longer bucket already exists (except 10m) (`records/records.go:61-253`). PB cron has no error handling so callbacks log errors themselves (`records/records.go:88-90`).

### 3.4 Settings

`app.Settings()` / `app.Save(settings)` fields touched:
- Initial migration: `Meta.AppName = "Beszel"`, `Meta.HideControls = true`, `Logs.MinLevel = 4` (`migrations/initial-settings.go:17-22`).
- `Hub.initialize`: `Batch.Enabled = true`, `Batch.MaxRequests = 100`, `Batch.MaxBodySize = 1 << 20`; if `APP_URL` env set, `Meta.AppURL = appURL` and cache for links (`hub/hub.go:132-146`). `MakeLink` appends escaped path segments to `Settings().Meta.AppURL` (`hub/hub.go:218-229`).
- Migration `1792483200_enable_request_limits.go`: `RateLimits.Enabled = true`; removes untouched PB default rules `{*:auth,2,3}`, `{*:create,20,5}`, `{/api/batch,3,1}`, `{/api/,300,10}` if unchanged; ensures rule `{Label:"*:auth", MaxRequests:10, Duration:60}` present (`migrations/1792483200_enable_request_limits.go:10-43`). Password sign-in returns 429 after 10 attempts/min (`rate_limit_test.go:20-39`).
- Mailer: alert emails use `Settings().Meta.SenderAddress`, `SenderName`, `am.hub.NewMailClient().Send(&message)` (`alerts/alerts.go:269-296`). SMTP settings are configured via PB superuser dashboard (UI links `/ _/#/settings/mail`, `notifications.tsx:103`).
- OAuth2 providers/`users` collection auth config live in PB settings/collection and are configured through PB superuser UI; Beszel only toggles auth flags in `setCollectionAuthSettings` (password enabled/identity fields, OTP/MFA length 6/flags, OAuth create rule) (`collections.go:27-52`).

### 3.5 Migrations

PB migration registration: each file `init()` calls `m.Register(up, down)`; migrations are tracked in PB's `_migrations` table and applied in order at bootstrap. Snapshot uses `app.ImportCollectionsByMarshaledJSON([]byte(jsonData), false)` (`snapshot:2304-2308`). All migrations in `internal/migrations/`:

- `0_collections_snapshot_0_20_0.go`: imports all base collections above (17 collections); down is no-op (`snapshot:8-11,2304-2311`).
- `1790193183_network_monitor_cert.go`: add `network_monitors.certInfo` JSON; down remove.
- `1790273174_network_monitor_server.go`: add `network_monitors.server` text max 260; down remove.
- `1790924727_zfs_pool_status.go`: add `zfs_pools.status` text; down remove.
- `1790964708_network_monitor_skip_tls_verify.go`: add `network_monitors.skipTlsVerify` bool.
- `1791926360_network_monitor_cert_alert.go`: append `NetworkMonitorCert` to `alerts.name` select values.
- `1791955800_alerts_inodes.go`: append `Inodes` to `alerts.name`.
- `1792309602_system_details_sockets.go`: add `system_details.sockets` int.
- `1792483200_enable_request_limits.go`: enable/adjust rate limit settings (see §3.4).
- `1793436207_network_monitor_ip_version.go`: add `network_monitors.ipVersion` int.
- `1794376974_network_monitor_status_codes.go`: add `network_monitors.statusCodes` text max 200 with regex pattern.
- `1795826022_proxmox.go`: create `pve_stats`, `pve_guests` with relations/indexes; down deletes collections.
- `1797178357_containers_stack.go`: add `containers.stack` text.
- `1797180326_network_monitor_name.go`: add `network_monitors.name` text max 100 and unique index `(system,name) WHERE name != ''`.
- `1797606010_alerts_reboot.go`: append `Reboot` to `alerts.name`.
- `1797617042_systems_tags.go`: add `systems.tags` JSON max 4000.
- `1797940039_package_updates_alert.go`: append `PackageUpdates` to `alerts.name`.
- `1798110033_containers_disk_io.go`: add `containers.diskIo` bool, `diskRead`/`diskWrite` numbers.
- `initial-settings.go`: set settings (`AppName="Beszel"`, `HideControls=true`, `Logs.MinLevel=4`), create initial superuser (email/password from `USER_EMAIL`/`USER_PASSWORD` env with `BESZEL_HUB_` prefix fallback; default email `_@b.b`, random password if no password; if both email+password provided also creates verified `users` record with role `admin`), save (`initial-settings.go:10-62`). Temporary superuser is deleted by `/api/beszel/create-user` bootstrap (`users.go:143-154`).

Runtime initialization after migrations: `Hub.initialize` updates settings + collection auth rules every startup (`hub/hub.go:131-149`). `config.SyncSystems` runs in `OnServe` before routes: if `<DataDir>/config.yml` exists, upserts/deletes systems by `name+host+port`, maps user emails to ids (default first user), creates fingerprint tokens (UUID if omitted), normalizes tags; generated YAML from DB (`hub/config/config.go:52-191,193-268`).

### 3.6 Record/query/database API surface used

`core.App` methods/interfaces used throughout:
- Lookup: `FindCollectionByNameOrId`, `FindCachedCollectionByNameOrId`, `FindRecordById(collection, id)` overloaded with collection object (`api_keys.go:89`, `records.go:121`), `FindFirstRecordByFilter(collection, filter, dbx.Params)`, `FindAllRecords(collection, exprs...)`, `FindRecordsByFilter(collection|name, filter, sort, limit, offset, params...)` (note both limit 0 and -1 used: `smart_devices` 0/0, `alerts` -1; PB semantics: 0 = no limit? code relies on all), `FindRecordsByIds`, `CountRecords(collection, exprs...)`, `FindAuthRecordByEmail("users", email)`, `FindAuthRecordByToken(token, core.TokenTypeAuth)`.
- Create/save/delete: `core.NewRecord(collection)`, `record.Set/GetString/GetInt/GetFloat/GetBool/GetDateTime/GetStringSlice/UnmarshalJSONField/Load`, `record.Original()`, `record.Collection()`, `record.IsSuperuser()`, `app.Save(record)`, `app.SaveNoValidate(record)`, `app.Delete(record)`, `app.Delete(collection)` (migration down), `app.CanAccessRecord(record, requestInfo, rule)`, `app.ExpandRecord` (only via PB built-in).
- Transactions: `app.RunInTransaction(func(txApp core.App) error { ... })` used in alerts API, users bootstrap, network monitor recreation, system records, smart/zfs save, records rollup/deletion (`users.go:113`, `network_monitors.go:122`, `systems/system.go:281`, `systems/system_smart.go:84`, `systems/system_zfs.go:91`, `records/records.go:92`, `records/records_deletion.go:15`).
- Raw SQL via `dbx`: `app.DB().NewQuery(...).Bind(dbx.Params{...}).One/All/Execute`, `app.DB().Update(table, params, dbx.HashExp{...})`, `app.DB().Insert(table, params)`, `app.DB().Delete(table, exprs)`, `app.DB().Select(...).From(...).Where(...).OrderBy(...).All(...)`, `dbx.NewExp`, `dbx.HashExp`, `types.JSONRaw`, `types.DateTime`, `types.DefaultDateLayout` (`"2006-01-02 15:04:05.000Z"`), `store.Store`/`store.New` used for in-memory maps (PB helper type; could be replaced). Raw SQL is used extensively for stats/systemd/containers/pve/system_details/fingerprints, retention and joins (`SELECT users FROM systems...`, `SELECT status, COUNT(*) ... GROUP BY`, `SELECT ... FROM alerts...`). Boolean in raw filters sometimes written `triggered = 1` (`system_manager.go:440`) and `triggered = false` in record queries.
- DB transaction note: batch requests wrap writes in transaction; `hub` comments that batch holds only write connection so don't block (`network_monitors.go:133-135`).

### 3.7 Security/types helpers

- `security.ParseUnverifiedJWT(token)` to inspect claims map, `core.TokenClaimRefreshable` (`api_keys.go:44-46`).
- `security.PseudorandomStringWithAlphabet(10, core.DefaultIdAlphabet)` for raw-SQL-inserted `network_monitor_stats` ids (`systems/system.go:665`).
- `core.TokenTypeAuth`, `record.NewAuthToken()`, `record.NewStaticAuthToken(duration)`, `record.RefreshTokenKey()` (`api_keys.go:40,70,93,97`, `api.go:83`).
- `core.Record.IsSuperuser()`, `CollectionNameSuperusers` (`api.go:298`, `initial-settings.go:26`).
- `ozzo-validation/v4` returns `validation.Errors{field: validation.NewError(code,message)}` from validate hooks (`systems/tags.go:3-4,23`).

### 3.8 Router and request helpers

- Custom routes from `se.Router` (`*core.ServeEvent`): `Group`, `GET`, `POST`, `DELETE`, `Route(method,path,handler)`, `Bind(middleware)`, `BindFunc(func(*core.RequestEvent) error)`, route chaining `GET(...).BindFunc(...)` (`hub/api.go:173-240`, `mcp/mcp.go:58-60`).
- Middleware/request: `apis.RequireAuth()`, `apis.Static(fs, false)`, `e.Auth` (`*core.Record` or nil), `e.BindBody(&struct)`, `e.RequestInfo()`, `e.Response.Header()`/`WriteHeader`, `e.Request`, `e.JSON(code, v)`, `e.HTML(status, html)`, `e.BadRequestError/UnauthorizedError/ForbiddenError/NotFoundError/InternalServerError(msg, err)`, `e.Next()` (`hub/api.go`, `server_production.go`).
- Route ordering: API routes registered before catch-all UI route; static file middleware handles `/static/` and `/assets/`.

### 3.9 Mailer and email templates

- `email.BindAuthEmails` intercepts PB mailer hooks for verification/password reset/email change/OTP/auth alert and wraps PB HTML `<body>` contents inside Beszel's `layout.html` using `alert`/`layout` embedded templates (`email/email.go:12-118`).
- Alert email uses `mailer.Message` with `From: mail.Address{Address: Settings().Meta.SenderAddress, Name: Settings().Meta.SenderName}`, `To`, `Subject`, `HTML`, sent via `app.NewMailClient()` (`alerts/alerts.go:269-296`).
- Shoutrrr sends webhook/notification URLs; unprivileged users are restricted to public services/no internal destinations (`alerts/notification_client.go:20-21,57-65`).

---

## 4. Auth model

- **Regular users**: auth collection `users`; role values `user`, `admin`, `readonly` (`snapshot:856-873`). `user` can read/write accessible systems, configure own alerts/settings/quiet hours, create/revoke API keys; `admin` additionally can manage sharing/users (collection rule checks `@request.auth.role = "admin"`), `/config-yaml`, `/heartbeat-status`, `/test-heartbeat`; `readonly` cannot write systems/monitors/fingerprints (`excludeReadOnlyRole`, collection write rules), but can still read, configure alerts/quiet hours/settings, create API keys (`api_keys_test.go:111-115`) and refresh. Superusers are separate PB `_superusers` collection (`core.CollectionNameSuperusers`), bypass collection rules, can access PB dashboard `/ _/`, can use unrestricted notifications; `universal-token` rejects superusers with 403 (`api.go:297-300`); `/mcp` accepts superuser tokens (`mcp.go:125-134`, `181`).
- **User auth rule**: `authRule: "verified=true"` (`snapshot:905`) — users must be verified to authenticate/refresh; tests explicitly set `verified=true` for auth-refresh (`api_keys_test.go:58-62`). First-user bootstrap sets `verified=true` (`users.go:138`); env bootstrap creates verified admin (`initial-settings.go:47-55`). OAuth-created users get verified by PB's OAuth flow.
- **Password auth**: enabled unless `DISABLE_PASSWORD_AUTH=true`; identity field `email`; bcrypt cost 10, min 8 chars; bootstrap password length checked <=72 bytes (`collections.go:28-30`, `snapshot:782-800`, `users.go:106-111`, UI validation `auth-form.tsx:20-25`).
- **OTP/MFA**: `MFA_OTP=true` enables OTP+MFA for `users` and `_superusers`; `MFA_OTP=superusers` enables only superusers MFA; OTP length 6 (`collections.go:39-46`). UI supports MFA login flow: password response `mfaId`, call `requestOTP(email)`, then `authWithOTP(otpId, code, {mfaId})` (`auth-form.tsx:117-130`, `otp-forms.tsx:16-24`). `auth-methods` advertises `mfa`/`otp` enabled (whether triggered by config or MFA requirement; PB semantics: `otp.enabled/invite`, `mfa.enabled`).
- **OAuth2/OIDC**: PB auth collection `OAuth2` settings; providers configured in PB superuser UI/settings (not by Beszel env; Beszel only reads `OAUTH_DEFAULT_USER_ROLE`, `OAUTH_DISABLE_POPUP`, `USER_CREATION`). `USER_CREATION=true` sets `users.CreateRule = "@request.context = 'oauth2'"` allowing auto-registration; otherwise create rule nil. Hook forces new OAuth user's role to `OAUTH_DEFAULT_USER_ROLE` (`readonly`/`user`, defaults `user`; strips role modifiers from `CreateData`). Existing OAuth login preserves role (`users.go:28-55`, `users/oauth_test.go:30-95`). UI supports both popup + redirect flows (above), and provider icons from `/_/images/oauth2/<name>.svg` (PB static assets) (`auth-form.tsx:54-60`).
- **Tokens**: PB JWTs signed with PB app secret (persisted in data dir) containing claims `type: "auth"`, `id`, `collectionId`, `exp`, `refreshable` (bool). `NewAuthToken()` issues refreshable session JWT (used by login/auth-refresh/tests); `NewStaticAuthToken(duration)` issues non-refreshable JWT for API keys; `auth-refresh` with static token returns same token instead of refreshing (`api_keys_test.go:131-138`); password change/`RefreshTokenKey()` rotates `tokenKey`, invalidating all older tokens (revoke endpoint returns fresh token) (`api_keys.go:84-102`, note in test lines 152-166). Auth token can be sent raw `Authorization: <token>` or `Bearer <token>` (Go strips optional Bearer; UI/SDK sends raw). Verified `users` rule and `tokenKey` unique.
- **API keys**: `POST /api/beszel/api-keys` mints a static token bound to the user with an expiry; the caller chooses duration 1h..366d or `noExpiry` (exp ~100y). Static tokens have the same permissions as the user for collection/custom routes but cannot mint/revoke keys (`requireSessionToken` rejects `refreshable=false`). MCP clients use an API key as `Authorization: Bearer <key>` or raw (`mcp.go:43-87`). Keys are not stored server-side beyond the token JWT; rotation via `tokenKey` revokes all.
- **Universal tokens for agents**: per-user, ephemeral in-memory TTL 1h or permanent persisted in `universal_tokens` (unique user). Get/create/delete via `/api/beszel/universal-token`; response `{token, active, permanent}`; token length arbitrary (agent sends `X-Token`, max 64 in agent connect). On agent connect, if token matches active universal token and no fingerprint matches (or new fingerprint with existing universal token), creates a new `systems` record owned by token's user (`users:[userId]`), creates/updates `fingerprints` with agent fingerprint, and connects; permanent token lookup uses `FindFirstRecordByFilter("universal_tokens","token = {:token}")`. Ephemeral token map `tokenMap` uses `expirymap` 1h.
- **Trusted header / auto login**:
  - `AUTO_LOGIN=<email>`: route-level `BindFunc` on all routes; if `e.Auth == nil` and email non-empty, `FindAuthRecordByEmail("users", email)` sets `e.Auth`; on `POST /api/collections/users/auth-refresh` only, if matching record exists, sets `Authorization` header to a fresh `e.Auth.NewAuthToken()` so auth-refresh succeeds; missing user logs warning only for auth-refresh and continues (so request falls to login form). UI knows via injected `BESZEL.AUTO_LOGIN` and probes `users.authRefresh()` on load (`api.go:66-92`, `load-login.ts:45-92`, `server.go:70-72`).
  - `TRUSTED_AUTH_HEADER=<header name>`: same email-based auth from header value; if `TRUSTED_PROXY_IPS` unset/empty trust from any peer (warn logged); otherwise parse comma-separated IPs/CIDRs, normalize IPv4-mapped IPv6, only honor header when `e.Request.RemoteAddr` IP is in allowlist; invalid entries skipped with warning (`api.go:93-171`, `trusted_proxy_test.go`).
  - Middleware ordering: auth middleware bound to router before API routes; it sets `e.Auth` if absent, preserving token-authenticated user (`api.go:68-70,88-106`). `requireSessionToken` intentionally ignores `e.Auth` from auto-login and requires a real Authorization token (`api_keys.go:37-47`).
- **First-run/bootstrap**: initial migration creates superuser `_@b.b` + random password unless `USER_EMAIL`/`USER_PASSWORD` provided; if both provided creates matching admin user too. If no users exist at startup, `/api/beszel/create-user` is registered; POST creates verified admin user + real superuser atomically and deletes temp `_@b.b` superuser; route unavailable once >0 users or if env admin exists (`migrations/initial-settings.go:25-61`, `users.go:92-164`, tests `api_test.go:1145-1390`). `GET /api/beszel/first-run` drives UI first-run form (`load-login.ts:62-70`, `auth-form.tsx:101-113`).
- **Superuser CLI/dashboard**: UI forgot-password dialog tells users to run `./beszel superuser upsert user@example.com password` (or docker exec) to recover admin (`forgot-pass-form.tsx:90-106`), i.e. PB `superuser` CLI command must remain. Dashboard at `/_/` links for users/systems/logs/backups/mail should work if preserving that surface; ADR-002 excludes rebuilding dashboard, but existing UI links still point there in original (note for Rust decision: either keep redirects/links harmless or provide minimal equivalents).
- **Rate limits**: PB rate-limit middleware applies `*:auth` 10 req/60s to sign-in per client address, 429 on exceed; other PB defaults removed by migration (`migrations/1792483200`, `rate_limit_test.go:20-39`). UI shows "Too many login attempts" on 429 (`auth-form.tsx:38-45`).

---

## 5. Realtime protocol details

### 5.1 Transport and subscription handshake

From PocketBase JS SDK 0.26.2 (`internal/site/node_modules/pocketbase/dist/pocketbase.es.js` `RealtimeService`), verified by UI code:

1. Client opens SSE `EventSource(baseURL + "/api/realtime")` (`GET /api/realtime`, no auth header possible on EventSource; PB uses connection registration + authenticated POST to set auth). Upstream PB `apis/realtime.go:62-95` sets `Content-Type: text/event-stream`, `Cache-Control: no-store`, `X-Accel-Buffering: no`, sends event `PB_CONNECT` with `id:<clientId>` and `data:{"clientId":"<id>"}` as SSE frame `id:<id>\nevent:PB_CONNECT\ndata:{"clientId":"<id>"}\n\n`.
2. SDK stores `lastEventId` as `clientId` and sends `POST /api/realtime` with JSON body `{clientId, subscriptions: ["<topic>", ...]}` (array of all currently active topics). PB resolves/binds auth from this POST's `Authorization` header: `e.Client.Set(apis.RealtimeClientAuthKey, e.Auth)`; guest->auth upgrade allowed, changing auth on same client forbidden (upstream `apis/realtime.go:185-237`). Response 204 empty (`NoContent`). SDK retries submitSubscriptions up to 3 times; reconnect reopens EventSource and resubmits all.
3. SSE frames for messages: `id:<clientId>\nevent:<Name>\ndata:<json>\n\n`; SDK registers DOM listeners by exact event name (the subscription key including `?options=...`) and `JSON.parse(event.data)` before callback; parse failure yields `{}`.
4. Subscription topic encoding: SDK appends `?options=` + `encodeURIComponent(JSON.stringify({query: s.query, headers: s.headers}))` to topic when options passed; for example Go test topic is `rt_metrics?options={"query":{"system":"target"}}` (`systems/system_realtime_test.go:38`). PB parses topic into `SubscriptionOptions{Query map[string]string, Headers map[string]string}`; Go reads `options.Query["system"]` and `options.Query["filter"]` (`system_realtime.go:60,74,131`, `utils/utils.go:31`). Supported query keys used by Beszel: `filter`, `fields`, `expand` (UI subscriptions), `system` (custom `rt_metrics`).
5. Max constraints in PB: subscriptions list max 1000, each topic max 2500 chars; SSE idle timeout 5 min, max lifetime 30 min; `PB_CONNECT` `id` repeats client id for every message. Reconnect behavior required by UI: when realtime connection drops, SDK reconnects with backoff intervals 200,300,500,1000,1200,1500,2000ms; subscriptions only active after POST 204.

### 5.2 Collection subscription topics and payloads

- Topic format `<collection>/*` (also `<collection>/<recordId>` supported by PB; UI always uses `*` except custom `@oauth2` subscription in SDK OAuth popup). Collection wildcard events are triggered by PB record create/update/delete hooks, only for records passing collection `ListRule` with request context `realtime` and the subscriber's auth record and subscription query (upstream PB `realtimeBroadcastRecord`). Event data shape `{action: "create"|"update"|"delete", record: <record JSON>}`, optionally field-picked and expanded based on subscription `fields`/`expand` query (`lib/alerts.ts:268-288`, `systemsManager.ts:126-140`, others).
- Subscriptions used by Beszel:
  - `systems/*` with `fields=id,name,host,port,info,status,tags` (`systemsManager.ts:135-137`)
  - `alerts/*` with `fields=id,name,system,value,min,triggered` (`lib/alerts.ts:226,288`)
  - `alerts_history/*` with expand system + fields (`alerts-history-data-table.tsx:73-90`)
  - `quiet_hours/*`, `fingerprints/*` with expand/fields (see above)
  - `network_monitors/*` with fields/filter (`use-network-monitors.ts:131-143`)
  - `network_monitor_stats/*` with fields/filter (`use-network-monitors.ts:237-265`)
  - `smart_devices/*`, `zfs_pools/*` with fields/filter (`smart-table.tsx:361-378`, `storage-pools-table.tsx:484-496`)
  - SDK OAuth popup temporarily subscribes to topic `@oauth2` (non-collection control topic) and expects event JSON `{state, code, error}` (upstream PB handles `@oauth2` specially in realtime connect; if popup path is supported).
- PB must apply collection ListRule/ViewRule before delivering events: e.g. readonly/system membership filtering; messages are only sent to clients with matching subscription and access; when auth changes/record tokenKey rotates, PB updates/unsets client auth and unsubscribes invalid subscriptions (upstream `realtime.go:243-320`; relevant because revoke API keys UI reloads to reconnect subscriptions at `api-keys.tsx:162-163`). Go code also filters custom `rt_metrics` by revisiting `systems.users` on every broadcast (`system_realtime.go:237-276`).
- Collection events only fire when writes go through PB record APIs (`Save`/`SaveNoValidate`/API), not raw SQL. Code explicitly avoids raw SQL for `network_monitors`/`network_monitor_stats` when `utils.RealtimeActiveForCollection` sees subscribers whose filter matches the system; otherwise uses raw SQL for speed (`systems/system.go:547-572`, `utils/utils.go:18-39`). Other raw SQL writes (`containers`, `systemd_services`, `system_details`, `pve_guests`, stats) do not emit collection realtime events (UI uses polled fetch for those except monitor stats and monitors, smart, zfs, systems, alerts).

### 5.3 Custom `rt_metrics` topic

- Topic prefix check uses `strings.HasPrefix(topic, "rt_metrics")` (`system_realtime.go:57,73,130`), including variants like `rt_metrics?options=...`; in practice UI publishes `rt_metrics` with query `system=<system id>` (`use-system-data.ts:235-252`, `use-network-monitors.ts:296-316`). Validation: on subscribe, PB's own subscription parser first parses the requested topics; for every topic whose key starts with `rt_metrics`, the server reads `options.Query["system"]`, looks up `sm.GetSystem(system)`, and requires `system.HasUser(e.App, e.Auth)`, else returns `e.NotFoundError("", nil)` for the whole request (`system_realtime.go:51-65`). Test cases include missing system, unknown system, malformed options, prefix variant `rt_metrics_extra?...` and an outsider user, all rejected (`systems/system_realtime_test.go:38-57`).
- Tracking: only successful subscriptions after `e.Next()` are added; `addRealtimeSubscription(systemID, topic)` starts one background worker if none; it ticks every 1s, fetches agent data with `CacheTimeMs: 1000` (cache reuse), marshals, and sends to all subscribed clients for that system; no overlapping fetch per system (`system_realtime.go:67-110,146-214`). On connect, any old subscriptions are removed (cleanup after disconnect when `e.Next()` returns; PB hook blocks until SSE closes per upstream); subscription removal decrements count and stops worker when none left (`system_realtime.go:37-47,127-144`).
- Broadcast payload: `subscriptions.Message{Name: subscription, Data: JSON}` sent via client channel; `SM.sendRealtimeMessage` drops a message if previous send for same `(clientID, subscription)` still pending (non-blocking, `system_realtime.go:279-291`). JSON payload is `json.Marshal(struct{*system.CombinedData; Monitors map[string]monitor.Stats "json:\"Monitors\""; Proxmox []proxmox.GuestStats "json:\"pve,omitempty\""})` (`system_realtime.go:216-235`). Therefore fields:
  - embedded `CombinedData` JSON keys (`internal/entities/system/system.go` etc): `info` (`SystemInfo` with `h,cpu,...`), `stats` (`SystemStats`), `container` (array of container `Stats`), plus other combined fields as defined on struct (`CombinedData` in entities/system). Check consumers in UI `use-system-data.ts:235-250`: expects `data.stats`, `data.info`, `data.container` array, `data.pve?`.
  - `Monitors` map keyed by monitor id -> `monitor.Stats` JSON with `res_avg`, `res_min`, `res_max`, `loss` (and hidden counts not serialized) (`internal/entities/monitor/monitor.go:131-138`); UI uses `data.Monitors[id]` (`use-network-monitors.ts:298-307`).
  - `pve` array of `{i,n,c,m,b?,d?}` (`internal/entities/proxmox/proxmox.go:45-52`); UI builds pve chart points with key `name (vmid)` (`chart-data.ts:100-119`).
- Recipient auth: connects stored `apis.RealtimeClientAuthKey` on client; nil auth skipped; if `SHARE_ALL_SYSTEMS != "true"` only user ids from system's `users` relation receive; check fresh membership per broadcast from raw SQL `SELECT users FROM systems WHERE id={:id}` (`system_realtime.go:240-275`). So custom topic bypasses PB collection rules and must enforce access itself.

---

## 6. Migrations and initial data/collections (summary/checklist)

- Migrations run through PB migrator; tests use `tests.NewTestAppWithConfig` with `_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"` and `_ "github.com/henrygd/beszel/internal/migrations"` (`internal/tests/hub.go:1-16`, `internal/tests/hub.go:49-75`). Migration ordering is filename timestamp; snapshot `0_...` runs first, then 179xxxxxxx files in order; `initial-settings.go` is the only non-numeric name (Go init file order / PB migrator sorting; in practice initial settings creates temp superuser before first-user bootstrap; tests show after bootstrap migrations one superuser `_@b.b` exists at `api_test.go:1178-1188`).
- Initial migrated state: 17 base collections + PB system auth collections; `initial-settings.go` sets app name/hide controls/log level and creates temp superuser `_@b.b` with random password unless env `USER_EMAIL`+`USER_PASSWORD` (with `BESZEL_HUB_` prefix fallback via `GetEnv` in migrations, `initial-settings.go:65-72`); if both env provided also creates verified admin user in `users`. Then `1795826022_proxmox.go` adds 2 more collections -> 19 Beszel collections. Then startup `Hub.initialize` sets Batch settings, optional `Meta.AppURL`, password auth/OAuth create rule/OTP/MFA settings, and all collection rules. Then `config.SyncSystems` optionally seeds systems/fingerprints from `<DataDir>/config.yml`.
- Migration behavior required by compatibility: existing `beszel_data/data.db` must retain data; new migrations must be additive, track applied migration IDs in DB and not re-run destructive ops; startup rule updates are runtime mutations of collection metadata, not one-time migration only. PB migration CLI (`migrate up/down/...`) not used by Beszel except dev automigrate; runtime only runs pending migrations at app start. Tests rely on clearing `_migrations` row and rerunning `RunAppMigrations` (`rate_limit_test.go:100-113`).

---

## 7. Minimum PocketBase-compatible behavior for a Rust hub

### Must reproduce (ordered by blast radius)

1. **Collection REST API + query language**: `/api/collections/{name}/records` CRUD/list, response envelope and error JSON (`{status,message,data}` with `validation_not_unique`), filters (`=`, `!=`, `>`, `<`, `&&`, `||`, `~`, parentheses, `{:param}`, `=null`, relation path `system.users.id ?= ...`, `@request.auth.*`, `@request.body.*:changed`, `:length`, `?=`), `sort`, `fields` projection incl. `expand.system.name`, `expand`, pagination (`page`, `perPage`, `skipTotal`, `getList(0,...)`/`getFullList`), `requestKey` cancellation client side only.
2. **All 19 collections with schema/indexes/cascade deletes and effective rules** re-applied at startup from env (`SHARE_ALL_SYSTEMS`, `DISABLE_PASSWORD_AUTH`, `USER_CREATION`, `MFA_OTP`), including hidden fields writable then protected by hooks, deterministic IDs supplied by callers, PB date layout (`YYYY-MM-DD HH:MM:SS.mmmZ`) for autodate and `network_monitor_stats.created` unix ms exception.
3. **Auth**: `users` auth collection (`email` identity, bcrypt, verified=true authRule), password auth, auth-refresh, OTP/MFA (request/auth with otp/mfa), password reset request + emails, OAuth2/OIDC providers (auth-methods metadata, auth-with-oauth2 code exchange + realtime `@oauth2` popup flow optional/needed for UI popup), PB-compatible auth JWTs with `type`, `id`, `collectionId`, `exp`, `refreshable`, raw or `Bearer` Authorization, tokenKey rotation invalidation, `NewStaticAuthToken` non-refreshable semantics. Handle `AUTO_LOGIN`, `TRUSTED_AUTH_HEADER`+`TRUSTED_PROXY_IPS`, first-run bootstrap `/api/beszel/create-user` + `_@b.b` temp superuser lifecycle, superuser role bypass and `superuser upsert` CLI.
4. **Hooks semantics**: validate/create/update-request/after-create/after-update/after-delete success hooks in transaction/order, `Original()` snapshots, `e.Next()` blocking for realtime connect, hook side effects for systems/network monitors/alerts/user_settings/fingerprints/OAuth role, PB validation error structure.
5. **Realtime SSE**: `GET /api/realtime` `PB_CONNECT` with `id`, `POST /api/realtime {clientId,subscriptions}` authed, topics `<collection>/*` (filtered by list/view rules + auth + fields/expand query), `@oauth2`, custom `rt_metrics` validation/worker/broadcast with `{...CombinedData, Monitors, pve}`, 204 subscribe response, reconnect/cleanup, per-client auth update on token changes/logout. Trigger collection events on all record saves (including `SaveNoValidate`) but not raw SQL writes.
6. **Batch API** `POST /api/batch` multipart `@jsonPayload`, transactional, max 100 requests/1 MiB, works for create/update/delete (UI uses it heavily for monitors/tags/history).
7. **Custom `/api/beszel` routes** exactly as §2.4, auth/role middleware, user-alerts upsert/delete semantics, universal token flows, API keys + revoke, config/first-run/info/update/heartbeat, systemd/container/proxmox/package/smart/zfs endpoints, `/api/health`, `/mcp` optional, `/api/beszel/agent-connect` WebSocket handshake (token/X-Beszel headers, fingerprint handshake, universal token auto-registration), plus static UI serving with injected `BESZEL` info.
8. **Settings + cron + mailer/email hooks**: batch/rate limits/meta/mailer settings persisted, `*:auth` rate limit 10/60s returning 429, cron schedules (hourly deletion at `8 * * * *`, 10-min rollups `*/10 * * * *`) with PB cron persistence/restart behavior, PB auth email templates and Beszel alert email/Shoutrrr notifications, SMTP test/configuration via PB settings if dashboard unavailable.
9. **Migrations**: apply existing migration IDs on existing SQLite DB preserving data; fresh DB creates schema+initial superuser/settings; migration idempotency/order; keep `data.db` SQLite compatibility (ADR-004); config.yml sync/export behavior.
10. **PB type surface in Rust app**: App methods used by Go components (find/count/save/delete/transaction/raw dbx SQL), transaction isolation for batch/records, PB record JSON/date/JSONRaw handling, deterministic random IDs (15-char `[a-z0-9]`, 10-char ids, 9-char fingerprints etc), PB filter parser including `?=` relation checks and `@request` modifiers, `SaveNoValidate` triggers hooks/realtime, error statuses/messages.

### Clearly NOT used / can omit or replace

- File storage / `pb.files` / upload fields / S3 / backups API: no file fields or uploads in schema; UI never calls `pb.files`/backups. (UI links to PB dashboard backups page at `/_/#/settings/backups`, but ADR-002 excludes rebuilding dashboard; link can be removed/redirected in Rust UI? Note ADR says UI unchanged; links are only for original PB dashboard.)
- PB admin dashboard UI `/_/`: ADR-002 says do not rebuild; but notes UI links to `/ _/#/collections?collection=users|systems`, `/_/#/logs`, `/_/#/settings/backups`, `/_/#/settings/mail`, and `/_/images/oauth2/*.svg` provider icons; OAuth popup route `/api/oauth2-redirect` is used by SDK, and superuser CLI `superuser upsert` is documented in forgot-password help. Decide whether to keep static icon/redirect routes and CLI inherited.
- GraphQL/Yjs/experimental PB features, PB collections admin UI, PB backups/restore/file tokens, JS hooks, PB realtime WebSocket transport (Beszel UI uses SSE only; Go server custom `rt_metrics` uses server-side Websocket only for agents at `/api/beszel/agent-connect`, not PB realtime WebSocket), PB settings API calls from UI (UI never calls `pb.settings` directly; settings managed in PB dashboard or Go), PB logs API (UI only links dashboard), PB crons HTTP API.
- `impersonate` endpoint not called by Beszel UI, but referenced in tests only as existing PB capability for token type behavior; can be omitted if dashboard not supported, though API keys test uses `user.NewStaticAuthToken` directly in Go test code (`api_keys_test.go:145-150`), not HTTP impersonation.
- PB `_externalAuths` / unlink external auth not called by UI (OAuth2 linking not exposed); OAuth2 provider admin config not programmatic.

---

## Evidence index (high-value files)

- Hub bootstrap/routes: `internal/cmd/hub/hub.go:49-121`, `internal/hub/hub.go:45-229`, `internal/hub/api.go:41-639`, `internal/hub/api_keys.go:13-102`, `internal/hub/agent_connect.go:51-337`, `internal/hub/agent_server.go:18-85`, `internal/hub/config/config.go:52-321`, `internal/hub/server*.go`, `internal/hub/mcp/mcp.go:25-185`.
- Rules/collections: `internal/migrations/0_collections_snapshot_0_20_0.go`, `internal/migrations/179*.go`, `internal/hub/collections.go:16-195`, `internal/hub/collections_test.go`.
- Hooks/records: `internal/hub/systems/system_manager.go:103-287`, `internal/hub/systems/system.go:274-790`, `internal/hub/systems/system_smart.go`, `internal/hub/systems/system_zfs.go`, `internal/hub/systems/system_proxmox.go`, `internal/hub/network_monitors.go`, `internal/hub/systems/tags.go`, `internal/users/users.go`, `internal/alerts/*.go`, `internal/records/records*.go`, `internal/email/email.go`.
- Realtime: `internal/hub/systems/system_realtime.go:37-292`, `internal/hub/utils/utils.go:18-39`, `internal/site/src/components/routes/system/use-system-data.ts:218-270`, `internal/site/src/lib/use-network-monitors.ts:227-320`, `internal/site/node_modules/pocketbase/dist/pocketbase.es.js` (`RealtimeService`).
- UI SDK usage: `internal/site/src/lib/api.ts`, `lib/stores.ts`, `lib/systemsManager.ts`, `lib/alerts.ts`, `lib/use-network-monitors.ts`, `components/login/*`, `components/routes/**`, `components/**/tokens-fingerprints.tsx`, `quiet-hours.tsx`, `alerts-history-data-table.tsx`, `monitors/*`, `system/*`.
- Tests useful as executable spec: `internal/hub/api_test.go`, `api_keys_test.go`, `rate_limit_test.go`, `collections_test.go`, `agent_connect_test.go`, `hub/systems/system_realtime_test.go`, `alerts/alerts_api_test.go`, `users/oauth_test.go`, `records/records_*_test.go`, `internal/tests/hub.go`.
