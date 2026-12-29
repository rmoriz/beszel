# SSH, WebSocket, CBOR, MCP and update dependency research

Date: 2026-12-27. This file covers the hub–agent transport and wire formats for the Rust port.
Versions are the current crates.io releases on that date; all external links are to primary
sources (crate source/README/docs.rs, upstream Go source, RFCs, RustSec).

## 1. What Beszel actually puts on the wire

### 1.1 SSH: hub is the client, agent is the server

The hub dials the agent (TCP or Unix socket) and authenticates with its Ed25519 key from
`<data-dir>/id_ed25519`. The agent authenticates the hub against the public key(s) configured
through `KEY` / `KEY_FILE` / `-k`. There is no SSH server on the hub or SSH client on the agent.

- Hub client config: user `"u"`, `PublicKeys(signer)`, `HostKeyCallback: InsecureIgnoreHostKey()`,
  client version `SSH-2.0-beszel_<version>`; session timeout 4 s (`internal/hub/systems/system_manager.go:408-430`,
  `internal/hub/transport/ssh.go:44-68`).
- Agent server config: server version `SSH-2.0-beszel_<version>` (version is parsed from the peer's
  SSH ID), PTY rejected, public-key-only auth, `IdleTimeout: 70s` (`agent/server.go:75-123`).
- Exact algorithm lists are shared by both sides (`internal/common/common-ssh.go:3-10`):
  - kex: `mlkem768x25519-sha256`, then `curve25519-sha256` (old peers fall back to curve25519)
  - cipher: `chacha20-poly1305@openssh.com`
  - MAC: `hmac-sha2-256-etm@openssh.com`
- Wire session: the hub opens a session channel and sends a **shell** request (no PTY), then one
  CBOR `HubRequest` object on stdin, closes stdin, reads one CBOR response from stdout, then
  `session.Wait()` for the remote exit status (`internal/hub/transport/ssh.go:101-138`). The agent
  accepts the shell request, decodes the request on stdin, handles it, writes CBOR response and
  sends `exit-status` (normally 0; 1 on handler failure) (`agent/server.go:137-232`). There is no
  `exec` command string on this path even though gliderlabs accepts both `shell` and `exec`
  requests through the same handler (`gliderlabs/ssh@v0.3.8/session.go:239-275`).
- Protocol-version branching is done from the **SSH version string**, not a negotiation message:
  - Hub extracts agent version from the server SSH ID on connect and calls `OnConnect` before
    publishing the connection (`internal/hub/transport/ssh.go:226-258`).
  - Agent extracts hub version from the client SSH ID. Hubs older than
    `MinVersionAgentResponse` (0.13.0) do not send a request: agent writes one-shot stats and
    exits. Hubs older than `MinVersionCbor` (0.12.0) receive JSON; newer ones CBOR. A malformed
    request from a newer hub falls back to the one-shot stats payload (`agent/server.go:141-179,213-236`,
    `beszel.go:14-27`).
- Hub connection handling: a single long-lived SSH client is shared by concurrent requests, each
  in its own session/channel. Cancelling a request closes the **whole** SSH connection and the next
  request reconnects; handshake is bounded to 10 s, session opening to 4 s, and TCP keepalive is
  configured at 30 s (`internal/hub/transport/ssh.go:19-31,166-243`). Note that Go's
  `net.Dialer.KeepAlive` is TCP-level keepalive, not SSH `keepalive@openssh.com`; the agent's 70 s
  idle timer is reset by SSH traffic, not by TCP keepalive.

### 1.2 WebSocket: agent is the client, hub is the server

- Agent dials `<HUB_URL>/api/beszel/agent-connect` after converting `http(s)` to `ws(s)` and
  preserves any base path. Handshake headers are `X-Token`, `X-Beszel` (version), a User-Agent,
  plus validated `HUB_HEADERS` (reserved headers ignored). `CA_CERT_FILE` adds roots; proxy support
  is through `BESZEL_AGENT_ALL_PROXY` / `ALL_PROXY` (`agent/client.go:35-36,155-249`).
- Hub validates `X-Token` and `X-Beszel` before upgrading: missing/empty/malformed header -> 400,
  invalid token or version -> 401, upgrade failure -> 500 (`internal/hub/agent_connect.go:59-99,139-151`).
- **Only binary WebSocket messages carry CBOR**; each message is one complete CBOR object. Text is
  ignored. Hub checks opcode binary and ignores empty data (`internal/hub/ws/ws.go:78-91`,
  `agent/client.go:357-383`). There is no WebSocket subprotocol.
- Authentication is a CBOR request/response after the upgrade: hub signs the token bytes with its
  SSH key (`signer.Sign(nil, token)`), sends action `CheckFingerprint` with the signature blob;
  agent verifies it with one of its configured public keys and replies with its fingerprint
  (plus hostname/name/port when requested by a universal token). Only after this is the agent
  marked connected (`internal/hub/agent_connect.go:103-132`, `internal/hub/ws/handlers.go:48-78`,
  `agent/client.go:411-460`).
- Requests are multiplexed with a uint32 `Id`; responses carry the same `Id`. Requests without an
  ID (legacy agents) and responses without an ID fall back to oldest pending request. Hub default
  request timeout is 5 s unless the caller has a deadline; data polling uses 30 s
  (`internal/hub/ws/request_manager.go:45-179`, `internal/hub/systems/system.go:923-930`).
- Timeouts/pings:
  - Hub: socket read/write deadline 100 s; reset on open, incoming message, and ping send. On a
    failed data poll it sends a ping while the agent has been silent for less than 3 min; after
    that it stops pinging and lets the 100 s deadline close the dead connection
    (`internal/hub/ws/ws.go:20-30,74-130`, `internal/hub/systems/system.go:170-185,926-930`).
  - Agent: deadline 120 s; reset on open, any message, and ping; sends Pong to Ping. Also has a
    90 s watchdog (`closeIfStale`) that closes the raw socket if no inbound binary/text/ping has
    arrived for 120 s, to survive host suspend (`agent/client.go:35,335-408`, `agent/connection_manager.go:206-222`).
  - On close, hub waits 5 s before marking the system down, allowing reconnect.
- **Redirects are never followed** because handshake headers contain the token; the error message
  names the Location target, with a special hint for ws->wss upgrades (`agent/client.go:287-330`).
- Compression is off: gws default `PermessageDeflate.Enabled` is false on both sides; no
  `Sec-WebSocket-Extensions` negotiation. Default read payload limit is 16 MiB and handshake
  timeout 5 s (`github.com/lxzan/gws@v1.10.3/option.go:20-32,167-181`).

### 1.3 CBOR: integer-keyed maps, not string-keyed structs

`github.com/fxamacker/cbor/v2` v2.10.0 is used with `cbor:"N,keyasint"` on nearly every wire
struct. Top-level definitions are in `internal/common/common-ws.go:30-98` and the entity packages;
for example `common-ws.go`:

```go
type HubRequest[T any] struct {
    Action WebSocketAction `cbor:"0,keyasint"`
    Data   T               `cbor:"1,keyasint,omitempty,omitzero"`
    Id     *uint32         `cbor:"2,keyasint,omitempty"`
}
type AgentResponse struct {
    Id          *uint32                    `cbor:"0,keyasint,omitempty"`
    SystemData  *system.CombinedData       `cbor:"1,keyasint,omitempty,omitzero"` // legacy
    Fingerprint *FingerprintResponse       `cbor:"2,keyasint,omitempty,omitzero"` // legacy
    Error       string                     `cbor:"3,keyasint,omitempty,omitzero"`
    String      *string                    `cbor:"4,keyasint,omitempty,omitzero"` // legacy
    SmartData   map[string]smart.SmartData `cbor:"5,keyasint,omitzero"`           // legacy
    ServiceInfo systemd.ServiceDetails     `cbor:"6,keyasint,omitempty,omitzero"` // legacy
    Data          cbor.RawMessage `cbor:"7,keyasint,omitempty,omitzero"` // generic payload
    SmartComplete bool            `cbor:"8,keyasint,omitempty,omitzero"`
}
```

Other wire facts that affect the Rust data model:

- `AgentResponse.Data` (key 7) is **raw CBOR**, embedded as the payload item, not a byte string.
  `HubRequest.Data` likewise holds a raw CBOR request object. `cbor.RawMessage` must be preserved
  without decoding/re-encoding when passing through the hub or legacy wrapper.
- `FingerprintRequest.Signature` is `[]byte` -> CBOR **byte string**; on the wire it is the raw
  SSH signature blob (`Signature.Blob`, i.e. the 64-byte Ed25519 signature), not the SSH wire
  encoding of algorithm+signature.
- Any Go slice/map with nil encodes as CBOR `null` by default (`NilContainerAsNull` in
  fxamacker/cbor); empty non-nil slice/map encodes as empty array/map. A nil slice field without
  `omitempty` (for example `CombinedData.Containers` key 2) therefore needs `Option<Vec<_>>` or an
  explicit null encoding, not `Vec::new()`.
- Go `[]byte` (and named byte slices such as `system.Uint8Slice`, and `json.RawMessage`) encode as
  CBOR **byte strings**, because fxamacker encodes any slice whose element kind is `uint8` as a
  byte string (`fxamacker/cbor/encode.go:2345-2347`). Rust `Vec<u8>` under Serde would normally
  encode as an array of integers unless a bytes wrapper is used.
- `time.Duration` in `system.Details` (`SmartInterval`, `ZfsInterval`) is an integer count of
  nanoseconds on the wire (Go named int64), not a `{secs,nanos}` structure.
- `proxmox.Guest.Status` and `.Config` are `json.RawMessage`, i.e. CBOR byte strings containing
  JSON; they are not CBOR maps or JSON values in the CBOR layer.
- Top-level stats/info keys are dense integers (Stats keys 0..47, Info keys 0..31, Details 0..12,
  CombinedData 0..7; see `internal/entities/system/system.go:29-78,213-294`). Sub-entities use
  their own integer namespaces: container (`container.go:249-263`), systemd (`systemd.go:76-82`),
  smart (`smart.go:280-307`), monitors (`monitor.go:23-123`), package updates, proxmox.
- Encoding options are fxamacker defaults: struct map, integer keys where tagged, **no** sorting,
  no float shrinking (always float64), definite lengths, nil slice/map -> null, unknown map keys
  ignored on decode, missing fields left at zero value, duplicate-key detection quiet. `omitempty`
  in fxamacker defaults to "would encode as empty CBOR value" (false, 0, 0.0, nil, empty
  string/bytes/array/map), while `omitzero` is Go 1.24 `IsZero` (including all-zero arrays and
  structs) (`fxamacker/cbor` `encode.go:419-433`, README "Struct Tags"; `decode.go:80-100`).
- `HubRequest.Data` for nil request data is omitted; for an empty options struct the note above
  determines whether it is omitted, and the agent decodes a missing field as its zero value.
- `newAgentResponse` deliberately fills legacy typed fields for older hubs, e.g. `CombinedData`
  -> key 1, `FingerprintResponse` -> key 2, string -> key 4, SMART map -> key 5, systemd details
  -> key 6, unknown types -> key 7 raw CBOR (`agent/response.go:12-37`). New hub decoding checks
  `Data` first and falls back to legacy fields (`internal/hub/transport/transport.go:29-115`).

### 1.4 MCP

Hub exposes a read-only MCP server at `/mcp` only when `BESZEL_HUB_MCP=true`; it uses
`modelcontextprotocol/go-sdk v1.9.1` streamable HTTP with `Stateless: true` and
`DisableLocalhostProtection: true`. Stateless mode means no `Mcp-Session-Id`; GET and DELETE return
405 with `Allow: POST`; POST must be `application/json` and `Accept` must include both
`application/json` and `text/event-stream`. Responses default to SSE (`text/event-stream`) because
`JSONResponse` is not enabled. Every method is wrapped in API-key auth returning 401 with
`WWW-Authenticate: Bearer realm="beszel"` (plus RFC 6750 error fields when a key was supplied).
SSE keepalive defaults to 30 s and request body limit to 4 MiB (`internal/hub/mcp/mcp.go:1-96`,
`github.com/modelcontextprotocol/go-sdk@v1.9.1/mcp/streamable.go:147-205,279-281,414-460`).

The tools return structured output (`structuredContent` populated from the output struct while
also placing JSON text in content). Tool input/output Go structs use `json:"...,omitempty"` and
`omitzero`; the Rust port must reproduce the generated JSON Schema and result JSON, including
omission rules and option/pointer distinctions (`internal/hub/mcp/tools.go:1-300+`;
`go-sdk/mcp/server.go:410-500`).

### 1.5 Self-update and archives

`internal/ghupdate` fetches `https://api.github.com/repos/henrygd/beszel/releases/latest` (or
`https://gh.beszel.dev/...` with mirror), selects an asset by suffix (`.zip` on Windows; `.tar.gz`
elsewhere, plus `_glibc.tar.gz` for glibc Linux amd64 agents and armv5/armv7 suffixes for 32-bit
ARM), downloads it, verifies the release asset's `sha256:<hex>` digest, extracts only directories
and regular files, rejects path traversal/absolute paths, then replaces the running executable
(with `.old` rename and revert/copy fallback) (`internal/ghupdate/ghupdate.go:145-180,362-405`,
`extract.go:14-140`, `checksum.go:13-42`).

## 2. SSH crate comparison

| Crate | Current version | Client | Server | Auth / channels | Fit |
| --- | --- | --- | --- | --- | --- |
| **russh** | 0.67.1 | Yes, async Tokio | Yes, async Tokio | Public key, password, kbd-interactive, certs; channels and shell/exec requests are low-level async callbacks | **Recommended for both hub client and agent server** |
| ssh2 (libssh2) | 0.9.7 | Yes, blocking | **No** | libssh2 C library (OpenSSL, zlib); blocking API with timeouts/nonblocking mode | Cannot implement agent server; C/OpenSSL build and no async; not suitable |
| openssh | 0.11.6 | Yes, by spawning system `ssh` | No | Wraps OpenSSH CLI; relies on external binary and its config | Not embeddable/compatible as a transport, no server, no programmatic channel control |
| russh-keys | 0.50.0-beta.7 (stable 0.49.2, Jan 2025) | keys only | n/a | Now superseded by `russh::keys` module built on RustCrypto `ssh-key` | Do not add separately; use `russh::keys` re-export |
| russh-sftp / openssh-sftp-client | — | SFTP | SFTP | File transfer only | Not used by Beszel (no SFTP in this protocol) |

Sources: [russh 0.67.1](https://crates.io/crates/russh/0.67.1),
[russh README](https://github.com/warp-tech/russh/blob/main/README.md),
[russh client module](https://docs.rs/russh/0.67.1/russh/client/index.html),
[russh server module](https://docs.rs/russh/0.67.1/russh/server/index.html),
[ssh2 0.9.7](https://crates.io/crates/ssh2/0.9.7) / [README](https://github.com/rust-lang/ssh2-rs),
[openssh 0.11.6](https://crates.io/crates/openssh/0.11.6) / [README](https://github.com/openssh-rust/openssh),
[russh-keys](https://crates.io/crates/russh-keys).

### 2.1 Why russh fits the observed protocol

- It is a full SSH 2.0 client **and** server, async on Tokio, with direct access to channels
  (`Channel::wait`, `request_shell`, `exec`, `data`, `eof`, `exit_status` on client; handler
  callbacks + `server::Handle` on server). Source: `russh/src/channels/mod.rs` and
  `russh/src/server/mod.rs` in the v0.67.1 tree.
- Exact Beszel algorithms are supported in the default feature set: `mlkem768x25519-sha256`
  (feature `kex-mlkem`, default on), `curve25519-sha256`, `chacha20-poly1305@openssh.com`,
  `hmac-sha2-256-etm@openssh.com`, Ed25519/ECDSA/RSA keys. The default `Preferred` order starts
  with ML-KEM, then curve25519, and chacha20 is first cipher
  ([README "Supported algorithms"](https://github.com/warp-tech/russh/blob/main/README.md),
  [Cargo.toml](https://github.com/warp-tech/russh/blob/v0.67.1/russh/Cargo.toml)).
  For strict parity set `Preferred` explicitly using `russh::kex::MLKEM768X25519_SHA256`,
  `russh::kex::CURVE25519`, `russh::cipher::CHACHA20_POLY1305`,
  `russh::mac::HMAC_SHA256_ETM`. The MAC entry is still negotiated even though ChaCha20-Poly1305
  is AEAD, so do not omit it.
- Public-key auth is a first-class callback: server `auth_publickey_offered` (pre-check, no
  signature), `auth_publickey` (after ownership verified), and client
  `authenticate_publickey` with `PrivateKeyWithHashAlg`. The defaults reject everything, so
  returning `Auth::Accept` / checking the key list is mandatory. Source:
  [russh server Handler](https://docs.rs/russh/0.67.1/russh/server/trait.Handler.html),
  [russh client Handle](https://docs.rs/russh/0.67.1/russh/client/struct.Handle.html).
- Key formats: `russh::keys::ssh_key::PrivateKey` supports OpenSSH private keys and PKCS#8
  (including RFC 8410 Ed25519 `BEGIN PRIVATE KEY`), encrypted OpenSSH/PKCS#8 keys, PPK, and
  authorized_keys/public-key parsing. It re-exports RustCrypto `ssh-key` 0.7; `russh-keys` is no
  longer a dependency. `PrivateKey::random(&mut rng, Algorithm::Ed25519)` +
  `to_openssh(LineEnding::LF)` writes the same OpenSSH PEM format that Go's
  `ssh.MarshalPrivateKey` writes. Source:
  [russh keys](https://docs.rs/russh/0.67.1/russh/keys/index.html),
  [russh format module](https://github.com/warp-tech/russh/blob/v0.67.1/russh/src/keys/format/mod.rs).
- Unix domain sockets work via `connect_stream` with a `tokio::net::UnixStream` on the hub and
  `server::run_stream` over accepted Unix streams on the agent; TCP uses `client::connect` /
  `Server::run_on_socket` (`russh/src/client/mod.rs:1252-1340`, `russh/src/server/mod.rs:1010-1200`).
- Keepalives/timeouts are explicit config fields on both client and server:
  `inactivity_timeout`, `keepalive_interval`, `keepalive_max`. Note that
  `client::connect`/`connect_stream` returns after key exchange, **before** authentication;
  authentication is the separate `authenticate_publickey` call. To preserve Go's 10 s
  handshake deadline (which in Go covers connect + KEX + auth inside `NewClientConn`), wrap
  the dial + `connect_stream` + `authenticate_publickey` flow in one `tokio::time::timeout`
  (or apply a shared deadline to each step). Source:
  [russh client Config](https://docs.rs/russh/0.67.1/russh/client/struct.Config.html),
  [russh server Config](https://docs.rs/russh/0.67.1/russh/server/struct.Config.html).

### 2.2 Required russh implementation shape

Hub (client):

1. Set `client::Config::client_id` to `SshId::Standard("SSH-2.0-beszel_<version>")`, set the exact
   preferred algorithms above, and leave `keepalive_interval` unset (Go uses only TCP keepalive;
   SSH keepalives would defeat the agent's 70 s idle timeout).
2. Implement `client::Handler::check_server_key` returning `Ok(true)` (the Go hub deliberately
   uses `InsecureIgnoreHostKey`) and override `check_server_key_rekey` to also return `Ok(true)`
   if exact Go behavior under rekey is wanted; russh's default rekey check rejects a changed key.
3. Capture the remote SSH ID (`session.remote_sshid()`) in a callback that receives `&mut Session`
   (e.g. `kex_done` or `auth_banner`) into shared state, parse the `_` suffix as semver, and invoke
   the `OnConnect`-equivalent before publishing the connection. `Handle` itself does not expose
   the remote ID; `Session::remote_sshid()` exists in both client and server session types
   (`russh/src/client/session.rs:625-626`, `russh/src/server/session.rs:1532-1533`).
4. Connect a TCP stream (`socket2` with `TcpKeepalive::with_time(30s)` and connect timeout 4 s) or
   Unix stream, wrap `connect_stream` **and** `authenticate_publickey` in one 10 s deadline, and
   authenticate as user `"u"` with `authenticate_publickey` (use `best_supported_rsa_hash` only
   for RSA keys; for Ed25519 it is unnecessary). Reject/close a duplicate connection race as Go
   does.
5. Per request: `channel_open_session()` (4 s timeout), `request_shell(true)`, write
   CBOR-encoded `HubRequest` via writer/`data`, call `eof()`, collect `ChannelMsg::Data` chunks
   until `ExitStatus`/`Close`/`Eof`, check exit status (non-zero is an error like
   `ssh.Session.Wait`), then decode the response. Use `ChannelMsg::ExitSignal` handling too.
6. To cancel a request or a stalled handshake, close the **connection** (Go closes the captured
   client so all blocked reads/writes release) and clear it so the next request reconnects. In
   russh, keep the connection's driving task/abort handle yourself and abort/drop it (dropping a
   `Handle` while channel senders still exist is not guaranteed to stop promptly); this is
   important for the existing cancellation tests in `internal/hub/transport/ssh_test.go:130-210`.
7. Do not impose the 4 s session timeout on the whole response; Go only applies it to
   `NewSession`/`session_open` (`internal/hub/transport/ssh.go:245-258`). Caller contexts may have
   their own deadlines.

Agent (server):

1. Build `server::Config` with `server_id` `SSH-2.0-beszel_<version>`, keys generated at startup
   (gliderlabs auto-generates an ephemeral RSA-2048 host key; an ephemeral Ed25519 key is
   accepted by all Go hubs because host keys are ignored), `inactivity_timeout = 70s`,
   `keepalive_interval = None`, and `methods` restricted to `MethodKind::PublicKey`.
2. Implement `auth_publickey` (compare `PublicKey` against parsed `KEY`/`KEY_FILE` keys, accept
   any username as gliderlabs does) and optionally `auth_publickey_offered` for an early reject.
   Capture `session.remote_sshid()` in `auth_succeeded` into the per-connection handler and parse
   the hub version there.
3. `channel_open_session` must call `reply.accept().await`; `pty_request` should call
   `channel_failure` (PTY disabled); accept `shell_request` and `exec_request` (ignore the exec
   payload) and send `channel_success`. Do the work asynchronously: russh's handler is serialized
   per connection, unlike gliderlabs which runs a goroutine per session. Buffer stdin per channel
   in the handler, and on `channel_eof` spawn the collection/response task using
   `session.handle()` (`data`, `eof`, `exit_status_request`, `close`; the server handle method is
   `exit_status_request`, not `exit_status`). This preserves concurrent sessions on the one SSH
   connection and avoids stalling other channels.
4. Branch on parsed hub version before waiting for input: `< 0.13.0` writes one-shot stats
   immediately (and exits 0); otherwise wait for EOF/one CBOR `HubRequest`, handle it, write
   `AgentResponse` (including `Error` if needed), then send exit status 0/1 and close. On a
   decode failure for a claimed >=0.13.0 hub, fall back to the one-shot stats body as Go does;
   encode JSON when hub < 0.12.0, CBOR otherwise.
5. Respect raw CBOR framing: read exactly one CBOR item from the stdin stream (or whole buffer up
   to EOF, then decode first item); responses are one CBOR item written to stdout channel data.
   Handle split SSH data packets by buffering until EOF/complete item.

### 2.3 SSH semantic traps (crate-specific)

- **Default server auth rejects everything.** russh server `auth_publickey` defaults to reject;
  default `methods` is broader than Beszel. Configure publickey only.
- **Default client host-key check rejects everything.** Must override `check_server_key` to
  return true; otherwise every connection fails with UnknownKey/connection error.
- **Version extraction depends on custom SSH IDs and peer-ID visibility.** Must set both client
  and server `SshId` strings; capturing `remote_sshid` needs a callback (`kex_done`,
  `auth_banner`, `auth_succeeded`), not just the connect return value.
- **Remote ID parsing:** Go `extractAgentVersion` / `extractHubVersion` cut on `_` and parse a
  semver; parse failures become zero version, which makes the agent treat the hub as legacy. Do
  not fail the connection just because the version does not parse.
- **`shell` vs `exec`:** the hub's existing wire behavior is a PTY-less shell request; using
  `exec("")` against an old Go agent would go through gliderlabs's `exec` path which happens to
  share the handler in v0.3.8, but other peers/tests expect `shell`. Use `request_shell`, and
  accept both shell/exec on the Rust server.
- **No `session.Wait` equivalent by waiting for EOF alone.** Read the exit status/signal
  explicitly; Go treats non-zero exit status as an error and closes/clears the transport on
  connection errors.
- **Channel close is not connection close.** The Go transport closes the whole connection on
  context cancellation or connection errors (`closeOnCancellation`, `CloseClient`). Dropping a
  channel in russh may leave the SSH task alive; abort/drop the connection task or otherwise
  close all I/O so the caller unblocks, matching the cancellation contract.
- **Handler serialization.** Do not await collection inside a russh server callback; use a
  spawned task and `server::Handle`. Otherwise one slow session blocks all sessions on that TCP
  connection.
- **Idle timeout direction.** Go's gliderlabs `IdleTimeout` sets a socket deadline that is
  refreshed by both reads and writes; russh's server `inactivity_timeout` is refreshed by
  received data (not only sent output) and also fires if no data arrives for 70 s. For Beszel's
  short request/response sessions this is equivalent, but a server streaming a huge response for
  >70 s could differ; add an application watchdog if needed. Do not set `keepalive_interval` on
  the server; gliderlabs never sends SSH keepalives and enabling them would change idle timing.
- **Signing options for the challenge:** russh's internal `sign_with_hash_alg` returns SSH
  wire-encoded signature bytes (`algorithm || string(raw)`), while Beszel's CBOR field is the raw
  `Signature.Blob`. For Ed25519 use `ssh_key::Signature::as_bytes()` / `Signature::new(...)`;
  do not send the encoded wire signature. For RSA, match Go's `pubKey.Type()`-based signing
  algorithm (Go's challenge signer uses `ssh-rsa` SHA-1 when reconstructing `Format` from
  `Type()`), whereas SSH transport auth may use `rsa-sha2-*`; treat these separately.
- **Key list parsing:** `russh::keys::load_public_key` reads only the first non-comment line;
  agent `KEY` supports multiple authorized_keys lines (blank lines and `#` comments skipped;
  options/comments allowed). Use `ssh_key::authorized_keys::AuthorizedKeys` or parse each
  trimmed non-comment line and compare the public key data.
- **Private key write compatibility:** generate `OPENSSH PRIVATE KEY` PEM, mode 0600, no
  passphrase; Go hubs/agents read it. `ssh-key` 0.7 `to_openssh` is the right writer.
- **Crypto backend / cross-compilation:** russh requires exactly one of `aws-lc-rs` (default) or
  `ring`; both compile native crypto/assembly, and default features pull extra algorithms and
  `aws-lc-sys`. The port's Linux/macOS/Windows/BSD/armv5-7 matrix must be tested. Minimal
  `default-features = false, features = ["ring", "kex-mlkem"]` (or without ML-KEM if curve25519
  fallback is acceptable) reduces native surface but still needs a C/asm toolchain for ring;
  choose after cross-build tests. This is not pure-Rust CGO-free in the Go sense.
- **Host key type:** gliderlabs generates RSA-2048 per server start; russh needs at least one
  `server::Config::keys` entry. An ephemeral Ed25519 key is simpler and accepted by Go hubs, but
  if exact host-key bytes/algorithms are recorded in tests, use RSA-2048 with `key-rsa` enabled.
- **Auth rejection timing:** russh defaults `auth_rejection_time` to 1 s (and has constant-time
  rejection); gliderlabs rejects immediately. Not on the successful path, but handshake-failure
  timing tests should account for it.
- **No PTY:** reject pty requests, and do not use PTY mode; session stdout is raw CBOR and must
  not get `\r\n` translation.
- **Unix sockets:** hub detects leading `/` host as Unix network and uses the path directly; agent
  removes an existing socket file before binding and cleans up. russh needs `connect_stream` /
  `run_stream`, not the TCP-only convenience APIs.

## 3. WebSocket / HTTP client and server

### 3.1 Comparison

| Option | Current | Client + server | Frames / messages | Ping/pong | Compression | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| **tokio-tungstenite** | 0.30.0 | Both | RFC 6455; reassembles fragmented messages; `Message::Binary/Text/Ping/Pong/Close` | Automatic Pong queue on Ping; explicit `Message::Pong` also supported | **No permessage-deflate** | **Recommended** for agent client and as axum's server engine |
| axum `ws` | 0.8.9 | Server only (client via tokio-tungstenite) | Wraps tokio-tungstenite 0.30 and exposes Stream/Sink `Message`; `WebSocketUpgrade` | Same as tokio-tungstenite | No permessage-deflate | **Recommended for hub HTTP server**; `ws` feature uses tokio-tungstenite 0.30.0 |
| fastwebsockets | 0.10.0 | Both (hyper/Axum integration features) | Raw frames by default; need `FragmentCollector` for messages | auto-pong/auto-close options | No permessage-deflate | Fast, lower-level, more integration code; not needed |
| tungstenite (sync) | 0.30.0 | Both (blocking) | Same protocol core | Automatic responses | No | Underlying crate, not used directly |
| gws (Go) | 1.10.3 | Both | Event callbacks; binary/text/ping/pong; max payload 16 MiB | builtin auto-pong | optional, off in Beszel | Original implementation |

Sources: [tokio-tungstenite 0.30.0](https://crates.io/crates/tokio-tungstenite/0.30.0),
[README](https://github.com/snapview/tokio-tungstenite),
[tungstenite 0.30.0](https://github.com/snapview/tungstenite-rs/blob/master/Cargo.toml)
(readme explicitly says no permessage-deflate),
[axum 0.8.9 Cargo.toml](https://github.com/tokio-rs/axum/blob/main/axum/Cargo.toml)
(`ws` feature depends on `tokio-tungstenite = "0.30.0"`),
[axum ws source](https://github.com/tokio-rs/axum/blob/main/axum/src/extract/ws.rs),
[fastwebsockets 0.10.0](https://crates.io/crates/fastwebsockets/0.10.0) /
[README](https://github.com/denoland/fastwebsockets) (raw frames, FragmentCollector, no
permessage-deflate), [gws v1.10.3 option.go](https://github.com/lxzan/gws/blob/v1.10.3/option.go).

### 3.2 Recommended wiring

- **Hub:** axum 0.8.9 on hyper 1.13.1; enable `axum` feature `ws`. Use `WebSocketUpgrade` on
  `GET /api/beszel/agent-connect`, validate headers before upgrading, reject with the same status
  and body shape as Go, then `on_upgrade` to get the socket. Mount the MCP `StreamableHttpService`
  as a Tower service on `/mcp`. Axum's ws module is tokio-tungstenite underneath, so both sides
  share one implementation and version.
- **Agent:** tokio-tungstenite 0.30.0 directly (not `reqwest`; reqwest 0.13 has no WebSocket
  upgrade API). Build the handshake request with `tungstenite::ClientRequestBuilder` or an
  `http::Request` carrying `X-Token`, `X-Beszel`, User-Agent and `HUB_HEADERS`; use
  `connect_async_tls_with_config` with a rustls `Connector::Rustls` whose root store is system
  roots plus PEM roots from `CA_CERT_FILE`. `connect_async_tls_with_config` does not follow
  redirects (the blocking `tungstenite::connect_with_config` has a redirect parameter; async
  connect performs a single handshake). Match Go's helpful redirect error by inspecting
  `Error::Http(response)` status/Location.
- **Proxy:** tokio-tungstenite has no HTTP/SOCKS proxy support in its connect helper. The Go
  agent supports `BESZEL_AGENT_ALL_PROXY`/`ALL_PROXY` via `x/net/proxy` (`agent/client.go:226-280`).
  For parity, dial through a proxy (HTTP CONNECT or SOCKS) yourself and pass the resulting stream
  to `tokio_tungstenite::client_async_tls_with_config` with `Connector::Rustls`; alternatively
  use a proxy-capable connector if added later. Do not silently drop this behavior.
- **TLS root handling:** rustls with `rustls-native-certs`/platform verifier plus parsing
  `CA_CERT_FILE`; return the same error semantics if the file has no valid certificates. Go
  appends custom CAs to the system pool (`agent/client.go:150-176`). `reqwest` (used outside WS)
  defaults to rustls in 0.13 and has `system-proxy` enabled by default, useful for update/HTTP
  fetches (`reqwest/Cargo.toml`).
- **Frame/message limits:** gws defaults to a 16 MiB read payload and 16 MiB write payload.
  tungstenite defaults to 64 MiB message / 16 MiB frame. Set both `max_message_size` and
  `max_frame_size` to 16 MiB on client and server (axum `WebSocketUpgrade::max_message_size` /
  `max_frame_size`; tokio-tungstenite `WebSocketConfig`) so the Rust hub does not accept payloads
  an old gws peer would reject, and to bound memory. Source:
  [tungstenite WebSocketConfig](https://docs.rs/tungstenite/0.30.0/tungstenite/protocol/struct.WebSocketConfig.html),
  [axum ws methods](https://docs.rs/axum/0.8.9/axum/extract/ws/struct.WebSocketUpgrade.html).
- **Binary-only CBOR:** handle only `Message::Binary`; ignore `Text` (and Pong for request
  routing); close with normal close code 1000 on app shutdown. Ignore zero-length binary, as the
  Go hub does. A single WS message maps to one CBOR object; tokio-tungstenite reassembles
  fragments automatically.
- **Ping/pong:** tungstenite automatically queues a Pong when it reads Ping, and `write`/`flush`
  sends it; explicitly sending `Message::Pong` replaces the queued automatic Pong rather than
  duplicating it. On the hub, send `Message::Ping(Bytes::new())` from the poll-failure path and
  update the same application deadline as Go. On the agent, update the "last inbound" timestamp
  when reading a Ping (and binary/text), matching gws `OnPing`/`OnMessage`; do not rely on OS
  socket deadlines alone.
- **Deadlines:** tungstenite/axum have no socket deadline API on the upgraded stream. Implement
  the Go deadlines with a per-connection timer/watchdog around the read/send loop:
  - hub: expire at 100 s since last activity (activity is open, any incoming message, or ping
    send); only ping when failed-data-poll and the last non-empty binary message from the
    agent is < 3 min old;
  - agent: expire at 120 s without inbound binary/text/ping; plus the 90 s `closeIfStale`
    watchdog behavior (reset on open/binary/text/ping, not on Pong).
  Use `tokio::select!`/`timeout` and drop/close the split sink/stream to unblock; keep a mutex or
  actor around the sink because both pings and responses write concurrently.
- **Redirects:** `connect_async_tls_with_config` does one handshake; do not follow 3xx. The
  `HUB_HEADERS` parser must validate names/values like `httpguts` and keep rejecting reserved
  `X-Token`/`X-Beszel`; avoid logging header values. For `HUB_URL` normalization, preserve path
  joining semantics (`path.Join` collapses trailing slash and appends route).
- **User-Agent and headers:** Go rotates between two fixed Chrome UA strings based on
  `UnixNano()%2` (`agent/client.go:552-565`). Reproduce this choice if servers/test fixtures
  depend on it; at minimum do not let reqwest/tungstenite add an unexpected default. `HUB_HEADERS`
  is comma/newline separated `Name: value`, parsed and validated before the handshake.

### 3.3 Why not fastwebsockets or raw hyper ws

`fastwebsockets` is a solid high-performance implementation (Autobahn, fuzzing), but it returns
raw frames by default and requires `FragmentCollector` for message semantics, has no
permessage-deflate, and needs explicit ping/pong handling; it saves little here because message
rate is low (poll every tens of seconds). Axum's ws integration and tokio-tungstenite share the
same crate version `0.30.0`, reducing protocol drift between hub and agent. Use fastwebsockets
only if benchmarks show WebSocket parsing as a bottleneck, which the Go implementation's workload
does not suggest.

## 4. CBOR codec choice

### 4.1 Candidates

| Crate | Current | Model | Integer map keys | Raw message / bytes | Status |
| --- | --- | --- | --- | --- | --- |
| **minicbor** (`minicbor` + derive) | 2.3.1 (2026-10-18) | Native Rust traits, optional Serde bridge | **Yes**, `#[cbor(map)]` + `#[n(0)]` fields encode integer-keyed maps directly | `minicbor::bytes::ByteVec/ByteSlice` for bstr; raw CBOR via `Encoder::writer_mut`/`Decoder::position/skip` | **Recommended** |
| ciborium | 0.2.2 (2024-01-24) | Serde data model | No built-in derive for int keys; needs manual `Serialize`/`Deserialize` or a custom macro; `serde(rename = "0")` produces text key `"0"`, not integer 0 | `serde_bytes` for bstr; no raw-CBOR passthrough without low-level value handling | Viable fallback, but more custom code and older release |
| serde_cbor | 0.11.2 (2021) | Serde | Not suitable | — | **Do not use**; unmaintained, RUSTSEC-2021-0127 |
| fxamacker/cbor/v2 (Go reference) | 2.10.0 | Go reflection | Yes (`keyasint`) | `RawMessage` embedded raw; `[]byte` -> bstr | Original |

Sources: [minicbor 2.3.1](https://crates.io/crates/minicbor/2.3.1),
[minicbor derive docs/source](https://github.com/twittner/minicbor/blob/master/minicbor-derive/src/lib.rs),
[minicbor bytes module](https://docs.rs/minicbor/2.3.1/minicbor/bytes/index.html),
[ciborium 0.2.2](https://crates.io/crates/ciborium/0.2.2),
[serde_cbor 0.11.2](https://crates.io/crates/serde_cbor/0.11.2),
[RUSTSEC-2021-0127](https://rustsec.org/advisories/RUSTSEC-2021-0127.html),
[fxamacker/cbor](https://github.com/fxamacker/cbor).

### 4.2 How to model the wire with minicbor

Use `minicbor = { version = "2.3.1", features = ["std", "derive"] }` (MSRV comfortably within
current toolchains; `std` enables allocation needed for `Decoder::skip` on arbitrary nested data).

- Every struct that is a CBOR map gets `#[cbor(map)]`; every field gets an explicit numeric
  `#[n(k)]`. Do not rely on default array encoding (minicbor's default is array; Go is map).
  This makes key numbers explicit and reviewable, matching `keyasint`. Keep keys permanent and
  add new fields with the next unused number; never renumber.
- Map decoding in minicbor skips unknown keys (`Decoder::skip`); this matches Go ignoring fields
  it does not know (`minicbor-derive/src/decode.rs`, map branch). Enable `std`/`alloc` so
  skipping nested indefinite containers works; Go emits definite containers, but accepting them
  is harmless.
- **Missing fields:** Go leaves omitted fields at zero. minicbor derive requires non-`Option`
  fields unless marked `#[cbor(default)]`; mark every field that can be absent with
  `#[cbor(default)]`, or use `Option<T>` (minicbor defaults absent `Option` to `None`). This is
  essential for backward compatibility with old agents/hubs.
- **`omitempty` / `omitzero`:** For `Option<T>`, `None` is omitted by minicbor automatically.
  For value fields, use `#[cbor(skip_if = "path")]` with a predicate matching Go:
  `omitempty` (CBOR-empty) treats `false`, 0, 0.0, empty string/bytes/array/map, and nil as
  empty; `omitzero` uses `IsZero` (including all-zero arrays/structs). A single `skip_if` that
  tests `is_zero()` is right for `omitzero`; for `omitempty` arrays/structs be careful — Go's
  default `omitempty` is CBOR-value emptiness, and `omitzero` appears on many fields alongside it.
  Note `#[cbor(skip_if)]` also gives the field a default when missing.
- **`nil` slices/maps versus empty:** Go encodes nil slices/maps as CBOR `null` unless omitted.
  Model nilable fields as `Option<Vec<T>>` / `Option<HashMap<...>>` (or a custom `Nullable<T>`)
  and decide whether `None` should encode `null` or be skipped according to the tag. Do not use
  `Vec::default()` for a Go nil slice with no `omitempty`: that would encode `[]` instead of
  `null`. For fields with `omitzero` (e.g., `SmartData` map key 5), nil is omitted but an empty
  non-nil map is encoded as an empty map; `Option<HashMap>` lets you distinguish `None` from
  `Some(empty)`.
- **Byte strings:** Use `minicbor::bytes::ByteVec` for Go `[]byte`, `json.RawMessage`, and
  `Uint8Slice` fields (`Signature`, proxmox status/config, etc.) and `#[cbor(n(k), with =
  "minicbor::bytes")]` for borrowed slices. A plain `Vec<u8>` in minicbor encodes as a CBOR
  array of integers, which would violate the wire format and break Go's decode of `[]byte`.
- **Raw CBOR:** Implement `struct RawCbor(pub Vec<u8>)` with custom `Encode` writing the stored
  bytes directly (`Encoder::writer_mut()`) and custom `Decode` capturing the exact item bytes by
  recording `Decoder::position()`, calling `skip()`, and slicing `Decoder::input()` between the
  positions. Use it for `AgentResponse.Data` (key 7) and `HubRequest.Data` (key 1) when the
  generic payload is forwarded or decoded later. Do not use minicbor's `Value` for pass-through:
  re-encoding may change integer/float widths or map order (usually semantically equal, but raw
  pass-through is required by the hub's legacy fallback logic and keeps exact byte compatibility).
- **Durations:** Map Go `time.Duration` fields (`Details.SmartInterval` key 10,
  `Details.ZfsInterval` key 11) to `i64` nanoseconds with a helper/newtype, not `std::time::Duration`
  under Serde (which would become a struct/map).
- **Enums and flags:** `WebSocketAction` is `uint8`; keep `u8` (or a newtype) and report
  `"unknown action: N"` for unknown values instead of failing to deserialize. Similarly keep
  integer flags/types open where old/new peers may add values.
- **Floats/ints:** Go emits unsigned/negative integers minimally and float64 always; minicbor's
  integer `u64`/`i64` encoding is minimal and `f64` writes float64. Decode integer fields from
  either unsigned or signed encodings (minicbor's `u64`/`i64` decoders generally accept the
  appropriate range) and preserve arrays like `[2]uint64`, `[3]float64`, `[4]uint64`, `[6]float64`
  as fixed Rust arrays (CBOR arrays, not maps).
- **Map keys:** Only fields with `cbor:"N,keyasint"` use integer keys; fields in `map[string]...`
  (e.g. temperatures, WiFi, containers, monitors) use text-string keys. Do not globally force
  map keys to integers; the Rust types must encode `HashMap<String, T>` as text-keyed maps.

### 4.3 What not to do with Serde/ciborium

Serde's derived struct serializer always asks the format for a struct and emits text field names;
`#[serde(rename = "0")]` renames to the string `"0"`, not integer key 0. A Serde-based codec can
only reproduce Beszel's protocol by writing manual map serializers/deserializers (or a macro)
for every wire struct, plus `serde_bytes` wrappers, plus skip predicates; that duplicates what
minicbor-derive's `#[cbor(map)]`/`#[n(k)]` already provides. `ciborium` is maintained enough for
generic CBOR but its last release is 0.2.2 (Jan 2024), and it still requires this manual layer.
Use `minicbor`; if the team wants a Serde-first code, isolate a `RawCbor` and all integer-key
types behind one hand-written codec module and test against Go-generated bytes.

## 5. MCP: rmcp

Current official Rust SDK: **`rmcp` 3.17.0** (published 2026-12-22), repository
`modelcontextprotocol/rust-sdk` (official SDK organization), MSRV 1.88. It implements the
2026-07-28 MCP specification while remaining compatible with 2025-11-25 and earlier, and includes
a Tower-based `StreamableHttpService` server transport ([crates.io](https://crates.io/crates/rmcp/3.17.0),
[README](https://github.com/modelcontextprotocol/rust-sdk),
[rmcp Cargo features](https://github.com/modelcontextprotocol/rust-sdk/blob/main/crates/rmcp/Cargo.toml)).

Recommended configuration for parity with the Go hub:

- Enable `transport-streamable-http-server` (brings in `server`, HTTP body/Tower/SSE pieces) and
  `macros`; `server`/`schemars` are included. Disable default features to avoid `chrono` because
  chrono has an unmaintained advisory ([RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html);
  rmcp's own README recommends
  `default-features = false` with `base64`, `macros`, `server`, and needed transport features;
  `chrono` is only for optional timestamp builders, and jiff is already used internally).
- `StreamableHttpServerConfig::default()
  .with_legacy_session_mode(false)` gives stateless behavior for **all** protocol versions:
  no session ID, POST-only, GET/DELETE 405 with `Allow: POST`; 2026-07-28 clients are stateless
  automatically. This maps to Go's `Stateless: true`.
- Leave `json_response` false to keep Go's default SSE (`text/event-stream`) responses; set
  `with_sse_keep_alive(Some(Duration::from_secs(30)))` to match Go's
  `DefaultStreamKeepAlive` (rmcp's default is 15 s).
- Call `.disable_allowed_hosts()` (or configure `allowed_hosts` for the deployment) because Go
  uses `DisableLocalhostProtection: true`; rmcp otherwise rejects non-loopback Host headers
  behind a reverse proxy. Origin validation is already disabled unless
  `enforce_origin_validation()` is called. Auth remains your own axum middleware: validate the
  Bearer API key before the rmcp service for GET/POST/DELETE and return the same 401 +
  `WWW-Authenticate: Bearer realm="beszel"` response Go's `requireAuth` produces; rmcp itself
  does not do Beszel API-key auth.
- Mount `StreamableHttpService::new(factory, LocalSessionManager::default().into(), config)` on
  `/mcp` with `Router::route_service("/mcp", service)` (or use `NeverSessionManager` if you want
  to make sessionlessness explicit; the README uses `LocalSessionManager` with
  `legacy_session_mode(false)` and notes the factory runs per stateless request). Source:
  [rmcp README "Stateless Streamable HTTP"](https://github.com/modelcontextprotocol/rust-sdk#stateless-streamable-http),
  [tower.rs](https://github.com/modelcontextprotocol/rust-sdk/blob/main/crates/rmcp/src/transport/streamable_http_server/tower.rs).
- Tool definitions: rmcp's `#[tool]` macros use `schemars` 1.x JSON Schema 2020-12 (same schema
  dialect as Go's SDK). For existing clients, reproduce tool names/descriptions, input field
  names/types/omission and output schema exactly; return structured output (rmcp `Json<T>` /
  `CallToolResult`) so both `content` JSON text and `structuredContent` match Go's
  `AddTool` behavior. Go's SDK populates `StructuredContent` from the output struct and puts JSON
  in content; see `go-sdk/mcp/server.go:410-500` and `internal/hub/mcp/tools.go`.
- rmcp's Bearer/OAuth auth feature is not for Beszel API keys; use the hub's existing API-key
  middleware instead.

## 6. HTTP client/server and update archive crates

### 6.1 HTTP

- **Hub server:** axum 0.8.9 (feature `ws`, plus whatever HTTP/JSON/static/SSE features other
  units need) on hyper 1.13.1. Advisor/API routes, embedded static UI, MCP, and the agent
  WebSocket all fit one Router. Axum's `ws` is tokio-tungstenite 0.30.0, matching the agent.
  `axum` 0.8.9 is current on crates.io (2026-04-14); hyper 1.13.1 (2026-12-07).
- **Outbound HTTP client (updates, alerts/webhooks, etc.):** reqwest 0.13.5
  ([crates.io](https://crates.io/crates/reqwest/0.13.5)). In 0.13 the default feature set is
  `default-tls` -> **rustls**, `system-proxy`, `http2`, `charset`; enable `json` explicitly for
  GitHub release JSON. This avoids OpenSSL and preserves proxy behavior for non-WS HTTP. For
  GitHub API requests, set a User-Agent (Go's `http.Client` sends `Go-http-client/1.1`; GitHub
  requires a User-Agent, and reqwest does not send one by default) and follow Go's redirect/error
  handling. The hub's update code uses `http.DefaultClient` behavior (10 redirects, status body
  handling); reqwest follows redirects by default and exposes status/body explicitly.
- **Agent WebSocket:** tokio-tungstenite, not reqwest (no WS upgrade support in reqwest 0.13).
  TLS uses rustls; custom roots from `CA_CERT_FILE` require constructing a rustls
  `ClientConfig` and passing `Connector::Rustls`; `rustls-native-certs` or the platform verifier
  supplies system roots. reqwest is still fine for any plain HTTP requests in the agent if
  needed, but the handshake must be tungstenite to keep headers/redirect semantics.
- Make sure all async crates use one Tokio 1.55-compatible runtime; `rmcp` 3.17 and axum 0.8.9
  both target Tokio 1.x and hyper 1.x. Use `tower`/`tower-http` only for what the HTTP stack
  actually needs.

### 6.2 Update downloads and archive extraction

- HTTP: reqwest 0.13.5 (above), stream/download to a temp file with context cancellation; verify
  content length/status as Go does (Go checks non-2xx explicitly because `http.Client` doesn't
  error). Keep the `gh.beszel.dev` mirror substitution for `github.com` asset URLs
  (`internal/ghupdate/ghupdate.go:285-306`).
- Digest: `sha2` 0.11.3 (`Sha256`), parse only `sha256:<64 hex>` and compare; reject unsupported
  algorithms/invalid lengths with the same error semantics (`internal/ghupdate/checksum.go`).
- `.tar.gz`: `flate2` 1.1.11 (`GzDecoder`) + `tar` 0.4.47. Iterate entries, use
  `Entry::unpack_in(dest)` (which rejects entries escaping the destination) and handle only
  regular files/directories; skip symlinks/other types. `tar` 0.4.47 is current (2026-12-14).
  Go's extractor rejects traversal and only writes dirs/regular files.
- `.zip`: `zip` 9.10.1 (2026-12-22), with `default-features = false` and only the deflate
  feature(s) needed (default features pull bzip2, zstd, lzma, ppmd, xz, AES crypto, time and
  more). Use `ZipFile::enclosed_name()` for every entry and extract only directories/regular
  files. `zip` 9 requires Rust 1.89; verify workspace MSRV.
- Replacement: preserve Go's temp-dir lifecycle, executable lookup (`beszel`/`beszel-agent` plus
  `.exe` fallback on Windows), `.old` rename, copy fallback for EXDEV, executable permissions,
  and cleanup. Archive-only extraction and replacement are unit-testable with fixtures; add
  malicious-path tests mirroring `internal/ghupdate/ghupdate_test.go:80-125`.
- Mirror/API JSON: `serde_json` (already used by reqwest/rmcp) with the release struct fields
  `tag_name`/`assets`/`name`/`browser_download_url`/`digest`, matching `internal/ghupdate/release.go`.

## Recommendations table

| Area | Choose | Version (2026-12-27) | Why |
| --- | --- | --- | --- |
| SSH client (hub) + server (agent) | **russh** | 0.67.1 | Only mature pure-Rust async crate that does both; exact algorithms incl. ML-KEM/curve25519/chacha; public-key auth, channels, Unix streams; safety `deny` lints. Use `russh::keys` (not `russh-keys`) and default `aws-lc-rs` or `ring` after cross-build testing. |
| SSH key parsing/format | `russh::keys` / `ssh-key` | 0.7.x (via russh) | OpenSSH + PKCS#8 private keys, authorized_keys, signatures; re-export avoids duplicate version. |
| Reject SSH alternatives | ssh2, openssh, russh-keys | — | ssh2 is client-only blocking C/libssh2; openssh shells out to external `ssh`; russh-keys is superseded. |
| Hub HTTP + WebSocket server | **axum** + `axum::extract::ws` (tokio-tungstenite underneath) | axum 0.8.9 / tungstenite 0.30.0 | One Router for API/UI/MCP/WS; ws is tokio-tungstenite 0.30.0. |
| Agent WebSocket client | **tokio-tungstenite** (rustls) | 0.30.0 | Full message reassembly, ping/pong, binary frames, no redirect following, custom headers/TLS; compression off matches Go. |
| HTTP client | **reqwest** | 0.13.5 | Default rustls + system-proxy; JSON; used for update/GitHub and other outbound HTTP, not WS. |
| CBOR | **minicbor** + derive | 2.3.1 | Native integer-key maps (`#[cbor(map)]` + `#[n(k)]`), `skip_if`/`default`, bytes wrapper, raw-buffer control; active. |
| Reject CBOR alternatives | serde_cbor (unmaintained); plain ciborium derive | — | serde_cbor RUSTSEC-2021-0127; Serde/ciborium needs manual integer-key/raw/bstr codecs (0.2.2, 2024). |
| MCP server | **rmcp** (`transport-streamable-http-server`) | 3.17.0 | Official SDK, supports 2026-07-28 and earlier, stateless streamable HTTP, Tower/axum integration, schemars 2020-12. Disable default `chrono`; configure `legacy_session_mode(false)`, 30 s SSE keepalive, `disable_allowed_hosts`, own auth middleware. |
| Update archive | **zip** + **tar** + **flate2** + **sha2** | zip 9.10.1, tar 0.4.47, flate2 1.1.11, sha2 0.11.3 | Safe path checks (`enclosed_name`, `unpack_in`), gzip/zip support, SHA-256 digest verification; trim zip default features. |
| Low-level helpers | tokio 1.55, socket2 0.6, rustls 0.23, rustls-native-certs 0.8 | current | Tokio runtime; TCP keepalive 30 s; rustls for WS/HTTP and custom CA roots. |

## Semantic traps

1. **Integer keys are not string keys.** `keyasint` produces CBOR map keys `0`, `1`, ...; Serde
   renames produce text `"0"`. Use minicbor `#[cbor(map)]` + `#[n]`, and test encoded bytes
   against Go captures.
2. **CBOR `RawMessage` is embedded raw CBOR, while Go `[]byte` is a CBOR byte string.** Preserve
   `AgentResponse.Data` (key 7) as raw item bytes for pass-through; encode `Signature`,
   `json.RawMessage` (Proxmox), and `Uint8Slice` as bstr (minicbor `ByteVec`/`bytes`), never as
   integer arrays.
3. **Nil versus empty containers.** Go nil slice/map encodes `null`; empty encodes `[]`/`{}`;
   `omitempty` drops empty values, `omitzero` drops zero values (different for non-nil empty
   containers and structs). Use `Option<Vec>`/`Option<HashMap>` where absence/null matters, and
   custom `skip_if` predicates matching `omitempty` vs `omitzero`. Missing fields in old payloads
   must default to zero/None (`#[cbor(default)]` / `Option`), not fail decoding.
4. **Unknown fields are ignored by Go.** Ensure the Rust decoder skips unknown numeric keys
   (minicbor derive does when `std`/`alloc` is enabled) and keeps `u8` action/flags open so new
   values produce the same "unknown action: N" behavior instead of a decode failure.
5. **Duration and named-scalar encoding.** `time.Duration` is integer nanoseconds; fixed arrays
   are CBOR arrays; `json.RawMessage` is bstr; do not let Serde derive transform these.
6. **SSH version strings are the feature negotiation.** Set exact
   `SSH-2.0-beszel_<version>` client/server IDs, capture `remote_sshid()` before using the
   connection, parse the `_` suffix as semver, and keep the legacy (<0.13 requestless, <0.12
   JSON) branches and malformed-request fallback. Go's parse failures become zero version, not a
   connection error.
7. **SSH peers differ in algorithm lists by version.** Keep both ML-KEM and curve25519,
   ChaCha20-Poly1305 and hmac-sha2-256-etm in the advertised lists; old agents/hubs only know
   curve25519, and Go still negotiates a MAC name with ChaCha. Do not enable SSH
   `keepalive_interval` (the Go agent's behavior is TCP keepalive on the client and a 70 s
   server idle timeout, not SSH keepalives).
8. **russh defaults reject auth and host keys.** Implement `auth_publickey` (and offered), set
   server methods to publickey, generate a host key, and make the hub's `check_server_key`
   (and rekey check) accept all keys as Go's `InsecureIgnoreHostKey` does. Restrict server auth
   to public key; reject PTY requests; keep no auth banner.
9. **PTY-less shell, not exec.** Hub must issue `request_shell(true)` (no PTY), write CBOR,
   `eof()`, read all data and explicit exit status/signal, and treat non-zero exit as error.
   Agent must accept `shell` (and `exec` for gliderlabs parity), handle arbitrary packet splits
   and EOF, send exit status 0/1, and never translate bytes as terminal text.
10. **Channel cancellation means connection cancellation.** The Go hub closes the whole SSH
    client on request cancellation/timeout/handshake failure so blocked I/O releases and the
    next request reconnects. In russh, dropping a channel is not enough; abort/close the
    connection task, clear the shared handle, serialize reconnect to prevent duplicate
    connections, and do not let the 4 s session-open timeout bound a long response.
11. **russh server callbacks are serialized per connection.** Spawn per-session work and write
    through `server::Handle`; a blocking collection inside a callback will block other sessions
    on the same connection. (The server handle method is `exit_status_request`.)
12. **Challenge signatures use raw SSH signature blobs.** `FingerprintRequest.Signature` is the
    raw 64-byte Ed25519 signature (`Signature.Blob`), not SSH wire `Signature` encoding with
    algorithm and length. Rust hub signing must use the same hash/algorithm Go's `pubKey.Type()`
    would choose (Ed25519 keys are simple; RSA differs between challenge SHA-1 `ssh-rsa` and
    transport `rsa-sha2-*`). Verify via `ssh_key::Signature::new(algorithm, blob)`.
13. **WebSocket timers are application-level.** Matching Go requires 100 s hub deadline (reset
    on open/incoming message/ping send), 3 min silence cutoff for pings, 5 s delayed down
    transition, 120 s agent inbound deadline, 90 s stale watchdog (which ignores Pong), and
    hub 5 s default / 30 s data request timeouts. Tungstenite/axum provide no deadlines; use an
    explicit watchdog and `tokio::select!`.
14. **WS auth, headers, redirects and proxy.** Only binary CBOR frames count; text/empty binary
    are ignored. Validate `X-Token`/`X-Beszel` with the 400/401/500 distinctions before upgrade;
    do not follow 3xx (token leakage); preserve `HUB_HEADERS` validation and reserved-header
    rejection; support `CA_CERT_FILE` roots and `BESZEL_AGENT_ALL_PROXY`/`ALL_PROXY` (not built
    into tokio-tungstenite; dial via proxy yourself). Set 16 MiB message/frame limits to match
    gws; leave permessage-deflate off.
15. **RMCP stateless behavior differs from defaults.** Default rmcp has stateful legacy
    sessions, loopback Host enforcement, 15 s SSE keepalive, and default `chrono` feature.
    Configure `with_legacy_session_mode(false)`, `with_sse_keep_alive(Some(30s))`,
    `disable_allowed_hosts()`, leave `json_response` false (SSE default), disable chrono
    (RUSTSEC-2026-0543), and preserve Beszel's own API-key auth/401 challenge. Match tool
    schemas and `structuredContent` + content JSON, not just tool names.
16. **Update downloads need Go-compatible HTTP/archive semantics.** Reqwest sends no User-Agent
    by default (GitHub API requires one); use Go's `Go-http-client/1.1` or another stable UA.
    Verify `sha256:<hex>` before extraction; reject traversal paths and skip non-regular files;
    mirror `github.com` -> `gh.beszel.dev`; preserve `.old`/copy-fallback executable replacement
    and Windows `.zip` / glibc `.tar.gz` suffix selection. Trim `zip` default features and verify
    its Rust 1.89 MSRV.
17. **Native crypto backend / platform matrix.** russh's default `aws-lc-rs` (or optional
    `ring`) compiles native crypto/assembly and must be built/tested for every released target
    (Linux/macOS/Windows/FreeBSD/OpenBSD, amd64/arm64/armv5-7); it is not a pure-Rust CGO-free
    build like the Go agent. Decide `aws-lc-rs` vs `ring`/minimal features with cross-build
    results; do not assume the default feature set works on every target.
