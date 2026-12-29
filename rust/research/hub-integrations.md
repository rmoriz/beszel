# Hub integrations and domain dependencies — Rust crate research

Research date: 2026-12-27. Versions below are the current stable versions returned by
crates.io on that date. Sources are primary: Beszel/PocketBase/Go source in this repo or
module cache, crates.io, docs.rs, and upstream crate repositories.

Scope: crate choices for the Go hub/agent dependencies that are not PocketBase storage
or OS metrics: notifications (`shoutrrr`), email (`mailyak`/PocketBase mailer), OAuth2/OIDC
(`golang.org/x/oauth2`, PocketBase auth), `blang/semver`, OCI reference/digest parsing
(`distribution/reference`, `opencontainers/go-digest`), MCP (`modelcontextprotocol/go-sdk`),
self-update (`internal/ghupdate`), compression/encoding (`klauspost/compress`,
`segmentio/encoding`), and crypto (`golang.org/x/crypto`, Ed25519, SHA-256).

---

## 1. Notifications (Shoutrrr URLs)

### What Beszel actually does

- Alerts send each configured webhook by calling `shoutrrr.Send(url, message)`; email
  alerts use PocketBase's mail client separately. See
  [internal/alerts/alerts.go](https://github.com/henrygd/beszel/blob/main/internal/alerts/alerts.go)
  (`SendAlert`, `sendShoutrrrAlert`).
- Beszel treats Shoutrrr URLs as an opaque user-configured URL. It only patches the URL
  query string before sending: it adds `title` for a hard-coded set of schemes, prefixes
  the title for Mattermost, adds `$titlekey` for `generic` templates, adds service-specific
  link parameters (`ntfy` Actions, `lark` link, `bark` url), and otherwise appends the link
  to the message. See
  [internal/alerts/alerts.go](https://github.com/henrygd/beszel/blob/main/internal/alerts/alerts.go)
  (`supportsTitle`, `sendShoutrrrAlert`).
- Non-admin users may only use notification services that support Beszel's HTTP/dialer
  injection, and all outbound connections for non-admin webhooks are checked at connect
  time to reject loopback, private, link-local, multicast, unspecified, and CGNAT
  destinations. Proxies are deliberately not used because they can resolve the target
  themselves. See
  [internal/alerts/notification_client.go](https://github.com/henrygd/beszel/blob/main/internal/alerts/notification_client.go).
- The Go library is `github.com/nicholas-fedor/shoutrrr` (v0.26.0 in `go.mod`), whose
  service tree includes Chat (Discord, Fluxer, Google Chat/Lark, Matrix, Mattermost,
  Rocket.Chat, Signal, Slack, Teams, Telegram, WeCom, XMPP, Zulip), Email/SMTP, Incident
  (Healthchecks, OpsGenie, PagerDuty, Watchgoose), Push (Bark, Gotify, Home Assistant,
  IFTTT, Join, MQTT, Ntfy, Pushbullet, Pushover, Signalgrid), SMS/Twilio, Generic webhook,
  Logger, and Notifiarr. See
  <https://github.com/nicholas-fedor/shoutrrr/tree/main/pkg/services> and the service
  overview at <https://shoutrrr.nickfedor.com/latest/services/overview/>.

### Candidate Rust crates

| Crate | Version | What it actually covers | Fit / traps |
| --- | --- | --- | --- |
| `shoutrrr` (`shoutrrr-rs`) | 0.4.1 | Rust port of `nicholas-fedor/shoutrrr`, but currently only Slack, Discord, and a generic webhook; feature flags are `slack`, `discord`, `generic`, `generic-template`, `reqwest`, `fanout`, `worker`. | Not a drop-in: most Beszel/Shoutrrr services (ntfy, Telegram, SMTP, Matrix, Gotify, Teams, etc.) are unimplemented. The README explicitly says “So far it implements Slack, Discord, and a generic webhook target; the rest of the shoutrrr services follow the same pattern.” Also documents redirect following that can resend a POST as GET and can cross hosts. Sources: <https://crates.io/crates/shoutrrr>, <https://github.com/connyay/shoutrrr-rs>. |
| `mercurio` | 0.2.6 | Apprise-compatible Rust library/CLI/server, 150+ services behind per-service features, blocking and Tokio transports. | Uses **Apprise URL syntax**, not Shoutrrr syntax. Mercurio's docs say its URL schemes, behaviour, defaults and documentation follow Apprise. Examples: Apprise uses `tgram://bot_token/chat_id`, `mailto://...`, `json://...`; Shoutrrr uses `telegram://...`, `smtp://...`, `generic://...`. Not drop-in for stored Beszel webhook URLs. Sources: <https://crates.io/crates/mercurio>, <https://github.com/AlphaJack/mercurio>, <https://github.com/AlphaJack/mercurio/blob/main/docs/book/src/urls.md>. |
| `tocsin` | 0.4.0 | Rust library that parses **Apprise** URLs and builds HTTP plans for 26 services (Telegram, Discord, ntfy, Gotify, Slack, Mattermost, Rocket.Chat, Pushover, Pushbullet, Prowl, IFTTT, Zulip, PagerDuty, Google Chat, Bark, Signal, Home Assistant, Feishu, Lark, WeCom, ServerChan, DingTalk, Teams workflows, JSON/XML/form webhooks). | Also Apprise schemes (e.g. `tgram://`), not Shoutrrr. README says Shoutrrr's URL syntax differs from Apprise's: “the Discord and Telegram URLs are not the same.” Only 26 services and some have only local-server tests. Sources: <https://crates.io/crates/tocsin>, <https://github.com/zbl1998-sdjn/tocsin>. |
| `reqwest` + `lettre` (own provider registry) | reqwest 0.13.5, lettre 0.11.26 | Implement the Shoutrrr URL parser and the providers Beszel needs: HTTP providers via `reqwest`, SMTP via `lettre` (plus protocol-specific clients where needed, e.g. XMPP/MQTT/Matrix login/Mattermost). | The only option that can preserve existing user webhook URLs and the public-destination SSRF guard exactly. Cost: porting each provider's URL format, auth flow, payload and error text. Sources: <https://crates.io/crates/reqwest>, <https://crates.io/crates/lettre>. |

### Recommendation

Implement a small Rust notification registry rather than adopting a crate as a drop-in.
Use `reqwest` 0.13.5 for HTTP providers and `lettre` 0.11.26 for `smtp://`/`smtps://`
Shoutrrr URLs. Port the Shoutrrr services that Beszel users actually configure first
(register/parse Shoutrrr scheme names exactly, then providers), and return a clear
“unsupported notification service” error for the rest. Do not pass stored Shoutrrr URLs to
`mercurio` or `tocsin` without a tested Shoutrrr→Apprise translation layer; their URL syntax
and option names are not the same. `shoutrrr-rs` is useful as reference for a Rust URL
parser/transport design but covers only three services today.

### Semantic traps

- **Two URL dialects:** Apprise ≠ Shoutrrr. Scheme names (`tgram` vs `telegram`,
  `mailto` vs `smtp`, `json` vs `generic`) and path/token layouts differ.
- **URL rewriting happens in Beszel, not Shoutrrr:** `title`, `titlekey`, `link`, `url`,
  and `Actions` are injected into the query string before parsing, and unsupported schemes
  fall back to appending title/link to the message. Reproduce that exact logic.
- **Authorization boundary:** non-admin webhooks are restricted to services implementing
  HTTP client + dialer injection, and every resolved IP is checked at dial time; proxies
  are bypassed so they cannot evade the check. This is not normal `reqwest` default
  behaviour. Use a custom connector/resolver/dial filter and disable proxy use for this
  path; also decide redirect policy deliberately (`reqwest` follows redirects by default,
  up to 10 hops: <https://docs.rs/reqwest/0.13.5/reqwest/>).
- **Secrets in logs/errors:** Shoutrrr URLs contain tokens; redact the URL (and query) from
  logs and error strings.

---

## 2. Email (PocketBase mailer / mailyak)

### What Beszel / PocketBase does

- Beszel renders alert HTML itself in [internal/email/email.go](https://github.com/henrygd/beszel/blob/main/internal/email/email.go)
  and sends it with PocketBase's `NewMailClient().Send(&message)` from
  [internal/alerts/alerts.go](https://github.com/henrygd/beszel/blob/main/internal/alerts/alerts.go).
  `Message` has `From`, `To`, `Bcc`, `Cc`, `Subject`, `HTML`, `Text`, `Headers`,
  `Attachments`, `InlineAttachments` (PocketBase `tools/mailer/mailer.go` in the module
  cache for v0.43.1).
- The alert email sets `Text = message + "\n\n" + link` and optionally `HTML` from
  `email.RenderAlert`. HTML rendering splits messages into paragraphs and fenced code
  blocks (` ``` `) and injects `Title`, `Message` blocks, `Link`, `LinkText`, and
  `SettingsLink` into [layout.html](https://github.com/henrygd/beszel/blob/main/internal/email/layout.html)
  and [alert.html](https://github.com/henrygd/beszel/blob/main/internal/email/alert.html).
  Go's `html/template` escapes values contextually.
- PocketBase's SMTP client supports `AuthMethod` `PLAIN` (default) or `LOGIN`; `LocalName`
  for EHLO; `TLS=true` uses explicit TLS (SMTPS), and `TLS=false` uses STARTTLS
  opportunistically when the server advertises it, otherwise plaintext. See
  `tools/mailer/smtp.go` and `tools/smtp` usage in the PocketBase v0.43.1 module, and
  <https://github.com/domodwyer/mailyak/blob/master/sender.go> (`STARTTLS` upgrade if
  advertised) and [mailyak.go](https://github.com/domodwyer/mailyak/blob/master/mailyak.go).
  PocketBase also supports a `sendmail` transport (`tools/mailer/sendmail.go`).
- PocketBase auth emails (verification, password reset, email change, OTP, login alert)
  are restyled by hooks in `internal/email/email.go` (`BindAuthEmails`): the rendered
  PocketBase HTML `<body>` is extracted and re-embedded in the Beszel layout. Admin-
  customized PocketBase email templates are **Go `html/template`** templates.

### Candidate crate: `lettre`

- Version 0.11.26, MIT, MSRV 1.85. Source: <https://crates.io/crates/lettre>,
  <https://docs.rs/lettre/0.11.26/lettre/>.
- Provides message builder, SMTP transport, connection pool, async Tokio support, TLS
  backends, SASL auth PLAIN / LOGIN / XOAUTH2, STARTTLS, and attachments. Source:
  <https://docs.rs/lettre/0.11.26/lettre/transport/smtp/index.html> and feature list
  <https://docs.rs/crate/lettre/0.11.26/features>.
- TLS modes are explicit: `Tls::None`, `Tls::Opportunistic(TlsParameters)`,
  `Tls::Required(TlsParameters)`, `Tls::Wrapper(TlsParameters)`; `relay` is SMTPS,
  `starttls_relay` is STARTTLS; `builder_dangerous` starts with no TLS.
  Source: <https://docs.rs/lettre/0.11.26/lettre/transport/smtp/struct.SmtpTransport.html>
  and <https://docs.rs/lettre/0.11.26/lettre/transport/smtp/client/enum.Tls.html>.
- Feature flags: default = `smtp-transport`, `pool`, `native-tls`, `hostname`, `builder`.
  For a pure-Rust build enable `rustls` + `aws-lc-rs` (or `rustls-platform-verifier` for
  system roots) and `tokio1-rustls` for async. Feature names include `tokio1`,
  `tokio1-rustls`, `rustls`, `aws-lc-rs`, `webpki-roots`, `rustls-platform-verifier`,
  `pool`, `hostname`; see <https://docs.rs/crate/lettre/0.11.26/features>.
  The v0.11.26 changelog deprecates the `ring` feature and recommends `aws-lc-rs` or a
  custom provider; it also fixes SMTP command/header injection and a misspelled `tls` URL
  parameter giving a transport without TLS. Source:
  <https://github.com/lettre/lettre/blob/master/CHANGELOG.md>.
- SMTP AUTH mechanisms in lettre are PLAIN, LOGIN, XOAUTH2; Go's custom LOGIN refuses to
  send credentials without TLS on non-localhost. Beszel/PocketBase's `AuthMethod=LOGIN`
  has that same guard in `tools/mailer/smtp.go`; check against lettre's mechanism
  behaviour if this security property matters.

### Recommendation

Use `lettre = { version = "0.11.26", default-features = false, features = ["builder",
"hostname", "pool", "smtp-transport", "tokio1", "tokio1-rustls", "rustls", "aws-lc-rs",
"rustls-platform-verifier"] }` (drop `tokio1*` if a blocking client is used, and use
`webpki-roots` if system roots are not wanted). Map PocketBase settings as:

- `TLS=true` → SMTPS (`SmtpTransport::relay(host)` or builder with `Tls::Wrapper`, explicit
  port from settings).
- `TLS=false` → `Tls::Opportunistic` (STARTTLS if advertised, else plaintext), which matches
  mailyak's `New()`/STARTTLS-if-supported behaviour.
- `AuthMethod`: `PLAIN`/`LOGIN` → lettre PLAIN/LOGIN credentials; omit credentials when
  both username and password are empty (PocketBase does this).

For templates, port the static alert template with exact whitespace and Go-compatible HTML
escaping (or hand-render; `html-escape` 0.3.1 can escape values), rather than relying on a
different template engine's whitespace rules. For the admin-customized PocketBase auth
templates, remember they are Go `html/template`; `gtmpl` 0.7.1 exists
(<https://crates.io/crates/gtmpl>) but verify feature/escaping compatibility before
depending on it, or implement the needed template subset. `minijinja` 3.1.0 is an option
only for templates rewritten to Jinja syntax; it is not a Go template engine
(<https://crates.io/crates/minijinja>).

### Semantic traps

- **TLS false is opportunistic, not “required”.** Do not map it to `starttls_relay`
  (required STARTTLS) without checking; use `Tls::Opportunistic` to preserve delivery to
  servers that do not advertise STARTTLS.
- **Message headers:** PocketBase/mailyak generates a random `Message-ID` when missing and
  sets `Date`; it includes both HTML and auto-generated plain-text parts if `Text` is
  empty. If replay compares rendered MIME exactly, match the header/part generation or
  normalize it; build both text and HTML alternatives explicitly when `Text` is empty.
- **Auth emission:** Go's LOGIN refuses plaintext credentials on non-localhost; ensure the
  Rust provider doesn't downgrade that.
- **SMTP settings semantics:** `Port` is supplied separately from `TLS`; don't let lettre
  auto-pick 465/587 against the configured port. `LocalName` maps to `hello_name`.
- **Auth emails:** `BindAuthEmails` intercepts PocketBase's rendered HTML and preserves the
  admin-customized `<body>` content; a Rust hub must keep the same hook/interception point
  and fallback to the original if `<body>` is missing.

---

## 3. OAuth2 / OpenID Connect

### What Beszel / PocketBase does

- Beszel itself only installs a PocketBase hook on `OnRecordAuthWithOAuth2Request("users")`
  to force the role of newly created OAuth users from `OAUTH_DEFAULT_USER_ROLE` (`user` or
  `readonly`, never `admin`), strip `+role`/`role+`/`role-` role modifiers, and preserve
  existing users' roles. See [internal/users/users.go](https://github.com/henrygd/beszel/blob/main/internal/users/users.go)
  and tests in [internal/users/oauth_test.go](https://github.com/henrygd/beszel/blob/main/internal/users/oauth_test.go).
- The actual OAuth2/OIDC implementation is PocketBase's `tools/auth` provider registry,
  built on `golang.org/x/oauth2`. It includes provider-specific OAuth2 providers plus a
  configurable `oidc` provider (and aliases `oidc2`/`oidc3`). See Beszel `go.mod`
  (`golang.org/x/oauth2`, PocketBase) and PocketBase `tools/auth` in the module cache.
- PocketBase's OIDC provider validates `id_token` claims (`exp`, `iat`, `aud` = client ID,
  leeway default 5 minutes configurable by `PB_ID_TOKEN_LEEWAY`), optionally validates
  `iss` against `Extra["issuers"]`, and **only validates the token signature if
  `Extra["jwksURL"]` is set** (using its JWK validator). If no userInfo URL is configured,
  user data comes from the unverified/optionally-verified `id_token` claims. See
  PocketBase `tools/auth/oidc.go` in the module cache.
- PocketBase's OIDC `FetchAuthUser` treats `email_verified` as `any` and converts it with
  `cast.ToBool`, only populating `Email` when truthy. `preferred_username`, `name`,
  `picture`, and `sub` map to username/name/avatar/id. See PocketBase `tools/auth/oidc.go`.

### Candidate crates

| Crate | Version | Capabilities | Notes / traps |
| --- | --- | --- | --- |
| `oauth2` | 5.0.0 | OAuth 2.0 authorization code + PKCE, client credentials, device flow, refresh, introspection/revocation, async/synchronous clients; default features `reqwest`, `rustls-tls`; MSRV 1.65 for 5.0.y. | Use for provider-specific OAuth2 and token exchange. Source: <https://crates.io/crates/oauth2>, <https://docs.rs/oauth2/5.0.0/oauth2/>, <https://github.com/ramosbugs/oauth2-rs>. |
| `openidconnect` | 4.1.0 | OIDC Core, Discovery, JWK set, ID token verification, UserInfo, RP-initiated logout, dynamic registration, introspection, device flow; supports RSA, HMAC, ECDSA (P-256/384), Ed25519; unsupported: JWE, aggregated/distributed claims, `azp` verification, P-521 ECDSA, WebFinger. Depends on `oauth2 ^5.0.0`; MSRV 1.88. | Best fit for OIDC discovery/ID token validation. Sources: <https://crates.io/crates/openidconnect>, <https://docs.rs/openidconnect/4.1.0/openidconnect/>, <https://github.com/ramosbugs/openidconnect-rs>. |

### Recommendation

Use `oauth2` 5.0.0 + `openidconnect` 4.1.0. Share one `reqwest` client across the hub's
OAuth/OIDC flows. Use `oauth2` for provider-specific OAuth2 (with PKCE where PocketBase/PKCE
config enables it) and `openidconnect` for OIDC discovery (`ProviderMetadata`), JWKS
fetching, ID token validation, and UserInfo. Port PocketBase's role hook on top of the
callback success path.

### Semantic traps

- **Signature verification is conditional in PocketBase.** Only verify ID token
  signatures when `jwksURL` is configured; `openidconnect` verifies signatures by default
  and requires JWKS/issuer. If you need PocketBase compatibility, expose
  `IdTokenVerifier::insecure_disable_signature_check()` for the no-JWKS path, but do not
  accidentally skip verification when `jwksURL` is set. Source:
  <https://docs.rs/openidconnect/4.1.0/openidconnect/struct.IdTokenVerifier.html>.
- **Claim validation knobs:** PocketBase uses `aud = clientId`, `exp`/`iat` validation,
  optional issuer list, and default 5-minute leeway (`PB_ID_TOKEN_LEEWAY`). Configure
  openidconnect's audience/issuer checks and leeway accordingly; note openidconnect's
  `IdTokenVerifier` has separate issuer/audience toggles and leeway setters.
- **`email_verified` type:** PocketBase accepts any JSON value via `cast.ToBool`; some
  providers emit `"true"` as a string. Enable openidconnect's `accept-string-booleans`
  feature (see feature list at <https://crates.io/crates/openidconnect>) or normalize
  claims before deserialization.
- **Email trust:** PocketBase only sets `Email` if `email_verified` is truthy; preserve
  that or accounts can be created with unverified emails.
- **PKCE/state:** PocketBase providers declare PKCE support and flow state; `oauth2`'
  `PkceCodeChallenge::new_random_sha256()` and CSRF `state` validation must both be used.
  Do not rely on discovery if PocketBase config supplies explicit endpoints.
- **Role escalation:** ignore client-supplied `createData.role` and role modifiers on new
  OAuth users; preserve existing user roles on later logins (covered by
  `internal/users/oauth_test.go`).

---

## 4. Semantic version parsing/comparison (`blang/semver`)

### What Beszel does

- `github.com/blang/semver` v3.5.1+incompatible is used for version checks:
  `beszel.go` minimum-version constants; hub/agent version negotiation (`LT`, `GTE`, `GT`,
  `LTE`, `Parse`); Docker engine version `Major > 24`; update checks in
  [internal/hub/api.go](https://github.com/henrygd/beszel/blob/main/internal/hub/api.go)
  and [internal/ghupdate/ghupdate.go](https://github.com/henrygd/beszel/blob/main/internal/ghupdate/ghupdate.go).
- Beszel calls `semver.Parse` (strict, three numeric parts, no `v` prefix; callers strip a
  leading `v` where needed) and `Version` comparison methods; it does not use blang's
  range parser. Source: blang `semver.go` at
  <https://github.com/blang/semver/blob/master/semver.go> and grep of Beszel imports.
- `blang.Version.Compare` compares major/minor/patch and prerelease only; **build metadata
  is ignored** (`//No Precendence`). Source:
  <https://github.com/blang/semver/blob/master/semver.go> (`Version.Compare`).
- `blang.Parse` requires exactly `major.minor.patch` (via `SplitN(s, ".", 3)` and rejects
  missing parts), rejects leading zeroes, rejects non-numeric core fields, and requires
  numeric prerelease identifiers to have no leading zeroes. `ParseTolerant` separately
  trims whitespace, strips `v`, and fills missing minor/patch. Source: same file.

### Candidate crate: `semver`

- Version 1.0.28, parser and evaluator for Cargo's flavor of Semantic Versioning. Source:
  <https://crates.io/crates/semver>, <https://github.com/dtolnay/semver>.
- `Version::parse` requires `major.minor.patch`, rejects leading zeroes, requires valid
  prerelease/build characters, and rejects empty identifiers. Source:
  <https://docs.rs/semver/1.0.28/semver/struct.Version.html> and
  <https://github.com/dtolnay/semver/blob/master/src/parse.rs>.
- Precedence rules match SemVer 2.0 (numeric vs non-numeric prerelease identifiers,
  release > prerelease). Source: `impl Ord for Prerelease` in
  <https://github.com/dtolnay/semver/blob/master/src/impls.rs>.
- **Critical difference:** `semver::Version` derives `Ord`/`PartialEq` over all fields,
  including `build`; `Version::cmp_precedence` ignores build metadata. See `Version`
  definition and `cmp_precedence` in
  <https://github.com/dtolnay/semver/blob/master/src/lib.rs>.

### Recommendation

Use `semver = "1.0.28"`. Wrap comparisons in helpers that call `cmp_precedence` to match
`blang.Compare`:

```rust
fn lt(a: &Version, b: &Version) -> bool { a.cmp_precedence(b) == Ordering::Less }
// likewise gte/gt/lte/eq-precedence
```

Keep `Version::parse` strict; keep callers that strip a leading `v` (`beszel.Version`,
GitHub release tags, SSH version string). Represent unknown/zero versions as
`Version::new(0, 0, 0)` (matches Go zero `semver.Version{}`).

### Semantic traps

- **Do not use `<`, `<=`, `>`, `>=`, or `==` directly on `semver::Version`** if a version
  can carry build metadata (`+...`): Rust's derived ordering/equality includes build
  metadata, while blang ignores it. Use `cmp_precedence` for `<`/`<=`/`>`/`>=`/precedence
  equality.
- Rust `semver::VersionReq` uses Cargo range semantics and is **not** compatible with
  blang's range syntax; Beszel does not need ranges. If future code ports `semver.ParseRange`,
  port/test blang range semantics separately.
- Both parsers reject `v1.2.3`; do not use `ParseTolerant` semantics accidentally when
  matching Go `Parse`. Docker version strings and SSH banners need the same parsing failure
  behavior (go often falls back to zero version or logs).
- `semver` crate is `no_std`-friendly with `alloc`; no issue for hub.

---

## 5. OCI image reference and digest parsing

### What Beszel does

- Agent Docker image update detection imports `github.com/distribution/reference` v0.6.0
  and `github.com/opencontainers/go-digest` v1.0.0. See
  [agent/docker_image_updates.go](https://github.com/henrygd/beszel/blob/main/agent/docker_image_updates.go)
  and [agent/docker_registry.go](https://github.com/henrygd/beszel/blob/main/agent/docker_registry.go).
- `normalizedImageReference`:
  - `reference.ParseNormalizedNamed(image)` — rejects bare 64-hex image IDs, rejects
    uppercase repository names, normalizes Docker Hub names (`ubuntu` →
    `docker.io/library/ubuntu`, `index.docker.io` → `docker.io`, `localhost/...` etc.).
  - If the result implements `reference.Digested`, return `""` (digest-pinned references
    never move).
  - Otherwise `reference.TagNameOnly(named).String()` — canonical normalized key with
    `:latest` if untagged.
- `checkImageUpdate` parses the image, returns false for pinned digest, applies
  `TagNameOnly`, reads `reference.Domain(named)` and `reference.Path(named)`, extracts the
  tag, compares local Docker `RepoDigests` (validated with `digest.Parse`, matching
  repository/registry, skipping tagged refs and malformed entries) against the digest
  returned by the registry manifest request. `matchingRepositoryDigests` also treats
  `ghcr.io` and `lscr.io` as the same registry and maps `index.docker.io` to `docker.io`.
- Go `distribution/reference` v0.6.0 and `go-digest` v1.0.0: source
  <https://github.com/distribution/reference/tree/v0.6.0>,
  <https://github.com/opencontainers/go-digest/tree/v1.0.0>. `digest.Parse` validates
  format, rejects unknown algorithms (`ErrDigestUnsupported`), and for SHA-256/384/512
  requires lowercase hex of exactly 64/96/128 chars. Source: `go-digest` `digest.go` /
  `algorithm.go`.

### Candidate crates

| Crate | Version | Fit | Sources |
| --- | --- | --- | --- |
| `oci-spec` | 0.10.0 | **Best fit.** `oci_spec::distribution::Reference` explicitly ports `distribution/reference` **v0.6.0** and `go-digest` **v1.0.0** (the exact versions in Beszel's `go.mod`), including Docker Hub normalization, lowercase checks, 255-char limit, tag/digest validation, `registry()`, `repository()`, `tag()`, `digest()`, `resolve_registry()`, `whole()`. `oci_spec::image::Digest`/`Sha256Digest` provide digest parsing. | <https://crates.io/crates/oci-spec>, <https://docs.rs/oci-spec/0.10.0/oci_spec/distribution/struct.Reference.html>, <https://github.com/youki-dev/oci-spec-rs/blob/main/src/distribution/reference.rs>, <https://github.com/youki-dev/oci-spec-rs/blob/main/src/distribution/reference/digest.rs>. |
| `docker-image` | 0.2.1 | Strict Docker reference parser, no_std-compatible, but no digest parser/normalized named API equivalent; last release 2025-02-22. | <https://crates.io/crates/docker-image>, <https://github.com/sunsided/docker-image-rs>. |
| `container_image_dist_ref` | 0.3.0 | Parses/validates container image references; last release 2024-03-10, not a declared port of distribution/reference v0.6.0. | <https://crates.io/crates/container_image_dist_ref>. |
| `docker-image-reference` | 0.1.0 | Very old (2021) minimal parser; not suitable for exact normalization/digest validation. | <https://crates.io/crates/docker-image-reference>. |
| `use-oci-reference` | 0.0.1 | 2026 syntax primitives, early 0.0.1; no evidence of Go v0.6.0 parity. | <https://crates.io/crates/use-oci-reference>. |
| `oci-client` | 0.20.0 | Full OCI registry client; re-exports/uses `oci_spec::distribution::Reference` (same parser). Useful only if you also want registry auth/pull logic instead of plain `reqwest`. | <https://crates.io/crates/oci-client>, <https://docs.rs/oci-client/0.20.0/oci_client/>. |

### Recommendation

Use `oci-spec = "0.10.0"` with `distribution::Reference` for parsing/normalization and
digest validation. Use `reqwest` directly for the existing manifest/token requests (the
Go code has specific Accept headers, WWW-Authenticate token fallback, timeout, and registry
host mapping). Keep `sameRegistry`/`canonicalRegistry` as application logic.

### Semantic traps

- **Tag default difference:** `oci_spec::distribution::Reference` sets tag `latest` when
  neither tag nor digest is present (documented in its `TryFrom` impl). Go
  `ParseNormalizedNamed` does **not** add `latest`; Beszel adds it with `TagNameOnly`.
  Because Beszel always calls `TagNameOnly` after rejecting `Digested` refs, the final
  normalized key matches — but don't assume the raw parse outputs are identical.
- **Reference `TagNameOnly` equivalent:** `Reference` keeps both tag and digest if both are
  present. Beszel returns early for any `Digested` reference, so skip pinned references
  before producing the cache key.
- **Digest algorithm acceptance:** `oci_spec::image::Digest` accepts non-SHA algorithms as
  `DigestAlgorithm::Other` if syntax matches; `go-digest.Parse` rejects unsupported
  algorithms. For `matchingRepositoryDigests`, reject digests whose algorithm is not
  `sha256`/`sha384`/`sha512` (and enforce exact lengths/lowercase hex) to match Go. The
  internal validation used by `distribution::Reference` is the exact go-digest port, but
  not separately exported as a digest type.
- **Normalization edge cases are intentional:** uppercase repository names rejected;
  a bare 64-hex lowercase string is rejected as an image ID; `index.docker.io` normalized
  to `docker.io`; `localhost`, dots, colons, and uppercase first components are treated as
  domain candidates. Tests for reference normalization in the Go library should be ported
  or reused as conformance cases.
- **Display/whole format:** `Reference::whole()` / `Display` prints normalized `registry/
  repository` rather than the “familiar” short name; Beszel compares normalized keys, so
  this is fine, but don't show `whole()` to users expecting `nginx:latest`.
- **Registry host mapping:** `resolve_registry()` maps `docker.io` → `index.docker.io`,
  while Beszel's registry HTTP code maps `docker.io` → `registry-1.docker.io` for
  manifests. Keep this explicit mapping and the `ghcr.io`/`lscr.io` equivalence for local
  RepoDigest matching.

---

## 6. MCP server (`modelcontextprotocol/go-sdk/mcp`)

### What Beszel does

- Beszel mounts `/mcp` when `BESZEL_HUB_MCP=true`, using
  `github.com/modelcontextprotocol/go-sdk/mcp` v1.9.1 (`NewStreamableHTTPHandler`). See
  [internal/hub/mcp/mcp.go](https://github.com/henrygd/beszel/blob/main/internal/hub/mcp/mcp.go).
- Options: `Stateless: true` and `DisableLocalhostProtection: true`. Registration handles
  POST, GET, and DELETE on `/mcp`, each behind `requireAuth` (API key `Authorization:
  Bearer <key>`), and passes the PocketBase auth record into the request context. Missing/
  invalid tokens get `401` with an exact `WWW-Authenticate: Bearer realm="beszel"` header
  and JSON error message before protocol handling. See `mcp.go` and
  [internal/hub/mcp/mcp_test.go](https://github.com/henrygd/beszel/blob/main/internal/hub/mcp/mcp_test.go)
  (`TestMcpUnauthorized`, `TestMcpReverseProxyHost`, `TestMcpStateless`).
- With `Stateless=true`, MCP clients see no `Mcp-Session-Id`; GET and DELETE return `405`
  after auth; POST works without a session. Tests exercise `initialize`, tools/list,
  tools/call, and server-sent events/JSON behavior through the Go SDK. See `mcp_test.go`.
- The server currently exposes 11 read-only tools (`list_systems`, `get_system`,
  `get_system_stats`, `get_container_stats`, `list_containers`, `list_alerts`,
  `list_alert_events`, `list_services`, `get_disk_health`, `list_network_monitors`, etc.;
  see `registerTools` in [internal/hub/mcp/tools.go](https://github.com/henrygd/beszel/blob/main/internal/hub/mcp/tools.go)).

### Candidate crate: `rmcp`

- Official Rust SDK (`modelcontextprotocol/rust-sdk`), version **3.17.0**, Apache-2.0,
  MSRV 1.88. Implements MCP stable `2026-07-28` spec and remains compatible with
  `2025-11-25` and earlier; 3.x has a migration guide from 0.x. Sources:
  <https://crates.io/crates/rmcp>, <https://docs.rs/rmcp/3.17.0/rmcp/>,
  <https://github.com/modelcontextprotocol/rust-sdk>, README at
  <https://github.com/modelcontextprotocol/rust-sdk#readme>.
- Features relevant here: default = `base64`, `chrono`, `macros`, `server`, `skill-digest`;
  add `transport-streamable-http-server` (which pulls in `transport-streamable-http-server-session`,
  `server-side-http`, `transport-worker`) for Streamable HTTP server. Feature list:
  <https://docs.rs/crate/rmcp/3.17.0/features> and
  <https://crates.io/crates/rmcp/3.17.0>.
- `StreamableHttpService` is a Tower service mountable on axum/hyper; it uses
  `LocalSessionManager` by default, and `NeverSessionManager` disables sessions entirely.
  `StreamableHttpServerConfig` has `legacy_session_mode`, `json_response`, `allowed_hosts`,
  `allowed_origins`, max body size, etc. Source:
  <https://github.com/modelcontextprotocol/rust-sdk/blob/main/crates/rmcp/src/transport/streamable_http_server/tower.rs>
  and README “Stateless Streamable HTTP” section:
  <https://github.com/modelcontextprotocol/rust-sdk#stateless-streamable-http>.
- Request context: the service injects `http::request::Parts` into MCP `Extensions`,
  accessible via `RequestContext<RoleServer>::extensions` or tool `Extension<Parts>`; this
  is how an axum auth middleware can pass the authenticated user into tool handlers.
  Source: same `tower.rs` doc comment around `StreamableHttpService`, and
  <https://docs.rs/rmcp/3.17.0/rmcp/transport/streamable_http_server/struct.StreamableHttpService.html>.
- README documents stateless configuration:

  ```rust
  let config = StreamableHttpServerConfig::default()
      .with_legacy_session_mode(false)
      .with_json_response(true);
  let service = StreamableHttpService::new(
      move || Ok(MyServer::new(state.clone())),
      LocalSessionManager::default().into(), // or NeverSessionManager
      config,
  );
  ```

  and notes the service factory runs per request in stateless mode; shared state must be
  cloned into the closure.

### Recommendation

Use `rmcp = { version = "3.17.0", default-features = false, features = ["base64",
"macros", "server", "schemars", "transport-streamable-http-server"] }` (adjust
`base64`/`chrono` only if needed). Mount `StreamableHttpService` behind the hub's auth
middleware on `/mcp` for POST, GET, DELETE. Configure:

- `NeverSessionManager` (or `LocalSessionManager` with `with_legacy_session_mode(false)`)
  to match Go `Stateless: true`; verify GET/DELETE return `405` after auth and no
  `Mcp-Session-Id` is ever sent.
- `disable_allowed_hosts()` (or explicit `allowed_hosts`) to match
  `DisableLocalhostProtection: true`, since Beszel intentionally accepts reverse proxy
  Host headers on loopback connections (tested by `TestMcpReverseProxyHost`).
- Keep `json_response` at default `false` unless replay expects JSON; Go's
  `StreamableHTTPOptions.JSONResponse` is false by default, which yields
  `text/event-stream` responses when using Streamable HTTP. Compare with Go SDK
  `serveStateless` behavior.
- Pass the authenticated user via axum request extensions; in tool handlers read
  `RequestContext::extensions` → `http::request::Parts` → extension.
- Keep auth middleware ahead of the Tower service so unauthenticated GET/DELETE also get
  `401` (matching `TestMcpUnauthorized`, which loops POST/GET/DELETE).

### Semantic traps

- **rmcp 3.x is a major rewrite from 0.x.** API names/features moved (`stateful_mode` →
  `legacy_session_mode`, `with_json_response`, `NeverSessionManager`, etc.); do not follow
  0.x examples. Cite the 3.17 docs/README and migration guide.
- **Default host protection is loopback-only in rmcp** (`allowed_hosts` defaults to
  localhost/127.0.0.1/::1), which would reject Beszel behind a reverse proxy; disable or
  override it to match Go `DisableLocalhostProtection`.
- **Stateless vs session defaults:** plain `StreamableHttpService::new` with
  `LocalSessionManager` and default config (`legacy_session_mode=true`) would create
  sessions for legacy clients. Set `legacy_session_mode(false)` and/or use
  `NeverSessionManager`; do not leave stateful defaults.
- **MCP surface compatibility:** tool names, descriptions, input schemas, output JSON
  keys, and instructions are observable. `rmcp` uses `schemars` (JSON Schema 2020-12) while
  Go SDK uses its own JSON schema generator; port descriptions/field names (`system`,
  `tag`, `hours`, `until`, etc.) manually and compare `tools/list` output. Preserve
  structured output/content and `isError` conventions (tests call `StructuredContent`).
- **Protocol versions:** Go tests use `protocolVersion: "2025-06-18"`. rmcp 3.17 supports
  it as an earlier revision, but add an integration test against that exact protocol
  version, including initialize without session.
- **Stateless JSON-RPC notifications/responses:** no server→client requests can be
  answered in stateless mode; keep tools read-only and synchronous as Beszel does.

---

## 7. Self-update (`internal/ghupdate`)

### What Beszel does

- `ghupdate.Update` fetches the latest GitHub release JSON from
  `https://api.github.com/repos/{owner}/{repo}/releases/latest`, or with `UseMirror` from
  `https://gh.beszel.dev/repos/{owner}/{repo}/releases/latest?api=true`; downloads replace
  `github.com` with `gh.beszel.dev` in asset URLs. See
  [internal/ghupdate/ghupdate.go](https://github.com/henrygd/beszel/blob/main/internal/ghupdate/ghupdate.go).
- Version comparison uses `semver.MustParse(strings.TrimPrefix(..., "v"))` and
  `newVersion.LTE(currentVersion)` → “already latest”. Asset selection is the first release
  asset whose name has suffix `archiveSuffix(binary, GOOS, GOARCH, GOARM)`:
  - Windows → `<binary>_windows_<arch>.zip`
  - agent linux/amd64 on glibc (detected via ld-linux paths or `ldd`) →
    `<binary>_linux_amd64_glibc.tar.gz`
  - agent arm with GOARM 5/7 → `<binary>_linux_armv5.tar.gz` / `..._armv7.tar.gz`
  - otherwise `<binary>_<os>_<arch>.tar.gz`
  Source: `ghupdate.go`, [internal/ghupdate/release.go](https://github.com/henrygd/beszel/blob/main/internal/ghupdate/release.go),
  and `.goreleaser.yml`.
- Download: requires HTTP 2xx; writes body to a temp directory (`DataDir` defaults to
  `os.TempDir()`; hub picks `./beszel_data` if present). Verifies release asset `digest`
  field: must be `sha256:<64 hex>` exactly (case-insensitive algorithm, hex decode, 32
  bytes), computes SHA-256 of downloaded file and compares; unsupported algorithm or
  malformed digest is an error. Source:
  [internal/ghupdate/checksum.go](https://github.com/henrygd/beszel/blob/main/internal/ghupdate/checksum.go)
  and tests in `checksum_test.go`.
- Extract: detects `.tar.gz` by suffix, otherwise treats as zip. Tar extraction rejects
  entries where `filepath.IsLocal(name)` is false (path traversal); zip extraction allows
  only directories or regular files, rejects non-local paths, and skips symlinks/special
  files. Source: [internal/ghupdate/extract.go](https://github.com/henrygd/beszel/blob/main/internal/ghupdate/extract.go).
- Replace: finds `<ArchiveExecutable>` in extract dir, fallback `<ArchiveExecutable>.exe`;
  renames current executable to `<exe>.old`, renames new exe into place, falls back to copy
  on cross-device rename errors, reverts old exe on failure. After update, hub/agent chmod
  0755, handle SELinux context, and restart service if applicable (`internal/hub/update.go`,
  `agent/update.go`).
- `no_self_update` build tag makes `Update` return `ErrSelfUpdateDisabled` and hides the
  update command. Source: `internal/ghupdate/selfupdate.go`,
  `internal/ghupdate/selfupdate_disabled.go`, `ghupdate.go`.

### Candidate crate: `self_update`

- Version 1.4.0, MIT, MSRV 1.88. Backends: GitHub, GitLab, Gitea, Gitee, S3-compatible,
  Manifest; default features `reqwest`, `rustls`, `progress-bar`, `github`, `archive-tar`,
  `compression-tar-gz`. Sources: <https://crates.io/crates/self_update>,
  <https://docs.rs/self_update/1.4.0/self_update/>, <https://github.com/jaemk/self_update>.
- Relevant opt-in features: `archive-zip`, `checksums` (SHA-256/SHA-512; with GitHub it
  automatically verifies the per-asset digest from the release API and/or an explicit/
  asset checksum), `signatures` (zipsign), `async` (Tokio + reqwest), `manifest`, custom
  HTTP client. Source: README feature/checksum sections at
  <https://github.com/jaemk/self_update#features> and
  <https://github.com/jaemk/self_update#checksum-verification>.
- Defaults are interactive (`show_output=true`, `no_confirm=false`): `update()` blocks on a
  yes/no prompt. For daemon/service use, set `.no_confirm(true)` and generally
  `.show_output(false)`; documented in the README quick-start warning.
- Asset selection by default looks for target triple or arch/os tokens and optional
  identifier; `asset_matcher` allows a custom selection hook. Source:
  <https://github.com/jaemk/self_update/blob/master/src/update.rs> (`asset_for` and
  `resolve_and_confirm`). API base URL is configurable (`api_base_url`) for mirrors/
  enterprise hosts, and proxies/request headers/download size caps/token auth are
  supported; rate-limit errors are surfaced as `Error::RateLimited` with retry hints.
  README: <https://github.com/jaemk/self_update#usage>.
- Its replacement path uses `self_replace` (or its own install path logic) and archive
  extraction; it does not print Beszel's colored progress/notes or do Beszel's `.old`
  rename/rollback, SELinux handling, or service restart. Source: README and docs.rs.

### Recommendation

For byte-for-byte behavioral parity with `internal/ghupdate` (asset suffix choice, mirror
URL rewrite, `sha256:` digest error text, extraction safety, `.old` rename/rollback,
release notes printing, output colors, exit behavior), implement `ghupdate` directly on
these crates:

- `reqwest` 0.13.5 (rustls; blocking or async) for GitHub/mirror requests and downloads.
- `semver` 1.0.28 (with `cmp_precedence`) for the version comparison.
- `sha2` 0.11.3 + `hex` 0.4.3 for SHA-256 verification (`sha256:<64 lowercase hex>`).
- `flate2` 1.1.11 + `tar` 0.4.47 for `.tar.gz`; `zip` 9.10.1 (`deflate` feature for
  compressed entries) for `.zip`.
- Application code for suffix selection, mirror rewriting, temp dirs, executable replace,
  SELinux, and service restart.

`self_update` 1.4.0 is a viable higher-level alternative if you are willing to own a custom
asset matcher and custom backend/mirror handling, and don't need Beszel's exact output and
replacement semantics. It gives you GitHub metadata, download, GitHub digest verification
(with `checksums`), tar.gz/zip extraction, and executable replacement out of the box.

### Semantic traps

- **Mirror is not standard GitHub API shape:** Beszel mirror API appends `?api=true` to
  `gh.beszel.dev/repos/.../releases/latest`, and asset URLs are rewritten from `github.com`
  to `gh.beszel.dev`. `self_update::backends::github::api_base_url` alone likely omits
  `?api=true`; verify the mirror endpoint or use a custom `ReleaseSource`/HTTP client.
- **Asset names are not Rust target triples.** Beszel names archives
  `beszel-agent_linux_amd64_glibc.tar.gz`, `beszel-agent_linux_armv7.tar.gz`, etc., not
  `x86_64-unknown-linux-gnu`. Use a custom asset matcher/suffix logic; default
  `asset_for` fallback may pick the wrong asset (e.g. glibc vs generic, arm version).
- **Digest is only SHA-256 and must be present:** Go rejects missing or non-`sha256`
  digests; `self_update`'s checksum check verifies when present and supports SHA-512 too,
  so behavior differs for missing/other algorithms. Validate explicitly if parity matters.
- **Safe extraction:** use `zip::ZipFile::enclosed_name()` (rejects `..`, absolute paths,
  and backslashes on Windows) and only extract regular files/dirs; for tar use
  `Entry::unpack_in()` or explicit component/path checks, and decide symlink/hardlink
  handling to match Go (Go tar extraction rejects non-local names and treats only dirs and
  regular files specially; zip skips non-regular files). Sources:
  <https://docs.rs/zip/9.10.1/zip/read/struct.ZipFile.html>,
  <https://docs.rs/tar/0.4.47/tar/struct.Entry.html>.
- **Executable replacement:** Go uses `rename(old, old.old)`, rename new→old, copy
  fallback across devices, and restores on failure. `self_update`/`self_replace` may
  overwrite or swap differently; also preserve permissions (Go hub/agent chmods 0755 after
  update) and handle the running executable on Windows.
- **Output/exit code parity:** Beszel prints ANSI-colored progress and release notes, and
  `update` is a Cobra command (errors via `log.Fatal`, hidden under `no_self_update`).
  `self_update` prints a different status block (and prompts by default).
- **Release notes filtering:** Go strips a specific PocketBase-derived line from
  `latest.Body`; reproduce if replay checks stdout.

---

## 8. Compression / encoding

### Findings in Go

- `github.com/klauspost/compress` v1.20.5 and `github.com/segmentio/encoding` v0.5.4 are
  **indirect dependencies**, not directly imported by Beszel: `go mod why` reports the main
  module does not need those packages. `go mod graph` shows `klauspost/compress` comes via
  `github.com/lxzan/gws` (WebSocket library) and `segmentio/encoding` via
  `github.com/modelcontextprotocol/go-sdk/mcp` JSON handling. `gws` uses
  `klauspost/compress/flate` internally (see its `option.go`, `compress.go`), and the Go MCP
  SDK's `internal/json/json.go` imports `segmentio/encoding/json`.
- Beszel's own direct uses of compression/archives are the standard library in
  `internal/ghupdate/extract.go`: `archive/tar`, `archive/zip`, `compress/gzip`. JSON is
  encoded/decoded with `encoding/json` throughout (e.g. `internal/alerts`,
  `internal/records`, `internal/hub`).
- CBOR uses `github.com/fxamacker/cbor/v2` (not compression), in hub/agent wire protocol.
  For a Rust port the equivalent is `ciborium` 0.2.2 (serde CBOR) or another CBOR crate;
  preserve integer map keys and `omitempty` semantics.

### Recommendation

- Archives/compression: `flate2` 1.1.11 (pure-Rust backend `miniz_oxide` by default;
  zlib backends optional) + `tar` 0.4.47 + `zip` 9.10.1. `zip`'s default feature set
  includes `deflate` but also pulls in `aes-crypto`, `bzip2`, `deflate64`, `lzma`, `ppmd`,
  `time`, `zstd`, and `xz`; prefer `default-features = false, features = ["deflate"]` to
  match Beszel's zip extraction. Sources: <https://crates.io/crates/flate2>,
  <https://crates.io/crates/tar>, <https://crates.io/crates/zip>.
- JSON: `serde` + `serde_json` 1.0.157, matching Go's `encoding/json` behavior as closely as
  possible (field tags, `omitempty`, integer/float formatting; check Go vs serde JSON
  differences for NaN/Inf, HTML escaping, map key ordering). Source:
  <https://crates.io/crates/serde_json>.
- WebSocket: use a Rust WebSocket stack (`tokio-tungstenite` 0.30.0 / axum ws) and
  validate whether `gws`'s default `ServerOption{}` enables permessage-deflate (the Go code
  uses empty options); don't enable deflate unless the Go wire behavior does. Source:
  <https://crates.io/crates/tokio-tungstenite>; Go usage in
  [internal/hub/ws/ws.go](https://github.com/henrygd/beszel/blob/main/internal/hub/ws/ws.go)
  and `agent/client.go`.
- There is no need to replace `klauspost/compress` or `segmentio/encoding` directly:
  `flate2` + `serde_json` cover the features those transitive libraries supplied to `gws`
  and MCP; `axum`/`tower` handles HTTP body compression if ever needed.

### Semantic traps

- `klauspost/compress` is a performance-optimized deflate implementation, not a different
  wire format; `flate2` output is compatible, but compressed byte streams differ, so don't
  compare compressed bytes in replay.
- `zip` 9.10.1 requires Rust 1.89; `tar` 0.4.47 requires 1.65; `flate2` 1.1.11 requires
  1.67; `sha2` 0.11.3 requires 1.88. Pick a workspace MSRV around 1.89 or pin older zip
  if needed. Sources: crates.io pages above and <https://crates.io/crates/sha2>.
- Go `encoding/json` escapes `<`, `>`, `&` by default and sorts map keys; `serde_json`
  does not HTML-escape by default. If API JSON responses are compared byte-for-byte, check
  whether this affects replay (`serde_json` field ordering follows struct declaration
  order; Go follows struct field order too, but map ordering differs). 
- CBOR map key encoding (int keys 0..N) must remain exactly compatible across hub/agent;
  using a different CBOR library or relying on struct field order could change bytes.
  Validate against recorded CBOR traffic.

---

## 9. Crypto (`golang.org/x/crypto`, Ed25519, SHA-256)

### What Beszel uses

- `golang.org/x/crypto` v0.61.0 in `go.mod`; direct imports include `golang.org/x/crypto/ssh`
  (SSH client/server, key parsing/marshaling, authorized keys; see
  [internal/hub/transport/ssh.go](https://github.com/henrygd/beszel/blob/main/internal/hub/transport/ssh.go),
  [internal/hub/systems/system_manager.go](https://github.com/henrygd/beszel/blob/main/internal/hub/systems/system_manager.go),
  `agent/server.go`), and bcrypt is used by PocketBase's password field (module cache
  `golang.org/x/crypto/bcrypt`; users.go explicitly checks 72-byte password limit).
- Hub SSH key: generates Ed25519 via `crypto/ed25519.GenerateKey`, stores OpenSSH private
  key at `id_ed25519` via `ssh.MarshalPrivateKey`, exposes authorized-key public line via
  `ssh.MarshalAuthorizedKey`; see [internal/hub/hub.go](https://github.com/henrygd/beszel/blob/main/internal/hub/hub.go)
  (`GetSSHKey`).
- SSH algorithm preferences: agent/hub use `chacha20-poly1305@openssh.com` cipher and
  `hmac-sha2-256-etm@openssh.com` MAC (`internal/common/common-ssh.go`), OpenSSH key
  formats, and Ed25519 keys. Hub's SSH client config uses `ssh.PublicKeys` and
  `HostKeyCallback: ssh.InsecureIgnoreHostKey` (see `system_manager.go`).
- Password hashes in existing PocketBase `data.db` are bcrypt (`$2a$`/`$2b$` etc.); Go
  x/crypto `GenerateFromPassword` now rejects passwords >72 bytes, while
  `CompareHashAndPassword` validates stored hashes. Source: `golang.org/x/crypto/bcrypt`
  v0.61.0 (`bcrypt.go`), and `users.go` comment/check.
- SHA-256 is used in ghupdate checksum verification (`crypto/sha256`), image digest logic
  (`_ "crypto/sha256"` in `agent/docker_registry.go` to register the hash, though it compares
  digest strings from Docker/registry), and MCP/related libs.

### Candidate crates

| Need | Crate | Version / notes | Sources |
| --- | --- | --- | --- |
| bcrypt verify/hash | `bcrypt` | 0.19.3, MIT, MSRV 1.85. `hash`/`verify`; supports `$2b$` default, allows `2x`; `DEFAULT_COST` = 12 (cost 4..31). Truncates >72 bytes by default; `non_truncating_hash`/`non_truncating_verify` return `BcryptError::Truncation` instead. | <https://crates.io/crates/bcrypt>, <https://github.com/Keats/rust-bcrypt> |
| Ed25519 keys/sign/verify | `ed25519-dalek` | 3.0.0, BSD-3-Clause, MSRV 1.85. Use `rand_core` feature for `SigningKey::generate`; `zeroize` default. | <https://crates.io/crates/ed25519-dalek>, <https://github.com/dalek-cryptography/curve25519-dalek/tree/main/ed25519-dalek> |
| OpenSSH key formats | `ssh-key` | 0.7.1, Apache-2.0/MIT, MSRV 1.87. Parses/encodes OpenSSH public/private keys, authorized_keys/known_hosts, certificates; enable `ed25519`, `encryption`/`getrandom` as needed. | <https://crates.io/crates/ssh-key>, <https://github.com/RustCrypto/SSH/tree/master/ssh-key> |
| SSH client/server | `russh` | 0.67.1, Apache-2.0, MSRV 1.89. Tokio async client+server; supports `ssh-ed25519`, `chacha20-poly1305@openssh.com`, `hmac-sha2-256-etm@openssh.com`, OpenSSH keys/certs; requires exactly one crypto backend (`aws-lc-rs` default or `ring`). | <https://crates.io/crates/russh>, <https://github.com/warp-tech/russh> |
| SHA-256 | `sha2` | 0.11.3, MIT/Apache-2.0, MSRV 1.88. `Sha256::digest` / streaming `Digest`. | <https://crates.io/crates/sha2>, <https://docs.rs/sha2/0.11.3/sha2/> |

### Recommendation

- Password hashes: `bcrypt` 0.19.3. Verify existing PocketBase hashes with `verify` (supports
  the bcrypt versions PocketBase/Go emits; test known `$2a$`/`$2b$` fixtures from the
  database migration). For new hashes, use `non_truncating_hash` after enforcing the
  72-byte check to match Go v0.61.0's `ErrPasswordTooLong`; pick a cost compatible with
  PocketBase's configured/default cost and confirm a Go PocketBase binary can verify a Rust
  generated hash if backward migration is required. Source for Go behavior:
  <https://github.com/golang/crypto/blob/master/bcrypt/bcrypt.go>.
- SSH keys: use `ssh-key` 0.7.1 with `ed25519` plus `getrandom`/`encryption` features to
  generate/parse OpenSSH Ed25519 keys and marshal authorized-key lines. If russh's key
  module already re-exports compatible `ssh-key`, use one version consistently.
- SSH transport: `russh` 0.67.1 (async Tokio) for both hub client and agent server, with
  `aws-lc-rs` crypto backend (or `ring` if avoiding aws-lc). Configure only the algorithms
  Beszel expects (`chacha20-poly1305@openssh.com`, `hmac-sha2-256-etm@openssh.com`,
  `ssh-ed25519`), handle SSH version-string `SSH-2.0-beszel_X.Y.Z` parsing for version
  extraction, and client host-key callback matching `InsecureIgnoreHostKey` (a deliberate
  security tradeoff in the original; preserve for compatibility, document it).
- Ed25519 raw ops: `ed25519-dalek` for any direct signing/verifying outside SSH; use
  `rand_core` feature for key generation. SHA-256: `sha2` 0.11.3 + `hex` 0.4.3.

### Semantic traps

- **bcrypt 72-byte handling:** Rust `bcrypt::hash` silently truncates >72 bytes; Go
  v0.61.0 `GenerateFromPassword` rejects with `ErrPasswordTooLong`. Use non-truncating
  functions and enforce the byte-length check (already present in `users.go` for
  bootstrap; PocketBase also needs it on password set/change). Don't use
  `non_truncating_verify` on existing hashes produced by other libraries without checking,
  because bcrypt's historical truncation is part of compatibility.
- **Hash version:** Rust `bcrypt::hash` emits `$2b$` by default; Go bcrypt accepts `2a`/`2b`
  (and PocketBase stores the Go-produced string). If migrating existing hashes keep them
  untouched; if cross-verification is required, include a fixture test both directions.
- **SSH host-key verification:** Go hub uses `InsecureIgnoreHostKey` (no host-key pinning);
  russh examples typically verify known_hosts. Replicating the original requires accepting
  any host key; don't silently enable strict verification without a compatibility decision.
- **SSH version string parsing:** Version is embedded in the SSH client/server banner
  (`SSH-2.0-beszel_X.Y.Z`), parsed with `semver.Parse` after cutting at `_`; russh exposes
  peer identification string but check exact banner format/russh's own identification
  string handling. Cipher/MAC negotiation must include Beszel's exact names or older
  agents/hubs fail.
- **Key file permissions/format:** Go writes OpenSSH private key PEM with mode 0600; Rust
  `ssh-key` `to_openssh` output must be parseable by Go's `ssh.ParsePrivateKey` for
  existing/new deployments, and public authorized key line format (`ssh-ed25519 AAAA...
  comment`) must match. Preserve `id_ed25519` filename.
- **Ed25519 key generation randomness:** `ed25519-dalek` needs `rand_core` feature and a
  suitable RNG; don't use a deterministic RNG. `ssh-key` `Ed25519Keypair::generate` may
  require `getrandom` feature; verify feature names for 0.7.1.
- **SHA-256 digest format:** `sha2` returns `GenericArray`/bytes; lower-case hex must be
  produced explicitly. Compare digest bytes, and keep Go's exact error messages only if
  replay requires them.

---

## 10. Recommendations summary

| Area | Go source / dependency | Rust recommendation | Why |
| --- | --- | --- | --- |
| Notifications | `nicholas-fedor/shoutrrr` v0.26.0, `internal/alerts` | Own provider registry: `reqwest` 0.13.5 (HTTP) + `lettre` 0.11.26 (SMTP) | No Rust crate provides Shoutrrr URL compatibility. `shoutrrr` 0.4.1 covers only Slack/Discord/generic; `mercurio`/`tocsin` use Apprise URLs. SSRF/public-destination policy must be implemented anyway. |
| Email | PocketBase mailer (`mailyak`), `internal/email` | `lettre` 0.11.26 (`builder`, `smtp-transport`, `pool`, `hostname`, `tokio1-rustls`, `rustls`, `aws-lc-rs`, `rustls-platform-verifier`; plus `tokio1` if async) | Supports SMTPS, STARTTLS (opportunistic/required), PLAIN/LOGIN/XOAUTH2, HTML+text, attachments, pooling, pure-Rust TLS. |
| OAuth2/OIDC | `golang.org/x/oauth2`, PocketBase `tools/auth` | `oauth2` 5.0.0 + `openidconnect` 4.1.0 | PKCE/state/token flows plus OIDC discovery, JWKS, ID-token claims and UserInfo. |
| Semver | `blang/semver` v3.5.1 | `semver` 1.0.28, using `Version::cmp_precedence` | Strict SemVer parse matches; precedence helper ignores build metadata like blang. Never compare with derived `Ord`/`Eq` for build metadata cases. |
| OCI image refs/digests | `distribution/reference` v0.6.0, `opencontainers/go-digest` v1.0.0 | `oci-spec` 0.10.0 (`distribution::Reference`, `image::Digest` + explicit algorithm restriction); `reqwest` for registry manifests | `oci-spec` explicitly ports the exact Go versions and normalization/validation rules. Older/other parsers lack parity. |
| MCP server | `modelcontextprotocol/go-sdk/mcp` v1.9.1 | `rmcp` 3.17.0, features `base64`, `macros`, `server`, `schemars`, `transport-streamable-http-server`; `NeverSessionManager` or `legacy_session_mode(false)` | Official Rust SDK; supports Streamable HTTP, stateless per-request serving, tool macros/schemas, and request HTTP parts access for auth context. |
| Self-update | `internal/ghupdate` (GitHub API, suffix assets, SHA-256 digest, tar.gz/zip, `.old` swap) | Direct stack: `reqwest` 0.13.5 + `semver` 1.0.28 + `sha2` 0.11.3 + `hex` 0.4.3 + `flate2` 1.1.11 + `tar` 0.4.47 + `zip` 9.10.1. `self_update` 1.4.0 only if custom matcher/mirror/output accepted (enable `checksums`, `archive-zip`, `async` as needed) | Direct stack preserves Beszel's mirror URL, suffix selection, digest errors, safe extraction, and swap/rollback semantics; `self_update` gives most mechanics but different defaults and output. |
| Compression/encoding | `klauspost/compress`, `segmentio/encoding` (both indirect), stdlib gzip/tar/zip for ghupdate, `fxamacker/cbor` | `flate2` 1.1.11, `tar` 0.4.47, `zip` 9.10.1, `serde` + `serde_json` 1.0.157; `ciborium` 0.2.2 for CBOR; WebSocket via `tokio-tungstenite`/axum ws | `klauspost` and `segmentio` are transitive (`gws` deflate, Go MCP JSON), not direct Beszel APIs. Stdlib archives map to flate2/tar/zip; JSON to serde_json. |
| Crypto | `golang.org/x/crypto` (ssh, bcrypt), `crypto/ed25519`, `crypto/sha256` | `bcrypt` 0.19.3, `ssh-key` 0.7.1 (`ed25519`, encryption/getrandom), `russh` 0.67.1 (`aws-lc-rs`), `ed25519-dalek` 3.0.0, `sha2` 0.11.3 + `hex` 0.4.3 | bcrypt verifies PocketBase hashes; ssh-key handles OpenSSH key formats; russh supports Beszel's SSH algorithms; dalek/sha2 cover Ed25519 and SHA-256. |

---

## 11. Semantic traps checklist (quick reference)

1. **Notifications URL dialect:** Shoutrrr ≠ Apprise. Existing stored URLs (`ntfy://`,
   `telegram://`, `smtp://`, `generic://`, etc.) must parse with Shoutrrr rules; don't
   substitute Apprise crates.
2. **Notification SSRF policy:** public-only dial-time address check, no proxies, scheme
   restriction for non-admins. `reqwest` defaults (proxy resolution, redirects) do not
   implement this.
3. **SMTP TLS modes:** PocketBase `TLS=false` = opportunistic STARTTLS; `TLS=true` =
   SMTPS wrapper. `AuthMethod` PLAIN/LOGIN, empty credentials mean no auth, `LocalName`
   maps to EHLO name.
4. **Email templates:** alert HTML whitespace and Go `html/template` escaping must be
   reproduced; PocketBase auth templates are Go templates, not Jinja.
5. **OIDC validation:** PB verifies `id_token` signature only when `jwksURL` is configured;
   5-minute leeway / `PB_ID_TOKEN_LEEWAY`; `aud` = client ID; optional issuer allowlist;
   `email_verified` accepts string booleans (enable `accept-string-booleans` or normalize).
6. **OAuth role hook:** new OAuth users get `OAUTH_DEFAULT_USER_ROLE` (`user`/`readonly`);
   ignore client `createData.role` and role modifiers; preserve existing roles.
7. **semver build metadata:** `semver::Version` `Ord`/`Eq` include build metadata; use
   `cmp_precedence` to match `blang.Compare`. Both parsers require `X.Y.Z` and reject `v`.
8. **OCI normalization:** `oci_spec::distribution::Reference` defaults to `:latest` on
   parse; Beszel's `TagNameOnly` makes the normalized key match. Skip digest-pinned refs
   first. Reject unsupported digest algorithms to match `go-digest.Parse` (Rust
   `image::Digest` allows `Other`). Keep `index.docker.io`→`docker.io`,
   `docker.io`→`registry-1.docker.io`, and `ghcr.io`/`lscr.io` equivalence.
9. **MCP statelessness:** rmcp defaults to stateful/legacy sessions and loopback-only Host
   checks. Use `NeverSessionManager` or `legacy_session_mode(false)` and disable/override
   `allowed_hosts`; auth middleware must guard POST, GET, and DELETE before the Tower
   service. Access user from `http::request::Parts` in extensions.
10. **MCP descriptions/schemas:** tool names, descriptions, JSON Schemas, output keys, and
    `isError`/structured content are visible protocol surface; compare `tools/list` and
    tool output against Go SDK tests.
11. **Self-update:** mirror endpoint includes `?api=true` and rewrites `github.com` asset
    URLs to `gh.beszel.dev`; assets use GoReleaser suffixes including `glibc` and `armv5`/
    `armv7`; digest must be `sha256:<64 hex>`; path traversal must be rejected in tar/zip;
    `.old` rename + cross-device copy fallback; no interactive prompt; `no_self_update`
    build gate.
12. **CBOR/JSON wire compatibility:** CBOR integer map keys are permanent; keep map key
    numbers and `omitempty` semantics. `serde_json` does not HTML-escape `<`/`>`/`&` the
    way Go `encoding/json` does.
13. **bcrypt:** Rust `hash` truncates >72 bytes; use non-truncating functions plus explicit
    72-byte check to match Go v0.61.0. Verify existing `$2a$`/`$2b$` hashes; keep hash
    version compatibility.
14. **SSH:** Russh defaults may differ in negotiation/host-key handling; configure
    `chacha20-poly1305@openssh.com`, `hmac-sha2-256-etm@openssh.com`, and `ssh-ed25519`,
    preserve banner format/version parsing, OpenSSH key files (`id_ed25519`, 0600,
    authorized_keys), and the original `InsecureIgnoreHostKey` behavior.
15. **MSRV/toolchain:** current versions require Rust up to 1.89 (`zip` 9.10.1, `russh`
    0.67.1, both verified on crates.io); `openidconnect` 4.1, `rmcp` 3.17, `sha2` 0.11,
    and `lettre` 0.11 require 1.85–1.88 (`ed25519-dalek` 3, `bcrypt` 0.19, and `semver`
    1.0 are 1.85 or lower). Choose a workspace MSRV of at least 1.89 or pin older
    compatible releases. Note `oci-spec` 0.10.0 does not declare a `rust_version` on
    crates.io (unlike the others listed), so verify it with the chosen toolchain.
