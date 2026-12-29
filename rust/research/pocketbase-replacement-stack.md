# PocketBase-compatible hub stack — Rust crate research

Date: 2026-12-27. Scope: the Rust replacement for the hub side of Beszel
(`internal/hub`, `internal/cmd/hub`), which embeds PocketBase v0.43.1
(`ganigeorgiev.com/pocketbase/pocketbase` in [`go.mod`](../../go.mod)) and
rebuilds the subset described in [`rust/DECISIONS.md`](../DECISIONS.md)
(ADR-002: SQLite storage, collections REST API, auth incl. OAuth2/OIDC,
realtime/SSE, batch, settings, cron).

Versions, licenses and release dates were checked on crates.io and docs.rs on
2026-12-27; maintenance status is based on the latest release date plus the
repository's latest push from the GitHub API on the same day. PocketBase
behaviour is cited from the v0.43.1 Go module (pkg.go.dev) and the upstream
GitHub `master` source (checked on 2026-12-27; the local v0.43.1 module matches
the cited files).

---

## 1. Async runtime + HTTP server/routing

### Recommendation

- [`tokio` 1.55.0](https://docs.rs/tokio/1.55.0/tokio/) — MIT, released
  2026-12-20, repository [tokio-rs/tokio](https://github.com/tokio-rs/tokio)
  (pushed 2026-12-25).
- [`axum` 0.8.9](https://docs.rs/axum/0.8.9/axum/) — MIT, released 2026-04-14,
  repository [tokio-rs/axum](https://github.com/tokio-rs/axum) (pushed
  2026-12-26).
- [`tower` 0.5.3](https://docs.rs/tower/0.5.3/tower/) — MIT, released
  2026-01-12 — for layers/extractors.
- [`tower-http` 0.7.1](https://docs.rs/tower-http/0.7.1/tower_http/) — MIT,
  released 2026-08-31, repository
  [tokio-rs/tower-http](https://github.com/tokio-rs/tower-http) — features
  `fs`, `compression-gzip`, `cors`, `limit`, `trace`, `set-header`.

### axum vs actix-web

| Concern | axum 0.8.9 | actix-web 4.25.0 |
| --- | --- | --- |
| Runtime / model | Built on Tokio, hyper and Tower; router is a Tower `Service` ([docs](https://docs.rs/axum/0.8.9/axum/struct.Router.html)). | Runs on Tokio (the crate example accepts `#[actix_web::main]` or `#[tokio::main]`, [docs](https://docs.rs/actix-web/4.25.0/actix_web/index.html)) but has its own worker architecture: `HttpServer::new` factory is instantiated per worker, default worker count = `available_parallelism`, per-worker blocking pool ([HttpServer docs](https://docs.rs/actix-web/4.25.0/actix_web/struct.HttpServer.html)). |
| Routing | `/users/{id}`, wildcard `/assets/{*path}`, `nest`, `merge`, `fallback`, `route_layer`, `with_state`; v0.7 `:param` / `*` syntax panics unless `without_v07_checks`; overlapping routes panic at registration ([Router docs](https://docs.rs/axum/0.8.9/axum/struct.Router.html)). | Attribute macros (`#[get("/hello/{name}")]`), `web::resource`, `Scope`, guards ([crate docs](https://docs.rs/actix-web/4.25.0/actix_web/index.html)). |
| Middleware | `middleware::from_fn`, `from_fn_with_state`, `map_request`, `map_response`, `AddExtension`; any Tower layer via `Router::layer` / `route_layer` ([module docs](https://docs.rs/axum/0.8.9/axum/middleware/index.html)). | `wrap` + middleware module; crate features list Logger, Session, CORS, etc. ([crate docs](https://docs.rs/actix-web/4.25.0/actix_web/index.html)). |
| SSE | First-class `response::sse::{Sse, Event, KeepAlive}` ([module docs](https://docs.rs/axum/0.8.9/axum/response/sse/index.html)). | No SSE type in the crate; streaming responses are built with `HttpResponseBuilder::streaming` ([source](https://docs.rs/actix-web/4.25.0/src/actix_web/response/builder.rs.html)), so SSE framing, flushing and keep-alive are manual. |
| Graceful shutdown | `axum::serve(listener, app).with_graceful_shutdown(signal)` ([Serve docs](https://docs.rs/axum/0.8.9/axum/serve/struct.Serve.html)); `axum::serve` itself never returns socket errors — it sleeps and retries ([serve docs](https://docs.rs/axum/0.8.9/axum/fn.serve.html)). | `HttpServer::shutdown_signal(future)`, `shutdown_timeout` default 30s, `disable_signals` ([HttpServer docs](https://docs.rs/actix-web/4.25.0/actix_web/struct.HttpServer.html)). |
| Static files | `tower-http` `ServeDir` / `ServeFile` behind the `fs` feature, with `precompressed_gzip/br/deflate/zstd` and `fallback` ([fs module docs](https://docs.rs/tower-http/0.7.1/tower_http/services/fs/index.html), [`ServeDir`](https://docs.rs/tower-http/0.7.1/tower_http/services/struct.ServeDir.html)). | Built-in static-assets support listed in crate features ([crate docs](https://docs.rs/actix-web/4.25.0/actix_web/index.html)); file serving uses the separate `actix-files` crate (`actix_files::NamedFile` is referenced from actix-web's responder docs, [source](https://docs.rs/actix-web/4.25.0/src/actix_web/response/responder.rs.html)). |
| Multipart | `Multipart` extractor behind the `multipart` feature (multer), must be the last extractor because it consumes the body, default body limit 2 MB ([Multipart docs](https://docs.rs/axum/0.8.9/axum/extract/struct.Multipart.html)). | Multipart streams listed in crate features; extractor is the separate `actix-multipart` crate. |

**Decision: axum.** It keeps the hub in one runtime (Tokio) and one
middleware stack (Tower), has built-in SSE and graceful shutdown, and
`tower-http` covers compression/CORS/limits/tracing without extra framework
crates. actix-web is actively maintained (pushed 2026-12-24) and viable, but
its worker model, separate `actix-files`/`actix-multipart` crates and lack of
an SSE helper add work for no benefit here.

### PocketBase surface the router must reproduce

PocketBase's default router chain is: rate limit, load auth token, reject
unknown token, security headers, CORS, gzip, body limit 32 MiB, activity log,
then `/api/*` groups (`collections`, `records`, auth, `realtime`, `batch`,
`files`, `settings`, etc.) and static/SPA routes ([`apis/base.go`](https://github.com/pocketbase/pocketbase/blob/master/apis/base.go),
[`apis/middlewares.go`](https://github.com/pocketbase/pocketbase/blob/master/apis/middlewares.go),
[`apis/middlewares_body_limit.go`](https://github.com/pocketbase/pocketbase/blob/master/apis/middlewares_body_limit.go)).
Relevant traps for the axum port:

- **Body limit.** axum's extractors/multipart default to a 2 MB limit
  ([Multipart docs](https://docs.rs/axum/0.8.9/axum/extract/struct.Multipart.html));
  PocketBase's default is 32 MiB plus per-field upload allowances
  ([`middlewares_body_limit.go`](https://github.com/pocketbase/pocketbase/blob/master/apis/middlewares_body_limit.go)).
  Use `DefaultBodyLimit::disable()` plus a custom middleware that applies the
  PocketBase limit per route/collection and returns PocketBase's JSON 413 error
  shape. `tower-http` `RequestBodyLimitLayer` gives a plain 413
  ([docs](https://docs.rs/tower-http/0.7.1/tower_http/limit/struct.RequestBodyLimitLayer.html)),
  so wrap/map the error if the body matters.
- **JSON + multipart body binding.** PocketBase binds JSON *or*
  `multipart/form-data` (and form fields) on most endpoints ([API records
  docs](https://pocketbase.io/docs/api-records/), [`apis/batch.go`](https://github.com/pocketbase/pocketbase/blob/master/apis/batch.go)).
  axum's `Json<T>` extractor only accepts `application/json`
  ([`axum::Json` docs](https://docs.rs/axum/0.8.9/axum/struct.Json.html));
  build a custom extractor/binder that dispatches on `Content-Type`, and keep
  the axum `Multipart` extractor last.
- **Gzip / CORS / security headers.** `tower-http`
  `CompressionLayer`, `CorsLayer`, `TraceLayer` and `SetResponseHeaderLayer`
  cover the mechanics ([tower-http docs](https://docs.rs/tower-http/0.7.1/tower_http/)),
  but PocketBase's gzip threshold, CORS defaults, `Vary` handling and security
  headers are custom ([`apis/middlewares_gzip.go`](https://github.com/pocketbase/pocketbase/blob/master/apis/middlewares_gzip.go),
  [`apis/middlewares_cors.go`](https://github.com/pocketbase/pocketbase/blob/master/apis/middlewares_cors.go));
  verify response headers in replay tests.
- **Unknown token rejection.** PocketBase ignores invalid/expired tokens while
  loading auth, then rejects any request that *had* an `Authorization` token
  but no loaded auth record at priority 9999 with 401
  ([`apis/middlewares.go`](https://github.com/pocketbase/pocketbase/blob/master/apis/middlewares.go)).
  An axum middleware must replicate this ordering, including the optional
  case-insensitive `Bearer ` prefix.
- **Base path / SPA fallback.** Beszel serves `/static/` and `/assets/` from
  embedded `dist` with `Cache-Control: public, max-age=2592000`, rewrites
  `index.html` (`./` → `BASE_PATH`, injects `BESZEL` info), returns HTML with
  200 only for known app routes and 404 otherwise ([`internal/hub/server_production.go`](https://github.com/henrygd/beszel/blob/main/internal/hub/server_production.go)).
  Implement as an axum `fallback` handler, not `ServeDir` (assets are
  embedded; see §9).
- **SSE and graceful shutdown.** axum's `Sse` sets `Content-Type:
  text/event-stream` and `Cache-Control: no-cache`
  ([source](https://docs.rs/axum/0.8.9/src/axum/response/sse.rs.html)), while
  PocketBase sets `no-store` and `X-Accel-Buffering: no`
  ([`apis/realtime.go`](https://github.com/pocketbase/pocketbase/blob/master/apis/realtime.go)).
  Override headers. Open SSE streams must be cancelled by a shutdown signal,
  otherwise `with_graceful_shutdown` waits on them; see §5.

---

## 2. SQLite access

### Recommendation

[`sqlx` 0.9.1](https://docs.rs/sqlx/0.9.1/sqlx/) — MIT OR Apache-2.0,
released 2026-11-18, repository
[launchbadge/sqlx](https://github.com/launchbadge/sqlx) (pushed 2026-12-20).
Use `default-features = false` and enable `runtime-tokio`, `sqlite-bundled`,
`migrate`, `json` (and `chrono` or `time` for timestamp types). The
`sqlite-bundled` feature enables `sqlx-sqlite/bundled` → `libsqlite3-sys/bundled`
([sqlx feature table](https://docs.rs/crate/sqlx/0.9.1/features),
[`sqlx-sqlite` Cargo.toml](https://docs.rs/crate/sqlx-sqlite/0.9.1/source/Cargo.toml)).
Note `sqlx` 0.9.1 declares `rust-version = "1.94.0"`
([Cargo.toml](https://docs.rs/crate/sqlx/0.9.1/source/Cargo.toml)); the
current local toolchain is rustc 1.100.0.

Why sqlx over rusqlite here: the hub is async, needs a connection pool and
transactions, and sqlx gives a Tokio-native pool, bundled SQLite and embedded
migrations in one crate. The rusqlite path requires a sync→async bridge and
the current migration crates pin older rusqlite versions (see below).

### Bundled SQLite and "CGO-free"

- Rust has no CGO; both `sqlx-sqlite` and `rusqlite` link the SQLite C library
  through `libsqlite3-sys`. With `bundled`/`sqlite-bundled`,
  `libsqlite3-sys` compiles the vendored SQLite C sources and statically links
  them, so the output is a single binary but the **build requires a C compiler**
  (`cc`/clang) ([sqlx README](https://github.com/launchbadge/sqlx#readme),
  [rusqlite README](https://github.com/rusqlite/rusqlite#readme)). `sqlx`
  explicitly notes SQLite is the one place it uses `unsafe` FFI
  ([sqlx README Safety](https://github.com/launchbadge/sqlx#safety)); there is
  no pure-Rust SQLite in either crate.
- `rusqlite` 0.44.0's `bundled` feature currently vendors SQLite 3.55.0 via
  `libsqlite3-sys` 0.41.0 ([rusqlite README](https://github.com/rusqlite/rusqlite#readme),
  [`Cargo.toml.orig`](https://docs.rs/crate/rusqlite/0.44.0/source/Cargo.toml.orig)).
- SQLCipher is not needed: do not enable `bundled-sqlcipher*`/`sqlcipher` on
  rusqlite ([rusqlite features](https://docs.rs/crate/rusqlite/0.44.0/features)).
  `sqlx`'s `sqlite` feature is a superset of `sqlite-bundled` (it also enables
  deserialize/load-extension/unlock-notify), so `sqlite-bundled` is the
  smaller choice ([features](https://docs.rs/crate/sqlx/0.9.1/features)).

### Pragmas: PocketBase vs sqlx defaults

PocketBase opens SQLite (modernc.org/sqlite, pure Go) with:
`busy_timeout(10000)`, `journal_mode(WAL)`, `journal_size_limit(200000000)`,
`synchronous(NORMAL)`, `foreign_keys(ON)`, `temp_store(MEMORY)`,
`cache_size(-32000)`, `_defensive=1`; `busy_timeout` must be first so the
connection blocks before WAL is set ([`core/db_connect.go`](https://github.com/pocketbase/pocketbase/blob/master/core/db_connect.go)).
It keeps two pools: a concurrent pool (default max 120 open / 15 idle) for
reads and a non-concurrent pool with **1 connection** for writes/transactions
([`core/base.go`](https://github.com/pocketbase/pocketbase/blob/master/core/base.go),
[`core/db_tx.go`](https://github.com/pocketbase/pocketbase/blob/master/core/db_tx.go)).

`SqliteConnectOptions` defaults differ in several ways
([docs](https://docs.rs/sqlx/0.9.1/sqlx/sqlite/struct.SqliteConnectOptions.html)):

- `journal_mode` is **not set** by default (SQLite default is `DELETE`); call
  `.journal_mode(SqliteJournalMode::Wal)`. Changing journal mode requires an
  exclusive lock and can fail with `database is locked` if another connection
  is active ([docs](https://docs.rs/sqlx/0.9.1/sqlx/sqlite/struct.SqliteConnectOptions.html#method.journal_mode)).
- `synchronous` defaults to `FULL`; set `.synchronous(SqliteSynchronous::Normal)`
  to match PocketBase.
- `busy_timeout` defaults to 5 s; set `.busy_timeout(Duration::from_secs(10))`.
- `foreign_keys` defaults to **ON** (same as PocketBase).
- `create_if_missing` defaults to **false**; set `.create_if_missing(true)`.
- Use `.pragma("journal_size_limit", "200000000")`,
  `.pragma("temp_store", "MEMORY")`, `.pragma("cache_size", "-32000")` for the
  rest. `_defensive=1` is a modernc driver DSN parameter
  ([`core/db_connect.go`](https://github.com/pocketbase/pocketbase/blob/master/core/db_connect.go));
  check whether it needs an equivalent SQLite C configuration rather than
  assuming a pragma.

### Concurrency, pooling, transactions

- sqlx uses one background worker thread per SQLite connection and channels,
  so blocking SQLite API calls do not block the Tokio executor
  ([`SqliteConnection` docs](https://docs.rs/sqlx-sqlite/0.9.1/sqlx_sqlite/struct.SqliteConnection.html)).
  Pool defaults: `max_connections = 10`, `acquire_timeout = 30s`,
  `idle_timeout = 10min`, `max_lifetime = 30min`
  ([`PoolOptions` source](https://docs.rs/sqlx-core/0.9.1/src/sqlx_core/pool/options.rs.html)).
- SQLite allows one writer at a time. Mirror PocketBase: a **read pool** for
  `SELECT`s and a **write pool with `max_connections(1)`** for all
  writes/transactions (or a single writer connection behind a mutex). This
  avoids `SQLITE_BUSY` between the hub's own writers.
- `Pool::begin()` uses `BEGIN` (deferred) by default; for write transactions
  that may first read and then write while another process/connection commits,
  use `Pool::begin_with("BEGIN IMMEDIATE")` / `Connection::begin_with`
  ([`Connection::begin_with` docs](https://docs.rs/sqlx/0.9.1/sqlx/trait.Connection.html),
  [`Pool::begin_with` source](https://docs.rs/sqlx-core/0.9.1/src/sqlx_core/pool/mod.rs.html)).
  A dropped `Transaction` rolls back; nested transactions become
  `SAVEPOINT _sqlx_savepoint_N`; `commit()` must be called explicitly
  ([transaction source](https://docs.rs/sqlx-core/0.9.1/src/sqlx_core/transaction.rs.html)).
- Keep the periodic maintenance PocketBase does: WAL checkpoint/`PRAGMA
  optimize` and expired OTP cleanup ([`core/base.go`](https://github.com/pocketbase/pocketbase/blob/master/core/base.go),
  [`core/otp_model.go`](https://github.com/pocketbase/pocketbase/blob/master/core/otp_model.go)).

### Compile-time checks and dynamic queries

- `sqlx::query!` / `query_as!` validate SQL at build time against a database
  named by `DATABASE_URL`, or against a checked-in `.sqlx` offline cache
  ([query! docs](https://docs.rs/sqlx/0.9.1/sqlx/macro.query.html), [sqlx
  README](https://github.com/launchbadge/sqlx#compile-time-checked-queries)).
  Offline mode is always enabled in 0.9 ([README](https://github.com/launchbadge/sqlx#sqlite)).
  For this port, compile-time checks are useful only for fixed internal
  tables; the PocketBase collections API is schema-dynamic, so most access
  uses runtime `sqlx::query` / `query_as` / `query_scalar` (generic over
  `FromRow`, [source](https://docs.rs/sqlx-core/0.9.1/src/sqlx_core/query_as.rs.html)).
- In sqlx 0.9, `query()` takes `impl SqlSafeStr`: only `&'static str`
  implements it natively. Dynamically constructed SQL must go through
  `QueryBuilder` or `AssertSqlSafe(...)` after auditing for injection
  ([`sql_str.rs` source](https://docs.rs/sqlx-core/0.9.1/src/sqlx_core/sql_str.rs.html)).
  `QueryBuilder<Sqlite>` has `push` (trusted fragments only) and `push_bind`
  (bind values) and `push_values` (bulk insert); SQLite's bind-variable limit
  is noted as 32766 ([`QueryBuilder` docs](https://docs.rs/sqlx/0.9.1/sqlx/query_builder/struct.QueryBuilder.html)).

### Go/PocketBase-style dynamic filters and queries

PocketBase's `filter`/`sort`/`expand`/`fields` are its own grammar, not SQL:
filter supports `= != > >= < <= ~ !~` plus `?`-prefixed any-of operators,
parentheses, `&&`, `||`, `//` comments, nested/relation fields, and match-all
vs any-of semantics; sort supports `-`/`+`, `@random`, `@rowid`; `expand`
nests up to 6 levels; `fields` supports `*` and `:excerpt(...)` ([API records
docs](https://pocketbase.io/docs/api-records/), [API rules and filters
docs](https://pocketbase.io/docs/api-rules-and-filters/)). There is no
maintained Rust crate implementing PocketBase/fexpr expressions. Plan to:

1. Parse the subset Beszel/the UI uses with a small lexer + Pratt parser
   (matching PocketBase's operator precedence and quoting), validate every
   field name against the collection schema, and compile the AST to SQL using
   `QueryBuilder::push_bind` for values (quoted/whitelisted identifiers only).
   `sea-query` 1.0.2 (MIT OR Apache-2.0, [crates.io](https://crates.io/crates/sea-query))
   is a general dynamic query builder if you want one, but it does not remove
   the need for the PocketBase filter parser.
2. Implement collection rules (`listRule`/`viewRule`/…) as an evaluator over
   the same AST plus request context: `@request.auth.*`, `@request.body.*`,
   `:changed`/`:length` modifiers and relation lookups such as
   `users.id ?= @request.auth.id` are used by Beszel's collection setup
   ([`internal/hub/collections.go`](https://github.com/henrygd/beszel/blob/main/internal/hub/collections.go)).
   `:changed` needs the pre-update record and cannot be a pure SQL predicate.
3. Preserve PocketBase storage conventions where the API exposes them: record
   IDs are 15 chars from `[a-z0-9]` ([`core/db.go`](https://github.com/pocketbase/pocketbase/blob/master/core/db.go)),
   not UUIDs; `created`/`updated` are UTC strings formatted
   `YYYY-MM-DD HH:MM:SS.mmmZ` ([`tools/types/datetime.go`](https://github.com/pocketbase/pocketbase/blob/master/tools/types/datetime.go)).
   The existing `beszel_data/data.db` also has PocketBase's own tables
   (`_collections`, `_params`, `_migrations`, `_otps`, `_mfas`,
   `_externalAuths`, `_authOrigins`, `_superusers`) ([`migrations/1640988000_init.go`](https://github.com/pocketbase/pocketbase/blob/master/migrations/1640988000_init.go));
   ADR-004's importer must read these rather than treating the file as a
   fresh Rust schema.

### rusqlite alternative (not selected)

[`rusqlite` 0.44.0](https://docs.rs/rusqlite/0.44.0/rusqlite/) — MIT, released
2026-12-10, repository [rusqlite/rusqlite](https://github.com/rusqlite/rusqlite)
(pushed 2026-12-26). It is synchronous; wrap it in `tokio::task::spawn_blocking`
or use [`tokio-rusqlite` 0.11.0](https://crates.io/crates/tokio-rusqlite) /
[`deadpool-sqlite` 0.15.0](https://crates.io/crates/deadpool-sqlite). It has
`pragma_update`/`pragma_update_and_check` and `transaction()` APIs
([docs](https://docs.rs/rusqlite/0.44.0/rusqlite/)), and `bundled` compiles
SQLite 3.55.0, but has no mature compile-time SQL checking (the
`rusqlite-macros` feature is marked WIP in `Cargo.toml.orig`).

Migration-crate compatibility is the blocker: `rusqlite_migration` 2.9.0
depends on `rusqlite 0.43.0` ([Cargo.toml](https://docs.rs/crate/rusqlite_migration/2.9.0/source/Cargo.toml)),
and `refinery-core` 0.10.0 accepts `rusqlite >= 0.23, <= 0.40`
([Cargo.toml](https://docs.rs/crate/refinery-core/0.10.0/source/Cargo.toml)).
Using latest rusqlite 0.44 with either would pull a second rusqlite version
and make `Connection` types incompatible. If rusqlite is chosen later, pin
rusqlite 0.43 with `rusqlite_migration` 2.9, or rusqlite ≤0.40 with refinery.

---

## 3. Migrations

### Recommendation

Use **`sqlx::migrate!`** (with sqlx 0.9.1). It embeds SQL files at compile
time, tracks them in `_sqlx_migrations`, and refuses to run if an applied
migration's checksum changed or a previous migration is dirty
([`migrate!` docs](https://docs.rs/sqlx/0.9.1/sqlx/macro.migrate.html),
[migrator source](https://docs.rs/sqlx-core/0.9.1/src/sqlx_core/migrate/migrator.rs.html)).
For SQLite, each migration and its bookkeeping run in one transaction unless
the file starts with `-- no-transaction`
([`sqlx-sqlite/src/migrate.rs`](https://docs.rs/sqlx-sqlite/0.9.1/src/sqlx_sqlite/migrate.rs.html)).
Filenames must be `<VERSION>_<DESCRIPTION>.sql` with a positive integer
version ([source](https://docs.rs/sqlx-core/0.9.1/src/sqlx_core/migrate/source.rs.html)).

Traps:

- **SQLite migration locking is a no-op** in sqlx (`lock()`/`unlock()` return
  `Ok(())`, [source](https://docs.rs/sqlx-sqlite/0.9.1/src/sqlx_sqlite/migrate.rs.html)),
  so run migrations once before serving and ensure only one process runs them.
- **Existing PocketBase database (ADR-004).** PocketBase tracks its own
  migrations in `_migrations (file VARCHAR PRIMARY KEY, applied INTEGER)`
  ([`core/migrations_runner.go`](https://github.com/pocketbase/pocketbase/blob/master/core/migrations_runner.go)),
  and its schema is driven by Go code and `_collections`. `sqlx::migrate!`
  will create a separate `_sqlx_migrations` table and cannot adopt the
  PocketBase history directly. The importer must detect an existing
  PocketBase DB, transform/import data into the Rust schema, and mark the
  corresponding sqlx migration(s) applied (or use `Migrator::skip`/a baseline
  migration), all in one transaction, before any normal migration runs.
- **Filename/line-ending checksums.** Migration checksums include line endings
  unless configured otherwise; add `.gitattributes` with `*.sql text eol=lf`
  or configure ignored characters ([`migrate!` docs](https://docs.rs/sqlx/0.9.1/sqlx/macro.migrate.html)).
- `sqlx::migrate!()` paths are relative to `Cargo.toml`, not the source file
  ([docs](https://docs.rs/sqlx/0.9.1/sqlx/macro.migrate.html)).

### Alternatives

- [`refinery` 0.10.0](https://docs.rs/refinery/0.10.0/refinery/) — MIT,
  released 2026-10-02, repository [rust-db/refinery](https://github.com/rust-db/refinery)
  (pushed 2026-12-08). SQL-file or Rust-module migrations, `refinery_schema_history`
  table, checksum/divergent/missing validation, per-migration transaction by
  default or grouped with `set_grouped(true)`; it has no down migrations by
  design (write a new forward migration) ([README](https://github.com/rust-db/refinery#readme)).
  It does not support SQLx as a driver directly — its README says to use a
  `Config` plus the rusqlite driver ([README](https://github.com/rust-db/refinery#readme)).
  Its rusqlite range tops out at 0.40, so it is not a fit with current
  rusqlite/sqlx.
- [`rusqlite_migration` 2.9.0](https://docs.rs/rusqlite_migration/2.9.0/rusqlite_migration/)
  — Apache-2.0, released 2026-11-23, repository
  [cljoly/rusqlite_migration](https://github.com/cljoly/rusqlite_migration)
  (pushed 2026-12-24). Simple `Migrations::new(vec![M::up(...)])` +
  `to_latest(&mut conn)`, `validate()`; tracks state in SQLite's
  `PRAGMA user_version` instead of a table, which is fast but has a hard
  constraint: anything else changing `user_version` puts it in an unspecified
  state ([README](https://github.com/cljoly/rusqlite_migration#readme)). It
  depends on rusqlite 0.43.0 ([Cargo.toml](https://docs.rs/crate/rusqlite_migration/2.9.0/source/Cargo.toml)).

---

## 4. Passwords, sessions/JWT, OAuth2/OIDC

### Password hashing

Recommendation: [`bcrypt` 0.19.3](https://docs.rs/bcrypt/0.19.3/bcrypt/) — MIT,
released 2026-07-27, repository [Keats/rust-bcrypt](https://github.com/Keats/rust-bcrypt)
(pushed 2026-07-27; Cargo.toml marks it `passively-maintained`).

What PocketBase does:

- Password fields hash with Go `golang.org/x/crypto/bcrypt` at the field's
  `Cost`, falling back to `bcrypt.DefaultCost` (10 in Go) and verify with
  `bcrypt.CompareHashAndPassword` ([`core/field_password.go`](https://github.com/pocketbase/pocketbase/blob/master/core/field_password.go),
  [Go bcrypt docs](https://pkg.go.dev/golang.org/x/crypto/bcrypt)).
  Existing hashes are `$2a$10$...`.
- Go `GenerateFromPassword` rejects passwords longer than **72 bytes** with
  `ErrPasswordTooLong` ([Go bcrypt source](https://cs.opensource.google/go/x/crypto/+/master:bcrypt/bcrypt.go));
  PocketBase's field validation counts runes and caps at 71 characters by
  default, so multi-byte passwords can pass validation and then fail hashing
  ([`field_password.go`](https://github.com/pocketbase/pocketbase/blob/master/core/field_password.go)).
  Beszel's first-user endpoint explicitly rejects `len(password) > 72` bytes
  ([`internal/users/users.go`](https://github.com/henrygd/beszel/blob/main/internal/users/users.go)).
- Rust `bcrypt::verify` accepts `$2a$`, `$2b$`, `$2x$` and `$2y$` hashes and
  compares in constant time ([source](https://docs.rs/bcrypt/0.19.3/src/bcrypt/lib.rs.html));
  it can verify existing Go `$2a$` hashes directly.
- **Trap:** `bcrypt::DEFAULT_COST` is **12**, not 10
  ([source](https://docs.rs/bcrypt/0.19.3/src/bcrypt/lib.rs.html)); pass cost
  10 explicitly for new hashes to match PocketBase/Go. **Trap:** Rust
  `bcrypt::hash` and `verify` silently truncate at 72 bytes, whereas Go's
  `GenerateFromPassword` errors above 72 bytes; `non_truncating_hash` rejects
  `>= 72` bytes (an off-by-one vs Go's `> 72`) ([source](https://docs.rs/bcrypt/0.19.3/src/bcrypt/lib.rs.html)).
  Enforce the `> 72` byte check in the application layer before hashing, and
  use normal `verify` for compatibility with Go's `CompareHashAndPassword`.
- bcrypt is CPU-bound and the crate has no Tokio feature (features are
  `std`/`zeroize`/`alloc`, [Cargo.toml](https://docs.rs/crate/bcrypt/0.19.3/source/Cargo.toml));
  run `hash`/`verify` inside `tokio::task::spawn_blocking` (as the crate docs
  also suggest for blocking work in general via Tokio's API).

### Sessions / JWT

Recommendation: [`jsonwebtoken` 12.0.0](https://docs.rs/jsonwebtoken/12.0.0/jsonwebtoken/)
— MIT, released 2026-11-13, repository
[Keats/jsonwebtoken](https://github.com/Keats/jsonwebtoken) (pushed
2026-12-05).

PocketBase's auth model (what the Rust hub must reproduce):

- **Stateless HS256 JWTs, no session store and no logout endpoint** ([auth
  docs](https://pocketbase.io/docs/authentication/)). A request is
  authenticated by `Authorization: TOKEN` or `Authorization: Bearer TOKEN`
  (prefix optional and case-insensitive) ([`apis/middlewares.go`](https://github.com/pocketbase/pocketbase/blob/master/apis/middlewares.go)).
- Auth token claims: `type: "auth"`, `id`, `collectionId`, `refreshable`
  (true for login tokens, false for static/impersonate/API-key tokens), and
  `exp` (Unix seconds); signing key is `record.tokenKey + collection.authToken.secret`
  ([`core/record_tokens.go`](https://github.com/pocketbase/pocketbase/blob/master/core/record_tokens.go),
  [`tools/security/jwt.go`](https://github.com/pocketbase/pocketbase/blob/master/tools/security/jwt.go)).
  Default `authToken` duration is 432000 s (5 days), secret is 50 random
  alphanumerics; `tokenKey` is a 50-char autogenerated field
  ([`core/collection_model_auth_options.go`](https://github.com/pocketbase/pocketbase/blob/master/core/collection_model_auth_options.go),
  [`core/collection_model.go`](https://github.com/pocketbase/pocketbase/blob/master/core/collection_model.go)).
- Verification tokens, password-reset tokens, email-change tokens and file
  tokens are also HS256 JWTs, with `type` set to `verification` /
  `passwordReset` / `emailChange` / `file`, `id`, `collectionId`, optional
  `email`/`newEmail`, and a different per-purpose secret
  ([`core/record_tokens.go`](https://github.com/pocketbase/pocketbase/blob/master/core/record_tokens.go)).
- Changing the password (reset/confirm) or rotating `tokenKey` invalidates all
  existing tokens; `auth-refresh` only reissues when `refreshable` is true
  ([`apis/record_auth_refresh.go`](https://github.com/pocketbase/pocketbase/blob/master/apis/record_auth_refresh.go)).
  Beszel's API-key create/revoke endpoints rely on this: static tokens have
  `refreshable=false`, and revoke rotates `tokenKey` and returns a new session
  token ([`internal/hub/api_keys.go`](https://github.com/henrygd/beszel/blob/main/internal/hub/api_keys.go)).
- Collection `authRule` is checked before returning an auth response
  ([`apis/record_helpers.go`](https://github.com/pocketbase/pocketbase/blob/master/apis/record_helpers.go)).

`jsonwebtoken` traps:

- **Crypto provider feature is required.** `default = ["use_pem"]` only; you
  must enable exactly one of `rust_crypto` or `aws_lc_rs`, or install a
  custom `CryptoProvider` before signing/verifying ([README](https://github.com/Keats/jsonwebtoken#installation),
  [`CryptoProvider` docs](https://docs.rs/jsonwebtoken/12.0.0/jsonwebtoken/crypto/struct.CryptoProvider.html)).
  Prefer `default-features = false, features = ["rust_crypto"]` for a
  pure-Rust HMAC/SHA2 build (HS256 only; no PEM needed).
- **Default leeway is 60 seconds** and `validate_aud` defaults to true;
  `required_spec_claims` defaults to `{"exp"}` ([`Validation` docs](https://docs.rs/jsonwebtoken/12.0.0/jsonwebtoken/struct.Validation.html)).
  PocketBase parses with `jwt.NewParser(jwt.WithValidMethods([]string{"HS256"}))`
  and no leeway ([`tools/security/jwt.go`](https://github.com/pocketbase/pocketbase/blob/master/tools/security/jwt.go)),
  so set `validation.leeway = 0` and keep HS256-only validation. Tokens have
  no `aud`/`iss`, so audience validation is a no-op unless you add it.
- JWT header defaults: `Header::default()`/`Header::new(Algorithm::HS256)`
  sets `typ: "JWT"`, matching Go `jwt.NewWithClaims` ([header source](https://docs.rs/jsonwebtoken/12.0.0/src/jsonwebtoken/header.rs.html));
  tokens are verified by signature, not byte-identical JSON encoding, so
  claim ordering differences are harmless. Do keep the exact claim names and
  `type` value `"auth"` (the current source uses `"auth"`, not the older
  `"authRecord"` shown in some docs examples).

### OAuth2 / OIDC

Recommendation:

- [`oauth2` 5.0.0](https://docs.rs/oauth2/5.0.0/oauth2/) — MIT OR Apache-2.0,
  released 2025-01-21, repository [ramosbugs/oauth2-rs](https://github.com/ramosbugs/oauth2-rs)
  (pushed 2026-12-06) — for authorization-code + PKCE URL building and token
  exchange. `PkceCodeChallenge::new_random_sha256()`,
  `authorize_url(CsrfToken::new_random)`, and
  `exchange_code(...).set_pkce_verifier(...)` are documented
  ([crate docs](https://docs.rs/oauth2/5.0.0/oauth2/)).
- [`openidconnect` 4.1.0](https://docs.rs/openidconnect/4.1.0/openidconnect/) —
  MIT, released 2026-10-31, repository
  [ramosbugs/openidconnect-rs](https://github.com/ramosbugs/openidconnect-rs)
  (pushed 2026-12-06) — only if/when you want discovery-based OIDC
  (`CoreProviderMetadata::discover_async`, JWKS, ID-token verification)
  ([crate docs](https://docs.rs/openidconnect/4.1.0/openidconnect/)).
- [`reqwest` 0.13.5](https://docs.rs/reqwest/0.13.5/reqwest/) — MIT OR
  Apache-2.0, released 2026-09-08 — for provider userinfo/JWKS calls, but note
  `oauth2` 5.0 / `openidconnect` 4.1 document `reqwest` 0.12 in their HTTP
  client examples ([oauth2 docs](https://docs.rs/oauth2/5.0.0/oauth2/),
  [openidconnect docs](https://docs.rs/openidconnect/4.1.0/openidconnect/)).
  Use their re-exported `oauth2::reqwest` / `openidconnect::reqwest` client
  (or implement their `AsyncHttpClient` trait) to avoid a reqwest version
  mismatch, and configure `redirect::Policy::none()` to avoid SSRF, as both
  crates warn ([oauth2 docs](https://docs.rs/oauth2/5.0.0/oauth2/#security-warning),
  [openidconnect docs](https://docs.rs/openidconnect/4.1.0/openidconnect/#security-warning)).

What PocketBase's auth API expects (must be matched exactly):

- `GET /api/collections/{collection}/auth-methods` returns
  `password {enabled, identityFields}`, `oauth2 {enabled, providers[{name,
  displayName, logo, state, authURL, authUrl (deprecated), codeVerifier,
  codeChallenge, codeChallengeMethod}]}`, `mfa {enabled, duration}`,
  `otp {enabled, duration}`, plus legacy `authProviders`,
  `usernamePassword`, `emailPassword` ([source](https://github.com/pocketbase/pocketbase/blob/master/apis/record_auth_methods.go),
  [API docs](https://pocketbase.io/docs/api-records/#list-auth-methods)).
  `state` is a random 30-char string; when the provider uses PKCE,
  `codeVerifier` is random 43 chars, `codeChallenge` is S256, and the auth
  URL includes `code_challenge`/`code_challenge_method` and ends with an empty
  `&redirect_uri=` for the client to append its redirect URL
  ([source](https://github.com/pocketbase/pocketbase/blob/master/apis/record_auth_methods.go)).
- `POST /api/collections/{collection}/auth-with-oauth2` accepts `provider`,
  `code`, `codeVerifier`, `redirectUrl` (the source also accepts legacy
  `redirectUrl`; docs use `redirectUrl`), optional `createData`; returns
  `{token, record, meta}` with OAuth2 user info and `isNew` ([source](https://github.com/pocketbase/pocketbase/blob/master/apis/record_auth_with_oauth2.go),
  [API docs](https://pocketbase.io/docs/api-records/#auth-with-oauth2)).
- Provider config is per collection in `oauth2.providers`: `name`, `clientId`,
  `clientSecret`, `authURL`, `tokenURL`, `userInfoURL`, `displayName`, optional
  `pkce` override, `extra` map; provider names resolve through a registry
  (`oidc`, `oidc2`, `oidc3`, `github`, `google`, `microsoft`, …) with
  hardcoded endpoints/scopes/user-field mappings
  ([`core/collection_model_auth_options.go`](https://github.com/pocketbase/pocketbase/blob/master/core/collection_model_auth_options.go),
  [`tools/auth/auth.go`](https://github.com/pocketbase/pocketbase/blob/master/tools/auth/auth.go),
  [`tools/auth/github.go`](https://github.com/pocketbase/pocketbase/blob/master/tools/auth/github.go)).
- The OIDC provider does **not** do discovery by default: it uses configured
  auth/token/userInfo URLs, scopes `openid email profile`, PKCE enabled,
  fetches userinfo if `userInfoURL` is set, otherwise parses `id_token`
  claims and validates `exp`/`iat`/`aud` with 5-minute leeway (override
  `PB_ID_TOKEN_LEEWAY`), optional `issuers` extra, and optional `jwksURL`
  signature validation; without `jwksURL` the ID token is parsed unverified
  ([`tools/auth/oidc.go`](https://github.com/pocketbase/pocketbase/blob/master/tools/auth/oidc.go)).
- The "all-in-one" OAuth2 popup flow uses the realtime SSE connection:
  `GET/POST /api/oauth2-redirect` receives `state`/`code`, looks up the
  realtime client whose id equals `state`, checks the redirect IP against the
  SSE connection IP (confirmation page if different), rate-limits confirm to
  3 attempts/180 s, sends the code on the `@oauth2` subscription topic, and
  returns an HTML success/failure page; `POST /api/oauth2-redirect/confirm`
  handles the confirmation ([source](https://github.com/pocketbase/pocketbase/blob/master/apis/record_auth_with_oauth2_redirect.go),
  [auth docs](https://pocketbase.io/docs/authentication/#authenticate-with-oauth2)).
  Neither `oauth2` nor `openidconnect` implements this glue.

Recommendation details:

- Use `oauth2` for the OAuth2 code exchange and PKCE math, and port
  PocketBase's provider table (endpoints, scopes, PKCE default, user-info
  extraction) rather than relying on `openidconnect` discovery, because
  existing `_collections` rows store explicit URLs, not an issuer/discovery
  URL ([`collection_model_auth_options.go`](https://github.com/pocketbase/pocketbase/blob/master/core/collection_model_auth_options.go)).
- `openidconnect` is a reasonable add-on for a discovery/JWKS-strict OIDC mode,
  but note its example passes a `Nonce` to `id_token.claims(...)`
  ([docs](https://docs.rs/openidconnect/4.1.0/openidconnect/)), while
  PocketBase's auth-methods response has no nonce; you would have to add and
  store a nonce per login. Its docs also state it does not implement a
  complete OpenID Connect *Provider* — irrelevant here since the hub is a
  Relying Party.
- OTP and MFA are not covered by either crate; implement the PocketBase
  endpoints manually: `request-otp` returns `{otpId}` even for unknown emails
  (dummy random id), generates a numeric code of the collection's configured
  length, stores it in `_otps`, and `auth-with-otp` enforces an extra
  per-record 5 attempts/180 s limit and returns `{token, record}`; MFA returns
  401 `{mfaId}` and requires a second different method from `_mfas`
  ([`apis/record_auth_otp_request.go`](https://github.com/pocketbase/pocketbase/blob/master/apis/record_auth_otp_request.go),
  [`apis/record_auth_with_otp.go`](https://github.com/pocketbase/pocketbase/blob/master/apis/record_auth_with_otp.go),
  [`apis/record_helpers.go`](https://github.com/pocketbase/pocketbase/blob/master/apis/record_helpers.go),
  [auth docs](https://pocketbase.io/docs/authentication/#multi-factor-authentication)).
  Use `rand` 0.10.5 (MIT OR Apache-2.0, [crates.io](https://crates.io/crates/rand))
  or `getrandom` for cryptographically secure codes; PocketBase's record-ID
  generator is explicitly *not* for security purposes ([`core/db.go`](https://github.com/pocketbase/pocketbase/blob/master/core/db.go)).

---

## 5. Realtime / SSE

Recommendation: axum's `Sse` response plus `tokio::sync::broadcast` (or
per-client `mpsc`), with a custom broker for PocketBase's protocol.

- axum: `Sse::new(stream)` accepts a `TryStream<Ok = Event>`; `Event` has
  `.event(name)`, `.data(...)`, `.id(...)`, `.retry(...)`, `.comment(...)`;
  `KeepAlive::default()` is a `:\n\n` comment every 15 s; `Sse` sets
  `Content-Type: text/event-stream` and `Cache-Control: no-cache`
  ([sse docs](https://docs.rs/axum/0.8.9/axum/response/sse/index.html),
  [source](https://docs.rs/axum/0.8.9/src/axum/response/sse.rs.html)).
- `tokio::sync::broadcast` is a bounded ring buffer; capacity is rounded up to
  the next power of two; slow receivers get `RecvError::Lagged(n)` and stay
  subscribed (messages dropped), not disconnected
  ([broadcast docs](https://docs.rs/tokio/1.55.0/tokio/sync/broadcast/index.html)).
  Convert a receiver with `tokio_stream::wrappers::BroadcastStream`
  ([`Receiver` docs](https://docs.rs/tokio/1.55.0/tokio/sync/broadcast/struct.Receiver.html),
  [tokio-stream](https://docs.rs/tokio-stream/0.1.19/tokio_stream/)).

PocketBase protocol details to match:

- `GET /api/realtime` opens SSE with `Content-Type: text/event-stream`,
  `Cache-Control: no-store`, `X-Accel-Buffering: no`, disables the write
  deadline, and immediately sends `event: PB_CONNECT` with
  `data: {"clientId":"..."}`; client IDs are 40 random chars; idle timeout is
  5 minutes and max connection lifetime 30 minutes ([`apis/realtime.go`](https://github.com/pocketbase/pocketbase/blob/master/apis/realtime.go),
  [`tools/subscriptions/client.go`](https://github.com/pocketbase/pocketbase/blob/master/tools/subscriptions/client.go),
  [API realtime docs](https://pocketbase.io/docs/api-realtime/)).
- `POST /api/realtime` takes `clientId` and `subscriptions` (0–1000 entries,
  each up to 2500 chars), authenticates the SSE client from the `Authorization`
  header, only allows guest→auth upgrades (different auth is 403), replaces
  all previous subscriptions, and returns 204; clients must resubmit after
  reconnect ([`apis/realtime.go`](https://github.com/pocketbase/pocketbase/blob/master/apis/realtime.go),
  [API realtime docs](https://pocketbase.io/docs/api-realtime/)).
- Frames are written as `id:<eventId>\nevent:<name>\ndata:<json>\n\n` — no
  space after `:` — and flushed per message ([`tools/subscriptions/message.go`](https://github.com/pocketbase/pocketbase/blob/master/tools/subscriptions/message.go)).
  Topics are `collection/*`, `collection/recordId`, or custom topics with
  optional `?options={"query":...,"headers":...}` ([API realtime docs](https://pocketbase.io/docs/api-realtime/)).
- Record events are emitted for create/update/delete after checking the
  collection's ListRule/ViewRule per subscriber
  ([`apis/realtime.go`](https://github.com/pocketbase/pocketbase/blob/master/apis/realtime.go)).
- Beszel adds custom `rt_metrics` topics keyed by `system` query option,
  checks membership per broadcast, and deliberately drops a message for a
  client/subscription while a previous send is still blocked; PocketBase's
  client channel is unbuffered (`make(chan Message)`), so `Send` blocks until
  the SSE loop reads ([`internal/hub/systems/system_realtime.go`](https://github.com/henrygd/beszel/blob/main/internal/hub/systems/system_realtime.go),
  [`tools/subscriptions/client.go`](https://github.com/pocketbase/pocketbase/blob/master/tools/subscriptions/client.go)).

Semantic traps:

- axum writes a space after the colon (`id: ...`, `event: ...`, `data: ...`)
  ([source](https://docs.rs/axum/0.8.9/src/axum/response/sse.rs.html));
  EventSource clients accept both, but byte-exact SSE replay tests will differ.
  If raw frames matter, build the stream manually with `Body::from_stream` and
  write PocketBase's exact bytes.
- axum's default keep-alive comment prevents PocketBase's 5-minute idle
  timeout from ever firing. Do not use `KeepAlive` as-is; implement idle and
  max-lifetime timers in the stream (or disable keep-alive and close after the
  same timeouts).
- Override `Cache-Control` to `no-store` and add `X-Accel-Buffering: no`.
- `broadcast` drops old messages on lag instead of blocking the sender (like
  Beszel's drop-if-sending behavior, but with a different granularity). For
  exact per-client behavior, use a per-client `mpsc` with capacity 1 and
  `try_send`, or handle `Lagged` explicitly.
- OAuth2 redirect delivery uses an SSE topic `@oauth2` and the realtime
  client store (see §4); the broker must support this non-record topic and
  per-client auth/IP metadata.

---

## 6. Cron / scheduler

Recommendation: do **not** use `tokio-cron-scheduler` as-is. Either use
[`croner` 5.1.2](https://docs.rs/croner/5.1.2/croner/) (MIT, released
2026-12-23, repository
[hexagon/croner-rust](https://github.com/hexagon/croner-rust)) with a strict
parser configuration plus a small Tokio minute ticker, or port PocketBase's
own ~130-line 5-field parser for exact validation/error behaviour (flag the
hand-rolled parser per ADR-008).

PocketBase cron semantics:

- 5 space-separated fields (minute, hour, day-of-month, month, day-of-week)
  or macros `@yearly`, `@annually`, `@monthly`, `@weekly`, `@daily`,
  `@midnight`, `@hourly`; segments support `*`, ranges, lists and `*/n` or
  `a-b/n`; day-of-week is `0–6` with Sunday = 0
  ([`tools/cron/schedule.go`](https://github.com/pocketbase/pocketbase/blob/master/tools/cron/schedule.go)).
- Tick interval defaults to 1 minute, timezone UTC, aligned to the interval
  boundary; `runDue` checks minute/hour/day/month/day-of-week and runs due jobs
  fire-and-forget; `Add` replaces an existing job with the same id
  ([`tools/cron/cron.go`](https://github.com/pocketbase/pocketbase/blob/master/tools/cron/cron.go)).
- Beszel registers `delete old records` at `"8 * * * *"` and
  `create longer records` at `"*/10 * * * *"` ([`internal/hub/hub.go`](https://github.com/henrygd/beszel/blob/main/internal/hub/hub.go)).

Why not `tokio-cron-scheduler` / `cron`:

- [`tokio-cron-scheduler` 0.15.1](https://docs.rs/tokio-cron-scheduler/0.15.1/tokio_cron_scheduler/)
  — MIT/Apache-2.0, released 2025-10-28, repository
  [mvniekerk/tokio-cron-scheduler](https://github.com/mvniekerk/tokio-cron-scheduler)
  (pushed 2025-10-28). It parses with croner configured
  `Seconds::Required` ([source](https://docs.rs/tokio-cron-scheduler/0.15.1/src/tokio_cron_scheduler/job/mod.rs.html)),
  so PocketBase's 5-field `"8 * * * *"` fails to parse; you would have to
  translate to 6-field (prepend `0 `) and accept second-level ticking, a
  different DOM/DOW default and croner's extra syntax.
- [`cron` 0.17.0](https://docs.rs/cron/0.17.0/cron/) — MIT OR Apache-2.0,
  released 2026-06-18, repository [zslayton/cron](https://github.com/zslayton/cron)
  (pushed 2026-06-21). Parser only, and its `longhand` grammar requires
  seconds and optionally years (6–7 fields), so 5-field expressions fail
  ([source](https://docs.rs/cron/0.17.0/src/cron/parsing.rs.html)).
- `croner` 5.1.2 supports 5/6/7 fields, aliases, and explicit parser options:
  `CronParser::builder().seconds(Seconds::Disallowed).year(Year::Disallowed)`
  ([source](https://docs.rs/croner/5.1.2/src/croner/parser.rs.html)).
  Traps vs PocketBase: croner's default DOM/DOW relation is **OR** unless
  `dom_and_dow(true)` is set, while PocketBase's `IsDue` requires both
  fields to match; croner accepts extra modifiers (`L`, `W`, `#`, `?`, `+`)
  that PocketBase rejects; croner's default parser allows seconds unless
  configured. Configure it strictly and still validate that the expression
  only uses PocketBase-supported tokens, or port the PocketBase parser if
  replay needs exact error strings.

Implement the scheduler as a Tokio task that sleeps to the next minute
boundary in UTC, evaluates the parsed schedules, and `tokio::spawn`s due jobs
(matching `routine.FireAndForget`). Also port the internal PocketBase cron
jobs the hub relies on (e.g. rate-limiter cleanup at `"2 * * * *"`, OTP
cleanup at `"0 * * * *"`) ([`apis/middlewares_rate_limit.go`](https://github.com/pocketbase/pocketbase/blob/master/apis/middlewares_rate_limit.go),
[`core/otp_model.go`](https://github.com/pocketbase/pocketbase/blob/master/core/otp_model.go)).

---

## 7. Rate limiting

Recommendation: implement a small **custom fixed-window middleware** matching
PocketBase's rules rather than adopting `tower-governor` directly.

PocketBase's limiter:

- Settings `rateLimits { enabled, rules[{ label, audience, maxRequests,
  duration }], excludedIPs }`; defaults are disabled with rules `*:auth`
  2/3 s, `*:create` 20/5 s, `/api/batch` 3/1 s, `/api/` 300/10 s
  ([`core/settings_model.go`](https://github.com/pocketbase/pocketbase/blob/master/core/settings_model.go)).
  Beszel's migration enables limits and replaces the untouched defaults with
  a single `*:auth` 10 requests/60 s rule so bulk UI actions and agent traffic
  are not throttled ([`internal/migrations/1792483200_enable_request_limits.go`](https://github.com/henrygd/beszel/blob/main/internal/migrations/1792483200_enable_request_limits.go)).
- Labels are matched from collection name + action tags (e.g.
  `users:authWithPassword`, wildcard `*:authWithPassword`), method+path, and
  path; prefix rules end with `/`; audience is all, `@guest`, or `@auth`;
  superusers and excluded IPs bypass; the limiter is a **fixed window**
  (`available` resets when `now - start >= interval`, then decrements by 1),
  not a token bucket; the 429 message is
  `triggered rate limit rule: <rule JSON>` ([`apis/middlewares_rate_limit.go`](https://github.com/pocketbase/pocketbase/blob/master/apis/middlewares_rate_limit.go)).
- The limiter key is `e.RealIP()`: it reads configured
  `trustedProxy.headers` (last header value), takes the leftmost valid IP if
  `useLeftmostIP` is set, otherwise the rightmost valid IP, and falls back to
  `RemoteIP()` ([`core/event_request.go`](https://github.com/pocketbase/pocketbase/blob/master/core/event_request.go),
  [`core/settings_model.go`](https://github.com/pocketbase/pocketbase/blob/master/core/settings_model.go)).
  Limiter entries are cleaned by a cron job at `"2 * * * *"`.

[`tower-governor` 0.8.0](https://docs.rs/tower-governor/0.8.0/tower_governor/)
— MIT OR Apache-2.0, released 2025-08-14, repository
[benwis/tower-governor](https://github.com/benwis/tower-governor) (pushed
2025-08-14, so ~16 months without a push):

- Backed by `governor` 0.10.4 (MIT, [crates.io](https://crates.io/crates/governor)),
  which is a GCRA/token-bucket limiter with replenishment per period and
  burst, not a fixed window ([tower-governor docs](https://docs.rs/tower-governor/0.8.0/tower_governor/)).
- Defaults: 8-request burst, 1 token per 500 ms, peer IP key; `SmartIpKeyExtractor`
  reads `X-Forwarded-For`, `X-Real-IP`, `Forwarded` **without trusting only
  configured proxies** and picks the first IP, with a warning in its source
  ([key_extractor source](https://docs.rs/tower-governor/0.8.0/src/tower_governor/key_extractor.rs.html)).
- Default 429 body is plain text `"Too Many Requests! Wait for Ns"` with
  `x-ratelimit-after` and `retry-after` headers; a custom `error_handler` and
  custom `KeyExtractor` can reshape both ([errors source](https://docs.rs/tower-governor/0.8.0/src/tower_governor/errors.rs.html),
  [crate docs](https://docs.rs/tower-governor/0.8.0/tower_governor/)).
- It also has no notion of PocketBase route labels/audiences; you would wrap
  separate routers/layers per rule anyway.

So: use tower-governor only if approximate per-IP throttling is acceptable;
for PocketBase compatibility, port the fixed-window limiter into an axum
middleware (keyed by rule label + audience + IP, with the trusted-proxy
extractor and PocketBase's JSON 429 body). The implementation is small.

---

## 8. Validation / JSON handling

Recommendation:

- [`serde` 1.0.230](https://docs.rs/serde/1.0.230/serde/) — MIT OR Apache-2.0,
  released 2026-12-08, repository [serde-rs/serde](https://github.com/serde-rs/serde)
  (pushed 2026-12-08).
- [`serde_json` 1.0.157](https://docs.rs/serde_json/1.0.157/serde_json/) —
  MIT OR Apache-2.0, released 2026-12-07, repository
  [serde-rs/json](https://github.com/serde-rs/json).
- [`validator` 0.21.0](https://docs.rs/validator/0.21.0/validator/) — MIT,
  released 2026-07-27, repository [Keats/validator](https://github.com/Keats/validator)
  (pushed 2026-07-27) — enable the `derive` feature
  ([Cargo.toml](https://docs.rs/crate/validator/0.21.0/source/Cargo.toml)).

Use serde derives for fixed DTOs (settings, auth requests/responses, custom
`/api/beszel/*` payloads) and `serde_json::Value` / a dynamic `Record` map for
collection rows whose columns come from `_collections`. `validator` provides
derive-based `Validate`, built-in email/url/length/range/regex/required/
must_match rules and nested struct/list validation, returning
`ValidationErrors` keyed by field with `ValidationError { code, message,
params }` ([README](https://github.com/Keats/validator#readme),
[`types.rs`](https://docs.rs/validator/0.21.0/src/validator/types.rs.html)).

Semantic traps:

- **PocketBase JSON error shape.** Errors are `{status, message, data}` and
  validation errors under `data` are keyed by field with `code`/`message`/
  optional `params` (e.g. `validation_required`,
  `validation_min_text_constraint`, `validation_max_text_constraint`,
  `validation_is_email`) ([API records docs](https://pocketbase.io/docs/api-records/),
  [`apis/record_auth_with_password.go`](https://github.com/pocketbase/pocketbase/blob/master/apis/record_auth_with_password.go)).
  `validator`'s default codes/messages and `ValidationErrors` structure are
  not PocketBase's; map each rule to the PocketBase code/message/params in
  your error formatter, and add custom validators where needed (for example
  the password byte-length check above).
- **Datetime format.** PocketBase serializes `types.DateTime` as
  `"2006-01-02 15:04:05.000Z"` in UTC (space, 3-digit milliseconds, `Z`), not
  RFC 3339 ([`tools/types/datetime.go`](https://github.com/pocketbase/pocketbase/blob/master/tools/types/datetime.go)).
  serde/chrono defaults differ; write custom `Serialize`/`Deserialize`.
- **Presence vs zero/null.** Go's `omitempty`/zero values and PocketBase's
  PATCH semantics (omitted field = unchanged) do not map cleanly to
  `Option<T>` (which conflates missing and `null`). For PATCH bodies, parse
  into a map/`Value` or use `Option<Option<T>>` plus explicit field tracking.
- **JSON writer differences.** PocketBase's router writes with Go
  `encoding/json/v2` `MarshalWrite` using `AllowDuplicateNames(true)` and
  `AllowInvalidUTF8(true)`, compact output, no trailing newline
  ([`tools/router/event.go`](https://github.com/pocketbase/pocketbase/blob/master/tools/router/event.go)).
  `serde_json`'s default map is a `BTreeMap` (sorted keys) unless
  `preserve_order` is enabled ([features](https://docs.rs/crate/serde_json/1.0.157/features)),
  and it rejects duplicate object keys/invalid UTF-8 differently. ADR-005
  compares JSON semantics, so normalize before diffing; if byte-level output
  is compared, emit structs with explicit field order and test escaping/number
  formatting against recordings.
- **Content-type acceptance.** PocketBase binds JSON or `multipart/form-data`
  and query/form parameters on many endpoints ([API records docs](https://pocketbase.io/docs/api-records/));
  serde/axum `Json` alone only handles `application/json` (see §1).
- **Email validation.** `validator`'s `email` rule uses an HTML5 regex and
  intentionally rejects some esoteric addresses ([README](https://github.com/Keats/validator#email));
  PocketBase uses ozzo's `is.EmailFormat`. Edge-case differences will surface
  in auth/collection tests; align the validator if needed.

---

## 9. Static assets embedding

Recommendation: [`rust-embed` 8.14.0](https://docs.rs/rust-embed/8.14.0/rust_embed/)
— MIT, released 2026-11-11, repository [pyrossh/rust-embed](https://pyrossh.dev/repos/rust-embed)
(Cargo.toml marks it `passively-maintained`, but releases are current).

- `#[derive(Embed)] #[folder = ".../dist/"]` generates `Asset::get(path) ->
  Option<EmbeddedFile>` and `Asset::iter()`; in release (or with
  `debug-embed`) bytes are embedded and returned as `Cow::Borrowed`, otherwise
  debug builds read from the filesystem relative to the run directory
  ([README](https://github.com/pyrossh/rust-embed#rust-embed)). For replay
  and tests, enable `debug-embed` so cwd does not matter, and consider
  `deterministic-timestamps` for reproducible builds.
- Features: `mime-guess` (adds `content.metadata.mimetype()`),
  `compression` (compresses embedded files via `include-flate`; the axum
  example negotiates `Accept-Encoding` and serves `Asset::compressed(path)`,
  [example](https://github.com/pyrossh/rust-embed/blob/master/examples/axum.rs)),
  `debug-embed`, `deterministic-timestamps`, `include-exclude`. There is an
  `axum-ex` feature, but the example uses a plain axum handler with
  `Asset::get` and `IntoResponse` ([example](https://github.com/pyrossh/rust-embed/blob/master/examples/axum.rs),
  [Cargo.toml](https://docs.rs/crate/rust-embed/8.14.0/source/Cargo.toml)).
- [`include_dir` 0.7.4](https://docs.rs/include_dir/0.7.4/include_dir/) — MIT,
  released 2024-06-17, repository
  [Michael-F-Bryan/include_dir](https://github.com/Michael-F-Bryan/include_dir)
  (pushed 2024-07-05, no releases since). `include_dir!` always embeds at
  compile time and exposes `Dir::get_file`/`File::contents` ([README](https://github.com/Michael-F-Bryan/include_dir#readme),
  [source](https://docs.rs/include_dir/0.7.4/src/include_dir/lib.rs.html)).
  It has no compression or MIME helper, its README lists compression as a
  TODO, and its docs warn that large directories expand to a lot of generated
  code and compile time/memory ([README](https://github.com/Michael-F-Bryan/include_dir#readme)).
  Choose `rust-embed` over it.

PocketBase/Beszel serving behaviour to reproduce (do not use `ServeDir` for
embedded files):

- Beszel embeds `internal/site/dist` (assets, index.html, static; ~3.9 MB in
  this checkout) via `//go:embed all:dist` ([`internal/site/embed.go`](https://github.com/henrygd/beszel/blob/main/internal/site/embed.go)).
- Production handler: paths containing `/static/` or `/assets/` are served
  from the embedded FS with `Cache-Control: public, max-age=2592000`; all
  other paths return the modified `index.html` with status 200 for known app
  routes (`/`, `/containers`, `/smart`, `/monitors`, `/settings`, `/proxmox`,
  `/forgot-password`, `/request-otp`, `/system/:id`, `/settings/:name?`) and
  404 otherwise; `CSP` env removes `X-Frame-Options` and sets
  `Content-Security-Policy` ([`internal/hub/server_production.go`](https://github.com/henrygd/beszel/blob/main/internal/hub/server_production.go),
  [`internal/hub/server.go`](https://github.com/henrygd/beszel/blob/main/internal/hub/server.go)).
- `index.html` is modified at startup: all `./` are replaced with `BASE_PATH`
  and `"{info}"` is replaced with the `BESZEL` JSON (base path, version, hub
  URL, OAuth/auto-login flags) ([`internal/hub/server.go`](https://github.com/henrygd/beszel/blob/main/internal/hub/server.go)).
- Development mode proxies unknown paths to Vite on `localhost:5173` and
  rewrites HTML responses; production mode is what ships
  ([`internal/hub/server_development.go`](https://github.com/henrygd/beszel/blob/main/internal/hub/server_development.go)).
- `tower-http` `ServeDir`/`ServeFile` are filesystem services; they can be
  used for development or external asset dirs, but embedded assets need a
  handler like the rust-embed axum SPA example
  ([`ServeDir` docs](https://docs.rs/tower-http/0.7.1/tower_http/services/struct.ServeDir.html),
  [rust-embed axum-spa example](https://github.com/pyrossh/rust-embed/blob/master/examples/axum-spa/main.rs)).

---

## Summary of recommendations

| Area | Recommended crate(s) | Version | License | Key traps vs PocketBase/Go |
| --- | --- | --- | --- | --- |
| Async runtime | `tokio` | 1.55.0 | MIT | None; run blocking bcrypt/SQLite work off the runtime. |
| HTTP server/router | `axum` + `tower` + `tower-http` | 0.8.9 / 0.5.3 / 0.7.1 | MIT | axum 0.8 `{param}` syntax; 2 MB default body limit; `Json` only; SSE header/format/keep-alive differences; cancel SSE on shutdown. |
| SQLite | `sqlx` (`runtime-tokio`, `sqlite-bundled`, `migrate`, `json`) | 0.9.1 | MIT OR Apache-2.0 | Set WAL/NORMAL/busy_timeout 10s/create_if_missing explicitly; write pool max 1; `begin_with("BEGIN IMMEDIATE")`; `SqlSafeStr`/`QueryBuilder`; C compiler needed for bundled SQLite; MSRV 1.94. |
| Migrations | `sqlx::migrate!` | with sqlx 0.9.1 | MIT OR Apache-2.0 | SQLite lock is no-op; existing PocketBase `_migrations` + `_collections` need an importer/baseline; checksums and LF line endings. |
| Password hashing | `bcrypt` | 0.19.3 | MIT | Use cost 10 (crate default is 12); reject >72 bytes in app layer (Rust truncates, Go errors); run in `spawn_blocking`. |
| Sessions/JWT | `jsonwebtoken` (`rust_crypto`) | 12.0.0 | MIT | Must enable a crypto backend; set `leeway = 0` (default 60s); HS256; claims `type:"auth"`, `id`, `collectionId`, `refreshable`, `exp`; key = `tokenKey + authToken.secret`. |
| OAuth2/OIDC | `oauth2` (+ optional `openidconnect`, `reqwest` via re-export) | 5.0.0 / 4.1.0 | MIT OR Apache-2.0 / MIT | PocketBase config has explicit URLs (no discovery), provider registry, `auth-methods` state/codeVerifier/S256, realtime `@oauth2` redirect + IP confirmation; OTP/MFA are manual. |
| Realtime/SSE | `axum::response::sse` + `tokio::sync::broadcast` (or per-client mpsc) | 0.8.9 / 1.55.0 | MIT | PocketBase sends `id:`/`event:`/`data:` without space, `no-store` + `X-Accel-Buffering: no`, `PB_CONNECT`, 5 min idle / 30 min max timeouts; broadcast drops on lag; per-client unbuffered/drop semantics. |
| Cron | `croner` strict parser + custom Tokio minute ticker (or port PocketBase parser) | 5.1.2 | MIT | 5-field UTC minute cron; DOM+DOW AND semantics (`dom_and_dow(true)`); reject extra croner modifiers; `tokio-cron-scheduler`/`cron` require seconds. |
| Rate limiting | custom fixed-window middleware (not `tower-governor`) | — | — | Fixed window vs GCRA; rule labels/audiences/excluded IPs; trusted-proxy header config; JSON 429 body. |
| Validation/JSON | `serde`, `serde_json`, `validator` | 1.0.230 / 1.0.157 / 0.21.0 | MIT OR Apache-2.0 / MIT | PocketBase error shape/codes; datetime layout; missing vs null/zero; JSON writer/key-order differences; multipart+JSON binding; email edge cases. |
| Static assets | `rust-embed` (`debug-embed`, `mime-guess`, optional `compression`) | 8.14.0 | MIT | Debug builds read from cwd unless `debug-embed`; manual BASE_PATH/index rewrite, cache headers and 200/404 SPA routing. |
| IDs / random | `rand` (or `getrandom`) | 0.10.5 | MIT OR Apache-2.0 | PocketBase IDs are 15 chars `[a-z0-9]`, not UUIDs; token secrets 50 chars, client IDs 40 chars. |

## Open risks

1. **Dynamic collections/filter/rule engine is the largest custom surface.**
   No crate supplies PocketBase's filter grammar, `@request.*` rule context,
   `expand`, `fields` projection or field-type validation; it must be built and
   replay-tested against the UI's actual queries. Cite the grammar from
   [API records](https://pocketbase.io/docs/api-records/) and [API rules and
   filters](https://pocketbase.io/docs/api-rules-and-filters/).
2. **Existing `beszel_data/data.db` migration (ADR-004)** must preserve bcrypt
   hashes, collections, settings (`_params`), systems, fingerprints, tokens
   and history; sqlx's migration table cannot adopt PocketBase's `_migrations`
   history directly, so a one-time importer/baseline path is required.
3. **JSON/SSE/error byte-level equivalence** is not guaranteed by the crates:
   PocketBase uses Go `encoding/json/v2` (`MarshalWrite` with duplicate-name
   and invalid-UTF-8 allowances), a custom `DateTime` layout, SSE frames without
   a space after `:`, and custom validation codes. ADR-005 normalizes dynamic
   values but the replay harness must be used to confirm body/status/error
   equality.
4. **Auth provider breadth.** PocketBase ships ~25 OAuth2 providers with
   provider-specific endpoints/scopes/user-info quirks and an OIDC provider
   with optional JWKS signature validation; porting only `oidc`/generic
   providers could break deployments using other providers. Verify which
   providers Beszel deployments actually configure before scoping.
5. **Rate limiter and trusted-proxy semantics** differ from `tower-governor`
   (fixed window, label/audience matching, configured trusted headers). A
   custom limiter is required for equivalence, and its interaction with
   reverse proxies must match `TRUSTED_PROXY_IPS`/PocketBase settings.
6. **Bundled SQLite build requirements.** Both sqlx and rusqlite compile C
   SQLite sources via `libsqlite3-sys`, so cross-compilation/CI needs a C
   compiler for every target (unlike Go's pure-Go modernc SQLite). This is a
   build-time cost/risk for the hub's platform matrix.
7. **Maintenance risk.** `tower-governor` (last push 2025-08),
   `include_dir` (2024-07), `oauth2` (release 2025-01, though repo active) and
   `rust-embed`/`bcrypt` (`passively-maintained`) are less active; pin
   versions and keep an eye on releases. `sqlx` has a large open-issue count
   and a high MSRV (1.94), so pin and test upgrades.
8. **Cron edge cases.** If exact PocketBase validation errors or rejection of
   croner extensions (`L`, `W`, `#`, seconds) matter to replay, use a port of
   PocketBase's `tools/cron/schedule.go` instead of `croner`.
