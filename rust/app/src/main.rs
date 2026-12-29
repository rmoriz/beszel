mod agent_ws;
mod alert_rules;
mod alerts;
mod auth;
mod auth_flows;
mod backups;
mod config_sync;
mod cron;
mod db;
mod files;
mod filters;
mod handlers;
mod heartbeat;
mod http;
mod https;
mod mcp;
mod migrations;
mod notifications;
mod oidc;
mod realtime;
mod shoutrrr;
mod state;
mod update;
mod util;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderName, HeaderValue};
use axum::serve::ListenerExt;
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use tower_http::set_header::SetResponseHeaderLayer;

use crate::state::{AppState, build_index_html, load_collections, load_or_create_pubkey};
use crate::util::HUB_VERSION;
use hub_systems_rs as _;

/// Empty PocketBase-schema database generated from the original migrations
/// (all collections, `_migrations` baseline, default settings and the bootstrap
/// temporary superuser). Used only when the data directory has no `data.db` yet.
const INITIAL_DATA_DB: &[u8] = include_bytes!("../assets/initial_data.db");

fn ensure_data_db(data_dir: &Path) -> std::io::Result<()> {
    let db_path = data_dir.join("data.db");
    if db_path.exists() {
        return Ok(());
    }
    std::fs::create_dir_all(data_dir)?;
    std::fs::write(&db_path, INITIAL_DATA_DB)?;
    Ok(())
}

fn resolve_data_dir() -> PathBuf {
    let args: Vec<String> = std::env::args().collect();
    for i in 0..args.len() {
        if (args[i] == "--dir" || args[i] == "-d") && i + 1 < args.len() {
            return PathBuf::from(&args[i + 1]);
        }
    }
    if let Ok(dir) = std::env::var("BESZEL_DATA_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    let default = PathBuf::from("beszel_data");
    if default.exists() {
        return default;
    }
    let fallback = PathBuf::from("rust/record/hub-data");
    if fallback.exists() {
        return fallback;
    }
    default
}

async fn connect_db(data_dir: &Path) -> Result<SqlitePool, sqlx::Error> {
    let db_path = data_dir.join("data.db");
    let options = SqliteConnectOptions::new()
        .filename(&db_path)
        .create_if_missing(false)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(Duration::from_secs(5))
        .foreign_keys(false);
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
}

fn report_fallbacks() {
    if let Some(path) = std::env::var_os("RUST_ANYTHING_FALLBACK_LOG") {
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path);
    }
}

fn cli_value(args: &[String], name: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == name {
            return args.get(i + 1).cloned();
        }
        if let Some(rest) = arg.strip_prefix(&format!("{name}=")) {
            return Some(rest.to_string());
        }
        i += 1;
    }
    None
}

fn superuser_password_hash(password: &str) -> Result<String, String> {
    if password.len() < 8 {
        return Err("password must be at least 8 characters".into());
    }
    bcrypt::hash(password.as_bytes(), 10).map_err(|err| err.to_string())
}

fn random_alnum(len: usize, upper: bool) -> String {
    let alphabet: &[u8] = if upper {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"
    } else {
        b"abcdefghijklmnopqrstuvwxyz0123456789"
    };
    crate::util::random_string(len, alphabet)
}

async fn run_superuser_command(
    db: &SqlitePool,
    args: &[String],
    start: usize,
) -> Result<(), String> {
    let mut positional: Vec<String> = Vec::new();
    let mut email_flag: Option<String> = None;
    let mut password_flag: Option<String> = None;
    let mut i = start;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--email" || arg == "-e" {
            if let Some(value) = args.get(i + 1) {
                email_flag = Some(value.clone());
                i += 1;
            }
        } else if let Some(value) = arg.strip_prefix("--email=") {
            email_flag = Some(value.to_string());
        } else if arg == "--password" || arg == "-p" {
            if let Some(value) = args.get(i + 1) {
                password_flag = Some(value.clone());
                i += 1;
            }
        } else if let Some(value) = arg.strip_prefix("--password=") {
            password_flag = Some(value.to_string());
        } else if arg.starts_with('-') {
            // ignore global flags already handled elsewhere
        } else {
            positional.push(arg.clone());
        }
        i += 1;
    }
    let Some(action) = positional.first().cloned() else {
        println!("Usage: beszel superuser <create|update|delete|upsert> <email> [password]");
        return Ok(());
    };
    if action == "help" || action == "--help" || action == "-h" {
        println!("Usage: beszel superuser <create|update|delete|upsert> <email> [password]");
        return Ok(());
    }
    let email = email_flag
        .or_else(|| positional.get(1).cloned())
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let password = password_flag.or_else(|| positional.get(2).cloned());
    if email.is_empty() || !email.contains('@') {
        return Err("superuser email is required".into());
    }
    let now = crate::util::now_pb_date();
    let existing: Option<String> =
        sqlx::query_scalar("SELECT id FROM _superusers WHERE lower(email) = ? LIMIT 1")
            .bind(&email)
            .fetch_optional(db)
            .await
            .map_err(|err| err.to_string())?;
    match action.as_str() {
        "delete" => {
            let Some(id) = existing else {
                return Err(format!("superuser {email} not found"));
            };
            let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _superusers")
                .fetch_one(db)
                .await
                .map_err(|err| err.to_string())?;
            if total <= 1 {
                return Err("You can't delete the only existing superuser.".into());
            }
            sqlx::query("DELETE FROM _superusers WHERE id = ?")
                .bind(&id)
                .execute(db)
                .await
                .map_err(|err| err.to_string())?;
            println!("Successfully deleted superuser \"{email}\"!");
        }
        "create" => {
            if existing.is_some() {
                return Err(format!("superuser {email} already exists"));
            }
            let Some(password) = password else {
                return Err("password is required".into());
            };
            let hash = superuser_password_hash(&password)?;
            let id = random_alnum(15, false);
            let token_key = random_alnum(50, true);
            sqlx::query(
                "INSERT INTO _superusers (id, password, tokenKey, email, emailVisibility, verified, created, updated) \
                 VALUES (?, ?, ?, ?, 0, 1, ?, ?)",
            )
            .bind(&id)
            .bind(&hash)
            .bind(&token_key)
            .bind(&email)
            .bind(&now)
            .bind(&now)
            .execute(db)
            .await
            .map_err(|err| err.to_string())?;
            println!("Successfully created new superuser \"{email}\"!");
        }
        "update" => {
            let Some(id) = existing else {
                return Err(format!("superuser {email} not found"));
            };
            let Some(password) = password else {
                return Err("password is required".into());
            };
            let hash = superuser_password_hash(&password)?;
            let token_key = random_alnum(50, true);
            sqlx::query(
                "UPDATE _superusers SET password = ?, tokenKey = ?, verified = 1, updated = ? WHERE id = ?",
            )
            .bind(&hash)
            .bind(&token_key)
            .bind(&now)
            .bind(&id)
            .execute(db)
            .await
            .map_err(|err| err.to_string())?;
            println!("Successfully changed superuser \"{email}\" password!");
        }
        "upsert" => {
            let Some(password) = password else {
                return Err("password is required".into());
            };
            let hash = superuser_password_hash(&password)?;
            let token_key = random_alnum(50, true);
            if let Some(id) = existing {
                sqlx::query(
                    "UPDATE _superusers SET password = ?, tokenKey = ?, verified = 1, updated = ? WHERE id = ?",
                )
                .bind(&hash)
                .bind(&token_key)
                .bind(&now)
                .bind(&id)
                .execute(db)
                .await
                .map_err(|err| err.to_string())?;
                println!("Successfully saved superuser \"{email}\"!");
            } else {
                let id = random_alnum(15, false);
                sqlx::query(
                    "INSERT INTO _superusers (id, password, tokenKey, email, emailVisibility, verified, created, updated) \
                     VALUES (?, ?, ?, ?, 0, 1, ?, ?)",
                )
                .bind(&id)
                .bind(&hash)
                .bind(&token_key)
                .bind(&email)
                .bind(&now)
                .bind(&now)
                .execute(db)
                .await
                .map_err(|err| err.to_string())?;
                println!("Successfully saved superuser \"{email}\"!");
            }
        }
        other => return Err(format!("unknown superuser command {other}")),
    }
    Ok(())
}

/// Handle commands that need an initialized database before the normal CLI
/// parser (superuser management and migrations).
async fn run_database_cli(args: &[String]) -> bool {
    let superuser_index = args.iter().position(|a| a == "superuser");
    let migrate_index = args.iter().position(|a| a == "migrate");
    if superuser_index.is_none() && migrate_index.is_none() {
        return false;
    }
    let data_dir = resolve_data_dir();
    if let Err(err) = ensure_data_db(&data_dir) {
        eprintln!(
            "failed to initialize database in {}: {err}",
            data_dir.display()
        );
        std::process::exit(1);
    }
    let db = match connect_db(&data_dir).await {
        Ok(db) => db,
        Err(err) => {
            eprintln!("failed to open database: {err}");
            std::process::exit(1);
        }
    };
    if let Err(err) = migrations::upgrade_schema(&db, &data_dir).await {
        eprintln!("failed to upgrade database schema: {err}");
        std::process::exit(1);
    }
    if let Some(index) = superuser_index {
        if let Err(err) = run_superuser_command(&db, args, index + 1).await {
            eprintln!("{err}");
            std::process::exit(1);
        }
        return true;
    }
    let index = migrate_index.unwrap_or(0);
    let action = args
        .iter()
        .skip(index + 1)
        .find(|a| !a.starts_with('-'))
        .cloned()
        .unwrap_or_else(|| "up".to_string());
    match action.as_str() {
        "up" | "status" => {
            let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _migrations")
                .fetch_one(&db)
                .await
                .unwrap_or(0);
            if action == "up" {
                println!("migrations applied ({count} recorded)");
            } else {
                println!("{count} migrations recorded");
            }
        }
        other => {
            eprintln!("unsupported migrate command {other}");
            std::process::exit(1);
        }
    }
    true
}

async fn run_cli(args: &[String]) -> bool {
    let subcommand = args
        .iter()
        .skip(1)
        .find(|a| *a == "health" || *a == "update" || *a == "serve")
        .cloned();
    if subcommand.is_none() && args.iter().skip(1).any(|a| a == "--version" || a == "-v") {
        println!("beszel version {HUB_VERSION}");
        return true;
    }
    if subcommand.is_none()
        && args
            .iter()
            .skip(1)
            .any(|a| a == "--help" || a == "-h" || a == "help")
    {
        println!("Usage: beszel [command] [flags]");
        println!();
        println!("Commands:");
        println!("  serve        Starts the web server (default)");
        println!("  health       Check health of running hub");
        println!("  update       Update beszel to the latest version");
        println!("  superuser    Manage PocketBase superuser accounts");
        println!("  migrate      Apply database schema migrations");
        println!();
        println!("Flags:");
        println!("  --dir, -d string      Data directory (default \"beszel_data\")");
        println!("  --http string         TCP address to listen for HTTP (default 0.0.0.0:8090)");
        println!("  --origins strings     CORS allowed domain origins list (default *)");
        println!("  --version, -v         Show version information");
        println!("  --help, -h            Show help");
        return true;
    }
    match subcommand.as_deref() {
        Some("health") => {
            let mut url = cli_value(args, "--url")
                .or_else(|| cli_value(args, "-url"))
                .unwrap_or_default();
            if url.is_empty() && args.len() > 3 && args[1] == "health" {
                url = args[3].clone();
            }
            if url.is_empty() {
                eprintln!("Error: required flag(s) \"url\" not set");
                std::process::exit(1);
            }
            if let Err(err) = update::check_health(&url).await {
                eprintln!("{err}");
                std::process::exit(1);
            }
            print!("ok");
            true
        }
        Some("update") => {
            let mirror = args.iter().any(|a| a == "--china-mirrors" || a == "-c");
            if let Err(err) = update::run_update(mirror).await {
                eprintln!("{err}");
                std::process::exit(1);
            }
            true
        }
        _ => false,
    }
}

#[tokio::main]
async fn main() {
    report_fallbacks();
    let args: Vec<String> = std::env::args().collect();
    let serve_options = https::parse_serve_args(&args);
    if run_database_cli(&args).await {
        return;
    }
    if run_cli(&args).await {
        return;
    }
    let data_dir = resolve_data_dir();
    if let Err(err) = ensure_data_db(&data_dir) {
        eprintln!(
            "failed to initialize database in {}: {err}",
            data_dir.display()
        );
        std::process::exit(1);
    }
    let db = match connect_db(&data_dir).await {
        Ok(db) => db,
        Err(err) => {
            eprintln!(
                "failed to open PocketBase database at {}: {err}",
                data_dir.join("data.db").display()
            );
            std::process::exit(1);
        }
    };
    if let Err(err) = migrations::upgrade_schema(&db, &data_dir).await {
        eprintln!("failed to upgrade database schema: {err}");
        std::process::exit(1);
    }
    let mut collections = match load_collections(&db).await {
        Ok(cols) => cols,
        Err(err) => {
            eprintln!("failed to load collections: {err}");
            std::process::exit(1);
        }
    };
    if let Err(err) = state::apply_auth_env_settings(&db, &mut collections).await {
        eprintln!("failed to apply auth collection environment settings: {err}");
        std::process::exit(1);
    }
    let create_user_enabled = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users")
        .fetch_one(&db)
        .await
        .map(|n| n == 0)
        .unwrap_or(false);
    if let Err(err) = config_sync::sync_systems(&db, &data_dir).await {
        eprintln!("config sync failed: {err}");
        std::process::exit(1);
    }
    let pubkey = load_or_create_pubkey(&data_dir);
    let (index_html, base_path) = build_index_html();
    let heartbeat = heartbeat::Heartbeat::from_env().map(Arc::new);
    let rate_limit_config = state::load_rate_limit_config(&db).await;
    let state = Arc::new(AppState {
        db,
        collections,
        ephemeral_tokens: Mutex::new(std::collections::HashMap::new()),
        pubkey,
        index_html,
        base_path,
        data_dir: data_dir.clone(),
        create_user_enabled,
        heartbeat: heartbeat.clone(),
        realtime: Arc::new(realtime::RealtimeHub::new()),
        alerts: Arc::new(alerts::AlertManager::new()),
        resend_limits: Mutex::new(std::collections::HashMap::new()),
        rate_limits: Mutex::new(std::collections::HashMap::new()),
        rate_limit_config,
    });
    if let Err(err) = state.alerts.resolve_status_alerts(&state.db).await {
        eprintln!("failed to resolve stale status alerts: {err}");
    }
    if let Err(err) = alert_rules::resolve_systemd_alerts(&state.db).await {
        eprintln!("failed to resolve stale systemd alerts: {err}");
    }
    if let Err(err) = state.alerts.restore_pending_status_alerts(&state.db).await {
        eprintln!("failed to restore pending status alerts: {err}");
    }
    if let Some(hb) = heartbeat {
        let db = state.db.clone();
        tokio::spawn(heartbeat::run(hb, db));
    }
    cron::spawn(state.db.clone());
    agent_ws::spawn_ssh_poller(state.clone());

    let cors_config = https::CorsConfig {
        allowed_origins: serve_options
            .origins
            .clone()
            .unwrap_or_else(|| vec!["*".to_string()]),
    };
    let app = Router::new()
        .fallback(handlers::handle)
        .with_state(state.clone())
        .layer(axum::middleware::from_fn_with_state(
            cors_config,
            https::cors_middleware,
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-xss-protection"),
            HeaderValue::from_static("1; mode=block"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static("SAMEORIGIN"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("cross-origin-opener-policy"),
            HeaderValue::from_static("same-origin"),
        ));

    let normalize_listen = |raw: &str| -> String {
        let raw = raw.trim();
        if raw.contains(':') || raw.starts_with('[') {
            raw.to_string()
        } else if raw.chars().all(|c| c.is_ascii_digit()) && !raw.is_empty() {
            format!("0.0.0.0:{raw}")
        } else {
            raw.to_string()
        }
    };
    let http_addr = serve_options
        .http_addr
        .clone()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| cli_value(&args, "--http").filter(|v| !v.trim().is_empty()))
        .or_else(|| cli_value(&args, "-http").filter(|v| !v.trim().is_empty()))
        .or_else(|| std::env::var("HTTP_ADDR").ok().filter(|s| !s.is_empty()))
        .or_else(|| {
            if !serve_options.domains.is_empty() {
                Some("0.0.0.0:80".to_string())
            } else {
                std::env::var("PORT").ok().and_then(|p| {
                    if p.is_empty() {
                        None
                    } else {
                        Some(format!("0.0.0.0:{p}"))
                    }
                })
            }
        })
        .unwrap_or_else(|| "0.0.0.0:8090".to_string());
    let http_listen = normalize_listen(&http_addr);
    let https_addr = serve_options
        .https_addr
        .clone()
        .filter(|v| !v.trim().is_empty());

    if let Some(https_addr) = https_addr {
        let http_listener = match tokio::net::TcpListener::bind(&http_listen).await {
            Ok(listener) => listener,
            Err(err) => {
                eprintln!("failed to listen on {http_listen}: {err}");
                std::process::exit(1);
            }
        };
        let redirect_app = Router::new()
            .fallback(https::http_redirect_handler)
            .with_state(Arc::new(serve_options.domains.clone()));
        let http_task = tokio::spawn(async move {
            if let Err(err) = axum::serve(http_listener, redirect_app).await {
                eprintln!("HTTP redirect server error: {err}");
            }
        });
        let tls_config =
            https::prepare_tls_config_reloadable(&state.data_dir, &serve_options.domains);
        let https_listen = normalize_listen(&https_addr);
        let https_listener = match tokio::net::TcpListener::bind(&https_listen).await {
            Ok(listener) => listener,
            Err(err) => {
                eprintln!("failed to listen on {https_listen}: {err}");
                std::process::exit(1);
            }
        };
        let tls_listener =
            https::TlsListener::new_reloadable(https_listener, tls_config).tap_io(|_| {});
        let serving = axum::serve(
            tls_listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        });
        let result = serving.await;
        http_task.abort();
        if let Err(err) = result {
            eprintln!("server error: {err}");
            std::process::exit(1);
        }
        return;
    }

    let listener = match tokio::net::TcpListener::bind(&http_listen).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("failed to listen on {http_listen}: {err}");
            std::process::exit(1);
        }
    };
    let serving = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    });
    if let Err(err) = serving.await {
        eprintln!("server error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_db_template_is_valid_sqlite() {
        assert!(INITIAL_DATA_DB.starts_with(b"SQLite format 3\0"));
    }

    #[test]
    fn ensure_data_db_writes_template_only_when_missing() {
        let dir =
            std::env::temp_dir().join(format!("beszel-initial-db-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        ensure_data_db(&dir).expect("write initial db");
        let first = std::fs::read(dir.join("data.db")).expect("read data.db");
        assert!(first.starts_with(b"SQLite format 3\0"));
        std::fs::write(dir.join("data.db"), b"existing").unwrap();
        ensure_data_db(&dir).expect("keep existing db");
        assert_eq!(std::fs::read(dir.join("data.db")).unwrap(), b"existing");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
