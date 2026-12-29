mod auth;
mod db;
mod filters;
mod handlers;
mod http;
mod state;
mod util;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderName, HeaderValue};
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use tower_http::set_header::SetResponseHeaderLayer;

use crate::state::{AppState, build_index_html, load_collections, load_or_create_pubkey};

fn resolve_data_dir() -> PathBuf {
    let args: Vec<String> = std::env::args().collect();
    for i in 0..args.len() {
        if (args[i] == "--dir" || args[i] == "-d") && i + 1 < args.len() {
            return PathBuf::from(&args[i + 1]);
        }
    }
    if let Ok(dir) = std::env::var("BESZEL_DATA_DIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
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

async fn connect_db(data_dir: &PathBuf) -> Result<SqlitePool, sqlx::Error> {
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

#[tokio::main]
async fn main() {
    let data_dir = resolve_data_dir();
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
    let collections = match load_collections(&db).await {
        Ok(cols) => cols,
        Err(err) => {
            eprintln!("failed to load collections: {err}");
            std::process::exit(1);
        }
    };
    let create_user_enabled = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users")
        .fetch_one(&db)
        .await
        .map(|n| n == 0)
        .unwrap_or(false);
    let pubkey = load_or_create_pubkey(&data_dir);
    let (index_html, base_path) = build_index_html();
    let state = Arc::new(AppState {
        db,
        collections,
        ephemeral_tokens: Mutex::new(std::collections::HashMap::new()),
        pubkey,
        index_html,
        base_path,
        create_user_enabled,
    });

    let app = Router::new()
        .fallback(handlers::handle)
        .with_state(state)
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
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("vary"),
            HeaderValue::from_static("Origin"),
        ));

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8090);
    let listener = match tokio::net::TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], port))).await
    {
        Ok(l) => l,
        Err(err) => {
            eprintln!("failed to listen on port {port}: {err}");
            std::process::exit(1);
        }
    };
    let serving = axum::serve(listener, app).with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    });
    if let Err(err) = serving.await {
        eprintln!("server error: {err}");
        std::process::exit(1);
    }
}
