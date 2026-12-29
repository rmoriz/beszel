//! Outbound heartbeat pings, ported from `internal/hub/heartbeat`.
//!
//! Sends periodic HTTP requests to an external monitoring endpoint with a
//! summary of system states and triggered alerts.

use std::time::Duration;

use reqwest::{Client, Method, Url};
use serde::Serialize;
use sqlx::{Row, SqlitePool};

use crate::util::{HUB_VERSION, get_env};

const DEFAULT_INTERVAL: i64 = 60;
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub url: String,
    pub interval: i64,
    pub method: String,
}

#[derive(Clone)]
pub struct Heartbeat {
    pub config: Config,
    pub client: Client,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Payload {
    pub status: String,
    pub timestamp: String,
    pub msg: String,
    pub systems: SystemsSummary,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub down_systems: Vec<SystemInfo>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub triggered_alerts: Vec<AlertInfo>,
    pub beszel_version: String,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct SystemsSummary {
    pub total: i64,
    pub up: i64,
    pub down: i64,
    pub paused: i64,
    pub pending: i64,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct SystemInfo {
    pub id: String,
    pub name: String,
    pub host: String,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct AlertInfo {
    pub system_id: String,
    pub system_name: String,
    pub alert_name: String,
    pub threshold: f64,
}

pub fn normalize_method(method: &str) -> String {
    match method.trim().to_ascii_uppercase().as_str() {
        "GET" => "GET".into(),
        "HEAD" => "HEAD".into(),
        "POST" => "POST".into(),
        _ => "POST".into(),
    }
}

pub fn parse_config(get: impl Fn(&str) -> Option<String>) -> Option<Config> {
    let url = get("HEARTBEAT_URL")?.trim().to_string();
    if url.is_empty() {
        return None;
    }
    let interval = get("HEARTBEAT_INTERVAL")
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(DEFAULT_INTERVAL);
    let method = get("HEARTBEAT_METHOD")
        .map(|v| normalize_method(&v))
        .unwrap_or_else(|| "POST".into());
    Some(Config {
        url,
        interval,
        method,
    })
}

impl Heartbeat {
    pub fn from_env() -> Option<Self> {
        let config = parse_config(get_env)?;
        Some(Self {
            config,
            client: Client::builder()
                .timeout(HTTP_TIMEOUT)
                .build()
                .unwrap_or_else(|_| Client::new()),
        })
    }

    pub async fn send(&self, db: &SqlitePool) -> Result<(), String> {
        let method = normalize_method(&self.config.method);
        let url = Url::parse(&self.config.url).map_err(|_| "invalid heartbeat URL".to_string())?;

        let mut request = if method == "GET" || method == "HEAD" {
            self.client.request(
                Method::from_bytes(method.as_bytes()).map_err(|_| "invalid heartbeat URL")?,
                url,
            )
        } else {
            let payload = self.build_payload(db).await?;
            let body = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
            self.client
                .request(Method::POST, url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body)
        };
        request = request.header(reqwest::header::USER_AGENT, "Beszel-Heartbeat");

        let response = request
            .send()
            .await
            .map_err(|e| e.without_url().to_string())?;
        if response.status().as_u16() >= 400 {
            return Err(format!(
                "heartbeat endpoint returned status {}",
                response.status().as_u16()
            ));
        }
        Ok(())
    }

    pub async fn build_payload(&self, db: &SqlitePool) -> Result<Payload, String> {
        let rows = sqlx::query("SELECT status, COUNT(*) as cnt FROM systems GROUP BY status")
            .fetch_all(db)
            .await
            .map_err(|e| format!("query system counts: {e}"))?;
        let mut summary = SystemsSummary {
            total: 0,
            up: 0,
            down: 0,
            paused: 0,
            pending: 0,
        };
        for row in rows {
            let status: String = row.try_get("status").unwrap_or_default();
            let count: i64 = row.try_get("cnt").unwrap_or(0);
            match status.as_str() {
                "up" => summary.up = count,
                "down" => summary.down = count,
                "paused" => summary.paused = count,
                "pending" => summary.pending = count,
                _ => {}
            }
            summary.total += count;
        }

        let mut down_systems = Vec::new();
        if summary.down > 0 {
            let rows = sqlx::query("SELECT id, name, host FROM systems WHERE status = 'down'")
                .fetch_all(db)
                .await
                .map_err(|e| format!("query down systems: {e}"))?;
            for row in rows {
                down_systems.push(SystemInfo {
                    id: row.try_get("id").unwrap_or_default(),
                    name: row.try_get("name").unwrap_or_default(),
                    host: row.try_get("host").unwrap_or_default(),
                });
            }
        }

        let mut alerts = Vec::new();
        let alert_rows = sqlx::query(
            "SELECT a.system AS system, s.name AS system_name, a.name AS name, a.value AS value \
             FROM alerts a JOIN systems s ON a.system = s.id WHERE a.triggered = true",
        )
        .fetch_all(db)
        .await;
        if let Ok(rows) = alert_rows {
            for row in rows {
                alerts.push(AlertInfo {
                    system_id: row.try_get("system").unwrap_or_default(),
                    system_name: row.try_get("system_name").unwrap_or_default(),
                    alert_name: row.try_get("name").unwrap_or_default(),
                    threshold: row.try_get::<f64, _>("value").unwrap_or(0.0),
                });
            }
        }

        let (status, msg) = if summary.down > 0 {
            let names: Vec<&str> = down_systems.iter().map(|s| s.name.as_str()).collect();
            (
                "error",
                format!("{} system(s) down: {}", summary.down, names.join(", ")),
            )
        } else if !alerts.is_empty() {
            ("warn", format!("{} alert(s) triggered", alerts.len()))
        } else {
            ("ok", "All systems operational".to_string())
        };

        Ok(Payload {
            status: status.into(),
            timestamp: chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            msg,
            systems: summary,
            down_systems,
            triggered_alerts: alerts,
            beszel_version: HUB_VERSION.into(),
        })
    }
}

/// Runs the heartbeat loop until the process exits.
pub async fn run(heartbeat: std::sync::Arc<Heartbeat>, db: SqlitePool) {
    let _ = heartbeat.send(&db).await;
    let seconds = heartbeat.config.interval.max(1) as u64;
    let mut ticker = tokio::time::interval(Duration::from_secs(seconds));
    ticker.tick().await; // consume the immediate first tick
    loop {
        ticker.tick().await;
        let _ = heartbeat.send(&db).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::SqlitePoolOptions;

    fn config() -> Config {
        Config {
            url: "http://127.0.0.1:1/ping".into(),
            interval: DEFAULT_INTERVAL,
            method: "POST".into(),
        }
    }

    #[test]
    fn parses_env_config_like_go() {
        let env = std::collections::HashMap::from([
            ("HEARTBEAT_URL", "  https://heartbeat.example.com/ping  "),
            ("HEARTBEAT_INTERVAL", "90"),
            ("HEARTBEAT_METHOD", "head"),
        ]);
        let cfg = parse_config(|k| env.get(k).map(|v| v.to_string())).unwrap();
        assert_eq!(cfg.url, "https://heartbeat.example.com/ping");
        assert_eq!(cfg.interval, 90);
        assert_eq!(cfg.method, "HEAD");

        assert!(parse_config(|_| None).is_none());
        assert!(parse_config(|k| (k == "HEARTBEAT_URL").then(|| "   ".to_string())).is_none());
        let cfg = parse_config(|k| match k {
            "HEARTBEAT_URL" => Some("http://x".into()),
            "HEARTBEAT_INTERVAL" => Some("-2".into()),
            "HEARTBEAT_METHOD" => Some("PUT".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg.interval, DEFAULT_INTERVAL);
        assert_eq!(cfg.method, "POST");
    }

    #[tokio::test]
    async fn builds_payload_statuses() {
        let db = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query("CREATE TABLE systems (id TEXT, name TEXT, host TEXT, status TEXT)")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("CREATE TABLE alerts (system TEXT, name TEXT, value REAL, triggered BOOLEAN)")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO systems VALUES ('s1','db-1','10.0.0.1','down')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO systems VALUES ('s2','web-1','10.0.0.2','up')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO alerts VALUES ('s1','CPU',95,1)")
            .execute(&db)
            .await
            .unwrap();

        let hb = Heartbeat {
            config: config(),
            client: Client::new(),
        };
        let payload = hb.build_payload(&db).await.unwrap();
        assert_eq!(payload.status, "error");
        assert_eq!(payload.msg, "1 system(s) down: db-1");
        assert_eq!(payload.systems.total, 2);
        assert_eq!(payload.systems.up, 1);
        assert_eq!(payload.systems.down, 1);
        assert_eq!(payload.down_systems.len(), 1);
        assert_eq!(payload.triggered_alerts.len(), 1);
        assert_eq!(payload.triggered_alerts[0].threshold, 95.0);
        assert_eq!(payload.beszel_version, HUB_VERSION);
    }

    #[tokio::test]
    async fn send_rejects_invalid_url_and_non_success_status() {
        let db = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query("CREATE TABLE systems (id TEXT, name TEXT, host TEXT, status TEXT)")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("CREATE TABLE alerts (system TEXT, name TEXT, value REAL, triggered BOOLEAN)")
            .execute(&db)
            .await
            .unwrap();

        let hb = Heartbeat {
            config: Config {
                url: "http://[bad".into(),
                interval: DEFAULT_INTERVAL,
                method: "GET".into(),
            },
            client: Client::new(),
        };
        assert_eq!(hb.send(&db).await.unwrap_err(), "invalid heartbeat URL");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let _ = socket
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\n\r\n")
                .await;
        });
        let hb = Heartbeat {
            config: Config {
                url: format!("http://{addr}/secret-token"),
                interval: DEFAULT_INTERVAL,
                method: "GET".into(),
            },
            client: Client::new(),
        };
        let err = hb.send(&db).await.unwrap_err();
        assert_eq!(err, "heartbeat endpoint returned status 500");
        let _ = server.await;
    }
}
