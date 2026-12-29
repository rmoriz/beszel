#![allow(dead_code)]

use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, TimeZone, Utc};
use records_rs::format_pb_date;
use sqlx::SqlitePool;
use sqlx::sqlite::SqlitePoolOptions;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

pub fn next_id() -> String {
    let n = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    format!("test{n:012}")
}

pub fn test_now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap()
}

const SCHEMA: &str = r#"
CREATE TABLE systems (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL DEFAULT '',
    port TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '',
    users JSON NOT NULL DEFAULT '[]',
    created TEXT NOT NULL DEFAULT '',
    updated TEXT NOT NULL DEFAULT ''
);
CREATE TABLE network_monitors (
    id TEXT PRIMARY KEY,
    system TEXT NOT NULL DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    name TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT '',
    interval NUMERIC NOT NULL DEFAULT 0,
    created TEXT NOT NULL DEFAULT '',
    updated TEXT NOT NULL DEFAULT ''
);
CREATE TABLE system_stats (
    created TEXT NOT NULL DEFAULT '',
    id TEXT PRIMARY KEY,
    stats JSON DEFAULT NULL,
    system TEXT NOT NULL DEFAULT '',
    type TEXT NOT NULL DEFAULT '',
    updated TEXT NOT NULL DEFAULT ''
);
CREATE TABLE container_stats (
    created TEXT NOT NULL DEFAULT '',
    id TEXT PRIMARY KEY,
    stats JSON DEFAULT NULL,
    system TEXT NOT NULL DEFAULT '',
    type TEXT NOT NULL DEFAULT '',
    updated TEXT NOT NULL DEFAULT ''
);
CREATE TABLE pve_stats (
    created TEXT NOT NULL DEFAULT '',
    id TEXT PRIMARY KEY,
    stats JSON DEFAULT NULL,
    system TEXT NOT NULL DEFAULT '',
    type TEXT NOT NULL DEFAULT '',
    updated TEXT NOT NULL DEFAULT ''
);
CREATE TABLE network_monitor_stats (
    created NUMERIC NOT NULL DEFAULT 0,
    id TEXT PRIMARY KEY,
    monitor TEXT NOT NULL DEFAULT '',
    res_max NUMERIC NOT NULL DEFAULT 0,
    res_min NUMERIC NOT NULL DEFAULT 0,
    res_sum NUMERIC NOT NULL DEFAULT 0,
    success_count NUMERIC NOT NULL DEFAULT 0,
    system TEXT NOT NULL DEFAULT '',
    total_count NUMERIC NOT NULL DEFAULT 0,
    type TEXT NOT NULL DEFAULT ''
);
CREATE TABLE alerts_history (
    alert_id TEXT NOT NULL DEFAULT '',
    created TEXT NOT NULL DEFAULT '',
    id TEXT PRIMARY KEY,
    monitor_name TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL DEFAULT '',
    resolved TEXT NOT NULL DEFAULT '',
    system TEXT NOT NULL DEFAULT '',
    user TEXT NOT NULL DEFAULT '',
    value NUMERIC NOT NULL DEFAULT 0
);
CREATE TABLE quiet_hours (
    end TEXT NOT NULL DEFAULT '',
    id TEXT PRIMARY KEY,
    start TEXT NOT NULL DEFAULT '',
    system TEXT NOT NULL DEFAULT '',
    type TEXT NOT NULL DEFAULT '',
    user TEXT NOT NULL DEFAULT ''
);
CREATE TABLE systemd_services (
    cpu NUMERIC NOT NULL DEFAULT 0,
    cpuPeak NUMERIC NOT NULL DEFAULT 0,
    id TEXT PRIMARY KEY,
    memPeak NUMERIC NOT NULL DEFAULT 0,
    memory NUMERIC NOT NULL DEFAULT 0,
    name TEXT NOT NULL DEFAULT '',
    state NUMERIC NOT NULL DEFAULT 0,
    sub NUMERIC NOT NULL DEFAULT 0,
    system TEXT NOT NULL DEFAULT '',
    updated NUMERIC NOT NULL DEFAULT 0
);
CREATE TABLE containers (
    cpu NUMERIC NOT NULL DEFAULT 0,
    health NUMERIC NOT NULL DEFAULT 0,
    id TEXT PRIMARY KEY,
    image TEXT NOT NULL DEFAULT '',
    memory NUMERIC NOT NULL DEFAULT 0,
    name TEXT NOT NULL DEFAULT '',
    net NUMERIC NOT NULL DEFAULT 0,
    ports TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '',
    system TEXT NOT NULL DEFAULT '',
    updatable BOOLEAN NOT NULL DEFAULT FALSE,
    updated NUMERIC NOT NULL DEFAULT 0,
    stack TEXT NOT NULL DEFAULT '',
    diskIo BOOLEAN NOT NULL DEFAULT FALSE,
    diskRead NUMERIC NOT NULL DEFAULT 0,
    diskWrite NUMERIC NOT NULL DEFAULT 0
);
CREATE TABLE pve_guests (
    cpu NUMERIC NOT NULL DEFAULT 0,
    disk NUMERIC NOT NULL DEFAULT 0,
    diskRead NUMERIC NOT NULL DEFAULT 0,
    diskWrite NUMERIC NOT NULL DEFAULT 0,
    hastate TEXT NOT NULL DEFAULT '',
    id TEXT PRIMARY KEY,
    maxcpu NUMERIC NOT NULL DEFAULT 0,
    maxdisk NUMERIC NOT NULL DEFAULT 0,
    maxmem NUMERIC NOT NULL DEFAULT 0,
    mem NUMERIC NOT NULL DEFAULT 0,
    name TEXT NOT NULL DEFAULT '',
    netRecv NUMERIC NOT NULL DEFAULT 0,
    netSent NUMERIC NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT '',
    system TEXT NOT NULL DEFAULT '',
    tags TEXT NOT NULL DEFAULT '',
    type TEXT NOT NULL DEFAULT '',
    updated NUMERIC NOT NULL DEFAULT 0,
    uptime NUMERIC NOT NULL DEFAULT 0,
    vmid NUMERIC NOT NULL DEFAULT 0
);
"#;

pub async fn test_pool() -> SqlitePool {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::raw_sql(SCHEMA).execute(&pool).await.unwrap();
    pool
}

pub async fn insert_system(pool: &SqlitePool, id: &str, status: &str) {
    sqlx::query(
        "INSERT INTO systems (id, name, host, port, status) VALUES (?, ?, 'localhost', '45876', ?)",
    )
    .bind(id)
    .bind(id)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
}

pub async fn insert_monitor(pool: &SqlitePool, id: &str, system: &str, enabled: bool) {
    sqlx::query("INSERT INTO network_monitors (id, system, enabled) VALUES (?, ?, ?)")
        .bind(id)
        .bind(system)
        .bind(enabled)
        .execute(pool)
        .await
        .unwrap();
}

pub async fn insert_stat_row(
    pool: &SqlitePool,
    table: &str,
    system: &str,
    record_type: &str,
    stats: &str,
    created: DateTime<Utc>,
) -> String {
    let id = next_id();
    let created = format_pb_date(created);
    let sql = match table {
        "system_stats" => {
            "INSERT INTO system_stats (id, system, type, stats, created, updated) VALUES (?, ?, ?, ?, ?, ?)"
        }
        "container_stats" => {
            "INSERT INTO container_stats (id, system, type, stats, created, updated) VALUES (?, ?, ?, ?, ?, ?)"
        }
        "pve_stats" => {
            "INSERT INTO pve_stats (id, system, type, stats, created, updated) VALUES (?, ?, ?, ?, ?, ?)"
        }
        other => panic!("unexpected stats table {other}"),
    };
    sqlx::query(sql)
        .bind(&id)
        .bind(system)
        .bind(record_type)
        .bind(stats)
        .bind(&created)
        .bind(&created)
        .execute(pool)
        .await
        .unwrap();
    id
}

#[allow(clippy::too_many_arguments)]
pub async fn insert_monitor_stat(
    pool: &SqlitePool,
    system: &str,
    monitor: &str,
    record_type: &str,
    created: DateTime<Utc>,
    res_min: f64,
    res_max: f64,
    total_count: i64,
    success_count: i64,
    res_sum: i64,
) -> String {
    let id = next_id();
    sqlx::query(
        "INSERT INTO network_monitor_stats \
         (id, system, monitor, type, created, res_min, res_max, total_count, success_count, res_sum) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(system)
    .bind(monitor)
    .bind(record_type)
    .bind(created.timestamp_millis())
    .bind(res_min)
    .bind(res_max)
    .bind(total_count)
    .bind(success_count)
    .bind(res_sum)
    .execute(pool)
    .await
    .unwrap();
    id
}

pub async fn count_rows(pool: &SqlitePool, table: &str) -> i64 {
    let sql = match table {
        "system_stats" => "SELECT COUNT(*) FROM system_stats",
        "container_stats" => "SELECT COUNT(*) FROM container_stats",
        "pve_stats" => "SELECT COUNT(*) FROM pve_stats",
        "network_monitor_stats" => "SELECT COUNT(*) FROM network_monitor_stats",
        "alerts_history" => "SELECT COUNT(*) FROM alerts_history",
        "quiet_hours" => "SELECT COUNT(*) FROM quiet_hours",
        "systemd_services" => "SELECT COUNT(*) FROM systemd_services",
        "containers" => "SELECT COUNT(*) FROM containers",
        "pve_guests" => "SELECT COUNT(*) FROM pve_guests",
        other => panic!("unexpected table {other}"),
    };
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}
