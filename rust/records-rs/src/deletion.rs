//! Retention and stale-record deletion.

use chrono::{DateTime, Duration, Utc};
use sqlx::sqlite::SqliteConnection;
use sqlx::{AssertSqlSafe, SqlitePool};

use crate::util::{CreatedTimeField, format_pb_date, get_created_time_field};

const DELETION_COLLECTIONS: [&str; 4] = [
    "system_stats",
    "container_stats",
    "network_monitor_stats",
    "pve_stats",
];

const DELETION_TIERS: [(&str, i64); 5] = [
    ("1m", 3600),             // 1 hour
    ("10m", 12 * 3600),       // 12 hours
    ("20m", 24 * 3600),       // 1 day
    ("120m", 7 * 24 * 3600),  // 7 days
    ("480m", 30 * 24 * 3600), // 30 days
];

/// Delete old records, logging per-helper errors and continuing like the Go job.
pub async fn delete_old_records(pool: &SqlitePool, now: DateTime<Utc>) {
    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(err) => {
            eprintln!("failed to delete old records err={err}");
            return;
        }
    };
    if let Err(err) = delete_old_system_stats_conn(&mut tx, now).await {
        eprintln!("Error deleting old system stats err={err}");
    }
    if let Err(err) = delete_old_container_records_conn(&mut tx, now).await {
        eprintln!("Error deleting old container records err={err}");
    }
    if let Err(err) = delete_old_proxmox_guest_records_conn(&mut tx, now).await {
        eprintln!("Error deleting old proxmox guest records err={err}");
    }
    if let Err(err) = delete_old_systemd_service_records_conn(&mut tx, now).await {
        eprintln!("Error deleting old systemd service records err={err}");
    }
    if let Err(err) = delete_old_alerts_history_conn(&mut tx, 200, 250).await {
        eprintln!("Error deleting old alerts history err={err}");
    }
    if let Err(err) = delete_old_quiet_hours_conn(&mut tx, now).await {
        eprintln!("Error deleting old quiet hours err={err}");
    }
    if let Err(err) = tx.commit().await {
        eprintln!("failed to commit old record deletion err={err}");
    }
}

async fn delete_old_system_stats_conn(
    conn: &mut SqliteConnection,
    now: DateTime<Utc>,
) -> Result<(), String> {
    for collection in DELETION_COLLECTIONS {
        for (record_type, retention_seconds) in DELETION_TIERS {
            let cutoff = now - Duration::seconds(retention_seconds);
            let query = sqlx::query(AssertSqlSafe(format!(
                "DELETE FROM {collection} WHERE type = ? AND created < ?"
            )));
            let query = query.bind(record_type);
            let query = match get_created_time_field(collection, cutoff) {
                CreatedTimeField::Text(value) => query.bind(value),
                CreatedTimeField::Integer(value) => query.bind(value),
            };
            if let Err(err) = query.execute(&mut *conn).await {
                return Err(format!("failed to delete from {collection}: {err}"));
            }
        }
    }
    Ok(())
}

/// Delete system_stats/container_stats/network_monitor_stats/pve_stats rows past retention.
pub async fn delete_old_system_stats(pool: &SqlitePool, now: DateTime<Utc>) -> Result<(), String> {
    let mut conn = pool.acquire().await.map_err(|err| err.to_string())?;
    delete_old_system_stats_conn(&mut conn, now).await
}

async fn delete_old_alerts_history_conn(
    conn: &mut SqliteConnection,
    count_to_keep: i64,
    count_before_deletion: i64,
) -> Result<(), String> {
    let users: Vec<String> =
        sqlx::query_scalar("SELECT user FROM alerts_history GROUP BY user HAVING COUNT(*) > ?")
            .bind(count_before_deletion)
            .fetch_all(&mut *conn)
            .await
            .map_err(|err| err.to_string())?;
    for user in users {
        sqlx::query(
            "DELETE FROM alerts_history WHERE user = ? AND id NOT IN \
             (SELECT id FROM alerts_history WHERE user = ? ORDER BY created DESC LIMIT ?)",
        )
        .bind(&user)
        .bind(&user)
        .bind(count_to_keep)
        .execute(&mut *conn)
        .await
        .map_err(|err| err.to_string())?;
    }
    Ok(())
}

/// Delete old alerts history records per user when a user exceeds `count_before_deletion`.
pub async fn delete_old_alerts_history(
    pool: &SqlitePool,
    count_to_keep: i64,
    count_before_deletion: i64,
) -> Result<(), String> {
    let mut conn = pool.acquire().await.map_err(|err| err.to_string())?;
    delete_old_alerts_history_conn(&mut conn, count_to_keep, count_before_deletion).await
}

async fn delete_old_systemd_service_records_conn(
    conn: &mut SqliteConnection,
    now: DateTime<Utc>,
) -> Result<(), String> {
    let twenty_minutes_ago = now - Duration::minutes(20);
    sqlx::query("DELETE FROM systemd_services WHERE updated < ?")
        .bind(twenty_minutes_ago.timestamp_millis())
        .execute(&mut *conn)
        .await
        .map_err(|err| format!("failed to delete old systemd service records: {err}"))?;
    Ok(())
}

/// Delete systemd service records that haven't been updated in the last 20 minutes.
pub async fn delete_old_systemd_service_records(
    pool: &SqlitePool,
    now: DateTime<Utc>,
) -> Result<(), String> {
    let mut conn = pool.acquire().await.map_err(|err| err.to_string())?;
    delete_old_systemd_service_records_conn(&mut conn, now).await
}

async fn delete_old_container_records_conn(
    conn: &mut SqliteConnection,
    now: DateTime<Utc>,
) -> Result<(), String> {
    let ten_minutes_ago = now - Duration::minutes(10);
    sqlx::query("DELETE FROM containers WHERE updated < ?")
        .bind(ten_minutes_ago.timestamp_millis())
        .execute(&mut *conn)
        .await
        .map_err(|err| format!("failed to delete old container records: {err}"))?;
    Ok(())
}

/// Delete container records that haven't been updated in the last 10 minutes.
pub async fn delete_old_container_records(
    pool: &SqlitePool,
    now: DateTime<Utc>,
) -> Result<(), String> {
    let mut conn = pool.acquire().await.map_err(|err| err.to_string())?;
    delete_old_container_records_conn(&mut conn, now).await
}

async fn delete_old_proxmox_guest_records_conn(
    conn: &mut SqliteConnection,
    now: DateTime<Utc>,
) -> Result<(), String> {
    let ten_minutes_ago = now - Duration::minutes(10);
    sqlx::query("DELETE FROM pve_guests WHERE updated < ?")
        .bind(ten_minutes_ago.timestamp_millis())
        .execute(&mut *conn)
        .await
        .map_err(|err| format!("failed to delete old pve_guests records: {err}"))?;
    Ok(())
}

/// Delete pve_guests records that haven't been updated in the last 10 minutes.
pub async fn delete_old_proxmox_guest_records(
    pool: &SqlitePool,
    now: DateTime<Utc>,
) -> Result<(), String> {
    let mut conn = pool.acquire().await.map_err(|err| err.to_string())?;
    delete_old_proxmox_guest_records_conn(&mut conn, now).await
}

async fn delete_old_quiet_hours_conn(
    conn: &mut SqliteConnection,
    now: DateTime<Utc>,
) -> Result<(), String> {
    sqlx::query("DELETE FROM quiet_hours WHERE type = 'one-time' AND end < ?")
        .bind(format_pb_date(now))
        .execute(&mut *conn)
        .await
        .map_err(|err| err.to_string())?;
    Ok(())
}

/// Delete one-time quiet hours windows whose end date has passed.
pub async fn delete_old_quiet_hours(pool: &SqlitePool, now: DateTime<Utc>) -> Result<(), String> {
    let mut conn = pool.acquire().await.map_err(|err| err.to_string())?;
    delete_old_quiet_hours_conn(&mut conn, now).await
}
