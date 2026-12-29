//! Roll longer records from shorter ones.

use chrono::{DateTime, Duration, Utc};
use sqlx::SqlitePool;

use crate::average::{
    average_container_stats, average_monitor_stats_conn, average_proxmox_stats,
    average_system_stats,
};
use crate::types::StatsRecord;
use crate::util::{format_pb_date, generate_id};

struct LongerRecordData {
    shorter_type: &'static str,
    longer_type: &'static str,
    longer_time_duration_minutes: i64,
    min_shorter_records: usize,
}

const LONGER_RECORD_DATA: [LongerRecordData; 4] = [
    LongerRecordData {
        shorter_type: "1m",
        // change to 9 from 10 to allow edge case timing or short pauses
        min_shorter_records: 9,
        longer_type: "10m",
        longer_time_duration_minutes: -10,
    },
    LongerRecordData {
        shorter_type: "10m",
        min_shorter_records: 2,
        longer_type: "20m",
        longer_time_duration_minutes: -20,
    },
    LongerRecordData {
        shorter_type: "20m",
        min_shorter_records: 6,
        longer_type: "120m",
        longer_time_duration_minutes: -120,
    },
    LongerRecordData {
        shorter_type: "120m",
        min_shorter_records: 4,
        longer_type: "480m",
        longer_time_duration_minutes: -480,
    },
];

const STATS_COLLECTIONS: [&str; 3] = ["system_stats", "container_stats", "pve_stats"];

/// Time after which shorter records are included in a longer record.
///
/// 1m records are samples created independently of this job, so the window is the full longer
/// period. Other types are created by this job, a few ms after it starts. The record created one
/// full period ago covers the previous period but lands right on the window boundary. Records
/// created by this job are always a multiple of the job interval (10 minutes) apart, so moving
/// the cutoff forward by half that interval excludes it without ever landing on another record.
fn shorter_record_cutoff(tier: &LongerRecordData, now: DateTime<Utc>) -> DateTime<Utc> {
    let mut cutoff = now + Duration::minutes(tier.longer_time_duration_minutes);
    if tier.shorter_type != "1m" {
        cutoff += Duration::minutes(5);
    }
    cutoff
}

/// Create longer records by averaging shorter records.
///
/// `now` is the job timestamp (UTC); pass a fixed value in tests.
pub async fn create_longer_records(pool: &SqlitePool, now: DateTime<Utc>) -> Result<(), String> {
    let mut tx = pool.begin().await.map_err(|err| err.to_string())?;

    let systems: Vec<String> = sqlx::query_scalar("SELECT id FROM systems WHERE status='up'")
        .fetch_all(&mut *tx)
        .await
        .map_err(|err| err.to_string())?;

    // Loop through all active systems, time periods, and collections.
    for system_id in &systems {
        for tier in &LONGER_RECORD_DATA {
            // Add one minute padding for longer records because they are created slightly later
            // than the job start time.
            let longer_record_period =
                now + Duration::minutes(tier.longer_time_duration_minutes) + Duration::minutes(1);
            let shorter_record_period = shorter_record_cutoff(tier, now);
            for collection in STATS_COLLECTIONS {
                // Check creation time of last longer record if not 10m, since 10m is created every run.
                if tier.longer_type != "10m" {
                    let sql = match collection {
                        "system_stats" => {
                            "SELECT COUNT(*) FROM system_stats WHERE system = ? AND type = ? AND created > ?"
                        }
                        "container_stats" => {
                            "SELECT COUNT(*) FROM container_stats WHERE system = ? AND type = ? AND created > ?"
                        }
                        "pve_stats" => {
                            "SELECT COUNT(*) FROM pve_stats WHERE system = ? AND type = ? AND created > ?"
                        }
                        _ => continue,
                    };
                    let count: i64 = sqlx::query_scalar(sql)
                        .bind(system_id)
                        .bind(tier.longer_type)
                        .bind(format_pb_date(longer_record_period))
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(|err| err.to_string())?;
                    if count > 0 {
                        continue;
                    }
                }

                // Get shorter records from the past x minutes, oldest first.
                let sql = match collection {
                    "system_stats" => {
                        "SELECT stats FROM system_stats WHERE system = ? AND type = ? AND created > ? ORDER BY created"
                    }
                    "container_stats" => {
                        "SELECT stats FROM container_stats WHERE system = ? AND type = ? AND created > ? ORDER BY created"
                    }
                    "pve_stats" => {
                        "SELECT stats FROM pve_stats WHERE system = ? AND type = ? AND created > ? ORDER BY created"
                    }
                    _ => continue,
                };
                let rows: Result<Vec<Option<String>>, sqlx::Error> = sqlx::query_scalar(sql)
                    .bind(system_id)
                    .bind(tier.shorter_type)
                    .bind(format_pb_date(shorter_record_period))
                    .fetch_all(&mut *tx)
                    .await;
                let rows = match rows {
                    Ok(rows) => rows,
                    Err(err) => {
                        eprintln!(
                            "failed to fetch shorter records collection={collection} system={system_id} err={err}"
                        );
                        continue;
                    }
                };
                let shorter_records: Vec<StatsRecord> = rows
                    .into_iter()
                    .map(|row| StatsRecord {
                        stats: row.unwrap_or_default().into_bytes(),
                    })
                    .collect();

                // Continue if not enough shorter records.
                if shorter_records.len() < tier.min_shorter_records {
                    continue;
                }

                // Average the shorter records and create longer record.
                let stats_json = match collection {
                    "system_stats" => {
                        serde_json::to_string(&average_system_stats(&shorter_records))
                    }
                    "container_stats" => {
                        serde_json::to_string(&average_container_stats(&shorter_records))
                    }
                    "pve_stats" => serde_json::to_string(&average_proxmox_stats(&shorter_records)),
                    _ => continue,
                };
                let stats_json = match stats_json {
                    Ok(json) => json,
                    Err(err) => {
                        eprintln!("failed to save longer record err={err}");
                        continue;
                    }
                };
                let insert_sql = match collection {
                    "system_stats" => {
                        "INSERT INTO system_stats (id, system, type, stats, created, updated) VALUES (?, ?, ?, ?, ?, ?)"
                    }
                    "container_stats" => {
                        "INSERT INTO container_stats (id, system, type, stats, created, updated) VALUES (?, ?, ?, ?, ?, ?)"
                    }
                    "pve_stats" => {
                        "INSERT INTO pve_stats (id, system, type, stats, created, updated) VALUES (?, ?, ?, ?, ?, ?)"
                    }
                    _ => continue,
                };
                let now_str = format_pb_date(now);
                if let Err(err) = sqlx::query(insert_sql)
                    .bind(generate_id())
                    .bind(system_id)
                    .bind(tier.longer_type)
                    .bind(&stats_json)
                    .bind(&now_str)
                    .bind(&now_str)
                    .execute(&mut *tx)
                    .await
                {
                    eprintln!("failed to save longer record err={err}");
                }
            }
        }
    }

    // network_monitor_stats is aggregated per monitor (not per system).
    // Disabled monitors still have history that must advance through retention tiers.
    let monitors: Vec<(String, String)> = sqlx::query_as("SELECT id, system FROM network_monitors")
        .fetch_all(&mut *tx)
        .await
        .map_err(|err| err.to_string())?;

    for (monitor_id, monitor_system) in &monitors {
        for tier in &LONGER_RECORD_DATA {
            let longer_record_period =
                now + Duration::minutes(tier.longer_time_duration_minutes) + Duration::minutes(1);
            let shorter_record_period = shorter_record_cutoff(tier, now);

            if tier.longer_type != "10m" {
                let count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM network_monitor_stats WHERE monitor = ? AND type = ? AND created > ?",
                )
                .bind(monitor_id)
                .bind(tier.longer_type)
                .bind(longer_record_period.timestamp_millis())
                .fetch_one(&mut *tx)
                .await
                .map_err(|err| err.to_string())?;
                if count > 0 {
                    continue;
                }
            }

            let (stats, count) = match average_monitor_stats_conn(
                &mut tx,
                monitor_id,
                tier.shorter_type,
                shorter_record_period.timestamp_millis(),
            )
            .await
            {
                Ok(result) => result,
                Err(err) => {
                    eprintln!("failed to average monitor stats monitor={monitor_id} err={err}");
                    continue;
                }
            };
            // Monitor intervals can exceed the aggregation window, so average
            // any available records at every level and skip only empty windows.
            if count == 0 {
                continue;
            }

            if let Err(err) = sqlx::query(
                "INSERT INTO network_monitor_stats \
                 (id, system, monitor, type, created, res_min, res_max, total_count, success_count, res_sum) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(generate_id())
            .bind(monitor_system)
            .bind(monitor_id)
            .bind(tier.longer_type)
            .bind(now.timestamp_millis())
            .bind(stats.res_min)
            .bind(stats.res_max)
            .bind(stats.total_count)
            .bind(stats.success_count)
            .bind(stats.response_sum)
            .execute(&mut *tx)
            .await
            {
                eprintln!("failed to save monitor longer record err={err}");
            }
        }
    }

    tx.commit().await.map_err(|err| err.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn shorter_record_cutoffs_match_go() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 12, 0, 0).unwrap();
        let expected = [(0, -10), (1, -15), (2, -115), (3, -475)];
        for (idx, minutes) in expected {
            let cutoff = shorter_record_cutoff(&LONGER_RECORD_DATA[idx], now);
            assert_eq!(cutoff, now + Duration::minutes(minutes));
        }
    }
}
