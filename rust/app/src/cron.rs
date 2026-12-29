//! Scheduled record rollups and retention cleanup.
//!
//! Mirrors the two PocketBase cron jobs registered by the hub:
//! - `create longer records` every 10 minutes at :00/:10/:20/... UTC
//! - `delete old records` hourly at minute 08 UTC.

use std::time::Duration;

use chrono::{DateTime, Timelike, Utc};
use sqlx::SqlitePool;

/// Delay until the next occurrence of `minute` in each hour.
pub fn delay_until_hour_minute(now: DateTime<Utc>, minute: u32) -> Duration {
    let current = now.minute() as i64 * 60 + now.second() as i64;
    let target = (minute % 60) as i64 * 60;
    let delta = if target > current {
        target - current
    } else {
        3600 - current + target
    };
    Duration::from_secs(delta.max(1) as u64)
}

/// Delay until the next multiple of `period_minutes` since the UTC hour/day boundary.
pub fn delay_until_interval(now: DateTime<Utc>, period_minutes: u32) -> Duration {
    let period = (period_minutes.max(1) as i64) * 60;
    let current = now.minute() as i64 * 60 + now.second() as i64;
    let rem = current.rem_euclid(period);
    let delta = if rem == 0 { period } else { period - rem };
    Duration::from_secs(delta.max(1) as u64)
}

/// Spawns the rollup and cleanup background jobs.
pub fn spawn(pool: SqlitePool) {
    let rollup_pool = pool.clone();
    tokio::spawn(async move {
        loop {
            let delay = delay_until_interval(Utc::now(), 10);
            tokio::time::sleep(delay).await;
            if let Err(err) = records_rs::create_longer_records(&rollup_pool, Utc::now()).await {
                eprintln!("failed to create longer records: {err}");
            }
        }
    });

    tokio::spawn(async move {
        loop {
            let delay = delay_until_hour_minute(Utc::now(), 8);
            tokio::time::sleep(delay).await;
            records_rs::delete_old_records(&pool, Utc::now()).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn utc(h: u32, m: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 29, h, m, s).unwrap()
    }

    #[test]
    fn hourly_minute_delay() {
        assert_eq!(delay_until_hour_minute(utc(10, 7, 59), 8).as_secs(), 1);
        assert_eq!(delay_until_hour_minute(utc(10, 8, 0), 8).as_secs(), 3600);
        assert_eq!(delay_until_hour_minute(utc(10, 8, 1), 8).as_secs(), 3599);
        assert_eq!(delay_until_hour_minute(utc(23, 59, 0), 8).as_secs(), 540);
    }

    #[test]
    fn interval_delay() {
        assert_eq!(delay_until_interval(utc(10, 0, 0), 10).as_secs(), 600);
        assert_eq!(delay_until_interval(utc(10, 9, 59), 10).as_secs(), 1);
        assert_eq!(delay_until_interval(utc(10, 10, 1), 10).as_secs(), 599);
        assert_eq!(delay_until_interval(utc(10, 59, 0), 10).as_secs(), 60);
    }
}
