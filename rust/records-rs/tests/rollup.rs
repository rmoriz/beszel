mod common;

use chrono::Duration;
use common::{
    insert_monitor, insert_monitor_stat, insert_stat_row, insert_system, test_now, test_pool,
};
use records_rs::{ContainerStats, GuestStats, SystemStats, create_longer_records, format_pb_date};
use sqlx::SqlitePool;

async fn stats_rows(
    pool: &SqlitePool,
    table: &str,
    system: &str,
    record_type: &str,
) -> Vec<(String, String)> {
    let sql = match table {
        "system_stats" => {
            "SELECT id, stats FROM system_stats WHERE system = ? AND type = ? ORDER BY created"
        }
        "container_stats" => {
            "SELECT id, stats FROM container_stats WHERE system = ? AND type = ? ORDER BY created"
        }
        "pve_stats" => {
            "SELECT id, stats FROM pve_stats WHERE system = ? AND type = ? ORDER BY created"
        }
        "network_monitor_stats" => {
            "SELECT id, monitor FROM network_monitor_stats WHERE system = ? AND type = ? ORDER BY created"
        }
        other => panic!("unexpected table {other}"),
    };
    sqlx::query_as(sql)
        .bind(system)
        .bind(record_type)
        .fetch_all(pool)
        .await
        .unwrap()
}

fn container_stats_json(cpu: i64) -> String {
    format!(r#"[{{"n":"test","c":{cpu}}}]"#)
}

fn pve_stats_json(cpu: i64) -> String {
    format!(r#"[{{"i":100,"n":"test","c":{cpu}}}]"#)
}

fn system_stats_json(cpu: i64) -> String {
    format!(r#"{{"cpu":{cpu}}}"#)
}

#[tokio::test]
async fn longer_records_prevent_duplicates() {
    for collection in [
        "system_stats",
        "container_stats",
        "network_monitor_stats",
        "pve_stats",
    ] {
        for (shorter, longer, count) in [("10m", "20m", 2), ("20m", "120m", 6), ("120m", "480m", 4)]
        {
            let pool = test_pool().await;
            let now = test_now();
            insert_system(&pool, "sys1", "up").await;
            let created = now - Duration::minutes(1);
            if collection == "network_monitor_stats" {
                insert_monitor(&pool, "mon1", "sys1", true).await;
                for _ in 0..count {
                    insert_monitor_stat(
                        &pool, "sys1", "mon1", shorter, created, 10.0, 10.0, 1, 1, 10,
                    )
                    .await;
                }
            } else {
                let stats = match collection {
                    "system_stats" => system_stats_json(10),
                    "container_stats" => container_stats_json(10),
                    "pve_stats" => pve_stats_json(10),
                    other => panic!("unexpected {other}"),
                };
                for _ in 0..count {
                    insert_stat_row(&pool, collection, "sys1", shorter, &stats, created).await;
                }
            }

            create_longer_records(&pool, now).await.unwrap();
            let first = stats_rows(&pool, collection, "sys1", longer).await;
            assert_eq!(first.len(), 1, "{collection}/{longer}");

            // The shorter records remain eligible, but the existing longer
            // record must prevent another rollup on a subsequent invocation.
            create_longer_records(&pool, now).await.unwrap();
            let second = stats_rows(&pool, collection, "sys1", longer).await;
            assert_eq!(second.len(), 1, "{collection}/{longer}");
            assert_eq!(first[0].0, second[0].0, "{collection}/{longer}");
        }
    }
}

#[tokio::test]
async fn longer_records_exclude_previous_interval() {
    for collection in ["system_stats", "container_stats", "pve_stats"] {
        for (shorter, longer, window_minutes, count) in
            [("10m", "20m", 20, 2), ("20m", "120m", 120, 6)]
        {
            let pool = test_pool().await;
            let now = test_now();
            insert_system(&pool, "sys1", "up").await;
            let window = Duration::minutes(window_minutes);
            let shorter_period = window / count;
            let stats_for = |cpu| match collection {
                "system_stats" => system_stats_json(cpu),
                "container_stats" => container_stats_json(cpu),
                "pve_stats" => pve_stats_json(cpu),
                other => panic!("unexpected {other}"),
            };
            // Records covering the intervals inside the rollup window, each saved
            // slightly after its interval ends.
            for i in 0..count {
                let created = now - window + shorter_period * (i + 1) + Duration::milliseconds(400);
                insert_stat_row(&pool, collection, "sys1", shorter, &stats_for(10), created).await;
            }
            // A record saved just after the cutoff still covers the previous
            // interval and must not be included.
            insert_stat_row(
                &pool,
                collection,
                "sys1",
                shorter,
                &stats_for(100),
                now - window + Duration::seconds(5),
            )
            .await;

            create_longer_records(&pool, now).await.unwrap();
            let rollups = stats_rows(&pool, collection, "sys1", longer).await;
            assert_eq!(rollups.len(), 1, "{collection}/{longer}");
            let stats_json = &rollups[0].1;
            match collection {
                "system_stats" => {
                    let stats: SystemStats = serde_json::from_str(stats_json).unwrap();
                    assert_eq!(stats.cpu, 10.0, "{collection}/{longer}");
                }
                "container_stats" => {
                    let stats: Vec<ContainerStats> = serde_json::from_str(stats_json).unwrap();
                    for entry in stats {
                        assert_eq!(entry.cpu, 10.0, "{collection}/{longer}");
                    }
                }
                "pve_stats" => {
                    let stats: Vec<GuestStats> = serde_json::from_str(stats_json).unwrap();
                    for entry in stats {
                        assert_eq!(entry.cpu, 10.0, "{collection}/{longer}");
                    }
                }
                _ => {}
            }
        }
    }
}

struct KeepInputCase {
    name: &'static str,
    shorter: &'static str,
    longer: &'static str,
    count: i64,
    period_minutes: i64,
    newest_age_ms: i64,
    missing: i64,
    want_cpu: f64,
}

#[tokio::test]
async fn longer_records_keep_valid_inputs() {
    let cases = [
        KeepInputCase {
            name: "minute_samples",
            shorter: "1m",
            longer: "10m",
            count: 10,
            period_minutes: 1,
            newest_age_ms: 30_000,
            missing: -1,
            want_cpu: 19.0,
        },
        KeepInputCase {
            name: "minute_samples_one_missing",
            shorter: "1m",
            longer: "10m",
            count: 10,
            period_minutes: 1,
            newest_age_ms: 30_000,
            missing: 5,
            want_cpu: 20.0,
        },
        KeepInputCase {
            name: "delayed_20m_job",
            shorter: "10m",
            longer: "20m",
            count: 2,
            period_minutes: 10,
            newest_age_ms: 2_000,
            missing: -1,
            want_cpu: 55.0,
        },
        KeepInputCase {
            name: "delayed_120m_job",
            shorter: "20m",
            longer: "120m",
            count: 6,
            period_minutes: 20,
            newest_age_ms: 2_000,
            missing: -1,
            want_cpu: 25.0,
        },
        KeepInputCase {
            name: "delayed_480m_job",
            shorter: "120m",
            longer: "480m",
            count: 4,
            period_minutes: 120,
            newest_age_ms: 2_000,
            missing: -1,
            want_cpu: 32.5,
        },
    ];
    for collection in ["system_stats", "container_stats", "pve_stats"] {
        for case in &cases {
            let pool = test_pool().await;
            let now = test_now();
            insert_system(&pool, "sys1", "up").await;
            for i in 0..case.count {
                if i == case.missing {
                    continue;
                }
                let cpu = if i == 0 { 100 } else { 10 };
                let stats = match collection {
                    "system_stats" => system_stats_json(cpu),
                    "container_stats" => container_stats_json(cpu),
                    "pve_stats" => pve_stats_json(cpu),
                    other => panic!("unexpected {other}"),
                };
                let created = now
                    - Duration::milliseconds(case.newest_age_ms)
                    - Duration::minutes(case.period_minutes)
                        * i32::try_from(case.count - 1 - i).unwrap();
                insert_stat_row(&pool, collection, "sys1", case.shorter, &stats, created).await;
            }
            create_longer_records(&pool, now).await.unwrap();
            let rollups = stats_rows(&pool, collection, "sys1", case.longer).await;
            assert_eq!(rollups.len(), 1, "{collection}/{}", case.name);
            let stats_json = &rollups[0].1;
            match collection {
                "system_stats" => {
                    let stats: SystemStats = serde_json::from_str(stats_json).unwrap();
                    assert_eq!(stats.cpu, case.want_cpu, "{collection}/{}", case.name);
                }
                "container_stats" => {
                    let stats: Vec<ContainerStats> = serde_json::from_str(stats_json).unwrap();
                    assert_eq!(stats.len(), 1, "{collection}/{}", case.name);
                    assert_eq!(stats[0].cpu, case.want_cpu, "{collection}/{}", case.name);
                }
                "pve_stats" => {
                    let stats: Vec<GuestStats> = serde_json::from_str(stats_json).unwrap();
                    assert_eq!(stats.len(), 1, "{collection}/{}", case.name);
                    assert_eq!(stats[0].cpu, case.want_cpu, "{collection}/{}", case.name);
                }
                _ => {}
            }
        }
    }
}

#[tokio::test]
async fn longer_records_preserve_creation_order() {
    let pool = test_pool().await;
    let now = test_now();
    insert_system(&pool, "sys1", "up").await;
    let count = 10;
    for i in 0..count {
        let charge_state = if i == count - 1 { 1 } else { 0 };
        let stats = format!(r#"{{"cpu":10,"bat":[80,{charge_state}]}}"#);
        let created = now - Duration::minutes(15) + Duration::minutes(i + 1);
        insert_stat_row(&pool, "system_stats", "sys1", "10m", &stats, created).await;
    }
    create_longer_records(&pool, now).await.unwrap();
    let rollups = stats_rows(&pool, "system_stats", "sys1", "20m").await;
    assert_eq!(rollups.len(), 1);
    let stats: SystemStats = serde_json::from_str(&rollups[0].1).unwrap();
    assert_eq!(
        stats.battery[1], 1,
        "charge state must come from the newest record"
    );
}

#[tokio::test]
async fn rollup_record_autodates_and_generated_ids() {
    let pool = test_pool().await;
    let now = test_now();
    insert_system(&pool, "sys1", "up").await;
    for i in 0..9 {
        insert_stat_row(
            &pool,
            "system_stats",
            "sys1",
            "1m",
            r#"{"cpu":10}"#,
            now - Duration::minutes(9) + Duration::minutes(i),
        )
        .await;
    }
    create_longer_records(&pool, now).await.unwrap();
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT id, created, updated FROM system_stats WHERE system = 'sys1' AND type = '10m'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1);
    let (id, created, updated) = &rows[0];
    assert_eq!(id.len(), 15);
    assert!(
        id.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    );
    assert_eq!(created, &format_pb_date(now));
    assert_eq!(updated, &format_pb_date(now));

    // Eight minute records are below the threshold of nine.
    let pool2 = test_pool().await;
    insert_system(&pool2, "sys1", "up").await;
    for i in 0..8 {
        insert_stat_row(
            &pool2,
            "system_stats",
            "sys1",
            "1m",
            r#"{"cpu":10}"#,
            now - Duration::minutes(9) + Duration::minutes(i),
        )
        .await;
    }
    create_longer_records(&pool2, now).await.unwrap();
    assert!(
        stats_rows(&pool2, "system_stats", "sys1", "10m")
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn down_systems_are_not_rolled_up() {
    let pool = test_pool().await;
    let now = test_now();
    insert_system(&pool, "sys1", "down").await;
    for i in 0..10 {
        insert_stat_row(
            &pool,
            "system_stats",
            "sys1",
            "1m",
            r#"{"cpu":10}"#,
            now - Duration::minutes(9) + Duration::minutes(i),
        )
        .await;
    }
    create_longer_records(&pool, now).await.unwrap();
    assert!(
        stats_rows(&pool, "system_stats", "sys1", "10m")
            .await
            .is_empty()
    );
}
