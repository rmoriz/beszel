mod common;

use chrono::Duration;
use common::{insert_monitor_stat, insert_stat_row, insert_system, next_id, test_now, test_pool};
use records_rs::{
    delete_old_alerts_history, delete_old_records, delete_old_system_stats, format_pb_date,
};
use sqlx::SqlitePool;

async fn insert_alert(
    pool: &SqlitePool,
    user: &str,
    system: &str,
    value: i64,
    created: chrono::DateTime<chrono::Utc>,
) {
    sqlx::query(
        "INSERT INTO alerts_history (id, user, system, name, value, created) VALUES (?, ?, ?, 'CPU', ?, ?)",
    )
    .bind(next_id())
    .bind(user)
    .bind(system)
    .bind(value)
    .bind(format_pb_date(created))
    .execute(pool)
    .await
    .unwrap();
}

async fn row_exists(pool: &SqlitePool, table: &str, id: &str) -> bool {
    let sql = match table {
        "system_stats" => "SELECT COUNT(*) FROM system_stats WHERE id = ?",
        "container_stats" => "SELECT COUNT(*) FROM container_stats WHERE id = ?",
        "pve_stats" => "SELECT COUNT(*) FROM pve_stats WHERE id = ?",
        "network_monitor_stats" => "SELECT COUNT(*) FROM network_monitor_stats WHERE id = ?",
        other => panic!("unexpected table {other}"),
    };
    let count: i64 = sqlx::query_scalar(sql)
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap();
    count == 1
}

#[tokio::test]
async fn delete_old_records_trims_stats_and_alerts() {
    let pool = test_pool().await;
    let now = test_now();
    insert_system(&pool, "sys1", "up").await;

    let old_id = insert_stat_row(
        &pool,
        "system_stats",
        "sys1",
        "1m",
        r#"{"cpu": 50.0, "mem": 1024}"#,
        now - Duration::hours(2),
    )
    .await;
    let recent_id = insert_stat_row(
        &pool,
        "system_stats",
        "sys1",
        "1m",
        r#"{"cpu": 30.0, "mem": 512}"#,
        now - Duration::minutes(30),
    )
    .await;

    // More than countBeforeDeletion (250).
    for i in 0..260 {
        insert_alert(&pool, "user1", "sys1", i + 1, now - Duration::minutes(i)).await;
    }

    assert_eq!(common::count_rows(&pool, "system_stats").await, 2);
    assert_eq!(common::count_rows(&pool, "alerts_history").await, 260);

    delete_old_records(&pool, now).await;

    assert_eq!(common::count_rows(&pool, "system_stats").await, 1);
    assert!(!row_exists(&pool, "system_stats", &old_id).await);
    assert!(row_exists(&pool, "system_stats", &recent_id).await);
    assert_eq!(common::count_rows(&pool, "alerts_history").await, 200);
    let old_alerts: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM alerts_history WHERE value > 200")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(old_alerts, 0);
}

#[tokio::test]
async fn delete_old_system_stats_retention_tiers() {
    let pool = test_pool().await;
    let now = test_now();
    let cases = [
        ("1m", true, Duration::minutes(30)),
        ("1m", false, Duration::hours(2)),
        ("10m", true, Duration::hours(6)),
        ("10m", false, Duration::hours(24)),
        ("20m", true, Duration::hours(12)),
        ("20m", false, Duration::hours(48)),
        ("120m", true, Duration::days(3)),
        ("120m", false, Duration::days(10)),
        ("480m", true, Duration::days(15)),
        ("480m", false, Duration::days(45)),
    ];
    let collections = [
        "system_stats",
        "container_stats",
        "network_monitor_stats",
        "pve_stats",
    ];
    let mut expected_by_collection = Vec::new();
    for collection in collections {
        let mut expected = Vec::new();
        for (i, (record_type, should_be_kept, age)) in cases.iter().enumerate() {
            let created = now - *age;
            let id = if collection == "network_monitor_stats" {
                insert_monitor_stat(
                    &pool,
                    "sys1",
                    "mon1",
                    record_type,
                    created,
                    0.0,
                    0.0,
                    1,
                    1,
                    0,
                )
                .await
            } else {
                let stats = if collection == "system_stats" {
                    format!(r#"{{"cpu":{},"mem":{}}}"#, i * 10, i * 100)
                } else if collection == "container_stats" {
                    format!(
                        r#"[{{"name":"container{i}","cpu":{},"mem":{}}}]"#,
                        i * 5,
                        i * 50
                    )
                } else {
                    format!(r#"[{{"i":100,"name":"g","cpu":{}}}]"#, i)
                };
                insert_stat_row(&pool, collection, "sys1", record_type, &stats, created).await
            };
            expected.push((id, *should_be_kept));
        }
        expected_by_collection.push((collection, expected));
    }

    delete_old_system_stats(&pool, now).await.unwrap();

    for (collection, expected) in expected_by_collection {
        for (id, should_be_kept) in expected {
            assert_eq!(
                row_exists(&pool, collection, &id).await,
                should_be_kept,
                "{collection} {id}"
            );
        }
        let count: i64 = match collection {
            "system_stats" => common::count_rows(&pool, "system_stats").await,
            "container_stats" => common::count_rows(&pool, "container_stats").await,
            "network_monitor_stats" => common::count_rows(&pool, "network_monitor_stats").await,
            "pve_stats" => common::count_rows(&pool, "pve_stats").await,
            _ => unreachable!(),
        };
        assert_eq!(count, 5, "{collection}");
    }
}

#[tokio::test]
async fn delete_old_alerts_history_per_user() {
    let pool = test_pool().await;
    let now = test_now();

    for i in 0..100 {
        insert_alert(&pool, "user1", "sys1", i + 1, now - Duration::minutes(i)).await;
    }
    delete_old_alerts_history(&pool, 50, 150).await.unwrap();
    let user1_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM alerts_history WHERE user = 'user1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(user1_count, 100);

    for i in 0..300 {
        insert_alert(&pool, "user2", "sys1", i + 1, now - Duration::minutes(i)).await;
    }
    delete_old_alerts_history(&pool, 100, 200).await.unwrap();
    let user2_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM alerts_history WHERE user = 'user2'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(user2_count, 100);
    let max_remaining: i64 =
        sqlx::query_scalar("SELECT MAX(value) FROM alerts_history WHERE user = 'user2'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let min_remaining: i64 =
        sqlx::query_scalar("SELECT MIN(value) FROM alerts_history WHERE user = 'user2'")
            .fetch_one(&pool)
            .await
            .unwrap();
    // Newest 100 have value 1..100.
    assert_eq!(min_remaining, 1);
    assert_eq!(max_remaining, 100);
}

#[tokio::test]
async fn delete_old_alerts_history_edge_cases() {
    let pool = test_pool().await;
    let now = test_now();
    insert_system(&pool, "sys1", "up").await;
    for i in 0..5 {
        insert_alert(&pool, "few", "sys1", i + 1, now - Duration::minutes(i)).await;
    }
    delete_old_alerts_history(&pool, 10, 20).await.unwrap();
    assert_eq!(common::count_rows(&pool, "alerts_history").await, 5);

    // Empty table.
    let empty = test_pool().await;
    delete_old_alerts_history(&empty, 10, 20).await.unwrap();
    assert_eq!(common::count_rows(&empty, "alerts_history").await, 0);
}

#[tokio::test]
async fn delete_old_systemd_service_records() {
    let pool = test_pool().await;
    let now = test_now();
    insert_system(&pool, "sys1", "up").await;
    sqlx::query(
        "INSERT INTO systemd_services (id, system, name, state, sub, cpu, cpuPeak, memory, memPeak, updated) \
         VALUES (?, ?, ?, 0, 1, 5.0, 10.0, 1024000, 2048000, ?)",
    )
    .bind(next_id())
    .bind("sys1")
    .bind("nginx.service")
    .bind((now - Duration::minutes(25)).timestamp_millis())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO systemd_services (id, system, name, state, sub, cpu, cpuPeak, memory, memPeak, updated) \
         VALUES (?, ?, ?, 1, 0, 2.0, 3.0, 512000, 1024000, ?)",
    )
    .bind(next_id())
    .bind("sys1")
    .bind("apache.service")
    .bind((now - Duration::minutes(10)).timestamp_millis())
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(common::count_rows(&pool, "systemd_services").await, 2);
    delete_old_records(&pool, now).await;
    assert_eq!(common::count_rows(&pool, "systemd_services").await, 1);
    let name: String = sqlx::query_scalar("SELECT name FROM systemd_services")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(name, "apache.service");
}

#[tokio::test]
async fn delete_old_proxmox_and_container_records() {
    let pool = test_pool().await;
    let now = test_now();
    insert_system(&pool, "sys1", "up").await;

    for (vmid, age) in [(100, Duration::minutes(15)), (101, Duration::minutes(5))] {
        sqlx::query(
            "INSERT INTO pve_guests (id, system, vmid, name, updated) VALUES (?, ?, ?, 'g', ?)",
        )
        .bind(format!("guest{vmid}"))
        .bind("sys1")
        .bind(vmid)
        .bind((now - age).timestamp_millis())
        .execute(&pool)
        .await
        .unwrap();
    }
    insert_stat_row(
        &pool,
        "pve_stats",
        "sys1",
        "1m",
        r#"[{"i":100,"n":"g","c":1}]"#,
        now - Duration::hours(2),
    )
    .await;
    insert_stat_row(
        &pool,
        "pve_stats",
        "sys1",
        "1m",
        r#"[{"i":100,"n":"g","c":1}]"#,
        now - Duration::minutes(30),
    )
    .await;

    for (id, name, age) in [
        ("c_old", "old", Duration::minutes(15)),
        ("c_recent", "recent", Duration::minutes(5)),
    ] {
        sqlx::query("INSERT INTO containers (id, system, name, updated) VALUES (?, ?, ?, ?)")
            .bind(id)
            .bind("sys1")
            .bind(name)
            .bind((now - age).timestamp_millis())
            .execute(&pool)
            .await
            .unwrap();
    }

    delete_old_records(&pool, now).await;

    let guest_ids: Vec<String> = sqlx::query_scalar("SELECT id FROM pve_guests ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(guest_ids, vec!["guest101"]);
    assert_eq!(common::count_rows(&pool, "pve_stats").await, 1);
    let container_ids: Vec<String> = sqlx::query_scalar("SELECT id FROM containers ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(container_ids, vec!["c_recent"]);
}

#[tokio::test]
async fn delete_old_quiet_hours_one_time_only() {
    let pool = test_pool().await;
    let now = test_now();
    for (id, record_type, end) in [
        ("expired", "one-time", now - Duration::minutes(1)),
        ("active", "one-time", now + Duration::hours(1)),
        ("daily_expired", "daily", now - Duration::minutes(1)),
        ("daily_future", "daily", now + Duration::hours(2)),
    ] {
        sqlx::query("INSERT INTO quiet_hours (id, type, start, end) VALUES (?, ?, ?, ?)")
            .bind(id)
            .bind(record_type)
            .bind(format_pb_date(now - Duration::hours(2)))
            .bind(format_pb_date(end))
            .execute(&pool)
            .await
            .unwrap();
    }
    delete_old_records(&pool, now).await;
    let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM quiet_hours ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(ids, vec!["active", "daily_expired", "daily_future"]);
}
