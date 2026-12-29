mod common;

use chrono::Duration;
use common::{
    insert_monitor, insert_monitor_stat, insert_stat_row, insert_system, test_now, test_pool,
};
use records_rs::{MonitorStats, average_monitor_stats, create_longer_records};
use sqlx::Row;

async fn update_monitor_stat(
    pool: &sqlx::SqlitePool,
    id: &str,
    res_min: f64,
    res_max: f64,
    total_count: i64,
    success_count: i64,
    res_sum: i64,
) {
    sqlx::query(
        "UPDATE network_monitor_stats SET res_min = ?, res_max = ?, total_count = ?, \
         success_count = ?, res_sum = ? WHERE id = ?",
    )
    .bind(res_min)
    .bind(res_max)
    .bind(total_count)
    .bind(success_count)
    .bind(res_sum)
    .bind(id)
    .execute(pool)
    .await
    .unwrap();
}

async fn monitor_rollup_rows(
    pool: &sqlx::SqlitePool,
    monitor_id: &str,
    record_type: &str,
) -> Vec<(f64, f64, i64, i64, i64)> {
    sqlx::query(
        "SELECT CAST(res_min AS REAL), CAST(res_max AS REAL), \
         CAST(total_count AS INTEGER), CAST(success_count AS INTEGER), \
         CAST(res_sum AS INTEGER) \
         FROM network_monitor_stats WHERE monitor = ? AND type = ? ORDER BY created",
    )
    .bind(monitor_id)
    .bind(record_type)
    .fetch_all(pool)
    .await
    .unwrap()
    .into_iter()
    .map(|row| {
        (
            row.get::<f64, _>(0),
            row.get::<f64, _>(1),
            row.get::<i64, _>(2),
            row.get::<i64, _>(3),
            row.get::<i64, _>(4),
        )
    })
    .collect()
}

#[tokio::test]
async fn average_monitor_stats_weights_and_rollups() {
    let pool = test_pool().await;
    let now = test_now();
    let created = now.timestamp_millis();
    insert_system(&pool, "sys1", "up").await;
    insert_monitor(&pool, "mon1", "sys1", true).await;
    let record_a = insert_monitor_stat(&pool, "sys1", "mon1", "1m", now, 5.0, 20.0, 6, 6, 60).await;
    let record_b =
        insert_monitor_stat(&pool, "sys1", "mon1", "1m", now, 10.0, 60.0, 1, 1, 22).await;

    let (result, count) = average_monitor_stats(&pool, "mon1", "1m", created - 1)
        .await
        .unwrap();
    assert_eq!(count, 2);
    assert_eq!(
        result,
        MonitorStats {
            res_avg: 11.71,
            res_min: 5.0,
            res_max: 60.0,
            loss: 0.0,
            total_count: 7,
            success_count: 7,
            response_sum: 82,
        }
    );

    for (monitor, record_type, after) in [
        ("missing", "1m", created - 1),
        ("mon1", "10m", created - 1),
        ("mon1", "1m", created),
    ] {
        let (stats, count) = average_monitor_stats(&pool, monitor, record_type, after)
            .await
            .unwrap();
        assert_eq!(count, 0);
        assert_eq!(stats, MonitorStats::default());
    }

    // A failure-only bucket counts toward loss but must not lower latency.
    update_monitor_stat(&pool, &record_b, 0.0, 0.0, 1, 0, 0).await;
    let (result, count) = average_monitor_stats(&pool, "mon1", "1m", created - 1)
        .await
        .unwrap();
    assert_eq!(count, 2);
    assert_eq!(
        result,
        MonitorStats {
            res_avg: 10.0,
            res_min: 5.0,
            res_max: 20.0,
            loss: 14.29,
            total_count: 7,
            success_count: 6,
            response_sum: 60,
        }
    );

    // Sparse monitor records must propagate through every rollup level.
    create_longer_records(&pool, now).await.unwrap();
    for record_type in ["10m", "20m", "120m", "480m"] {
        let rollups = monitor_rollup_rows(&pool, "mon1", record_type).await;
        assert_eq!(rollups.len(), 1, "{record_type}");
        let (res_min, res_max, total, success, sum) = rollups[0];
        assert_eq!(res_min, 5.0);
        assert_eq!(res_max, 20.0);
        assert_eq!(total, 7);
        assert_eq!(success, 6);
        assert_eq!(sum, 60);

        // A sibling with a different number of probes must retain its actual
        // weight when the next tier combines their underlying counts.
        insert_monitor_stat(
            &pool,
            "sys1",
            "mon1",
            record_type,
            now,
            100.0,
            100.0,
            3,
            1,
            100,
        )
        .await;
        let (merged, count) = average_monitor_stats(&pool, "mon1", record_type, created - 1)
            .await
            .unwrap();
        assert_eq!(count, 2);
        assert_eq!(
            merged,
            MonitorStats {
                res_avg: 22.86,
                res_min: 5.0,
                res_max: 100.0,
                loss: 30.0,
                total_count: 10,
                success_count: 7,
                response_sum: 160,
            }
        );
    }

    // All failures produce zero latency, while a genuine zero-microsecond
    // success remains a valid minimum (it must not be filtered out as a sentinel).
    update_monitor_stat(&pool, &record_a, 5.0, 20.0, 6, 0, 0).await;
    let (result, _) = average_monitor_stats(&pool, "mon1", "1m", created - 1)
        .await
        .unwrap();
    assert_eq!(
        result,
        MonitorStats {
            res_avg: 0.0,
            res_min: 0.0,
            res_max: 0.0,
            loss: 100.0,
            total_count: 7,
            success_count: 0,
            response_sum: 0,
        }
    );
    update_monitor_stat(&pool, &record_a, 0.0, 0.0, 6, 1, 0).await;
    let (result, _) = average_monitor_stats(&pool, "mon1", "1m", created - 1)
        .await
        .unwrap();
    assert_eq!(
        result,
        MonitorStats {
            res_avg: 0.0,
            res_min: 0.0,
            res_max: 0.0,
            loss: 85.71,
            total_count: 7,
            success_count: 1,
            response_sum: 0,
        }
    );
}

#[tokio::test]
async fn sparse_monitor_rollups() {
    let cases = [
        ("five minute interval", 300, 2, false),
        ("ten minute interval", 600, 1, false),
        ("fifteen minute interval", 900, 1, false),
        ("empty window", 900, 0, false),
        ("disabled with pending history", 300, 2, true),
        ("disabled empty window", 900, 0, true),
    ];
    for (name, interval, samples, disabled) in cases {
        let pool = test_pool().await;
        let now = test_now();
        insert_system(&pool, "sys1", "up").await;
        insert_monitor(&pool, "mon1", "sys1", true).await;
        for i in 0..samples {
            let created = now - Duration::minutes(1) - Duration::seconds(i * interval);
            insert_monitor_stat(&pool, "sys1", "mon1", "1m", created, 8.0, 20.0, 4, 3, 36).await;
        }
        // Other collections must still reject fewer than nine minute records.
        for _ in 0..8 {
            insert_stat_row(&pool, "system_stats", "sys1", "1m", r#"{"cpu":10}"#, now).await;
            insert_stat_row(
                &pool,
                "container_stats",
                "sys1",
                "1m",
                r#"[{"name":"test","cpu":10}]"#,
                now,
            )
            .await;
        }
        if disabled {
            sqlx::query("UPDATE network_monitors SET enabled = FALSE WHERE id = 'mon1'")
                .execute(&pool)
                .await
                .unwrap();
        }
        create_longer_records(&pool, now).await.unwrap();
        for record_type in ["10m", "20m", "120m", "480m"] {
            let rollups = monitor_rollup_rows(&pool, "mon1", record_type).await;
            if samples == 0 {
                assert!(rollups.is_empty(), "{name} {record_type}");
            } else {
                assert_eq!(rollups.len(), 1, "{name} {record_type}");
                let (res_min, res_max, total, success, sum) = rollups[0];
                assert_eq!(res_min, 8.0, "{name} {record_type}");
                assert_eq!(res_max, 20.0, "{name} {record_type}");
                assert_eq!(total, 4 * samples, "{name} {record_type}");
                assert_eq!(success, 3 * samples, "{name} {record_type}");
                assert_eq!(sum, 36 * samples, "{name} {record_type}");
            }
            for (table, sql) in [
                (
                    "system_stats",
                    "SELECT COUNT(*) FROM system_stats WHERE system = ? AND type = ?",
                ),
                (
                    "container_stats",
                    "SELECT COUNT(*) FROM container_stats WHERE system = ? AND type = ?",
                ),
            ] {
                let count: i64 = sqlx::query_scalar(sql)
                    .bind("sys1")
                    .bind(record_type)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
                assert_eq!(count, 0, "{name} {table} {record_type}");
            }
        }
    }
}

#[tokio::test]
async fn monitor_rollup_excludes_previous_interval() {
    let pool = test_pool().await;
    let now = test_now();
    insert_system(&pool, "sys1", "up").await;
    insert_monitor(&pool, "mon1", "sys1", true).await;
    let seed = |record_type: &'static str, created, total| {
        let pool = pool.clone();
        async move {
            insert_monitor_stat(
                &pool,
                "sys1",
                "mon1",
                record_type,
                created,
                8.0,
                20.0,
                total,
                total,
                total,
            )
            .await;
        }
    };
    seed("1m", now - Duration::minutes(1), 4).await;
    seed(
        "10m",
        now - Duration::minutes(10) + Duration::milliseconds(50),
        4,
    )
    .await;
    seed(
        "10m",
        now - Duration::minutes(20) + Duration::milliseconds(50),
        100,
    )
    .await;
    create_longer_records(&pool, now).await.unwrap();
    let rollups = monitor_rollup_rows(&pool, "mon1", "20m").await;
    assert_eq!(rollups.len(), 1);
    assert_eq!(rollups[0].2, 8);
}

#[tokio::test]
async fn monitor_rollup_offset_phase() {
    let pool = test_pool().await;
    let now = test_now();
    insert_system(&pool, "sys1", "up").await;
    insert_monitor(&pool, "mon1", "sys1", true).await;
    insert_monitor_stat(
        &pool,
        "sys1",
        "mon1",
        "120m",
        now - Duration::minutes(120) - Duration::milliseconds(50),
        8.0,
        20.0,
        1000,
        1000,
        1000,
    )
    .await;
    for i in 0..6 {
        insert_monitor_stat(
            &pool,
            "sys1",
            "mon1",
            "20m",
            now - Duration::minutes(10 + 20 * i) - Duration::milliseconds(50),
            8.0,
            20.0,
            4,
            4,
            4,
        )
        .await;
    }
    create_longer_records(&pool, now).await.unwrap();
    let rollups = monitor_rollup_rows(&pool, "mon1", "120m").await;
    assert_eq!(rollups.len(), 2);
    let got = rollups.iter().map(|row| row.2).find(|count| *count != 1000);
    assert_eq!(got, Some(24));
}
