//! Device-specific alert evaluators ported from `internal/alerts`:
//! system thresholds and averages, package updates, systemd, containers,
//! SMART, ZFS pool health, reboot and network monitor loss/certificate alerts.

// These evaluators are the hub-facing alert API used by the agent transport
// (P1/P2); some are not wired to a route yet until transports are ported.
#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Duration, TimeZone, Utc};
use records_rs::{SystemStats, ZfsPool};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};

use crate::alerts::{self, AlertMessageData, CachedAlertData};
use crate::util::{format_pb_date, get_env, now_pb_date};

pub const CONTAINER_ALERT_NAME: &str = "ContainerHealth";
pub const SYSTEMD_ALERT_NAME: &str = "SystemdFailed";
pub const REBOOT_ALERT_NAME: &str = "Reboot";
pub const PACKAGE_UPDATE_ALERT_NAME: &str = "PackageUpdates";
pub const NETWORK_MONITOR_LOSS_ALERT: &str = "NetworkMonitorLoss";
pub const NETWORK_MONITOR_CERT_ALERT: &str = "NetworkMonitorCert";
pub const MAX_CERT_ALERT_DAYS: f64 = 365.0;
pub const DOCKER_HEALTH_UNHEALTHY: u8 = 3;

const EXCLUDED_SYSTEM_ALERT_NAMES: [&str; 7] = [
    "Status",
    REBOOT_ALERT_NAME,
    SYSTEMD_ALERT_NAME,
    CONTAINER_ALERT_NAME,
    NETWORK_MONITOR_LOSS_ALERT,
    NETWORK_MONITOR_CERT_ALERT,
    PACKAGE_UPDATE_ALERT_NAME,
];

#[derive(Debug, Clone, Default)]
pub struct AlertSystemInfo {
    pub cpu: f64,
    pub mem_pct: f64,
    pub disk_pct: f64,
    pub bandwidth_bytes: u64,
    pub gpu_pct: f64,
    pub dashboard_temp: f64,
    pub load_avg: [f64; 3],
    pub battery: [u8; 2],
    pub package_updates: Vec<u16>,
    pub services: Vec<u16>,
    pub inodes_pct: f64,
}

#[derive(Debug, Clone, Default)]
pub struct AlertContainer {
    pub id: String,
    pub name: String,
    pub health: u8,
}

#[derive(Debug, Clone, Default)]
pub struct MonitorAlertResult {
    pub packet_loss_1h: f64,
    pub last_probe_at: i64,
    pub sample_count: i64,
}

#[derive(Debug, Clone, Default)]
pub struct AlertCombinedData {
    pub info: AlertSystemInfo,
    pub stats: SystemStats,
    pub containers: Option<Vec<AlertContainer>>,
}

#[derive(Debug, Clone)]
struct SystemContext {
    id: String,
    name: String,
    status: String,
    updated: DateTime<Utc>,
    info: Value,
}

async fn load_system(pool: &SqlitePool, system_id: &str) -> Result<Option<SystemContext>, String> {
    let row = sqlx::query(
        "SELECT id, name, status, updated, COALESCE(CAST(info AS TEXT), '{}') AS info FROM systems WHERE id = ?",
    )
    .bind(system_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| e.to_string())?;
    let Some(row) = row else {
        return Ok(None);
    };
    let updated_raw: String = row.try_get("updated").unwrap_or_default();
    let updated = alerts::parse_pb_date(&updated_raw).unwrap_or_else(Utc::now);
    let info_raw: String = row.try_get("info").unwrap_or_else(|_| "{}".into());
    let info = serde_json::from_str::<Value>(&info_raw).unwrap_or(Value::Null);
    Ok(Some(SystemContext {
        id: row.try_get("id").unwrap_or_default(),
        name: row.try_get("name").unwrap_or_default(),
        status: row.try_get("status").unwrap_or_default(),
        updated,
        info,
    }))
}

fn system_users(info: &Value) -> Vec<String> {
    info.get("users")
        .cloned()
        .unwrap_or(Value::Null)
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default()
}

async fn load_system_users(pool: &SqlitePool, system_id: &str) -> Vec<String> {
    let raw: Option<String> =
        sqlx::query_scalar("SELECT COALESCE(CAST(users AS TEXT), '[]') FROM systems WHERE id = ?")
            .bind(system_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    raw.and_then(|raw| serde_json::from_str::<Vec<String>>(&raw).ok())
        .unwrap_or_default()
}

async fn link_for(pool: &SqlitePool, system_id: &str) -> String {
    let base = alerts::load_app_url(pool).await;
    alerts::make_link(&base, &["system", system_id])
}

async fn send_alert_logged(pool: &SqlitePool, data: AlertMessageData) {
    if let Err(err) = alerts::send_alert(pool, &data).await {
        eprintln!("failed to send alert: {err}");
    }
}

fn has_representative_battery(stats: &SystemStats) -> bool {
    let legacy = stats.battery;
    legacy != [0, 0]
        || stats
            .batteries
            .as_ref()
            .is_some_and(|batteries| !batteries.is_empty())
}

fn cpu_state_alert_value(name: &str, breakdown: Option<&Vec<f64>>) -> Option<f64> {
    let index = match name {
        "CPUIOWait" => 2,
        "CPUSteal" => 3,
        _ => return None,
    };
    let breakdown = breakdown?;
    if breakdown.len() < 5 {
        return None;
    }
    let total: f64 = breakdown.iter().sum();
    if total <= 0.0 {
        return None;
    }
    breakdown.get(index).copied()
}

fn zfs_pool_name<'a>(key: &'a str, pool: &'a ZfsPool) -> &'a str {
    if pool.display_name.is_empty() {
        key
    } else {
        &pool.display_name
    }
}

fn zfs_disk_alert_key(pool_name: &str) -> String {
    format!("zfs:{pool_name}")
}

fn disk_alert_descriptor(key: &str) -> String {
    if let Some(pool_name) = key.strip_prefix("zfs:") {
        format!("Usage of storage pool {pool_name}")
    } else {
        format!("Usage of {key}")
    }
}

fn inode_alert_descriptor(key: &str) -> String {
    format!("Inode usage of {key}")
}

struct CurrentAlertValue {
    value: f64,
    unit: &'static str,
    descriptor: String,
}

fn current_alert_value(
    name: &str,
    info: &AlertSystemInfo,
    stats: &SystemStats,
) -> Option<CurrentAlertValue> {
    let (value, unit, descriptor) = match name {
        "CPU" => (info.cpu, "%", String::new()),
        "Memory" => (info.mem_pct, "%", String::new()),
        "Bandwidth" => (
            info.bandwidth_bytes as f64 / (1024.0 * 1024.0),
            " MB/s",
            String::new(),
        ),
        "Disk" => {
            let mut max_used_pct = info.disk_pct;
            let mut max_key = "root".to_string();
            if let Some(extra) = &stats.extra_fs {
                for (key, fs) in extra {
                    let Some(fs) = fs else { continue };
                    if fs.disk_total <= 0.0 {
                        continue;
                    }
                    let used_pct = fs.disk_used / fs.disk_total * 100.0;
                    if used_pct > max_used_pct {
                        max_used_pct = used_pct;
                        max_key = key.clone();
                    }
                }
            }
            if let Some(pools) = &stats.zfs_pools {
                for (key, pool) in pools {
                    let Some(pool) = pool else { continue };
                    if !pool.raw && pool.total > 0.0 {
                        let used_pct = pool.used / pool.total * 100.0;
                        if used_pct > max_used_pct {
                            max_used_pct = used_pct;
                            max_key = zfs_disk_alert_key(zfs_pool_name(key, pool));
                        }
                    }
                }
            }
            (max_used_pct, "%", disk_alert_descriptor(&max_key))
        }
        "Inodes" => {
            let mut max_used_pct = info.inodes_pct;
            let mut max_key = "root".to_string();
            if let Some(extra) = &stats.extra_fs {
                for (key, fs) in extra {
                    let Some(fs) = fs else { continue };
                    if fs.inodes_total <= 0.0 {
                        continue;
                    }
                    let used_pct = fs.inodes_used / fs.inodes_total * 100.0;
                    if used_pct > max_used_pct {
                        max_used_pct = used_pct;
                        max_key = key.clone();
                    }
                }
            }
            (max_used_pct, "%", inode_alert_descriptor(&max_key))
        }
        "Temperature" => {
            let mut value = info.dashboard_temp;
            let mut descriptor = String::new();
            if let Some(temps) = &stats.temperatures {
                for (key, temp) in temps {
                    if *temp >= value {
                        value = *temp;
                        descriptor = format!("Highest sensor {key}");
                    }
                }
            }
            if value < 1.0 {
                return None;
            }
            (value, "°C", descriptor)
        }
        "LoadAvg1" => (info.load_avg[0], "", String::new()),
        "LoadAvg5" => (info.load_avg[1], "", String::new()),
        "LoadAvg15" => (info.load_avg[2], "", String::new()),
        "GPU" => (info.gpu_pct, "%", String::new()),
        "Battery" => {
            if !has_representative_battery(stats) {
                return None;
            }
            (stats.battery[0] as f64, "%", String::new())
        }
        _ => (
            cpu_state_alert_value(name, stats.cpu_breakdown.as_ref())?,
            "%",
            String::new(),
        ),
    };
    Some(CurrentAlertValue {
        value,
        unit,
        descriptor,
    })
}

fn is_low_alert(name: &str) -> bool {
    name == "Battery"
}

fn user_temperature_from_settings(settings: &Value, celsius: f64) -> (f64, &'static str) {
    let raw = settings.get("unitTemp");
    let as_text = match raw {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    };
    if as_text.trim_matches('"') == "3" {
        (celsius * 1.8 + 32.0, "°F")
    } else {
        (celsius, "°C")
    }
}

async fn user_temperature(pool: &SqlitePool, user_id: &str, celsius: f64) -> (f64, &'static str) {
    let raw: Option<String> = sqlx::query_scalar(
        "SELECT CAST(settings AS TEXT) FROM user_settings WHERE user = ? LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    let Some(raw) = raw else {
        return (celsius, "°C");
    };
    let Ok(settings) = serde_json::from_str::<Value>(&raw) else {
        return (celsius, "°C");
    };
    user_temperature_from_settings(&settings, celsius)
}

#[derive(Debug, Clone)]
struct SystemAlertData {
    alert: CachedAlertData,
    name: String,
    unit: &'static str,
    value: f64,
    threshold: f64,
    triggered: bool,
    time: Option<DateTime<Utc>>,
    count: u32,
    min: u8,
    map_sums: BTreeMap<String, f32>,
    descriptor: String,
}

impl SystemAlertData {
    fn new(alert: CachedAlertData, name: &str, unit: &'static str, value: f64) -> Self {
        let min = alert.min.max(1);
        Self {
            threshold: alert.value,
            triggered: alert.triggered,
            alert,
            name: name.to_string(),
            unit,
            value,
            time: None,
            count: 0,
            min,
            map_sums: BTreeMap::new(),
            descriptor: String::new(),
        }
    }
}

async fn send_system_alert(
    pool: &SqlitePool,
    system: &SystemContext,
    alert: &SystemAlertData,
) -> Result<(), String> {
    let mut display_name = alert.name.clone();
    if display_name == "CPUIOWait" {
        display_name = "CPU I/O Wait".into();
    } else if display_name == "CPUSteal" {
        display_name = "CPU Steal Time".into();
    }
    if display_name == "Disk" {
        display_name.push_str(" usage");
    } else if display_name == "Inodes" {
        display_name = "Inode usage".into();
    } else if let Some(suffix) = display_name.strip_prefix("LoadAvg") {
        display_name = format!("{suffix}m Load");
    }
    let title_alert_name =
        if display_name != "CPU" && display_name != "GPU" && !display_name.starts_with("CPU") {
            display_name.to_lowercase()
        } else {
            display_name.clone()
        };
    let low_alert = is_low_alert(&display_name);
    let subject = match (alert.triggered, low_alert) {
        (true, true) => format!("{} {title_alert_name} below threshold", system.name),
        (true, false) => format!("{} {title_alert_name} above threshold", system.name),
        (false, true) => format!("{} {title_alert_name} above threshold", system.name),
        (false, false) => format!("{} {title_alert_name} below threshold", system.name),
    };
    let minutes_label = if alert.min > 1 { "minutes" } else { "minute" };
    let mut descriptor = alert.descriptor.clone();
    if descriptor.is_empty() {
        descriptor = display_name.clone();
    }
    let (value, unit) = if alert.unit == "°C" {
        user_temperature(pool, &alert.alert.user_id, alert.value).await
    } else {
        (alert.value, alert.unit)
    };
    let body = format!(
        "{descriptor} averaged {value:.2}{unit} for the previous {} {minutes_label}.",
        alert.min
    );
    alerts::set_alert_triggered(pool, &alert.alert, alert.triggered).await?;
    let link = link_for(pool, &system.id).await;
    send_alert_logged(
        pool,
        AlertMessageData {
            user_id: alert.alert.user_id.clone(),
            system_id: system.id.clone(),
            title: subject,
            message: body,
            link,
            link_text: format!("View {}", system.name),
        },
    )
    .await;
    Ok(())
}

/// Port of `HandleSystemAlerts` including systemd and package update alerts.
pub async fn handle_system_alerts(
    pool: &SqlitePool,
    system_id: &str,
    data: Option<&AlertCombinedData>,
) -> Result<(), String> {
    let Some(system) = load_system(pool, system_id).await? else {
        return Ok(());
    };
    if let Err(err) = handle_systemd_alerts_for(pool, &system).await {
        eprintln!("error handling systemd alerts: {err}");
    }
    let Some(data) = data else {
        return Ok(());
    };
    if let Err(err) = handle_package_update_alerts(pool, &system, data).await {
        eprintln!("error handling package update alerts: {err}");
    }
    let all_alerts = alerts::load_system_alerts(pool, system_id).await;
    let mut valid_alerts: Vec<SystemAlertData> = Vec::new();
    let now = system.updated;
    let mut oldest_time = now;

    for alert in all_alerts {
        if EXCLUDED_SYSTEM_ALERT_NAMES.contains(&alert.name.as_str()) {
            continue;
        }
        let Some(current) = current_alert_value(&alert.name, &data.info, &data.stats) else {
            continue;
        };
        let triggered = alert.triggered;
        let threshold = alert.value;
        let low_alert = is_low_alert(&alert.name);
        if low_alert {
            if (!triggered && current.value >= threshold)
                || (triggered && current.value < threshold)
            {
                continue;
            }
        } else if (!triggered && current.value <= threshold)
            || (triggered && current.value > threshold)
        {
            continue;
        }
        let alert_name = alert.name.clone();
        let mut alert_data = SystemAlertData::new(alert, &alert_name, current.unit, current.value);
        alert_data.descriptor = current.descriptor;
        if alert_data.min == 1 {
            alert_data.triggered = if low_alert {
                current.value < threshold
            } else {
                current.value > threshold
            };
            if let Err(err) = send_system_alert(pool, &system, &alert_data).await {
                eprintln!("failed to send system alert: {err}");
            }
            continue;
        }
        alert_data.time = Some(now - Duration::minutes(alert_data.min as i64));
        if let Some(time) = alert_data.time
            && time < oldest_time
        {
            oldest_time = time;
        }
        valid_alerts.push(alert_data);
    }
    if valid_alerts.is_empty() {
        return Ok(());
    }

    let cutoff = format_pb_date(oldest_time - Duration::seconds(90));
    let rows = sqlx::query(
        "SELECT COALESCE(CAST(stats AS TEXT), '{}') AS stats, created FROM system_stats WHERE system = ? AND type = '1m' AND created > ? ORDER BY created",
    )
    .bind(system_id)
    .bind(cutoff)
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;
    if rows.is_empty() {
        return Ok(());
    }
    let mut system_stats: Vec<(SystemStats, DateTime<Utc>)> = Vec::new();
    let mut oldest_record_time: Option<DateTime<Utc>> = None;
    for row in &rows {
        let stats_raw: String = row.try_get("stats").unwrap_or_else(|_| "{}".into());
        let Ok(stats) = serde_json::from_str::<SystemStats>(&stats_raw) else {
            return Err("invalid system stats JSON".into());
        };
        let created_raw: String = row.try_get("created").unwrap_or_default();
        let created = alerts::parse_pb_date(&created_raw).unwrap_or(now);
        if oldest_record_time.is_none() {
            oldest_record_time = Some(created);
        }
        system_stats.push((stats, created));
    }
    if let Some(oldest_record_time) = oldest_record_time {
        valid_alerts.retain(|alert| alert.time.is_some_and(|time| time > oldest_record_time));
    }
    if valid_alerts.is_empty() {
        return Ok(());
    }

    for (i, (stats, created)) in system_stats.iter().enumerate() {
        let stats_creation = *created - Duration::seconds(10);
        for alert in &mut valid_alerts {
            if i == 0 {
                alert.value = 0.0;
            }
            let Some(alert_time) = alert.time else {
                continue;
            };
            if stats_creation < alert_time {
                continue;
            }
            match alert.name.as_str() {
                "CPU" => alert.value += stats.cpu,
                "Memory" => alert.value += stats.mem_pct,
                "Bandwidth" => {
                    alert.value +=
                        (stats.bandwidth[0] + stats.bandwidth[1]) as f64 / (1024.0 * 1024.0);
                }
                "Disk" => {
                    *alert.map_sums.entry("root".into()).or_insert(0.0) += stats.disk_pct as f32;
                    if let Some(extra) = &stats.extra_fs {
                        for (key, fs) in extra {
                            let Some(fs) = fs else { continue };
                            if fs.disk_total > 0.0 {
                                *alert.map_sums.entry(key.clone()).or_insert(0.0) +=
                                    (fs.disk_used / fs.disk_total * 100.0) as f32;
                            }
                        }
                    }
                    if let Some(pools) = &stats.zfs_pools {
                        for (key, pool) in pools {
                            let Some(pool) = pool else { continue };
                            if !pool.raw && pool.total > 0.0 {
                                let zfs_key = zfs_disk_alert_key(key);
                                *alert.map_sums.entry(zfs_key).or_insert(0.0) +=
                                    (pool.used / pool.total * 100.0) as f32;
                            }
                        }
                    }
                }
                "Inodes" => {
                    if stats.inodes_total > 0.0 {
                        *alert.map_sums.entry("root".into()).or_insert(0.0) +=
                            (stats.inodes_used / stats.inodes_total * 100.0) as f32;
                    }
                    if let Some(extra) = &stats.extra_fs {
                        for (key, fs) in extra {
                            let Some(fs) = fs else { continue };
                            if fs.inodes_total > 0.0 {
                                *alert.map_sums.entry(key.clone()).or_insert(0.0) +=
                                    (fs.inodes_used / fs.inodes_total * 100.0) as f32;
                            }
                        }
                    }
                }
                "Temperature" => {
                    if let Some(temps) = &stats.temperatures {
                        for (key, temp) in temps {
                            *alert.map_sums.entry(key.clone()).or_insert(0.0) += *temp as f32;
                        }
                    }
                }
                "LoadAvg1" => alert.value += stats.load_avg[0],
                "LoadAvg5" => alert.value += stats.load_avg[1],
                "LoadAvg15" => alert.value += stats.load_avg[2],
                "GPU" => {
                    let Some(gpus) = &stats.gpu_data else {
                        continue;
                    };
                    if gpus.is_empty() {
                        continue;
                    }
                    let max_usage = gpus.values().map(|gpu| gpu.usage).fold(0.0_f64, f64::max);
                    alert.value += max_usage;
                }
                "Battery" => {
                    if !has_representative_battery(stats) {
                        continue;
                    }
                    alert.value += stats.battery[0] as f64;
                }
                other => {
                    let Some(value) = cpu_state_alert_value(other, stats.cpu_breakdown.as_ref())
                    else {
                        continue;
                    };
                    alert.value += value;
                }
            }
            alert.count += 1;
        }
    }

    for alert in &mut valid_alerts {
        if alert.count == 0 {
            continue;
        }
        match alert.name.as_str() {
            "Disk" => {
                let mut max_pct = 0.0_f32;
                for (key, value) in &alert.map_sums {
                    if *value > max_pct {
                        max_pct = *value;
                        alert.descriptor = disk_alert_descriptor(key);
                        if let Some(pool_key) = key.strip_prefix("zfs:")
                            && let Some(Some(pool)) = data
                                .stats
                                .zfs_pools
                                .as_ref()
                                .and_then(|pools| pools.get(pool_key))
                        {
                            alert.descriptor = disk_alert_descriptor(&zfs_disk_alert_key(
                                zfs_pool_name(pool_key, pool),
                            ));
                        }
                    }
                }
                alert.value = (max_pct / alert.count as f32) as f64;
            }
            "Inodes" => {
                let mut max_pct = 0.0_f32;
                for (key, value) in &alert.map_sums {
                    if *value > max_pct {
                        max_pct = *value;
                        alert.descriptor = inode_alert_descriptor(key);
                    }
                }
                alert.value = (max_pct / alert.count as f32) as f64;
            }
            "Temperature" => {
                let mut max_temp = 0.0_f32;
                for (key, value) in &alert.map_sums {
                    let sum_temp = *value / alert.count as f32;
                    if sum_temp > max_temp {
                        max_temp = sum_temp;
                        alert.descriptor = format!("Highest sensor {key}");
                    }
                }
                alert.value = max_temp as f64;
            }
            _ => alert.value /= alert.count as f64,
        }
        let min_count = alert.min as f32 / 1.2;
        if (alert.count as f32) < min_count {
            continue;
        }
        let low_alert = is_low_alert(&alert.name);
        let old_triggered = alert.triggered;
        let new_triggered = if low_alert {
            if !old_triggered && alert.value < alert.threshold {
                Some(true)
            } else if old_triggered && alert.value >= alert.threshold {
                Some(false)
            } else {
                None
            }
        } else if !old_triggered && alert.value > alert.threshold {
            Some(true)
        } else if old_triggered && alert.value <= alert.threshold {
            Some(false)
        } else {
            None
        };
        if let Some(triggered) = new_triggered {
            alert.triggered = triggered;
            if let Err(err) = send_system_alert(pool, &system, alert).await {
                eprintln!("failed to send system alert: {err}");
            }
        }
    }
    Ok(())
}

fn package_update_count(counts: &[u16], mode: i64) -> Option<i64> {
    if counts.is_empty() {
        return None;
    }
    if mode != 1 && mode != 2 {
        return Some(counts[0] as i64);
    }
    if counts.len() < 2 {
        return None;
    }
    let security = counts[1] as i64;
    if mode == 1 {
        Some(security)
    } else {
        Some((counts[0] as i64 - security).max(0))
    }
}

async fn send_package_update_alert(
    pool: &SqlitePool,
    system: &SystemContext,
    alert: &CachedAlertData,
    mode: i64,
    count: i64,
) -> Result<(), String> {
    let triggered = count > 0;
    alerts::set_alert_triggered(pool, alert, triggered).await?;
    let kind = match mode {
        1 => "security",
        2 => "non-security",
        _ => "package",
    };
    let (title, message) = if triggered {
        let (updates, verb) = if count == 1 {
            ("update", "is")
        } else {
            ("updates", "are")
        };
        (
            format!("{} has pending {kind} updates", system.name),
            format!(
                "{count} {kind} {updates} {verb} available on {}.",
                system.name
            ),
        )
    } else {
        (
            format!("{} {kind} updates resolved", system.name),
            format!("No {kind} updates are available on {}.", system.name),
        )
    };
    let link = link_for(pool, &system.id).await;
    send_alert_logged(
        pool,
        AlertMessageData {
            user_id: alert.user_id.clone(),
            system_id: system.id.clone(),
            title,
            message,
            link,
            link_text: format!("View {}", system.name),
        },
    )
    .await;
    Ok(())
}

async fn handle_package_update_alerts(
    pool: &SqlitePool,
    system: &SystemContext,
    data: &AlertCombinedData,
) -> Result<(), String> {
    let alerts_for_system = alerts::load_system_alerts(pool, &system.id).await;
    for alert in alerts_for_system {
        if alert.name != PACKAGE_UPDATE_ALERT_NAME {
            continue;
        }
        let mode = alert.value as i64;
        let Some(count) = package_update_count(&data.info.package_updates, mode) else {
            continue;
        };
        if (count > 0) == alert.triggered {
            continue;
        }
        if let Err(err) = send_package_update_alert(pool, system, &alert, mode, count).await {
            eprintln!("failed to send package update alert: {err}");
        }
    }
    Ok(())
}

fn pluralize_services(count: usize) -> String {
    if count == 1 {
        "1 failed service".into()
    } else {
        format!("{count} failed services")
    }
}

fn format_service_list(names: &[String]) -> String {
    const MAX_LISTED: usize = 10;
    if names.len() <= MAX_LISTED {
        return names.join(", ");
    }
    let remaining = names.len() - MAX_LISTED;
    format!("{} and {remaining} more", names[..MAX_LISTED].join(", "))
}

async fn query_service_states(
    pool: &SqlitePool,
    system_id: &str,
) -> Result<(usize, Vec<String>), String> {
    let rows = sqlx::query(
        "SELECT name, state FROM systemd_services WHERE system = ? AND updated = (SELECT MAX(updated) FROM systemd_services WHERE system = ?) ORDER BY name",
    )
    .bind(system_id)
    .bind(system_id)
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;
    let mut failed = Vec::new();
    for row in &rows {
        let state: i64 = row.try_get("state").unwrap_or(0);
        if state == 2 {
            failed.push(row.try_get("name").unwrap_or_default());
        }
    }
    Ok((rows.len(), failed))
}

async fn send_systemd_alert(
    pool: &SqlitePool,
    system: &SystemContext,
    alert: &CachedAlertData,
    triggered: bool,
    failed: &[String],
) -> Result<(), String> {
    alerts::set_alert_triggered(pool, alert, triggered).await?;
    let (title, message) = if triggered {
        (
            format!("Failed services on {} 🔴", system.name),
            format!(
                "{} on {}: {}",
                pluralize_services(failed.len()),
                system.name,
                format_service_list(failed)
            ),
        )
    } else {
        (
            format!("Services recovered on {} ✅", system.name),
            format!("No services are in the failed state on {}.", system.name),
        )
    };
    let link = link_for(pool, &system.id).await;
    send_alert_logged(
        pool,
        AlertMessageData {
            user_id: alert.user_id.clone(),
            system_id: system.id.clone(),
            title,
            message,
            link,
            link_text: format!("View {}", system.name),
        },
    )
    .await;
    Ok(())
}

async fn handle_systemd_alerts_for(
    pool: &SqlitePool,
    system: &SystemContext,
) -> Result<(), String> {
    let system_alerts = alerts::load_system_alerts(pool, &system.id).await;
    let systemd_alerts: Vec<CachedAlertData> = system_alerts
        .into_iter()
        .filter(|a| a.name == SYSTEMD_ALERT_NAME)
        .collect();
    if systemd_alerts.is_empty() {
        return Ok(());
    }
    let (total, failed) = query_service_states(pool, &system.id).await?;
    if total == 0 {
        let services = system.info.get("sv").and_then(Value::as_array);
        let confirmed_empty = services
            .and_then(|items| items.first())
            .and_then(Value::as_u64)
            == Some(0);
        if !confirmed_empty {
            return Ok(());
        }
    }
    for alert in systemd_alerts {
        let triggered = !failed.is_empty();
        if triggered == alert.triggered {
            continue;
        }
        if let Err(err) = send_systemd_alert(pool, system, &alert, triggered, &failed).await {
            eprintln!("failed to send systemd alert: {err}");
        }
    }
    Ok(())
}

/// Resolve stale triggered systemd alerts on startup.
pub async fn resolve_systemd_alerts(pool: &SqlitePool) -> Result<(), String> {
    let rows = sqlx::query(
        "SELECT a.id, a.user, a.system FROM alerts a JOIN systems sys ON sys.id = a.system WHERE a.name = ? AND a.triggered = 1 AND (EXISTS (SELECT 1 FROM systemd_services cur WHERE cur.system = a.system AND cur.updated = (SELECT MAX(updated) FROM systemd_services WHERE system = a.system)) OR COALESCE(json_extract(sys.info, '$.sv[0]'), -1) = 0) AND NOT EXISTS (SELECT 1 FROM systemd_services s WHERE s.system = a.system AND s.state = 2 AND s.updated = (SELECT MAX(updated) FROM systemd_services WHERE system = a.system))",
    )
    .bind(SYSTEMD_ALERT_NAME)
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;
    for row in rows {
        let id: String = row.try_get("id").unwrap_or_default();
        let user_id: String = row.try_get("user").unwrap_or_default();
        let system_id: String = row.try_get("system").unwrap_or_default();
        sqlx::query("UPDATE alerts SET triggered = 0, updated = ? WHERE id = ?")
            .bind(now_pb_date())
            .bind(&id)
            .execute(pool)
            .await
            .map_err(|e| e.to_string())?;
        if alerts::user_has_system(pool, &user_id, &system_id).await {
            alerts::resolve_alert_history(pool, &id).await?;
        }
    }
    Ok(())
}

fn smart_state_severity(state: &str) -> i32 {
    match state {
        "PASSED" => 1,
        "WARNING" => 2,
        "FAILED" => 3,
        _ => 0,
    }
}

fn should_send_smart_device_alert(old_state: &str, new_state: &str) -> bool {
    let old_severity = smart_state_severity(old_state);
    let new_severity = smart_state_severity(new_state);
    old_severity >= 1 && new_severity > old_severity
}

fn smart_state_label(state: &str) -> String {
    if state == "FAILED" {
        "failure".into()
    } else {
        state.to_lowercase()
    }
}

fn smart_state_emoji(state: &str) -> &'static str {
    if state == "WARNING" { "🟠" } else { "🔴" }
}

/// Port of the SMART device update hook.
pub async fn handle_smart_device_update(
    pool: &SqlitePool,
    system_id: &str,
    device_name: &str,
    model: &str,
    old_state: &str,
    new_state: &str,
) -> Result<(), String> {
    if !should_send_smart_device_alert(old_state, new_state) {
        return Ok(());
    }
    if system_id.is_empty() {
        return Ok(());
    }
    let Some(system) = load_system(pool, system_id).await? else {
        return Ok(());
    };
    let status_label = smart_state_label(new_state);
    let title = format!(
        "SMART {status_label} on {}: {device_name} {}",
        system.name,
        smart_state_emoji(new_state)
    );
    let message = if model.is_empty() {
        format!("Disk {device_name} SMART status changed to {new_state}")
    } else {
        format!("Disk {device_name} ({model}) SMART status changed to {new_state}")
    };
    let user_ids = load_system_users(pool, system_id).await;
    for user_id in user_ids {
        let link = link_for(pool, system_id).await;
        send_alert_logged(
            pool,
            AlertMessageData {
                user_id,
                system_id: system_id.to_string(),
                title: title.clone(),
                message: message.clone(),
                link,
                link_text: format!("View {}", system.name),
            },
        )
        .await;
    }
    Ok(())
}

fn zfs_pool_severity(health: &str) -> i32 {
    match health {
        "ONLINE" => 1,
        "DEGRADED" => 2,
        "FAULTED" | "OFFLINE" | "UNAVAIL" | "REMOVED" | "SUSPENDED" => 3,
        _ => 0,
    }
}

fn should_send_zfs_pool_alert(old_severity: i32, new_severity: i32) -> bool {
    new_severity > 1 && (old_severity == 0 || new_severity > old_severity)
}

/// Port of ZFS pool create/update hooks.
pub async fn handle_zfs_pool_health(
    pool: &SqlitePool,
    system_id: &str,
    pool_id: &str,
    pool_name: &str,
    display_name: &str,
    old_health: &str,
    new_health: &str,
) -> Result<(), String> {
    let old_severity = zfs_pool_severity(old_health);
    let new_severity = zfs_pool_severity(new_health);
    if new_severity == 1 && old_severity > 1 {
        alerts::resolve_alert_history(pool, pool_id).await?;
        return Ok(());
    }
    if !should_send_zfs_pool_alert(old_severity, new_severity) {
        return Ok(());
    }
    if system_id.is_empty() {
        return Ok(());
    }
    let Some(system) = load_system(pool, system_id).await? else {
        return Ok(());
    };
    let pool_display = if display_name.is_empty() {
        pool_name
    } else {
        display_name
    };
    let title = format!(
        "Storage pool {new_health} on {}: {pool_display}",
        system.name
    );
    let message = if old_severity > 0 {
        format!(
            "Storage pool {pool_display} ({}) health changed from {old_health} to {new_health}",
            system.name
        )
    } else {
        format!(
            "Storage pool {pool_display} ({}) was first observed as {new_health}",
            system.name
        )
    };
    let user_ids = load_system_users(pool, system_id).await;
    for user_id in &user_ids {
        let link = link_for(pool, system_id).await;
        send_alert_logged(
            pool,
            AlertMessageData {
                user_id: user_id.clone(),
                system_id: system_id.to_string(),
                title: title.clone(),
                message: message.clone(),
                link,
                link_text: format!("View {}", system.name),
            },
        )
        .await;
        alerts::insert_alert_history(
            pool,
            pool_id,
            user_id,
            system_id,
            &format!("Storage Pool: {pool_display}"),
            0.0,
            "",
            None,
        )
        .await?;
    }
    Ok(())
}

/// Resolve ZFS pool history when a pool record is deleted.
pub async fn resolve_zfs_pool_history(pool: &SqlitePool, pool_id: &str) -> Result<(), String> {
    alerts::resolve_alert_history(pool, pool_id).await
}

/// Port of `HandleRebootAlert`.
pub async fn handle_reboot_alert(pool: &SqlitePool, system_id: &str) -> Result<(), String> {
    let Some(system) = load_system(pool, system_id).await? else {
        return Ok(());
    };
    let system_alerts = alerts::load_system_alerts(pool, system_id).await;
    let reboot_alerts: Vec<CachedAlertData> = system_alerts
        .into_iter()
        .filter(|a| a.name == REBOOT_ALERT_NAME)
        .collect();
    if reboot_alerts.is_empty() {
        return Ok(());
    }
    let message = format!("System rebooted: {}", system.name);
    let now = format_pb_date(Utc::now());
    let mut errors = Vec::new();
    for alert in reboot_alerts {
        if !alerts::user_has_system(pool, &alert.user_id, system_id).await {
            continue;
        }
        if let Err(err) = alerts::insert_alert_history(
            pool,
            &alert.id,
            &alert.user_id,
            system_id,
            REBOOT_ALERT_NAME,
            0.0,
            "",
            Some(&now),
        )
        .await
        {
            errors.push(format!("save reboot alert history: {err}"));
        }
        let link = link_for(pool, system_id).await;
        if let Err(err) = alerts::send_alert(
            pool,
            &AlertMessageData {
                user_id: alert.user_id.clone(),
                system_id: system_id.to_string(),
                title: format!("{message} 🔄"),
                message: message.clone(),
                link,
                link_text: format!("View {}", system.name),
            },
        )
        .await
        {
            errors.push(format!("send reboot alert: {err}"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

type FetchLogs<'a> = &'a (dyn Fn(&str) -> Result<String, String> + Send + Sync);

const CONTAINER_LOG_MAX_LINES: usize = 12;
const CONTAINER_LOG_FALLBACK_LINES: usize = 6;
const CONTAINER_LOG_EXCERPT_MAX_CHARS: usize = 500;
const CONTAINER_ALERT_MAX_LOGGED: usize = 2;
const CONTAINER_ALERT_MESSAGE_MAX_CHARS: usize = 1800;

pub fn build_container_log_excerpt(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return String::new();
    }
    let lines: Vec<&str> = raw.split('\n').collect();
    let mut matched = Vec::new();
    for line in &lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let lower = line.to_lowercase();
        if lower.contains("error") || lower.contains("fatal") {
            matched.push(line);
        }
    }
    let selected: Vec<&str> = if matched.is_empty() {
        let start = lines.len().saturating_sub(CONTAINER_LOG_FALLBACK_LINES);
        lines[start..].to_vec()
    } else if matched.len() > CONTAINER_LOG_MAX_LINES {
        matched[matched.len() - CONTAINER_LOG_MAX_LINES..].to_vec()
    } else {
        matched
    };
    let mut excerpt = selected.join("\n").trim().to_string();
    if excerpt.len() > CONTAINER_LOG_EXCERPT_MAX_CHARS {
        let mut start = excerpt.len() - CONTAINER_LOG_EXCERPT_MAX_CHARS;
        while start < excerpt.len() && !excerpt.is_char_boundary(start) {
            start += 1;
        }
        excerpt = format!("…{}", &excerpt[start..]);
    }
    excerpt
}

fn build_container_logs_section(
    containers: &[AlertContainer],
    fetch_logs: Option<FetchLogs<'_>>,
) -> String {
    let Some(fetch_logs) = fetch_logs else {
        return String::new();
    };
    let mut section = String::new();
    let attempts = containers.len().min(CONTAINER_ALERT_MAX_LOGGED);
    for container in &containers[..attempts] {
        let Ok(raw_logs) = fetch_logs(&container.id) else {
            continue;
        };
        let excerpt = build_container_log_excerpt(&raw_logs);
        if excerpt.is_empty() {
            continue;
        }
        section.push_str(&format!(
            "\n\n{} logs:\n```\n{excerpt}\n```",
            container.name
        ));
    }
    if containers.len() > CONTAINER_ALERT_MAX_LOGGED {
        section.push_str(&format!(
            "\n\n(+{} more unhealthy container(s), logs omitted)",
            containers.len() - CONTAINER_ALERT_MAX_LOGGED
        ));
    }
    section
}

async fn cancel_pending_container_alerts(pool: &SqlitePool, system_id: &str) -> Result<(), String> {
    sqlx::query(
        "UPDATE alerts SET pending_since = '', updated = ? WHERE system = ? AND name = ? AND pending_since IS NOT NULL AND pending_since != ''",
    )
    .bind(now_pb_date())
    .bind(system_id)
    .bind(CONTAINER_ALERT_NAME)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(())
}

async fn clear_pending_container_alert(
    pool: &SqlitePool,
    alert: &CachedAlertData,
) -> Result<(), String> {
    if alert.pending_since.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "UPDATE alerts SET pending_since = '', updated = ? WHERE id = ? AND pending_since IS NOT NULL AND pending_since != ''",
    )
    .bind(now_pb_date())
    .bind(&alert.id)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(())
}

async fn set_pending_container_alert(
    pool: &SqlitePool,
    alert: &CachedAlertData,
    now: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, String> {
    if alert.triggered {
        return Ok(None);
    }
    if let Some(existing) = alerts::parse_pb_date(&alert.pending_since) {
        return Ok(Some(existing));
    }
    let normalized = Utc
        .timestamp_millis_opt(now.timestamp_millis())
        .single()
        .unwrap_or(now);
    let text = format_pb_date(normalized);
    let result = sqlx::query(
        "UPDATE alerts SET pending_since = ?, updated = ? WHERE id = ? AND triggered = 0 AND (pending_since IS NULL OR pending_since = '')",
    )
    .bind(&text)
    .bind(now_pb_date())
    .bind(&alert.id)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;
    if result.rows_affected() == 0 {
        return Ok(None);
    }
    Ok(Some(normalized))
}

async fn claim_pending_container_alert(
    pool: &SqlitePool,
    alert: &CachedAlertData,
) -> Result<bool, String> {
    let row = sqlx::query(
        "SELECT triggered, COALESCE(pending_since, '') AS pending_since FROM alerts WHERE id = ?",
    )
    .bind(&alert.id)
    .fetch_optional(pool)
    .await
    .map_err(|e| e.to_string())?;
    let Some(row) = row else {
        return Ok(false);
    };
    let already_triggered: i64 = row.try_get("triggered").unwrap_or(0);
    if already_triggered != 0 {
        return Ok(false);
    }
    let stored: String = row.try_get("pending_since").unwrap_or_default();
    let Some(stored_dt) = alerts::parse_pb_date(&stored) else {
        return Ok(false);
    };
    let Some(snapshot_dt) = alerts::parse_pb_date(&alert.pending_since) else {
        return Ok(false);
    };
    if stored_dt.timestamp_millis() != snapshot_dt.timestamp_millis() {
        return Ok(false);
    }
    let result = sqlx::query(
        "UPDATE alerts SET pending_since = '', triggered = 1, updated = ? WHERE id = ? AND triggered = 0 AND pending_since = ?",
    )
    .bind(now_pb_date())
    .bind(&alert.id)
    .bind(&stored)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;
    if result.rows_affected() == 0 {
        return Ok(false);
    }
    if alerts::user_has_system(pool, &alert.user_id, &alert.system_id).await {
        let alert_for_history = cache_to_record(alert);
        let _ = insert_history_from_record(pool, &alert_for_history).await;
    }
    Ok(true)
}

fn cache_to_record(alert: &CachedAlertData) -> crate::db::Record {
    let collection = crate::db::Collection {
        id: String::new(),
        name: "alerts".into(),
        kind: "base".into(),
        fields: Vec::new(),
        list_rule: None,
        view_rule: None,
        create_rule: None,
        update_rule: None,
        delete_rule: None,
        auth_rule: None,
        options: Value::Null,
    };
    let mut fields = serde_json::Map::new();
    fields.insert("user".into(), Value::String(alert.user_id.clone()));
    fields.insert("system".into(), Value::String(alert.system_id.clone()));
    fields.insert("name".into(), Value::String(alert.name.clone()));
    fields.insert("value".into(), json!(alert.value));
    crate::db::Record {
        collection: std::sync::Arc::new(collection),
        id: alert.id.clone(),
        fields,
    }
}

async fn insert_history_from_record(
    pool: &SqlitePool,
    record: &crate::db::Record,
) -> Result<String, String> {
    if !alerts::user_has_system(pool, &record.get_str("user"), &record.get_str("system")).await {
        return Ok(String::new());
    }
    alerts::insert_alert_history(
        pool,
        &record.id,
        &record.get_str("user"),
        &record.get_str("system"),
        &record.get_str("name"),
        record.get_f64("value"),
        "",
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn send_container_health_alert(
    pool: &SqlitePool,
    system: &SystemContext,
    alert: &CachedAlertData,
    unhealthy: bool,
    containers: &[AlertContainer],
    fetch_logs: Option<FetchLogs<'_>>,
) -> Result<(), String> {
    let link = link_for(pool, &system.id).await;
    let link_text = format!("View {}", system.name);
    if !unhealthy {
        alerts::set_alert_triggered(pool, alert, false).await?;
        let title = format!("{} containers are healthy ✅", system.name);
        let message = title.trim_end_matches(" ✅").to_string();
        send_alert_logged(
            pool,
            AlertMessageData {
                user_id: alert.user_id.clone(),
                system_id: alert.system_id.clone(),
                title,
                message,
                link,
                link_text,
            },
        )
        .await;
        return Ok(());
    }
    let names: Vec<&str> = containers.iter().map(|c| c.name.as_str()).collect();
    let title = if names.len() == 1 {
        format!("Unhealthy container {} on {} 🔴", names[0], system.name)
    } else {
        format!("{} unhealthy containers on {} 🔴", names.len(), system.name)
    };
    let mut message = format!("Unhealthy: {}", names.join(", "));
    message.push_str(&build_container_logs_section(containers, fetch_logs));
    if message.len() > CONTAINER_ALERT_MESSAGE_MAX_CHARS {
        let mut cut = CONTAINER_ALERT_MESSAGE_MAX_CHARS;
        while cut > 0 && !message.is_char_boundary(cut) {
            cut -= 1;
        }
        message.truncate(cut);
        message.push_str("\n…(truncated)");
    }
    if !claim_pending_container_alert(pool, alert).await? {
        return Ok(());
    }
    send_alert_logged(
        pool,
        AlertMessageData {
            user_id: alert.user_id.clone(),
            system_id: alert.system_id.clone(),
            title,
            message,
            link,
            link_text,
        },
    )
    .await;
    Ok(())
}

/// Port of `HandleContainerAlerts`.
pub async fn handle_container_alerts<F>(
    pool: &SqlitePool,
    system_id: &str,
    containers: Option<&[AlertContainer]>,
    fetch_logs: Option<F>,
) -> Result<(), String>
where
    F: Fn(&str) -> Result<String, String> + Send + Sync,
{
    let Some(system) = load_system(pool, system_id).await? else {
        return Ok(());
    };
    let logs_disabled = get_env("CONTAINER_DETAILS").as_deref() == Some("false");
    let fetch_ref: Option<FetchLogs<'_>> = if logs_disabled {
        None
    } else {
        fetch_logs.as_ref().map(|f| f as _)
    };
    let alerts_for_system = alerts::load_system_alerts(pool, system_id).await;
    let container_alerts: Vec<CachedAlertData> = alerts_for_system
        .into_iter()
        .filter(|a| a.name == CONTAINER_ALERT_NAME)
        .collect();
    if container_alerts.is_empty() {
        return Ok(());
    }
    let Some(containers) = containers else {
        let mut result = Ok(());
        for alert in &container_alerts {
            if let Err(err) = clear_pending_container_alert(pool, alert).await {
                result = Err(err);
            }
        }
        return result;
    };
    let unhealthy: Vec<AlertContainer> = containers
        .iter()
        .filter(|c| c.health == DOCKER_HEALTH_UNHEALTHY)
        .cloned()
        .collect();
    let now = Utc::now();
    for mut alert in container_alerts {
        if !unhealthy.is_empty() {
            if alert.triggered {
                continue;
            }
            let min = alert.min.max(1) as i64;
            if alert.pending_since.is_empty() {
                let Some(pending_since) = set_pending_container_alert(pool, &alert, now).await?
                else {
                    continue;
                };
                alert.pending_since = format_pb_date(pending_since);
                if min > 1 {
                    continue;
                }
            }
            if min > 1
                && let Some(pending) = alerts::parse_pb_date(&alert.pending_since)
                && now < pending + Duration::minutes(min)
            {
                continue;
            }
            if let Err(err) =
                send_container_health_alert(pool, &system, &alert, true, &unhealthy, fetch_ref)
                    .await
            {
                eprintln!("failed to send container alert: {err}");
            }
            continue;
        }
        if let Err(err) = clear_pending_container_alert(pool, &alert).await {
            eprintln!("failed to clear pending container alert: {err}");
        }
        if !alert.triggered {
            continue;
        }
        if let Err(err) =
            send_container_health_alert(pool, &system, &alert, false, &[], fetch_ref).await
        {
            eprintln!("failed to send container alert: {err}");
        }
    }
    Ok(())
}

/// Cancel pending container health durations when a system pauses or goes down.
pub async fn cancel_pending_container_alerts_for_system(
    pool: &SqlitePool,
    system_id: &str,
) -> Result<(), String> {
    cancel_pending_container_alerts(pool, system_id).await
}

pub fn network_monitor_threshold_error(name: &str, value: f64) -> Option<String> {
    match name {
        NETWORK_MONITOR_LOSS_ALERT => {
            if !value.is_finite() || value < 0.0 || value >= 100.0 {
                Some("Monitor loss threshold must be at least 0 and below 100".into())
            } else {
                None
            }
        }
        NETWORK_MONITOR_CERT_ALERT => {
            if !value.is_finite()
                || !(1.0..=MAX_CERT_ALERT_DAYS).contains(&value)
                || value.fract() != 0.0
            {
                Some(format!(
                    "Certificate expiry threshold must be a whole number of days from 1 to {}",
                    MAX_CERT_ALERT_DAYS as i64
                ))
            } else {
                None
            }
        }
        _ => None,
    }
}

struct NetworkMonitorRecord {
    id: String,
    interval: i64,
    cert_expires: i64,
    target: String,
    protocol: String,
    port: i64,
    name: String,
}

fn monitor_label(monitor: &NetworkMonitorRecord) -> String {
    let mut label = monitor.target.clone();
    if monitor.protocol == "tcp" {
        if monitor.target.contains(':') {
            label = format!("[{}]:{}", monitor.target, monitor.port);
        } else {
            label = format!("{}:{}", monitor.target, monitor.port);
        }
    }
    if monitor.name.is_empty() {
        label
    } else {
        format!("{} ({label})", monitor.name)
    }
}

fn cert_expiry_cutoff(days: f64, now: DateTime<Utc>) -> i64 {
    (now + Duration::milliseconds((days * 86_400_000.0) as i64)).timestamp_millis()
}

fn cert_days_left(expires: i64, now: DateTime<Utc>) -> i64 {
    ((expires - now.timestamp_millis()) as f64 / 86_400_000.0).floor() as i64
}

fn plural_days(days: i64) -> String {
    if days == 1 {
        "1 day".into()
    } else {
        format!("{days} days")
    }
}

struct MonitorObservation {
    triggered: bool,
    value: f64,
    cert_expires: i64,
}

fn monitor_result_ready(result: &MonitorAlertResult, interval: i64, now: DateTime<Utc>) -> bool {
    if result.sample_count < 3
        || result.last_probe_at <= 0
        || !result.packet_loss_1h.is_finite()
        || !(0.0..=100.0).contains(&result.packet_loss_1h)
    {
        return false;
    }
    let max_age_ms = 3_600_000_i64.min((3 * interval * 1000).max(180_000));
    let age = now.timestamp_millis() - result.last_probe_at;
    (-60_000..=max_age_ms).contains(&age)
}

fn observe_monitor_loss(
    result: &MonitorAlertResult,
    monitor: &NetworkMonitorRecord,
    threshold: f64,
    now: DateTime<Utc>,
) -> Option<MonitorObservation> {
    if !monitor_result_ready(result, monitor.interval, now) {
        return None;
    }
    Some(MonitorObservation {
        triggered: result.packet_loss_1h > threshold,
        value: result.packet_loss_1h,
        cert_expires: 0,
    })
}

fn observe_monitor_cert(
    monitor: &NetworkMonitorRecord,
    threshold: f64,
    now: DateTime<Utc>,
) -> Option<MonitorObservation> {
    if monitor.cert_expires <= 0 {
        return None;
    }
    let cutoff = cert_expiry_cutoff(threshold, now);
    Some(MonitorObservation {
        triggered: monitor.cert_expires <= cutoff,
        value: cert_days_left(monitor.cert_expires, now) as f64,
        cert_expires: monitor.cert_expires,
    })
}

fn network_monitor_alert_message(
    name: &str,
    obs: &MonitorObservation,
    label: &str,
    system_name: &str,
    threshold: f64,
) -> (String, String) {
    if name == NETWORK_MONITOR_CERT_ALERT {
        let days = obs.value as i64;
        let date = DateTime::from_timestamp_millis(obs.cert_expires)
            .map(|dt| dt.format("%Y-%m-%d").to_string())
            .unwrap_or_default();
        if days < 0 {
            return (
                format!("Certificate expired on {system_name}: {label}"),
                format!("{label} on {system_name}: certificate expired on {date}."),
            );
        }
        if obs.triggered {
            return (
                format!("Certificate expiring on {system_name}: {label}"),
                format!(
                    "{label} on {system_name}: certificate expires in {} ({date}), which is within the {}-day threshold.",
                    plural_days(days),
                    threshold as i64
                ),
            );
        }
        return (
            format!("Certificate expiry recovered on {system_name}: {label}"),
            format!(
                "{label} on {system_name}: certificate expires in {} ({date}), which is beyond the {}-day threshold.",
                plural_days(days),
                threshold as i64
            ),
        );
    }
    let (state, comparison) = if obs.triggered {
        ("loss", "exceeds")
    } else {
        ("recovered", "is at or below")
    };
    (
        format!("Network monitor {state} on {system_name}: {label}"),
        format!(
            "{label} on {system_name}: loss over the past hour is {:.2}%, which {comparison} the {:.2}% threshold.",
            obs.value, threshold
        ),
    )
}

async fn resolve_monitor_incident(
    pool: &SqlitePool,
    id: &str,
    now: DateTime<Utc>,
) -> Result<(), String> {
    if id.is_empty() {
        return Ok(());
    }
    let row =
        sqlx::query("SELECT COALESCE(resolved, '') AS resolved FROM alerts_history WHERE id = ?")
            .bind(id)
            .fetch_optional(pool)
            .await
            .map_err(|e| e.to_string())?;
    let Some(row) = row else {
        return Ok(());
    };
    let resolved: String = row.try_get("resolved").unwrap_or_default();
    if !resolved.is_empty() {
        return Ok(());
    }
    sqlx::query("UPDATE alerts_history SET resolved = ? WHERE id = ?")
        .bind(format_pb_date(now))
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn parse_monitor_states(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(BTreeMap::new());
    }
    let value: Value = serde_json::from_str(trimmed).map_err(|e| e.to_string())?;
    let mut states = BTreeMap::new();
    if let Some(monitors) = value.get("monitors").and_then(Value::as_object) {
        for (key, val) in monitors {
            if let Some(id) = val.as_str() {
                states.insert(key.clone(), id.to_string());
            }
        }
    }
    Ok(states)
}

/// Evaluate network monitor loss/cert alerts against the current configuration.
/// `results` is `None` for cleanup hooks (monitor removed/disabled).
pub async fn evaluate_network_monitor_alerts(
    pool: &SqlitePool,
    system_id: &str,
    results: Option<&HashMap<String, MonitorAlertResult>>,
    now: DateTime<Utc>,
) -> Result<(), String> {
    let Some(system) = load_system(pool, system_id).await? else {
        return Ok(());
    };
    let alert_rows = sqlx::query(
        "SELECT id, user, system, name, COALESCE(value, 0) AS value, COALESCE(triggered, 0) AS triggered, COALESCE(min, 0) AS min, COALESCE(pending_since, '') AS pending_since, COALESCE(CAST(state AS TEXT), '') AS state FROM alerts WHERE system = ? AND name IN (?, ?) ORDER BY id",
    )
    .bind(system_id)
    .bind(NETWORK_MONITOR_LOSS_ALERT)
    .bind(NETWORK_MONITOR_CERT_ALERT)
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;
    if alert_rows.is_empty() {
        return Ok(());
    }
    let monitor_rows = sqlx::query(
        "SELECT id, COALESCE(interval, 0) AS interval, COALESCE(CAST(certInfo AS TEXT), '') AS cert_info, target, protocol, COALESCE(port, 0) AS port, name FROM network_monitors WHERE system = ? AND enabled = 1 ORDER BY id",
    )
    .bind(system_id)
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;
    let mut monitors: BTreeMap<String, NetworkMonitorRecord> = BTreeMap::new();
    for row in &monitor_rows {
        let cert_info_raw: String = row.try_get("cert_info").unwrap_or_default();
        let cert_expires = serde_json::from_str::<Value>(&cert_info_raw)
            .ok()
            .and_then(|v| v.get("expires")?.as_i64())
            .unwrap_or(0);
        let id: String = row.try_get("id").unwrap_or_default();
        monitors.insert(
            id.clone(),
            NetworkMonitorRecord {
                id,
                interval: row.try_get("interval").unwrap_or(0),
                cert_expires,
                target: row.try_get("target").unwrap_or_default(),
                protocol: row.try_get("protocol").unwrap_or_default(),
                port: row.try_get("port").unwrap_or(0),
                name: row.try_get("name").unwrap_or_default(),
            },
        );
    }
    let mut messages: Vec<AlertMessageData> = Vec::new();
    for row in &alert_rows {
        let user_id: String = row.try_get("user").unwrap_or_default();
        if !alerts::user_has_system(pool, &user_id, system_id).await {
            continue;
        }
        let alert_id: String = row.try_get("id").unwrap_or_default();
        let alert_name: String = row.try_get("name").unwrap_or_default();
        let threshold: f64 = row.try_get("value").unwrap_or(0.0);
        let old_triggered: i64 = row.try_get("triggered").unwrap_or(0);
        let old_triggered = old_triggered != 0;
        let state_raw: String = row.try_get("state").unwrap_or_default();
        let mut states = parse_monitor_states(&state_raw)?;
        let mut changed = false;
        let stale_ids: Vec<String> = states
            .keys()
            .filter(|id| !monitors.contains_key(*id))
            .cloned()
            .collect();
        for id in stale_ids {
            if let Some(history_id) = states.remove(&id) {
                resolve_monitor_incident(pool, &history_id, now).await?;
                changed = true;
            }
        }
        if system.status == "up" {
            for monitor in monitors.values() {
                let observation = if alert_name == NETWORK_MONITOR_CERT_ALERT {
                    observe_monitor_cert(monitor, threshold, now)
                } else {
                    let Some(result) = results.and_then(|map| map.get(&monitor.id)) else {
                        continue;
                    };
                    observe_monitor_loss(result, monitor, threshold, now)
                };
                let Some(obs) = observation else {
                    continue;
                };
                let active_history = states.get(&monitor.id).cloned();
                let active = active_history.is_some();
                if obs.triggered == active {
                    continue;
                }
                let label = monitor_label(monitor);
                if obs.triggered {
                    let history_id = alerts::insert_alert_history(
                        pool,
                        &alert_id,
                        &user_id,
                        system_id,
                        &alert_name,
                        obs.value,
                        &label,
                        None,
                    )
                    .await?;
                    states.insert(monitor.id.clone(), history_id);
                } else {
                    if let Some(history_id) = active_history {
                        resolve_monitor_incident(pool, &history_id, now).await?;
                    }
                    states.remove(&monitor.id);
                }
                changed = true;
                let (title, message) = network_monitor_alert_message(
                    &alert_name,
                    &obs,
                    &label,
                    &system.name,
                    threshold,
                );
                let link = link_for(pool, system_id).await;
                messages.push(AlertMessageData {
                    user_id: user_id.clone(),
                    system_id: system_id.to_string(),
                    title,
                    message,
                    link,
                    link_text: format!("View {}", system.name),
                });
            }
        }
        let triggered = !states.is_empty();
        if changed || old_triggered != triggered {
            let state_json =
                serde_json::to_string(&json!({"monitors": states})).map_err(|e| e.to_string())?;
            sqlx::query("UPDATE alerts SET state = ?, triggered = ?, updated = ? WHERE id = ?")
                .bind(state_json)
                .bind(if triggered { 1 } else { 0 })
                .bind(now_pb_date())
                .bind(&alert_id)
                .execute(pool)
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    for message in messages {
        send_alert_logged(pool, message).await;
    }
    Ok(())
}

/// Port of `HandleNetworkMonitorAlerts`: only evaluates when the system is up.
pub async fn handle_network_monitor_alerts(
    pool: &SqlitePool,
    system_id: &str,
    results: &HashMap<String, MonitorAlertResult>,
) -> Result<(), String> {
    let Some(system) = load_system(pool, system_id).await? else {
        return Ok(());
    };
    if system.status != "up" {
        return Ok(());
    }
    evaluate_network_monitor_alerts(pool, system_id, Some(results), Utc::now()).await
}

/// Cleanup hook when a monitor is disabled or deleted.
pub async fn cleanup_network_monitor_alerts(
    pool: &SqlitePool,
    system_id: &str,
) -> Result<(), String> {
    evaluate_network_monitor_alerts(pool, system_id, None, Utc::now()).await
}

/// Exposed for tests: evaluate with a deterministic clock.
pub async fn handle_network_monitor_alerts_at(
    pool: &SqlitePool,
    system_id: &str,
    results: &HashMap<String, MonitorAlertResult>,
    now: DateTime<Utc>,
) -> Result<(), String> {
    let Some(system) = load_system(pool, system_id).await? else {
        return Ok(());
    };
    if system.status != "up" {
        return Ok(());
    }
    evaluate_network_monitor_alerts(pool, system_id, Some(results), now).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::SqlitePoolOptions;

    async fn setup() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        for sql in [
            "CREATE TABLE systems (id TEXT PRIMARY KEY, name TEXT, host TEXT, users JSON, status TEXT, updated TEXT, info JSON)",
            "CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT, role TEXT)",
            "CREATE TABLE user_settings (id TEXT PRIMARY KEY, user TEXT, settings JSON)",
            "CREATE TABLE quiet_hours (id TEXT PRIMARY KEY, user TEXT, system TEXT, type TEXT, start TEXT, end TEXT)",
            "CREATE TABLE alerts (id TEXT PRIMARY KEY, user TEXT, system TEXT, name TEXT, value REAL, min INTEGER DEFAULT 0, triggered INTEGER DEFAULT 0, state JSON, pending_since TEXT DEFAULT '', created TEXT, updated TEXT)",
            "CREATE TABLE alerts_history (id TEXT PRIMARY KEY, alert_id TEXT, user TEXT, system TEXT, name TEXT, monitor_name TEXT DEFAULT '', value REAL, resolved TEXT DEFAULT '', created TEXT)",
            "CREATE TABLE _params (id TEXT PRIMARY KEY, value TEXT)",
            "CREATE TABLE system_stats (id TEXT PRIMARY KEY, system TEXT, type TEXT, stats JSON, created TEXT)",
            "CREATE TABLE systemd_services (id TEXT PRIMARY KEY, system TEXT, name TEXT, state INTEGER DEFAULT 0, updated INTEGER DEFAULT 0)",
            "CREATE TABLE network_monitors (id TEXT PRIMARY KEY, system TEXT, enabled BOOLEAN DEFAULT 1, interval INTEGER DEFAULT 60, certInfo JSON, target TEXT, protocol TEXT, port INTEGER DEFAULT 0, name TEXT DEFAULT '')",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        sqlx::query("INSERT INTO users VALUES ('u1','admin@example.com','admin')")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO systems VALUES ('s1','Test System','127.0.0.1','[\"u1\"]','up','', '{}')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO user_settings VALUES ('us1','u1','{\"emails\":[],\"webhooks\":[]}')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO _params VALUES ('settings','{\"meta\":{\"appURL\":\"http://localhost:8090\"}}')")
            .execute(&pool)
            .await
            .unwrap();
        pool
    }

    async fn set_system_updated(pool: &SqlitePool, updated: DateTime<Utc>) {
        sqlx::query("UPDATE systems SET updated = ? WHERE id = 's1'")
            .bind(format_pb_date(updated))
            .execute(pool)
            .await
            .unwrap();
    }

    async fn insert_alert(
        pool: &SqlitePool,
        id: &str,
        name: &str,
        value: f64,
        min: i64,
        triggered: bool,
    ) {
        sqlx::query(
            "INSERT INTO alerts (id, user, system, name, value, min, triggered) VALUES (?,'u1','s1',?,?,?,?)",
        )
        .bind(id)
        .bind(name)
        .bind(value)
        .bind(min)
        .bind(if triggered { 1 } else { 0 })
        .execute(pool)
        .await
        .unwrap();
    }

    async fn triggered(pool: &SqlitePool, id: &str) -> bool {
        sqlx::query_scalar::<_, i64>("SELECT triggered FROM alerts WHERE id = ?")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
            != 0
    }

    async fn open_history_count(pool: &SqlitePool, alert_id: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM alerts_history WHERE alert_id = ? AND (resolved IS NULL OR resolved = '')",
        )
        .bind(alert_id)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn history_count(pool: &SqlitePool, alert_id: &str) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM alerts_history WHERE alert_id = ?")
            .bind(alert_id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn system_alert_cpu_trigger_resolve_and_battery_inverted() {
        let pool = setup().await;
        let now = Utc::now();
        set_system_updated(&pool, now).await;
        insert_alert(&pool, "cpu", "CPU", 50.0, 1, false).await;
        insert_alert(&pool, "bat", "Battery", 20.0, 1, false).await;

        let mut data = AlertCombinedData::default();
        data.info.cpu = 51.0;
        handle_system_alerts(&pool, "s1", Some(&data))
            .await
            .unwrap();
        assert!(triggered(&pool, "cpu").await);
        assert_eq!(open_history_count(&pool, "cpu").await, 1);

        data.info.cpu = 49.0;
        handle_system_alerts(&pool, "s1", Some(&data))
            .await
            .unwrap();
        assert!(!triggered(&pool, "cpu").await);
        assert_eq!(open_history_count(&pool, "cpu").await, 0);
        assert_eq!(history_count(&pool, "cpu").await, 1);

        // No battery data must never trigger the inverted battery alert.
        handle_system_alerts(&pool, "s1", Some(&data))
            .await
            .unwrap();
        assert!(!triggered(&pool, "bat").await);

        data.stats.battery = [10, 1];
        handle_system_alerts(&pool, "s1", Some(&data))
            .await
            .unwrap();
        assert!(triggered(&pool, "bat").await);

        data.stats.battery = [21, 1];
        handle_system_alerts(&pool, "s1", Some(&data))
            .await
            .unwrap();
        assert!(!triggered(&pool, "bat").await);
    }

    #[tokio::test]
    async fn system_alert_multi_minute_averages_extra_fs_and_zfs() {
        let pool = setup().await;
        let now = Utc::now();
        set_system_updated(&pool, now).await;
        insert_alert(&pool, "disk", "Disk", 80.0, 2, false).await;
        for offset in [-180i64, -90, -60, -30] {
            let created = now + Duration::seconds(offset);
            let stats = json!({
                "dp": 30,
                "efs": {"/mnt/data": {"d": 1000, "du": 920}},
                "z": {"tank": {"n": "Tank", "d": 100, "du": 90}}
            });
            sqlx::query(
                "INSERT INTO system_stats (id, system, type, stats, created) VALUES (?, 's1', '1m', ?, ?)",
            )
            .bind(format!("st{}", created.timestamp_millis()))
            .bind(stats.to_string())
            .bind(format_pb_date(created))
            .execute(&pool)
            .await
            .unwrap();
        }
        let data = AlertCombinedData {
            info: AlertSystemInfo {
                disk_pct: 30.0,
                ..Default::default()
            },
            stats: SystemStats {
                disk_pct: 30.0,
                extra_fs: Some(BTreeMap::from([(
                    "/mnt/data".into(),
                    Some(records_rs::FsStats {
                        disk_total: 1000.0,
                        disk_used: 920.0,
                        ..Default::default()
                    }),
                )])),
                zfs_pools: Some(BTreeMap::from([(
                    "tank".into(),
                    Some(ZfsPool {
                        display_name: "Tank".into(),
                        total: 100.0,
                        used: 90.0,
                        ..Default::default()
                    }),
                )])),
                ..Default::default()
            },
            ..Default::default()
        };
        handle_system_alerts(&pool, "s1", Some(&data))
            .await
            .unwrap();
        assert!(triggered(&pool, "disk").await);
        let value: f64 =
            sqlx::query_scalar("SELECT MAX(value) FROM alerts_history WHERE alert_id = 'disk'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(value, 80.0);
    }

    #[test]
    fn current_values_and_descriptors_match_go() {
        let mut info = AlertSystemInfo {
            disk_pct: 30.0,
            dashboard_temp: 50.0,
            inodes_pct: 10.0,
            ..Default::default()
        };
        let mut stats = SystemStats {
            temperatures: Some(BTreeMap::from([
                ("cpu_temp".into(), 50.0),
                ("GPU0".into(), 90.0),
            ])),
            extra_fs: Some(BTreeMap::from([(
                "data".into(),
                Some(records_rs::FsStats {
                    disk_total: 100.0,
                    disk_used: 90.0,
                    inodes_total: 100.0,
                    inodes_used: 90.0,
                    ..Default::default()
                }),
            )])),
            zfs_pools: Some(BTreeMap::from([(
                "tank".into(),
                Some(ZfsPool {
                    display_name: "Tank".into(),
                    total: 100.0,
                    used: 95.0,
                    ..Default::default()
                }),
            )])),
            ..Default::default()
        };
        let temp = current_alert_value("Temperature", &info, &stats).unwrap();
        assert_eq!(temp.value, 90.0);
        assert_eq!(temp.descriptor, "Highest sensor GPU0");
        let disk = current_alert_value("Disk", &info, &stats).unwrap();
        assert_eq!(disk.value, 95.0);
        assert_eq!(disk.descriptor, "Usage of storage pool Tank");
        let inodes = current_alert_value("Inodes", &info, &stats).unwrap();
        assert_eq!(inodes.value, 90.0);
        assert_eq!(inodes.descriptor, "Inode usage of data");

        // Zero-total extra filesystems must not produce +Inf.
        info.disk_pct = 40.0;
        stats.extra_fs = Some(BTreeMap::from([(
            "/mnt/empty".into(),
            Some(records_rs::FsStats {
                disk_total: 0.0,
                disk_used: 5.0,
                ..Default::default()
            }),
        )]));
        stats.zfs_pools = None;
        let disk = current_alert_value("Disk", &info, &stats).unwrap();
        assert_eq!(disk.value, 40.0);
        assert_eq!(disk.descriptor, "Usage of root");

        // CPU state alerts require a full breakdown with positive total.
        stats.cpu_breakdown = None;
        assert!(current_alert_value("CPUSteal", &info, &stats).is_none());
        stats.cpu_breakdown = Some(vec![0.0, 0.0, 0.0, 0.0]);
        assert!(current_alert_value("CPUSteal", &info, &stats).is_none());
        stats.cpu_breakdown = Some(vec![0.0, 0.0, 10.0, 60.0, 30.0]);
        assert_eq!(
            current_alert_value("CPUSteal", &info, &stats)
                .unwrap()
                .value,
            60.0
        );
    }

    #[test]
    fn temperature_unit_settings_and_helpers() {
        assert_eq!(
            user_temperature_from_settings(&json!({"unitTemp": "3"}), 71.0).1,
            "°F"
        );
        assert_eq!(
            user_temperature_from_settings(&json!({"unitTemp": 3}), 71.0).0,
            159.8
        );
        assert_eq!(
            user_temperature_from_settings(&json!({"unitTemp": "2"}), 71.0).1,
            "°C"
        );
        assert!(should_send_smart_device_alert("PASSED", "WARNING"));
        assert!(should_send_smart_device_alert("WARNING", "FAILED"));
        assert!(!should_send_smart_device_alert("UNKNOWN", "FAILED"));
        assert!(!should_send_smart_device_alert("FAILED", "PASSED"));
        assert_eq!(smart_state_label("FAILED"), "failure");
        assert_eq!(smart_state_emoji("WARNING"), "🟠");
    }

    #[tokio::test]
    async fn package_update_modes_and_unknown_security_count() {
        let pool = setup().await;
        for (id, mode) in [("all", 0.0), ("sec", 1.0), ("normal", 2.0)] {
            insert_alert(&pool, id, PACKAGE_UPDATE_ALERT_NAME, mode, 0, false).await;
        }
        let mut data = AlertCombinedData {
            info: AlertSystemInfo {
                package_updates: vec![5],
                ..Default::default()
            },
            ..Default::default()
        };
        handle_system_alerts(&pool, "s1", Some(&data))
            .await
            .unwrap();
        assert!(triggered(&pool, "all").await);
        assert!(!triggered(&pool, "sec").await);
        assert!(!triggered(&pool, "normal").await);

        data.info.package_updates = vec![5, 2];
        handle_system_alerts(&pool, "s1", Some(&data))
            .await
            .unwrap();
        assert!(triggered(&pool, "sec").await);
        assert!(triggered(&pool, "normal").await);

        // Unknown security count must not resolve an already triggered alert.
        data.info.package_updates = vec![5];
        handle_system_alerts(&pool, "s1", Some(&data))
            .await
            .unwrap();
        assert!(triggered(&pool, "sec").await);
        assert!(triggered(&pool, "normal").await);

        data.info.package_updates = vec![0, 0];
        handle_system_alerts(&pool, "s1", Some(&data))
            .await
            .unwrap();
        assert!(!triggered(&pool, "all").await);
        assert!(!triggered(&pool, "sec").await);
        assert!(!triggered(&pool, "normal").await);
    }

    #[tokio::test]
    async fn systemd_alert_uses_latest_batch_and_handles_empty_snapshot() {
        let pool = setup().await;
        insert_alert(&pool, "sd", SYSTEMD_ALERT_NAME, 0.0, 0, false).await;
        let now = Utc::now().timestamp_millis();
        // Old failed row no longer reported; current batch is healthy.
        sqlx::query(
            "INSERT INTO systemd_services (id, system, name, state, updated) VALUES ('old','s1','gone.service',2,?)",
        )
        .bind(now - 60_000)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO systemd_services (id, system, name, state, updated) VALUES ('cur','s1','a.service',0,?)",
        )
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();
        handle_system_alerts(&pool, "s1", None).await.unwrap();
        assert!(!triggered(&pool, "sd").await);

        sqlx::query(
            "INSERT INTO systemd_services (id, system, name, state, updated) VALUES ('fail','s1','b.service',2,?) ON CONFLICT(id) DO UPDATE SET state=2, updated=excluded.updated",
        )
        .bind(now + 1000)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO systemd_services (id, system, name, state, updated) VALUES ('cur','s1','a.service',0,?) ON CONFLICT(id) DO UPDATE SET state=0, updated=excluded.updated",
        )
        .bind(now + 1000)
        .execute(&pool)
        .await
        .unwrap();
        handle_system_alerts(&pool, "s1", None).await.unwrap();
        assert!(triggered(&pool, "sd").await);
        assert_eq!(open_history_count(&pool, "sd").await, 1);

        // Missing systemd data must preserve triggered state.
        sqlx::query("DELETE FROM systemd_services")
            .execute(&pool)
            .await
            .unwrap();
        handle_system_alerts(&pool, "s1", None).await.unwrap();
        assert!(triggered(&pool, "sd").await);

        // A confirmed empty snapshot resolves it.
        sqlx::query("UPDATE systems SET info='{\"sv\":[0,0]}' WHERE id='s1'")
            .execute(&pool)
            .await
            .unwrap();
        handle_system_alerts(&pool, "s1", None).await.unwrap();
        assert!(!triggered(&pool, "sd").await);
        assert_eq!(open_history_count(&pool, "sd").await, 0);

        // Startup resolver clears stale triggered flags too.
        sqlx::query("UPDATE alerts SET triggered=1 WHERE id='sd'")
            .execute(&pool)
            .await
            .unwrap();
        resolve_systemd_alerts(&pool).await.unwrap();
        assert!(!triggered(&pool, "sd").await);
    }

    async fn start_webhook_server(count: usize) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut requests = Vec::new();
            for _ in 0..count {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                let mut header_end = None;
                while header_end.is_none() {
                    let n = socket.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                    }
                }
                let header_end = header_end.unwrap_or(buf.len());
                let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let content_length: usize = headers
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.eq_ignore_ascii_case("content-length") {
                            v.trim().parse().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_length {
                    let n = socket.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                requests.push(
                    String::from_utf8_lossy(&buf[..(header_end + content_length).min(buf.len())])
                        .to_string(),
                );
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                    .await;
            }
            requests
        });
        (format!("generic+http://{addr}/hook"), handle)
    }

    async fn set_webhook(pool: &SqlitePool, url: &str) {
        sqlx::query("UPDATE user_settings SET settings = ? WHERE id = 'us1'")
            .bind(format!("{{\"emails\":[],\"webhooks\":[\"{url}\"]}}"))
            .execute(pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn smart_and_zfs_hooks_send_and_record_history() {
        let pool = setup().await;
        let (url, server) = start_webhook_server(3).await;
        set_webhook(&pool, &url).await;
        handle_smart_device_update(&pool, "s1", "/dev/sda", "Samsung", "PASSED", "FAILED")
            .await
            .unwrap();
        handle_zfs_pool_health(&pool, "s1", "tank-id", "tank", "Tank", "", "DEGRADED")
            .await
            .unwrap();
        handle_zfs_pool_health(
            &pool, "s1", "tank-id", "tank", "Tank", "DEGRADED", "FAULTED",
        )
        .await
        .unwrap();
        let requests = server.await.unwrap();
        assert!(requests[0].contains("SMART failure on Test System: /dev/sda"));
        assert!(requests[0].contains("Disk /dev/sda (Samsung) SMART status changed to FAILED"));
        assert!(requests[1].contains("Storage pool DEGRADED on Test System: Tank"));
        assert!(requests[1].contains("first observed as DEGRADED"));
        assert!(requests[2].contains("Storage pool FAULTED on Test System: Tank"));
        assert!(requests[2].contains("health changed from DEGRADED to FAULTED"));
        assert_eq!(open_history_count(&pool, "tank-id").await, 2);

        // Recovery resolves history silently; delete also resolves.
        handle_zfs_pool_health(&pool, "s1", "tank-id", "tank", "Tank", "FAULTED", "ONLINE")
            .await
            .unwrap();
        assert_eq!(open_history_count(&pool, "tank-id").await, 0);
        assert_eq!(history_count(&pool, "tank-id").await, 2);
        // Unchanged degraded state does not duplicate the alert.
        assert!(!should_send_zfs_pool_alert(2, 2));
        assert!(should_send_zfs_pool_alert(0, 2));
        assert!(should_send_zfs_pool_alert(2, 3));
    }

    #[tokio::test]
    async fn reboot_alert_records_resolved_history_and_respects_quiet_hours() {
        let pool = setup().await;
        sqlx::query("INSERT INTO users VALUES ('u2','other@example.com','admin')")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE systems SET users='[\"u1\",\"u2\"]' WHERE id='s1'")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO user_settings VALUES ('us2','u2','{\"emails\":[],\"webhooks\":[]}')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO alerts (id,user,system,name) VALUES ('r1','u1','s1','Reboot'),('r2','u2','s1','Reboot')")
            .execute(&pool)
            .await
            .unwrap();
        let now = Utc::now();
        sqlx::query("INSERT INTO quiet_hours VALUES ('q1','u1','s1','one-time',?,?)")
            .bind(format_pb_date(now - Duration::hours(1)))
            .bind(format_pb_date(now + Duration::hours(1)))
            .execute(&pool)
            .await
            .unwrap();
        let (url, server) = start_webhook_server(1).await;
        set_webhook(&pool, &url).await;
        sqlx::query("UPDATE user_settings SET settings = ? WHERE id = 'us2'")
            .bind(format!("{{\"emails\":[],\"webhooks\":[\"{url}\"]}}"))
            .execute(&pool)
            .await
            .unwrap();
        handle_reboot_alert(&pool, "s1").await.unwrap();
        let requests = server.await.unwrap();
        assert!(requests[0].contains("System rebooted: Test System"));
        // Quiet-hours user still gets history (and no notification).
        assert_eq!(history_count(&pool, "r1").await, 1);
        assert_eq!(history_count(&pool, "r2").await, 1);
        let open: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM alerts_history WHERE name='Reboot' AND resolved=''",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(open, 0);
    }

    #[tokio::test]
    async fn container_alert_pending_claim_recovery_and_cleanup() {
        let pool = setup().await;
        insert_alert(&pool, "ct", CONTAINER_ALERT_NAME, 0.0, 5, false).await;
        let unhealthy = AlertContainer {
            id: "abc".into(),
            name: "db".into(),
            health: DOCKER_HEALTH_UNHEALTHY,
        };
        handle_container_alerts(
            &pool,
            "s1",
            Some(std::slice::from_ref(&unhealthy)),
            None::<fn(&str) -> Result<String, String>>,
        )
        .await
        .unwrap();
        assert!(!triggered(&pool, "ct").await);
        let pending: String = sqlx::query_scalar("SELECT pending_since FROM alerts WHERE id='ct'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(!pending.is_empty());

        // Invalid snapshot clears pending and does not resolve.
        handle_container_alerts(
            &pool,
            "s1",
            None,
            None::<fn(&str) -> Result<String, String>>,
        )
        .await
        .unwrap();
        let pending: String = sqlx::query_scalar("SELECT pending_since FROM alerts WHERE id='ct'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(pending.is_empty());

        // Persisted pending duration is honored after a restart-like reload.
        let old = format_pb_date(Utc::now() - Duration::minutes(6));
        sqlx::query("UPDATE alerts SET pending_since=? WHERE id='ct'")
            .bind(&old)
            .execute(&pool)
            .await
            .unwrap();
        let (url, server) = start_webhook_server(2).await;
        set_webhook(&pool, &url).await;
        handle_container_alerts(
            &pool,
            "s1",
            Some(std::slice::from_ref(&unhealthy)),
            Some(|_: &str| Ok("ERROR db down\nFATAL giving up".into())),
        )
        .await
        .unwrap();
        assert!(triggered(&pool, "ct").await);
        assert_eq!(open_history_count(&pool, "ct").await, 1);

        // Invalid snapshot preserves triggered state.
        handle_container_alerts(
            &pool,
            "s1",
            None,
            None::<fn(&str) -> Result<String, String>>,
        )
        .await
        .unwrap();
        assert!(triggered(&pool, "ct").await);

        // Recovery notifies and resolves.
        handle_container_alerts(
            &pool,
            "s1",
            Some(&[]),
            None::<fn(&str) -> Result<String, String>>,
        )
        .await
        .unwrap();
        assert!(!triggered(&pool, "ct").await);
        assert_eq!(open_history_count(&pool, "ct").await, 0);
        let requests = server.await.unwrap();
        assert!(requests[0].contains("Unhealthy container db on Test System"));
        assert!(requests[0].contains("ERROR db down"));
        assert!(requests[0].contains("FATAL giving up"));
        assert!(requests[1].contains("Test System containers are healthy"));
    }

    #[test]
    fn container_log_excerpt_and_utf8_truncation() {
        let raw = "booting\nERROR failed db\nok\nFATAL stop\n";
        let excerpt = build_container_log_excerpt(raw);
        assert!(excerpt.contains("ERROR failed db"));
        assert!(excerpt.contains("FATAL stop"));
        assert!(!excerpt.contains("booting"));
        let mut lines = Vec::new();
        for i in 0..20 {
            lines.push(format!("line {i}: all good"));
        }
        let fallback = build_container_log_excerpt(&lines.join("\n"));
        assert!(fallback.contains("line 19"));
        assert!(!fallback.contains("line 0:"));
        assert_eq!(build_container_log_excerpt("  \n "), "");
        for pad in 0..3 {
            let raw = format!(
                "{}{}",
                format!("ERROR {}\n", "数据库连接失败".repeat(5)).repeat(20),
                "x".repeat(pad)
            );
            let excerpt = build_container_log_excerpt(&raw);
            assert!(excerpt.starts_with('…'));
            assert!(std::str::from_utf8(excerpt.as_bytes()).is_ok());
            assert!(excerpt.is_char_boundary(excerpt.len()));
        }
    }

    #[tokio::test]
    async fn network_monitor_loss_lifecycle_labels_and_cleanup() {
        let pool = setup().await;
        let now = Utc::now();
        sqlx::query("INSERT INTO network_monitors (id,system,enabled,interval,target,protocol,port,name) VALUES ('m1','s1',1,60,'gateway.example.com','icmp',0,''),('m2','s1',1,60,'example.com','tcp',8443,'API')")
            .execute(&pool)
            .await
            .unwrap();
        insert_alert(&pool, "loss", NETWORK_MONITOR_LOSS_ALERT, 5.0, 0, false).await;
        let result = |loss: f64| MonitorAlertResult {
            packet_loss_1h: loss,
            last_probe_at: now.timestamp_millis(),
            sample_count: 60,
        };
        let mut results = HashMap::new();
        results.insert("m1".to_string(), result(10.0));
        results.insert("m2".to_string(), result(0.0));
        handle_network_monitor_alerts_at(&pool, "s1", &results, now)
            .await
            .unwrap();
        assert!(triggered(&pool, "loss").await);
        assert_eq!(open_history_count(&pool, "loss").await, 1);
        let label: String = sqlx::query_scalar(
            "SELECT monitor_name FROM alerts_history WHERE alert_id='loss' AND resolved=''",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(label, "gateway.example.com");

        // Repeated same observations do not duplicate incidents.
        handle_network_monitor_alerts_at(&pool, "s1", &results, now)
            .await
            .unwrap();
        assert_eq!(open_history_count(&pool, "loss").await, 1);

        // A second monitor opens an independent incident with its target label.
        results.insert("m2".to_string(), result(20.0));
        handle_network_monitor_alerts_at(&pool, "s1", &results, now)
            .await
            .unwrap();
        assert_eq!(open_history_count(&pool, "loss").await, 2);
        let labels: Vec<String> = sqlx::query_scalar(
            "SELECT monitor_name FROM alerts_history WHERE alert_id='loss' ORDER BY monitor_name",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            labels,
            vec!["API (example.com:8443)", "gateway.example.com"]
        );

        // Equality is a recovery; unknown/stale results must not recover.
        results.insert("m1".to_string(), result(5.0));
        handle_network_monitor_alerts_at(&pool, "s1", &results, now)
            .await
            .unwrap();
        assert_eq!(open_history_count(&pool, "loss").await, 1);
        assert!(triggered(&pool, "loss").await);
        let mut stale = results.clone();
        let stale_result = stale.get_mut("m2").unwrap();
        stale_result.last_probe_at = now.timestamp_millis() - 20 * 60 * 1000;
        handle_network_monitor_alerts_at(&pool, "s1", &stale, now)
            .await
            .unwrap();
        assert_eq!(open_history_count(&pool, "loss").await, 1);

        results.insert("m2".to_string(), result(0.0));
        handle_network_monitor_alerts_at(&pool, "s1", &results, now)
            .await
            .unwrap();
        assert!(!triggered(&pool, "loss").await);
        assert_eq!(open_history_count(&pool, "loss").await, 0);
        assert_eq!(history_count(&pool, "loss").await, 2);

        // Cleanup closes incidents for disabled/removed monitors.
        results.insert("m1".to_string(), result(10.0));
        handle_network_monitor_alerts_at(&pool, "s1", &results, now)
            .await
            .unwrap();
        sqlx::query("UPDATE network_monitors SET enabled=0 WHERE id='m1'")
            .execute(&pool)
            .await
            .unwrap();
        cleanup_network_monitor_alerts(&pool, "s1").await.unwrap();
        assert!(!triggered(&pool, "loss").await);
        assert_eq!(open_history_count(&pool, "loss").await, 0);

        // Down systems keep their open incident.
        sqlx::query("UPDATE network_monitors SET enabled=1 WHERE id='m1'")
            .execute(&pool)
            .await
            .unwrap();
        handle_network_monitor_alerts_at(&pool, "s1", &results, now)
            .await
            .unwrap();
        assert!(triggered(&pool, "loss").await);
        sqlx::query("UPDATE systems SET status='down' WHERE id='s1'")
            .execute(&pool)
            .await
            .unwrap();
        handle_network_monitor_alerts_at(&pool, "s1", &results, now)
            .await
            .unwrap();
        assert!(triggered(&pool, "loss").await);
        assert_eq!(open_history_count(&pool, "loss").await, 1);
    }

    #[tokio::test]
    async fn network_monitor_cert_lifecycle_and_threshold_validation() {
        let pool = setup().await;
        let now = Utc::now();
        let cert_days = |days: i64| now.timestamp_millis() + days * 86_400_000 + 3_600_000;
        let cert = cert_days(25);
        sqlx::query("INSERT INTO network_monitors (id,system,enabled,interval,target,protocol,certInfo) VALUES ('m1','s1',1,60,'https://example.com','http',?)")
            .bind(format!("{{\"expires\":{cert}}}"))
            .execute(&pool)
            .await
            .unwrap();
        insert_alert(&pool, "cert", NETWORK_MONITOR_CERT_ALERT, 30.0, 0, false).await;

        let results = HashMap::new();
        handle_network_monitor_alerts_at(&pool, "s1", &results, now)
            .await
            .unwrap();
        assert!(triggered(&pool, "cert").await);
        let history_value: f64 = sqlx::query_scalar(
            "SELECT value FROM alerts_history WHERE alert_id='cert' AND resolved=''",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(history_value, 25.0);

        // Renewed certificate resolves the incident.
        let cert = cert_days(90);
        sqlx::query("UPDATE network_monitors SET certInfo=? WHERE id='m1'")
            .bind(format!("{{\"expires\":{cert}}}"))
            .execute(&pool)
            .await
            .unwrap();
        handle_network_monitor_alerts_at(&pool, "s1", &results, now)
            .await
            .unwrap();
        assert!(!triggered(&pool, "cert").await);
        assert_eq!(open_history_count(&pool, "cert").await, 0);

        // Expired certificate has negative days left.
        let cert = now.timestamp_millis() - 72 * 3_600_000;
        sqlx::query("UPDATE network_monitors SET certInfo=? WHERE id='m1'")
            .bind(format!("{{\"expires\":{cert}}}"))
            .execute(&pool)
            .await
            .unwrap();
        handle_network_monitor_alerts_at(&pool, "s1", &results, now)
            .await
            .unwrap();
        let value: f64 = sqlx::query_scalar(
            "SELECT value FROM alerts_history WHERE alert_id='cert' AND resolved=''",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(value < 0.0);

        assert!(network_monitor_threshold_error(NETWORK_MONITOR_CERT_ALERT, 14.5).is_some());
        assert!(network_monitor_threshold_error(NETWORK_MONITOR_CERT_ALERT, 0.0).is_some());
        assert!(network_monitor_threshold_error(NETWORK_MONITOR_CERT_ALERT, 366.0).is_some());
        assert!(network_monitor_threshold_error(NETWORK_MONITOR_CERT_ALERT, 365.0).is_none());
        assert!(network_monitor_threshold_error(NETWORK_MONITOR_LOSS_ALERT, -1.0).is_some());
        assert!(network_monitor_threshold_error(NETWORK_MONITOR_LOSS_ALERT, 100.0).is_some());
        assert!(network_monitor_threshold_error(NETWORK_MONITOR_LOSS_ALERT, 5.5).is_none());
    }

    #[tokio::test]
    async fn affinity_helpers_preserve_network_result_readiness() {
        let now = Utc::now();
        let result = MonitorAlertResult {
            packet_loss_1h: 10.0,
            last_probe_at: now.timestamp_millis(),
            sample_count: 3,
        };
        assert!(monitor_result_ready(&result, 60, now));
        let mut warmup = result.clone();
        warmup.sample_count = 2;
        assert!(!monitor_result_ready(&warmup, 60, now));
        let mut future = result.clone();
        future.last_probe_at = now.timestamp_millis() + 120_000;
        assert!(!monitor_result_ready(&future, 60, now));
        let mut stale = result.clone();
        stale.last_probe_at = now.timestamp_millis() - 10 * 60 * 1000;
        assert!(!monitor_result_ready(&stale, 60, now));
        assert!(monitor_result_ready(
            &stale,
            3600,
            now + Duration::minutes(5)
        ));
        assert_eq!(plural_days(1), "1 day");
        assert_eq!(plural_days(3), "3 days");
    }
}
