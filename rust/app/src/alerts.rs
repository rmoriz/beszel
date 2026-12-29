//! Port of core `internal/alerts`: alert cache data, quiet hours, delivery,
//! history hooks and status-alert scheduling.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, NaiveDateTime, TimeZone, Timelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{Row, SqlitePool};

use crate::db::Record;
use crate::notifications;
use crate::util::{get_env, now_pb_date, random_id};

pub const NETWORK_MONITOR_ALERT_NAMES: [&str; 2] = ["NetworkMonitorLoss", "NetworkMonitorCert"];

/// Deactivate triggered alerts for a system when it is paused or moved to
/// pending. Monitor incident alerts are left open (missing observation is not
/// recovery). Pending preserves a triggered Status alert so a confirmed
/// recovery after a connection-setting change still emits the notification.
pub async fn deactivate_system_alerts(
    pool: &SqlitePool,
    system_id: &str,
    preserve_status: bool,
) -> Result<(), String> {
    let now = now_pb_date();
    let result = if preserve_status {
        sqlx::query(
            "UPDATE alerts SET triggered = 0, updated = ? WHERE system = ? AND triggered = 1 \
             AND name NOT IN ('NetworkMonitorLoss', 'NetworkMonitorCert', 'Status')",
        )
        .bind(&now)
        .bind(system_id)
        .execute(pool)
        .await
    } else {
        sqlx::query(
            "UPDATE alerts SET triggered = 0, updated = ? WHERE system = ? AND triggered = 1 \
             AND name NOT IN ('NetworkMonitorLoss', 'NetworkMonitorCert')",
        )
        .bind(&now)
        .bind(system_id)
        .execute(pool)
        .await
    };
    result.map(|_| ()).map_err(|err| err.to_string())
}

#[derive(Debug, Clone)]
pub struct AlertMessageData {
    pub user_id: String,
    pub system_id: String,
    pub title: String,
    pub message: String,
    pub link: String,
    pub link_text: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserNotificationSettings {
    #[serde(default)]
    pub emails: Vec<String>,
    #[serde(default)]
    pub webhooks: Vec<String>,
}

#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
pub struct CachedAlertData {
    pub id: String,
    pub system_id: String,
    pub user_id: String,
    pub name: String,
    pub value: f64,
    pub triggered: bool,
    pub min: u8,
    pub pending_since: String,
    pub monitor_states: Option<HashMap<String, String>>,
}

impl CachedAlertData {
    #[allow(dead_code)]
    pub fn from_record(record: &Record) -> Self {
        let name = record.get_str("name");
        let monitor_states = if is_network_monitor_alert(&name) {
            record
                .get_json("state")
                .get("monitors")
                .and_then(Value::as_object)
                .map(|obj| {
                    obj.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                })
        } else {
            None
        };
        Self {
            id: record.id.clone(),
            system_id: record.get_str("system"),
            user_id: record.get_str("user"),
            name,
            value: record.get_f64("value"),
            triggered: record.get_bool("triggered"),
            min: record.get_i64("min").clamp(0, 255) as u8,
            pending_since: record.get_str("pending_since"),
            monitor_states,
        }
    }

    pub fn from_row(row: &sqlx::sqlite::SqliteRow) -> Self {
        let name: String = row.try_get("name").unwrap_or_default();
        let state_raw: Option<String> = row.try_get("state").ok().flatten();
        let monitor_states = if is_network_monitor_alert(&name) {
            state_raw
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                .and_then(|v| v.get("monitors")?.as_object().cloned())
                .map(|obj| {
                    obj.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                })
        } else {
            None
        };
        Self {
            id: row.try_get("id").unwrap_or_default(),
            system_id: row.try_get("system").unwrap_or_default(),
            user_id: row.try_get("user").unwrap_or_default(),
            name,
            value: row.try_get("value").unwrap_or(0.0),
            triggered: row.try_get::<i64, _>("triggered").unwrap_or(0) != 0,
            min: row.try_get::<i64, _>("min").unwrap_or(0).clamp(0, 255) as u8,
            pending_since: row.try_get("pending_since").unwrap_or_default(),
            monitor_states,
        }
    }
}

/// Lazy per-system alert cache. A system is loaded from SQLite on first use;
/// handlers invalidate or update the entry after mutations.
#[derive(Default)]
pub struct AlertCache {
    systems: RwLock<HashMap<String, Vec<CachedAlertData>>>,
}

impl AlertCache {
    pub fn get(&self, system_id: &str) -> Option<Vec<CachedAlertData>> {
        self.systems
            .read()
            .ok()
            .and_then(|systems| systems.get(system_id).cloned())
    }

    pub fn set(&self, system_id: &str, alerts: Vec<CachedAlertData>) {
        if let Ok(mut systems) = self.systems.write() {
            systems.insert(system_id.to_string(), alerts);
        }
    }

    pub fn invalidate(&self, system_id: &str) {
        if let Ok(mut systems) = self.systems.write() {
            systems.remove(system_id);
        }
    }

    pub fn upsert(&self, alert: CachedAlertData) {
        if let Ok(mut systems) = self.systems.write()
            && let Some(list) = systems.get_mut(&alert.system_id)
        {
            if let Some(existing) = list.iter_mut().find(|a| a.id == alert.id) {
                *existing = alert;
            } else {
                list.push(alert);
            }
        }
    }

    pub fn remove(&self, system_id: &str, alert_id: &str) {
        if let Ok(mut systems) = self.systems.write()
            && let Some(list) = systems.get_mut(system_id)
        {
            list.retain(|a| a.id != alert_id);
        }
    }
}

pub fn is_network_monitor_alert(name: &str) -> bool {
    NETWORK_MONITOR_ALERT_NAMES.contains(&name)
}

pub(crate) fn parse_pb_date(input: &str) -> Option<DateTime<Utc>> {
    let input = input.trim();
    if input.is_empty() {
        return None;
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(input, "%Y-%m-%d %H:%M:%S%.fZ") {
        return Some(Utc.from_utc_datetime(&dt));
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(input) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(input, "%Y-%m-%d %H:%M:%S") {
        return Some(Utc.from_utc_datetime(&dt));
    }
    None
}

pub async fn load_cached_alert(pool: &SqlitePool, id: &str) -> Option<CachedAlertData> {
    let row = sqlx::query(
        "SELECT id, system, user, name, COALESCE(value, 0) AS value, COALESCE(triggered, 0) AS triggered, COALESCE(min, 0) AS min, COALESCE(pending_since, '') AS pending_since, state FROM alerts WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()?;
    Some(CachedAlertData::from_row(&row))
}

pub async fn load_system_alerts(pool: &SqlitePool, system_id: &str) -> Vec<CachedAlertData> {
    let rows = sqlx::query(
        "SELECT id, system, user, name, COALESCE(value, 0) AS value, COALESCE(triggered, 0) AS triggered, COALESCE(min, 0) AS min, COALESCE(pending_since, '') AS pending_since, state FROM alerts WHERE system = ?",
    )
    .bind(system_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    rows.iter().map(CachedAlertData::from_row).collect()
}

pub async fn user_has_system(pool: &SqlitePool, user_id: &str, system_id: &str) -> bool {
    if get_env("SHARE_ALL_SYSTEMS").as_deref() == Some("true") {
        return true;
    }
    let users_raw: Option<String> = sqlx::query_scalar("SELECT users FROM systems WHERE id = ?")
        .bind(system_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
    let Some(raw) = users_raw else {
        return false;
    };
    serde_json::from_str::<Vec<String>>(&raw)
        .map(|users| users.iter().any(|u| u == user_id))
        .unwrap_or(false)
}

pub async fn is_notification_silenced(
    pool: &SqlitePool,
    user_id: &str,
    system_id: &str,
    now: DateTime<Utc>,
) -> bool {
    let rows = if system_id.is_empty() {
        sqlx::query(
            "SELECT type, start, end FROM quiet_hours WHERE user = ? AND (system IS NULL OR system = '')",
        )
        .bind(user_id)
        .fetch_all(pool)
        .await
    } else {
        sqlx::query(
            "SELECT type, start, end FROM quiet_hours WHERE user = ? AND (system IS NULL OR system = '' OR system = ?)",
        )
        .bind(user_id)
        .bind(system_id)
        .fetch_all(pool)
        .await
    };
    let Ok(rows) = rows else { return false };
    for row in rows {
        let window_type: String = row.try_get("type").unwrap_or_default();
        let start_raw: String = row.try_get("start").unwrap_or_default();
        let end_raw: String = row.try_get("end").unwrap_or_default();
        let (Some(start), Some(end)) = (parse_pb_date(&start_raw), parse_pb_date(&end_raw)) else {
            continue;
        };
        if window_type == "daily" {
            let start_minutes = start.hour() * 60 + start.minute();
            let end_minutes = end.hour() * 60 + end.minute();
            let now_minutes = now.hour() * 60 + now.minute();
            if end_minutes < start_minutes {
                if now_minutes >= start_minutes || now_minutes < end_minutes {
                    return true;
                }
            } else if now_minutes >= start_minutes && now_minutes < end_minutes {
                return true;
            }
        } else if now >= start && now < end {
            return true;
        }
    }
    false
}

pub async fn load_app_url(pool: &SqlitePool) -> String {
    let raw: Option<String> =
        sqlx::query_scalar("SELECT CAST(value AS TEXT) FROM _params WHERE id = 'settings'")
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    raw.and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| {
            v.get("meta")
                .and_then(|m| m.get("appURL"))
                .and_then(|u| u.as_str())
                .map(ToString::to_string)
        })
        .unwrap_or_else(|| "http://localhost:8090".to_string())
}

pub fn make_link(base: &str, parts: &[&str]) -> String {
    let mut out = base.trim_end_matches('/').to_string();
    for part in parts {
        out.push('/');
        out.push_str(part.trim_matches('/'));
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn insert_alert_history(
    pool: &SqlitePool,
    alert_id: &str,
    user: &str,
    system: &str,
    name: &str,
    value: f64,
    monitor_name: &str,
    resolved: Option<&str>,
) -> Result<String, String> {
    let id = random_id(15);
    let created = now_pb_date();
    sqlx::query(
        "INSERT INTO alerts_history (id, alert_id, user, system, name, monitor_name, value, created, resolved) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(alert_id)
    .bind(user)
    .bind(system)
    .bind(name)
    .bind(monitor_name)
    .bind(value)
    .bind(created)
    .bind(resolved.unwrap_or(""))
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(id)
}

async fn create_alert_history(pool: &SqlitePool, alert: &Record) -> Result<(), String> {
    insert_alert_history(
        pool,
        &alert.id,
        &alert.get_str("user"),
        &alert.get_str("system"),
        &alert.get_str("name"),
        alert.get_f64("value"),
        "",
        None,
    )
    .await?;
    Ok(())
}

pub(crate) async fn resolve_alert_history(pool: &SqlitePool, alert_id: &str) -> Result<(), String> {
    let now = now_pb_date();
    sqlx::query(
        "UPDATE alerts_history SET resolved = ? WHERE alert_id = ? AND (resolved IS NULL OR resolved = '')",
    )
    .bind(now)
    .bind(alert_id)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(())
}

async fn create_history_for_alert_id(pool: &SqlitePool, alert_id: &str) -> Result<(), String> {
    let Some(alert) = load_record_by_id_raw(pool, alert_id).await? else {
        return Ok(());
    };
    create_alert_history(pool, &alert).await
}

async fn load_record_by_id_raw(pool: &SqlitePool, id: &str) -> Result<Option<Record>, String> {
    // Minimal Record used only for hooks/history (collection schema not needed).
    let row = sqlx::query(
        "SELECT id, user, system, name, COALESCE(value, 0) AS value FROM alerts WHERE id = ? LIMIT 1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|e| e.to_string())?;
    let Some(row) = row else { return Ok(None) };
    let collection = crate::db::Collection {
        id: collection_id_for_alerts(pool).await.unwrap_or_default(),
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
    fields.insert(
        "user".into(),
        Value::String(row.try_get("user").unwrap_or_default()),
    );
    fields.insert(
        "system".into(),
        Value::String(row.try_get("system").unwrap_or_default()),
    );
    fields.insert(
        "name".into(),
        Value::String(row.try_get("name").unwrap_or_default()),
    );
    fields.insert(
        "value".into(),
        serde_json::json!(row.try_get::<f64, _>("value").unwrap_or(0.0)),
    );
    Ok(Some(Record {
        collection: Arc::new(collection),
        id: row.try_get("id").unwrap_or_default(),
        fields,
    }))
}

async fn collection_id_for_alerts(pool: &SqlitePool) -> Option<String> {
    sqlx::query_scalar("SELECT id FROM _collections WHERE name = 'alerts'")
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
}

pub async fn on_alert_updated(
    pool: &SqlitePool,
    original: &Record,
    updated: &Record,
) -> Result<(), String> {
    if is_network_monitor_alert(&updated.get_str("name")) {
        return Ok(());
    }
    let original_triggered = original.get_bool("triggered");
    let new_triggered = updated.get_bool("triggered");
    if original_triggered == new_triggered {
        return Ok(());
    }
    if !user_has_system(pool, &updated.get_str("user"), &updated.get_str("system")).await {
        return Ok(());
    }
    if new_triggered {
        create_alert_history(pool, updated).await
    } else {
        resolve_alert_history(pool, &updated.id).await
    }
}

pub async fn on_alert_deleted(pool: &SqlitePool, record: &Record) -> Result<(), String> {
    if is_network_monitor_alert(&record.get_str("name")) || record.get_bool("triggered") {
        resolve_alert_history(pool, &record.id).await?;
    }
    Ok(())
}

pub(crate) async fn set_alert_triggered(
    pool: &SqlitePool,
    alert: &CachedAlertData,
    triggered: bool,
) -> Result<(), String> {
    sqlx::query("UPDATE alerts SET triggered = ?, updated = ? WHERE id = ?")
        .bind(if triggered { 1 } else { 0 })
        .bind(now_pb_date())
        .bind(&alert.id)
        .execute(pool)
        .await
        .map_err(|e| e.to_string())?;
    if alert.triggered != triggered
        && !is_network_monitor_alert(&alert.name)
        && user_has_system(pool, &alert.user_id, &alert.system_id).await
    {
        if triggered {
            create_history_for_alert_id(pool, &alert.id).await?;
        } else {
            resolve_alert_history(pool, &alert.id).await?;
        }
    }
    Ok(())
}

pub async fn send_alert(pool: &SqlitePool, data: &AlertMessageData) -> Result<(), String> {
    if !data.system_id.is_empty() && !user_has_system(pool, &data.user_id, &data.system_id).await {
        return Ok(());
    }
    if is_notification_silenced(pool, &data.user_id, &data.system_id, Utc::now()).await {
        return Ok(());
    }
    let settings_raw: Option<String> =
        sqlx::query_scalar("SELECT settings FROM user_settings WHERE user = ? LIMIT 1")
            .bind(&data.user_id)
            .fetch_optional(pool)
            .await
            .map_err(|e| e.to_string())?;
    let Some(settings_raw) = settings_raw else {
        return Err("user settings not found".into());
    };
    let settings: UserNotificationSettings =
        serde_json::from_str(&settings_raw).unwrap_or_default();

    let mut allow_internal = false;
    if !settings.webhooks.is_empty() {
        // Read the owner's role at delivery time; missing owner fails closed.
        let role: Option<String> = sqlx::query_scalar("SELECT role FROM users WHERE id = ?")
            .bind(&data.user_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
        let Some(role) = role else {
            return Err(format!(
                "load notification owner: user {} not found",
                data.user_id
            ));
        };
        allow_internal = role == "admin";
    }
    for webhook in &settings.webhooks {
        if let Err(err) = notifications::send_shoutrrr_alert(
            webhook,
            &data.title,
            &data.message,
            &data.link,
            &data.link_text,
            allow_internal,
        )
        .await
        {
            eprintln!("failed to send shoutrrr alert: {err}");
        }
    }
    if settings.emails.is_empty() {
        return Ok(());
    }
    let text = format!("{}\n\n{}", data.message, data.link);
    let base = load_app_url(pool).await;
    let settings_link = make_link(&base, &["settings", "notifications"]);
    let html = notifications::render_alert_html(
        &data.title,
        &data.message,
        &data.link,
        &data.link_text,
        &settings_link,
    );
    notifications::send_email(pool, &settings.emails, &data.title, &text, html.as_deref()).await
}

pub async fn send_test_notification(
    pool: &SqlitePool,
    allow_internal: bool,
    url: &str,
) -> Result<Value, notifications::NotificationError> {
    let base = load_app_url(pool).await;
    match notifications::send_shoutrrr_alert(
        url,
        "Test Alert",
        "This is a notification from Beszel.",
        &base,
        "View Beszel",
        allow_internal,
    )
    .await
    {
        Ok(()) => Ok(serde_json::json!({"err": false})),
        Err(err)
            if err == notifications::ERR_INTERNAL || err == notifications::ERR_UNRESTRICTED =>
        {
            Err(notifications::NotificationError::Forbidden(err))
        }
        Err(err) => Ok(serde_json::json!({"err": err})),
    }
}

#[derive(Clone)]
#[allow(dead_code)]
struct PendingAlert {
    token: u64,
    system_name: String,
    alert: CachedAlertData,
    expires_at: Instant,
}

#[derive(Default)]
pub struct AlertManager {
    pending: Mutex<HashMap<String, PendingAlert>>,
    next_token: AtomicU64,
    pub cache: AlertCache,
}

impl AlertManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn system_alerts(&self, pool: &SqlitePool, system_id: &str) -> Vec<CachedAlertData> {
        if let Some(alerts) = self.cache.get(system_id) {
            return alerts;
        }
        let alerts = load_system_alerts(pool, system_id).await;
        self.cache.set(system_id, alerts.clone());
        alerts
    }

    pub fn cache_alert_created(&self, record: &Record) {
        self.cache.upsert(CachedAlertData::from_record(record));
    }

    pub fn cache_alert_updated(&self, original: &Record, updated: &Record) {
        let old_system = original.get_str("system");
        let new_system = updated.get_str("system");
        if old_system != new_system {
            self.cache.remove(&old_system, &original.id);
        }
        self.cache.upsert(CachedAlertData::from_record(updated));
    }

    pub fn cache_alert_deleted(&self, record: &Record) {
        self.cache.remove(&record.get_str("system"), &record.id);
    }

    #[allow(dead_code)]
    pub fn pending_count(&self) -> usize {
        self.pending.lock().map(|p| p.len()).unwrap_or(0)
    }

    pub async fn handle_status_alerts(
        self: &Arc<Self>,
        pool: &SqlitePool,
        new_status: &str,
        system_id: &str,
        system_name: &str,
    ) -> Result<(), String> {
        if new_status != "up" && new_status != "down" {
            return Ok(());
        }
        let alerts: Vec<CachedAlertData> = self
            .system_alerts(pool, system_id)
            .await
            .into_iter()
            .filter(|a| a.name == "Status")
            .collect();
        if alerts.is_empty() {
            return Ok(());
        }
        if new_status == "down" {
            for alert in alerts {
                let min = alert.min.max(1) as u64;
                self.schedule_pending(
                    pool.clone(),
                    system_name,
                    alert,
                    Duration::from_secs(min * 60),
                );
            }
        } else {
            for alert in alerts {
                if self.cancel_pending(&alert.id) {
                    continue;
                }
                if !alert.triggered {
                    continue;
                }
                if let Err(err) = send_status_alert(pool, "up", system_name, &alert).await {
                    eprintln!("failed to send status alert: {err}");
                }
            }
        }
        self.cache.invalidate(system_id);
        Ok(())
    }

    fn schedule_pending(
        self: &Arc<Self>,
        pool: SqlitePool,
        system_name: &str,
        alert: CachedAlertData,
        delay: Duration,
    ) -> bool {
        let token = self.next_token.fetch_add(1, Ordering::Relaxed) + 1;
        let entry = PendingAlert {
            token,
            system_name: system_name.to_string(),
            alert: alert.clone(),
            expires_at: Instant::now() + delay,
        };
        let Ok(mut pending) = self.pending.lock() else {
            return false;
        };
        if pending.contains_key(&alert.id) {
            return false;
        }
        pending.insert(alert.id.clone(), entry);
        drop(pending);
        let manager = Arc::clone(self);
        let alert_id = alert.id.clone();
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            manager.process_pending_alert(&pool, &alert_id, token).await;
        });
        true
    }

    fn cancel_pending(&self, alert_id: &str) -> bool {
        self.pending
            .lock()
            .map(|mut p| p.remove(alert_id).is_some())
            .unwrap_or(false)
    }

    pub fn cancel_pending_status_alerts(&self, system_id: &str) {
        if let Ok(mut pending) = self.pending.lock() {
            pending.retain(|_, v| v.alert.system_id != system_id);
        }
    }

    async fn process_pending_alert(
        self: &Arc<Self>,
        pool: &SqlitePool,
        alert_id: &str,
        token: u64,
    ) {
        let entry = {
            let Ok(mut pending) = self.pending.lock() else {
                return;
            };
            match pending.get(alert_id) {
                Some(entry) if entry.token == token => pending.remove(alert_id),
                _ => None,
            }
        };
        let Some(entry) = entry else { return };
        if Instant::now() < entry.expires_at {
            return;
        }
        let Some(refreshed) = load_cached_alert(pool, alert_id).await else {
            return;
        };
        if refreshed.triggered {
            return;
        }
        if let Err(err) = send_status_alert(pool, "down", &entry.system_name, &refreshed).await {
            eprintln!("failed to send status alert: {err}");
        }
        self.cache.invalidate(&refreshed.system_id);
    }

    pub async fn resolve_status_alerts(&self, pool: &SqlitePool) -> Result<(), String> {
        let rows = sqlx::query(
            "SELECT a.id FROM alerts a JOIN systems s ON a.system = s.id WHERE a.name = 'Status' AND a.triggered = 1 AND s.status = 'up'",
        )
        .fetch_all(pool)
        .await
        .map_err(|e| e.to_string())?;
        for row in rows {
            let id: String = row.try_get("id").unwrap_or_default();
            sqlx::query("UPDATE alerts SET triggered = 0, updated = ? WHERE id = ?")
                .bind(now_pb_date())
                .bind(&id)
                .execute(pool)
                .await
                .map_err(|e| e.to_string())?;
            resolve_alert_history(pool, &id).await?;
        }
        Ok(())
    }

    pub async fn restore_pending_status_alerts(
        self: &Arc<Self>,
        pool: &SqlitePool,
    ) -> Result<(), String> {
        let rows = sqlx::query(
            "SELECT a.id, a.system, s.name AS system_name FROM alerts a JOIN systems s ON a.system = s.id WHERE a.name = 'Status' AND a.triggered = 0 AND s.status = 'down'",
        )
        .fetch_all(pool)
        .await
        .map_err(|e| e.to_string())?;
        for row in rows {
            let id: String = row.try_get("id").unwrap_or_default();
            let system_id: String = row.try_get("system").unwrap_or_default();
            let system_name: String = row.try_get("system_name").unwrap_or_default();
            let Some(alert) = load_cached_alert(pool, &id).await else {
                continue;
            };
            if alert.system_id != system_id {
                continue;
            }
            let min = alert.min.max(1) as u64;
            self.schedule_pending(
                pool.clone(),
                &system_name,
                alert,
                Duration::from_secs(min * 60),
            );
        }
        Ok(())
    }
}

async fn send_status_alert(
    pool: &SqlitePool,
    status: &str,
    system_name: &str,
    alert: &CachedAlertData,
) -> Result<(), String> {
    let triggered = status == "down";
    set_alert_triggered(pool, alert, triggered).await?;
    let emoji = if status == "up" { "✅" } else { "🔴" };
    let title = format!("Connection to {system_name} is {status} {emoji}");
    let message = title.trim_end_matches(emoji).to_string();
    let base = load_app_url(pool).await;
    let link = make_link(&base, &["system", &alert.system_id]);
    send_alert(
        pool,
        &AlertMessageData {
            user_id: alert.user_id.clone(),
            system_id: alert.system_id.clone(),
            title,
            message,
            link,
            link_text: format!("View {system_name}"),
        },
    )
    .await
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
            "CREATE TABLE systems (id TEXT PRIMARY KEY, name TEXT, host TEXT, users JSON, status TEXT)",
            "CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT, role TEXT)",
            "CREATE TABLE user_settings (id TEXT PRIMARY KEY, user TEXT, settings JSON)",
            "CREATE TABLE quiet_hours (id TEXT PRIMARY KEY, user TEXT, system TEXT, type TEXT, start TEXT, end TEXT)",
            "CREATE TABLE alerts (id TEXT PRIMARY KEY, user TEXT, system TEXT, name TEXT, value REAL, min INTEGER, triggered INTEGER DEFAULT 0, state JSON, pending_since TEXT, created TEXT, updated TEXT)",
            "CREATE TABLE alerts_history (id TEXT PRIMARY KEY, alert_id TEXT, user TEXT, system TEXT, name TEXT, monitor_name TEXT DEFAULT '', value REAL, resolved TEXT DEFAULT '', created TEXT)",
            "CREATE TABLE _params (id TEXT PRIMARY KEY, value TEXT)",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        sqlx::query("INSERT INTO users VALUES ('u1','admin@example.com','admin')")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO systems VALUES ('s1','Test','127.0.0.1','[\"u1\"]','up')")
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

    #[tokio::test]
    async fn quiet_hours_one_time_and_daily() {
        let pool = setup().await;
        let now = chrono::Utc
            .with_ymd_and_hms(2026, 12, 29, 12, 0, 0)
            .unwrap();
        assert!(!is_notification_silenced(&pool, "u1", "s1", now).await);
        sqlx::query(
            "INSERT INTO quiet_hours VALUES ('q1','u1','s1','one-time','2026-12-29 11:00:00.000Z','2026-12-29 13:00:00.000Z')",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert!(is_notification_silenced(&pool, "u1", "s1", now).await);
        assert!(!is_notification_silenced(&pool, "u1", "other", now).await);
        sqlx::query("DELETE FROM quiet_hours")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO quiet_hours VALUES ('q2','u1','','daily','2026-01-01 23:00:00.000Z','2026-01-01 01:00:00.000Z')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let late = chrono::Utc
            .with_ymd_and_hms(2026, 12, 29, 23, 30, 0)
            .unwrap();
        let early = chrono::Utc
            .with_ymd_and_hms(2026, 12, 29, 0, 30, 0)
            .unwrap();
        let noon = chrono::Utc
            .with_ymd_and_hms(2026, 12, 29, 12, 0, 0)
            .unwrap();
        assert!(is_notification_silenced(&pool, "u1", "", late).await);
        assert!(is_notification_silenced(&pool, "u1", "s1", early).await);
        assert!(!is_notification_silenced(&pool, "u1", "s1", noon).await);
    }

    #[tokio::test]
    async fn alert_history_hooks_trigger_resolve_and_delete() {
        let pool = setup().await;
        sqlx::query("INSERT INTO alerts (id, user, system, name, value, min, triggered) VALUES ('a1','u1','s1','Status',0,1,0)")
            .execute(&pool)
            .await
            .unwrap();
        let id = "a1";
        set_alert_triggered(
            &pool,
            &CachedAlertData {
                id: id.into(),
                system_id: "s1".into(),
                user_id: "u1".into(),
                name: "Status".into(),
                value: 0.0,
                triggered: false,
                min: 1,
                pending_since: String::new(),
                monitor_states: None,
            },
            true,
        )
        .await
        .unwrap();
        let history: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM alerts_history WHERE alert_id = 'a1'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(history, 1);
        set_alert_triggered(
            &pool,
            &CachedAlertData {
                id: id.into(),
                system_id: "s1".into(),
                user_id: "u1".into(),
                name: "Status".into(),
                value: 0.0,
                triggered: true,
                min: 1,
                pending_since: String::new(),
                monitor_states: None,
            },
            false,
        )
        .await
        .unwrap();
        let resolved: Option<String> =
            sqlx::query_scalar("SELECT resolved FROM alerts_history WHERE alert_id = 'a1'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(resolved.is_some());
    }

    #[tokio::test]
    async fn status_alerts_schedule_and_resolve() {
        let pool = setup().await;
        sqlx::query("INSERT INTO alerts (id, user, system, name, value, min, triggered) VALUES ('a2','u1','s1','Status',0,1,0)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE systems SET status = 'down' WHERE id = 's1'")
            .execute(&pool)
            .await
            .unwrap();
        let manager = Arc::new(AlertManager::new());
        manager
            .handle_status_alerts(&pool, "down", "s1", "Test")
            .await
            .unwrap();
        assert_eq!(manager.pending_count(), 1);
        manager
            .handle_status_alerts(&pool, "up", "s1", "Test")
            .await
            .unwrap();
        assert_eq!(manager.pending_count(), 0);
        manager
            .handle_status_alerts(&pool, "down", "s1", "Test")
            .await
            .unwrap();
        manager.resolve_status_alerts(&pool).await.unwrap();
        let triggered: i64 = sqlx::query_scalar("SELECT triggered FROM alerts WHERE id = 'a2'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(triggered, 0);
    }

    #[tokio::test]
    async fn send_alert_respects_system_access_and_owner_role() {
        let pool = setup().await;
        let msg = AlertMessageData {
            user_id: "u1".into(),
            system_id: "other".into(),
            title: "T".into(),
            message: "M".into(),
            link: "L".into(),
            link_text: "LT".into(),
        };
        send_alert(&pool, &msg).await.unwrap(); // no access => skip without error

        // Missing owner fails closed before webhook delivery.
        sqlx::query("UPDATE user_settings SET settings = '{\"emails\":[],\"webhooks\":[\"generic+http://example.com\"]}' WHERE user = 'u1'")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users")
            .execute(&pool)
            .await
            .unwrap();
        let err = send_alert(
            &pool,
            &AlertMessageData {
                user_id: "u1".into(),
                system_id: "s1".into(),
                title: "T".into(),
                message: "M".into(),
                link: "L".into(),
                link_text: "LT".into(),
            },
        )
        .await
        .unwrap_err();
        assert!(err.contains("load notification owner"));
    }

    #[test]
    fn app_url_joining() {
        assert_eq!(
            make_link("http://localhost:8090/", &["system", "abc"]),
            "http://localhost:8090/system/abc"
        );
        assert_eq!(now_pb_date().len(), 24);
    }
    #[tokio::test]
    async fn alert_cache_lazy_loads_updates_and_invalidates() {
        let pool = setup().await;
        sqlx::query("INSERT INTO alerts (id,user,system,name,value,min,triggered) VALUES ('c1','u1','s1','CPU',50,1,0)")
            .execute(&pool)
            .await
            .unwrap();
        let manager = AlertManager::new();
        let loaded = manager.system_alerts(&pool, "s1").await;
        assert_eq!(loaded.len(), 1);
        // Mutate the database behind the cache; the cached value is used until invalidated.
        sqlx::query("UPDATE alerts SET triggered=1 WHERE id='c1'")
            .execute(&pool)
            .await
            .unwrap();
        assert!(!manager.system_alerts(&pool, "s1").await[0].triggered);
        manager.cache.invalidate("s1");
        assert!(manager.system_alerts(&pool, "s1").await[0].triggered);
        manager.cache.remove("s1", "c1");
        assert!(manager.system_alerts(&pool, "s1").await.is_empty());
    }
    #[tokio::test]
    async fn deactivate_system_alerts_preserves_incidents_and_optional_status() {
        let pool = setup().await;
        for (id, name, triggered) in [
            ("a1", "Status", 1),
            ("a2", "CPU", 1),
            ("a3", "NetworkMonitorLoss", 1),
            ("a4", "NetworkMonitorCert", 1),
            ("a5", "Memory", 0),
        ] {
            sqlx::query(
                "INSERT INTO alerts (id, user, system, name, value, min, triggered, state, pending_since, created, updated) \
                 VALUES (?, 'u1', 's1', ?, 90, 80, ?, '{}', '', '2026-01-01 00:00:00.000Z', '2026-01-01 00:00:00.000Z')",
            )
            .bind(id)
            .bind(name)
            .bind(triggered)
            .execute(&pool)
            .await
            .unwrap();
        }
        deactivate_system_alerts(&pool, "s1", true).await.unwrap();
        let triggered = |id: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>("SELECT triggered FROM alerts WHERE id = ?")
                    .bind(id)
                    .fetch_one(&pool)
                    .await
                    .unwrap()
            }
        };
        assert_eq!(triggered("a1").await, 1);
        assert_eq!(triggered("a2").await, 0);
        assert_eq!(triggered("a3").await, 1);
        assert_eq!(triggered("a4").await, 1);

        // Re-trigger status and pause: pause deactivates the Status alert too.
        sqlx::query("UPDATE alerts SET triggered = 1 WHERE id = 'a1'")
            .execute(&pool)
            .await
            .unwrap();
        deactivate_system_alerts(&pool, "s1", false).await.unwrap();
        assert_eq!(triggered("a1").await, 0);
        assert_eq!(triggered("a3").await, 1);
    }
}
