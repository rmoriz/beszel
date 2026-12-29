//! Port of `internal/hub/config`: sync systems with `config.yml` on startup.

use std::collections::HashMap;
use std::path::Path;

use serde::Deserialize;
use serde_json::json;
use sqlx::{Row, SqlitePool};

use crate::util::{normalize_tags, now_pb_date, random_id};

#[derive(Debug, Deserialize, Default)]
struct ConfigFile {
    #[serde(default)]
    systems: Vec<SystemConfig>,
}

#[derive(Debug, Deserialize, Default)]
struct SystemConfig {
    #[serde(default)]
    name: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    token: String,
    #[serde(default)]
    users: Vec<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
}

fn normalize_config_tags(system_name: &str, tags: Option<Vec<String>>) -> Option<Vec<String>> {
    let tags = tags?;
    let mut normalized: Vec<String> = Vec::new();
    for tag in tags {
        let mut candidate = normalized.clone();
        candidate.push(tag.clone());
        match normalize_tags(candidate) {
            Ok(next) => normalized = next,
            Err((_, message)) => {
                eprintln!(
                    "Skipping tag {:?} of system {} in config.yml: {}",
                    tag, system_name, message
                );
            }
        }
    }
    Some(normalized)
}

fn config_key(name: &str, host: &str, port: &str) -> String {
    format!("{name}{host}{port}")
}

/// Syncs the `systems` collection with `<data_dir>/config.yml`.
/// Absent config file is a no-op like the Go implementation.
pub async fn sync_systems(pool: &SqlitePool, data_dir: &Path) -> Result<(), String> {
    let config_path = data_dir.join("config.yml");
    let Ok(config_data) = tokio::fs::read_to_string(&config_path).await else {
        return Ok(());
    };
    let mut config: ConfigFile = serde_yaml_ng::from_str(&config_data)
        .map_err(|e| format!("failed to parse config.yml: {e}"))?;

    if config.systems.is_empty() {
        println!("No systems defined in config.yml.");
        return Ok(());
    }

    // Users: map email -> id, remember first user for default assignment.
    let user_rows = sqlx::query("SELECT id, email FROM users")
        .fetch_all(pool)
        .await
        .map_err(|e| e.to_string())?;
    let mut user_email_to_id: HashMap<String, String> = HashMap::new();
    let mut first_user_id: Option<String> = None;
    for row in &user_rows {
        let id: String = row.try_get("id").unwrap_or_default();
        let email: String = row.try_get("email").unwrap_or_default();
        if first_user_id.is_none() {
            first_user_id = Some(id.clone());
        }
        user_email_to_id.insert(email, id);
    }
    let has_users = !user_rows.is_empty();

    for system in &mut config.systems {
        if system.port == 0 {
            system.port = 45876;
        }
        if has_users && system.users.is_empty() {
            if let Some(first) = &first_user_id {
                system.users = vec![first.clone()];
            }
        } else {
            let mut ids = Vec::new();
            for email in &system.users {
                if let Some(id) = user_email_to_id.get(email) {
                    ids.push(id.clone());
                } else {
                    eprintln!("User {email} not found");
                }
            }
            system.users = ids;
        }
        system.tags = normalize_config_tags(&system.name, system.tags.take());
    }

    // Existing systems keyed by name+host+port.
    let existing_rows = sqlx::query("SELECT id, name, host, port FROM systems")
        .fetch_all(pool)
        .await
        .map_err(|e| e.to_string())?;
    let mut existing: HashMap<String, String> = HashMap::new();
    for row in existing_rows {
        let id: String = row.try_get("id").unwrap_or_default();
        let name: String = row.try_get("name").unwrap_or_default();
        let host: String = row.try_get("host").unwrap_or_default();
        let port: String = row.try_get("port").unwrap_or_default();
        existing.insert(config_key(&name, &host, &port), id);
    }

    let now = now_pb_date();
    let info = json!({"u":0,"cpu":0,"mp":0,"dp":0,"v":"","bb":0,"la":[0,0,0],"bs":0,"br":0});

    for sys_config in &config.systems {
        let key = config_key(
            &sys_config.name,
            &sys_config.host,
            &sys_config.port.to_string(),
        );
        if let Some(existing_id) = existing.remove(&key) {
            let tags_json = if let Some(tags) = &sys_config.tags {
                serde_json::to_string(tags).unwrap_or_else(|_| "[]".into())
            } else {
                // Keep existing tags when config omits the key.
                sqlx::query_scalar::<_, Option<String>>("SELECT tags FROM systems WHERE id = ?")
                    .bind(&existing_id)
                    .fetch_one(pool)
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| "[]".into())
            };
            let users_json =
                serde_json::to_string(&sys_config.users).unwrap_or_else(|_| "[]".into());
            sqlx::query(
                "UPDATE systems SET name = ?, users = ?, port = ?, tags = ?, updated = ? WHERE id = ?",
            )
            .bind(&sys_config.name)
            .bind(&users_json)
            .bind(sys_config.port.to_string())
            .bind(&tags_json)
            .bind(&now)
            .bind(&existing_id)
            .execute(pool)
            .await
            .map_err(|e| e.to_string())?;

            if !sys_config.token.is_empty() {
                update_fingerprint_token(pool, &existing_id, &sys_config.token, &now).await?;
            }
        } else {
            let system_id = random_id(15);
            let users_json =
                serde_json::to_string(&sys_config.users).unwrap_or_else(|_| "[]".into());
            let tags_json = match &sys_config.tags {
                Some(tags) => serde_json::to_string(tags).unwrap_or_else(|_| "[]".into()),
                None => "null".into(),
            };
            sqlx::query(
                "INSERT INTO systems (id, name, host, port, users, tags, info, status, created, updated) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)",
            )
            .bind(&system_id)
            .bind(&sys_config.name)
            .bind(&sys_config.host)
            .bind(sys_config.port.to_string())
            .bind(&users_json)
            .bind(&tags_json)
            .bind(info.to_string())
            .bind(&now)
            .bind(&now)
            .execute(pool)
            .await
            .map_err(|e| format!("failed to create new system: {e}"))?;

            let token = if sys_config.token.is_empty() {
                uuid::Uuid::new_v4().to_string()
            } else {
                sys_config.token.clone()
            };
            create_fingerprint_record(pool, &system_id, &token, &now).await?;
        }
    }

    // Delete systems not present in config (and their fingerprint rows).
    for id in existing.values() {
        sqlx::query("DELETE FROM fingerprints WHERE system = ?")
            .bind(id)
            .execute(pool)
            .await
            .map_err(|e| e.to_string())?;
        sqlx::query("DELETE FROM systems WHERE id = ?")
            .bind(id)
            .execute(pool)
            .await
            .map_err(|e| e.to_string())?;
    }

    println!("Systems synced with config.yml");
    Ok(())
}

async fn update_fingerprint_token(
    pool: &SqlitePool,
    system_id: &str,
    token: &str,
    now: &str,
) -> Result<(), String> {
    let existing =
        sqlx::query_scalar::<_, String>("SELECT id FROM fingerprints WHERE system = ? LIMIT 1")
            .bind(system_id)
            .fetch_optional(pool)
            .await
            .map_err(|e| e.to_string())?;
    match existing {
        Some(id) => {
            sqlx::query("UPDATE fingerprints SET token = ?, updated = ? WHERE id = ?")
                .bind(token)
                .bind(now)
                .bind(id)
                .execute(pool)
                .await
                .map_err(|e| e.to_string())?;
        }
        None => create_fingerprint_record(pool, system_id, token, now).await?,
    }
    Ok(())
}

async fn create_fingerprint_record(
    pool: &SqlitePool,
    system_id: &str,
    token: &str,
    now: &str,
) -> Result<(), String> {
    sqlx::query(
        "INSERT INTO fingerprints (id, system, token, fingerprint, updated) VALUES (?, ?, ?, '', ?)",
    )
    .bind(random_id(15))
    .bind(system_id)
    .bind(token)
    .bind(now)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::SqlitePoolOptions;

    async fn test_pool(dir: &Path) -> SqlitePool {
        let db_path = dir.join("data.db");
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect(&format!("sqlite://{}?mode=rwc", db_path.display()))
            .await
            .unwrap();
        sqlx::query("CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE systems (id TEXT PRIMARY KEY, name TEXT, host TEXT, port TEXT, users JSON, tags JSON, info JSON, status TEXT, created TEXT, updated TEXT)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("CREATE TABLE fingerprints (id TEXT PRIMARY KEY, system TEXT, token TEXT, fingerprint TEXT, updated TEXT)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO users VALUES ('u1','admin@example.com')")
            .execute(&pool)
            .await
            .unwrap();
        pool
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "beszel-config-sync-{tag}-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn absent_config_is_noop() {
        let dir = temp_dir("absent");
        let pool = test_pool(&dir).await;
        sync_systems(&pool, &dir).await.unwrap();
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM systems")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn creates_updates_and_deletes_systems() {
        let dir = temp_dir("sync");
        let pool = test_pool(&dir).await;
        std::fs::write(
            dir.join("config.yml"),
            r#"
systems:
  - name: Test Server
    host: 127.0.0.1
    port: 45876
    token: test-token-123
    users: [admin@example.com]
    tags: [prod, " bad,tag ", web, web]
  - name: Second
    host: 10.0.0.2
"#,
        )
        .unwrap();
        sync_systems(&pool, &dir).await.unwrap();
        let rows =
            sqlx::query("SELECT id, name, host, port, users, tags FROM systems ORDER BY name")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(rows.len(), 2);
        let first = &rows[1];
        assert_eq!(first.try_get::<String, _>("name").unwrap(), "Test Server");
        assert_eq!(first.try_get::<String, _>("port").unwrap(), "45876");
        assert_eq!(
            first.try_get::<String, _>("tags").unwrap(),
            r#"["prod","web"]"#
        );
        let second = &rows[0];
        assert_eq!(second.try_get::<String, _>("port").unwrap(), "45876");
        assert_eq!(second.try_get::<String, _>("users").unwrap(), r#"["u1"]"#);
        let fp_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM fingerprints")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(fp_count, 2);

        // Update existing, remove "Second".
        std::fs::write(
            dir.join("config.yml"),
            r#"
systems:
  - name: Test Server
    host: 127.0.0.1
    port: 45876
    users: [admin@example.com]
"#,
        )
        .unwrap();
        sync_systems(&pool, &dir).await.unwrap();
        let rows = sqlx::query("SELECT name, tags FROM systems")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].try_get::<String, _>("name").unwrap(), "Test Server");
        assert_eq!(
            rows[0].try_get::<String, _>("tags").unwrap(),
            r#"["prod","web"]"#
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn parses_invalid_yaml_error() {
        let dir = temp_dir("bad");
        let pool = test_pool(&dir).await;
        std::fs::write(dir.join("config.yml"), "systems: [").unwrap();
        let err = sync_systems(&pool, &dir).await.unwrap_err();
        assert!(err.starts_with("failed to parse config.yml:"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
