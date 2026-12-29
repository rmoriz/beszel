//! Upgrade an existing PocketBase-schema database to the current Beszel schema
//! by comparing it against the embedded fresh-install template.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde_json::Value;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row, SqlitePool};

const TEMPLATE_DB: &[u8] = include_bytes!("../assets/initial_data.db");

struct TableInfo {
    name: String,
    sql: String,
}

struct ColumnInfo {
    name: String,
    col_type: String,
    notnull: i64,
    default: Option<String>,
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

async fn table_columns(pool: &SqlitePool, table: &str) -> Result<Vec<ColumnInfo>, sqlx::Error> {
    let sql = format!("PRAGMA table_info({})", quote_ident(table));
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .fetch_all(pool)
        .await?;
    Ok(rows
        .into_iter()
        .map(|row| ColumnInfo {
            name: row.try_get(1).unwrap_or_default(),
            col_type: row.try_get(2).unwrap_or_default(),
            notnull: row.try_get(3).unwrap_or(0),
            default: row.try_get(4).ok().flatten(),
        })
        .collect())
}

async fn existing_tables(pool: &SqlitePool) -> Result<HashSet<String>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|r| r.try_get::<String, _>(0).ok())
        .collect())
}

async fn table_sqls(pool: &SqlitePool, kind: &str) -> Result<Vec<TableInfo>, sqlx::Error> {
    let sql = "SELECT name, sql FROM sqlite_master WHERE type = ? AND sql IS NOT NULL AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_collections_%'".to_string();
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(kind)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .into_iter()
        .filter_map(|r| {
            let name: String = r.try_get(0).ok()?;
            let sql: String = r.try_get(1).ok()?;
            Some(TableInfo { name, sql })
        })
        .collect())
}

fn column_default_sql(col: &ColumnInfo) -> String {
    match &col.default {
        Some(default) => format!(" DEFAULT {default}"),
        None if col.notnull != 0 => " DEFAULT ''".to_string(),
        None => String::new(),
    }
}

fn merge_json_defaults(target: &mut Value, defaults: &Value) {
    if let (Value::Object(t), Value::Object(d)) = (target, defaults) {
        for (k, v) in d {
            if let Some(existing) = t.get_mut(k) {
                merge_json_defaults(existing, v);
            } else {
                t.insert(k.clone(), v.clone());
            }
        }
    }
}

fn row_value_string(row: &sqlx::sqlite::SqliteRow, idx: usize, col_type: &str) -> Value {
    let ty = col_type.to_ascii_uppercase();
    if ty.contains("INT") || ty.contains("BOOL") || ty.contains("REAL") || ty.contains("NUM") {
        if let Ok(Some(v)) = row.try_get::<Option<i64>, _>(idx) {
            return Value::Number(v.into());
        }
        if let Ok(Some(v)) = row.try_get::<Option<f64>, _>(idx) {
            return serde_json::json!(v);
        }
    }
    match row.try_get::<Option<String>, _>(idx) {
        Ok(Some(s)) => Value::String(s),
        Ok(None) => Value::Null,
        Err(_) => match row.try_get::<Option<i64>, _>(idx) {
            Ok(Some(v)) => Value::Number(v.into()),
            _ => match row.try_get::<Option<f64>, _>(idx) {
                Ok(Some(v)) => serde_json::json!(v),
                _ => Value::String(String::new()),
            },
        },
    }
}

/// Synchronize an existing database's tables, collection field definitions,
/// settings defaults and migration rows with the current template.
pub async fn upgrade_schema(pool: &SqlitePool, data_dir: &Path) -> Result<(), String> {
    let template_path = data_dir.join(format!(".beszel_schema_template_{}.db", std::process::id()));
    std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    std::fs::write(&template_path, TEMPLATE_DB).map_err(|e| e.to_string())?;
    let options = SqliteConnectOptions::new()
        .filename(&template_path)
        .create_if_missing(false)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal);
    let template = match SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
    {
        Ok(pool) => pool,
        Err(err) => {
            let _ = std::fs::remove_file(&template_path);
            return Err(err.to_string());
        }
    };
    let result = upgrade_with_template(pool, &template).await;
    template.close().await;
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", template_path.display()));
    }
    result
}

async fn upgrade_with_template(pool: &SqlitePool, template: &SqlitePool) -> Result<(), String> {
    let existing = existing_tables(pool).await.map_err(|e| e.to_string())?;
    let template_tables = table_sqls(template, "table")
        .await
        .map_err(|e| e.to_string())?;

    // 1. Create missing tables and add missing columns.
    for table in &template_tables {
        if !existing.contains(&table.name) {
            sqlx::query(sqlx::AssertSqlSafe(table.sql.clone()))
                .execute(pool)
                .await
                .map_err(|e| format!("create table {}: {e}", table.name))?;
            continue;
        }
        let target_cols = table_columns(template, &table.name)
            .await
            .map_err(|e| e.to_string())?;
        let current_cols = table_columns(pool, &table.name)
            .await
            .map_err(|e| e.to_string())?;
        let current_names: HashSet<String> = current_cols.into_iter().map(|c| c.name).collect();
        for col in target_cols {
            if current_names.contains(&col.name) {
                continue;
            }
            if col.name == "id" && col.notnull != 0 {
                continue;
            }
            let sql = format!(
                "ALTER TABLE {} ADD COLUMN {} {}{}{}",
                quote_ident(&table.name),
                quote_ident(&col.name),
                col.col_type,
                if col.notnull != 0 { " NOT NULL" } else { "" },
                column_default_sql(&col)
            );
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .execute(pool)
                .await
                .map_err(|e| format!("add column {}.{}: {e}", table.name, col.name))?;
        }
    }

    // 2. Create missing indexes.
    for index in table_sqls(template, "index")
        .await
        .map_err(|e| e.to_string())?
    {
        let sql = index
            .sql
            .replacen("CREATE INDEX", "CREATE INDEX IF NOT EXISTS", 1)
            .replacen(
                "CREATE UNIQUE INDEX",
                "CREATE UNIQUE INDEX IF NOT EXISTS",
                1,
            );
        let _ = sqlx::query(sqlx::AssertSqlSafe(sql)).execute(pool).await;
    }

    // 3. Sync collection definitions (merge new fields, insert missing collections).
    sync_collections(pool, template).await?;

    // 4. Merge new settings defaults.
    sync_settings(pool, template).await?;

    // 5. Record template migrations as applied.
    let rows = sqlx::query("SELECT file, applied FROM _migrations")
        .fetch_all(template)
        .await
        .map_err(|e| e.to_string())?;
    for row in rows {
        let file: String = row.try_get(0).unwrap_or_default();
        let applied: i64 = row.try_get(1).unwrap_or(0);
        let _ = sqlx::query("INSERT OR IGNORE INTO _migrations (file, applied) VALUES (?, ?)")
            .bind(file)
            .bind(applied)
            .execute(pool)
            .await;
    }
    Ok(())
}

async fn sync_collections(pool: &SqlitePool, template: &SqlitePool) -> Result<(), String> {
    let cols = table_columns(template, "_collections")
        .await
        .map_err(|e| e.to_string())?;
    let col_names: Vec<String> = cols.iter().map(|c| c.name.clone()).collect();
    let rows = sqlx::query("SELECT * FROM _collections")
        .fetch_all(template)
        .await
        .map_err(|e| e.to_string())?;
    let template_field_rows = sqlx::query("SELECT id, name, fields FROM _collections")
        .fetch_all(template)
        .await
        .map_err(|e| e.to_string())?;
    let mut template_fields: HashMap<String, Vec<Value>> = HashMap::new();
    for row in &template_field_rows {
        let id: String = row.try_get(0).unwrap_or_default();
        let fields_raw: String = row.try_get(2).unwrap_or_default();
        let fields: Vec<Value> = serde_json::from_str(&fields_raw).unwrap_or_default();
        template_fields.insert(id, fields);
    }

    let existing = sqlx::query("SELECT id, name, fields FROM _collections")
        .fetch_all(pool)
        .await
        .map_err(|e| e.to_string())?;
    let mut existing_ids = HashSet::new();
    let mut existing_by_name = HashMap::new();
    for row in &existing {
        let id: String = row.try_get(0).unwrap_or_default();
        let name: String = row.try_get(1).unwrap_or_default();
        let fields_raw: String = row.try_get(2).unwrap_or_default();
        existing_ids.insert(id.clone());
        existing_by_name.insert(name.clone(), (id, fields_raw));
    }

    for row in rows {
        let id: String = row
            .try_get(col_names.iter().position(|c| c == "id").unwrap_or(0))
            .unwrap_or_default();
        let name_idx = col_names.iter().position(|c| c == "name").unwrap_or(1);
        let name: String = row.try_get(name_idx).unwrap_or_default();
        if existing_ids.contains(&id) || existing_by_name.contains_key(&name) {
            let (existing_id, fields_raw) = if let Some(found) = existing_by_name.get(&name) {
                found.clone()
            } else {
                let id_pos = col_names.iter().position(|c| c == "id").unwrap_or(0);
                let fields_pos = col_names.iter().position(|c| c == "fields").unwrap_or(2);
                let stored_id: String = row.try_get(id_pos).unwrap_or_default();
                let stored_fields: String = row.try_get(fields_pos).unwrap_or_default();
                (stored_id, stored_fields)
            };
            let mut fields: Vec<Value> =
                serde_json::from_str(&fields_raw).unwrap_or_else(|_| Vec::new());
            let target_fields = template_fields.get(&id).cloned().unwrap_or_default();
            let mut changed = false;
            let existing_names: HashSet<String> = fields
                .iter()
                .filter_map(|f| {
                    f.get("name")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                })
                .collect();
            for field in target_fields {
                if let Some(field_name) = field.get("name").and_then(Value::as_str)
                    && !existing_names.contains(field_name)
                {
                    fields.push(field);
                    changed = true;
                }
            }
            if changed {
                let fields_json = serde_json::to_string(&fields).unwrap_or_else(|_| "[]".into());
                let _ = sqlx::query("UPDATE _collections SET fields = ? WHERE id = ?")
                    .bind(fields_json)
                    .bind(existing_id)
                    .execute(pool)
                    .await;
            }
            continue;
        }
        // Insert missing collection row.
        let placeholders = vec!["?"; col_names.len()].join(", ");
        let sql = format!(
            "INSERT OR IGNORE INTO _collections ({}) VALUES ({placeholders})",
            col_names
                .iter()
                .map(|c| quote_ident(c))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql));
        for (idx, col) in cols.iter().enumerate() {
            let value = row_value_string(&row, idx, &col.col_type);
            q = match value {
                Value::Number(n) if n.is_i64() => q.bind(n.as_i64().unwrap_or(0)),
                Value::Number(n) => q.bind(n.as_f64().unwrap_or(0.0)),
                Value::String(s) => q.bind(s),
                Value::Null => q.bind(Option::<String>::None),
                other => q.bind(other.to_string()),
            };
        }
        q.execute(pool).await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

async fn sync_settings(pool: &SqlitePool, template: &SqlitePool) -> Result<(), String> {
    let template_row = sqlx::query("SELECT CAST(value AS TEXT) FROM _params WHERE id = 'settings'")
        .fetch_optional(template)
        .await
        .map_err(|e| e.to_string())?;
    let Some(template_row) = template_row else {
        return Ok(());
    };
    let template_raw: String = template_row.try_get(0).unwrap_or_default();
    let Ok(template_value) = serde_json::from_str::<Value>(&template_raw) else {
        return Ok(());
    };
    let existing_row = sqlx::query("SELECT CAST(value AS TEXT) FROM _params WHERE id = 'settings'")
        .fetch_optional(pool)
        .await
        .map_err(|e| e.to_string())?;
    if let Some(existing_row) = existing_row {
        let existing_raw: String = existing_row.try_get(0).unwrap_or_default();
        let mut existing_value: Value =
            serde_json::from_str(&existing_raw).unwrap_or_else(|_| serde_json::json!({}));
        let before = existing_value.clone();
        merge_json_defaults(&mut existing_value, &template_value);
        if existing_value != before {
            let _ = sqlx::query("UPDATE _params SET value = ? WHERE id = 'settings'")
                .bind(existing_value.to_string())
                .execute(pool)
                .await;
        }
    } else {
        let _ = sqlx::query("INSERT OR REPLACE INTO _params (id, value) VALUES ('settings', ?)")
            .bind(template_value.to_string())
            .execute(pool)
            .await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn upgrade_adds_missing_tables_columns_and_settings_keys() {
        let dir = std::env::temp_dir().join(format!("beszel-migrate-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("data.db");
        std::fs::write(&db_path, TEMPLATE_DB).unwrap();
        let options = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(false)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap();
        // Simulate an older database missing a column, settings key and table.
        sqlx::query("DROP TABLE zfs_pools")
            .execute(&pool)
            .await
            .unwrap();
        let settings_raw: String =
            sqlx::query_scalar("SELECT CAST(value AS TEXT) FROM _params WHERE id = 'settings'")
                .fetch_one(&pool)
                .await
                .unwrap();
        let mut settings: Value = serde_json::from_str(&settings_raw).unwrap();
        if let Some(obj) = settings.as_object_mut() {
            obj.remove("batch");
        }
        sqlx::query("UPDATE _params SET value = ? WHERE id = 'settings'")
            .bind(settings.to_string())
            .execute(&pool)
            .await
            .unwrap();
        upgrade_schema(&pool, &dir).await.unwrap();
        let restored: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='zfs_pools'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(restored, 1);
        let settings_raw: String =
            sqlx::query_scalar("SELECT CAST(value AS TEXT) FROM _params WHERE id = 'settings'")
                .fetch_one(&pool)
                .await
                .unwrap();
        let settings: Value = serde_json::from_str(&settings_raw).unwrap();
        assert!(settings.get("batch").is_some());
        pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
