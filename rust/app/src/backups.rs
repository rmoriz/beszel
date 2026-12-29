//! PocketBase-compatible `/api/backups` endpoints.
//!
//! Backups are zip archives stored under `<data_dir>/backups/` containing the
//! SQLite database files (`data.db`, `auxiliary.db`). Creation checkpoints the
//! WAL and zips consistent copies; restoring attaches the extracted database
//! and copies every table inside a transaction.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::body::Body;
use axum::http::{HeaderMap, Response, header};
use futures::stream;
use serde_json::{Value, json};
use sqlx::SqlitePool;

use crate::auth::{AuthUser, create_action_token, verify_action_token};
use crate::http::{ApiError, empty_response, json_ok, parse_query, raw_response};
use crate::state::AppState;
use crate::util::now_pb_date;

fn require_superuser(auth: &Option<AuthUser>) -> Result<(), ApiError> {
    match auth {
        None => Err(ApiError::unauthorized()),
        Some(user) if !user.is_superuser() => Err(ApiError::forbidden_default()),
        Some(_) => Ok(()),
    }
}

static BACKUP_ACTIVE: AtomicBool = AtomicBool::new(false);

struct ActiveGuard;

impl ActiveGuard {
    fn acquire() -> Result<Self, ApiError> {
        if BACKUP_ACTIVE
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(ApiError::bad_request(
                "Try again later - another backup/restore process has already been started.",
            ));
        }
        Ok(ActiveGuard)
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        BACKUP_ACTIVE.store(false, Ordering::SeqCst);
    }
}

pub fn backups_dir(state: &AppState) -> PathBuf {
    state.data_dir.join("backups")
}

fn valid_backup_key(key: &str) -> bool {
    if key.is_empty() || key.len() > 150 || !key.ends_with(".zip") {
        return false;
    }
    let stem = &key[..key.len() - 4];
    !stem.is_empty()
        && stem
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn backup_path(state: &AppState, key: &str) -> Result<PathBuf, ApiError> {
    if !valid_backup_key(key) {
        return Err(ApiError::bad_request("Invalid backup file name."));
    }
    Ok(backups_dir(state).join(key))
}

fn backup_name_validation_error(code: &str, message: &str) -> ApiError {
    ApiError::with_validation(
        "An error occurred while validating the submitted data.",
        json!({"name": {"code": code, "message": message}}),
    )
}

fn zip_sources(data_dir: &std::path::Path) -> Vec<(String, PathBuf)> {
    let mut files = vec![("data.db".to_string(), data_dir.join("data.db"))];
    let aux = data_dir.join("auxiliary.db");
    if aux.exists() {
        files.push(("auxiliary.db".to_string(), aux));
    }
    files
}

async fn create_backup(state: &AppState, name: &str) -> Result<(), ApiError> {
    let _active = ActiveGuard::acquire()?;
    let path = backup_path(state, name).map_err(|_| {
        backup_name_validation_error("validation_match_invalid", "Must be in a valid format.")
    })?;
    if path.exists() {
        return Err(backup_name_validation_error(
            "validation_backup_name_exists",
            "The backup file name is invalid or already exists.",
        ));
    }
    let dir = backups_dir(state);
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|_| ApiError::internal("Failed to create backup."))?;
    // Flush WAL into the main database file before copying it.
    let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .execute(&state.db)
        .await;
    let tmp_path = dir.join(format!("{name}.tmp"));
    let files = zip_sources(&state.data_dir);
    let result = tokio::task::spawn_blocking({
        let tmp_path = tmp_path.clone();
        let files = files.clone();
        move || -> Result<(), String> {
            let file = std::fs::File::create(&tmp_path).map_err(|e| e.to_string())?;
            let mut writer = zip::ZipWriter::new(file);
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for (archive_name, source) in &files {
                let mut input = std::fs::File::open(source).map_err(|e| e.to_string())?;
                writer
                    .start_file(archive_name.clone(), options)
                    .map_err(|e| e.to_string())?;
                std::io::copy(&mut input, &mut writer).map_err(|e| e.to_string())?;
            }
            writer.finish().map_err(|e| e.to_string())?;
            Ok(())
        }
    })
    .await
    .map_err(|_| ApiError::internal("Failed to create backup."))?;
    if let Err(err) = result {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(ApiError::bad_request(&format!(
            "Failed to create backup: {err}"
        )));
    }
    if tokio::fs::rename(&tmp_path, &path).await.is_err() {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(ApiError::internal("Failed to create backup."));
    }
    Ok(())
}

async fn list_backups(state: &AppState) -> Vec<Value> {
    let dir = backups_dir(state);
    let Ok(mut entries) = tokio::fs::read_dir(&dir).await else {
        return Vec::new();
    };
    let mut backups = Vec::new();
    while let Ok(Some(entry)) = entries.next_entry().await {
        let path = entry.path();
        let Some(key) = entry.file_name().to_str().map(ToString::to_string) else {
            continue;
        };
        if !valid_backup_key(&key) {
            continue;
        }
        let Ok(meta) = tokio::fs::metadata(&path).await else {
            continue;
        };
        let modified = meta
            .modified()
            .ok()
            .map(|time| {
                let datetime: chrono::DateTime<chrono::Utc> = time.into();
                datetime.format("%Y-%m-%d %H:%M:%S%.3fZ").to_string()
            })
            .unwrap_or_else(now_pb_date);
        backups.push((
            key.clone(),
            json!({
                "key": key,
                "size": meta.len(),
                "modified": modified,
            }),
        ));
    }
    backups.sort_by(|a, b| a.0.cmp(&b.0));
    backups.into_iter().map(|(_, v)| v).collect()
}

async fn restore_backup_file(state: &AppState, archive_path: &Path) -> Result<(), String> {
    let _active = ActiveGuard::acquire().map_err(|e| format!("{:?}", e))?;
    let extract_dir = tokio::task::spawn_blocking({
        let archive_path = archive_path.to_path_buf();
        move || -> Result<PathBuf, String> {
            let file = std::fs::File::open(&archive_path).map_err(|e| e.to_string())?;
            let mut archive = zip::ZipArchive::new(file).map_err(|e| e.to_string())?;
            let dir = std::env::temp_dir().join(format!(
                "beszel-restore-{}-{}",
                std::process::id(),
                chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
            ));
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            let mut found = None;
            for index in 0..archive.len() {
                let mut entry = archive.by_index(index).map_err(|e| e.to_string())?;
                let name = entry.name().map_err(|e| e.to_string())?.to_string();
                let base = std::path::Path::new(&name)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("");
                if base != "data.db" && base != "auxiliary.db" {
                    continue;
                }
                let target = dir.join(base);
                let mut out = std::fs::File::create(&target).map_err(|e| e.to_string())?;
                let mut buf = Vec::new();
                entry.read_to_end(&mut buf).map_err(|e| e.to_string())?;
                out.write_all(&buf).map_err(|e| e.to_string())?;
                if base == "data.db" {
                    found = Some(target);
                }
            }
            found.ok_or_else(|| "backup archive does not contain data.db".to_string())
        }
    })
    .await
    .map_err(|_| "restore worker failed".to_string())??;
    let extract_parent = extract_dir
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| extract_dir.clone());
    let result = restore_attached(&state.db, &extract_dir).await;
    let _ = tokio::fs::remove_dir_all(&extract_parent).await;
    result
}

async fn restore_attached(pool: &SqlitePool, db_path: &Path) -> Result<(), String> {
    let db_string = db_path.to_string_lossy().to_string();
    let mut conn = pool.acquire().await.map_err(|e| e.to_string())?;
    sqlx::query("PRAGMA foreign_keys = OFF")
        .execute(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;
    sqlx::query("ATTACH DATABASE ? AS restored")
        .bind(&db_string)
        .execute(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;
    let restore = async {
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM restored.sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
        )
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(|e| e.to_string())?;
        for table in &tables {
            let quoted = crate::db::quote_ident(table);
            let main_exists: Option<String> = sqlx::query_scalar(
                "SELECT name FROM main.sqlite_master WHERE type = 'table' AND name = ? LIMIT 1",
            )
            .bind(table)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| e.to_string())?;
            if main_exists.is_none() {
                continue;
            }
            let restored_cols: Vec<String> = sqlx::query_scalar(
                sqlx::AssertSqlSafe(format!("SELECT name FROM pragma_table_info('{table}', 'restored')")),
            )
            .fetch_all(&mut *conn)
            .await
            .unwrap_or_default();
            let main_cols: Vec<String> = sqlx::query_scalar(
                sqlx::AssertSqlSafe(format!("SELECT name FROM pragma_table_info('{table}', 'main')")),
            )
            .fetch_all(&mut *conn)
            .await
            .unwrap_or_default();
            let common: Vec<String> = restored_cols
                .into_iter()
                .filter(|col| main_cols.contains(col))
                .collect();
            if common.is_empty() {
                continue;
            }
            sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM main.{quoted}")))
                .execute(&mut *conn)
                .await
                .map_err(|e| e.to_string())?;
            let cols_sql = common
                .iter()
                .map(|c| crate::db::quote_ident(c))
                .collect::<Vec<_>>()
                .join(", ");
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "INSERT INTO main.{quoted} ({cols_sql}) SELECT {cols_sql} FROM restored.{quoted}"
            )))
            .execute(&mut *conn)
            .await
            .map_err(|e| e.to_string())?;
        }
        sqlx::query("COMMIT")
            .execute(&mut *conn)
            .await
            .map_err(|e| e.to_string())?;
        Ok::<(), String>(())
    }
    .await;
    if restore.is_err() {
        let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
    }
    let _ = sqlx::query("DETACH DATABASE restored")
        .execute(&mut *conn)
        .await;
    let _ = sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&mut *conn)
        .await;
    restore
}

async fn parse_upload(headers: &HeaderMap, body: &[u8]) -> Result<(String, Vec<u8>), ApiError> {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let boundary = multer::parse_boundary(content_type).map_err(|_| {
        ApiError::bad_request("An error occurred while validating the submitted data.")
    })?;
    let bytes = axum::body::Bytes::copy_from_slice(body);
    let stream = stream::once(async move { Ok::<_, std::io::Error>(bytes) });
    let mut multipart = multer::Multipart::new(stream, boundary);
    while let Some(field) = multipart.next_field().await.map_err(|_| {
        ApiError::bad_request("An error occurred while validating the submitted data.")
    })? {
        if field.name() != Some("file") {
            continue;
        }
        let name = field
            .file_name()
            .map(|n| {
                std::path::Path::new(n)
                    .file_name()
                    .and_then(|v| v.to_str())
                    .unwrap_or("")
                    .to_string()
            })
            .unwrap_or_default();
        let data = field
            .bytes()
            .await
            .map_err(|_| ApiError::bad_request("Failed to upload backup."))?;
        return Ok((name, data.to_vec()));
    }
    Err(ApiError::bad_request(
        "An error occurred while validating the submitted data.",
    ))
}

pub async fn handle(
    state: &Arc<AppState>,
    method: &str,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    auth: &Option<AuthUser>,
    body: &[u8],
) -> Result<Response<Body>, ApiError> {
    let rest = path.strip_prefix("/api/backups").unwrap_or("");
    if rest.is_empty() || rest == "/" {
        require_superuser(auth)?;
        return match method {
            "GET" => Ok(json_ok(Value::Array(list_backups(state).await))),
            "POST" => {
                let value: Value = if body.is_empty() {
                    json!({})
                } else {
                    serde_json::from_slice(body).unwrap_or(json!({}))
                };
                let name = value.get("name").and_then(Value::as_str).unwrap_or("");
                if name.is_empty() {
                    return Err(backup_name_validation_error(
                        "validation_required",
                        "Cannot be blank",
                    ));
                }
                create_backup(state, name).await?;
                Ok(empty_response(204))
            }
            _ => Err(ApiError::not_found()),
        };
    }
    if rest == "/upload" {
        if method != "POST" {
            return Err(ApiError::not_found());
        }
        require_superuser(auth)?;
        let (name, data) = parse_upload(headers, body).await?;
        if !valid_backup_key(&name) || !data.starts_with(b"PK") {
            return Err(ApiError::bad_request(
                "An error occurred while validating the submitted data.",
            ));
        }
        let path = backup_path(state, &name)?;
        if path.exists() {
            return Err(ApiError::bad_request(
                "Backup file with the specified name already exists.",
            ));
        }
        tokio::fs::create_dir_all(backups_dir(state))
            .await
            .map_err(|_| ApiError::internal("Failed to upload backup."))?;
        tokio::fs::write(&path, &data)
            .await
            .map_err(|_| ApiError::internal("Failed to upload backup."))?;
        return Ok(empty_response(204));
    }
    let trimmed = rest.trim_start_matches('/');
    let (key, restore_suffix) = match trimmed.strip_suffix("/restore") {
        Some(key) => (key, true),
        None => (trimmed, false),
    };
    let key = crate::http::percent_decode(key);
    if restore_suffix {
        if method != "POST" {
            return Err(ApiError::not_found());
        }
        require_superuser(auth)?;
        let path = backup_path(state, &key)?;
        if !path.exists() {
            return Err(ApiError::bad_request("Missing or invalid backup file."));
        }
        restore_backup_file(state, &path)
            .await
            .map_err(|err| ApiError::bad_request(&err))?;
        return Ok(empty_response(204));
    }
    let path = backup_path(state, &key)?;
    match method {
        "GET" => {
            let params = parse_query(query);
            let token = params.get("token").cloned().unwrap_or_default();
            let mut allowed = false;
            if !token.is_empty()
                && let Ok((record, _)) =
                    verify_action_token(&state.db, state, &token, &["file"]).await
            {
                allowed = record.collection.name == "_superusers";
            }
            if !allowed && auth.as_ref().is_some_and(AuthUser::is_superuser) {
                allowed = true;
            }
            if !allowed {
                return Err(ApiError::forbidden(
                    "Insufficient permissions to access the resource.",
                ));
            }
            let bytes = tokio::fs::read(&path)
                .await
                .map_err(|_| ApiError::not_found())?;
            let mut resp = raw_response(200, Some("application/zip"), bytes);
            if let Ok(value) =
                header::HeaderValue::from_str(&format!("attachment; filename=\"{key}\""))
            {
                resp.headers_mut()
                    .insert(header::CONTENT_DISPOSITION, value);
            }
            Ok(resp)
        }
        "DELETE" => {
            require_superuser(auth)?;
            if tokio::fs::remove_file(&path).await.is_err() {
                return Err(ApiError::bad_request(
                    "Invalid or already deleted backup file.",
                ));
            }
            Ok(empty_response(204))
        }
        _ => Err(ApiError::not_found()),
    }
}

/// Create a file token for a superuser record (used by backup downloads).
#[allow(dead_code)]
pub fn superuser_file_token(record: &crate::db::Record) -> Result<String, ApiError> {
    create_action_token(record, "file", None, None)
        .map_err(|_| ApiError::internal("Failed to generate file token"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::load_record_by_id;
    use crate::state::load_collections;
    use axum::body::to_bytes;
    use sqlx::sqlite::{
        SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous,
    };
    use std::sync::Mutex;

    async fn test_state() -> (Arc<AppState>, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "beszel-backups-test-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let db_path = root.join("data.db");
        std::fs::write(&db_path, include_bytes!("../assets/initial_data.db")).unwrap();
        let options = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(false)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(std::time::Duration::from_secs(5));
        let db = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap();
        let collections = load_collections(&db).await.unwrap();
        let state = Arc::new(AppState {
            db,
            collections,
            ephemeral_tokens: Mutex::new(std::collections::HashMap::new()),
            pubkey: String::new(),
            index_html: String::new(),
            base_path: "/".into(),
            data_dir: root.clone(),
            create_user_enabled: false,
            heartbeat: None,
            realtime: Arc::new(crate::realtime::RealtimeHub::new()),
            alerts: Arc::new(crate::alerts::AlertManager::new()),
            resend_limits: Mutex::new(std::collections::HashMap::new()),
            rate_limits: Mutex::new(std::collections::HashMap::new()),
            rate_limit_config: crate::state::RateLimitConfig {
                enabled: true,
                rules: Vec::new(),
                excluded_ips: Vec::new(),
            },
        });
        (state, root)
    }

    async fn superuser_auth(state: &AppState) -> AuthUser {
        let col = state.find_collection("_superusers").unwrap();
        let id: String = sqlx::query_scalar("SELECT id FROM _superusers LIMIT 1")
            .fetch_one(&state.db)
            .await
            .unwrap();
        let record = load_record_by_id(&state.db, &col, &id)
            .await
            .unwrap()
            .unwrap();
        AuthUser {
            collection: col,
            record,
        }
    }

    #[tokio::test]
    async fn backup_create_list_download_restore_delete() {
        let (state, root) = test_state().await;
        let auth = Some(superuser_auth(&state).await);
        let create_body = br#"{"name":"manual-1.zip"}"#;
        let resp = handle(
            &state,
            "POST",
            "/api/backups",
            "",
            &HeaderMap::new(),
            &auth,
            create_body,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 204);
        assert!(backups_dir(&state).join("manual-1.zip").exists());

        let resp = handle(
            &state,
            "GET",
            "/api/backups",
            "",
            &HeaderMap::new(),
            &auth,
            b"",
        )
        .await
        .unwrap();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let list: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(list[0]["key"], "manual-1.zip");
        assert!(list[0]["size"].as_u64().unwrap() > 0);

        // File-token download works for superusers.
        let token = superuser_file_token(&auth.as_ref().unwrap().record).unwrap();
        let resp = handle(
            &state,
            "GET",
            "/api/backups/manual-1.zip",
            &format!("token={token}"),
            &HeaderMap::new(),
            &None,
            b"",
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/zip"
        );

        // Mutate data, then restore the backup and verify the mutation is gone.
        sqlx::query("UPDATE _superusers SET email = 'changed@example.com' WHERE email = '_@b.b'")
            .execute(&state.db)
            .await
            .unwrap();
        let resp = handle(
            &state,
            "POST",
            "/api/backups/manual-1.zip/restore",
            "",
            &HeaderMap::new(),
            &auth,
            b"",
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 204);
        let email: String = sqlx::query_scalar("SELECT email FROM _superusers LIMIT 1")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(email, "_@b.b");

        let resp = handle(
            &state,
            "DELETE",
            "/api/backups/manual-1.zip",
            "",
            &HeaderMap::new(),
            &auth,
            b"",
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 204);
        assert!(!backups_dir(&state).join("manual-1.zip").exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn upload_rejects_duplicate_and_invalid_names() {
        let (state, root) = test_state().await;
        let auth = Some(superuser_auth(&state).await);
        let bad = handle(
            &state,
            "POST",
            "/api/backups",
            "",
            &HeaderMap::new(),
            &auth,
            br#"{"name":"../evil.zip"}"#,
        )
        .await;
        assert!(bad.is_err());
        // Build a minimal multipart upload.
        let boundary = "bnd";
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}")
                .parse()
                .unwrap(),
        );
        let mut body = Vec::new();
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            b"Content-Disposition: form-data; name=\"file\"; filename=\"uploaded.zip\"\r\nContent-Type: application/zip\r\n\r\nPK\x03\x04dummy",
        );
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let resp = handle(
            &state,
            "POST",
            "/api/backups/upload",
            "",
            &headers,
            &auth,
            &body,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 204);
        assert!(backups_dir(&state).join("uploaded.zip").exists());
        let dup = handle(
            &state,
            "POST",
            "/api/backups/upload",
            "",
            &headers,
            &auth,
            &body,
        )
        .await;
        assert!(dup.is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn backup_endpoints_require_superuser() {
        let (state, root) = test_state().await;
        let err = handle(
            &state,
            "GET",
            "/api/backups",
            "",
            &HeaderMap::new(),
            &None,
            b"",
        )
        .await;
        assert!(err.is_err());
        let _ = std::fs::remove_dir_all(root);
    }
}
