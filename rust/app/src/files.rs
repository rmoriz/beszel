//! Multipart record upload handling, file storage and `/api/files` serving.

use std::path::{Path, PathBuf};

use axum::body::Body;
use axum::http::{HeaderMap, Response, header};
use futures::stream;
use serde_json::{Map, Value, json};
use sqlx::SqlitePool;

use crate::auth::{AuthUser, create_action_token, require_auth, verify_action_token};
use crate::db::{Collection, FieldDef, Record, load_record_by_id};
use crate::filters::{FilterCtx, compile_filter, eval_filter_with_ctx};
use crate::http::{ApiError, json_ok, raw_response, validation_data};
use crate::state::AppState;

fn safe_filename(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c == '/' || c == '\\' || c == '\0' || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned.trim().trim_matches('.').to_string();
    if cleaned.is_empty() {
        "file".to_string()
    } else {
        cleaned
    }
}

pub fn record_file_dir(state: &AppState, collection_id: &str, record_id: &str) -> PathBuf {
    state
        .data_dir
        .join("storage")
        .join(collection_id)
        .join(record_id)
}

fn validation_error(errors: Vec<(String, String, String)>) -> ApiError {
    ApiError::with_validation(
        "An error occurred while validating the submitted data.",
        validation_data(&errors),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileModifier {
    Set,
    Prepend,
    Append,
    Subtract,
}

fn file_field_for_key<'a>(col: &'a Collection, key: &str) -> Option<(&'a FieldDef, FileModifier)> {
    if let Some(field) = col.field(key)
        && field.ty == "file"
    {
        return Some((field, FileModifier::Set));
    }
    if key.len() > 1 && key.starts_with('+') {
        let name = &key[1..];
        if let Some(field) = col.field(name)
            && field.ty == "file"
        {
            return Some((field, FileModifier::Prepend));
        }
    }
    if key.len() > 1 && key.ends_with('+') {
        let name = &key[..key.len() - 1];
        if let Some(field) = col.field(name)
            && field.ty == "file"
        {
            return Some((field, FileModifier::Append));
        }
    }
    if key.len() > 1 && key.ends_with('-') {
        let name = &key[..key.len() - 1];
        if let Some(field) = col.field(name)
            && field.ty == "file"
        {
            return Some((field, FileModifier::Subtract));
        }
    }
    None
}

pub fn file_value_names(raw: &Value) -> Vec<String> {
    match raw {
        Value::String(s) if !s.is_empty() => vec![s.clone()],
        Value::Array(items) => items
            .iter()
            .filter_map(|item| match item {
                Value::String(s) if !s.is_empty() => Some(s.clone()),
                _ => None,
            })
            .collect(),
        other => {
            let s = crate::db::cast_string(other);
            if s.is_empty() { Vec::new() } else { vec![s] }
        }
    }
}

fn normalize_file_names(field: &FieldDef, names: Vec<String>) -> Value {
    let mut unique: Vec<String> = Vec::new();
    for name in names {
        if !name.is_empty() && !unique.contains(&name) {
            unique.push(name);
        }
    }
    if field.is_multiple() {
        Value::Array(unique.into_iter().map(Value::String).collect())
    } else {
        Value::String(unique.pop().unwrap_or_default())
    }
}

fn parse_json_object(body: &[u8]) -> Result<Map<String, Value>, ApiError> {
    if body.is_empty() {
        return Ok(Map::new());
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(ApiError::bad_request("Failed to read the submitted data")),
        Err(_) => Err(ApiError::bad_request_bare()),
    }
}

fn content_type_is_multipart(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("multipart/form-data"))
}

/// Parse a record create/update request body (JSON or multipart/form-data).
/// Multipart files are written to the record's storage directory and their
/// filenames are placed into the returned data map.
pub async fn parse_record_body(
    state: &AppState,
    col: &Collection,
    record_id: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Map<String, Value>, ApiError> {
    if !content_type_is_multipart(headers) {
        return parse_json_object(body);
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let boundary = multer::parse_boundary(content_type)
        .map_err(|_| ApiError::bad_request("Failed to read the submitted data."))?;
    let bytes = axum::body::Bytes::copy_from_slice(body);
    let stream = stream::once(async move { Ok::<_, std::io::Error>(bytes) });
    let mut multipart = multer::Multipart::new(stream, boundary);
    let mut data: Map<String, Value> = Map::new();
    let mut uploads: Vec<(String, Vec<String>)> = Vec::new();
    let mut errors: Vec<(String, String, String)> = Vec::new();
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|_| ApiError::bad_request("Failed to read the submitted data."))?
    {
        let name = field.name().unwrap_or("").to_string();
        if name.is_empty() || name == "expand" {
            continue;
        }
        if let Some(raw_filename) = field.file_name().map(|s| s.to_string()) {
            let Some((field_def, modifier)) = file_field_for_key(col, &name) else {
                continue;
            };
            if modifier == FileModifier::Subtract {
                continue;
            }
            let field_def = field_def.clone();
            let filename = safe_filename(&raw_filename);
            let content_type = field.content_type().map(|s| s.to_string());
            let file_bytes = field
                .bytes()
                .await
                .map_err(|_| ApiError::bad_request("Failed to upload file."))?;
            let max_size = field_def.max_size.unwrap_or(0);
            if max_size > 0 && file_bytes.len() as i64 > max_size {
                errors.push((
                    name.clone(),
                    "validation_invalid_file".into(),
                    format!("Failed to upload file: size exceeds {max_size} bytes."),
                ));
                continue;
            }
            if !field_def.mime_types.is_empty() {
                let detected = content_type
                    .as_deref()
                    .map(ToString::to_string)
                    .or_else(|| {
                        mime_guess::from_path(&filename)
                            .first_raw()
                            .map(ToString::to_string)
                    })
                    .unwrap_or_default();
                if !field_def
                    .mime_types
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(&detected))
                {
                    errors.push((
                        name.clone(),
                        "validation_invalid_file".into(),
                        format!("Failed to upload file: unsupported mime type {detected}."),
                    ));
                    continue;
                }
            }
            let dir = record_file_dir(state, &col.id, record_id);
            tokio::fs::create_dir_all(&dir)
                .await
                .map_err(|_| ApiError::internal("Failed to save file."))?;
            let path = dir.join(&filename);
            tokio::fs::write(&path, &file_bytes)
                .await
                .map_err(|_| ApiError::internal("Failed to save file."))?;
            if let Some((_, list)) = uploads.iter_mut().find(|(k, _)| k == &name) {
                list.push(filename);
            } else {
                uploads.push((name.clone(), vec![filename]));
            }
        } else {
            let text = field
                .text()
                .await
                .map_err(|_| ApiError::bad_request("Failed to read the submitted data."))?;
            if name == "passwordConfirm" || name == "oldPassword" {
                data.insert(name, Value::String(text));
                continue;
            }
            let field_def = if let Some(field) = col.field(&name).cloned() {
                field
            } else if let Some((field, modifier)) = file_field_for_key(col, &name) {
                let field = field.clone();
                if modifier == FileModifier::Set {
                    field
                } else {
                    // Preserve modifiers for apply_input resolution.
                    let value = Value::String(text);
                    if let Some(existing) = data.get_mut(&name) {
                        match existing {
                            Value::Array(items) => items.push(value),
                            other => {
                                let old = other.clone();
                                *other = Value::Array(vec![old, value]);
                            }
                        }
                    } else {
                        data.insert(name, value);
                    }
                    continue;
                }
            } else {
                continue;
            };
            if field_def.ty == "file" {
                let value = Value::String(text);
                if let Some(existing) = data.get_mut(&name) {
                    match existing {
                        Value::Array(items) => items.push(value),
                        other => {
                            let old = other.clone();
                            *other = Value::Array(vec![old, value]);
                        }
                    }
                } else {
                    data.insert(name, value);
                }
                continue;
            }
            let value = match field_def.ty.as_str() {
                "bool" => Value::Bool(matches!(text.as_str(), "true" | "1" | "on")),
                "json" => serde_json::from_str(&text).unwrap_or(Value::String(text)),
                _ => Value::String(text),
            };
            if let Some(existing) = data.get_mut(&name) {
                match existing {
                    Value::Array(items) => items.push(value),
                    other => {
                        let old = other.clone();
                        *other = Value::Array(vec![old, value]);
                    }
                }
            } else {
                data.insert(name, value);
            }
        }
    }
    if !errors.is_empty() {
        return Err(validation_error(errors));
    }
    // Merge uploaded files into the submitted data. Plain (non-modifier) file
    // fields merge with existing submitted filenames; modifiers are preserved.
    for (key, files) in uploads {
        let Some((field_def, modifier)) = file_field_for_key(col, &key) else {
            continue;
        };
        let field_def = field_def.clone();
        if modifier == FileModifier::Set {
            let mut names = data.get(&key).map(file_value_names).unwrap_or_default();
            names.extend(files);
            data.insert(key, normalize_file_names(&field_def, names));
        } else {
            data.insert(key, normalize_file_names(&field_def, files));
        }
    }
    Ok(data)
}

fn file_values(record: &Record, field: &str) -> Vec<String> {
    record.get_string_slice(field)
}

/// Remove files from `existing` that are no longer referenced by `updated`.
pub fn cleanup_replaced_files(state: &AppState, existing: &Record, updated: &Record) {
    for field in &existing.collection.fields {
        if field.ty != "file" {
            continue;
        }
        let old_files = file_values(existing, &field.name);
        if old_files.is_empty() {
            continue;
        }
        let new_files = file_values(updated, &field.name);
        let dir = record_file_dir(state, &existing.collection.id, &existing.id);
        for name in old_files {
            if !new_files.contains(&name) {
                let safe = safe_filename(&name);
                let path = dir.join(&safe);
                let _ = std::fs::remove_file(path);
                let _ = std::fs::remove_dir_all(dir.join(format!("thumbs_{safe}")));
            }
        }
    }
}

pub fn cleanup_record_files(state: &AppState, collection_id: &str, record_id: &str) {
    let dir = record_file_dir(state, collection_id, record_id);
    let _ = std::fs::remove_dir_all(dir);
}

pub fn issue_file_token(auth: &Option<AuthUser>) -> Result<Response<Body>, ApiError> {
    let user = require_auth(auth)?;
    let token = create_action_token(&user.record, "file", None, None)
        .map_err(|_| ApiError::internal("Failed to generate file token"))?;
    Ok(json_ok(json!({"token": token})))
}

fn find_file_field<'a>(record: &'a Record, filename: &str) -> Option<&'a crate::db::FieldDef> {
    record.collection.fields.iter().find(|field| {
        field.ty == "file"
            && record
                .get_string_slice(&field.name)
                .iter()
                .any(|f| f == filename)
    })
}

fn thumbnail_mime(original: &str) -> &'static str {
    match original {
        "image/jpeg" | "image/jpg" => "image/jpeg",
        "image/gif" => "image/gif",
        _ => "image/png",
    }
}

fn parse_thumb_size(size: &str) -> Option<(u32, u32, char)> {
    let (dimensions, mode) = match size.chars().last() {
        Some(c @ ('t' | 'b' | 'f')) => (&size[..size.len() - 1], c),
        _ => (size, 'c'),
    };
    let (w, h) = dimensions.split_once('x')?;
    if w.is_empty()
        || h.is_empty()
        || !w.chars().all(|c| c.is_ascii_digit())
        || !h.chars().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let width = w.parse::<u32>().ok()?;
    let height = h.parse::<u32>().ok()?;
    if width == 0 && height == 0 {
        return None;
    }
    Some((width, height, mode))
}

fn create_thumbnail(bytes: &[u8], original_mime: &str, size: &str) -> Result<Vec<u8>, String> {
    let (width, height, mode) =
        parse_thumb_size(size).ok_or_else(|| "invalid thumb size".to_string())?;
    let reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|err| err.to_string())?;
    let (orig_w, orig_h) = reader.into_dimensions().map_err(|err| err.to_string())?;
    if (orig_w as u64) * (orig_h as u64) > (100u64 << 20) {
        return Err("image too large".into());
    }
    let img = image::load_from_memory(bytes).map_err(|err| err.to_string())?;
    let resized = if width == 0 || height == 0 {
        let (w, h) = if width == 0 {
            let w = ((orig_w as f64) * (height as f64) / (orig_h.max(1) as f64))
                .round()
                .max(1.0) as u32;
            (w, height)
        } else {
            let h = ((orig_h as f64) * (width as f64) / (orig_w.max(1) as f64))
                .round()
                .max(1.0) as u32;
            (width, h)
        };
        img.resize_exact(w, h, image::imageops::FilterType::Triangle)
    } else if mode == 'f' {
        img.resize(width, height, image::imageops::FilterType::Triangle)
    } else {
        let scaled = img.resize(width, height, image::imageops::FilterType::Triangle);
        let (sw, sh) = (scaled.width(), scaled.height());
        if sw == width && sh == height {
            scaled
        } else {
            // Cover: scale up to fill both dimensions and crop.
            let ratio = (width as f64 / sw as f64).max(height as f64 / sh as f64);
            let nw = ((sw as f64) * ratio).ceil().max(width as f64) as u32;
            let nh = ((sh as f64) * ratio).ceil().max(height as f64) as u32;
            let filled = img.resize_exact(nw, nh, image::imageops::FilterType::Triangle);
            let y = match mode {
                't' => 0,
                'b' => nh.saturating_sub(height),
                _ => nh.saturating_sub(height) / 2,
            };
            let x = nw.saturating_sub(width) / 2;
            filled.crop_imm(x, y, width, height)
        }
    };
    let mut out = std::io::Cursor::new(Vec::new());
    let format = match original_mime {
        "image/jpeg" | "image/jpg" => image::ImageFormat::Jpeg,
        "image/gif" => image::ImageFormat::Gif,
        _ => image::ImageFormat::Png,
    };
    resized
        .write_to(&mut out, format)
        .map_err(|err| err.to_string())?;
    Ok(out.into_inner())
}

pub async fn serve_file(
    state: &AppState,
    auth: &Option<AuthUser>,
    path: &str,
    query: &str,
) -> Result<Response<Body>, ApiError> {
    let segments: Vec<String> = path
        .trim_start_matches('/')
        .split('/')
        .map(crate::http::percent_decode)
        .collect();
    if segments.len() != 5 || segments[0] != "api" || segments[1] != "files" {
        return Err(ApiError::not_found());
    }
    let collection = state
        .find_collection(&segments[2])
        .ok_or_else(ApiError::not_found)?;
    let record = load_record_by_id(&state.db, &collection, &segments[3])
        .await
        .map_err(|_| ApiError::internal(""))?
        .ok_or_else(ApiError::not_found)?;
    let filename = segments[4].clone();
    if filename.is_empty()
        || filename.contains('/')
        || filename.contains('\\')
        || filename == "."
        || filename == ".."
    {
        return Err(ApiError::not_found());
    }
    let Some(file_field) = find_file_field(&record, &filename) else {
        return Err(ApiError::not_found());
    };
    if file_field.protected {
        let params = crate::http::parse_query(query);
        let token = params.get("token").cloned().unwrap_or_default();
        let token_user = if token.is_empty() {
            None
        } else {
            match verify_action_token(&state.db, state, &token, &["file"]).await {
                Ok((rec, _)) => Some(rec),
                Err(_) => None,
            }
        };
        let effective_auth: Option<AuthUser> = match token_user {
            Some(rec) => Some(AuthUser {
                collection: rec.collection.clone(),
                record: rec,
            }),
            None => auth.clone(),
        };
        let allowed = if effective_auth.as_ref().is_some_and(AuthUser::is_superuser) {
            true
        } else if let Some(rule) = collection.view_rule.as_deref() {
            if rule.trim().is_empty() {
                true
            } else {
                let Ok(expr) = compile_filter(rule, &collection) else {
                    return Err(ApiError::not_found());
                };
                let ctx = FilterCtx {
                    collection: &collection,
                    auth: effective_auth.as_ref(),
                    context: "protectedFile",
                    method: "GET",
                    query: None,
                    headers: None,
                    body: None,
                    existing: None,
                };
                eval_filter_with_ctx(&expr, &record, &ctx, &state.db, &state.collections).await
            }
        } else {
            false
        };
        if !allowed {
            return Err(ApiError::not_found());
        }
    }
    let record_dir = record_file_dir(state, &collection.id, &record.id);
    let path = record_dir.join(&filename);
    let bytes = tokio::fs::read(&path)
        .await
        .map_err(|_| ApiError::not_found())?;
    let params = crate::http::parse_query(query);
    let original_mime = mime_guess::from_path(&filename)
        .first_raw()
        .unwrap_or("application/octet-stream");
    let mut served_mime = original_mime.to_string();
    let mut served_bytes = bytes;
    let mut served_name = filename.clone();
    if let Some(thumb) = params.get("thumb")
        && !thumb.is_empty()
        && (thumb == "100x100" || file_field.thumbs.iter().any(|t| t == thumb))
        && matches!(
            original_mime,
            "image/png" | "image/jpg" | "image/jpeg" | "image/gif" | "image/webp"
        )
    {
        let thumb_dir = record_dir.join(format!("thumbs_{filename}"));
        let thumb_path = thumb_dir.join(format!("{thumb}_{filename}"));
        let existing = tokio::fs::read(&thumb_path).await.ok();
        if let Some(thumb_bytes) = existing {
            served_bytes = thumb_bytes;
            served_mime = thumbnail_mime(original_mime).to_string();
            served_name = format!("{thumb}_{filename}");
        } else if let Ok(thumb_bytes) = create_thumbnail(&served_bytes, original_mime, thumb) {
            let _ = tokio::fs::create_dir_all(&thumb_dir).await;
            let _ = tokio::fs::write(&thumb_path, &thumb_bytes).await;
            served_bytes = thumb_bytes;
            served_mime = thumbnail_mime(original_mime).to_string();
            served_name = format!("{thumb}_{filename}");
        }
    }
    let mut resp = raw_response(200, Some(&served_mime), served_bytes);
    let disposition = if params
        .get("download")
        .is_some_and(|v| v == "1" || v == "true")
    {
        "attachment"
    } else {
        "inline"
    };
    let safe = served_name.replace('"', "");
    if let Ok(value) = header::HeaderValue::from_str(&format!("{disposition}; filename=\"{safe}\""))
    {
        resp.headers_mut()
            .insert(header::CONTENT_DISPOSITION, value);
    }
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("private, max-age=0, must-revalidate"),
    );
    Ok(resp)
}

#[allow(dead_code)]
fn _pool_marker(_: &SqlitePool) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{apply_input, insert_record, new_record, set_field};
    use crate::state::load_collections;
    use axum::body::to_bytes;
    use axum::http::StatusCode;
    use sqlx::sqlite::{
        SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous,
    };
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_root() -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("beszel-files-test-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn test_state_with(protected: bool) -> Arc<AppState> {
        let root = temp_root();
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
        let mut collections = load_collections(&db).await.unwrap();
        if protected {
            let idx = collections.iter().position(|c| c.name == "users").unwrap();
            let mut users = (*collections[idx]).clone();
            for field in &mut users.fields {
                if field.name == "avatar" {
                    field.protected = true;
                }
            }
            collections[idx] = Arc::new(users);
        }
        Arc::new(AppState {
            db,
            collections,
            ephemeral_tokens: Mutex::new(std::collections::HashMap::new()),
            pubkey: String::new(),
            index_html: String::new(),
            base_path: "/".into(),
            data_dir: root,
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
        })
    }

    async fn seed_user(state: &AppState, id: &str) -> Record {
        let users = state.find_collection("users").unwrap();
        let mut rec = new_record(users.clone());
        rec.id = id.into();
        set_field(&mut rec, "email", Value::String("a@example.com".into()));
        set_field(&mut rec, "name", Value::String("Alice".into()));
        set_field(&mut rec, "tokenKey", Value::String(format!("{id:0>50}")));
        insert_record(&state.db, &rec).await.unwrap();
        rec
    }

    fn multipart_headers(boundary: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}")
                .parse()
                .unwrap(),
        );
        headers
    }

    fn multipart_body(boundary: &str, filename: &str, bytes: &[u8]) -> Vec<u8> {
        let head = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nAlice\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"{filename}\"\r\n\
             Content-Type: image/png\r\n\r\n"
        );
        let tail = format!("\r\n--{boundary}--\r\n");
        let mut body = head.into_bytes();
        body.extend_from_slice(bytes);
        body.extend_from_slice(tail.as_bytes());
        body
    }

    type MultipartPart<'a> = (&'a str, Option<(&'a str, &'a str)>, &'a [u8]);

    fn multipart_parts(boundary: &str, parts: &[MultipartPart<'_>]) -> Vec<u8> {
        let mut body = Vec::new();
        for (name, file, bytes) in parts {
            body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            if let Some((filename, content_type)) = file {
                body.extend_from_slice(
                    format!(
                        "Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\nContent-Type: {content_type}\r\n\r\n"
                    )
                    .as_bytes(),
                );
            } else {
                body.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
                );
            }
            body.extend_from_slice(bytes);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        body
    }

    fn png_bytes(width: u32, height: u32) -> Vec<u8> {
        let img = image::RgbaImage::from_pixel(width, height, image::Rgba([255, 0, 0, 255]));
        let mut out = std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut out, image::ImageFormat::Png)
            .unwrap();
        out.into_inner()
    }

    #[tokio::test]
    async fn multipart_upload_is_stored_and_served() {
        let state = test_state_with(false).await;
        let users = state.find_collection("users").unwrap();
        let rec = seed_user(&state, "userfile1").await;
        let boundary = "beszelboundary";
        let body = multipart_body(boundary, "avatar.png", b"PNGDATA");
        let data = parse_record_body(&state, &users, &rec.id, &multipart_headers(boundary), &body)
            .await
            .unwrap();
        assert_eq!(data.get("name").and_then(Value::as_str), Some("Alice"));
        assert_eq!(
            data.get("avatar").and_then(Value::as_str),
            Some("avatar.png")
        );
        let stored = record_file_dir(&state, &users.id, &rec.id).join("avatar.png");
        assert_eq!(std::fs::read(&stored).unwrap(), b"PNGDATA");

        let mut updated = rec.clone();
        set_field(&mut updated, "avatar", Value::String("avatar.png".into()));
        crate::db::update_record(&state.db, &mut updated)
            .await
            .unwrap();

        let auth = Some(AuthUser {
            collection: users.clone(),
            record: updated.clone(),
        });
        let path = format!("/api/files/{}/{}/avatar.png", users.id, rec.id);
        let resp = serve_file(&state, &auth, &path, "").await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&bytes[..], b"PNGDATA");
    }

    #[tokio::test]
    async fn protected_file_requires_token_or_owner_view_rule() {
        let state = test_state_with(true).await;
        let users = state.find_collection("users").unwrap();
        let rec = seed_user(&state, "userfile2").await;
        let mut updated = rec.clone();
        set_field(&mut updated, "avatar", Value::String("avatar.png".into()));
        crate::db::update_record(&state.db, &mut updated)
            .await
            .unwrap();
        let dir = record_file_dir(&state, &users.id, &rec.id);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("avatar.png"), b"SECRET").unwrap();

        let path = format!("/api/files/{}/{}/avatar.png", users.id, rec.id);
        let denied = serve_file(&state, &None, &path, "").await;
        assert!(denied.is_err());

        let auth = Some(AuthUser {
            collection: users.clone(),
            record: updated.clone(),
        });
        let token = issue_file_token(&auth).unwrap();
        let token_body = to_bytes(token.into_body(), usize::MAX).await.unwrap();
        let parsed: Value = serde_json::from_slice(&token_body).unwrap();
        let token = parsed.get("token").and_then(Value::as_str).unwrap();

        let resp = serve_file(&state, &None, &path, &format!("token={token}"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&bytes[..], b"SECRET");
    }
    #[tokio::test]
    async fn file_modifiers_and_multi_upload_semantics() {
        let state = test_state_with(false).await;
        let base = state.find_collection("users").unwrap();
        let mut col = (*base).clone();
        let avatar_template = col.field("avatar").unwrap().clone();
        let mut photos = avatar_template.clone();
        photos.name = "photos".into();
        photos.max_select = Some(3);
        photos.thumbs = vec!["200x200".into()];
        col.fields.push(photos);
        col.fields.push(avatar_template);
        let col = std::sync::Arc::new(col);
        let boundary = "modsboundary";

        // Initial multipart upload: two files in a multi field and two files for
        // a single field (single keeps the last one).
        let body = multipart_parts(
            boundary,
            &[
                ("name", None, b"Alice"),
                ("photos", Some(("a.png", "image/png")), b"a"),
                ("photos", Some(("b.png", "image/png")), b"b"),
                ("avatar", Some(("one.png", "image/png")), b"1"),
                ("avatar", Some(("two.png", "image/png")), b"2"),
                ("+photos", Some(("front.png", "image/png")), b"f"),
                ("photos+", Some(("back.png", "image/png")), b"z"),
            ],
        );
        let data = parse_record_body(
            &state,
            &col,
            "recmods1",
            &multipart_headers(boundary),
            &body,
        )
        .await
        .unwrap();
        assert_eq!(data.get("avatar").and_then(Value::as_str), Some("two.png"));
        assert_eq!(data.get("photos").unwrap(), &json!(["a.png", "b.png"]));
        assert_eq!(data.get("+photos").unwrap(), &json!(["front.png"]));
        assert_eq!(data.get("photos+").unwrap(), &json!(["back.png"]));

        let mut rec = new_record(col.clone());
        rec.id = "recmods1".into();
        set_field(&mut rec, "photos", json!(["old1.png", "old2.png"]));
        set_field(&mut rec, "avatar", Value::String("old.png".into()));
        apply_input(&mut rec, &data);
        assert_eq!(
            rec.get_string_slice("photos"),
            vec!["front.png", "a.png", "b.png", "back.png"]
        );
        assert_eq!(rec.get_str("avatar"), "two.png");

        // Subtract and append via modifiers on JSON and multipart bodies.
        let mut patch = Map::new();
        patch.insert("photos-".into(), Value::String("a.png".into()));
        apply_input(&mut rec, &patch);
        assert_eq!(
            rec.get_string_slice("photos"),
            vec!["front.png", "b.png", "back.png"]
        );

        let body = multipart_parts(
            boundary,
            &[
                ("photos+", Some(("extra.png", "image/png")), b"e"),
                ("photos-", None, b"b.png"),
            ],
        );
        let data = parse_record_body(
            &state,
            &col,
            "recmods1",
            &multipart_headers(boundary),
            &body,
        )
        .await
        .unwrap();
        apply_input(&mut rec, &data);
        let photos = rec.get_string_slice("photos");
        assert_eq!(photos, vec!["front.png", "back.png", "extra.png"]);

        // JSON base replacement on a single file field with an array picks the
        // last value.
        let mut patch = Map::new();
        patch.insert("avatar".into(), json!(["x.png", "y.png"]));
        apply_input(&mut rec, &patch);
        assert_eq!(rec.get_str("avatar"), "y.png");
    }

    #[tokio::test]
    async fn thumbnails_are_generated_cached_and_fallback_for_invalid_requests() {
        let state = test_state_with(false).await;
        let users = state.find_collection("users").unwrap();
        let rec = seed_user(&state, "userthumb1").await;
        let png = png_bytes(200, 100);
        let boundary = "thumbboundary";
        let body = multipart_parts(
            boundary,
            &[("avatar", Some(("avatar.png", "image/png")), png.as_slice())],
        );
        let data = parse_record_body(&state, &users, &rec.id, &multipart_headers(boundary), &body)
            .await
            .unwrap();
        let mut updated = rec.clone();
        apply_input(&mut updated, &data);
        crate::db::update_record(&state.db, &mut updated)
            .await
            .unwrap();
        let auth = Some(AuthUser {
            collection: users.clone(),
            record: updated.clone(),
        });
        let path = format!("/api/files/{}/{}/avatar.png", users.id, rec.id);
        let resp = serve_file(&state, &auth, &path, "thumb=100x100")
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "image/png"
        );
        let thumb_bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let decoded = image::load_from_memory(&thumb_bytes).unwrap();
        assert_eq!((decoded.width(), decoded.height()), (100, 100));
        let cached = record_file_dir(&state, &users.id, &rec.id)
            .join("thumbs_avatar.png")
            .join("100x100_avatar.png");
        assert!(cached.exists());
        assert_eq!(std::fs::read(&cached).unwrap(), &thumb_bytes[..]);

        // Invalid or unsupported size falls back to the original file.
        for query in ["thumb=0x0", "thumb=50x50", "thumb=bad"] {
            let resp = serve_file(&state, &auth, &path, query).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            assert_eq!(&bytes[..], &png[..]);
        }
    }
}
