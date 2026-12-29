use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    body::Body,
    extract::State,
    http::{HeaderMap, Request, Response, header},
};
use chrono::Utc;
use serde_json::{Map, Value, json};
use sqlx::Row;

use crate::auth::{
    AuthUser, authenticate, create_auth_token, create_static_token, require_auth,
    token_from_headers, verify_token_for_record,
};
use crate::db::{
    Collection, Record, apply_create_hooks, apply_input, apply_update_hooks, delete_record,
    insert_record, json_num, load_all_records, load_record_by_id, new_record, public_record_value,
    set_field, update_record, validate_record_fields, validate_unique,
};
use crate::filters::{compile_filter, eval_filter};
use crate::http::{
    ApiError, empty_response, json_ok, json_response, parse_query, parse_sort, raw_response,
    validation_data,
};
use crate::state::{AppState, Assets, EphemeralToken, is_app_route};
use crate::util::{HUB_VERSION, get_env, normalize_tags, random_string, stable_hash_id};

type ApiResult = Result<Response<Body>, ApiError>;

fn internal_err() -> ApiError {
    ApiError::internal("")
}

fn share_all() -> bool {
    get_env("SHARE_ALL_SYSTEMS").as_deref() == Some("true")
}

fn is_super(auth: &Option<AuthUser>) -> bool {
    auth.as_ref().map(AuthUser::is_superuser).unwrap_or(false)
}

fn require_superuser(auth: &Option<AuthUser>) -> Result<(), ApiError> {
    let user = require_auth(auth)?;
    if !user.is_superuser() {
        return Err(ApiError::forbidden_default());
    }
    Ok(())
}

pub async fn handle(State(state): State<Arc<AppState>>, req: Request<Body>) -> Response<Body> {
    let method = req.method().as_str().to_ascii_uppercase();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let headers = req.headers().clone();
    let body = axum::body::to_bytes(req.into_body(), 32 * 1024 * 1024)
        .await
        .map(|b| b.to_vec())
        .unwrap_or_default();
    match dispatch(state, method, path, query, headers, body).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn dispatch(
    state: Arc<AppState>,
    method: String,
    path: String,
    query: String,
    headers: HeaderMap,
    body: Vec<u8>,
) -> ApiResult {
    let auth = authenticate(&state.db, &state, &headers).await?;

    if method == "OPTIONS" {
        return Ok(empty_response(204));
    }

    if method == "GET" && path == "/api/health" {
        return Ok(json_ok(json!({
            "message": "API is healthy.",
            "code": 200,
            "data": {}
        })));
    }

    if path == "/api/collections" || path.starts_with("/api/collections/") {
        return handle_collections_api(state, &method, &path, &query, &auth, &body).await;
    }

    if path == "/api/settings" || path.starts_with("/api/settings/") {
        require_superuser(&auth)?;
        return Ok(json_ok(json!({})));
    }

    if path == "/api/beszel" || path.starts_with("/api/beszel/") {
        return handle_beszel_api(state, &method, &path, &query, &headers, &auth, &body).await;
    }

    if path.starts_with("/api/") {
        return Err(ApiError::not_found());
    }

    if method != "GET" && method != "HEAD" {
        return Err(ApiError::not_found());
    }

    handle_static(&state, &path)
}

fn handle_static(state: &AppState, path: &str) -> ApiResult {
    if path.contains("/static/") || path.contains("/assets/") {
        let rel = path.trim_start_matches('/');
        if let Some(file) = Assets::get(rel) {
            let mime = mime_guess::from_path(rel)
                .first_raw()
                .unwrap_or("application/octet-stream");
            let mut resp = raw_response(200, Some(mime), file.data.into_owned());
            resp.headers_mut().insert(
                header::ACCEPT_RANGES,
                header::HeaderValue::from_static("bytes"),
            );
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("public, max-age=2592000"),
            );
            return Ok(resp);
        }
        let mut resp = ApiError::not_found_message("File not found").into_response();
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("public, max-age=2592000"),
        );
        return Ok(resp);
    }
    let status = if is_app_route(path, &state.base_path) {
        200
    } else {
        404
    };
    Ok(raw_response(
        status,
        Some("text/html; charset=utf-8"),
        state.index_html.clone().into_bytes(),
    ))
}

// ---------------------------------------------------------------------------
// /api/beszel routes

#[allow(clippy::too_many_arguments)]
async fn handle_beszel_api(
    state: Arc<AppState>,
    method: &str,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    auth: &Option<AuthUser>,
    body: &[u8],
) -> ApiResult {
    match (method, path) {
        ("GET", "/api/beszel/first-run") => {
            let total = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users")
                .fetch_one(&state.db)
                .await
                .unwrap_or(0);
            Ok(json_ok(json!({"firstRun": total == 0})))
        }
        ("POST", "/api/beszel/create-user") => {
            if !state.create_user_enabled {
                return Err(ApiError::not_found());
            }
            create_first_user(&state, body).await
        }
        ("GET", "/api/beszel/info") | ("GET", "/api/beszel/getkey") => {
            require_auth(auth)?;
            let cu = get_env("CHECK_UPDATES").as_deref() == Some("true");
            Ok(json_ok(json!({
                "key": state.pubkey,
                "v": HUB_VERSION,
                "cu": cu,
            })))
        }
        ("POST", "/api/beszel/test-notification") => {
            require_auth(auth)?;
            let data = parse_json_value(body).ok();
            let url = data
                .as_ref()
                .and_then(|v| v.get("url"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if url.is_empty() {
                return Err(ApiError::bad_request("URL is required"));
            }
            Ok(json_ok(json!({"err": false})))
        }
        ("GET", "/api/beszel/heartbeat-status") => {
            let user = require_auth(auth)?;
            if !user.is_admin() {
                return Err(ApiError::forbidden_default());
            }
            let url = get_env("HEARTBEAT_URL")
                .unwrap_or_default()
                .trim()
                .to_string();
            if url.is_empty() {
                return Ok(json_ok(json!({
                    "enabled": false,
                    "msg": "Set HEARTBEAT_URL to enable outbound heartbeat monitoring"
                })));
            }
            let interval = get_env("HEARTBEAT_INTERVAL")
                .and_then(|v| v.parse::<i64>().ok())
                .filter(|v| *v > 0)
                .unwrap_or(60);
            let method = match get_env("HEARTBEAT_METHOD")
                .unwrap_or_default()
                .trim()
                .to_ascii_uppercase()
                .as_str()
            {
                "GET" => "GET",
                "HEAD" => "HEAD",
                _ => "POST",
            };
            Ok(json_ok(json!({
                "enabled": true,
                "url": url,
                "interval": interval,
                "method": method,
            })))
        }
        ("POST", "/api/beszel/test-heartbeat") => {
            let user = require_auth(auth)?;
            if !user.is_admin() {
                return Err(ApiError::forbidden_default());
            }
            if get_env("HEARTBEAT_URL")
                .unwrap_or_default()
                .trim()
                .is_empty()
            {
                return Ok(json_ok(json!({
                    "err": "Heartbeat not configured. Set HEARTBEAT_URL environment variable."
                })));
            }
            Ok(json_ok(json!({"err": false})))
        }
        ("GET", "/api/beszel/config-yaml") => {
            let user = require_auth(auth)?;
            if !user.is_admin() {
                return Err(ApiError::forbidden_default());
            }
            let yaml = generate_yaml(&state).await.map_err(|_| internal_err())?;
            Ok(json_ok(json!({"config": yaml})))
        }
        ("GET", "/api/beszel/agent-connect") => agent_connect(&state, headers).await,
        ("GET", "/api/beszel/universal-token") | ("POST", "/api/beszel/universal-token") => {
            let user = require_auth(auth)?.clone();
            if user.is_readonly() {
                return Err(ApiError::forbidden_default());
            }
            let result = universal_token_inner(&state, &user, method, query, body).await;
            let mut resp = match result {
                Ok(r) => r,
                Err(e) => e.into_response(),
            };
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("no-store"),
            );
            Ok(resp)
        }
        ("POST", "/api/beszel/api-keys") => {
            let user = require_session_token(auth, headers)?;
            create_api_key(&user, body)
        }
        ("POST", "/api/beszel/api-keys/revoke") => {
            let user = require_session_token(auth, headers)?;
            revoke_api_keys(&state, &user).await
        }
        ("POST", "/api/beszel/user-alerts") => {
            let user = require_auth(auth)?.clone();
            upsert_user_alerts(&state, &user, body).await
        }
        ("DELETE", "/api/beszel/user-alerts") => {
            let user = require_auth(auth)?.clone();
            delete_user_alerts(&state, &user, body).await
        }
        ("POST", "/api/beszel/smart/refresh") | ("POST", "/api/beszel/zfs/refresh") => {
            let user = require_auth(auth)?.clone();
            if user.is_readonly() {
                return Err(ApiError::forbidden_default());
            }
            let q = parse_query(query);
            let system_id = q.get("system").map(String::as_str).unwrap_or("");
            if system_id.is_empty() {
                return Err(ApiError::bad_request("Invalid system parameter"));
            }
            find_system_for_user(&state, &user, system_id).await?;
            // No agent connections are implemented in this native subset.
            Err(ApiError::not_found())
        }
        ("GET", "/api/beszel/systemd/info") => {
            let user = require_auth(auth)?.clone();
            let q = parse_query(query);
            let system_id = q.get("system").map(String::as_str).unwrap_or("");
            let service = q.get("service").map(String::as_str).unwrap_or("");
            if system_id.is_empty() || service.is_empty() {
                return Err(ApiError::bad_request("Invalid system or service parameter"));
            }
            find_system_for_user(&state, &user, system_id).await?;
            let exists = sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM systemd_services WHERE system = ? AND name = ?",
            )
            .bind(system_id)
            .bind(service)
            .fetch_one(&state.db)
            .await
            .unwrap_or(0);
            if exists == 0 {
                return Err(ApiError::not_found());
            }
            Err(ApiError::not_found())
        }
        ("GET", "/api/beszel/systemd/logs") => {
            let user = require_auth(auth)?.clone();
            let q = parse_query(query);
            let system_id = q.get("system").map(String::as_str).unwrap_or("");
            let service = q.get("service").map(String::as_str).unwrap_or("");
            if system_id.is_empty() || service.is_empty() {
                return Err(ApiError::bad_request("Invalid system or service parameter"));
            }
            find_system_for_user(&state, &user, system_id).await?;
            let exists = sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM systemd_services WHERE system = ? AND name = ?",
            )
            .bind(system_id)
            .bind(service)
            .fetch_one(&state.db)
            .await
            .unwrap_or(0);
            if exists == 0 {
                return Err(ApiError::not_found());
            }
            let systems_col = state.find_collection("systems").ok_or_else(internal_err)?;
            let sys = load_record_by_id(&state.db, &systems_col, system_id)
                .await
                .map_err(|_| internal_err())?
                .ok_or_else(ApiError::not_found)?;
            let jl = sys
                .get_json("info")
                .get("jl")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !jl {
                return Ok(json_ok(json!({"logs": ""})));
            }
            Err(ApiError::internal(""))
        }
        ("GET", "/api/beszel/package-updates") => {
            let user = require_auth(auth)?.clone();
            let q = parse_query(query);
            let system_id = q.get("system").map(String::as_str).unwrap_or("");
            if system_id.is_empty() {
                return Err(ApiError::bad_request("Invalid system parameter"));
            }
            find_system_for_user(&state, &user, system_id).await?;
            Err(ApiError::not_found())
        }
        ("GET", "/api/beszel/proxmox/guest") => {
            let user = require_auth(auth)?.clone();
            let q = parse_query(query);
            let system_id = q.get("system").map(String::as_str).unwrap_or("");
            let vmid: u32 = q
                .get("vmid")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            if system_id.is_empty() || vmid == 0 {
                return Err(ApiError::bad_request("Invalid system or vmid parameter"));
            }
            find_system_for_user(&state, &user, system_id).await?;
            let guest_id = stable_hash_id(&[system_id, "pve", &vmid.to_string()]);
            if let Some(col) = state.find_collection("pve_guests") {
                if load_record_by_id(&state.db, &col, &guest_id)
                    .await
                    .map_err(|_| internal_err())?
                    .is_none()
                {
                    return Err(ApiError::not_found());
                }
            }
            Err(ApiError::not_found())
        }
        ("GET", "/api/beszel/containers/logs") | ("GET", "/api/beszel/containers/info") => {
            if get_env("CONTAINER_DETAILS").as_deref() == Some("false") {
                return Err(ApiError::not_found());
            }
            let _user = require_auth(auth)?.clone();
            let q = parse_query(query);
            let system_id = q.get("system").map(String::as_str).unwrap_or("");
            let container_id = q.get("container").map(String::as_str).unwrap_or("");
            if system_id.is_empty()
                || container_id.is_empty()
                || !container_id.chars().all(|c| c.is_ascii_hexdigit())
                || container_id.len() < 12
                || container_id.len() > 64
            {
                return Err(ApiError::bad_request(
                    "Invalid system or container parameter",
                ));
            }
            find_system_for_user(&state, &_user, system_id).await?;
            let short = &container_id[..12];
            let exists = sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM containers WHERE system = ? AND id = ?",
            )
            .bind(system_id)
            .bind(short)
            .fetch_one(&state.db)
            .await
            .unwrap_or(0);
            if exists == 0 {
                return Err(ApiError::not_found());
            }
            Err(ApiError::internal(""))
        }
        _ => Err(ApiError::not_found()),
    }
}

fn parse_json_value(body: &[u8]) -> Result<Value, serde_json::Error> {
    if body.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    serde_json::from_slice(body)
}

fn parse_json_object(body: &[u8]) -> ApiResultMap {
    match parse_json_value(body) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(ApiError::bad_request("Failed to read the submitted data")),
        Err(_) => Err(ApiError::bad_request("Failed to read the submitted data")),
    }
}

type ApiResultMap = Result<Map<String, Value>, ApiError>;

async fn create_first_user(state: &AppState, body: &[u8]) -> ApiResult {
    let data = match parse_json_value(body) {
        Ok(Value::Object(map)) => map,
        Ok(_) => return Ok(json_response(400, &json!({"err": "invalid character"}))),
        Err(err) => return Ok(json_response(400, &json!({"err": err.to_string()}))),
    };
    let email = data
        .get("email")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let password = data
        .get("password")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if email.is_empty() || password.is_empty() {
        return Ok(json_response(400, &json!({"err": "Bad request"})));
    }
    if password.len() > 72 {
        return Ok(json_response(
            400,
            &json!({"err": "Password must be less than 72 bytes."}),
        ));
    }
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&state.db)
        .await
        .unwrap_or(0);
    let superusers = sqlx::query_as::<_, (String,)>("SELECT email FROM _superusers")
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
    if total > 0
        || superusers.len() != 1
        || superusers.first().map(|s| s.0.as_str()) != Some("_@b.b")
    {
        return Ok(json_response(403, &json!({"err": "Forbidden"})));
    }
    let users_col = state.find_collection("users").ok_or_else(internal_err)?;
    let mut user = new_record(users_col.clone());
    user.id = users_col.generate_id();
    set_field(&mut user, "email", Value::String(email.clone()));
    set_field(&mut user, "password", Value::String(password.clone()));
    set_field(&mut user, "role", Value::String("admin".into()));
    set_field(&mut user, "verified", json!(true));
    let hash = bcrypt::hash(password.as_bytes(), 10).unwrap_or_default();
    set_field(&mut user, "password", Value::String(hash));
    apply_create_hooks(&mut user);
    if insert_record(&state.db, &user).await.is_err() {
        return Ok(json_response(500, &json!({"err": "failed to create user"})));
    }
    Ok(json_response(200, &json!({"msg": "User created"})))
}

async fn universal_token_inner(
    state: &AppState,
    user: &AuthUser,
    method: &str,
    query: &str,
    body: &[u8],
) -> ApiResult {
    if user.is_superuser() {
        return Err(ApiError::forbidden(
            "Superusers cannot use universal tokens",
        ));
    }
    let mut token = String::new();
    let mut enable: i32 = -1;
    let mut permanent: i32 = -1;
    if method == "POST" {
        let value = match parse_json_value(body) {
            Ok(v) => v,
            Err(_) => return Err(ApiError::bad_request("Invalid universal token request")),
        };
        let Some(obj) = value.as_object() else {
            return Err(ApiError::bad_request("Invalid universal token request"));
        };
        if let Some(v) = obj.get("token") {
            match v {
                Value::String(s) => token = s.clone(),
                Value::Null => {}
                _ => return Err(ApiError::bad_request("Invalid universal token request")),
            }
        }
        if let Some(v) = obj.get("enable") {
            match v.as_i64() {
                Some(n) if (i32::MIN as i64..=i32::MAX as i64).contains(&n) => enable = n as i32,
                Some(_) => {}
                None => {
                    if !v.is_null() {
                        return Err(ApiError::bad_request("Invalid universal token request"));
                    }
                }
            }
        }
        if let Some(v) = obj.get("permanent") {
            match v.as_i64() {
                Some(n) if (i32::MIN as i64..=i32::MAX as i64).contains(&n) => permanent = n as i32,
                Some(_) => {}
                None => {
                    if !v.is_null() {
                        return Err(ApiError::bad_request("Invalid universal token request"));
                    }
                }
            }
        }
    } else {
        let q = parse_query(query);
        token = q.get("token").cloned().unwrap_or_default();
        if let Some(v) = q.get("enable").and_then(|v| v.parse::<i32>().ok()) {
            enable = v;
        }
        if let Some(v) = q.get("permanent").and_then(|v| v.parse::<i32>().ok()) {
            permanent = v;
        }
    }

    let user_id = user.id().to_string();
    let col = state
        .find_collection("universal_tokens")
        .ok_or_else(internal_err)?;

    let find_permanent = || async {
        let row = sqlx::query("SELECT \"id\" FROM universal_tokens WHERE \"user\" = ? LIMIT 1")
            .bind(&user_id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
        if let Some(row) = row {
            let id: String = row.try_get(0).unwrap_or_default();
            load_record_by_id(&state.db, &col, &id).await.ok().flatten()
        } else {
            None
        }
    };
    let delete_permanent = || async {
        let _ = sqlx::query("DELETE FROM universal_tokens WHERE \"user\" = ?")
            .bind(&user_id)
            .execute(&state.db)
            .await;
    };

    if enable == 0 {
        {
            let mut map = state.ephemeral_tokens.lock().unwrap();
            map.retain(|_, v| v.user_id != user_id && v.expires_at > Instant::now());
        }
        delete_permanent().await;
        return Ok(json_ok(json!({
            "token": token,
            "active": false,
            "permanent": false,
        })));
    }

    if enable == 1 {
        if token.is_empty() {
            token = uuid::Uuid::new_v4().to_string();
        }
        if permanent == 1 {
            {
                let mut map = state.ephemeral_tokens.lock().unwrap();
                map.retain(|_, v| v.user_id != user_id && v.expires_at > Instant::now());
            }
            if let Some(mut rec) = find_permanent().await {
                set_field(&mut rec, "token", Value::String(token.clone()));
                update_record(&state.db, &rec)
                    .await
                    .map_err(|_| internal_err())?;
            } else {
                let mut rec = new_record(col.clone());
                rec.id = col.generate_id();
                set_field(&mut rec, "user", Value::String(user_id.clone()));
                set_field(&mut rec, "token", Value::String(token.clone()));
                apply_create_hooks(&mut rec);
                insert_record(&state.db, &rec)
                    .await
                    .map_err(|_| internal_err())?;
            }
            return Ok(json_ok(json!({
                "token": token,
                "active": true,
                "permanent": true,
            })));
        }
        delete_permanent().await;
        {
            let mut map = state.ephemeral_tokens.lock().unwrap();
            map.retain(|_, v| v.expires_at > Instant::now());
            map.insert(
                token.clone(),
                EphemeralToken {
                    user_id: user_id.clone(),
                    expires_at: Instant::now() + Duration::from_secs(3600),
                },
            );
        }
        return Ok(json_ok(json!({
            "token": token,
            "active": true,
            "permanent": false,
        })));
    }

    // Read current state
    if let Some(rec) = find_permanent().await {
        let db_token = rec.get_str("token");
        if token.is_empty() || token == db_token {
            return Ok(json_ok(json!({
                "token": db_token,
                "active": true,
                "permanent": true,
            })));
        }
        return Ok(json_ok(json!({
            "token": token,
            "active": false,
            "permanent": false,
        })));
    }
    if token.is_empty() {
        let mut map = state.ephemeral_tokens.lock().unwrap();
        map.retain(|_, v| v.expires_at > Instant::now());
        if let Some(existing) = map
            .iter()
            .find(|(_, v)| v.user_id == user_id)
            .map(|(k, _)| k.clone())
        {
            return Ok(json_ok(json!({
                "token": existing,
                "active": true,
                "permanent": false,
            })));
        }
        drop(map);
        token = uuid::Uuid::new_v4().to_string();
    }
    let active = {
        let mut map = state.ephemeral_tokens.lock().unwrap();
        map.retain(|_, v| v.expires_at > Instant::now());
        map.get(&token)
            .map(|v| v.user_id == user_id)
            .unwrap_or(false)
    };
    Ok(json_ok(json!({
        "token": token,
        "active": active,
        "permanent": false,
    })))
}

fn require_session_token<'a>(
    auth: &'a Option<AuthUser>,
    headers: &HeaderMap,
) -> Result<&'a AuthUser, ApiError> {
    let user = require_auth(auth)?;
    if user.collection.name != "users" {
        return Err(ApiError::forbidden("Only users can manage API keys"));
    }
    let token = token_from_headers(headers).unwrap_or_default();
    if token.is_empty() {
        return Err(ApiError::forbidden(
            "API keys can only be managed from a logged in session",
        ));
    }
    let claims = match verify_token_for_record(&user.record, &token) {
        Ok(c) => c,
        Err(_) => {
            return Err(ApiError::forbidden(
                "API keys can only be managed from a logged in session",
            ));
        }
    };
    if claims.id != user.record.id || claims.collection_id != user.collection.id {
        return Err(ApiError::forbidden(
            "API keys can only be managed from a logged in session",
        ));
    }
    if !claims.refreshable {
        return Err(ApiError::forbidden(
            "API keys can't be used to manage API keys",
        ));
    }
    Ok(user)
}

fn create_api_key(user: &AuthUser, body: &[u8]) -> ApiResult {
    let data = match parse_json_value(body) {
        Ok(Value::Object(map)) => map,
        _ => return Err(ApiError::bad_request("Invalid request body.")),
    };
    let duration = data.get("duration").and_then(Value::as_i64).unwrap_or(0);
    let no_expiry = data
        .get("noExpiry")
        .map(|v| match v {
            Value::Bool(b) => *b,
            _ => false,
        })
        .unwrap_or(false);
    const MIN: i64 = 3600;
    const MAX: i64 = 366 * 24 * 3600;
    const NO_EXPIRY: i64 = 100 * 365 * 24 * 3600;
    let duration_secs = if no_expiry {
        NO_EXPIRY
    } else {
        if duration < MIN || duration > MAX {
            return Err(ApiError::bad_request(
                "Duration must be between one hour and 366 days.",
            ));
        }
        duration
    };
    let token = create_static_token(&user.record, duration_secs)
        .map_err(|_| ApiError::internal("Failed to generate API key."))?;
    let expires = if no_expiry {
        String::new()
    } else {
        (Utc::now() + chrono::Duration::seconds(duration_secs))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string()
    };
    Ok(json_ok(json!({
        "token": token,
        "expires": expires,
    })))
}

async fn revoke_api_keys(state: &AppState, user: &AuthUser) -> ApiResult {
    let users_col = state.find_collection("users").ok_or_else(internal_err)?;
    let mut rec = load_record_by_id(&state.db, &users_col, user.id())
        .await
        .map_err(|_| internal_err())?
        .ok_or_else(ApiError::not_found)?;
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_";
    set_field(
        &mut rec,
        "tokenKey",
        Value::String(random_string(50, alphabet)),
    );
    apply_update_hooks(&mut rec);
    update_record(&state.db, &rec)
        .await
        .map_err(|_| ApiError::internal("Failed to revoke API keys."))?;
    let token = create_auth_token(&rec)
        .map_err(|_| ApiError::internal("Failed to generate auth token."))?;
    Ok(json_ok(json!({"token": token})))
}

async fn user_has_system(state: &AppState, user_id: &str, system_id: &str) -> bool {
    if share_all() {
        return true;
    }
    let Some(col) = state.find_collection("systems") else {
        return false;
    };
    match load_record_by_id(&state.db, &col, system_id).await {
        Ok(Some(rec)) => rec.get_string_slice("users").iter().any(|u| u == user_id),
        _ => false,
    }
}

async fn find_system_for_user(
    state: &AppState,
    user: &AuthUser,
    system_id: &str,
) -> Result<Record, ApiError> {
    let Some(col) = state.find_collection("systems") else {
        return Err(ApiError::not_found());
    };
    let Some(rec) = load_record_by_id(&state.db, &col, system_id)
        .await
        .map_err(|_| internal_err())?
    else {
        return Err(ApiError::not_found());
    };
    if !share_all() && !rec.get_string_slice("users").iter().any(|u| u == user.id()) {
        return Err(ApiError::not_found());
    }
    Ok(rec)
}

async fn upsert_user_alerts(state: &AppState, user: &AuthUser, body: &[u8]) -> ApiResult {
    let data = match parse_json_value(body) {
        Ok(Value::Object(map)) => map,
        _ => return Err(ApiError::bad_request("Bad data")),
    };
    let name = data
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let systems: Vec<String> = data
        .get("systems")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let overwrite = data
        .get("overwrite")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let min = data.get("min").and_then(Value::as_u64).unwrap_or(0);
    let value = data.get("value").and_then(Value::as_f64).unwrap_or(0.0);
    if user.id().is_empty() || name.is_empty() || systems.is_empty() || min > 255 {
        return Err(ApiError::bad_request("Bad data"));
    }
    let Some(alerts_col) = state.find_collection("alerts") else {
        return Err(internal_err());
    };
    let all = load_all_records(&state.db, &alerts_col)
        .await
        .map_err(|_| internal_err())?;
    for system_id in systems {
        if !user_has_system(state, user.id(), &system_id).await {
            continue;
        }
        let existing = all.iter().find(|r| {
            r.get_str("system") == system_id
                && r.get_str("name") == name
                && r.get_str("user") == user.id()
        });
        if existing.is_some() && !overwrite {
            continue;
        }
        if let Some(existing) = existing {
            let mut rec = existing.clone();
            set_field(&mut rec, "value", json_num(value));
            set_field(&mut rec, "min", json_num(min as f64));
            apply_update_hooks(&mut rec);
            update_record(&state.db, &rec)
                .await
                .map_err(|_| internal_err())?;
        } else {
            let mut rec = new_record(alerts_col.clone());
            rec.id = alerts_col.generate_id();
            set_field(&mut rec, "user", Value::String(user.id().to_string()));
            set_field(&mut rec, "system", Value::String(system_id));
            set_field(&mut rec, "name", Value::String(name.clone()));
            set_field(&mut rec, "value", json_num(value));
            set_field(&mut rec, "min", json_num(min as f64));
            set_field(&mut rec, "triggered", json!(false));
            apply_create_hooks(&mut rec);
            insert_record(&state.db, &rec)
                .await
                .map_err(|_| internal_err())?;
        }
    }
    Ok(json_ok(json!({"success": true})))
}

async fn delete_user_alerts(state: &AppState, user: &AuthUser, body: &[u8]) -> ApiResult {
    let data = match parse_json_value(body) {
        Ok(Value::Object(map)) => map,
        _ => return Err(ApiError::bad_request("Bad data")),
    };
    let name = data
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let systems: Vec<String> = data
        .get("systems")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    if user.id().is_empty() || name.is_empty() || systems.is_empty() {
        return Err(ApiError::bad_request("Bad data"));
    }
    let Some(alerts_col) = state.find_collection("alerts") else {
        return Err(internal_err());
    };
    let all = load_all_records(&state.db, &alerts_col)
        .await
        .map_err(|_| internal_err())?;
    let mut count = 0u64;
    for system_id in systems {
        if !user_has_system(state, user.id(), &system_id).await {
            continue;
        }
        if let Some(rec) = all.iter().find(|r| {
            r.get_str("system") == system_id
                && r.get_str("name") == name
                && r.get_str("user") == user.id()
        }) {
            delete_record(&state.db, &alerts_col, &rec.id)
                .await
                .map_err(|_| internal_err())?;
            count += 1;
        }
    }
    Ok(json_ok(json!({"success": true, "count": count})))
}

async fn agent_connect(state: &AppState, headers: &HeaderMap) -> ApiResult {
    let token = headers
        .get("x-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let version = headers
        .get("x-beszel")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if token.is_empty() || version.is_empty() || token.len() > 64 {
        return Ok(raw_response(400, None, Vec::new()));
    }
    let mut known = false;
    {
        let mut map = state.ephemeral_tokens.lock().unwrap();
        map.retain(|_, v| v.expires_at > Instant::now());
        if map.contains_key(token) {
            known = true;
        }
    }
    if !known {
        let count =
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM universal_tokens WHERE token = ?")
                .bind(token)
                .fetch_one(&state.db)
                .await
                .unwrap_or(0);
        if count > 0 {
            known = true;
        }
    }
    if !known {
        let count =
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM fingerprints WHERE token = ?")
                .bind(token)
                .fetch_one(&state.db)
                .await
                .unwrap_or(0);
        if count > 0 {
            known = true;
        }
    }
    if !known {
        return Ok(raw_response(
            401,
            Some("text/plain; charset=utf-8"),
            b"Invalid token".to_vec(),
        ));
    }
    if !valid_semver(version) {
        return Ok(raw_response(
            401,
            Some("text/plain; charset=utf-8"),
            b"Invalid agent version".to_vec(),
        ));
    }
    let upgrade = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !upgrade.eq_ignore_ascii_case("websocket") {
        return Ok(raw_response(
            500,
            Some("text/plain; charset=utf-8"),
            b"WebSocket upgrade failed".to_vec(),
        ));
    }
    // WebSocket transport is outside the recorded HTTP subset.
    Ok(raw_response(
        500,
        Some("text/plain; charset=utf-8"),
        b"WebSocket upgrade failed".to_vec(),
    ))
}

fn valid_semver(v: &str) -> bool {
    let core = v.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return false;
    }
    parts
        .iter()
        .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

fn yaml_scalar(s: &str) -> String {
    let needs_quote = s.is_empty()
        || s.starts_with(' ')
        || s.ends_with(' ')
        || s.contains(": ")
        || s.contains(" #")
        || s.starts_with([
            '-', '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%',
            '@', '`',
        ])
        || matches!(
            s.to_ascii_lowercase().as_str(),
            "true" | "false" | "null" | "~" | "yes" | "no" | "on" | "off"
        )
        || s.parse::<f64>().is_ok();
    if needs_quote {
        format!("'{}'", s.replace('\'', "''"))
    } else {
        s.to_string()
    }
}

async fn generate_yaml(state: &AppState) -> Result<String, sqlx::Error> {
    let systems_col = match state.find_collection("systems") {
        Some(c) => c,
        None => return Ok(String::new()),
    };
    let users_col = state.find_collection("users");
    let fingerprints_col = state.find_collection("fingerprints");
    let mut systems = load_all_records(&state.db, &systems_col).await?;
    systems.sort_by(|a, b| a.get_str("name").cmp(&b.get_str("name")));
    let users = match users_col {
        Some(col) => load_all_records(&state.db, &col).await?,
        None => Vec::new(),
    };
    let user_email: HashMap<String, String> = users
        .iter()
        .map(|u| (u.id.clone(), u.get_str("email")))
        .collect();
    let mut tokens: HashMap<String, String> = HashMap::new();
    if let Some(col) = fingerprints_col {
        for fp in load_all_records(&state.db, &col).await? {
            tokens.insert(fp.get_str("system"), fp.get_str("token"));
        }
    }
    let mut out = String::from(
        "# Values for port, users, token, and tags are optional.\n# Defaults are port 45876, the first created user, and a generated UUID token.\n\n",
    );
    if systems.is_empty() {
        out.push_str("systems: []\n");
        return Ok(out);
    }
    out.push_str("systems:\n");
    for (idx, system) in systems.iter().enumerate() {
        let name = system.get_str("name");
        let host = system.get_str("host");
        let port_raw = system.get_str("port");
        let port: u16 = port_raw.trim().parse::<u64>().unwrap_or(0) as u16;
        let token = tokens.get(&system.id).cloned().unwrap_or_default();
        let user_emails: Vec<String> = system
            .get_string_slice("users")
            .into_iter()
            .filter_map(|id| user_email.get(&id).cloned())
            .collect();
        let tags = system.get_string_slice("tags");
        out.push_str(if idx == 0 {
            "    - name: "
        } else {
            "    - name: "
        });
        out.push_str(&yaml_scalar(&name));
        out.push('\n');
        out.push_str(&format!("      host: {}\n", yaml_scalar(&host)));
        if port != 0 {
            out.push_str(&format!("      port: {port}\n"));
        }
        if !token.is_empty() {
            out.push_str(&format!("      token: {}\n", yaml_scalar(&token)));
        }
        if user_emails.is_empty() {
            out.push_str("      users: []\n");
        } else {
            out.push_str("      users:\n");
            for email in user_emails {
                out.push_str(&format!("        - {}\n", yaml_scalar(&email)));
            }
        }
        if !tags.is_empty() {
            out.push_str("      tags:\n");
            for tag in tags {
                out.push_str(&format!("        - {}\n", yaml_scalar(&tag)));
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// /api/collections routes

async fn handle_collections_api(
    state: Arc<AppState>,
    method: &str,
    path: &str,
    query: &str,
    auth: &Option<AuthUser>,
    body: &[u8],
) -> ApiResult {
    if path == "/api/collections" {
        require_superuser(auth)?;
        return Ok(json_ok(
            json!({"items": [], "page": 1, "perPage": 30, "totalItems": 0, "totalPages": 0}),
        ));
    }
    let segments: Vec<String> = path
        .trim_start_matches('/')
        .split('/')
        .map(crate::http::percent_decode)
        .collect();
    if segments.len() < 3 {
        return Err(ApiError::not_found());
    }
    let collection_param = &segments[2];
    match (segments.get(3).map(String::as_str), segments.len()) {
        (Some("records"), 4) => match method {
            "GET" => records_list(&state, auth, collection_param, query).await,
            "POST" => records_create(&state, auth, collection_param, body).await,
            _ => Err(ApiError::not_found()),
        },
        (Some("records"), 5) => {
            let id = &segments[4];
            match method {
                "GET" => records_view(&state, auth, collection_param, id, query).await,
                "PATCH" => records_update(&state, auth, collection_param, id, body).await,
                "DELETE" => records_delete(&state, auth, collection_param, id).await,
                _ => Err(ApiError::not_found()),
            }
        }
        (Some("auth-methods"), 4) => match method {
            "GET" => auth_methods(&state, collection_param),
            _ => Err(ApiError::not_found()),
        },
        (Some("auth-with-password"), 4) => match method {
            "POST" => auth_with_password(&state, collection_param, body).await,
            _ => Err(ApiError::not_found()),
        },
        (Some("auth-refresh"), 4) => match method {
            "POST" => auth_refresh(&state, auth, collection_param).await,
            _ => Err(ApiError::not_found()),
        },
        _ => Err(ApiError::not_found()),
    }
}

fn auth_methods(state: &AppState, collection_param: &str) -> ApiResult {
    let Some(col) = state.find_collection(collection_param) else {
        return Err(ApiError::not_found_message(
            "Missing or invalid auth collection context.",
        ));
    };
    if !col.is_auth() {
        return Err(ApiError::not_found_message(
            "Missing or invalid auth collection context.",
        ));
    }
    let password_enabled = col.password_auth_enabled();
    let identity_fields = if password_enabled {
        col.password_identity_fields()
    } else {
        Vec::new()
    };
    let otp_enabled = col.otp_enabled();
    let mfa_enabled = col.mfa_enabled();
    let email_password = password_enabled && identity_fields.iter().any(|f| f == "email");
    let username_password = password_enabled && identity_fields.iter().any(|f| f == "username");
    Ok(json_ok(json!({
        "password": {
            "identityFields": identity_fields,
            "enabled": password_enabled,
        },
        "oauth2": {
            "providers": [],
            "enabled": col.oauth2_enabled(),
        },
        "mfa": {
            "enabled": mfa_enabled,
            "duration": if mfa_enabled { col.mfa_duration() } else { 0 },
        },
        "otp": {
            "enabled": otp_enabled,
            "duration": if otp_enabled { col.otp_duration() } else { 0 },
        },
        "authProviders": [],
        "usernamePassword": username_password,
        "emailPassword": email_password,
    })))
}

fn looks_like_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !s.chars().any(char::is_whitespace)
}

async fn auth_with_password(state: &AppState, collection_param: &str, body: &[u8]) -> ApiResult {
    let Some(col) = state.find_collection(collection_param) else {
        return Err(ApiError::not_found_message(
            "Missing or invalid auth collection context.",
        ));
    };
    if !col.is_auth() {
        return Err(ApiError::not_found_message(
            "Missing or invalid auth collection context.",
        ));
    }
    if !col.password_auth_enabled() {
        return Err(ApiError::forbidden(
            "The collection is not configured to allow password authentication",
        ));
    }
    let value = if body.is_empty() {
        Value::Object(Map::new())
    } else {
        match serde_json::from_slice::<Value>(body) {
            Ok(v) => v,
            Err(_) => {
                return Err(ApiError::new(
                    400,
                    "An error occurred while loading the submitted data.",
                    json!({}),
                ));
            }
        }
    };
    let Some(obj) = value.as_object() else {
        return Err(ApiError::new(
            400,
            "An error occurred while loading the submitted data.",
            json!({}),
        ));
    };
    let get_str = |key: &str| -> Result<String, ApiError> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(String::new()),
            Some(Value::String(s)) => Ok(s.clone()),
            Some(_) => Err(ApiError::new(
                400,
                "An error occurred while loading the submitted data.",
                json!({}),
            )),
        }
    };
    let identity = get_str("identity")?;
    let password = get_str("password")?;
    let identity_field = get_str("identityField")?;

    let mut errors: Vec<(String, String, String)> = Vec::new();
    if identity.is_empty() {
        errors.push((
            "identity".into(),
            "validation_required".into(),
            "Cannot be blank".into(),
        ));
    } else if identity.chars().count() > 255 {
        errors.push((
            "identity".into(),
            "validation_length".into(),
            "Must be between 1 and 255 characters".into(),
        ));
    }
    if password.is_empty() {
        errors.push((
            "password".into(),
            "validation_required".into(),
            "Cannot be blank".into(),
        ));
    } else if password.chars().count() > 255 {
        errors.push((
            "password".into(),
            "validation_length".into(),
            "Must be between 1 and 255 characters".into(),
        ));
    }
    if !identity_field.is_empty()
        && !col
            .password_identity_fields()
            .iter()
            .any(|f| f == &identity_field)
    {
        errors.push((
            "identityField".into(),
            "validation_invalid_value".into(),
            "Invalid value".into(),
        ));
    }
    if !errors.is_empty() {
        return Err(ApiError::with_validation(
            "An error occurred while validating the submitted data.",
            validation_data(&errors),
        ));
    }

    let identity_fields = if identity_field.is_empty() {
        col.password_identity_fields()
    } else {
        vec![identity_field]
    };
    let mut found: Option<Record> = None;
    for field in &identity_fields {
        if field == "email" && !looks_like_email(&identity) {
            continue;
        }
        let has_field = col.field(field).is_some();
        if !has_field {
            continue;
        }
        let sql = format!(
            "SELECT \"id\" FROM {} WHERE {} = ? LIMIT 1",
            crate::db::quote_ident(&col.name),
            crate::db::quote_ident(field)
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(&identity)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
        if let Some(row) = row {
            let id: String = row.try_get(0).unwrap_or_default();
            if let Some(rec) = load_record_by_id(&state.db, &col, &id).await.ok().flatten() {
                found = Some(rec);
                break;
            }
        }
    }
    let Some(record) = found else {
        return Err(ApiError::new(400, "Failed to authenticate.", json!({})));
    };
    let hash = record.get_str("password");
    let ok = bcrypt::verify(password.as_bytes(), &hash).unwrap_or(false);
    if !ok {
        return Err(ApiError::new(400, "Failed to authenticate.", json!({})));
    }
    if let Some(rule) = &col.auth_rule {
        if rule.trim() == "verified=true" && !record.get_bool("verified") {
            return Err(ApiError::forbidden(
                "The request doesn't satisfy the collection requirements to authenticate.",
            ));
        }
    }
    let token = create_auth_token(&record)
        .map_err(|_| ApiError::internal("Failed to create auth token."))?;
    let record_value = public_record_value(&record, true);
    Ok(json_ok(json!({
        "record": record_value,
        "token": token,
    })))
}

async fn auth_refresh(
    state: &AppState,
    auth: &Option<AuthUser>,
    collection_param: &str,
) -> ApiResult {
    let user = require_auth(auth)?;
    let Some(col) = state.find_collection(collection_param) else {
        return Err(ApiError::not_found_message(
            "Missing or invalid auth collection context.",
        ));
    };
    if !col.is_auth() {
        return Err(ApiError::not_found_message(
            "Missing or invalid auth collection context.",
        ));
    }
    if user.collection.id != col.id {
        return Err(ApiError::forbidden(&format!(
            "The request requires auth record from {} collection.",
            user.collection.name
        )));
    }
    let record = load_record_by_id(&state.db, &col, user.id())
        .await
        .map_err(|_| internal_err())?
        .ok_or_else(ApiError::unauthorized)?;
    let token = create_auth_token(&record)
        .map_err(|_| ApiError::internal("Failed to create auth token."))?;
    Ok(json_ok(json!({
        "record": public_record_value(&record, true),
        "token": token,
    })))
}

// ---------------------------------------------------------------------------
// Record CRUD and permission rules

fn system_members_map(records: &[Record]) -> HashMap<String, Vec<String>> {
    records
        .iter()
        .map(|r| (r.id.clone(), r.get_string_slice("users")))
        .collect()
}

fn member_of(members: &HashMap<String, Vec<String>>, system_id: &str, user_id: &str) -> bool {
    if share_all() {
        return true;
    }
    members
        .get(system_id)
        .map(|users| users.iter().any(|u| u == user_id))
        .unwrap_or(false)
}

fn list_rule_allows(
    col: &Collection,
    auth: Option<&AuthUser>,
    rec: &Record,
    systems: &HashMap<String, Vec<String>>,
) -> bool {
    let Some(rule) = &col.list_rule else {
        return false;
    };
    if let Some(user) = auth {
        if user.is_superuser() {
            return true;
        }
    }
    if rule.is_empty() {
        return true;
    }
    let Some(user) = auth else {
        return false;
    };
    match col.name.as_str() {
        "users" => rec.id == user.id(),
        "systems" => share_all() || rec.get_string_slice("users").iter().any(|u| u == user.id()),
        "fingerprints" => {
            !user.is_readonly() && member_of(systems, &rec.get_str("system"), user.id())
        }
        "network_monitors"
        | "system_details"
        | "containers"
        | "container_stats"
        | "system_stats"
        | "systemd_services"
        | "network_monitor_stats"
        | "pve_stats"
        | "pve_guests"
        | "smart_devices"
        | "zfs_pools" => member_of(systems, &rec.get_str("system"), user.id()),
        "alerts" | "alerts_history" | "user_settings" | "quiet_hours" => {
            rec.get_str("user") == user.id()
        }
        _ => true,
    }
}

fn view_rule_allows(
    col: &Collection,
    auth: Option<&AuthUser>,
    rec: &Record,
    systems: &HashMap<String, Vec<String>>,
) -> bool {
    let Some(rule) = &col.view_rule else {
        return false;
    };
    if let Some(user) = auth {
        if user.is_superuser() {
            return true;
        }
    }
    if rule.is_empty() {
        return true;
    }
    let Some(user) = auth else {
        return false;
    };
    match col.name.as_str() {
        "users" => rec.id == user.id(),
        "systems" => share_all() || rec.get_string_slice("users").iter().any(|u| u == user.id()),
        "fingerprints" => {
            !user.is_readonly() && member_of(systems, &rec.get_str("system"), user.id())
        }
        "network_monitors" | "system_details" | "zfs_pools" | "smart_devices" => {
            member_of(systems, &rec.get_str("system"), user.id())
        }
        "quiet_hours" => rec.get_str("user") == user.id(),
        _ => true,
    }
}

fn delete_rule_allows(
    col: &Collection,
    auth: Option<&AuthUser>,
    rec: &Record,
    systems: &HashMap<String, Vec<String>>,
) -> bool {
    let Some(rule) = &col.delete_rule else {
        return false;
    };
    if let Some(user) = auth {
        if user.is_superuser() {
            return true;
        }
    }
    if rule.is_empty() {
        return true;
    }
    let Some(user) = auth else {
        return false;
    };
    match col.name.as_str() {
        "systems" => {
            !user.is_readonly()
                && (share_all() || rec.get_string_slice("users").iter().any(|u| u == user.id()))
        }
        "fingerprints" | "network_monitors" | "smart_devices" => {
            !user.is_readonly() && member_of(systems, &rec.get_str("system"), user.id())
        }
        "alerts" | "alerts_history" | "quiet_hours" => rec.get_str("user") == user.id(),
        _ => false,
    }
}

async fn records_list(
    state: &AppState,
    auth: &Option<AuthUser>,
    collection_param: &str,
    query: &str,
) -> ApiResult {
    let Some(col) = state.find_collection(collection_param) else {
        return Err(ApiError::not_found_message("Missing collection context."));
    };
    let is_superuser = is_super(auth);
    if col.list_rule.is_none() && !is_superuser {
        return Err(ApiError::only_superuser());
    }
    let all = load_all_records(&state.db, &col)
        .await
        .map_err(|_| internal_err())?;
    let systems = if let Some(systems_col) = state.find_collection("systems") {
        let recs = load_all_records(&state.db, &systems_col)
            .await
            .map_err(|_| internal_err())?;
        system_members_map(&recs)
    } else {
        HashMap::new()
    };
    let mut records: Vec<Record> = all
        .into_iter()
        .filter(|r| list_rule_allows(&col, auth.as_ref(), r, &systems))
        .collect();

    let params = parse_query(query);

    if let Some(filter) = params.get("filter").filter(|f| !f.is_empty()) {
        let expr = compile_filter(filter, &col).map_err(|_| ApiError::bad_request_bare())?;
        records.retain(|r| eval_filter(&expr, r));
    }

    if let Some(sort) = params.get("sort").filter(|s| !s.is_empty()) {
        let terms = parse_sort(sort).ok_or_else(ApiError::bad_request_bare)?;
        for (field, _) in &terms {
            if col.field(field).is_none() {
                return Err(ApiError::bad_request_bare());
            }
        }
        records.sort_by(|a, b| {
            for (field, desc) in &terms {
                let av = a.fields.get(field).cloned().unwrap_or(Value::Null);
                let bv = b.fields.get(field).cloned().unwrap_or(Value::Null);
                let ord = compare_sort_values(&av, &bv);
                if ord != std::cmp::Ordering::Equal {
                    return if *desc { ord.reverse() } else { ord };
                }
            }
            std::cmp::Ordering::Equal
        });
    }

    let page: usize = params
        .get("page")
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|v| *v >= 1)
        .map(|v| v as usize)
        .unwrap_or(1);
    let per_page: usize = params
        .get("perPage")
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|v| *v >= 1)
        .map(|v| v as usize)
        .unwrap_or(30);
    let total_items = records.len();
    let total_pages = if total_items == 0 {
        0
    } else {
        total_items.div_ceil(per_page)
    };
    let start = page.saturating_sub(1).saturating_mul(per_page);
    let items: Vec<Value> = records
        .into_iter()
        .skip(start)
        .take(per_page)
        .map(|rec| {
            let ignore_email = col.is_auth()
                && (is_superuser || auth.as_ref().map(|u| u.id() == rec.id).unwrap_or(false));
            // For auth records, owners see their own email.
            public_record_value(&rec, ignore_email)
        })
        .collect();
    Ok(json_ok(json!({
        "items": items,
        "page": page,
        "perPage": per_page,
        "totalItems": total_items,
        "totalPages": total_pages,
    })))
}

fn compare_sort_values(a: &Value, b: &Value) -> std::cmp::Ordering {
    match (a, b) {
        (Value::Null, Value::Null) => std::cmp::Ordering::Equal,
        (Value::Null, _) => std::cmp::Ordering::Less,
        (_, Value::Null) => std::cmp::Ordering::Greater,
        (Value::Number(_), Value::Number(_))
        | (Value::Number(_), Value::String(_))
        | (Value::String(_), Value::Number(_)) => {
            let an = crate::db::value_f64(a);
            let bn = crate::db::value_f64(b);
            an.partial_cmp(&bn).unwrap_or(std::cmp::Ordering::Equal)
        }
        (Value::Bool(x), Value::Bool(y)) => x.cmp(y),
        _ => crate::db::cast_string(a).cmp(&crate::db::cast_string(b)),
    }
}

fn ignore_email_for(col: &Collection, auth: &Option<AuthUser>, rec: &Record) -> bool {
    col.is_auth() && (is_super(auth) || auth.as_ref().map(|u| u.id() == rec.id).unwrap_or(false))
}

async fn records_view(
    state: &AppState,
    auth: &Option<AuthUser>,
    collection_param: &str,
    id: &str,
    _query: &str,
) -> ApiResult {
    let Some(col) = state.find_collection(collection_param) else {
        return Err(ApiError::not_found_message("Missing collection context."));
    };
    let is_superuser = is_super(auth);
    if col.view_rule.is_none() && !is_superuser {
        return Err(ApiError::only_superuser());
    }
    let Some(rec) = load_record_by_id(&state.db, &col, id)
        .await
        .map_err(|_| internal_err())?
    else {
        return Err(ApiError::not_found());
    };
    let systems = load_system_members(state).await?;
    if !is_superuser && !view_rule_allows(&col, auth.as_ref(), &rec, &systems) {
        return Err(ApiError::not_found());
    }
    Ok(json_ok(public_record_value(
        &rec,
        ignore_email_for(&col, auth, &rec),
    )))
}

async fn load_system_members(state: &AppState) -> Result<HashMap<String, Vec<String>>, ApiError> {
    if let Some(col) = state.find_collection("systems") {
        let recs = load_all_records(&state.db, &col)
            .await
            .map_err(|_| internal_err())?;
        Ok(system_members_map(&recs))
    } else {
        Ok(HashMap::new())
    }
}

async fn records_create(
    state: &AppState,
    auth: &Option<AuthUser>,
    collection_param: &str,
    body: &[u8],
) -> ApiResult {
    let Some(col) = state.find_collection(collection_param) else {
        return Err(ApiError::not_found_message("Missing collection context."));
    };
    let is_superuser = is_super(auth);
    if !is_superuser && col.create_rule.is_none() {
        return Err(ApiError::only_superuser());
    }
    let data = parse_json_object(body)?;
    let mut rec = new_record(col.clone());
    rec.id = col.generate_id();
    apply_input(&mut rec, &data);
    if rec.id.is_empty() {
        rec.id = col.generate_id();
    }

    // Systems tags validate hook (returns validation errors, not silent drops).
    if col.name == "systems" {
        let raw = rec.get_json("tags");
        let tags: Vec<String> = match raw {
            Value::Null => Vec::new(),
            Value::Array(items) => {
                let mut result = Vec::new();
                for item in items {
                    match item {
                        Value::String(s) => result.push(s),
                        _ => {
                            return Err(ApiError::with_validation(
                                "Failed to create record.",
                                validation_data(&[(
                                    "tags".into(),
                                    "validation_tags_invalid".into(),
                                    "Tags must be a list of strings.".into(),
                                )]),
                            ));
                        }
                    }
                }
                result
            }
            _ => {
                return Err(ApiError::with_validation(
                    "Failed to create record.",
                    validation_data(&[(
                        "tags".into(),
                        "validation_tags_invalid".into(),
                        "Tags must be a list of strings.".into(),
                    )]),
                ));
            }
        };
        match normalize_tags(tags) {
            Ok(normalized) => {
                set_field(
                    &mut rec,
                    "tags",
                    Value::Array(normalized.into_iter().map(Value::String).collect()),
                );
            }
            Err((code, message)) => {
                let fixed_code = match code {
                    "validation_tag_comma" => "validation_tag_comma",
                    "validation_tag_too_long" => "validation_tag_too_long",
                    "validation_too_many_tags" => "validation_too_many_tags",
                    _ => "validation_tags_invalid",
                };
                return Err(ApiError::with_validation(
                    "Failed to create record.",
                    validation_data(&[("tags".into(), fixed_code.into(), message.into())]),
                ));
            }
        }
    }

    if !is_superuser {
        let systems = load_system_members(state).await?;
        if !create_rule_allows(&col, auth, &rec, &systems) {
            return Err(ApiError::bad_request("Failed to create record"));
        }
    }

    // Network monitor validate hook (ipVersion / status code ranges).
    if col.name == "network_monitors" {
        let ip = rec.get_i64("ipVersion");
        if !(ip == 0 || ip == 4 || ip == 6) || ip < 0 || ip > 255 {
            return Err(ApiError::bad_request("Failed to create record"));
        }
        if !validate_status_codes(&rec.get_str("statusCodes")) {
            return Err(ApiError::bad_request("Failed to create record"));
        }
    }

    apply_create_hooks(&mut rec);
    // Systems tags hook runs after field normalization too.
    if col.name == "systems" {
        if let Value::Array(items) = rec.get_json("tags") {
            let tags: Vec<String> = items
                .into_iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect();
            if let Ok(normalized) = normalize_tags(tags) {
                set_field(
                    &mut rec,
                    "tags",
                    Value::Array(normalized.into_iter().map(Value::String).collect()),
                );
            }
        }
    }

    let mut errors = validate_record_fields(&state.db, &state.collections, &rec)
        .await
        .map_err(|_| internal_err())?;
    let unique = validate_unique(&state.db, &rec, "")
        .await
        .map_err(|_| internal_err())?;
    errors.extend(unique);
    if !errors.is_empty() {
        return Err(ApiError::with_validation(
            "Failed to create record.",
            validation_data(&errors),
        ));
    }
    insert_record(&state.db, &rec)
        .await
        .map_err(|_| ApiError::bad_request("Failed to create record."))?;
    Ok(json_ok(public_record_value(&rec, false)))
}

fn validate_status_codes(spec: &str) -> bool {
    if spec.is_empty() {
        return true;
    }
    let mut ok = true;
    for entry in spec.split(',') {
        let valid_entry = if let Some((low, high)) = entry.split_once('-') {
            match (low.parse::<u32>(), high.parse::<u32>()) {
                (Ok(l), Ok(h)) => l <= h && (100..=599).contains(&l) && (100..=599).contains(&h),
                _ => false,
            }
        } else {
            match entry.parse::<u32>() {
                Ok(n) => (100..=599).contains(&n),
                Err(_) => false,
            }
        };
        ok &= valid_entry;
    }
    ok
}

fn create_rule_allows(
    col: &Collection,
    auth: &Option<AuthUser>,
    rec: &Record,
    systems: &HashMap<String, Vec<String>>,
) -> bool {
    let Some(rule) = &col.create_rule else {
        return false;
    };
    if let Some(user) = auth {
        if user.is_superuser() {
            return true;
        }
    }
    if rule.is_empty() {
        return true;
    }
    let Some(user) = auth else {
        return false;
    };
    match col.name.as_str() {
        "systems" => {
            if user.is_readonly() {
                return false;
            }
            if user.is_admin() {
                return true;
            }
            let users = rec.get_string_slice("users");
            users.len() == 1 && users.contains(&user.id().to_string())
        }
        "fingerprints" | "network_monitors" => {
            !user.is_readonly() && member_of(systems, &rec.get_str("system"), user.id())
        }
        "alerts" => {
            rec.get_str("user") == user.id()
                && (share_all() || member_of(systems, &rec.get_str("system"), user.id()))
        }
        "user_settings" | "quiet_hours" => rec.get_str("user") == user.id(),
        _ => true,
    }
}

fn update_rule_allows(
    col: &Collection,
    auth: &Option<AuthUser>,
    existing: &Record,
    updated: &Record,
    systems: &HashMap<String, Vec<String>>,
) -> bool {
    let Some(rule) = &col.update_rule else {
        return false;
    };
    if let Some(user) = auth {
        if user.is_superuser() {
            return true;
        }
    }
    if rule.is_empty() {
        return true;
    }
    let Some(user) = auth else {
        return false;
    };
    match col.name.as_str() {
        "systems" => {
            if user.is_readonly() {
                return false;
            }
            let is_member = share_all()
                || existing
                    .get_string_slice("users")
                    .iter()
                    .any(|u| u == user.id());
            if !is_member {
                return false;
            }
            let users_changed =
                existing.get_string_slice("users") != updated.get_string_slice("users");
            !users_changed || user.is_admin()
        }
        "fingerprints" => {
            !user.is_readonly()
                && member_of(systems, &existing.get_str("system"), user.id())
                && existing.get_str("system") == updated.get_str("system")
        }
        "network_monitors" => {
            !user.is_readonly() && member_of(systems, &existing.get_str("system"), user.id())
        }
        "alerts" => {
            existing.get_str("user") == user.id()
                && existing.get_str("user") == updated.get_str("user")
                && existing.get_str("system") == updated.get_str("system")
                && (share_all() || member_of(systems, &existing.get_str("system"), user.id()))
        }
        "user_settings" | "quiet_hours" => {
            existing.get_str("user") == user.id()
                && existing.get_str("user") == updated.get_str("user")
        }
        _ => true,
    }
}

async fn records_update(
    state: &AppState,
    auth: &Option<AuthUser>,
    collection_param: &str,
    id: &str,
    body: &[u8],
) -> ApiResult {
    let Some(col) = state.find_collection(collection_param) else {
        return Err(ApiError::not_found_message("Missing collection context."));
    };
    let is_superuser = is_super(auth);
    if !is_superuser && col.update_rule.is_none() {
        return Err(ApiError::only_superuser());
    }
    let Some(existing) = load_record_by_id(&state.db, &col, id)
        .await
        .map_err(|_| internal_err())?
    else {
        return Err(ApiError::not_found());
    };
    let data = parse_json_object(body)?;
    let mut rec = existing.clone();
    apply_input(&mut rec, &data);
    rec.id = existing.id.clone();
    if !is_superuser {
        let systems = load_system_members(state).await?;
        if !update_rule_allows(&col, auth, &existing, &rec, &systems) {
            return Err(ApiError::not_found());
        }
    }
    apply_update_hooks(&mut rec);
    let mut errors = validate_record_fields(&state.db, &state.collections, &rec)
        .await
        .map_err(|_| internal_err())?;
    let unique = validate_unique(&state.db, &rec, &existing.id)
        .await
        .map_err(|_| internal_err())?;
    errors.extend(unique);
    if !errors.is_empty() {
        return Err(ApiError::with_validation(
            "Failed to update record.",
            validation_data(&errors),
        ));
    }
    update_record(&state.db, &rec)
        .await
        .map_err(|_| ApiError::bad_request("Failed to update record."))?;
    Ok(json_ok(public_record_value(&rec, false)))
}

async fn records_delete(
    state: &AppState,
    auth: &Option<AuthUser>,
    collection_param: &str,
    id: &str,
) -> ApiResult {
    let Some(col) = state.find_collection(collection_param) else {
        return Err(ApiError::not_found_message("Missing collection context."));
    };
    let is_superuser = is_super(auth);
    if !is_superuser && col.delete_rule.is_none() {
        return Err(ApiError::only_superuser());
    }
    let Some(rec) = load_record_by_id(&state.db, &col, id)
        .await
        .map_err(|_| internal_err())?
    else {
        return Err(ApiError::not_found());
    };
    if !is_superuser {
        let systems = load_system_members(state).await?;
        if !delete_rule_allows(&col, auth.as_ref(), &rec, &systems) {
            return Err(ApiError::not_found());
        }
    }
    delete_record(&state.db, &col, id)
        .await
        .map_err(|_| internal_err())?;
    Ok(empty_response(204))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sort_comparator_orders_numbers_and_strings() {
        use std::cmp::Ordering;
        assert_eq!(compare_sort_values(&json!(2), &json!(10)), Ordering::Less);
        assert_eq!(
            compare_sort_values(&json!("a"), &json!("b")),
            Ordering::Less
        );
        assert_eq!(compare_sort_values(&json!(5), &json!(5)), Ordering::Equal);
        assert_eq!(
            compare_sort_values(&Value::Null, &json!("a")),
            Ordering::Less
        );
    }

    #[test]
    fn yaml_scalar_quotes_specials() {
        assert_eq!(yaml_scalar("Test Server"), "Test Server");
        assert_eq!(yaml_scalar("true"), "'true'");
        assert_eq!(yaml_scalar("a: b"), "'a: b'");
    }
}
