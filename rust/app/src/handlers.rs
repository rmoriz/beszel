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
use crate::filters::{FilterCtx, compile_filter, eval_filter_with_ctx};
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
    if req.method() == axum::http::Method::GET && req.uri().path() == "/api/beszel/agent-connect" {
        return crate::agent_ws::handle_agent_connect(state, req).await;
    }
    let remote_ip = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|info| info.0.ip().to_string())
        .unwrap_or_default();
    let method = req.method().as_str().to_ascii_uppercase();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let headers = req.headers().clone();
    let body = match axum::body::to_bytes(req.into_body(), 32 * 1024 * 1024).await {
        Ok(bytes) => bytes.to_vec(),
        Err(_) => {
            return ApiError::new(413, "Request entity too large", json!({})).into_response();
        }
    };
    match dispatch(state, method, path, query, headers, body, &remote_ip).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn find_user_by_email(state: &AppState, email: &str) -> Option<AuthUser> {
    if email.is_empty() {
        return None;
    }
    let col = state.find_collection("users")?;
    let sql = "SELECT \"id\" FROM users WHERE \"email\" = ? LIMIT 1";
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(email)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()?;
    let id: String = row.try_get(0).ok()?;
    let record = load_record_by_id(&state.db, &col, &id).await.ok()??;
    Some(AuthUser {
        collection: col,
        record,
    })
}

fn trust_proxy_matches(remote_ip: &str, entries: &str) -> bool {
    let list: Vec<String> = entries.split(',').map(|s| s.trim().to_string()).collect();
    crate::util::ip_in_list(remote_ip, &list)
}

async fn auto_login_email(
    state: &AppState,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    remote_ip: &str,
) -> Option<String> {
    let _ = (state, method, path);
    if let Some(email) = get_env("AUTO_LOGIN").filter(|v| !v.is_empty()) {
        return Some(email);
    }
    let header_name = get_env("TRUSTED_AUTH_HEADER").filter(|v| !v.is_empty())?;
    if let Some(trusted) = get_env("TRUSTED_PROXY_IPS").filter(|v| !v.is_empty())
        && !trust_proxy_matches(remote_ip, &trusted)
    {
        return None;
    }
    headers
        .get(header_name.as_str())
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch(
    state: Arc<AppState>,
    method: String,
    path: String,
    query: String,
    headers: HeaderMap,
    body: Vec<u8>,
    remote_ip: &str,
) -> ApiResult {
    if path.starts_with("/api/files/") && path != "/api/files/token" && method == "GET" {
        let lenient_auth = authenticate(&state.db, &state, &headers)
            .await
            .ok()
            .flatten();
        return crate::files::serve_file(&state, &lenient_auth, &path, &query).await;
    }
    if path == "/mcp" {
        if !crate::mcp::is_enabled() {
            return Err(ApiError::not_found());
        }
        let lenient_auth = authenticate(&state.db, &state, &headers)
            .await
            .ok()
            .flatten();
        return crate::mcp::handle_http(&state, &method, &headers, &lenient_auth, &body).await;
    }
    let mut headers = headers;
    let mut auth = authenticate(&state.db, &state, &headers).await?;
    if auth.is_none()
        && let Some(email) = auto_login_email(&state, &headers, &method, &path, remote_ip).await
        && let Some(user) = find_user_by_email(&state, &email).await
    {
        if path == "/api/collections/users/auth-refresh"
            && method == "POST"
            && let Ok(token) = create_auth_token(&user.record)
            && let Ok(value) = header::HeaderValue::from_str(&token)
        {
            headers.insert(header::AUTHORIZATION, value);
        }
        auth = Some(user);
    }

    if method == "OPTIONS" {
        return Ok(empty_response(204));
    }

    if path == "/api/" || path.starts_with("/api/") {
        let mut labels: Vec<String> = Vec::new();
        let segments: Vec<String> = path
            .trim_start_matches('/')
            .split('/')
            .map(crate::http::percent_decode)
            .collect();
        if segments.len() >= 4
            && segments[0] == "api"
            && segments[1] == "collections"
            && let Some(col) = state.find_collection(&segments[2])
        {
            let mut tags: Vec<&str> = Vec::new();
            match segments[3].as_str() {
                "auth-methods" => tags.push("listAuthMethods"),
                "auth-refresh" => tags.push("authRefresh"),
                "auth-with-password" => {
                    tags.extend(["authWithPassword", "auth"]);
                }
                "auth-with-oauth2" => {
                    tags.extend(["authWithOAuth2", "auth"]);
                }
                "request-otp" => tags.push("requestOTP"),
                "auth-with-otp" => {
                    tags.extend(["authWithOTP", "auth"]);
                }
                "request-password-reset" => tags.push("requestPasswordReset"),
                "confirm-password-reset" => tags.push("confirmPasswordReset"),
                "request-verification" => tags.push("requestVerification"),
                "confirm-verification" => tags.push("confirmVerification"),
                "request-email-change" => tags.push("requestEmailChange"),
                "confirm-email-change" => tags.push("confirmEmailChange"),
                "records" => match (method.as_str(), segments.len()) {
                    ("GET", 4) => tags.push("listRecords"),
                    ("POST", 4) => tags.push("createRecord"),
                    ("GET", 5) => tags.push("viewRecord"),
                    ("PATCH", 5) => tags.push("updateRecord"),
                    ("DELETE", 5) => tags.push("deleteRecord"),
                    _ => {}
                },
                _ => {}
            }
            for tag in &tags {
                labels.push(format!("{}:{}", col.name, tag));
            }
            for tag in &tags {
                labels.push(format!("*:{}", tag));
            }
        }
        labels.push(format!("{} {}", method, path));
        labels.push(path.clone());
        if !state.enforce_rate_limit(&labels, &auth, remote_ip) {
            return Err(ApiError::new(429, "", json!({})));
        }
    }

    if path == "/api/realtime" {
        return match method.as_str() {
            "GET" => Ok(realtime_connect(state, auth)),
            "POST" => realtime_subscribe(&state, auth, &body).await,
            _ => Err(ApiError::not_found()),
        };
    }

    if method == "GET" && path == "/api/health" {
        return Ok(json_ok(json!({
            "message": "API is healthy.",
            "code": 200,
            "data": {}
        })));
    }

    if path == "/api/backups" || path.starts_with("/api/backups/") {
        return crate::backups::handle(&state, &method, &path, &query, &headers, &auth, &body)
            .await;
    }

    if path == "/api/collections" || path.starts_with("/api/collections/") {
        return handle_collections_api(
            state, &method, &path, &query, &headers, &auth, &body, remote_ip,
        )
        .await;
    }

    if path == "/api/files/token" {
        if method != "POST" {
            return Err(ApiError::not_found());
        }
        return crate::files::issue_file_token(&auth);
    }

    if path == "/api/settings" || path.starts_with("/api/settings/") {
        require_superuser(&auth)?;
        return Ok(json_ok(json!({})));
    }

    if path == "/api/batch" {
        if method != "POST" {
            return Err(ApiError::not_found());
        }
        return handle_batch(&state, &headers, &auth, &body, remote_ip).await;
    }

    if path == "/api/beszel" || path.starts_with("/api/beszel/") {
        return handle_beszel_api(state, &method, &path, &query, &headers, &auth, &body).await;
    }

    if path == "/api/oauth2-redirect" || path == "/api/oauth2-redirect/confirm" {
        return crate::auth_flows::oauth2_redirect(&state, &method, &path, &query, &body).await;
    }

    if path.starts_with("/api/") {
        return Err(ApiError::not_found());
    }

    if method != "GET" && method != "HEAD" {
        return Err(ApiError::not_found());
    }

    handle_static(&state, &path)
}

fn realtime_connect(state: Arc<AppState>, auth: Option<AuthUser>) -> Response<Body> {
    let connected = state.realtime.connect(auth);
    let client_id = connected.id.clone();
    let hub = state.realtime.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        ticker.tick().await;
        loop {
            ticker.tick().await;
            if hub.expire_if_stale(&client_id, 5 * 60, 30 * 60) {
                break;
            }
        }
    });
    crate::realtime::sse_response(connected)
}

async fn realtime_subscribe(
    state: &Arc<AppState>,
    auth: Option<AuthUser>,
    body: &[u8],
) -> ApiResult {
    let data = parse_json_object(body)?;
    let client_id = data
        .get("clientId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if client_id.is_empty() || client_id.len() > 255 {
        return Err(ApiError::bad_request("Invalid client id"));
    }
    let subscriptions: Vec<String> = data
        .get("subscriptions")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();
    if subscriptions.len() > 1000 || subscriptions.iter().any(|s| s.len() > 2500) {
        return Err(ApiError::bad_request("Invalid subscriptions"));
    }
    // Beszel validates custom rt_metrics targets: system must exist and be accessible.
    for raw in &subscriptions {
        let sub = crate::realtime::parse_subscription(raw);
        if sub.collection == "rt_metrics" {
            let system_id = sub.query.get("system").cloned().unwrap_or_default();
            if system_id.is_empty() {
                return Err(ApiError::not_found());
            }
            let Some(systems_col) = state.find_collection("systems") else {
                return Err(ApiError::not_found());
            };
            let Some(rec) = load_record_by_id(&state.db, &systems_col, &system_id)
                .await
                .map_err(|_| internal_err())?
            else {
                return Err(ApiError::not_found());
            };
            if !evaluate_rule(
                state,
                &systems_col,
                systems_col.list_rule.as_deref(),
                &rec,
                auth.as_ref(),
                "GET",
                None,
                None,
            )
            .await
            {
                return Err(ApiError::not_found());
            }
        }
    }
    let raw_subscriptions = subscriptions.clone();
    match state
        .realtime
        .set_subscriptions(&client_id, auth, subscriptions)
    {
        Ok(()) => {
            for raw in raw_subscriptions {
                if raw.starts_with("rt_metrics") {
                    let sub = crate::realtime::parse_subscription(&raw);
                    if let Some(system_id) = sub.query.get("system").cloned()
                        && !system_id.is_empty()
                    {
                        spawn_rt_metrics_worker(state.clone(), raw, system_id);
                    }
                }
            }
            Ok(empty_response(204))
        }
        Err(crate::realtime::RealtimeError::NotFound) => {
            Err(ApiError::not_found_message("Missing or invalid client id."))
        }
        Err(crate::realtime::RealtimeError::Forbidden) => Err(ApiError::forbidden(
            "The current and the previous request authorization don't match.",
        )),
    }
}

static RT_METRICS_WORKERS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashSet<String>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashSet::new()));

fn spawn_rt_metrics_worker(state: Arc<AppState>, raw: String, system_id: String) {
    {
        let Ok(mut workers) = RT_METRICS_WORKERS.lock() else {
            return;
        };
        if !workers.insert(raw.clone()) {
            return;
        }
    }
    tokio::spawn(async move {
        loop {
            if !state.realtime.has_raw_subscription(&raw) {
                break;
            }
            let request_data = crate::agent_ws::json_to_cbor(&json!({"0": 1000, "1": false})).ok();
            let ctx = crate::agent_ws::RequestCtx::from_state(&state);
            if let Ok(bytes) = crate::agent_ws::request_with_fallback_ctx(
                &ctx,
                &system_id,
                crate::agent_ws::ACTION_GET_DATA,
                request_data,
                Duration::from_secs(2),
            )
            .await
                && let Ok(payload) = crate::agent_ws::combined_data_to_json(&bytes)
            {
                let members: Vec<String> = if let Some(col) = state.find_collection("systems") {
                    load_record_by_id(&state.db, &col, &system_id)
                        .await
                        .ok()
                        .flatten()
                        .map(|rec| rec.get_string_slice("users"))
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                let share = share_all();
                state.realtime.broadcast_topic(&raw, &payload, move |auth| {
                    let Some(user) = auth else {
                        return false;
                    };
                    user.is_superuser() || share || members.iter().any(|id| id == user.id())
                });
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        if let Ok(mut workers) = RT_METRICS_WORKERS.lock() {
            workers.remove(&raw);
        }
    });
}

async fn broadcast_record_change(
    state: &AppState,
    action: &str,
    col: &Arc<Collection>,
    rec: &Record,
) {
    let systems = load_system_members(state).await.unwrap_or_default();
    let record_value = public_record_value(rec, false);
    let collection = Arc::clone(col);
    state.realtime.broadcast_record(
        action,
        col,
        &col.name,
        &col.id,
        &rec.id,
        &record_value,
        |client_auth, wildcard| {
            if wildcard {
                list_rule_allows(&collection, client_auth.as_ref(), rec, &systems)
            } else {
                view_rule_allows(&collection, client_auth.as_ref(), rec, &systems)
            }
        },
    );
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

struct BatchConfig {
    enabled: bool,
    max_requests: usize,
    max_body_size: usize,
}

async fn load_batch_config(pool: &sqlx::SqlitePool) -> BatchConfig {
    let mut cfg = BatchConfig {
        enabled: true,
        max_requests: 100,
        max_body_size: 1024 * 1024,
    };
    let raw: Option<String> =
        sqlx::query_scalar("SELECT CAST(value AS TEXT) FROM _params WHERE id = 'settings'")
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    if let Some(raw) = raw
        && let Ok(Value::Object(settings)) = serde_json::from_str::<Value>(&raw)
        && let Some(batch) = settings.get("batch").and_then(Value::as_object)
    {
        if let Some(v) = batch.get("enabled").and_then(Value::as_bool) {
            cfg.enabled = v;
        }
        if let Some(v) = batch.get("maxRequests").and_then(Value::as_i64)
            && v > 0
        {
            cfg.max_requests = v as usize;
        }
        if let Some(v) = batch.get("maxBodySize").and_then(Value::as_i64)
            && v > 0
        {
            cfg.max_body_size = v as usize;
        }
    }
    cfg
}

fn batch_error(index: usize, api_err: ApiError) -> ApiError {
    let response = json!({
        "data": api_err.data,
        "message": api_err.message,
        "status": api_err.status.as_u16(),
    });
    let data = json!({
        "requests": {
            index.to_string(): {
                "code": "batch_request_failed",
                "message": "Batch request failed.",
                "response": response,
            }
        }
    });
    ApiError::with_validation("Batch transaction failed.", data)
}

async fn handle_batch(
    state: &Arc<AppState>,
    base_headers: &HeaderMap,
    auth: &Option<AuthUser>,
    body: &[u8],
    remote_ip: &str,
) -> ApiResult {
    let cfg = load_batch_config(&state.db).await;
    if !cfg.enabled {
        return Err(ApiError::forbidden("Batch requests are not allowed."));
    }
    if body.len() > cfg.max_body_size {
        return Err(ApiError::new(413, "Request entity too large", json!({})));
    }
    let value: Value = serde_json::from_slice(body)
        .map_err(|_| ApiError::bad_request("Failed to read the submitted batch data."))?;
    let Some(root) = value.as_object() else {
        return Err(ApiError::bad_request(
            "Failed to read the submitted batch data.",
        ));
    };
    let Some(requests_val) = root.get("requests") else {
        return Err(ApiError::with_validation(
            "Invalid batch request data.",
            json!({"requests": {"code": "validation_required", "message": "Cannot be blank."}}),
        ));
    };
    let Some(requests) = requests_val.as_array() else {
        return Err(ApiError::bad_request(
            "Failed to read the submitted batch data.",
        ));
    };
    if requests.len() > cfg.max_requests {
        return Err(ApiError::with_validation(
            "Invalid batch request data.",
            json!({"requests": {"code": "validation_length_too_long", "message": format!("Must be no more than {} items.", cfg.max_requests)}}),
        ));
    }
    struct BatchItem {
        method: String,
        url: String,
        body: Option<Map<String, Value>>,
        headers: Map<String, Value>,
    }
    let mut items: Vec<BatchItem> = Vec::new();
    let mut item_errors: Map<String, Value> = Map::new();
    for (idx, item) in requests.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            item_errors.insert(
                idx.to_string(),
                json!({"code": "validation_invalid", "message": "Must be a valid object."}),
            );
            continue;
        };
        let mut errors = Map::new();
        let method = obj.get("method").and_then(Value::as_str).unwrap_or("");
        if method.is_empty() {
            errors.insert(
                "method".into(),
                json!({"code": "validation_required", "message": "Cannot be blank."}),
            );
        } else if !matches!(method, "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
            errors.insert(
                "method".into(),
                json!({"code": "validation_in_invalid", "message": "Must be one of: GET, POST, PUT, PATCH, DELETE."}),
            );
        }
        let url = obj.get("url").and_then(Value::as_str).unwrap_or("");
        if url.is_empty() {
            errors.insert(
                "url".into(),
                json!({"code": "validation_required", "message": "Cannot be blank."}),
            );
        } else if url.chars().count() > 2000 {
            errors.insert(
                "url".into(),
                json!({"code": "validation_length_too_long", "message": "Must be no more than 2000 characters."}),
            );
        }
        if !errors.is_empty() {
            item_errors.insert(idx.to_string(), Value::Object(errors));
            continue;
        }
        items.push(BatchItem {
            method: method.to_string(),
            url: url.to_string(),
            body: obj.get("body").and_then(Value::as_object).cloned(),
            headers: obj
                .get("headers")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default(),
        });
    }
    if !item_errors.is_empty() {
        return Err(ApiError::with_validation(
            "Invalid batch request data.",
            json!({"requests": Value::Object(item_errors)}),
        ));
    }

    type ResolvedBatchItem = (
        String,
        String,
        Option<Map<String, Value>>,
        Map<String, Value>,
    );
    // Validate allowed actions and resolve PUT upserts before starting the tx.
    let mut resolved: Vec<ResolvedBatchItem> = Vec::new();
    for (idx, item) in items.into_iter().enumerate() {
        let (path, query) = match item.url.split_once('?') {
            Some((p, q)) => (p.to_string(), q.to_string()),
            None => (item.url.clone(), String::new()),
        };
        let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let valid_prefix =
            segments.len() >= 4 && segments[0] == "api" && segments[1] == "collections";
        let mut method = item.method.clone();
        let mut final_path = path.clone();
        let mut final_body = item.body.clone();
        let mut allowed = valid_prefix;
        if allowed {
            let collection = segments[2];
            allowed = match (segments[3], segments.len(), item.method.as_str()) {
                ("records", 4, "POST") => true,
                ("records", 4, "PUT") => {
                    let id = final_body
                        .as_ref()
                        .and_then(|b| b.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if !id.is_empty() {
                        if let Some(col) = state.find_collection(collection) {
                            let exists = load_record_by_id(&state.db, &col, &id)
                                .await
                                .ok()
                                .flatten()
                                .is_some();
                            if exists {
                                method = "PATCH".into();
                                final_path = format!("/api/collections/{collection}/records/{id}");
                            } else {
                                method = "POST".into();
                            }
                        } else {
                            allowed = false;
                        }
                    }
                    allowed
                }
                ("records", 5, "PATCH") | ("records", 5, "DELETE") => {
                    let id = segments[4];
                    !id.is_empty()
                }
                _ => false,
            };
        }
        if !allowed {
            let response_err = ApiError::new(400, "", json!({}));
            return Err(batch_error(idx, response_err));
        }
        if method == "DELETE" {
            final_body = None;
        }
        resolved.push((
            method,
            format!(
                "{final_path}{}",
                if query.is_empty() {
                    String::new()
                } else {
                    format!("?{query}")
                }
            ),
            final_body,
            item.headers,
        ));
    }

    sqlx::query("BEGIN IMMEDIATE")
        .execute(&state.db)
        .await
        .map_err(|_| ApiError::internal("Batch transaction failed."))?;
    let mut results: Vec<Value> = Vec::new();
    for (idx, (method, url, item_body, item_headers)) in resolved.into_iter().enumerate() {
        let (path, query) = match url.split_once('?') {
            Some((p, q)) => (p.to_string(), q.to_string()),
            None => (url.clone(), String::new()),
        };
        let mut headers = base_headers.clone();
        headers.remove(header::CONTENT_TYPE);
        headers.insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/json"),
        );
        for (k, v) in &item_headers {
            if k.eq_ignore_ascii_case("authorization") {
                continue;
            }
            if let (Ok(name), Some(value)) =
                (header::HeaderName::from_bytes(k.as_bytes()), v.as_str())
                && let Ok(val) = header::HeaderValue::from_str(value)
            {
                headers.insert(name, val);
            }
        }
        let body_bytes = match &item_body {
            Some(map) => serde_json::to_vec(&Value::Object(map.clone())).unwrap_or_default(),
            None => Vec::new(),
        };
        let outcome = Box::pin(dispatch(
            state.clone(),
            method,
            path,
            query,
            headers,
            body_bytes,
            remote_ip,
        ))
        .await;
        let resp = match outcome {
            Ok(resp) => resp,
            Err(err) => {
                let response_err = err.clone();
                let _ = sqlx::query("ROLLBACK").execute(&state.db).await;
                return Err(batch_error(idx, response_err));
            }
        };
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap_or_default();
        if status >= 400 {
            let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            let api_err = ApiError::new(
                status,
                parsed.get("message").and_then(Value::as_str).unwrap_or(""),
                parsed.get("data").cloned().unwrap_or_else(|| json!({})),
            );
            let _ = sqlx::query("ROLLBACK").execute(&state.db).await;
            return Err(batch_error(idx, api_err));
        }
        let parsed_body: Value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        results.push(json!({"status": status, "body": parsed_body}));
    }
    sqlx::query("COMMIT")
        .execute(&state.db)
        .await
        .map_err(|_| ApiError::internal("Batch transaction failed."))?;
    let _ = auth;
    Ok(json_ok(Value::Array(results)))
}

// ---------------------------------------------------------------------------
// /api/beszel routes

async fn agent_reachable(state: &AppState, system_id: &str) -> bool {
    if crate::agent_ws::is_agent_connected(system_id) {
        return true;
    }
    if crate::util::get_env("DISABLE_SSH").as_deref() == Some("true") {
        return false;
    }
    sqlx::query_scalar::<_, String>("SELECT status FROM systems WHERE id = ? LIMIT 1")
        .bind(system_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .is_some_and(|status| status == "up")
}

async fn agent_json_request(
    state: &AppState,
    system_id: &str,
    action: u8,
    data: Option<Value>,
    timeout_secs: u64,
) -> Result<Value, ApiError> {
    let data_bytes = match data {
        Some(value) => Some(
            crate::agent_ws::json_to_cbor(&value)
                .map_err(|_| ApiError::internal("Failed to encode agent request."))?,
        ),
        None => None,
    };
    let ctx = crate::agent_ws::RequestCtx::from_state(state);
    let raw = crate::agent_ws::request_with_fallback_ctx(
        &ctx,
        system_id,
        action,
        data_bytes,
        Duration::from_secs(timeout_secs),
    )
    .await
    .map_err(|err| {
        if err == "websocket not connected" {
            ApiError::internal("")
        } else {
            ApiError::internal(&err)
        }
    })?;
    crate::agent_ws::cbor_to_json(&raw).map_err(|err| ApiError::internal(&err))
}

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
        ("GET", "/api/beszel/update") => {
            if get_env("CHECK_UPDATES").as_deref() != Some("true") {
                return Err(ApiError::not_found());
            }
            require_auth(auth)?;
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .user_agent(format!("beszel/{HUB_VERSION}"))
                .build()
                .map_err(|_| internal_err())?;
            let release: Value = client
                .get("https://api.github.com/repos/henrygd/beszel/releases/latest")
                .header("Accept", "application/vnd.github+json")
                .send()
                .await
                .map_err(|_| internal_err())?
                .json()
                .await
                .map_err(|_| internal_err())?;
            let latest = release
                .get("tag_name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim_start_matches('v')
                .to_string();
            let url = release
                .get("html_url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let (mut version, mut url_out) = (String::new(), String::new());
            if version_gt(&latest, HUB_VERSION.trim_start_matches('v')) {
                version = latest;
                url_out = url;
            }
            Ok(json_ok(json!({"v": version, "url": url_out})))
        }
        ("POST", "/api/beszel/test-notification") => {
            let user = require_auth(auth)?;
            let data = parse_json_value(body).ok();
            let url = data
                .as_ref()
                .and_then(|v| v.get("url"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if url.is_empty() {
                return Err(ApiError::bad_request("URL is required"));
            }
            let allow_internal = user.is_superuser() || user.role() == "admin";
            match crate::alerts::send_test_notification(&state.db, allow_internal, url).await {
                Ok(value) => Ok(json_ok(value)),
                Err(crate::notifications::NotificationError::Forbidden(msg)) => {
                    Err(ApiError::forbidden(&msg))
                }
            }
        }
        ("GET", "/api/beszel/heartbeat-status") => {
            let user = require_auth(auth)?;
            if !user.is_admin() {
                return Err(ApiError::forbidden_default());
            }
            match &state.heartbeat {
                Some(hb) => Ok(json_ok(json!({
                    "enabled": true,
                    "url": hb.config.url,
                    "interval": hb.config.interval,
                    "method": hb.config.method,
                }))),
                None => Ok(json_ok(json!({
                    "enabled": false,
                    "msg": "Set HEARTBEAT_URL to enable outbound heartbeat monitoring"
                }))),
            }
        }
        ("POST", "/api/beszel/test-heartbeat") => {
            let user = require_auth(auth)?;
            if !user.is_admin() {
                return Err(ApiError::forbidden_default());
            }
            let Some(hb) = &state.heartbeat else {
                return Ok(json_ok(json!({
                    "err": "Heartbeat not configured. Set HEARTBEAT_URL environment variable."
                })));
            };
            match hb.send(&state.db).await {
                Ok(()) => Ok(json_ok(json!({"err": false}))),
                Err(err) => Ok(json_ok(json!({"err": err}))),
            }
        }
        ("GET", "/api/beszel/config-yaml") => {
            let user = require_auth(auth)?;
            if !user.is_admin() {
                return Err(ApiError::forbidden_default());
            }
            let yaml = generate_yaml(&state).await.map_err(|_| internal_err())?;
            Ok(json_ok(json!({"config": yaml})))
        }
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
            create_api_key(user, body)
        }
        ("POST", "/api/beszel/api-keys/revoke") => {
            let user = require_session_token(auth, headers)?;
            revoke_api_keys(&state, user).await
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
            if !agent_reachable(&state, system_id).await {
                return Err(ApiError::not_found());
            }
            let ctx = crate::agent_ws::RequestCtx::from_state(&state);
            if path.ends_with("/smart/refresh") {
                let raw = crate::agent_ws::request_with_fallback_ctx(
                    &ctx,
                    system_id,
                    crate::agent_ws::ACTION_GET_SMART_DATA,
                    None,
                    Duration::from_secs(60),
                )
                .await
                .map_err(|err| ApiError::internal(&err))?;
                let data = crate::agent_ws::smart_data_to_json(&raw)
                    .map_err(|err| ApiError::internal(&err))?;
                crate::agent_ws::save_smart_devices(&state, system_id, &data)
                    .await
                    .map_err(|err| ApiError::internal(&err))?;
            } else {
                let data_bytes = crate::agent_ws::json_to_cbor(&json!({"0": true}))
                    .map_err(|_| ApiError::internal("Failed to encode agent request."))?;
                let raw = crate::agent_ws::request_with_fallback_ctx(
                    &ctx,
                    system_id,
                    crate::agent_ws::ACTION_GET_ZFS_DATA,
                    Some(data_bytes),
                    Duration::from_secs(60),
                )
                .await
                .map_err(|err| ApiError::internal(&err))?;
                let data =
                    crate::agent_ws::cbor_to_json(&raw).map_err(|err| ApiError::internal(&err))?;
                crate::agent_ws::save_zfs_pools(&state, system_id, &data)
                    .await
                    .map_err(|err| ApiError::internal(&err))?;
            }
            Ok(json_ok(json!({"status": "ok"})))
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
            if !agent_reachable(&state, system_id).await {
                return Err(ApiError::not_found());
            }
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
            let details = agent_json_request(
                &state,
                system_id,
                crate::agent_ws::ACTION_GET_SYSTEMD_INFO,
                Some(json!({"0": service})),
                5,
            )
            .await?;
            let mut resp = json_ok(json!({"details": details}));
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("private, max-age=60"),
            );
            resp.headers_mut().append(
                header::VARY,
                header::HeaderValue::from_static("Authorization"),
            );
            Ok(resp)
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
            if !agent_reachable(&state, system_id).await {
                return Err(ApiError::not_found());
            }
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
            let logs = agent_json_request(
                &state,
                system_id,
                crate::agent_ws::ACTION_GET_SYSTEMD_LOGS,
                Some(json!({"0": service})),
                5,
            )
            .await?;
            Ok(json_ok(json!({"logs": logs.as_str().unwrap_or("")})))
        }
        ("GET", "/api/beszel/package-updates") => {
            let user = require_auth(auth)?.clone();
            let q = parse_query(query);
            let system_id = q.get("system").map(String::as_str).unwrap_or("");
            if system_id.is_empty() {
                return Err(ApiError::bad_request("Invalid system parameter"));
            }
            find_system_for_user(&state, &user, system_id).await?;
            if !agent_reachable(&state, system_id).await {
                return Err(ApiError::not_found());
            }
            let ctx = crate::agent_ws::RequestCtx::from_state(&state);
            let raw = crate::agent_ws::request_with_fallback_ctx(
                &ctx,
                system_id,
                crate::agent_ws::ACTION_GET_PACKAGE_UPDATES,
                None,
                Duration::from_secs(5),
            )
            .await
            .map_err(|err| {
                if err == "websocket not connected" {
                    ApiError::internal("")
                } else {
                    ApiError::internal(&err)
                }
            })?;
            let updates = crate::agent_ws::package_updates_to_json(&raw)
                .map_err(|err| ApiError::internal(&err))?;
            Ok(json_ok(updates))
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
            if !agent_reachable(&state, system_id).await {
                return Err(ApiError::not_found());
            }
            let guest_id = stable_hash_id(&[system_id, "pve", &vmid.to_string()]);
            if let Some(col) = state.find_collection("pve_guests")
                && load_record_by_id(&state.db, &col, &guest_id)
                    .await
                    .map_err(|_| internal_err())?
                    .is_none()
            {
                return Err(ApiError::not_found());
            }
            let ctx = crate::agent_ws::RequestCtx::from_state(&state);
            let data_bytes = crate::agent_ws::json_to_cbor(&json!({"0": vmid}))
                .map_err(|_| ApiError::internal("Failed to encode agent request."))?;
            let raw = crate::agent_ws::request_with_fallback_ctx(
                &ctx,
                system_id,
                crate::agent_ws::ACTION_GET_PROXMOX_GUEST_DETAILS,
                Some(data_bytes),
                Duration::from_secs(10),
            )
            .await
            .map_err(|err| {
                if err == "websocket not connected" {
                    ApiError::internal("")
                } else {
                    ApiError::internal(&err)
                }
            })?;
            let details = crate::agent_ws::proxmox_guest_details_to_json(&raw)
                .map_err(|err| ApiError::internal(&err))?;
            let mut resp = json_ok(details);
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("private, max-age=60"),
            );
            resp.headers_mut().append(
                header::VARY,
                header::HeaderValue::from_static("Authorization"),
            );
            Ok(resp)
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
            if !agent_reachable(&state, system_id).await {
                return Err(ApiError::not_found());
            }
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
            let (action, key) = if path.ends_with("/logs") {
                (crate::agent_ws::ACTION_GET_CONTAINER_LOGS, "logs")
            } else {
                (crate::agent_ws::ACTION_GET_CONTAINER_INFO, "info")
            };
            let data = agent_json_request(
                &state,
                system_id,
                action,
                Some(json!({"0": container_id})),
                5,
            )
            .await?;
            let mut resp = json_ok(json!({ key: data.as_str().unwrap_or("") }));
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("private, max-age=60"),
            );
            resp.headers_mut().append(
                header::VARY,
                header::HeaderValue::from_static("Authorization"),
            );
            Ok(resp)
        }
        _ => Err(ApiError::not_found()),
    }
}

fn version_gt(a: &str, b: &str) -> bool {
    fn parse(v: &str) -> Vec<i64> {
        v.split(['.', '-', '+'])
            .map(|p| {
                p.chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
                    .parse::<i64>()
                    .unwrap_or(0)
            })
            .collect()
    }
    let pa = parse(a);
    let pb = parse(b);
    for i in 0..pa.len().max(pb.len()) {
        let x = pa.get(i).copied().unwrap_or(0);
        let y = pb.get(i).copied().unwrap_or(0);
        if x != y {
            return x > y;
        }
    }
    false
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
        Err(_) => Err(ApiError::bad_request_bare()),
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
    let users_col = state.find_collection("users").ok_or_else(internal_err)?;
    let superusers_col = state
        .find_collection("_superusers")
        .ok_or_else(internal_err)?;
    let mut tx = state.db.begin().await.map_err(|_| internal_err())?;
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&mut *tx)
        .await
        .unwrap_or(0);
    let superusers = sqlx::query_as::<_, (String,)>("SELECT email FROM _superusers")
        .fetch_all(&mut *tx)
        .await
        .unwrap_or_default();
    if total > 0
        || superusers.len() != 1
        || superusers.first().map(|s| s.0.as_str()) != Some("_@b.b")
    {
        return Ok(json_response(403, &json!({"err": "Forbidden"})));
    }
    let user_cost = users_col
        .field("password")
        .and_then(|f| f.cost)
        .unwrap_or(10)
        .clamp(4, 31);
    let mut user = new_record(users_col.clone());
    user.id = users_col.generate_id();
    set_field(&mut user, "email", Value::String(email.clone()));
    set_field(
        &mut user,
        "password",
        Value::String(bcrypt::hash(password.as_bytes(), user_cost).unwrap_or_default()),
    );
    set_field(&mut user, "role", Value::String("admin".into()));
    set_field(&mut user, "verified", json!(true));
    apply_create_hooks(&mut user);
    if insert_record(&mut *tx, &user).await.is_err() {
        let _ = tx.rollback().await;
        return Ok(json_response(500, &json!({"err": "failed to create user"})));
    }
    let su_cost = superusers_col
        .field("password")
        .and_then(|f| f.cost)
        .unwrap_or(10)
        .clamp(4, 31);
    let mut superuser = new_record(superusers_col.clone());
    superuser.id = superusers_col.generate_id();
    set_field(&mut superuser, "email", Value::String(email));
    set_field(
        &mut superuser,
        "password",
        Value::String(bcrypt::hash(password.as_bytes(), su_cost).unwrap_or_default()),
    );
    set_field(&mut superuser, "verified", json!(true));
    apply_create_hooks(&mut superuser);
    if insert_record(&mut *tx, &superuser).await.is_err() {
        let _ = tx.rollback().await;
        return Ok(json_response(
            500,
            &json!({"err": "failed to create superuser"}),
        ));
    }
    let _ = sqlx::query("DELETE FROM _superusers WHERE email = ?")
        .bind("_@b.b")
        .execute(&mut *tx)
        .await;
    if tx.commit().await.is_err() {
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
                update_record(&state.db, &mut rec)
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
        if !(MIN..=MAX).contains(&duration) {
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
    update_record(&state.db, &mut rec)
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
    let mut min = data.get("min").and_then(Value::as_u64).unwrap_or(0);
    let value = data.get("value").and_then(Value::as_f64).unwrap_or(0.0);
    if user.id().is_empty() || name.is_empty() || systems.is_empty() || min > 255 {
        return Err(ApiError::bad_request("Bad data"));
    }
    if crate::alerts::is_network_monitor_alert(&name) {
        if let Some(msg) = crate::alert_rules::network_monitor_threshold_error(&name, value) {
            return Err(ApiError::bad_request(&msg));
        }
        min = 0;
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
            update_record(&state.db, &mut rec)
                .await
                .map_err(|_| internal_err())?;
            state.alerts.cache_alert_updated(existing, &rec);
            if let Err(err) = crate::alerts::on_alert_updated(&state.db, existing, &rec).await {
                eprintln!("failed to update alert history: {err}");
            }
            broadcast_record_change(state, "update", &alerts_col, &rec).await;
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
            state.alerts.cache_alert_created(&rec);
            broadcast_record_change(state, "create", &alerts_col, &rec).await;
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
            state.alerts.cache_alert_deleted(rec);
            if let Err(err) = crate::alerts::on_alert_deleted(&state.db, rec).await {
                eprintln!("failed to resolve alert history: {err}");
            }
            broadcast_record_change(state, "delete", &alerts_col, rec).await;
            count += 1;
        }
    }
    Ok(json_ok(json!({"success": true, "count": count})))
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
    systems.sort_by_key(|a| a.get_str("name"));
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
        let _ = idx;
        out.push_str("    - name: ");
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

#[allow(clippy::too_many_arguments)]
async fn handle_collections_api(
    state: Arc<AppState>,
    method: &str,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    auth: &Option<AuthUser>,
    body: &[u8],
    remote_ip: &str,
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
            "POST" => records_create(&state, auth, collection_param, query, headers, body).await,
            _ => Err(ApiError::not_found()),
        },
        (Some("records"), 5) => {
            let id = &segments[4];
            match method {
                "GET" => records_view(&state, auth, collection_param, id, query).await,
                "PATCH" => {
                    records_update(&state, auth, collection_param, id, query, headers, body).await
                }
                "DELETE" => records_delete(&state, auth, collection_param, id).await,
                _ => Err(ApiError::not_found()),
            }
        }
        (Some("impersonate"), 5) => match method {
            "POST" => {
                require_superuser(auth)?;
                let col = require_auth_collection(&state, collection_param)?;
                let id = &segments[4];
                crate::auth_flows::impersonate(&state, &col, auth, id, body).await
            }
            _ => Err(ApiError::not_found()),
        },
        (Some("auth-with-oauth2"), 4) => match method {
            "POST" => {
                let col = require_auth_collection(&state, collection_param)?;
                let mfa_id = parse_query(query).get("mfaId").cloned().unwrap_or_default();
                let request_meta = crate::auth_flows::request_meta_from_headers(headers, remote_ip);
                crate::auth_flows::auth_with_oauth2(
                    &state,
                    &col,
                    auth,
                    &mfa_id,
                    &request_meta,
                    body,
                )
                .await
            }
            _ => Err(ApiError::not_found()),
        },
        (Some("auth-methods"), 4) => match method {
            "GET" => auth_methods(&state, collection_param),
            _ => Err(ApiError::not_found()),
        },
        (Some("auth-with-password"), 4) => match method {
            "POST" => {
                let mfa_id = parse_query(query).get("mfaId").cloned().unwrap_or_default();
                let request_meta = crate::auth_flows::request_meta_from_headers(headers, remote_ip);
                auth_with_password(&state, collection_param, &mfa_id, &request_meta, body).await
            }
            _ => Err(ApiError::not_found()),
        },
        (Some("auth-refresh"), 4) => match method {
            "POST" => auth_refresh(&state, auth, collection_param, headers).await,
            _ => Err(ApiError::not_found()),
        },
        (Some("request-password-reset"), 4) => match method {
            "POST" => {
                let col = require_auth_collection(&state, collection_param)?;
                crate::auth_flows::request_password_reset(&state, &col, body).await
            }
            _ => Err(ApiError::not_found()),
        },
        (Some("confirm-password-reset"), 4) => match method {
            "POST" => {
                let col = require_auth_collection(&state, collection_param)?;
                crate::auth_flows::confirm_password_reset(&state, &col, body).await
            }
            _ => Err(ApiError::not_found()),
        },
        (Some("request-verification"), 4) => match method {
            "POST" => {
                let col = require_auth_collection(&state, collection_param)?;
                crate::auth_flows::request_verification(&state, &col, body).await
            }
            _ => Err(ApiError::not_found()),
        },
        (Some("confirm-verification"), 4) => match method {
            "POST" => {
                let col = require_auth_collection(&state, collection_param)?;
                crate::auth_flows::confirm_verification(&state, &col, body).await
            }
            _ => Err(ApiError::not_found()),
        },
        (Some("request-email-change"), 4) => match method {
            "POST" => {
                let (_user, col) = require_same_collection_auth(&state, auth, collection_param)?;
                crate::auth_flows::request_email_change(&state, &col, auth, body).await
            }
            _ => Err(ApiError::not_found()),
        },
        (Some("confirm-email-change"), 4) => match method {
            "POST" => {
                let col = require_auth_collection(&state, collection_param)?;
                crate::auth_flows::confirm_email_change(&state, &col, body).await
            }
            _ => Err(ApiError::not_found()),
        },
        (Some("request-otp"), 4) => match method {
            "POST" => {
                let col = require_auth_collection(&state, collection_param)?;
                crate::auth_flows::request_otp(&state, &col, body).await
            }
            _ => Err(ApiError::not_found()),
        },
        (Some("auth-with-otp"), 4) => match method {
            "POST" => {
                let col = require_auth_collection(&state, collection_param)?;
                let mfa_id = parse_query(query).get("mfaId").cloned().unwrap_or_default();
                let request_meta = crate::auth_flows::request_meta_from_headers(headers, remote_ip);
                crate::auth_flows::auth_with_otp(&state, &col, &mfa_id, &request_meta, body).await
            }
            _ => Err(ApiError::not_found()),
        },
        _ => Err(ApiError::not_found()),
    }
}

fn require_same_collection_auth<'a>(
    state: &AppState,
    auth: &'a Option<AuthUser>,
    collection_param: &str,
) -> Result<(&'a AuthUser, Arc<Collection>), ApiError> {
    let user = auth.as_ref().ok_or_else(ApiError::unauthorized)?;
    let Some(col) = state
        .find_collection(collection_param)
        .filter(|c| c.is_auth() && c.id == user.collection.id)
    else {
        return Err(ApiError::forbidden(&format!(
            "The request requires auth record from {} collection.",
            user.collection.name
        )));
    };
    Ok((user, col))
}

fn require_auth_collection(
    state: &AppState,
    collection_param: &str,
) -> Result<Arc<Collection>, ApiError> {
    state
        .find_collection(collection_param)
        .filter(|col| col.is_auth())
        .ok_or_else(|| ApiError::not_found_message("Missing or invalid auth collection context."))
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
    let oauth2_enabled = col.oauth2_enabled();
    let providers = if oauth2_enabled {
        crate::auth_flows::oauth_provider_infos(&col)
    } else {
        Vec::new()
    };
    let legacy_providers: Vec<Value> = providers
        .iter()
        .map(|p| {
            let mut p = p.clone();
            if let Some(obj) = p.as_object_mut() {
                obj.insert("logo".into(), Value::String(String::new()));
            }
            p
        })
        .collect();
    Ok(json_ok(json!({
        "password": {
            "identityFields": identity_fields,
            "enabled": password_enabled,
        },
        "oauth2": {
            "providers": providers,
            "enabled": oauth2_enabled,
        },
        "mfa": {
            "enabled": mfa_enabled,
            "duration": if mfa_enabled { col.mfa_duration() } else { 0 },
        },
        "otp": {
            "enabled": otp_enabled,
            "duration": if otp_enabled { col.otp_duration() } else { 0 },
        },
        "authProviders": if oauth2_enabled { legacy_providers } else { Vec::new() },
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

async fn auth_with_password(
    state: &AppState,
    collection_param: &str,
    query_mfa_id: &str,
    request_meta: &crate::auth_flows::AuthRequestMeta,
    body: &[u8],
) -> ApiResult {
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
    let mut mfa_id = query_mfa_id.to_string();
    if mfa_id.is_empty() {
        mfa_id = get_str("mfaId")?;
    }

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
            "validation_length_out_of_range".into(),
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
            "validation_length_out_of_range".into(),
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
    crate::auth_flows::finish_auth(&state.db, &col, record, "password", &mfa_id, request_meta).await
}

async fn auth_refresh(
    state: &AppState,
    auth: &Option<AuthUser>,
    collection_param: &str,
    headers: &HeaderMap,
) -> ApiResult {
    let (user, col) = require_same_collection_auth(state, auth, collection_param)?;
    let record = load_record_by_id(&state.db, &col, user.id())
        .await
        .map_err(|_| internal_err())?
        .ok_or_else(ApiError::unauthorized)?;
    let current = token_from_headers(headers).unwrap_or_default();
    let refreshable = verify_token_for_record(&record, &current)
        .map(|claims| claims.refreshable)
        .unwrap_or(true);
    let token = if refreshable {
        create_auth_token(&record)
            .map_err(|_| ApiError::internal("Failed to refresh auth token."))?
    } else {
        current
    };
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

#[allow(clippy::too_many_arguments)]
async fn evaluate_rule_ctx(
    state: &AppState,
    col: &Collection,
    rule: Option<&str>,
    record: &Record,
    auth: Option<&AuthUser>,
    method: &str,
    body: Option<&Map<String, Value>>,
    existing: Option<&Record>,
    context: &str,
) -> bool {
    let Some(rule) = rule else {
        return false;
    };
    if rule.trim().is_empty() {
        return true;
    }
    let Ok(expr) = compile_filter(rule, col) else {
        return false;
    };
    let ctx = FilterCtx {
        collection: col,
        auth,
        context,
        method,
        query: None,
        headers: None,
        body,
        existing,
    };
    eval_filter_with_ctx(&expr, record, &ctx, &state.db, &state.collections).await
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_rule(
    state: &AppState,
    col: &Collection,
    rule: Option<&str>,
    record: &Record,
    auth: Option<&AuthUser>,
    method: &str,
    body: Option<&Map<String, Value>>,
    existing: Option<&Record>,
) -> bool {
    evaluate_rule_ctx(
        state, col, rule, record, auth, method, body, existing, "default",
    )
    .await
}

async fn expand_record_value(
    state: &AppState,
    auth: &Option<AuthUser>,
    col: &Collection,
    rec: &Record,
    value: &mut Value,
    specs: &[String],
) {
    if specs.is_empty() {
        return;
    }
    let groups = {
        let mut out: Vec<(String, Vec<String>)> = Vec::new();
        for spec in specs {
            let spec = spec.trim().trim_matches('.');
            if spec.is_empty() {
                continue;
            }
            let (top, rest) = match spec.split_once('.') {
                Some((t, r)) => (t.to_string(), r.to_string()),
                None => (spec.to_string(), String::new()),
            };
            if let Some(entry) = out.iter_mut().find(|(k, _)| *k == top) {
                if !rest.is_empty() {
                    entry.1.push(rest);
                }
            } else {
                out.push((top, if rest.is_empty() { vec![] } else { vec![rest] }));
            }
        }
        out
    };
    if let Some(obj) = value.as_object_mut()
        && !obj.contains_key("expand")
    {
        obj.insert("expand".into(), json!({}));
    }
    let is_superuser = is_super(auth);
    for (top, rest_specs) in groups {
        let Some(field) = col.field(&top) else {
            continue;
        };
        if field.ty != "relation" {
            continue;
        }
        if field.hidden && !is_superuser {
            continue;
        }
        let Some(target) = field
            .collection_id
            .as_deref()
            .and_then(|id| state.find_collection_by_id(id))
        else {
            continue;
        };
        let ids = rec.get_string_slice(&top);
        let mut rel_values = Vec::new();
        for id in ids {
            let Ok(Some(rel)) = load_record_by_id(&state.db, &target, &id).await else {
                continue;
            };
            if !is_superuser {
                if target.view_rule.is_none() {
                    continue;
                }
                if !evaluate_rule_ctx(
                    state,
                    &target,
                    target.view_rule.as_deref(),
                    &rel,
                    auth.as_ref(),
                    "GET",
                    None,
                    None,
                    "expand",
                )
                .await
                {
                    continue;
                }
            }
            let ignore_email = target.is_auth()
                && (is_superuser
                    || auth
                        .as_ref()
                        .is_some_and(|u| u.id() == rel.id && u.collection.id == target.id));
            let mut rel_val = public_record_value(&rel, ignore_email);
            if !rest_specs.is_empty() {
                Box::pin(expand_record_value(
                    state,
                    auth,
                    &target,
                    &rel,
                    &mut rel_val,
                    &rest_specs,
                ))
                .await;
            }
            rel_values.push(rel_val);
        }
        if rel_values.is_empty() {
            continue;
        }
        let expanded = if field.is_multiple() {
            Value::Array(rel_values)
        } else {
            rel_values.remove(0)
        };
        if let Some(obj) = value.as_object_mut()
            && let Some(expand) = obj.get_mut("expand").and_then(Value::as_object_mut)
        {
            expand.insert(top, expanded);
        }
    }
}

fn parse_expand_specs(param: &str) -> Vec<String> {
    param
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

async fn record_output_value(
    state: &AppState,
    auth: &Option<AuthUser>,
    col: &Collection,
    rec: &Record,
    query: &str,
) -> Value {
    let params = parse_query(query);
    let ignore_email = ignore_email_for(col, auth, rec);
    let mut value = public_record_value(rec, ignore_email);
    if let Some(expand) = params.get("expand").filter(|s| !s.is_empty()) {
        let specs = parse_expand_specs(expand);
        value
            .as_object_mut()
            .map(|o| o.insert("expand".into(), json!({})));
        let mut value_ref = value.clone();
        expand_record_value(state, auth, col, rec, &mut value_ref, &specs).await;
        value = value_ref;
    }
    if let Some(fields) = params.get("fields").filter(|s| !s.is_empty()) {
        let field_list: Vec<String> = fields
            .split(',')
            .map(|f| f.trim().to_string())
            .filter(|f| !f.is_empty())
            .collect();
        let keep_expand = value
            .get("expand")
            .and_then(Value::as_object)
            .is_some_and(|e| !e.is_empty());
        if let Some(obj) = value.as_object_mut() {
            obj.retain(|k, _| field_list.iter().any(|f| f == k) || (k == "expand" && keep_expand));
        }
    }
    value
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
    if let Some(user) = auth
        && user.is_superuser()
    {
        return true;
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
    if let Some(user) = auth
        && user.is_superuser()
    {
        return true;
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
    let params = parse_query(query);
    let mut records: Vec<Record> = Vec::new();
    for r in all {
        if is_superuser
            || evaluate_rule(
                state,
                &col,
                col.list_rule.as_deref(),
                &r,
                auth.as_ref(),
                "GET",
                None,
                None,
            )
            .await
        {
            records.push(r);
        }
    }

    if let Some(filter) = params.get("filter").filter(|f| !f.is_empty()) {
        let expr = compile_filter(filter, &col).map_err(|_| ApiError::bad_request_bare())?;
        let ctx = FilterCtx {
            collection: &col,
            auth: auth.as_ref(),
            context: "default",
            method: "GET",
            query: Some(&params),
            headers: None,
            body: None,
            existing: None,
        };
        let mut filtered = Vec::with_capacity(records.len());
        for rec in records {
            if eval_filter_with_ctx(&expr, &rec, &ctx, &state.db, &state.collections).await {
                filtered.push(rec);
            }
        }
        records = filtered;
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
    let mut items: Vec<Value> = Vec::new();
    for rec in records.into_iter().skip(start).take(per_page) {
        items.push(record_output_value(state, auth, &col, &rec, query).await);
    }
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
    query: &str,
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
    if !is_superuser
        && !evaluate_rule(
            state,
            &col,
            col.view_rule.as_deref(),
            &rec,
            auth.as_ref(),
            "GET",
            None,
            None,
        )
        .await
    {
        return Err(ApiError::not_found());
    }
    Ok(json_ok(
        record_output_value(state, auth, &col, &rec, query).await,
    ))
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

fn spawn_monitor_upsert(
    db: sqlx::SqlitePool,
    data_dir: std::path::PathBuf,
    system_id: String,
    config: crate::agent_ws::MonitorConfig,
    run_now: bool,
    result_id: String,
) {
    tokio::spawn(async move {
        let ctx = crate::agent_ws::RequestCtx {
            db: db.clone(),
            data_dir,
        };
        match crate::agent_ws::upsert_network_monitor(&ctx, &system_id, config, run_now).await {
            Ok(Some(result)) => {
                if let Err(err) =
                    crate::agent_ws::save_monitor_result(&db, &result_id, &result).await
                {
                    eprintln!("failed to save monitor result: {err}");
                }
            }
            Ok(None) => {}
            Err(err) => eprintln!("failed to sync monitor to agent: {err}"),
        }
    });
}

fn spawn_monitor_delete(
    db: sqlx::SqlitePool,
    data_dir: std::path::PathBuf,
    system_id: String,
    monitor_id: String,
) {
    tokio::spawn(async move {
        let ctx = crate::agent_ws::RequestCtx { db, data_dir };
        if let Err(err) =
            crate::agent_ws::delete_network_monitor(&ctx, &system_id, &monitor_id).await
        {
            eprintln!("failed to delete monitor on agent: {err}");
        }
    });
}

async fn records_create(
    state: &AppState,
    auth: &Option<AuthUser>,
    collection_param: &str,
    query: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> ApiResult {
    let Some(col) = state.find_collection(collection_param) else {
        return Err(ApiError::not_found_message("Missing collection context."));
    };
    let is_superuser = is_super(auth);
    if !is_superuser && col.create_rule.is_none() {
        return Err(ApiError::only_superuser());
    }
    let mut rec = new_record(col.clone());
    rec.id = col.generate_id();
    let data = crate::files::parse_record_body(state, &col, &rec.id, headers, body).await?;
    apply_input(&mut rec, &data);
    if rec.id.is_empty() {
        rec.id = col.generate_id();
    }
    if col.name == "alerts" {
        // Alert runtime state is managed by the alert manager, never the record API.
        set_field(&mut rec, "state", Value::Null);
        let alert_name = rec.get_str("name");
        if crate::alerts::is_network_monitor_alert(&alert_name) {
            if let Some(msg) = crate::alert_rules::network_monitor_threshold_error(
                &alert_name,
                rec.get_f64("value"),
            ) {
                return Err(ApiError::bad_request(&msg));
            }
            set_field(&mut rec, "min", json_num(0.0));
            set_field(&mut rec, "triggered", json!(false));
        }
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

    if !is_superuser
        && !evaluate_rule(
            state,
            &col,
            col.create_rule.as_deref(),
            &rec,
            auth.as_ref(),
            "POST",
            Some(&data),
            None,
        )
        .await
    {
        return Err(ApiError::bad_request("Failed to create record"));
    }

    // Network monitor validate hook (ipVersion / status code ranges).
    if col.name == "network_monitors" {
        let ip = rec.get_i64("ipVersion");
        if !(ip == 0 || ip == 4 || ip == 6) || !(0..=255).contains(&ip) {
            return Err(ApiError::bad_request("Failed to create record"));
        }
        if !validate_status_codes(&rec.get_str("statusCodes")) {
            return Err(ApiError::bad_request("Failed to create record"));
        }
    }

    apply_create_hooks(&mut rec);
    if col.name == "user_settings" {
        let mut settings = match rec.get_json("settings") {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        if settings
            .get("chartTime")
            .and_then(Value::as_str)
            .is_none_or(|s| s.is_empty())
        {
            settings.insert("chartTime".into(), Value::String("1h".into()));
        }
        let user_id = rec.get_str("user");
        if !user_id.is_empty()
            && let Ok(Some(user)) =
                sqlx::query("SELECT \"email\" FROM users WHERE \"id\" = ? LIMIT 1")
                    .bind(&user_id)
                    .fetch_optional(&state.db)
                    .await
                    .map(|row| row.map(|r| r.try_get::<String, _>(0).unwrap_or_default()))
        {
            settings.insert("emails".into(), Value::Array(vec![Value::String(user)]));
        }
        set_field(&mut rec, "settings", Value::Object(settings));
    }
    // Systems tags hook runs after field normalization too.
    if col.name == "systems"
        && let Value::Array(items) = rec.get_json("tags")
    {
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
    if col.name == "systems" {
        crate::agent_ws::reset_ssh_schedule(&rec.id, false);
    }
    broadcast_record_change(state, "create", &col, &rec).await;
    if col.name == "network_monitors" && rec.get_bool("enabled") {
        spawn_monitor_upsert(
            state.db.clone(),
            state.data_dir.clone(),
            rec.get_str("system"),
            crate::agent_ws::MonitorConfig::from_record(&rec),
            true,
            rec.id.clone(),
        );
    }
    if col.name == "alerts" {
        state.alerts.cache_alert_created(&rec);
    }
    if col.name == "zfs_pools"
        && let Err(err) = crate::alert_rules::handle_zfs_pool_health(
            &state.db,
            &rec.get_str("system"),
            &rec.id,
            &rec.get_str("name"),
            &rec.get_str("display_name"),
            "",
            &rec.get_str("health"),
        )
        .await
    {
        eprintln!("failed to handle zfs pool alert: {err}");
    }
    Ok(json_ok(
        record_output_value(state, auth, &col, &rec, query).await,
    ))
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

async fn records_update(
    state: &AppState,
    auth: &Option<AuthUser>,
    collection_param: &str,
    id: &str,
    query: &str,
    headers: &HeaderMap,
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
    let mut rec = existing.clone();
    let data = crate::files::parse_record_body(state, &col, &existing.id, headers, body).await?;
    apply_input(&mut rec, &data);
    rec.id = existing.id.clone();
    if col.name == "alerts" {
        let old_name = existing.get_str("name");
        let new_name = rec.get_str("name");
        let old_is_network = crate::alerts::is_network_monitor_alert(&old_name);
        let new_is_network = crate::alerts::is_network_monitor_alert(&new_name);
        if !old_name.is_empty()
            && (old_is_network || new_is_network)
            && (old_name != new_name || rec.get_str("system") != existing.get_str("system"))
        {
            return Err(ApiError::bad_request(
                "Delete and recreate the alert to change its type or system",
            ));
        }
        // Runtime state is hidden from the record API.
        set_field(&mut rec, "state", existing.get_json("state"));
        if new_is_network {
            if let Some(msg) =
                crate::alert_rules::network_monitor_threshold_error(&new_name, rec.get_f64("value"))
            {
                return Err(ApiError::bad_request(&msg));
            }
            set_field(&mut rec, "min", json_num(0.0));
            set_field(
                &mut rec,
                "triggered",
                Value::Bool(existing.get_bool("triggered")),
            );
        }
    }
    if !is_superuser
        && !evaluate_rule(
            state,
            &col,
            col.update_rule.as_deref(),
            &existing,
            auth.as_ref(),
            "PATCH",
            Some(&data),
            Some(&existing),
        )
        .await
    {
        return Err(ApiError::not_found());
    }
    apply_update_hooks(&mut rec);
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
                                "Failed to update record.",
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
                    "Failed to update record.",
                    validation_data(&[(
                        "tags".into(),
                        "validation_tags_invalid".into(),
                        "Tags must be a list of strings.".into(),
                    )]),
                ));
            }
        };
        match normalize_tags(tags) {
            Ok(normalized) => set_field(
                &mut rec,
                "tags",
                Value::Array(normalized.into_iter().map(Value::String).collect()),
            ),
            Err((code, message)) => {
                return Err(ApiError::with_validation(
                    "Failed to update record.",
                    validation_data(&[("tags".into(), code.into(), message.into())]),
                ));
            }
        }
    }
    if col.name == "network_monitors" {
        let ip = rec.get_i64("ipVersion");
        if !(ip == 0 || ip == 4 || ip == 6) || !(0..=255).contains(&ip) {
            return Err(ApiError::bad_request("Failed to update record"));
        }
        if !validate_status_codes(&rec.get_str("statusCodes")) {
            return Err(ApiError::bad_request("Failed to update record"));
        }
    }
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
    let mut monitor_sync = None;
    let mut monitor_old_delete = None;
    let mut monitor_new_record: Option<Record> = None;
    if col.name == "network_monitors" {
        let original_cfg = crate::agent_ws::MonitorConfig::from_record(&existing);
        let candidate_cfg = crate::agent_ws::MonitorConfig::from_record(&rec);
        let config_changed = original_cfg != candidate_cfg
            || rec.get_bool("enabled") != existing.get_bool("enabled")
            || rec.get_str("system") != existing.get_str("system");
        if config_changed {
            let protocol = rec.get_str("protocol");
            if protocol != "tcp" {
                set_field(&mut rec, "port", json_num(0.0));
            }
            if protocol != "dns" {
                set_field(&mut rec, "server", Value::String(String::new()));
            }
            if protocol != "http" {
                set_field(&mut rec, "skipTlsVerify", Value::Bool(false));
                set_field(&mut rec, "statusCodes", Value::String(String::new()));
            }
            let new_id = crate::util::monitor_id(
                &rec.get_str("system"),
                &rec.get_str("target"),
                &protocol,
                rec.get_i64("port"),
                &rec.get_str("server"),
                rec.get_i64("ipVersion"),
            );
            if new_id != existing.id {
                let mut new_rec = new_record(col.clone());
                new_rec.id = new_id;
                for field in [
                    "system",
                    "name",
                    "target",
                    "protocol",
                    "port",
                    "server",
                    "interval",
                    "enabled",
                    "skipTlsVerify",
                    "ipVersion",
                    "statusCodes",
                ] {
                    if let Some(value) = rec.fields.get(field) {
                        new_rec.fields.insert(field.to_string(), value.clone());
                    }
                }
                apply_create_hooks(&mut new_rec);
                let mut tx = state.db.begin().await.map_err(|_| internal_err())?;
                insert_record(&mut *tx, &new_rec)
                    .await
                    .map_err(|_| ApiError::bad_request("Failed to update record."))?;
                sqlx::query("DELETE FROM network_monitors WHERE id = ?")
                    .bind(&existing.id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|_| internal_err())?;
                tx.commit().await.map_err(|_| internal_err())?;
                monitor_old_delete = Some((existing.get_str("system"), existing.id.clone()));
                if new_rec.get_bool("enabled") {
                    monitor_sync = Some((
                        new_rec.get_str("system"),
                        crate::agent_ws::MonitorConfig::from_record(&new_rec),
                        true,
                        new_rec.id.clone(),
                    ));
                }
                monitor_new_record = Some(new_rec);
            } else if rec.get_bool("enabled") != existing.get_bool("enabled") {
                if rec.get_bool("enabled") {
                    monitor_sync = Some((
                        rec.get_str("system"),
                        crate::agent_ws::MonitorConfig::from_record(&rec),
                        true,
                        rec.id.clone(),
                    ));
                } else {
                    monitor_old_delete = Some((existing.get_str("system"), rec.id.clone()));
                }
            } else if rec.get_bool("enabled") {
                monitor_sync = Some((
                    rec.get_str("system"),
                    crate::agent_ws::MonitorConfig::from_record(&rec),
                    false,
                    rec.id.clone(),
                ));
            }
        }
    }
    if let Some(new_rec) = monitor_new_record {
        broadcast_record_change(state, "delete", &col, &existing).await;
        rec = new_rec;
        broadcast_record_change(state, "create", &col, &rec).await;
    } else {
        update_record(&state.db, &mut rec)
            .await
            .map_err(|_| ApiError::bad_request("Failed to update record."))?;
        crate::files::cleanup_replaced_files(state, &existing, &rec);
        broadcast_record_change(state, "update", &col, &rec).await;
    }
    if let Some((sys, id)) = monitor_old_delete {
        spawn_monitor_delete(state.db.clone(), state.data_dir.clone(), sys, id);
    }
    if let Some((sys, cfg, run_now, result_id)) = monitor_sync {
        spawn_monitor_upsert(
            state.db.clone(),
            state.data_dir.clone(),
            sys,
            cfg,
            run_now,
            result_id,
        );
    }
    if col.name == "alerts" {
        state.alerts.cache_alert_updated(&existing, &rec);
        if let Err(err) = crate::alerts::on_alert_updated(&state.db, &existing, &rec).await {
            eprintln!("failed to update alert history: {err}");
        }
    }
    if col.name == "systems" {
        let old_status = existing.get_str("status");
        let new_status = rec.get_str("status");
        let address_changed = existing.get_str("host") != rec.get_str("host")
            || existing.get_str("port") != rec.get_str("port");
        if new_status == "paused" {
            crate::agent_ws::close_system_ssh(&rec.id);
        }
        if (old_status != new_status || address_changed) && new_status != "paused" {
            crate::agent_ws::reset_ssh_schedule(
                &rec.id,
                address_changed && new_status != "pending",
            );
            if crate::agent_ws::is_agent_connected(&rec.id) {
                crate::agent_ws::wake_agent_updater(&rec.id);
            }
        }
        if old_status != new_status {
            match new_status.as_str() {
                "paused" => {
                    state.alerts.cancel_pending_status_alerts(&rec.id);
                    if let Err(err) =
                        crate::alerts::deactivate_system_alerts(&state.db, &rec.id, false).await
                    {
                        eprintln!("failed to deactivate system alerts: {err}");
                    }
                }
                "pending" => {
                    if let Err(err) =
                        crate::alerts::deactivate_system_alerts(&state.db, &rec.id, true).await
                    {
                        eprintln!("failed to deactivate system alerts: {err}");
                    }
                }
                _ => {}
            }
            let notify_status = (new_status == "down" && old_status == "up")
                || (new_status == "up" && old_status != "up");
            if notify_status
                && let Err(err) = state
                    .alerts
                    .handle_status_alerts(&state.db, &new_status, &rec.id, &rec.get_str("name"))
                    .await
            {
                eprintln!("failed to handle status alerts: {err}");
            }
        }
        if new_status == "down"
            && let Err(err) =
                crate::alert_rules::cancel_pending_container_alerts_for_system(&state.db, &rec.id)
                    .await
        {
            eprintln!("failed to cancel pending container alerts: {err}");
        }
    } else if col.name == "fingerprints"
        && (existing.get_str("token") != rec.get_str("token")
            || existing.get_str("fingerprint") != rec.get_str("fingerprint"))
    {
        let system_id = rec.get_str("system");
        if !system_id.is_empty() {
            crate::agent_ws::close_agent_connection(&system_id);
            crate::agent_ws::close_system_ssh(&system_id);
            crate::agent_ws::reset_ssh_schedule(&system_id, false);
            crate::agent_ws::mark_system_down(state, &system_id).await;
        }
    }
    if col.name == "smart_devices"
        && let Err(err) = crate::alert_rules::handle_smart_device_update(
            &state.db,
            &rec.get_str("system"),
            &rec.get_str("name"),
            &rec.get_str("model"),
            &existing.get_str("state"),
            &rec.get_str("state"),
        )
        .await
    {
        eprintln!("failed to handle smart device alert: {err}");
    }
    if col.name == "zfs_pools"
        && let Err(err) = crate::alert_rules::handle_zfs_pool_health(
            &state.db,
            &rec.get_str("system"),
            &rec.id,
            &rec.get_str("name"),
            &rec.get_str("display_name"),
            &existing.get_str("health"),
            &rec.get_str("health"),
        )
        .await
    {
        eprintln!("failed to handle zfs pool alert: {err}");
    }
    if col.name == "network_monitors"
        && !rec.get_bool("enabled")
        && existing.get_bool("enabled")
        && let Err(err) =
            crate::alert_rules::cleanup_network_monitor_alerts(&state.db, &rec.get_str("system"))
                .await
    {
        eprintln!("failed to clean up network monitor alerts: {err}");
    }
    Ok(json_ok(
        record_output_value(state, auth, &col, &rec, query).await,
    ))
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
    if !is_superuser
        && !evaluate_rule(
            state,
            &col,
            col.delete_rule.as_deref(),
            &rec,
            auth.as_ref(),
            "DELETE",
            None,
            None,
        )
        .await
    {
        return Err(ApiError::not_found());
    }
    delete_record(&state.db, &col, id)
        .await
        .map_err(|_| internal_err())?;
    crate::files::cleanup_record_files(state, &col.id, id);
    broadcast_record_change(state, "delete", &col, &rec).await;
    if col.name == "network_monitors" {
        spawn_monitor_delete(
            state.db.clone(),
            state.data_dir.clone(),
            rec.get_str("system"),
            rec.id.clone(),
        );
    }
    if col.name == "systems" {
        crate::agent_ws::close_agent_connection(&rec.id);
        crate::agent_ws::close_system_ssh(&rec.id);
        crate::agent_ws::remove_ssh_system(&rec.id);
    }
    if col.name == "alerts" {
        state.alerts.cache_alert_deleted(&rec);
        if let Err(err) = crate::alerts::on_alert_deleted(&state.db, &rec).await {
            eprintln!("failed to resolve alert history: {err}");
        }
    }
    if col.name == "zfs_pools"
        && let Err(err) = crate::alert_rules::resolve_zfs_pool_history(&state.db, &rec.id).await
    {
        eprintln!("failed to resolve zfs pool alert history: {err}");
    }
    if col.name == "network_monitors"
        && let Err(err) =
            crate::alert_rules::cleanup_network_monitor_alerts(&state.db, &rec.get_str("system"))
                .await
    {
        eprintln!("failed to clean up network monitor alerts: {err}");
    }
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
