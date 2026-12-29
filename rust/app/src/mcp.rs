//! MCP server for the hub (port of `internal/hub/mcp`).
//!
//! Stateless MCP Streamable HTTP transport: POST `/mcp` carries JSON-RPC 2.0
//! requests; GET and DELETE get 405. All tools are read-only and scoped to the
//! authenticated user's visible systems.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use chrono::{DateTime, Duration, NaiveDateTime, TimeZone, Utc};
use records_rs::{ContainerStats, FsStats, GpuData, SystemStats};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, SqlitePool};

use crate::auth::AuthUser;
use crate::http::{ApiError, json_response};
use crate::state::AppState;
use crate::util::{HUB_VERSION, format_pb_date, get_env};

const MAX_SAMPLES: usize = 400;
const MAX_LIST_RECORDS: usize = 200;
const MAX_STATS_HOURS: f64 = 720.0;
const ZERO_RFC3339: &str = "0001-01-01T00:00:00Z";
const NOT_VISIBLE_MSG: &str = "not found or not visible to this user";

pub const INSTRUCTIONS: &str = "Beszel is a lightweight server monitoring hub. \
Use list_systems to see monitored systems and their current usage (including battery and Wi-Fi signal), \
get_system for hardware details and current sensors, get_system_stats \
for historical metrics, get_container_stats for historical container usage \
(e.g. to find which container caused a past spike), list_containers for current container usage, \
list_services for systemd services, get_disk_health for SMART and ZFS \
health, list_network_monitors for endpoint monitoring, and list_alerts / \
list_alert_events for alert configurations and triggered events. Data \
access matches the permissions of the authenticated hub user. \
list_containers, list_services, get_disk_health and list_network_monitors \
search all visible systems when the system argument is omitted, so \
questions spanning systems need only one call.";

/// Whether the MCP endpoint is enabled with `MCP=true` (or
/// `BESZEL_HUB_MCP=true`).
pub fn is_enabled() -> bool {
    get_env("MCP").as_deref() == Some("true")
}

// ---------------------------------------------------------------------------
// HTTP entry points

/// Handle `/mcp` with the request headers (needed for the `WWW-Authenticate`
/// challenge and the "invalid API key" vs "missing API key" message).
pub async fn handle_http(
    state: &Arc<AppState>,
    method: &str,
    headers: &HeaderMap,
    auth: &Option<AuthUser>,
    body: &[u8],
) -> Result<Response<Body>, ApiError> {
    let header_present = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !v.is_empty());

    if auth.is_none() {
        return Ok(unauthorized_response(state, header_present).await);
    }

    if !method.eq_ignore_ascii_case("POST") {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        resp.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("POST"));
        return Ok(resp);
    }

    Ok(handle_post(state, auth, body).await)
}

async fn unauthorized_response(state: &AppState, header_present: bool) -> Response<Body> {
    let app_url = load_app_url(&state.db).await;
    let (msg, challenge) = auth_challenge_messages(&app_url, header_present);
    let err = ApiError::new(401, &msg, json!({}));
    let body = json!({
        "data": {},
        "message": err.message,
        "status": 401,
    });
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::UNAUTHORIZED;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let challenge = HeaderValue::from_str(&challenge)
        .unwrap_or_else(|_| HeaderValue::from_static("Bearer realm=\"beszel\""));
    resp.headers_mut()
        .insert(header::WWW_AUTHENTICATE, challenge);
    resp
}

fn auth_challenge_messages(app_url: &str, header_present: bool) -> (String, String) {
    let mut settings_page = String::from("Settings > API Keys");
    let app_url = app_url.trim_end_matches('/');
    if !app_url.is_empty() {
        settings_page.push_str(&format!(" ({app_url}/settings/api-keys)"));
    }
    let usage = " and send it in the Authorization header as \"Bearer <key>\".";
    let msg = if header_present {
        format!("Invalid, expired or revoked API key. Create a new one in {settings_page}{usage}")
    } else {
        format!("Missing API key. Create one in {settings_page}{usage}")
    };
    let mut challenge = String::from("Bearer realm=\"beszel\"");
    if header_present {
        challenge.push_str(", error=\"invalid_token\", error_description=\"");
        challenge.push_str(&msg.replace('"', "'"));
        challenge.push('"');
    }
    (msg, challenge)
}

async fn load_app_url(pool: &SqlitePool) -> String {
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
                .and_then(Value::as_str)
                .map(ToString::to_string)
        })
        .unwrap_or_default()
}

async fn handle_post(
    state: &Arc<AppState>,
    auth: &Option<AuthUser>,
    body: &[u8],
) -> Response<Body> {
    let value: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => {
            return json_rpc_error(
                StatusCode::BAD_REQUEST,
                Value::Null,
                -32700,
                &format!("parse error: {err}"),
            );
        }
    };
    let Some(obj) = value.as_object() else {
        return json_rpc_error(
            StatusCode::BAD_REQUEST,
            Value::Null,
            -32600,
            "invalid request",
        );
    };

    let id_present = obj.contains_key("id");
    let id = obj.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return json_rpc_error(StatusCode::BAD_REQUEST, id, -32600, "invalid request");
    };
    let params = obj.get("params").cloned().unwrap_or(Value::Null);
    let empty_params = Map::new();
    let params_obj = params.as_object().unwrap_or(&empty_params);

    // JSON-RPC notifications (including notifications/initialized) have no id
    // and get an empty 202 response.
    if !id_present {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::ACCEPTED;
        return resp;
    }

    match method {
        "initialize" => {
            let protocol_version = params_obj
                .get("protocolVersion")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .unwrap_or("2025-03-26");
            let result = json!({
                "protocolVersion": protocol_version,
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "beszel", "version": HUB_VERSION },
                "instructions": INSTRUCTIONS,
            });
            json_rpc_result(StatusCode::OK, id, result)
        }
        "notifications/initialized" => json_rpc_result(StatusCode::OK, id, json!({})),
        "ping" => json_rpc_result(StatusCode::OK, id, json!({})),
        "tools/list" => json_rpc_result(StatusCode::OK, id, json!({ "tools": tool_definitions() })),
        "tools/call" => {
            let name = params_obj.get("name").and_then(Value::as_str).unwrap_or("");
            if !is_known_tool(name) {
                return json_rpc_error(
                    StatusCode::OK,
                    id,
                    -32602,
                    &format!("unknown tool {:?}", name),
                );
            }
            let arguments = match params_obj.get("arguments") {
                None | Some(Value::Null) => Map::new(),
                Some(Value::Object(map)) => map.clone(),
                Some(_) => {
                    return json_rpc_result(
                        StatusCode::OK,
                        id,
                        json!({
                            "content": [{ "type": "text", "text": "validating \"arguments\": expected an object" }],
                            "isError": true,
                        }),
                    );
                }
            };
            match call_tool(state, auth, name, &arguments).await {
                Ok(output) => {
                    let text =
                        serde_json::to_string(&output).unwrap_or_else(|_| "null".to_string());
                    json_rpc_result(
                        StatusCode::OK,
                        id,
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "structuredContent": output,
                            "isError": false,
                        }),
                    )
                }
                Err(message) => json_rpc_result(
                    StatusCode::OK,
                    id,
                    json!({
                        "content": [{ "type": "text", "text": message }],
                        "isError": true,
                    }),
                ),
            }
        }
        other => json_rpc_error(
            StatusCode::OK,
            id,
            -32601,
            &format!("method not found: {:?}", other),
        ),
    }
}

fn json_rpc_result(status: StatusCode, id: Value, result: Value) -> Response<Body> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    });
    json_response(status.as_u16(), &body)
}

fn json_rpc_error(status: StatusCode, id: Value, code: i64, message: &str) -> Response<Body> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    });
    json_response(status.as_u16(), &body)
}

// ---------------------------------------------------------------------------
// Tool definitions

fn is_known_tool(name: &str) -> bool {
    matches!(
        name,
        "list_systems"
            | "get_system"
            | "get_system_stats"
            | "get_container_stats"
            | "list_containers"
            | "list_alerts"
            | "list_alert_events"
            | "list_services"
            | "get_disk_health"
            | "list_network_monitors"
    )
}

fn prop_string(desc: &str) -> Value {
    json!({ "type": "string", "description": desc })
}

fn prop_integer(desc: &str) -> Value {
    json!({ "type": "integer", "description": desc })
}

fn prop_number(desc: &str) -> Value {
    json!({ "type": "number", "description": desc })
}

fn prop_boolean(desc: &str) -> Value {
    json!({ "type": "boolean", "description": desc })
}

fn schema_object(properties: Vec<(&str, Value)>, required: Vec<&str>) -> Value {
    let mut props = Map::new();
    for (name, schema) in properties {
        props.insert(name.to_string(), schema);
    }
    let mut obj = Map::new();
    obj.insert("type".into(), json!("object"));
    obj.insert("properties".into(), Value::Object(props));
    if !required.is_empty() {
        obj.insert("required".into(), json!(required));
    }
    obj.insert("additionalProperties".into(), json!(false));
    Value::Object(obj)
}

fn history_schema_props(props: &mut Vec<(&'static str, Value)>) {
    props.push((
        "period",
        prop_string(
            "record resolution: one of 1m, 10m, 20m, 120m or 480m (default: the finest resolution that still holds the start of the range)",
        ),
    ));
    props.push((
        "hours",
        prop_number("length of the range in hours, ending at until (1-720, default 24)"),
    ));
    props.push((
        "until",
        prop_string(
            "end of the range as an RFC3339 time, e.g. 2026-01-02T15:04:05Z (default: now)",
        ),
    ));
}

fn scope_schema_props(props: &mut Vec<(&'static str, Value)>) {
    props.push((
        "system",
        prop_string("system name or id (default: all systems visible to the user)"),
    ));
    props.push((
        "limit",
        prop_integer("maximum number of results (1-200, default 200)"),
    ));
}

fn tool_def(name: &str, description: &str, input_schema: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema,
    })
}

fn tool_definitions() -> Vec<Value> {
    let mut tools = Vec::new();

    tools.push(tool_def(
        "list_systems",
        "List monitored systems visible to the authenticated user with tags, current CPU, memory, swap, disk, inode, bandwidth, temperature, battery, Wi-Fi signal and status. temp_c is the highest sensor (or the agent's configured primary sensor); use get_system for all sensors. Pass tag to list only systems with that tag (ignoring case).",
        schema_object(
            vec![("tag", prop_string("only systems with this tag (case-insensitive)"))],
            vec![],
        ),
    ));

    tools.push(tool_def(
        "get_system",
        "Get hardware details and current usage (including temperatures, GPUs, fans, battery, Wi-Fi signal, TCP connections and swap) for one system, looked up by name or id. swap_io_bps is omitted when the agent doesn't report it.",
        schema_object(
            vec![("system", prop_string("system name or id"))],
            vec!["system"],
        ),
    ));

    let mut stats_props: Vec<(&'static str, Value)> =
        vec![("system", prop_string("system name or id"))];
    history_schema_props(&mut stats_props);
    tools.push(tool_def(
        "get_system_stats",
        "Get historical metrics for one system over a time range. Records are stored at 1m, 10m, 20m, 120m and 480m resolutions, kept for 1h, 12h, 24h, 7d and 30d respectively. The range covers hours ending at until (default now), so a past incident can be inspected with e.g. hours=2 and until set shortly after it; by default the finest resolution still holding the start of the range is used. Samples are averages over each record's interval; the summary's max CPU, memory, bandwidth and disk I/O values are the peaks within those intervals, each with the time of the record holding it (the peak falls within the interval ending at that time). net_errors and net_discards are the number of network packet errors and discards in each record's interval, omitted when zero or not reported. swap_pct is swap utilization, omitted when not reported. inodes_pct is the root filesystem's inode usage, omitted when not reported.",
        schema_object(stats_props, vec!["system"]),
    ));

    let mut container_stats_props: Vec<(&'static str, Value)> = vec![
        ("system", prop_string("system name or id")),
        (
            "container",
            prop_string(
                "only containers whose name contains this text; their time series samples are included too",
            ),
        ),
        (
            "sort",
            prop_string(
                "one of cpu, memory, net, disk_read or disk_write (by peak value, highest first; default cpu)",
            ),
        ),
        (
            "limit",
            prop_integer("maximum number of containers (1-200, default 200)"),
        ),
    ];
    history_schema_props(&mut container_stats_props);
    tools.push(tool_def(
        "get_container_stats",
        "Get historical CPU, memory, network and disk I/O usage of one system's containers over a time range: average and peak values per container, with the time of each peak, sorted by peak CPU by default. To find which containers caused a past spike seen in get_system_stats, set until and hours to a window around it. Pass container to also get that container's time series samples. Resolutions and retention are the same as get_system_stats. Peaks within an interval are not stored for containers, so at resolutions coarser than 1m their max values are the highest interval averages and short spikes appear diluted. Disk I/O is omitted when not reported.",
        schema_object(container_stats_props, vec!["system"]),
    ));

    let mut containers_props: Vec<(&'static str, Value)> = Vec::new();
    scope_schema_props(&mut containers_props);
    containers_props.push((
        "sort",
        prop_string("one of memory, cpu, net, disk_read, disk_write or name (default memory, highest first)"),
    ));
    containers_props.push((
        "name",
        prop_string("only containers whose name contains this text"),
    ));
    containers_props.push((
        "health",
        prop_string(
            "only containers with this health check state: none, starting, healthy or unhealthy",
        ),
    ));
    containers_props.push((
        "state",
        prop_string("only containers in this state: running, stopped (cleanly stopped, paused or created) or crashed (exited with an error code, restarting or dead)"),
    ));
    tools.push(tool_def(
        "list_containers",
        "List docker/podman containers with current state, status, health, CPU, memory, network and disk I/O usage. Stopped and crashed containers are included (with no usage); use state=crashed to find failed containers. Omit system to search all visible systems at once; results are sorted by memory (highest first) by default, so e.g. sort=memory with limit=5 answers 'which containers use the most memory'. Disk I/O is omitted when not reported.",
        schema_object(containers_props, vec![]),
    ));

    tools.push(tool_def(
        "list_alerts",
        "List the authenticated user's alert configurations (CPU, memory, disk, status, etc.) with state.",
        schema_object(vec![], vec![]),
    ));

    tools.push(tool_def(
        "list_alert_events",
        "List triggered/resolved alert history events for the authenticated user's alerts over a time range. Use this to answer questions like 'what alerts fired recently and are they resolved'.",
        schema_object(
            vec![(
                "hours",
                prop_number("how many hours to look back (1-720, default 168 = 7 days)"),
            )],
            vec![],
        ),
    ));

    let mut services_props: Vec<(&'static str, Value)> = Vec::new();
    scope_schema_props(&mut services_props);
    services_props.push((
        "sort",
        prop_string("one of name, cpu or memory (default name; cpu and memory sort highest first)"),
    ));
    services_props.push((
        "name",
        prop_string("only services whose name contains this text"),
    ));
    services_props.push((
        "state",
        prop_string("only services in this state: active, inactive, failed, activating, deactivating or reloading"),
    ));
    tools.push(tool_def(
        "list_services",
        "List systemd services and timers (names ending in .timer) with state, CPU and memory usage. Omit system to search all visible systems at once; use state=failed to spot broken services anywhere.",
        schema_object(services_props, vec![]),
    ));

    let mut disk_props: Vec<(&'static str, Value)> = Vec::new();
    scope_schema_props(&mut disk_props);
    disk_props.push((
        "problems_only",
        prop_boolean(
            "only SMART devices in WARNING or FAILED state and ZFS pools that are not ONLINE",
        ),
    ));
    tools.push(tool_def(
        "get_disk_health",
        "Get SMART health of physical disks (state, temperature, power-on hours) and ZFS pool status. Omit system to check all visible systems at once; use problems_only to list only failing disks and degraded pools.",
        schema_object(disk_props, vec![]),
    ));

    let mut monitor_props: Vec<(&'static str, Value)> = Vec::new();
    scope_schema_props(&mut monitor_props);
    monitor_props.push((
        "sort",
        prop_string(
            "one of target, latency or loss (default target; latency and loss sort highest first)",
        ),
    ));
    tools.push(tool_def(
        "list_network_monitors",
        "List network endpoint monitors (ping/tcp/http/dns) with latest latency and loss. Omit system to list monitors of all visible systems; sort by latency or loss to find the worst endpoints.",
        schema_object(monitor_props, vec![]),
    ));

    tools
}

// ---------------------------------------------------------------------------
// Shared helpers

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn time_pair_is_empty(v: &[String; 2]) -> bool {
    v[0].is_empty() && v[1].is_empty()
}

fn share_all_systems() -> bool {
    get_env("SHARE_ALL_SYSTEMS").as_deref() == Some("true")
}

enum Bind {
    Text(String),
    Int(i64),
}

async fn fetch_all(
    pool: &SqlitePool,
    sql: String,
    binds: Vec<Bind>,
) -> Result<Vec<SqliteRow>, sqlx::Error> {
    let mut q = sqlx::query(sqlx::AssertSqlSafe(sql));
    for bind in binds {
        q = match bind {
            Bind::Text(v) => q.bind(v),
            Bind::Int(v) => q.bind(v),
        };
    }
    q.fetch_all(pool).await
}

fn row_opt_string(row: &SqliteRow, col: &str) -> Option<String> {
    match row.try_get::<Option<String>, _>(col) {
        Ok(v) => v,
        Err(_) => row
            .try_get::<Option<i64>, _>(col)
            .ok()
            .flatten()
            .map(|v| v.to_string())
            .or_else(|| {
                row.try_get::<Option<f64>, _>(col)
                    .ok()
                    .flatten()
                    .map(|v| v.to_string())
            }),
    }
}

fn row_string(row: &SqliteRow, col: &str) -> String {
    row_opt_string(row, col).unwrap_or_default()
}

fn row_f64(row: &SqliteRow, col: &str) -> f64 {
    if let Ok(Some(v)) = row.try_get::<Option<f64>, _>(col) {
        return v;
    }
    if let Ok(Some(v)) = row.try_get::<Option<i64>, _>(col) {
        return v as f64;
    }
    if let Ok(Some(s)) = row.try_get::<Option<String>, _>(col) {
        return s.trim().parse::<f64>().unwrap_or(0.0);
    }
    0.0
}

fn row_i64(row: &SqliteRow, col: &str) -> i64 {
    if let Ok(Some(v)) = row.try_get::<Option<i64>, _>(col) {
        return v;
    }
    if let Ok(Some(v)) = row.try_get::<Option<f64>, _>(col) {
        return v as i64;
    }
    if let Ok(Some(s)) = row.try_get::<Option<String>, _>(col) {
        let s = s.trim();
        if let Ok(v) = s.parse::<i64>() {
            return v;
        }
        if let Ok(v) = s.parse::<f64>() {
            return v as i64;
        }
    }
    0
}

fn row_bool(row: &SqliteRow, col: &str) -> bool {
    if let Ok(Some(v)) = row.try_get::<Option<bool>, _>(col) {
        return v;
    }
    if let Ok(Some(v)) = row.try_get::<Option<i64>, _>(col) {
        return v != 0;
    }
    if let Ok(Some(v)) = row.try_get::<Option<f64>, _>(col) {
        return v != 0.0;
    }
    if let Ok(Some(v)) = row.try_get::<Option<String>, _>(col) {
        return matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "t" | "true" | "yes" | "y" | "on"
        );
    }
    false
}

fn parse_pb_datetime(input: &str) -> Option<DateTime<Utc>> {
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

fn format_rfc3339(dt: &DateTime<Utc>) -> String {
    dt.with_timezone(&Utc)
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

fn format_pb_rfc_or_zero(raw: &str) -> String {
    parse_pb_datetime(raw)
        .map(|dt| format_rfc3339(&dt))
        .unwrap_or_else(|| ZERO_RFC3339.to_string())
}

fn pb_rfc_nonzero(raw: &str) -> Option<String> {
    let dt = parse_pb_datetime(raw)?;
    let formatted = format_rfc3339(&dt);
    if formatted == ZERO_RFC3339 {
        None
    } else {
        Some(formatted)
    }
}

fn format_unix_rfc3339(sec: i64) -> String {
    DateTime::from_timestamp(sec, 0)
        .map(|dt| format_rfc3339(&dt))
        .unwrap_or_default()
}

fn format_millis_rfc3339(ms: i64) -> String {
    DateTime::from_timestamp_millis(ms)
        .map(|dt| format_rfc3339(&dt))
        .unwrap_or_default()
}

fn arg_str(args: &Map<String, Value>, key: &str) -> String {
    args.get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn arg_f64(args: &Map<String, Value>, key: &str) -> f64 {
    match args.get(key) {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(s)) => s.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    }
}

fn arg_i64(args: &Map<String, Value>, key: &str) -> i64 {
    match args.get(key) {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f as i64))
            .unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0),
        _ => 0,
    }
}

fn arg_bool(args: &Map<String, Value>, key: &str) -> bool {
    match args.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0) != 0.0,
        _ => false,
    }
}

fn resolve_limit(limit: i64) -> usize {
    if limit <= 0 || limit > MAX_LIST_RECORDS as i64 {
        MAX_LIST_RECORDS
    } else {
        limit as usize
    }
}

fn json_string_array(raw: &str) -> Vec<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Vec::new();
    }
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Array(items)) => items
            .into_iter()
            .filter_map(|v| match v {
                Value::String(s) if !s.is_empty() => Some(s),
                _ => None,
            })
            .collect(),
        Ok(Value::String(s)) if !s.is_empty() => vec![s],
        _ => Vec::new(),
    }
}

fn to_value<T: Serialize>(value: T) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|e| e.to_string())
}

fn join_notes(notes: Vec<String>) -> String {
    notes
        .into_iter()
        .filter(|n| !n.is_empty())
        .collect::<Vec<_>>()
        .join("; ")
}

fn require_mcp_auth(auth: &Option<AuthUser>) -> Result<&AuthUser, String> {
    auth.as_ref().ok_or_else(|| {
        "missing authenticated user; create an API key in Settings > API Keys and send it in the Authorization header of your MCP client".to_string()
    })
}

// ---------------------------------------------------------------------------
// System records, visibility and scopes

#[derive(Debug, Clone, Default)]
struct WifiData {
    ssid: String,
    signal: Option<f64>,
    access_point: bool,
}

#[derive(Debug, Clone, Default)]
struct SystemInfo {
    cpu: f64,
    mem_pct: f64,
    swap_pct: Option<f64>,
    disk_pct: f64,
    inodes_pct: f64,
    agent_version: String,
    dashboard_temp: f64,
    gpu_pct: f64,
    uptime: u64,
    last_seen: i64,
    bandwidth_bytes: u64,
    bandwidth_legacy: f64,
    load_avg: Option<[f64; 3]>,
    package_updates: Vec<u16>,
    battery: Option<(u8, u8)>,
    wifi: BTreeMap<String, WifiData>,
}

fn value_as_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64().or_else(|| {
            let f = n.as_f64()?;
            if f.is_finite() && f >= 0.0 {
                Some(f as u64)
            } else {
                None
            }
        }),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

#[allow(clippy::field_reassign_with_default)]
fn parse_system_info(raw: &str) -> SystemInfo {
    let raw = raw.trim();
    if raw.is_empty() {
        return SystemInfo::default();
    }
    let Ok(value) = serde_json::from_str::<Value>(raw) else {
        return SystemInfo::default();
    };
    let Some(obj) = value.as_object() else {
        return SystemInfo::default();
    };
    let mut info = SystemInfo::default();
    info.cpu = obj.get("cpu").and_then(Value::as_f64).unwrap_or(0.0);
    info.mem_pct = obj.get("mp").and_then(Value::as_f64).unwrap_or(0.0);
    info.swap_pct = obj.get("sp").and_then(Value::as_f64);
    info.disk_pct = obj.get("dp").and_then(Value::as_f64).unwrap_or(0.0);
    info.inodes_pct = obj.get("ip").and_then(Value::as_f64).unwrap_or(0.0);
    info.agent_version = obj
        .get("v")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    info.dashboard_temp = obj.get("dt").and_then(Value::as_f64).unwrap_or(0.0);
    info.gpu_pct = obj.get("g").and_then(Value::as_f64).unwrap_or(0.0);
    info.uptime = obj.get("u").and_then(value_as_u64).unwrap_or(0);
    info.last_seen = obj
        .get("ls")
        .and_then(Value::as_i64)
        .or_else(|| obj.get("ls").and_then(Value::as_f64).map(|v| v as i64))
        .unwrap_or(0);
    info.bandwidth_bytes = obj.get("bb").and_then(value_as_u64).unwrap_or(0);
    info.bandwidth_legacy = obj.get("b").and_then(Value::as_f64).unwrap_or(0.0);

    if let Some(Value::Array(items)) = obj.get("la")
        && items.len() >= 3
        && let (Some(a), Some(b), Some(c)) =
            (items[0].as_f64(), items[1].as_f64(), items[2].as_f64())
    {
        let arr = [a, b, c];
        if arr != [0.0, 0.0, 0.0] {
            info.load_avg = Some(arr);
        }
    }

    if let Some(Value::Array(items)) = obj.get("pu") {
        info.package_updates = items
            .iter()
            .filter_map(|v| {
                v.as_u64()
                    .or_else(|| v.as_f64().map(|f| f as u64))
                    .map(|n| n as u16)
            })
            .collect();
    }

    if let Some(Value::Array(items)) = obj.get("bat")
        && items.len() >= 2
        && let (Some(p), Some(s)) = (
            items[0]
                .as_u64()
                .or_else(|| items[0].as_f64().map(|f| f as u64)),
            items[1]
                .as_u64()
                .or_else(|| items[1].as_f64().map(|f| f as u64)),
        )
    {
        let battery = (p as u8, s as u8);
        if battery != (0, 0) {
            info.battery = Some(battery);
        }
    }

    if let Some(Value::Object(wifi_map)) = obj.get("wf") {
        for (iface, raw_wifi) in wifi_map {
            let Some(wifi) = raw_wifi.as_object() else {
                continue;
            };
            info.wifi.insert(
                iface.clone(),
                WifiData {
                    ssid: wifi
                        .get("s")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    signal: wifi.get("r").and_then(Value::as_f64),
                    access_point: wifi.get("a").and_then(Value::as_bool).unwrap_or(false),
                },
            );
        }
    }
    info
}

#[derive(Debug, Clone)]
struct SystemRecord {
    id: String,
    name: String,
    host: String,
    status: String,
    tags: Vec<String>,
    info: SystemInfo,
    port: String,
    created: String,
    users: Vec<String>,
}

fn system_from_row(row: &SqliteRow) -> SystemRecord {
    let tags_raw = row_string(row, "tags");
    let tags = json_string_array(&tags_raw);
    let users_raw = row_string(row, "users");
    let info_raw = row_string(row, "info");
    SystemRecord {
        id: row_string(row, "id"),
        name: row_string(row, "name"),
        host: row_string(row, "host"),
        status: row_string(row, "status"),
        tags,
        info: parse_system_info(&info_raw),
        port: row_string(row, "port"),
        created: row_string(row, "created"),
        users: json_string_array(&users_raw),
    }
}

fn system_visible(auth: &AuthUser, record: &SystemRecord) -> bool {
    auth.is_superuser() || share_all_systems() || record.users.iter().any(|u| u == auth.id())
}

async fn resolve_system(
    pool: &SqlitePool,
    auth: &AuthUser,
    system: &str,
) -> Result<SystemRecord, String> {
    let not_found = || format!("system {:?} {NOT_VISIBLE_MSG}", system);
    let rows = sqlx::query(
        "SELECT id, name, host, status, COALESCE(CAST(tags AS TEXT), '') AS tags, COALESCE(CAST(info AS TEXT), '') AS info, port, created, COALESCE(CAST(users AS TEXT), '') AS users FROM systems WHERE name = ? OR id = ? LIMIT 200",
    )
    .bind(system)
    .bind(system)
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;
    if rows.is_empty() {
        return Err(not_found());
    }
    let records: Vec<SystemRecord> = rows.iter().map(system_from_row).collect();
    if let Some(record) = records.iter().find(|r| r.id == system) {
        if system_visible(auth, record) {
            return Ok(record.clone());
        }
        return Err(not_found());
    }
    let visible: Vec<&SystemRecord> = records.iter().filter(|r| system_visible(auth, r)).collect();
    match visible.len() {
        0 => Err(not_found()),
        1 => Ok(visible[0].clone()),
        n => Err(format!(
            "system name {:?} is ambiguous ({n} visible systems match); use the system id instead",
            system
        )),
    }
}

struct RecordScope {
    system_id: Option<String>,
    system_name: Option<String>,
    visible_uid: Option<String>,
}

async fn resolve_scope(
    pool: &SqlitePool,
    auth: &AuthUser,
    system: &str,
) -> Result<RecordScope, String> {
    if !system.is_empty() {
        let record = resolve_system(pool, auth, system).await?;
        return Ok(RecordScope {
            system_id: Some(record.id),
            system_name: Some(record.name),
            visible_uid: None,
        });
    }
    let visible_uid = if auth.is_superuser() || share_all_systems() {
        None
    } else {
        Some(auth.id().to_string())
    };
    Ok(RecordScope {
        system_id: None,
        system_name: None,
        visible_uid,
    })
}

fn apply_scope(scope: &RecordScope, clauses: &mut Vec<String>, binds: &mut Vec<Bind>) {
    if let Some(id) = &scope.system_id {
        clauses.push("system = ?".to_string());
        binds.push(Bind::Text(id.clone()));
    } else if let Some(uid) = &scope.visible_uid {
        clauses.push(
            "system IN (SELECT id FROM systems WHERE EXISTS (SELECT 1 FROM json_each(systems.users) je WHERE je.value = ?))"
                .to_string(),
        );
        binds.push(Bind::Text(uid.clone()));
    }
}

fn collect_system_ids(rows: &[SqliteRow]) -> Vec<String> {
    let mut ids = Vec::new();
    let mut seen = HashSet::new();
    for row in rows {
        let id = row_string(row, "system");
        if !id.is_empty() && seen.insert(id.clone()) {
            ids.push(id);
        }
    }
    ids
}

async fn resolve_system_names(
    pool: &SqlitePool,
    ids: &[String],
) -> Option<BTreeMap<String, String>> {
    if ids.is_empty() {
        return None;
    }
    let mut unique = Vec::new();
    let mut seen = HashSet::new();
    for id in ids {
        if !id.is_empty() && seen.insert(id.clone()) {
            unique.push(id.clone());
        }
    }
    if unique.is_empty() {
        return None;
    }
    let placeholders = vec!["?"; unique.len()].join(",");
    let sql = format!("SELECT id, name FROM systems WHERE id IN ({placeholders})");
    let mut q = sqlx::query(sqlx::AssertSqlSafe(sql));
    for id in unique {
        q = q.bind(id);
    }
    let rows = q.fetch_all(pool).await.ok()?;
    let mut names = BTreeMap::new();
    for row in rows {
        names.insert(row_string(&row, "id"), row_string(&row, "name"));
    }
    if names.is_empty() { None } else { Some(names) }
}

async fn scope_system_names(
    pool: &SqlitePool,
    scope: &RecordScope,
    rows: &[SqliteRow],
) -> Option<BTreeMap<String, String>> {
    if scope.system_name.is_some() {
        return None;
    }
    let ids = collect_system_ids(rows);
    resolve_system_names(pool, &ids).await
}

// ---------------------------------------------------------------------------
// Output types

#[derive(Debug, Clone, Serialize, Default)]
struct UpdatesInfo {
    total: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    security: Option<i64>,
    #[serde(skip_serializing_if = "is_zero_i64")]
    phased: i64,
}

#[derive(Debug, Clone, Serialize, Default)]
struct BatteryInfo {
    percent: u8,
    #[serde(skip_serializing_if = "String::is_empty")]
    state: String,
}

#[derive(Debug, Clone, Serialize, Default)]
struct WifiInfo {
    #[serde(skip_serializing_if = "String::is_empty")]
    ssid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    signal_dbm: Option<f64>,
    #[serde(skip_serializing_if = "is_false")]
    access_point: bool,
}

#[derive(Debug, Clone, Serialize)]
struct SystemList {
    count: usize,
    #[serde(skip_serializing_if = "is_false")]
    truncated: bool,
    systems: Vec<SystemSummary>,
}

#[derive(Debug, Clone, Serialize, Default)]
struct SystemSummary {
    id: String,
    name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    host: String,
    status: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tags: Vec<String>,
    #[serde(skip_serializing_if = "is_zero_f64")]
    cpu_pct: f64,
    #[serde(skip_serializing_if = "is_zero_f64")]
    memory_pct: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    swap_pct: Option<f64>,
    #[serde(skip_serializing_if = "is_zero_f64")]
    disk_pct: f64,
    #[serde(skip_serializing_if = "is_zero_f64")]
    inodes_pct: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    bandwidth_bps: Option<u64>,
    #[serde(skip_serializing_if = "is_zero_f64")]
    temp_c: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    load_avg: Option<[f64; 3]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    updates: Option<UpdatesInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    battery: Option<BatteryInfo>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    wifi: BTreeMap<String, WifiInfo>,
    #[serde(skip_serializing_if = "String::is_empty")]
    agent_version: String,
    #[serde(skip_serializing_if = "is_zero_u64")]
    uptime_seconds: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    last_seen: String,
}

fn battery_state_name(state: u8) -> &'static str {
    match state {
        1 => "empty",
        2 => "full",
        3 => "charging",
        4 => "discharging",
        5 => "idle",
        _ => "",
    }
}

fn new_system_summary(record: &SystemRecord) -> SystemSummary {
    let info = &record.info;
    let mut summary = SystemSummary {
        id: record.id.clone(),
        name: record.name.clone(),
        host: record.host.clone(),
        status: record.status.clone(),
        tags: record.tags.clone(),
        cpu_pct: info.cpu,
        memory_pct: info.mem_pct,
        swap_pct: info.swap_pct,
        disk_pct: info.disk_pct,
        inodes_pct: info.inodes_pct,
        temp_c: info.dashboard_temp,
        agent_version: info.agent_version.clone(),
        uptime_seconds: info.uptime,
        ..Default::default()
    };
    if info.last_seen > 0 {
        summary.last_seen = format_unix_rfc3339(info.last_seen);
    }
    if info.bandwidth_bytes > 0 {
        summary.bandwidth_bps = Some(info.bandwidth_bytes);
    } else if info.bandwidth_legacy > 0.0 {
        summary.bandwidth_bps = Some((info.bandwidth_legacy * 1024.0 * 1024.0) as u64);
    }
    summary.load_avg = info.load_avg;
    if !info.package_updates.is_empty() {
        let updates = &info.package_updates;
        let total = updates[0] as i64;
        let security = updates.get(1).map(|v| *v as i64);
        let phased = updates.get(2).map(|v| *v as i64).unwrap_or(0);
        summary.updates = Some(UpdatesInfo {
            total,
            security,
            phased,
        });
    }
    if let Some((percent, state)) = info.battery {
        summary.battery = Some(BatteryInfo {
            percent,
            state: battery_state_name(state).to_string(),
        });
    }
    if !info.wifi.is_empty() {
        let mut wifi = BTreeMap::new();
        for (iface, data) in &info.wifi {
            wifi.insert(
                iface.clone(),
                WifiInfo {
                    ssid: data.ssid.clone(),
                    signal_dbm: data.signal,
                    access_point: data.access_point,
                },
            );
        }
        summary.wifi = wifi;
    }
    summary
}

#[derive(Debug, Clone, Serialize)]
struct TcpConnections {
    established: u32,
    time_wait: u32,
    total: u32,
}

#[derive(Debug, Clone, Serialize)]
struct FsSummary {
    total_gb: f64,
    used_gb: f64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    read_bps: u64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    write_bps: u64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    inodes_total: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    inodes_used: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Default)]
struct SystemCurrent {
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    temperatures: BTreeMap<String, f64>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    gpus: BTreeMap<String, Value>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    filesystems: BTreeMap<String, FsSummary>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    fans: BTreeMap<String, u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    swap_bytes: Option<[u64; 2]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_connections: Option<TcpConnections>,
    #[serde(skip_serializing_if = "Option::is_none")]
    swap_io_bps: Option<[u64; 2]>,
}

#[derive(Debug, Clone, Serialize, Default)]
struct ServerInfo {
    #[serde(skip_serializing_if = "String::is_empty")]
    hostname: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    kernel: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    cpu_model: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    os: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    arch: String,
    #[serde(skip_serializing_if = "is_zero_i64")]
    cores: i64,
    #[serde(skip_serializing_if = "is_zero_i64")]
    threads: i64,
    #[serde(skip_serializing_if = "is_zero_i64")]
    sockets: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory_bytes: Option<u64>,
    #[serde(skip_serializing_if = "is_false")]
    podman: bool,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize)]
struct SystemDetail {
    #[serde(flatten)]
    summary: SystemSummary,
    #[serde(skip_serializing_if = "String::is_empty")]
    port: String,
    #[serde(skip_serializing_if = "is_zero_f64")]
    gpu_pct: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    current: Option<SystemCurrent>,
    #[serde(skip_serializing_if = "String::is_empty")]
    created: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    server: Option<ServerInfo>,
}

fn gpu_to_value(gpu: &GpuData) -> Value {
    let mut obj = Map::new();
    obj.insert("n".into(), Value::String(gpu.name.clone()));
    if gpu.memory_used != 0.0 {
        obj.insert("mu".into(), json!(gpu.memory_used));
    }
    if gpu.memory_total != 0.0 {
        obj.insert("mt".into(), json!(gpu.memory_total));
    }
    obj.insert("u".into(), json!(gpu.usage));
    if gpu.power != 0.0 {
        obj.insert("p".into(), json!(gpu.power));
    }
    if let Some(engines) = &gpu.engines
        && !engines.is_empty()
    {
        obj.insert("e".into(), json!(engines));
    }
    if gpu.power_pkg != 0.0 {
        obj.insert("pp".into(), json!(gpu.power_pkg));
    }
    Value::Object(obj)
}

fn fs_summary(fs: &FsStats) -> FsSummary {
    let mut summary = FsSummary {
        total_gb: fs.disk_total,
        used_gb: fs.disk_used,
        read_bps: fs.disk_read_bytes,
        write_bps: fs.disk_write_bytes,
        inodes_total: 0,
        inodes_used: None,
    };
    if summary.read_bps == 0 && (fs.disk_read_ps > 0.0 || fs.disk_write_ps > 0.0) {
        summary.read_bps = (fs.disk_read_ps * 1024.0 * 1024.0) as u64;
        summary.write_bps = (fs.disk_write_ps * 1024.0 * 1024.0) as u64;
    }
    if fs.inodes_total > 0.0 {
        summary.inodes_total = fs.inodes_total as u64;
        summary.inodes_used = Some(fs.inodes_used as u64);
    }
    summary
}

fn system_current_from_stats(stats: &SystemStats) -> Option<SystemCurrent> {
    let mut current = SystemCurrent {
        swap_io_bps: stats.swap_io,
        ..Default::default()
    };
    if let Some(temps) = &stats.temperatures
        && !temps.is_empty()
    {
        current.temperatures = temps.iter().map(|(k, v)| (k.clone(), *v)).collect();
    }
    if let Some(gpus) = &stats.gpu_data
        && !gpus.is_empty()
    {
        current.gpus = gpus
            .iter()
            .map(|(k, v)| (k.clone(), gpu_to_value(v)))
            .collect();
    }
    if let Some(fans) = &stats.fans
        && !fans.is_empty()
    {
        current.fans = fans.iter().map(|(k, v)| (k.clone(), *v)).collect();
    }
    if stats.swap_bytes != [0, 0] {
        current.swap_bytes = Some(stats.swap_bytes);
    }
    if stats.tcp_connections != [0, 0, 0] {
        current.tcp_connections = Some(TcpConnections {
            established: stats.tcp_connections[0],
            time_wait: stats.tcp_connections[1],
            total: stats.tcp_connections[2],
        });
    }
    if let Some(extra_fs) = &stats.extra_fs
        && !extra_fs.is_empty()
    {
        let mut filesystems = BTreeMap::new();
        for (name, fs) in extra_fs {
            if let Some(fs) = fs {
                filesystems.insert(name.clone(), fs_summary(fs));
            }
        }
        if !filesystems.is_empty() {
            current.filesystems = filesystems;
        }
    }
    if current.temperatures.is_empty()
        && current.gpus.is_empty()
        && current.filesystems.is_empty()
        && current.fans.is_empty()
        && current.swap_bytes.is_none()
        && current.tcp_connections.is_none()
        && current.swap_io_bps.is_none()
    {
        return None;
    }
    Some(current)
}

#[derive(Debug, Clone, Serialize, Default)]
struct StatsSummary {
    count: usize,
    avg_cpu_pct: f64,
    max_cpu_pct: f64,
    #[serde(skip_serializing_if = "String::is_empty")]
    max_cpu_time: String,
    avg_memory_pct: f64,
    max_memory_pct: f64,
    #[serde(skip_serializing_if = "String::is_empty")]
    max_memory_time: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    avg_swap_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_swap_pct: Option<f64>,
    avg_disk_pct: f64,
    max_disk_pct: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    avg_inodes_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_inodes_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    avg_bandwidth_bps: Option<[f64; 2]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_bandwidth_bps: Option<[f64; 2]>,
    #[serde(skip_serializing_if = "time_pair_is_empty")]
    max_bandwidth_time: [String; 2],
    #[serde(skip_serializing_if = "Option::is_none")]
    avg_disk_io_bps: Option<[f64; 2]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_disk_io_bps: Option<[f64; 2]>,
    #[serde(skip_serializing_if = "time_pair_is_empty")]
    max_disk_io_time: [String; 2],
}

#[derive(Debug, Clone, Serialize)]
struct StatsSample {
    time: String,
    cpu_pct: f64,
    memory_pct: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    swap_pct: Option<f64>,
    disk_pct: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    inodes_pct: Option<f64>,
    #[serde(skip_serializing_if = "is_zero_u64")]
    net_sent_bps: u64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    net_recv_bps: u64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    net_errors: u64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    net_discards: u64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    disk_read_bps: u64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    disk_write_bps: u64,
}

#[derive(Debug, Clone, Serialize)]
struct SystemStatsResult {
    system: String,
    period: String,
    from: String,
    to: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    note: String,
    summary: StatsSummary,
    samples: Vec<StatsSample>,
}

#[derive(Debug, Clone, Serialize)]
struct ContainerSummary {
    name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    system: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    image: String,
    state: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    health: String,
    #[serde(skip_serializing_if = "is_zero_f64")]
    cpu_pct: f64,
    #[serde(skip_serializing_if = "is_zero_f64")]
    mem_mb: f64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    net_bps: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk_read_bps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk_write_bps: Option<u64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    ports: String,
    #[serde(skip_serializing_if = "is_false")]
    update_available: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ContainerList {
    #[serde(skip_serializing_if = "String::is_empty")]
    system: String,
    count: usize,
    #[serde(skip_serializing_if = "is_false")]
    truncated: bool,
    containers: Vec<ContainerSummary>,
}

#[derive(Debug, Clone, Serialize)]
struct AlertSummary {
    id: String,
    system: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    min: Option<f64>,
    #[serde(skip_serializing_if = "is_false")]
    triggered: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<Value>,
    #[serde(skip_serializing_if = "String::is_empty")]
    created: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    updated: String,
}

#[derive(Debug, Clone, Serialize)]
struct AlertList {
    count: usize,
    #[serde(skip_serializing_if = "is_false")]
    truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    systems: Option<BTreeMap<String, String>>,
    alerts: Vec<AlertSummary>,
}

#[derive(Debug, Clone, Serialize)]
struct AlertEvent {
    id: String,
    system: String,
    name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    monitor_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<f64>,
    triggered_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    resolved_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct AlertEventList {
    count: usize,
    #[serde(skip_serializing_if = "is_false")]
    truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    systems: Option<BTreeMap<String, String>>,
    events: Vec<AlertEvent>,
}

#[derive(Debug, Clone, Serialize)]
struct ServiceSummary {
    name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    system: String,
    state: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    sub: String,
    #[serde(skip_serializing_if = "is_zero_f64")]
    cpu_pct: f64,
    #[serde(skip_serializing_if = "is_zero_f64")]
    cpu_peak_pct: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    mem_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mem_peak_bytes: Option<u64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    updated: String,
}

#[derive(Debug, Clone, Serialize)]
struct ServiceList {
    #[serde(skip_serializing_if = "String::is_empty")]
    system: String,
    count: usize,
    #[serde(skip_serializing_if = "is_false")]
    truncated: bool,
    services: Vec<ServiceSummary>,
}

#[derive(Debug, Clone, Serialize)]
struct SmartDevice {
    name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    system: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    model: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    state: String,
    #[serde(rename = "type", skip_serializing_if = "String::is_empty")]
    ty: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    serial: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    firmware: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    capacity_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    temp_c: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    power_on_hours: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    power_cycles: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
struct ZfsPool {
    name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    system: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    display_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    health: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    alloc_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    free_bytes: Option<u64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    updated: String,
}

#[derive(Debug, Clone, Serialize)]
struct DiskHealth {
    #[serde(skip_serializing_if = "String::is_empty")]
    system: String,
    #[serde(skip_serializing_if = "is_false")]
    truncated: bool,
    smart_devices: Vec<SmartDevice>,
    zfs_pools: Vec<ZfsPool>,
}

#[derive(Debug, Clone, Serialize)]
struct NetworkMonitor {
    #[serde(skip_serializing_if = "String::is_empty")]
    name: String,
    target: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    system: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    protocol: String,
    #[serde(skip_serializing_if = "is_zero_u16")]
    port: u16,
    enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    latency_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    latency_avg_1h_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    latency_max_1h_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    loss_pct_1h: Option<f64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    updated: String,
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize)]
struct NetworkMonitorList {
    #[serde(skip_serializing_if = "String::is_empty")]
    system: String,
    count: usize,
    #[serde(skip_serializing_if = "is_false")]
    truncated: bool,
    monitors: Vec<NetworkMonitor>,
}

#[derive(Debug, Clone, Serialize, Default)]
struct ContainerSample {
    time: String,
    cpu_pct: f64,
    mem_mb: f64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    net_bps: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk_io_bps: Option<[u64; 2]>,
}

#[derive(Debug, Clone, Serialize)]
struct ContainerHistory {
    name: String,
    sample_count: usize,
    avg_cpu_pct: f64,
    max_cpu_pct: f64,
    max_cpu_time: String,
    avg_mem_mb: f64,
    max_mem_mb: f64,
    max_mem_time: String,
    #[serde(skip_serializing_if = "is_zero_f64")]
    avg_net_bps: f64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    max_net_bps: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    max_net_time: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    avg_disk_io_bps: Option<[f64; 2]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_disk_io_bps: Option<[u64; 2]>,
    #[serde(skip_serializing_if = "time_pair_is_empty")]
    max_disk_io_time: [String; 2],
    #[serde(skip_serializing_if = "Vec::is_empty")]
    samples: Vec<ContainerSample>,
    #[serde(skip)]
    disk_io_count: usize,
}

impl ContainerHistory {
    fn new(name: String) -> Self {
        Self {
            name,
            sample_count: 0,
            avg_cpu_pct: 0.0,
            max_cpu_pct: 0.0,
            max_cpu_time: String::new(),
            avg_mem_mb: 0.0,
            max_mem_mb: 0.0,
            max_mem_time: String::new(),
            avg_net_bps: 0.0,
            max_net_bps: 0,
            max_net_time: String::new(),
            avg_disk_io_bps: None,
            max_disk_io_bps: None,
            max_disk_io_time: [String::new(), String::new()],
            samples: Vec::new(),
            disk_io_count: 0,
        }
    }

    fn add(&mut self, sample: ContainerSample, keep_samples: bool) {
        self.sample_count += 1;
        self.avg_cpu_pct += sample.cpu_pct;
        self.avg_mem_mb += sample.mem_mb;
        self.avg_net_bps += sample.net_bps as f64;
        if self.max_cpu_time.is_empty() || sample.cpu_pct > self.max_cpu_pct {
            self.max_cpu_pct = sample.cpu_pct;
            self.max_cpu_time = sample.time.clone();
        }
        if self.max_mem_time.is_empty() || sample.mem_mb > self.max_mem_mb {
            self.max_mem_mb = sample.mem_mb;
            self.max_mem_time = sample.time.clone();
        }
        if sample.net_bps > self.max_net_bps {
            self.max_net_bps = sample.net_bps;
            self.max_net_time = sample.time.clone();
        }
        if let Some(disk) = sample.disk_io_bps {
            if self.disk_io_count == 0 {
                self.avg_disk_io_bps = Some([0.0, 0.0]);
                self.max_disk_io_bps = Some([0, 0]);
            }
            self.disk_io_count += 1;
            if let (Some(avg), Some(max)) =
                (self.avg_disk_io_bps.as_mut(), self.max_disk_io_bps.as_mut())
            {
                for i in 0..2 {
                    avg[i] += disk[i] as f64;
                    if disk[i] > max[i] {
                        max[i] = disk[i];
                        self.max_disk_io_time[i] = sample.time.clone();
                    }
                }
            }
        }
        if keep_samples {
            self.samples.push(sample);
        }
    }

    fn finish(&mut self) {
        let count = self.sample_count as f64;
        if count > 0.0 {
            self.avg_cpu_pct /= count;
            self.avg_mem_mb /= count;
            self.avg_net_bps /= count;
        }
        if self.disk_io_count > 0
            && let Some(avg) = self.avg_disk_io_bps.as_mut()
        {
            let count = self.disk_io_count as f64;
            avg[0] /= count;
            avg[1] /= count;
        }
        if self.samples.len() > MAX_SAMPLES {
            let stride = self.samples.len().div_ceil(MAX_SAMPLES);
            let mut samples = Vec::with_capacity(MAX_SAMPLES);
            let mut i = 0;
            while i < self.samples.len() {
                samples.push(self.samples[i].clone());
                i += stride;
            }
            self.samples = samples;
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct ContainerStatsResult {
    system: String,
    period: String,
    from: String,
    to: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    note: String,
    count: usize,
    #[serde(skip_serializing_if = "is_false")]
    truncated: bool,
    containers: Vec<ContainerHistory>,
}

#[derive(Debug, Clone, Default)]
struct HistoryParams {
    period: String,
    hours: f64,
    until: String,
}

#[derive(Debug, Clone, Copy)]
struct StatsPeriod {
    period: &'static str,
    retention_secs: i64,
    label: &'static str,
}

const STATS_PERIODS: [StatsPeriod; 5] = [
    StatsPeriod {
        period: "1m",
        retention_secs: 3600,
        label: "1 hour",
    },
    StatsPeriod {
        period: "10m",
        retention_secs: 12 * 3600,
        label: "12 hours",
    },
    StatsPeriod {
        period: "20m",
        retention_secs: 24 * 3600,
        label: "24 hours",
    },
    StatsPeriod {
        period: "120m",
        retention_secs: 7 * 24 * 3600,
        label: "7 days",
    },
    StatsPeriod {
        period: "480m",
        retention_secs: 30 * 24 * 3600,
        label: "30 days",
    },
];

struct StatsRange {
    period: String,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    note: String,
}

fn resolve_period(period: &str, reach: Duration) -> Result<(String, Duration, String), String> {
    for p in STATS_PERIODS {
        let retention = Duration::seconds(p.retention_secs);
        if period == p.period || (period.is_empty() && reach <= retention) {
            return Ok((p.period.to_string(), retention, p.label.to_string()));
        }
    }
    if period.is_empty() {
        let last = STATS_PERIODS[STATS_PERIODS.len() - 1];
        return Ok((
            last.period.to_string(),
            Duration::seconds(last.retention_secs),
            last.label.to_string(),
        ));
    }
    Err(format!(
        "invalid period {:?}: must be one of 1m, 10m, 20m, 120m, 480m",
        period
    ))
}

fn resolve_history(params: &HistoryParams, now: DateTime<Utc>) -> Result<StatsRange, String> {
    let mut hours = params.hours;
    if hours <= 0.0 {
        hours = 24.0;
    }
    hours = hours.min(MAX_STATS_HOURS);
    let mut to = now;
    if !params.until.is_empty() {
        let until = DateTime::parse_from_rfc3339(&params.until)
            .map_err(|_| {
                format!(
                    "invalid until {:?}: must be an RFC3339 time such as 2026-01-02T15:04:05Z",
                    params.until
                )
            })?
            .with_timezone(&Utc);
        if until < now {
            to = until;
        }
    }
    let from = to - Duration::nanoseconds((hours * 3_600_000_000_000.0) as i64);
    let (period, retention, retention_label) = resolve_period(&params.period, now - from)?;
    let mut rng = StatsRange {
        period,
        from,
        to,
        note: String::new(),
    };
    let oldest = now - retention;
    if from < oldest {
        rng.from = oldest;
        if oldest >= to {
            rng.from = to;
            rng.note = format!(
                "{} records are only kept for {}, so this range holds no data",
                rng.period, retention_label
            );
        } else if !params.period.is_empty() {
            rng.note = format!(
                "{} records are only kept for {}, so the range was shortened; omit period to pick a resolution covering {} hours",
                rng.period, retention_label, hours
            );
        } else {
            rng.note = format!(
                "records are only kept for {}, so the range was shortened",
                retention_label
            );
        }
    }
    Ok(rng)
}

fn history_params_from(args: &Map<String, Value>) -> HistoryParams {
    HistoryParams {
        period: arg_str(args, "period"),
        hours: arg_f64(args, "hours"),
        until: arg_str(args, "until"),
    }
}

// ---------------------------------------------------------------------------
// System stats helpers

fn percent_round(ratio: f64) -> f64 {
    (ratio * 100.0 * 100.0).round() / 100.0
}

fn swap_used_pct(s: &SystemStats) -> Option<f64> {
    let (total, used) = if s.swap_bytes[0] == 0 {
        (s.swap, s.swap_used)
    } else {
        (s.swap_bytes[0] as f64, s.swap_bytes[1] as f64)
    };
    if total <= 0.0 {
        return None;
    }
    Some(percent_round(used / total))
}

fn peak_mem_pct(s: &SystemStats) -> f64 {
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let mut total = s.mem_bytes[0] as f64;
    let mut max_used = s.max_mem_bytes as f64;
    if total == 0.0 {
        total = s.mem * GB;
    }
    if max_used == 0.0 {
        max_used = s.max_mem * GB;
    }
    if total == 0.0 || max_used == 0.0 {
        return 0.0;
    }
    percent_round(max_used / total)
}

fn new_stats_sample(record_time: &str, s: &SystemStats) -> StatsSample {
    let swap_pct = swap_used_pct(s);
    let inodes_pct = if s.inodes_total > 0.0 {
        Some(percent_round(s.inodes_used / s.inodes_total))
    } else {
        None
    };
    let (net_sent, net_recv) = if s.bandwidth[0] > 0 || s.bandwidth[1] > 0 {
        (s.bandwidth[0], s.bandwidth[1])
    } else if s.network_sent > 0.0 || s.network_recv > 0.0 {
        (
            (s.network_sent * 1024.0 * 1024.0) as u64,
            (s.network_recv * 1024.0 * 1024.0) as u64,
        )
    } else {
        (0, 0)
    };
    let (disk_read, disk_write) = if s.disk_io[0] > 0 || s.disk_io[1] > 0 {
        (s.disk_io[0], s.disk_io[1])
    } else if s.disk_read_ps > 0.0 || s.disk_write_ps > 0.0 {
        (
            (s.disk_read_ps * 1024.0 * 1024.0) as u64,
            (s.disk_write_ps * 1024.0 * 1024.0) as u64,
        )
    } else {
        (0, 0)
    };
    let mut net_errors = 0u64;
    let mut net_discards = 0u64;
    if let Some(errors) = &s.network_interface_errors {
        for counts in errors.values() {
            net_errors = net_errors
                .saturating_add(counts[0])
                .saturating_add(counts[1]);
            net_discards = net_discards
                .saturating_add(counts[2])
                .saturating_add(counts[3]);
        }
    }
    StatsSample {
        time: record_time.to_string(),
        cpu_pct: s.cpu,
        memory_pct: s.mem_pct,
        swap_pct,
        disk_pct: s.disk_pct,
        inodes_pct,
        net_sent_bps: net_sent,
        net_recv_bps: net_recv,
        net_errors,
        net_discards,
        disk_read_bps: disk_read,
        disk_write_bps: disk_write,
    }
}

fn summarize_stats(decoded: &[(String, SystemStats)]) -> StatsSummary {
    let mut summary = StatsSummary {
        count: decoded.len(),
        ..Default::default()
    };
    if decoded.is_empty() {
        return summary;
    }
    let mut avg_bandwidth = [0.0f64; 2];
    let mut max_bandwidth = [0.0f64; 2];
    let mut avg_disk_io = [0.0f64; 2];
    let mut max_disk_io = [0.0f64; 2];
    let mut swap_sum = 0.0f64;
    let mut swap_max = 0.0f64;
    let mut swap_count = 0usize;
    let mut inodes_sum = 0.0f64;
    let mut inodes_max = 0.0f64;
    let mut inodes_count = 0usize;
    let count = decoded.len() as f64;

    for (item_time, s) in decoded {
        summary.avg_cpu_pct += s.cpu;
        let peak = s.cpu.max(s.max_cpu);
        if summary.max_cpu_time.is_empty() || peak > summary.max_cpu_pct {
            summary.max_cpu_pct = peak;
            summary.max_cpu_time = item_time.clone();
        }
        summary.avg_memory_pct += s.mem_pct;
        let mem_peak = s.mem_pct.max(peak_mem_pct(s));
        if summary.max_memory_time.is_empty() || mem_peak > summary.max_memory_pct {
            summary.max_memory_pct = mem_peak;
            summary.max_memory_time = item_time.clone();
        }
        summary.avg_disk_pct += s.disk_pct;
        summary.max_disk_pct = summary.max_disk_pct.max(s.disk_pct);

        let sample = new_stats_sample("", s);
        if let Some(v) = sample.swap_pct {
            swap_sum += v;
            swap_max = swap_max.max(v);
            swap_count += 1;
        }
        if let Some(v) = sample.inodes_pct {
            inodes_sum += v;
            inodes_max = inodes_max.max(v);
            inodes_count += 1;
        }
        avg_bandwidth[0] += sample.net_sent_bps as f64;
        avg_bandwidth[1] += sample.net_recv_bps as f64;
        avg_disk_io[0] += sample.disk_read_bps as f64;
        avg_disk_io[1] += sample.disk_write_bps as f64;

        let peak_bandwidth = [
            (sample.net_sent_bps as f64)
                .max(s.max_bandwidth[0] as f64)
                .max(s.max_network_sent * 1024.0 * 1024.0),
            (sample.net_recv_bps as f64)
                .max(s.max_bandwidth[1] as f64)
                .max(s.max_network_recv * 1024.0 * 1024.0),
        ];
        let peak_disk_io = [
            (sample.disk_read_bps as f64).max(s.max_disk_io[0] as f64),
            (sample.disk_write_bps as f64).max(s.max_disk_io[1] as f64),
        ];
        for i in 0..2 {
            if peak_bandwidth[i] > max_bandwidth[i] {
                max_bandwidth[i] = peak_bandwidth[i];
                summary.max_bandwidth_time[i] = item_time.clone();
            }
            if peak_disk_io[i] > max_disk_io[i] {
                max_disk_io[i] = peak_disk_io[i];
                summary.max_disk_io_time[i] = item_time.clone();
            }
        }
    }
    summary.avg_cpu_pct /= count;
    summary.avg_memory_pct /= count;
    summary.avg_disk_pct /= count;
    if swap_count > 0 {
        summary.avg_swap_pct = Some(swap_sum / swap_count as f64);
        summary.max_swap_pct = Some(swap_max);
    }
    if inodes_count > 0 {
        summary.avg_inodes_pct = Some(inodes_sum / inodes_count as f64);
        summary.max_inodes_pct = Some(inodes_max);
    }
    summary.avg_bandwidth_bps = Some([avg_bandwidth[0] / count, avg_bandwidth[1] / count]);
    summary.max_bandwidth_bps = Some(max_bandwidth);
    summary.avg_disk_io_bps = Some([avg_disk_io[0] / count, avg_disk_io[1] / count]);
    summary.max_disk_io_bps = Some(max_disk_io);
    summary
}

// ---------------------------------------------------------------------------
// Tool implementations

async fn call_tool(
    state: &Arc<AppState>,
    auth: &Option<AuthUser>,
    name: &str,
    args: &Map<String, Value>,
) -> Result<Value, String> {
    let auth = require_mcp_auth(auth)?;
    match name {
        "list_systems" => tool_list_systems(state, auth, args).await,
        "get_system" => tool_get_system(state, auth, args).await,
        "get_system_stats" => tool_get_system_stats(state, auth, args).await,
        "get_container_stats" => tool_get_container_stats(state, auth, args).await,
        "list_containers" => tool_list_containers(state, auth, args).await,
        "list_alerts" => tool_list_alerts(state, auth).await,
        "list_alert_events" => tool_list_alert_events(state, auth, args).await,
        "list_services" => tool_list_services(state, auth, args).await,
        "get_disk_health" => tool_get_disk_health(state, auth, args).await,
        "list_network_monitors" => tool_list_network_monitors(state, auth, args).await,
        _ => Err(format!("unknown tool {:?}", name)),
    }
}

async fn tool_list_systems(
    state: &Arc<AppState>,
    auth: &AuthUser,
    args: &Map<String, Value>,
) -> Result<Value, String> {
    let tag = arg_str(args, "tag");
    let tag = tag.trim();
    let pool = &state.db;

    let mut clauses = Vec::new();
    let mut binds = Vec::new();
    let visible_all = auth.is_superuser() || share_all_systems();
    if !visible_all {
        clauses.push(
            "EXISTS (SELECT 1 FROM json_each(systems.users) je WHERE je.value = ?)".to_string(),
        );
        binds.push(Bind::Text(auth.id().to_string()));
    }
    let mut sql = "SELECT id, name, host, status, COALESCE(CAST(tags AS TEXT), '') AS tags, COALESCE(CAST(info AS TEXT), '') AS info, port, created, COALESCE(CAST(users AS TEXT), '') AS users FROM systems".to_string();
    if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY name ASC");
    if tag.is_empty() {
        sql.push_str(" LIMIT 201");
    }

    let mut rows = fetch_all(pool, sql, binds)
        .await
        .map_err(|e| e.to_string())?;
    let tag_lower = tag.to_lowercase();
    if !tag.is_empty() {
        rows.retain(|row| {
            let tags = json_string_array(&row_string(row, "tags"));
            tags.iter().any(|t| t.to_lowercase() == tag_lower)
        });
    }
    let truncated = rows.len() > MAX_LIST_RECORDS;
    if truncated {
        rows.truncate(MAX_LIST_RECORDS);
    }
    let systems: Vec<SystemSummary> = rows
        .iter()
        .map(system_from_row)
        .map(|rec| new_system_summary(&rec))
        .collect();
    let result = SystemList {
        count: systems.len(),
        truncated,
        systems,
    };
    to_value(result)
}

async fn tool_get_system(
    state: &Arc<AppState>,
    auth: &AuthUser,
    args: &Map<String, Value>,
) -> Result<Value, String> {
    let system_arg = arg_str(args, "system");
    let pool = &state.db;
    let record = resolve_system(pool, auth, &system_arg).await?;
    let summary = new_system_summary(&record);

    let mut current = None;
    let rows = sqlx::query(
        "SELECT COALESCE(CAST(stats AS TEXT), '') AS stats FROM system_stats WHERE system = ? AND type = '1m' ORDER BY created DESC LIMIT 1",
    )
    .bind(&record.id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    if let Some(row) = rows.first() {
        let raw = row_string(row, "stats");
        if let Ok(stats) = serde_json::from_str::<SystemStats>(&raw) {
            current = system_current_from_stats(&stats);
        }
    }

    let mut server = None;
    let detail_rows = sqlx::query(
        "SELECT hostname, kernel, cpu, arch, cores, threads, sockets, podman, os_name, memory FROM system_details WHERE id = ? LIMIT 1",
    )
    .bind(&record.id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    if let Some(row) = detail_rows.first() {
        let memory = row_f64(row, "memory");
        server = Some(ServerInfo {
            hostname: row_string(row, "hostname"),
            kernel: row_string(row, "kernel"),
            cpu_model: row_string(row, "cpu"),
            arch: row_string(row, "arch"),
            cores: row_i64(row, "cores"),
            threads: row_i64(row, "threads"),
            sockets: row_i64(row, "sockets"),
            podman: row_bool(row, "podman"),
            os: row_string(row, "os_name"),
            memory_bytes: if memory > 0.0 {
                Some(memory as u64)
            } else {
                None
            },
        });
    }

    let detail = SystemDetail {
        summary,
        port: record.port.clone(),
        gpu_pct: record.info.gpu_pct,
        current,
        created: format_pb_rfc_or_zero(&record.created),
        server,
    };
    to_value(detail)
}

async fn tool_get_system_stats(
    state: &Arc<AppState>,
    auth: &AuthUser,
    args: &Map<String, Value>,
) -> Result<Value, String> {
    let params = history_params_from(args);
    let now = Utc::now();
    let rng = resolve_history(&params, now)?;
    let system_arg = arg_str(args, "system");
    let pool = &state.db;
    let record = resolve_system(pool, auth, &system_arg).await?;

    let from_pb = format_pb_date(rng.from);
    let to_pb = format_pb_date(rng.to);
    let rows = sqlx::query(
        "SELECT created, COALESCE(CAST(stats AS TEXT), '') AS stats FROM system_stats WHERE system = ? AND type = ? AND created >= ? AND created <= ? ORDER BY created ASC",
    )
    .bind(&record.id)
    .bind(&rng.period)
    .bind(&from_pb)
    .bind(&to_pb)
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;

    let mut note = rng.note.clone();
    let mut samples = Vec::new();
    let mut summary = StatsSummary::default();
    if rows.is_empty() {
        note = join_notes(vec![
            note,
            format!(
                "no {} records in this range (the system may be new, down or paused)",
                rng.period
            ),
        ]);
    } else {
        let mut decoded: Vec<(String, SystemStats)> = Vec::with_capacity(rows.len());
        for row in &rows {
            let stats_raw = row_string(row, "stats");
            let Ok(stats) = serde_json::from_str::<SystemStats>(&stats_raw) else {
                continue;
            };
            let created = format_pb_rfc_or_zero(&row_string(row, "created"));
            decoded.push((created, stats));
        }
        let skipped = rows.len() - decoded.len();
        if skipped > 0 {
            note = join_notes(vec![
                note,
                format!(
                    "{skipped} of {} records could not be decoded and were skipped",
                    rows.len()
                ),
            ]);
        }
        let stride = if decoded.len() > MAX_SAMPLES {
            decoded.len().div_ceil(MAX_SAMPLES)
        } else {
            1
        };
        for (i, (time, stats)) in decoded.iter().enumerate() {
            if i % stride == 0 {
                samples.push(new_stats_sample(time, stats));
            }
        }
        summary = summarize_stats(&decoded);
    }

    let result = SystemStatsResult {
        system: record.name,
        period: rng.period,
        from: format_rfc3339(&rng.from),
        to: format_rfc3339(&rng.to),
        note,
        summary,
        samples,
    };
    to_value(result)
}

fn container_net_bytes(c: &ContainerStats) -> u64 {
    let net = c.bandwidth[0].saturating_add(c.bandwidth[1]);
    if net > 0 {
        return net;
    }
    ((c.network_sent + c.network_recv) * 1024.0 * 1024.0) as u64
}

fn resolve_container_history_sort(name: &str) -> Result<&'static str, String> {
    let selected = if name.is_empty() { "cpu" } else { name };
    match selected {
        "cpu" => Ok("cpu"),
        "memory" => Ok("memory"),
        "net" => Ok("net"),
        "disk_read" => Ok("disk_read"),
        "disk_write" => Ok("disk_write"),
        other => Err(format!(
            "invalid sort {:?}: must be one of cpu, memory, net, disk_read, disk_write",
            other
        )),
    }
}

async fn tool_get_container_stats(
    state: &Arc<AppState>,
    auth: &AuthUser,
    args: &Map<String, Value>,
) -> Result<Value, String> {
    let sort_by = resolve_container_history_sort(&arg_str(args, "sort"))?;
    let params = history_params_from(args);
    let rng = resolve_history(&params, Utc::now())?;
    let system_arg = arg_str(args, "system");
    let pool = &state.db;
    let record = resolve_system(pool, auth, &system_arg).await?;

    let from_pb = format_pb_date(rng.from);
    let to_pb = format_pb_date(rng.to);
    let rows = sqlx::query(
        "SELECT created, COALESCE(CAST(stats AS TEXT), '') AS stats FROM container_stats WHERE system = ? AND type = ? AND created >= ? AND created <= ? ORDER BY created ASC",
    )
    .bind(&record.id)
    .bind(&rng.period)
    .bind(&from_pb)
    .bind(&to_pb)
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;

    let mut result = ContainerStatsResult {
        system: record.name.clone(),
        period: rng.period.clone(),
        from: format_rfc3339(&rng.from),
        to: format_rfc3339(&rng.to),
        note: rng.note.clone(),
        count: 0,
        truncated: false,
        containers: Vec::new(),
    };
    if rows.is_empty() {
        result.note = join_notes(vec![
            rng.note.clone(),
            format!(
                "no {} container records in this range (the system may have no containers, or be new, down or paused)",
                rng.period
            ),
        ]);
        return to_value(result);
    }

    let filter = arg_str(args, "container");
    let filter_lower = filter.to_lowercase();
    let keep_samples = !filter.is_empty();
    let mut histories: HashMap<String, ContainerHistory> = HashMap::new();
    let mut skipped = 0usize;
    for row in &rows {
        let raw = row_string(row, "stats");
        let parsed: Result<Vec<Option<ContainerStats>>, _> = if raw.trim() == "null" {
            Ok(Vec::new())
        } else {
            serde_json::from_str::<Vec<Option<ContainerStats>>>(&raw)
        };
        let Ok(containers) = parsed else {
            skipped += 1;
            continue;
        };
        let created = format_pb_rfc_or_zero(&row_string(row, "created"));
        for container in containers.into_iter().flatten() {
            if !filter_lower.is_empty() && !container.name.to_lowercase().contains(&filter_lower) {
                continue;
            }
            let history = histories
                .entry(container.name.clone())
                .or_insert_with(|| ContainerHistory::new(container.name.clone()));
            history.add(
                ContainerSample {
                    time: created.clone(),
                    cpu_pct: container.cpu,
                    mem_mb: container.mem,
                    net_bps: container_net_bytes(&container),
                    disk_io_bps: container.disk_io,
                },
                keep_samples,
            );
        }
    }
    if skipped > 0 {
        result.note = join_notes(vec![
            result.note.clone(),
            format!(
                "{skipped} of {} records could not be decoded and were skipped",
                rows.len()
            ),
        ]);
    }
    if histories.is_empty() && !filter.is_empty() {
        result.note = join_notes(vec![
            result.note.clone(),
            format!("no containers matching {:?} in this range", filter),
        ]);
    }

    let mut containers: Vec<ContainerHistory> = histories.into_values().collect();
    for history in &mut containers {
        history.finish();
    }

    fn peak(c: &ContainerHistory, sort_by: &str) -> f64 {
        match sort_by {
            "memory" => c.max_mem_mb,
            "net" => c.max_net_bps as f64,
            "disk_read" | "disk_write" => match c.max_disk_io_bps {
                None => -1.0,
                Some(values) => {
                    if sort_by == "disk_read" {
                        values[0] as f64
                    } else {
                        values[1] as f64
                    }
                }
            },
            _ => c.max_cpu_pct,
        }
    }
    containers.sort_by(|a, b| {
        let pa = peak(a, sort_by);
        let pb = peak(b, sort_by);
        pb.partial_cmp(&pa)
            .unwrap_or(Ordering::Equal)
            .then_with(|| a.name.cmp(&b.name))
    });
    let limit = resolve_limit(arg_i64(args, "limit"));
    if containers.len() > limit {
        containers.truncate(limit);
        result.truncated = true;
    }
    result.count = containers.len();
    result.containers = containers;
    to_value(result)
}

fn resolve_container_sort(name: &str) -> Result<&'static str, String> {
    let selected = if name.is_empty() { "memory" } else { name };
    match selected {
        "memory" => Ok("memory DESC, name ASC"),
        "cpu" => Ok("cpu DESC, name ASC"),
        "net" => Ok("net DESC, name ASC"),
        "disk_read" => Ok("diskRead DESC, name ASC"),
        "disk_write" => Ok("diskWrite DESC, name ASC"),
        "name" => Ok("name ASC"),
        other => Err(format!(
            "invalid sort {:?}: must be one of memory, cpu, net, disk_read, disk_write, name",
            other
        )),
    }
}

fn container_is_stopped_status(status: &str) -> bool {
    if status.is_empty() {
        return false;
    }
    !status.starts_with("Up") || status.ends_with("(Paused)")
}

fn container_is_crashed_status(status: &str) -> bool {
    if status.starts_with("Restarting") || status.starts_with("Dead") {
        return true;
    }
    if let Some(rest) = status.strip_prefix("Exited (")
        && let Some((code, _)) = rest.split_once(')')
    {
        return code != "0" && code != "143";
    }
    false
}

fn container_state(status: &str) -> &'static str {
    if !container_is_stopped_status(status) {
        "running"
    } else if container_is_crashed_status(status) {
        "crashed"
    } else {
        "stopped"
    }
}

fn container_health_name(health: i64) -> &'static str {
    match health {
        1 => "starting",
        2 => "healthy",
        3 => "unhealthy",
        _ => "",
    }
}

async fn tool_list_containers(
    state: &Arc<AppState>,
    auth: &AuthUser,
    args: &Map<String, Value>,
) -> Result<Value, String> {
    let pool = &state.db;
    let sort_sql = resolve_container_sort(&arg_str(args, "sort"))?;
    let scope = resolve_scope(pool, auth, &arg_str(args, "system")).await?;
    let limit = resolve_limit(arg_i64(args, "limit"));

    let mut clauses = Vec::new();
    let mut binds = Vec::new();
    apply_scope(&scope, &mut clauses, &mut binds);

    let name = arg_str(args, "name");
    if !name.is_empty() {
        clauses.push("INSTR(LOWER(name), LOWER(?)) > 0".to_string());
        binds.push(Bind::Text(name));
    }
    let health = arg_str(args, "health");
    if !health.is_empty() {
        let health_value = match health.as_str() {
            "none" => 0,
            "starting" => 1,
            "healthy" => 2,
            "unhealthy" => 3,
            _ => {
                return Err(format!(
                    "invalid health {:?}: must be one of none, starting, healthy, unhealthy",
                    health
                ));
            }
        };
        clauses.push("health = ?".to_string());
        binds.push(Bind::Int(health_value));
    }
    let state_filter = arg_str(args, "state");
    if !state_filter.is_empty() {
        let clause = match state_filter.as_str() {
            "running" => "(status = '' OR (status LIKE 'Up%' AND status NOT LIKE '%(Paused)'))",
            "stopped" => {
                "(status != '' AND (status NOT LIKE 'Up%' OR status LIKE '%(Paused)') AND status NOT LIKE 'Restarting%' AND status NOT LIKE 'Dead%' AND (status NOT LIKE 'Exited (%' OR status LIKE 'Exited (0)%' OR status LIKE 'Exited (143)%'))"
            }
            "crashed" => {
                "(status LIKE 'Restarting%' OR status LIKE 'Dead%' OR (status LIKE 'Exited (%' AND status NOT LIKE 'Exited (0)%' AND status NOT LIKE 'Exited (143)%'))"
            }
            _ => {
                return Err(format!(
                    "invalid state {:?}: must be one of running, stopped, crashed",
                    state_filter
                ));
            }
        };
        clauses.push(clause.to_string());
    }

    let mut sql = "SELECT name, system, image, status, health, cpu, memory, net, ports, updatable, diskIo, diskRead, diskWrite FROM containers".to_string();
    if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY ");
    sql.push_str(sort_sql);
    sql.push_str(&format!(" LIMIT {}", limit + 1));

    let mut rows = fetch_all(pool, sql, binds)
        .await
        .map_err(|e| e.to_string())?;
    let truncated = rows.len() > limit;
    if truncated {
        rows.truncate(limit);
    }
    let names = scope_system_names(pool, &scope, &rows).await;
    let mut containers = Vec::with_capacity(rows.len());
    for row in &rows {
        let status = row_string(row, "status");
        let system_id = row_string(row, "system");
        let system_name = names
            .as_ref()
            .and_then(|map| map.get(&system_id))
            .cloned()
            .unwrap_or_default();
        let mut summary = ContainerSummary {
            name: row_string(row, "name"),
            system: system_name,
            image: row_string(row, "image"),
            state: container_state(&status).to_string(),
            status,
            health: container_health_name(row_i64(row, "health")).to_string(),
            cpu_pct: row_f64(row, "cpu"),
            mem_mb: row_f64(row, "memory"),
            net_bps: row_f64(row, "net") as u64,
            disk_read_bps: None,
            disk_write_bps: None,
            ports: row_string(row, "ports"),
            update_available: row_bool(row, "updatable"),
        };
        if row_bool(row, "diskIo") {
            summary.disk_read_bps = Some(row_f64(row, "diskRead") as u64);
            summary.disk_write_bps = Some(row_f64(row, "diskWrite") as u64);
        }
        containers.push(summary);
    }
    let result = ContainerList {
        system: scope.system_name.unwrap_or_default(),
        count: containers.len(),
        truncated,
        containers,
    };
    to_value(result)
}

async fn tool_list_alerts(state: &Arc<AppState>, auth: &AuthUser) -> Result<Value, String> {
    let pool = &state.db;
    let mut sql = "SELECT id, system, name, triggered, created, updated, value, min, COALESCE(CAST(state AS TEXT), '') AS state_raw FROM alerts".to_string();
    let mut binds = Vec::new();
    if !auth.is_superuser() {
        sql.push_str(" WHERE user = ?");
        binds.push(Bind::Text(auth.id().to_string()));
    }
    sql.push_str(&format!(
        " ORDER BY updated DESC LIMIT {}",
        MAX_LIST_RECORDS + 1
    ));
    let mut rows = fetch_all(pool, sql, binds)
        .await
        .map_err(|e| e.to_string())?;
    let truncated = rows.len() > MAX_LIST_RECORDS;
    if truncated {
        rows.truncate(MAX_LIST_RECORDS);
    }
    let systems = if rows.is_empty() {
        None
    } else {
        let ids = collect_system_ids(&rows);
        resolve_system_names(pool, &ids).await
    };
    let mut alerts = Vec::with_capacity(rows.len());
    for row in &rows {
        let value = row_f64(row, "value");
        let min = row_f64(row, "min");
        let state_raw = row_string(row, "state_raw");
        let state = if state_raw.trim().is_empty() {
            None
        } else {
            serde_json::from_str::<Value>(&state_raw)
                .ok()
                .filter(|v| !v.is_null())
        };
        alerts.push(AlertSummary {
            id: row_string(row, "id"),
            system: row_string(row, "system"),
            name: row_string(row, "name"),
            value: if value != 0.0 { Some(value) } else { None },
            min: if min != 0.0 { Some(min) } else { None },
            triggered: row_bool(row, "triggered"),
            state,
            created: format_pb_rfc_or_zero(&row_string(row, "created")),
            updated: format_pb_rfc_or_zero(&row_string(row, "updated")),
        });
    }
    let result = AlertList {
        count: alerts.len(),
        truncated,
        systems,
        alerts,
    };
    to_value(result)
}

async fn tool_list_alert_events(
    state: &Arc<AppState>,
    auth: &AuthUser,
    args: &Map<String, Value>,
) -> Result<Value, String> {
    let pool = &state.db;
    let mut hours = arg_f64(args, "hours");
    if hours <= 0.0 {
        hours = 168.0;
    }
    if hours > 720.0 {
        hours = 720.0;
    }
    let now = Utc::now();
    let from = now - Duration::nanoseconds((hours * 3_600_000_000_000.0) as i64);
    let from_pb = format_pb_date(from);
    let mut sql =
        "SELECT id, system, name, monitor_name, created, resolved, value FROM alerts_history"
            .to_string();
    let mut binds = Vec::new();
    if auth.is_superuser() {
        sql.push_str(" WHERE created >= ?");
        binds.push(Bind::Text(from_pb));
    } else {
        sql.push_str(" WHERE user = ? AND created >= ?");
        binds.push(Bind::Text(auth.id().to_string()));
        binds.push(Bind::Text(from_pb));
    }
    sql.push_str(&format!(
        " ORDER BY created DESC LIMIT {}",
        MAX_LIST_RECORDS + 1
    ));
    let mut rows = fetch_all(pool, sql, binds)
        .await
        .map_err(|e| e.to_string())?;
    let truncated = rows.len() > MAX_LIST_RECORDS;
    if truncated {
        rows.truncate(MAX_LIST_RECORDS);
    }
    let systems = if rows.is_empty() {
        None
    } else {
        let ids = collect_system_ids(&rows);
        resolve_system_names(pool, &ids).await
    };
    let mut events = Vec::with_capacity(rows.len());
    for row in &rows {
        let value = row_f64(row, "value");
        events.push(AlertEvent {
            id: row_string(row, "id"),
            system: row_string(row, "system"),
            name: row_string(row, "name"),
            monitor_name: row_string(row, "monitor_name"),
            value: if value != 0.0 { Some(value) } else { None },
            triggered_at: format_pb_rfc_or_zero(&row_string(row, "created")),
            resolved_at: pb_rfc_nonzero(&row_string(row, "resolved")),
        });
    }
    let result = AlertEventList {
        count: events.len(),
        truncated,
        systems,
        events,
    };
    to_value(result)
}

fn resolve_service_sort(name: &str) -> Result<&'static str, String> {
    let selected = if name.is_empty() { "name" } else { name };
    match selected {
        "name" => Ok("name ASC"),
        "cpu" => Ok("cpu DESC, name ASC"),
        "memory" => Ok("memory DESC, name ASC"),
        other => Err(format!(
            "invalid sort {:?}: must be one of name, cpu, memory",
            other
        )),
    }
}

fn service_state_name(value: i64) -> &'static str {
    match value {
        0 => "active",
        1 => "inactive",
        2 => "failed",
        3 => "activating",
        4 => "deactivating",
        5 => "reloading",
        _ => "",
    }
}

fn service_sub_state_name(value: i64) -> &'static str {
    match value {
        0 => "dead",
        1 => "running",
        2 => "exited",
        3 => "failed",
        4 => "unknown",
        5 => "waiting",
        6 => "elapsed",
        _ => "",
    }
}

fn service_state_value(name: &str) -> Option<i64> {
    match name {
        "active" => Some(0),
        "inactive" => Some(1),
        "failed" => Some(2),
        "activating" => Some(3),
        "deactivating" => Some(4),
        "reloading" => Some(5),
        _ => None,
    }
}

async fn tool_list_services(
    state: &Arc<AppState>,
    auth: &AuthUser,
    args: &Map<String, Value>,
) -> Result<Value, String> {
    let pool = &state.db;
    let sort_sql = resolve_service_sort(&arg_str(args, "sort"))?;
    let scope = resolve_scope(pool, auth, &arg_str(args, "system")).await?;
    let limit = resolve_limit(arg_i64(args, "limit"));

    let mut clauses = Vec::new();
    let mut binds = Vec::new();
    apply_scope(&scope, &mut clauses, &mut binds);
    let name = arg_str(args, "name");
    if !name.is_empty() {
        clauses.push("INSTR(LOWER(name), LOWER(?)) > 0".to_string());
        binds.push(Bind::Text(name));
    }
    let state = arg_str(args, "state");
    if !state.is_empty() {
        let Some(value) = service_state_value(&state) else {
            return Err(format!(
                "invalid state {:?}: must be one of active, inactive, failed, activating, deactivating, reloading",
                state
            ));
        };
        clauses.push("state = ?".to_string());
        binds.push(Bind::Int(value));
    }
    let mut sql = "SELECT name, system, state, sub, cpu, cpuPeak, memory, memPeak, updated FROM systemd_services".to_string();
    if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY ");
    sql.push_str(sort_sql);
    sql.push_str(&format!(" LIMIT {}", limit + 1));

    let mut rows = fetch_all(pool, sql, binds)
        .await
        .map_err(|e| e.to_string())?;
    let truncated = rows.len() > limit;
    if truncated {
        rows.truncate(limit);
    }
    let names = scope_system_names(pool, &scope, &rows).await;
    let mut services = Vec::with_capacity(rows.len());
    for row in &rows {
        let system_id = row_string(row, "system");
        let system_name = names
            .as_ref()
            .and_then(|map| map.get(&system_id))
            .cloned()
            .unwrap_or_default();
        let cpu = row_f64(row, "cpu");
        let cpu_peak = row_f64(row, "cpuPeak");
        let memory = row_f64(row, "memory");
        let mem_peak = row_f64(row, "memPeak");
        let updated_ms = row_i64(row, "updated");
        services.push(ServiceSummary {
            name: row_string(row, "name"),
            system: system_name,
            state: service_state_name(row_i64(row, "state")).to_string(),
            sub: service_sub_state_name(row_i64(row, "sub")).to_string(),
            cpu_pct: cpu,
            cpu_peak_pct: if cpu_peak > 0.0 { cpu_peak } else { 0.0 },
            mem_bytes: if memory > 0.0 {
                Some(memory as u64)
            } else {
                None
            },
            mem_peak_bytes: if mem_peak > 0.0 {
                Some(mem_peak as u64)
            } else {
                None
            },
            updated: if updated_ms > 0 {
                format_millis_rfc3339(updated_ms)
            } else {
                String::new()
            },
        });
    }
    let result = ServiceList {
        system: scope.system_name.unwrap_or_default(),
        count: services.len(),
        truncated,
        services,
    };
    to_value(result)
}

async fn tool_get_disk_health(
    state: &Arc<AppState>,
    auth: &AuthUser,
    args: &Map<String, Value>,
) -> Result<Value, String> {
    let pool = &state.db;
    let scope = resolve_scope(pool, auth, &arg_str(args, "system")).await?;
    let limit = resolve_limit(arg_i64(args, "limit"));
    let problems_only = arg_bool(args, "problems_only");

    let mut smart_clauses = Vec::new();
    let mut smart_binds = Vec::new();
    apply_scope(&scope, &mut smart_clauses, &mut smart_binds);
    if problems_only {
        smart_clauses.push("state IN ('WARNING', 'FAILED')".to_string());
    }
    let mut smart_sql = "SELECT name, system, model, state, type, serial, firmware, capacity, temp, hours, cycles FROM smart_devices".to_string();
    if !smart_clauses.is_empty() {
        smart_sql.push_str(" WHERE ");
        smart_sql.push_str(&smart_clauses.join(" AND "));
    }
    smart_sql.push_str(&format!(" ORDER BY name ASC LIMIT {}", limit + 1));
    let mut smart_rows = fetch_all(pool, smart_sql, smart_binds)
        .await
        .map_err(|e| e.to_string())?;
    let smart_more = smart_rows.len() > limit;
    if smart_more {
        smart_rows.truncate(limit);
    }

    let mut pool_clauses = Vec::new();
    let mut pool_binds = Vec::new();
    apply_scope(&scope, &mut pool_clauses, &mut pool_binds);
    if problems_only {
        pool_clauses.push("health <> 'ONLINE' AND health <> ''".to_string());
    }
    let mut pool_sql =
        "SELECT name, system, display_name, health, size, alloc, free, updated FROM zfs_pools"
            .to_string();
    if !pool_clauses.is_empty() {
        pool_sql.push_str(" WHERE ");
        pool_sql.push_str(&pool_clauses.join(" AND "));
    }
    pool_sql.push_str(&format!(" ORDER BY name ASC LIMIT {}", limit + 1));
    let mut pool_rows = fetch_all(pool, pool_sql, pool_binds)
        .await
        .map_err(|e| e.to_string())?;
    let pools_more = pool_rows.len() > limit;
    if pools_more {
        pool_rows.truncate(limit);
    }

    let names = if scope.system_name.is_some() {
        None
    } else {
        let mut ids = collect_system_ids(&smart_rows);
        for id in collect_system_ids(&pool_rows) {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        resolve_system_names(pool, &ids).await
    };

    let mut smart_devices = Vec::with_capacity(smart_rows.len());
    for row in &smart_rows {
        let system_id = row_string(row, "system");
        let capacity = row_f64(row, "capacity");
        let temp = row_f64(row, "temp");
        let hours = row_f64(row, "hours");
        let cycles = row_f64(row, "cycles");
        smart_devices.push(SmartDevice {
            name: row_string(row, "name"),
            system: names
                .as_ref()
                .and_then(|m| m.get(&system_id))
                .cloned()
                .unwrap_or_default(),
            model: row_string(row, "model"),
            state: row_string(row, "state"),
            ty: row_string(row, "type"),
            serial: row_string(row, "serial"),
            firmware: row_string(row, "firmware"),
            capacity_bytes: if capacity > 0.0 {
                Some(capacity as u64)
            } else {
                None
            },
            temp_c: if temp > 0.0 { Some(temp) } else { None },
            power_on_hours: if hours > 0.0 {
                Some(hours as u64)
            } else {
                None
            },
            power_cycles: if cycles > 0.0 {
                Some(cycles as u64)
            } else {
                None
            },
        });
    }
    let mut zfs_pools = Vec::with_capacity(pool_rows.len());
    for row in &pool_rows {
        let system_id = row_string(row, "system");
        let size = row_f64(row, "size");
        let alloc = row_f64(row, "alloc");
        let free = row_f64(row, "free");
        zfs_pools.push(ZfsPool {
            name: row_string(row, "name"),
            system: names
                .as_ref()
                .and_then(|m| m.get(&system_id))
                .cloned()
                .unwrap_or_default(),
            display_name: row_string(row, "display_name"),
            health: row_string(row, "health"),
            size_bytes: if size > 0.0 { Some(size as u64) } else { None },
            alloc_bytes: if alloc > 0.0 {
                Some(alloc as u64)
            } else {
                None
            },
            free_bytes: if free > 0.0 { Some(free as u64) } else { None },
            updated: format_pb_rfc_or_zero(&row_string(row, "updated")),
        });
    }
    let result = DiskHealth {
        system: scope.system_name.unwrap_or_default(),
        truncated: smart_more || pools_more,
        smart_devices,
        zfs_pools,
    };
    to_value(result)
}

fn resolve_network_monitor_sort(name: &str) -> Result<&'static str, String> {
    let selected = if name.is_empty() { "target" } else { name };
    match selected {
        "target" => Ok("target ASC"),
        "latency" => Ok("res DESC, target ASC"),
        "loss" => Ok("loss1h DESC, target ASC"),
        other => Err(format!(
            "invalid sort {:?}: must be one of target, latency, loss",
            other
        )),
    }
}

fn microseconds_to_ms(us: f64) -> Option<f64> {
    if us <= 0.0 { None } else { Some(us / 1000.0) }
}

async fn tool_list_network_monitors(
    state: &Arc<AppState>,
    auth: &AuthUser,
    args: &Map<String, Value>,
) -> Result<Value, String> {
    let pool = &state.db;
    let sort_sql = resolve_network_monitor_sort(&arg_str(args, "sort"))?;
    let scope = resolve_scope(pool, auth, &arg_str(args, "system")).await?;
    let limit = resolve_limit(arg_i64(args, "limit"));

    let mut clauses = Vec::new();
    let mut binds = Vec::new();
    apply_scope(&scope, &mut clauses, &mut binds);
    let mut sql = "SELECT name, target, system, protocol, port, enabled, res, resAvg1h, resMax1h, loss1h, updated FROM network_monitors".to_string();
    if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY ");
    sql.push_str(sort_sql);
    sql.push_str(&format!(" LIMIT {}", limit + 1));

    let mut rows = fetch_all(pool, sql, binds)
        .await
        .map_err(|e| e.to_string())?;
    let truncated = rows.len() > limit;
    if truncated {
        rows.truncate(limit);
    }
    let names = scope_system_names(pool, &scope, &rows).await;
    let mut monitors = Vec::with_capacity(rows.len());
    for row in &rows {
        let system_id = row_string(row, "system");
        let loss = row_f64(row, "loss1h");
        monitors.push(NetworkMonitor {
            name: row_string(row, "name"),
            target: row_string(row, "target"),
            system: names
                .as_ref()
                .and_then(|m| m.get(&system_id))
                .cloned()
                .unwrap_or_default(),
            protocol: row_string(row, "protocol"),
            port: row_i64(row, "port") as u16,
            enabled: row_bool(row, "enabled"),
            latency_ms: microseconds_to_ms(row_f64(row, "res")),
            latency_avg_1h_ms: microseconds_to_ms(row_f64(row, "resAvg1h")),
            latency_max_1h_ms: microseconds_to_ms(row_f64(row, "resMax1h")),
            loss_pct_1h: if loss > 0.0 { Some(loss) } else { None },
            updated: pb_rfc_nonzero(&row_string(row, "updated")).unwrap_or_default(),
        });
    }
    let result = NetworkMonitorList {
        system: scope.system_name.unwrap_or_default(),
        count: monitors.len(),
        truncated,
        monitors,
    };
    to_value(result)
}
