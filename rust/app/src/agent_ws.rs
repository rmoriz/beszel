//! Hub side of the Beszel agent WebSocket protocol.
//!
//! Ports the practical parts of:
//! - `internal/hub/agent_connect.go`
//! - `internal/hub/ws/*.go`
//! - `internal/hub/systems/system.go`, `system_manager.go`, `system_realtime.go`
//! - `internal/hub/transport/websocket.go`
//! - `internal/common/common-ws.go` and `internal/entities/*`
//!
//! Existing HTTP routing can call [`handle_agent_connect`] for
//! `GET /api/beszel/agent-connect`. Other hub modules may send live requests
//! to a connected agent with [`agent_request`].

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use axum::body::Body;
use axum::extract::ws::{CloseFrame, Message, Utf8Bytes, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::{HeaderMap, Response};
use chrono::Utc;
use ed25519_dalek::{Signer, SigningKey};
use minicbor::data::Type;
use minicbor::{Decoder, Encoder};
use serde_json::{Map, Number, Value, json};
use sqlx::Row;

use crate::alert_rules::{
    self, AlertCombinedData, AlertContainer, AlertSystemInfo, MonitorAlertResult,
};
use crate::db::{apply_create_hooks, insert_record, json_num, new_record, set_field};
use crate::http::raw_response;
use crate::state::AppState;
use crate::util::{HUB_VERSION, get_env, now_pb_date, random_id, stable_hash_id};

// WebSocket actions from internal/common/common-ws.go.
pub const ACTION_GET_DATA: u8 = 0;
pub const ACTION_CHECK_FINGERPRINT: u8 = 1;
pub const ACTION_GET_CONTAINER_LOGS: u8 = 2;
pub const ACTION_GET_CONTAINER_INFO: u8 = 3;
pub const ACTION_GET_SMART_DATA: u8 = 4;
pub const ACTION_GET_SYSTEMD_INFO: u8 = 5;
pub const ACTION_GET_ZFS_DATA: u8 = 6;
pub const ACTION_SYNC_NETWORK_MONITORS: u8 = 7;
pub const ACTION_GET_PACKAGE_UPDATES: u8 = 8;
pub const ACTION_GET_SYSTEMD_LOGS: u8 = 9;
pub const ACTION_GET_PROXMOX_GUEST_DETAILS: u8 = 10;

const UPDATE_INTERVAL: Duration = Duration::from_secs(60);
const WS_DATA_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const HANDSHAKE_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const DOWN_AFTER_DISCONNECT: Duration = Duration::from_secs(5);

static AGENTS: LazyLock<Mutex<HashMap<String, AgentLink>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static MONITOR_SYNC_PENDING: LazyLock<Mutex<HashSet<String>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Small CBOR value codec
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum CborValue {
    Null,
    Bool(bool),
    Int(i128),
    Float(f64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
}

impl CborValue {
    fn as_i128(&self) -> Option<i128> {
        match self {
            CborValue::Int(n) => Some(*n),
            _ => None,
        }
    }

    fn as_f64(&self) -> Option<f64> {
        match self {
            CborValue::Int(n) => Some(*n as f64),
            CborValue::Float(f) => Some(*f),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            CborValue::Int(n) if *n >= 0 && *n <= u64::MAX as i128 => Some(*n as u64),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            CborValue::Int(n) if *n >= i64::MIN as i128 && *n <= i64::MAX as i128 => {
                Some(*n as i64)
            }
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            CborValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            CborValue::Text(s) => Some(s),
            _ => None,
        }
    }

    fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            CborValue::Bytes(b) => Some(b),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[CborValue]> {
        match self {
            CborValue::Array(items) => Some(items),
            _ => None,
        }
    }

    fn as_map(&self) -> Option<&[(CborValue, CborValue)]> {
        match self {
            CborValue::Map(entries) => Some(entries),
            _ => None,
        }
    }

    fn map_get_i(&self, key: i128) -> Option<&CborValue> {
        let entries = self.as_map()?;
        entries
            .iter()
            .find(|(k, _)| k.as_i128() == Some(key))
            .map(|(_, v)| v)
    }

    fn map_get_str(&self, key: &str) -> Option<&CborValue> {
        let entries = self.as_map()?;
        entries
            .iter()
            .find(|(k, _)| k.as_str() == Some(key))
            .map(|(_, v)| v)
    }

    fn str_i(&self, key: i128) -> String {
        self.map_get_i(key)
            .and_then(CborValue::as_str)
            .unwrap_or_default()
            .to_string()
    }

    fn i64_i(&self, key: i128) -> i64 {
        self.map_get_i(key).and_then(CborValue::as_i64).unwrap_or(0)
    }

    fn f64_i(&self, key: i128) -> f64 {
        self.map_get_i(key)
            .and_then(CborValue::as_f64)
            .unwrap_or(0.0)
    }

    fn u64_i(&self, key: i128) -> u64 {
        self.map_get_i(key)
            .and_then(CborValue::as_u64)
            .or_else(|| {
                self.map_get_i(key)
                    .and_then(CborValue::as_i64)
                    .filter(|n| *n >= 0)
                    .map(|n| n as u64)
            })
            .unwrap_or(0)
    }

    fn bool_i(&self, key: i128) -> bool {
        self.map_get_i(key)
            .and_then(CborValue::as_bool)
            .unwrap_or(false)
    }
}

fn cbor_decode_err(err: impl std::fmt::Display) -> String {
    format!("cbor decode error: {err}")
}

fn cbor_encode_err(err: impl std::fmt::Debug) -> String {
    format!("cbor encode error: {err:?}")
}

fn decode_cbor_value(bytes: &[u8]) -> Result<CborValue, String> {
    let mut decoder = Decoder::new(bytes);
    let value = read_cbor_value(&mut decoder)?;
    Ok(value)
}

fn read_cbor_value(decoder: &mut Decoder<'_>) -> Result<CborValue, String> {
    let ty = decoder.datatype().map_err(cbor_decode_err)?;
    match ty {
        Type::Bool => Ok(CborValue::Bool(decoder.bool().map_err(cbor_decode_err)?)),
        Type::Null => {
            decoder.null().map_err(cbor_decode_err)?;
            Ok(CborValue::Null)
        }
        Type::Undefined => {
            decoder.undefined().map_err(cbor_decode_err)?;
            Ok(CborValue::Null)
        }
        Type::U8
        | Type::U16
        | Type::U32
        | Type::U64
        | Type::I8
        | Type::I16
        | Type::I32
        | Type::I64
        | Type::Int => Ok(CborValue::Int(decoder.i128().map_err(cbor_decode_err)?)),
        Type::F32 => Ok(CborValue::Float(
            decoder.f32().map_err(cbor_decode_err)? as f64
        )),
        Type::F64 => Ok(CborValue::Float(decoder.f64().map_err(cbor_decode_err)?)),
        Type::Bytes => Ok(CborValue::Bytes(
            decoder.bytes().map_err(cbor_decode_err)?.to_vec(),
        )),
        Type::String => Ok(CborValue::Text(
            decoder.str().map_err(cbor_decode_err)?.to_string(),
        )),
        Type::Array => {
            let len = decoder
                .array()
                .map_err(cbor_decode_err)?
                .ok_or_else(|| "indefinite CBOR arrays are not supported".to_string())?;
            let mut items = Vec::with_capacity(len as usize);
            for _ in 0..len {
                items.push(read_cbor_value(decoder)?);
            }
            Ok(CborValue::Array(items))
        }
        Type::Map => {
            let len = decoder
                .map()
                .map_err(cbor_decode_err)?
                .ok_or_else(|| "indefinite CBOR maps are not supported".to_string())?;
            let mut entries = Vec::with_capacity(len as usize);
            for _ in 0..len {
                let key = read_cbor_value(decoder)?;
                let value = read_cbor_value(decoder)?;
                entries.push((key, value));
            }
            Ok(CborValue::Map(entries))
        }
        other => Err(format!("unsupported CBOR type: {other}")),
    }
}

fn encode_cbor_value(value: &CborValue) -> Result<Vec<u8>, String> {
    let mut encoder = Encoder::new(Vec::new());
    write_cbor_value(&mut encoder, value)?;
    Ok(encoder.into_writer())
}

fn write_cbor_value(encoder: &mut Encoder<Vec<u8>>, value: &CborValue) -> Result<(), String> {
    match value {
        CborValue::Null => {
            encoder.null().map_err(cbor_encode_err)?;
        }
        CborValue::Bool(b) => {
            encoder.bool(*b).map_err(cbor_encode_err)?;
        }
        CborValue::Int(n) => {
            if *n >= 0 && *n <= u64::MAX as i128 {
                encoder.u64(*n as u64).map_err(cbor_encode_err)?;
            } else if *n >= i64::MIN as i128 && *n <= i64::MAX as i128 {
                encoder.i64(*n as i64).map_err(cbor_encode_err)?;
            } else {
                return Err("integer out of CBOR range".into());
            }
        }
        CborValue::Float(f) => {
            encoder.f64(*f).map_err(cbor_encode_err)?;
        }
        CborValue::Bytes(bytes) => {
            encoder.bytes(bytes).map_err(cbor_encode_err)?;
        }
        CborValue::Text(text) => {
            encoder.str(text).map_err(cbor_encode_err)?;
        }
        CborValue::Array(items) => {
            encoder.array(items.len() as u64).map_err(cbor_encode_err)?;
            for item in items {
                write_cbor_value(encoder, item)?;
            }
        }
        CborValue::Map(entries) => {
            encoder.map(entries.len() as u64).map_err(cbor_encode_err)?;
            for (key, val) in entries {
                write_cbor_value(encoder, key)?;
                write_cbor_value(encoder, val)?;
            }
        }
    }
    Ok(())
}

fn encode_hub_request(action: u8, data: Option<&[u8]>, id: u32) -> Result<Vec<u8>, String> {
    let mut entries = vec![(CborValue::Int(0), CborValue::Int(action as i128))];
    if let Some(data) = data {
        let value = decode_cbor_value(data)?;
        entries.push((CborValue::Int(1), value));
    }
    entries.push((CborValue::Int(2), CborValue::Int(id as i128)));
    encode_cbor_value(&CborValue::Map(entries))
}

fn encode_fingerprint_request(signature: &[u8], need_sys_info: bool) -> Result<Vec<u8>, String> {
    encode_cbor_value(&CborValue::Map(vec![
        (CborValue::Int(0), CborValue::Bytes(signature.to_vec())),
        (CborValue::Int(1), CborValue::Bool(need_sys_info)),
    ]))
}

fn encode_data_request(cache_time_ms: u16, include_details: bool) -> Result<Vec<u8>, String> {
    encode_cbor_value(&CborValue::Map(vec![
        (CborValue::Int(0), CborValue::Int(cache_time_ms as i128)),
        (CborValue::Int(1), CborValue::Bool(include_details)),
    ]))
}

// ---------------------------------------------------------------------------
// Version parsing (semver, matching blang/semver for the parts we use)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreId {
    Num(u64),
    Alpha(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<PreId>,
}

impl SemVer {
    fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
            pre: Vec::new(),
        }
    }

    fn parse(input: &str) -> Option<Self> {
        if input.is_empty() {
            return None;
        }
        let (without_build, build) = match input.split_once('+') {
            Some((left, right)) => (left, Some(right)),
            None => (input, None),
        };
        if let Some(build) = build
            && (build.is_empty()
                || build.split('.').any(|part| {
                    part.is_empty() || !part.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                }))
        {
            return None;
        }
        let (core, pre_str) = match without_build.split_once('-') {
            Some((left, right)) => (left, Some(right)),
            None => (without_build, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 {
            return None;
        }
        let parse_num = |s: &str| -> Option<u64> {
            if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            if s.len() > 1 && s.starts_with('0') {
                return None;
            }
            s.parse::<u64>().ok()
        };
        let major = parse_num(parts[0])?;
        let minor = parse_num(parts[1])?;
        let patch = parse_num(parts[2])?;
        let mut pre = Vec::new();
        if let Some(pre_str) = pre_str {
            if pre_str.is_empty() {
                return None;
            }
            for part in pre_str.split('.') {
                if part.is_empty() || !part.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                    return None;
                }
                if part.chars().all(|c| c.is_ascii_digit()) {
                    if part.len() > 1 && part.starts_with('0') {
                        return None;
                    }
                    pre.push(PreId::Num(part.parse::<u64>().ok()?));
                } else {
                    pre.push(PreId::Alpha(part.to_string()));
                }
            }
        }
        Some(Self {
            major,
            minor,
            patch,
            pre,
        })
    }

    fn lt(&self, other: &Self) -> bool {
        if self.major != other.major {
            return self.major < other.major;
        }
        if self.minor != other.minor {
            return self.minor < other.minor;
        }
        if self.patch != other.patch {
            return self.patch < other.patch;
        }
        if self.pre.is_empty() && other.pre.is_empty() {
            return false;
        }
        if self.pre.is_empty() {
            return false;
        }
        if other.pre.is_empty() {
            return true;
        }
        for (a, b) in self.pre.iter().zip(other.pre.iter()) {
            match (a, b) {
                (PreId::Num(x), PreId::Num(y)) => {
                    if x != y {
                        return x < y;
                    }
                }
                (PreId::Num(_), PreId::Alpha(_)) => return true,
                (PreId::Alpha(_), PreId::Num(_)) => return false,
                (PreId::Alpha(x), PreId::Alpha(y)) => {
                    if x != y {
                        return x < y;
                    }
                }
            }
        }
        self.pre.len() < other.pre.len()
    }

    fn gte(&self, other: &Self) -> bool {
        !self.lt(other)
    }
}

fn min_version_agent_response() -> SemVer {
    SemVer::new(0, 13, 0)
}

// ---------------------------------------------------------------------------
// WebSocket connection state and request manager
// ---------------------------------------------------------------------------

enum Command {
    Binary(Vec<u8>),
    Ping,
    Close(Option<String>),
}

struct AgentReply {
    raw: Vec<u8>,
    value: CborValue,
}

struct PendingEntry {
    tx: tokio::sync::oneshot::Sender<Result<AgentReply, String>>,
    seq: u64,
}

struct PendingState {
    entries: HashMap<u32, PendingEntry>,
}

struct ConnState {
    id: u64,
    version: SemVer,
    out_tx: tokio::sync::mpsc::UnboundedSender<Command>,
    pending: Mutex<PendingState>,
    next_id: AtomicU32,
    next_seq: AtomicU64,
    closed: AtomicBool,
    closed_notify: tokio::sync::Notify,
    wake_notify: tokio::sync::Notify,
    system_id: OnceLock<String>,
}

impl ConnState {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn close(&self, reason: Option<String>) {
        if self.is_closed() {
            return;
        }
        let _ = self.out_tx.send(Command::Close(reason));
    }

    fn ping(&self) {
        if self.is_closed() {
            return;
        }
        let _ = self.out_tx.send(Command::Ping);
    }

    fn finish_closed(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let entries = {
            let Ok(mut pending) = self.pending.lock() else {
                return;
            };
            std::mem::take(&mut pending.entries)
        };
        for (_, entry) in entries {
            let _ = entry.tx.send(Err("websocket not connected".into()));
        }
        self.closed_notify.notify_waiters();
    }

    fn take_pending(&self, id: u32) -> Option<PendingEntry> {
        self.pending.lock().ok()?.entries.remove(&id)
    }

    fn take_oldest(&self) -> Option<(u32, PendingEntry)> {
        let mut pending = self.pending.lock().ok()?;
        let oldest = pending
            .entries
            .iter()
            .min_by_key(|(_, entry)| entry.seq)
            .map(|(id, _)| *id)?;
        pending.entries.remove(&oldest).map(|entry| (oldest, entry))
    }
}

#[derive(Clone)]
struct AgentLink {
    conn: Arc<ConnState>,
}

fn create_connection(
    version: SemVer,
) -> (
    Arc<ConnState>,
    tokio::sync::mpsc::UnboundedReceiver<Command>,
) {
    let (out_tx, out_rx) = tokio::sync::mpsc::unbounded_channel();
    let id = NEXT_CONN_ID.fetch_add(1, Ordering::SeqCst) + 1;
    let state = Arc::new(ConnState {
        id,
        version,
        out_tx,
        pending: Mutex::new(PendingState {
            entries: HashMap::new(),
        }),
        next_id: AtomicU32::new(0),
        next_seq: AtomicU64::new(0),
        closed: AtomicBool::new(false),
        closed_notify: tokio::sync::Notify::new(),
        wake_notify: tokio::sync::Notify::new(),
        system_id: OnceLock::new(),
    });
    (state, out_rx)
}

#[derive(Debug)]
enum ResponsePayload {
    Raw(Vec<u8>),
    Value(CborValue),
}

impl ResponsePayload {
    fn into_value(self) -> Result<CborValue, String> {
        match self {
            ResponsePayload::Raw(bytes) => decode_cbor_value(&bytes),
            ResponsePayload::Value(value) => Ok(value),
        }
    }
}

fn route_agent_message(conn: &Arc<ConnState>, raw: Vec<u8>) {
    let decoded = decode_cbor_value(&raw);
    match decoded {
        Ok(value) => {
            if let Some(map) = value.as_map() {
                let _ = map;
                if let Some(id) = value
                    .map_get_i(0)
                    .and_then(CborValue::as_i128)
                    .filter(|n| *n >= 0 && *n <= u32::MAX as i128)
                {
                    if let Some(entry) = conn.take_pending(id as u32) {
                        let _ = entry.tx.send(Ok(AgentReply { raw, value }));
                    }
                    return;
                }
            }
            if let Some((_, entry)) = conn.take_oldest() {
                let _ = entry.tx.send(Ok(AgentReply { raw, value }));
            }
        }
        Err(_) => {
            if let Some((_, entry)) = conn.take_oldest() {
                let _ = entry.tx.send(Ok(AgentReply {
                    raw,
                    value: CborValue::Null,
                }));
            }
        }
    }
}

async fn send_request_raw(
    conn: &Arc<ConnState>,
    action: u8,
    data: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<AgentReply, String> {
    if conn.is_closed() {
        return Err("websocket not connected".into());
    }
    let id = conn.next_id.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
    let seq = conn.next_seq.fetch_add(1, Ordering::SeqCst);
    let (tx, rx) = tokio::sync::oneshot::channel();
    {
        let Ok(mut pending) = conn.pending.lock() else {
            return Err("request manager unavailable".into());
        };
        pending.entries.insert(id, PendingEntry { tx, seq });
    }
    let bytes = match encode_hub_request(action, data.as_deref(), id) {
        Ok(bytes) => bytes,
        Err(err) => {
            conn.take_pending(id);
            return Err(err);
        }
    };
    if conn.out_tx.send(Command::Binary(bytes)).is_err() {
        conn.take_pending(id);
        return Err("websocket not connected".into());
    }
    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err("request canceled".into()),
        Err(_) => {
            conn.take_pending(id);
            Err("request timed out".into())
        }
    }
}

fn response_payload(
    version: &SemVer,
    action: u8,
    reply: AgentReply,
) -> Result<ResponsePayload, String> {
    if version.lt(&min_version_agent_response()) {
        return Ok(ResponsePayload::Raw(reply.raw));
    }
    let map = reply.value;
    if map.as_map().is_none() {
        return Err("invalid agent response".into());
    }
    if let Some(error) = map.map_get_i(3).and_then(CborValue::as_str)
        && !error.is_empty()
    {
        return Err(error.to_string());
    }
    if let Some(data) = map.map_get_i(7).and_then(CborValue::as_bytes)
        && !data.is_empty()
    {
        return Ok(ResponsePayload::Raw(data.to_vec()));
    }
    let typed = match action {
        ACTION_GET_DATA => map.map_get_i(1).cloned(),
        ACTION_CHECK_FINGERPRINT => map.map_get_i(2).cloned(),
        ACTION_GET_CONTAINER_LOGS | ACTION_GET_CONTAINER_INFO | ACTION_GET_SYSTEMD_LOGS => {
            map.map_get_i(4).cloned()
        }
        ACTION_GET_SMART_DATA => map.map_get_i(5).cloned(),
        ACTION_GET_SYSTEMD_INFO => map.map_get_i(6).cloned(),
        _ => map.map_get_i(7).cloned(),
    };
    if let Some(value) = typed {
        return Ok(ResponsePayload::Value(value));
    }
    Err(match action {
        ACTION_GET_DATA => "no system data in response".into(),
        ACTION_CHECK_FINGERPRINT => "no fingerprint data in response".into(),
        ACTION_GET_CONTAINER_LOGS => "no logs in response".into(),
        ACTION_GET_CONTAINER_INFO => "no info in response".into(),
        ACTION_GET_SMART_DATA => "no SMART data in response".into(),
        ACTION_GET_SYSTEMD_INFO => "no systemd info in response".into(),
        ACTION_GET_SYSTEMD_LOGS => "no systemd logs in response".into(),
        _ => "no data in response".into(),
    })
}

async fn request_payload(
    conn: &Arc<ConnState>,
    action: u8,
    data: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<ResponsePayload, String> {
    let reply = send_request_raw(conn, action, data, timeout).await?;
    response_payload(&conn.version, action, reply)
}

async fn run_connection(
    mut ws: WebSocket,
    app_state: Arc<AppState>,
    conn: Arc<ConnState>,
    mut cmd_rx: tokio::sync::mpsc::UnboundedReceiver<Command>,
) {
    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(Command::Binary(bytes)) => {
                        if ws.send(Message::Binary(bytes.into())).await.is_err() {
                            break;
                        }
                    }
                    Some(Command::Ping) => {
                        if ws.send(Message::Ping(Vec::new().into())).await.is_err() {
                            break;
                        }
                    }
                    Some(Command::Close(reason)) => {
                        let _ = send_close_frame(&mut ws, reason).await;
                        break;
                    }
                    None => {
                        let _ = send_close_frame(&mut ws, None).await;
                        break;
                    }
                }
            }
            incoming = ws.recv() => {
                match incoming {
                    Some(Ok(Message::Binary(bytes))) => {
                        if !bytes.is_empty() {
                            route_agent_message(&conn, bytes.to_vec());
                        }
                    }
                    Some(Ok(Message::Text(_))) => {}
                    Some(Ok(Message::Close(_))) => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) | None => break,
                }
            }
        }
    }
    cleanup_connection(&app_state, &conn);
}

async fn send_close_frame(ws: &mut WebSocket, reason: Option<String>) -> Result<(), axum::Error> {
    let msg = match reason {
        Some(reason) => {
            let mut out = String::new();
            for ch in reason.chars() {
                if out.len() + ch.len_utf8() > 123 {
                    break;
                }
                out.push(ch);
            }
            Message::Close(Some(CloseFrame {
                code: 1000,
                reason: Utf8Bytes::from(out),
            }))
        }
        None => Message::Close(None),
    };
    ws.send(msg).await
}

fn cleanup_connection(state: &Arc<AppState>, conn: &Arc<ConnState>) {
    conn.finish_closed();
    let Some(system_id) = conn.system_id.get().cloned() else {
        return;
    };
    let removed = if let Ok(mut map) = AGENTS.lock() {
        if map
            .get(&system_id)
            .is_some_and(|link| link.conn.id == conn.id)
        {
            map.remove(&system_id);
            true
        } else {
            false
        }
    } else {
        false
    };
    if removed {
        let state = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(DOWN_AFTER_DISCONNECT).await;
            let active = AGENTS
                .lock()
                .map(|map| map.contains_key(&system_id))
                .unwrap_or(false);
            if !active {
                mark_system_down(&state, &system_id).await;
            }
        });
    }
}

fn register_agent(state: &Arc<AppState>, system_id: String, conn: Arc<ConnState>) {
    if conn.system_id.set(system_id.clone()).is_err() {
        return;
    }
    let old = AGENTS
        .lock()
        .ok()
        .and_then(|mut map| map.insert(system_id.clone(), AgentLink { conn: conn.clone() }));
    if let Some(old) = old
        && old.conn.id != conn.id
    {
        old.conn.close(None);
    }
    if conn.is_closed() {
        cleanup_connection(state, &conn);
        return;
    }
    reset_failed_background_fetches(&system_id);
    if let Ok(mut pending) = MONITOR_SYNC_PENDING.lock() {
        pending.insert(system_id.clone());
    }
    let sync_state = state.clone();
    let sync_system = system_id.clone();
    tokio::spawn(async move {
        sync_pending_network_monitors(&sync_state, &sync_system).await;
    });
    tokio::spawn(system_updater(state.clone(), system_id, conn));
}

/// Send a live CBOR request to a connected agent and return the raw CBOR
/// payload of its response. `data` must be a CBOR-encoded value (or `None`).
pub async fn agent_request(
    system_id: &str,
    action: u8,
    data: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let link = {
        let map = AGENTS
            .lock()
            .map_err(|_| "agent registry unavailable".to_string())?;
        map.get(system_id).cloned()
    }
    .ok_or_else(|| "websocket not connected".to_string())?;
    if link.conn.is_closed() {
        return Err("websocket not connected".into());
    }
    let payload = request_payload(&link.conn, action, data, timeout).await?;
    match payload {
        ResponsePayload::Raw(bytes) => Ok(bytes),
        ResponsePayload::Value(value) => encode_cbor_value(&value),
    }
}

pub fn is_agent_connected(system_id: &str) -> bool {
    AGENTS
        .lock()
        .ok()
        .and_then(|map| map.get(system_id).map(|link| !link.conn.is_closed()))
        .unwrap_or(false)
}

pub fn connected_agent_version(system_id: &str) -> Option<String> {
    AGENTS
        .lock()
        .ok()
        .and_then(|map| map.get(system_id).map(|link| link.conn.version.to_string()))
}

impl std::fmt::Display for SemVer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.pre.is_empty() {
            f.write_str("-")?;
            for (idx, id) in self.pre.iter().enumerate() {
                if idx > 0 {
                    f.write_str(".")?;
                }
                match id {
                    PreId::Num(n) => write!(f, "{n}")?,
                    PreId::Alpha(s) => f.write_str(s)?,
                }
            }
        }
        Ok(())
    }
}

/// Close a system's active WebSocket connection (for example after token
/// rotation). The connection driver removes the link and marks the system
/// down after a short reconnect grace period.
pub fn close_agent_connection(system_id: &str) {
    let link = AGENTS
        .lock()
        .ok()
        .and_then(|map| map.get(system_id).cloned());
    if let Some(link) = link {
        link.conn.close(None);
    }
}

/// Wake the connected WebSocket updater for a system so a status/connection
/// change is picked up without waiting for the next 60-second tick.
pub fn wake_agent_updater(system_id: &str) {
    let link = AGENTS
        .lock()
        .ok()
        .and_then(|map| map.get(system_id).cloned());
    if let Some(link) = link {
        link.conn.wake_notify.notify_waiters();
    }
}

// ---------------------------------------------------------------------------
// Connection handshake and fingerprint matching
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct FingerprintRecord {
    id: String,
    system: String,
    fingerprint: String,
    token: String,
}

#[derive(Debug, Clone, Default)]
struct FingerprintResponse {
    fingerprint: String,
    hostname: String,
    port: String,
    name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FingerprintMatch {
    Existing(usize),
    SetFingerprint(usize),
    CreateNew,
    NoMatch,
}

fn match_fingerprint_record(
    records: &[FingerprintRecord],
    fingerprint: &str,
    is_universal: bool,
) -> FingerprintMatch {
    if records.is_empty() {
        return if is_universal {
            FingerprintMatch::CreateNew
        } else {
            FingerprintMatch::NoMatch
        };
    }
    if records.len() == 1 && !is_universal {
        if records[0].fingerprint.is_empty() {
            return FingerprintMatch::SetFingerprint(0);
        }
        if records[0].fingerprint == fingerprint {
            return FingerprintMatch::Existing(0);
        }
        return FingerprintMatch::NoMatch;
    }
    for (idx, record) in records.iter().enumerate() {
        if record.fingerprint == fingerprint {
            return FingerprintMatch::Existing(idx);
        }
    }
    if is_universal {
        FingerprintMatch::CreateNew
    } else {
        FingerprintMatch::NoMatch
    }
}

fn validate_agent_headers(headers: &HeaderMap) -> Option<(String, String)> {
    let token = headers
        .get("x-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let version = headers
        .get("x-beszel")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if token.is_empty() || version.is_empty() || token.len() > 64 {
        return None;
    }
    Some((token.to_string(), version.to_string()))
}

fn get_real_ip(headers: &HeaderMap, remote_ip: &str) -> String {
    if let Some(ip) = headers
        .get("cf-connecting-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return ip.to_string();
    }
    if let Some(ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return ip.to_string();
    }
    if let Some(ip) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return ip.split(',').next().unwrap_or(ip).trim().to_string();
    }
    remote_ip.to_string()
}

fn load_hub_signing_key(state: &AppState) -> Result<SigningKey, String> {
    let path = state.data_dir.join("id_ed25519");
    let bytes = std::fs::read(&path).map_err(|err| format!("failed to read hub SSH key: {err}"))?;
    let private = ssh_key::PrivateKey::from_openssh(&bytes)
        .map_err(|err| format!("failed to parse hub SSH key: {err}"))?;
    match private.key_data() {
        ssh_key::private::KeypairData::Ed25519(keypair) => Ok(SigningKey::from(&keypair.private)),
        _ => Err("hub SSH key is not ed25519".into()),
    }
}

fn parse_fingerprint_response(value: &CborValue) -> Result<FingerprintResponse, String> {
    if value.as_map().is_none() {
        return Err("no fingerprint data in response".into());
    }
    let fingerprint = value.str_i(0);
    Ok(FingerprintResponse {
        fingerprint,
        hostname: value.str_i(1),
        port: value.str_i(2),
        name: value.str_i(3),
    })
}

async fn get_fingerprint_records_by_token(state: &AppState, token: &str) -> Vec<FingerprintRecord> {
    let rows =
        sqlx::query("SELECT id, system, fingerprint, token FROM fingerprints WHERE token = ?")
            .bind(token)
            .fetch_all(&state.db)
            .await
            .unwrap_or_default();
    rows.into_iter()
        .map(|row| FingerprintRecord {
            id: row.try_get("id").unwrap_or_default(),
            system: row.try_get("system").unwrap_or_default(),
            fingerprint: row.try_get("fingerprint").unwrap_or_default(),
            token: row.try_get("token").unwrap_or_default(),
        })
        .collect()
}

async fn set_fingerprint(
    state: &AppState,
    record: &mut FingerprintRecord,
    fingerprint: &str,
) -> Result<(), String> {
    if record.id.is_empty() {
        insert_fingerprint_record(state, &record.system, &record.token, fingerprint).await?;
        record.fingerprint = fingerprint.to_string();
        return Ok(());
    }
    sqlx::query("UPDATE fingerprints SET fingerprint = ?, updated = ? WHERE id = ?")
        .bind(fingerprint)
        .bind(now_pb_date())
        .bind(&record.id)
        .execute(&state.db)
        .await
        .map_err(|err| err.to_string())?;
    record.fingerprint = fingerprint.to_string();
    Ok(())
}

async fn insert_fingerprint_record(
    state: &AppState,
    system_id: &str,
    token: &str,
    fingerprint: &str,
) -> Result<String, String> {
    let collection = state
        .find_collection("fingerprints")
        .ok_or_else(|| "fingerprints collection not found".to_string())?;
    let mut record = new_record(collection.clone());
    record.id = collection.generate_id();
    set_field(&mut record, "system", json!(system_id));
    set_field(&mut record, "token", json!(token));
    set_field(&mut record, "fingerprint", json!(fingerprint));
    set_field(&mut record, "updated", json!(now_pb_date()));
    apply_create_hooks(&mut record);
    insert_record(&state.db, &record)
        .await
        .map_err(|err| err.to_string())?;
    Ok(record.id)
}

async fn create_system_for_universal_token(
    state: &AppState,
    user_id: &str,
    fingerprint: &FingerprintResponse,
    headers: &HeaderMap,
    remote_ip: &str,
) -> Result<String, String> {
    let collection = state
        .find_collection("systems")
        .ok_or_else(|| "systems collection not found".to_string())?;
    let remote_addr = get_real_ip(headers, remote_ip);
    let hostname = if fingerprint.hostname.is_empty() {
        remote_addr.clone()
    } else {
        fingerprint.hostname.clone()
    };
    let port = if fingerprint.port.is_empty() {
        "45876".to_string()
    } else {
        fingerprint.port.clone()
    };
    let name = if fingerprint.name.is_empty() {
        hostname
    } else {
        fingerprint.name.clone()
    };
    let mut record = new_record(collection.clone());
    record.id = collection.generate_id();
    set_field(&mut record, "name", json!(name));
    set_field(&mut record, "host", json!(remote_addr));
    set_field(&mut record, "port", json!(port));
    set_field(&mut record, "users", json!([user_id]));
    apply_create_hooks(&mut record);
    insert_record(&state.db, &record)
        .await
        .map_err(|err| err.to_string())?;
    Ok(record.id)
}

#[allow(clippy::too_many_arguments)]
async fn find_or_create_system_for_token(
    state: &AppState,
    token: &str,
    is_universal: bool,
    user_id: Option<&str>,
    records: Vec<FingerprintRecord>,
    fingerprint: FingerprintResponse,
    headers: &HeaderMap,
    remote_ip: &str,
) -> Result<String, String> {
    match match_fingerprint_record(&records, &fingerprint.fingerprint, is_universal) {
        FingerprintMatch::Existing(idx) => Ok(records[idx].system.clone()),
        FingerprintMatch::SetFingerprint(idx) => {
            let mut records = records;
            set_fingerprint(state, &mut records[idx], &fingerprint.fingerprint).await?;
            Ok(records[idx].system.clone())
        }
        FingerprintMatch::CreateNew => {
            if !is_universal {
                return Err("invalid token".into());
            }
            let user_id = user_id.filter(|id| !id.is_empty()).ok_or_else(|| {
                if records.is_empty() {
                    "no matching fingerprints".to_string()
                } else {
                    "invalid token".to_string()
                }
            })?;
            let system_id =
                create_system_for_universal_token(state, user_id, &fingerprint, headers, remote_ip)
                    .await?;
            insert_fingerprint_record(state, &system_id, token, &fingerprint.fingerprint).await?;
            Ok(system_id)
        }
        FingerprintMatch::NoMatch => Err(if records.is_empty() {
            "no matching fingerprints".into()
        } else {
            "fingerprint mismatch".into()
        }),
    }
}

#[allow(clippy::too_many_arguments)]
async fn perform_handshake(
    state: &Arc<AppState>,
    conn: &Arc<ConnState>,
    token: &str,
    is_universal: bool,
    user_id: Option<&str>,
    headers: &HeaderMap,
    remote_ip: &str,
    fp_records: Vec<FingerprintRecord>,
) -> Result<String, String> {
    let signing_key = load_hub_signing_key(state)?;
    let signature = signing_key.sign(token.as_bytes()).to_bytes().to_vec();
    let data = encode_fingerprint_request(&signature, is_universal)?;
    let payload = request_payload(
        conn,
        ACTION_CHECK_FINGERPRINT,
        Some(data),
        HANDSHAKE_REQUEST_TIMEOUT,
    )
    .await?;
    let value = payload.into_value()?;
    let fingerprint = parse_fingerprint_response(&value)?;
    find_or_create_system_for_token(
        state,
        token,
        is_universal,
        user_id,
        fp_records,
        fingerprint,
        headers,
        remote_ip,
    )
    .await
}

/// Entry point for `GET /api/beszel/agent-connect`. Validates headers and
/// tokens, upgrades to a WebSocket, performs the fingerprint challenge, and
/// starts the per-system updater.
pub async fn handle_agent_connect(
    state: Arc<AppState>,
    req: axum::extract::Request,
) -> Response<Body> {
    let headers = req.headers().clone();
    let remote_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip().to_string())
        .unwrap_or_default();
    let Some((token, version_str)) = validate_agent_headers(&headers) else {
        return raw_response(400, None, Vec::new());
    };

    let mut is_universal = false;
    let mut user_id: Option<String> = None;
    {
        if let Ok(mut map) = state.ephemeral_tokens.lock() {
            let now = Instant::now();
            map.retain(|_, entry| entry.expires_at > now);
            if let Some(entry) = map.get(&token) {
                is_universal = true;
                user_id = Some(entry.user_id.clone());
            }
        }
    }
    if !is_universal
        && let Ok(Some(id)) = sqlx::query_scalar::<_, String>(
            "SELECT \"user\" FROM universal_tokens WHERE token = ? LIMIT 1",
        )
        .bind(&token)
        .fetch_optional(&state.db)
        .await
        && !id.is_empty()
    {
        is_universal = true;
        user_id = Some(id);
    }

    let fp_records = get_fingerprint_records_by_token(&state, &token).await;
    if fp_records.is_empty() && !is_universal {
        return raw_response(
            401,
            Some("text/plain; charset=utf-8"),
            b"Invalid token".to_vec(),
        );
    }

    let Some(version) = SemVer::parse(&version_str) else {
        return raw_response(
            401,
            Some("text/plain; charset=utf-8"),
            b"Invalid agent version".to_vec(),
        );
    };

    let (mut parts, _body) = req.into_parts();
    let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
        Ok(ws) => ws,
        Err(_) => {
            return raw_response(
                500,
                Some("text/plain; charset=utf-8"),
                b"WebSocket upgrade failed".to_vec(),
            );
        }
    };

    ws.on_upgrade(move |socket| async move {
        handle_upgraded(
            state,
            socket,
            token,
            version,
            fp_records,
            is_universal,
            user_id,
            headers,
            remote_ip,
        )
        .await;
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_upgraded(
    state: Arc<AppState>,
    socket: WebSocket,
    token: String,
    version: SemVer,
    fp_records: Vec<FingerprintRecord>,
    is_universal: bool,
    user_id: Option<String>,
    headers: HeaderMap,
    remote_ip: String,
) {
    let (conn, cmd_rx) = create_connection(version);
    tokio::spawn(run_connection(socket, state.clone(), conn.clone(), cmd_rx));
    match perform_handshake(
        &state,
        &conn,
        &token,
        is_universal,
        user_id.as_deref(),
        &headers,
        &remote_ip,
        fp_records,
    )
    .await
    {
        Ok(system_id) => {
            register_agent(&state, system_id, conn);
        }
        Err(err) => {
            conn.close(Some(err));
        }
    }
}

// ---------------------------------------------------------------------------
// SSH client transport (internal/hub/transport/ssh.go)
// ---------------------------------------------------------------------------

struct SshClientHandler;

impl russh::client::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

fn encode_ssh_request(action: u8, data: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let mut entries = vec![(CborValue::Int(0), CborValue::Int(action as i128))];
    if let Some(data) = data {
        let value = decode_cbor_value(data)?;
        entries.push((CborValue::Int(1), value));
    }
    encode_cbor_value(&CborValue::Map(entries))
}

fn ssh_response_payload(action: u8, map: &CborValue) -> Result<Vec<u8>, String> {
    if map.as_map().is_none() {
        return Err("invalid agent response".into());
    }
    if let Some(error) = map.map_get_i(3).and_then(CborValue::as_str)
        && !error.is_empty()
    {
        return Err(error.to_string());
    }
    if let Some(value) = map.map_get_i(7) {
        match value {
            CborValue::Bytes(bytes) if !bytes.is_empty() => return Ok(bytes.clone()),
            CborValue::Null => {}
            other => return encode_cbor_value(other),
        }
    }
    let field = match action {
        ACTION_GET_DATA => 1,
        ACTION_CHECK_FINGERPRINT => 2,
        ACTION_GET_CONTAINER_LOGS | ACTION_GET_CONTAINER_INFO | ACTION_GET_SYSTEMD_LOGS => 4,
        ACTION_GET_SMART_DATA => 5,
        ACTION_GET_SYSTEMD_INFO => 6,
        _ => 7,
    };
    let Some(value) = map.map_get_i(field) else {
        return Err(match action {
            ACTION_GET_DATA => "no system data in response".into(),
            ACTION_GET_CONTAINER_LOGS => "no logs in response".into(),
            ACTION_GET_CONTAINER_INFO => "no info in response".into(),
            ACTION_GET_SMART_DATA => "no SMART data in response".into(),
            ACTION_GET_SYSTEMD_INFO => "no systemd info in response".into(),
            ACTION_GET_SYSTEMD_LOGS => "no systemd logs in response".into(),
            _ => "no data in response".into(),
        });
    };
    encode_cbor_value(value)
}

/// Connection context for hub requests that may fall back from WebSocket to SSH.
#[derive(Clone)]
pub struct RequestCtx {
    pub db: sqlx::SqlitePool,
    pub data_dir: std::path::PathBuf,
}

impl RequestCtx {
    pub fn from_state(state: &AppState) -> Self {
        Self {
            db: state.db.clone(),
            data_dir: state.data_dir.clone(),
        }
    }
}

async fn ssh_system_addr(ctx: &RequestCtx, system_id: &str) -> Result<(String, u16), String> {
    let row = sqlx::query("SELECT host, port FROM systems WHERE id = ? LIMIT 1")
        .bind(system_id)
        .fetch_optional(&ctx.db)
        .await
        .map_err(|err| err.to_string())?
        .ok_or_else(|| format!("system {system_id} not found"))?;
    let host: String = row.try_get("host").unwrap_or_default();
    let port_s: String = row.try_get("port").unwrap_or_default();
    if host.is_empty() {
        return Err("SSH host not set".into());
    }
    if host.starts_with('/') {
        return Ok((host, 0));
    }
    let port = port_s
        .parse::<u16>()
        .map_err(|_| "invalid SSH port".to_string())?;
    Ok((host, port))
}

struct SshConnection {
    host: String,
    port: u16,
    version: Option<SemVer>,
    handle: tokio::sync::Mutex<russh::client::Handle<SshClientHandler>>,
}

static SSH_POOL: LazyLock<Mutex<HashMap<String, Arc<SshConnection>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static SSH_VERSIONS: LazyLock<Mutex<HashMap<String, SemVer>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

enum SshStream {
    Tcp(tokio::net::TcpStream),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
}

impl AsyncRead for SshStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            SshStream::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(unix)]
            SshStream::Unix(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for SshStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            SshStream::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(unix)]
            SshStream::Unix(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            SshStream::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(unix)]
            SshStream::Unix(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            SshStream::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(unix)]
            SshStream::Unix(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

struct BannerStream<S> {
    inner: S,
    banner: Arc<Mutex<Vec<u8>>>,
    done: bool,
}

impl<S: AsyncRead + Unpin> AsyncRead for BannerStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let after = buf.filled().len();
            if after > before && !self.done {
                let mut reached_done = false;
                if let Ok(mut banner) = self.banner.lock() {
                    let new_bytes = &buf.filled()[before..after];
                    for &byte in new_bytes {
                        if banner.len() >= 512 || byte == b'\r' || byte == b'\n' {
                            reached_done = true;
                            break;
                        }
                        banner.push(byte);
                    }
                }
                if reached_done {
                    self.done = true;
                }
            }
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for BannerStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

fn parse_agent_banner_version(banner: &[u8]) -> Option<SemVer> {
    let text = String::from_utf8_lossy(banner);
    let line = text.lines().next()?.trim();
    let (_, after) = line.split_once('_')?;
    SemVer::parse(after.trim())
}

async fn ssh_connect(
    key_path: &std::path::Path,
    host: &str,
    port: u16,
) -> Result<(russh::client::Handle<SshClientHandler>, Option<SemVer>), String> {
    let key = russh::keys::load_secret_key(key_path, None)
        .map_err(|err| format!("failed to load hub SSH key: {err}"))?;
    // Go agents (golang.org/x/crypto/ssh) and russh 0.65 interoperate reliably
    // with curve25519-sha256; avoid advertising ML-KEM in the client preference.
    let preferred = russh::Preferred {
        kex: vec![russh::kex::CURVE25519, russh::kex::CURVE25519_PRE_RFC_8731].into(),
        key: vec![
            russh::keys::Algorithm::Ed25519,
            russh::keys::Algorithm::Rsa {
                hash: Some(russh::keys::HashAlg::Sha256),
            },
            russh::keys::Algorithm::Rsa {
                hash: Some(russh::keys::HashAlg::Sha512),
            },
            russh::keys::Algorithm::Rsa { hash: None },
        ]
        .into(),
        ..Default::default()
    };
    let config = Arc::new(russh::client::Config {
        client_id: russh::SshId::Standard(format!("SSH-2.0-beszel_{HUB_VERSION}").into()),
        inactivity_timeout: Some(Duration::from_secs(70)),
        keepalive_interval: Some(Duration::from_secs(30)),
        nodelay: true,
        preferred,
        ..Default::default()
    });
    let stream = if host.starts_with('/') {
        #[cfg(unix)]
        {
            let stream = tokio::time::timeout(
                Duration::from_secs(4),
                tokio::net::UnixStream::connect(host),
            )
            .await
            .map_err(|_| "SSH connect timed out".to_string())?
            .map_err(|err| format!("SSH unix connect failed: {err}"))?;
            SshStream::Unix(stream)
        }
        #[cfg(not(unix))]
        {
            return Err("Unix socket SSH is not supported on this platform".into());
        }
    } else {
        let stream = tokio::time::timeout(
            Duration::from_secs(4),
            tokio::net::TcpStream::connect((host, port)),
        )
        .await
        .map_err(|_| "SSH connect timed out".to_string())?
        .map_err(|err| format!("SSH connect failed: {err}"))?;
        let _ = stream.set_nodelay(true);
        SshStream::Tcp(stream)
    };
    let banner = Arc::new(Mutex::new(Vec::new()));
    let wrapped = BannerStream {
        inner: stream,
        banner: banner.clone(),
        done: false,
    };
    let mut session = tokio::time::timeout(
        Duration::from_secs(10),
        russh::client::connect_stream(config, wrapped, SshClientHandler),
    )
    .await
    .map_err(|_| "SSH handshake timed out".to_string())?
    .map_err(|err| format!("SSH handshake failed: {err}"))?;
    let rsa_hash = session
        .best_supported_rsa_hash()
        .await
        .map_err(|err| err.to_string())?
        .flatten();
    let auth = session
        .authenticate_publickey(
            "u",
            russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key), rsa_hash),
        )
        .await
        .map_err(|err| format!("SSH auth failed: {err}"))?;
    if !auth.success() {
        return Err("SSH authentication failed".to_string());
    }
    let version = banner
        .lock()
        .ok()
        .and_then(|bytes| parse_agent_banner_version(&bytes));
    Ok((session, version))
}

async fn ssh_shutdown_connection(conn: Arc<SshConnection>) {
    let handle = conn.handle.lock().await;
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;
}

fn ssh_remove_connection(system_id: &str, conn: &Arc<SshConnection>) -> bool {
    let Ok(mut pool) = SSH_POOL.lock() else {
        return false;
    };
    if pool
        .get(system_id)
        .is_some_and(|cached| Arc::ptr_eq(cached, conn))
    {
        pool.remove(system_id);
        if let Ok(mut versions) = SSH_VERSIONS.lock() {
            versions.remove(system_id);
        }
        true
    } else {
        false
    }
}

fn ssh_drop_connection(system_id: &str, conn: Arc<SshConnection>) {
    ssh_remove_connection(system_id, &conn);
    tokio::spawn(async move {
        ssh_shutdown_connection(conn).await;
    });
}

/// Close and remove the pooled SSH connection for a system (pause/delete/token rotation).
pub fn close_system_ssh(system_id: &str) {
    let existing = SSH_POOL
        .lock()
        .ok()
        .and_then(|pool| pool.get(system_id).cloned());
    if let Some(conn) = existing {
        ssh_drop_connection(system_id, conn);
    } else if let Ok(mut versions) = SSH_VERSIONS.lock() {
        versions.remove(system_id);
    }
}

async fn ssh_get_connection(
    key_path: &std::path::Path,
    system_id: &str,
    host: &str,
    port: u16,
) -> Result<Arc<SshConnection>, String> {
    let existing = SSH_POOL
        .lock()
        .ok()
        .and_then(|pool| pool.get(system_id).cloned());
    if let Some(conn) = existing {
        if conn.host == host && conn.port == port {
            return Ok(conn);
        }
        ssh_drop_connection(system_id, conn);
    }
    let (handle, version) = ssh_connect(key_path, host, port).await?;
    let created = Arc::new(SshConnection {
        host: host.to_string(),
        port,
        version: version.clone(),
        handle: tokio::sync::Mutex::new(handle),
    });
    let chosen = if let Ok(mut pool) = SSH_POOL.lock() {
        if let Some(existing) = pool.get(system_id).cloned()
            && existing.host == host
            && existing.port == port
        {
            existing
        } else {
            pool.insert(system_id.to_string(), created.clone());
            if let Some(version) = version
                && let Ok(mut versions) = SSH_VERSIONS.lock()
            {
                versions.insert(system_id.to_string(), version);
            }
            created.clone()
        }
    } else {
        created.clone()
    };
    // Close any duplicate connection that lost the insertion race.
    if !Arc::ptr_eq(&chosen, &created) {
        tokio::spawn(async move {
            ssh_shutdown_connection(created).await;
        });
    } else {
        reset_failed_background_fetches(system_id);
        mark_network_monitors_need_sync(system_id);
    }
    Ok(chosen)
}

async fn ssh_shell_exchange(
    conn: &Arc<SshConnection>,
    request_bytes: Option<Vec<u8>>,
) -> Result<Vec<u8>, (String, bool)> {
    let handle = conn.handle.lock().await;
    if handle.is_closed() {
        return Err(("SSH connection closed".into(), true));
    }
    let mut channel = handle
        .channel_open_session()
        .await
        .map_err(|err| (format!("SSH session failed: {err}"), true))?;
    drop(handle);
    channel
        .request_shell(true)
        .await
        .map_err(|err| (format!("SSH shell failed: {err}"), true))?;
    if let Some(request_bytes) = request_bytes {
        channel
            .data_bytes(request_bytes)
            .await
            .map_err(|err| (format!("SSH write failed: {err}"), true))?;
        channel
            .eof()
            .await
            .map_err(|err| (format!("SSH eof failed: {err}"), true))?;
    }
    let mut response = Vec::new();
    while let Some(msg) = channel.wait().await {
        match msg {
            russh::ChannelMsg::Data { data } => response.extend_from_slice(&data),
            russh::ChannelMsg::Eof
            | russh::ChannelMsg::Close
            | russh::ChannelMsg::ExitStatus { .. }
            | russh::ChannelMsg::ExitSignal { .. } => break,
            _ => {}
        }
    }
    let _ = channel.close().await;
    if response.is_empty() {
        return Err(("SSH response empty".into(), true));
    }
    Ok(response)
}

async fn ssh_exchange(
    conn: &Arc<SshConnection>,
    request_bytes: Vec<u8>,
) -> Result<Vec<u8>, (String, bool)> {
    ssh_shell_exchange(conn, Some(request_bytes)).await
}

async fn ssh_request_raw(
    ctx: &RequestCtx,
    system_id: &str,
    action: u8,
    data: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    if get_env("DISABLE_SSH").as_deref() == Some("true") {
        return Err("SSH is disabled".into());
    }
    let (host, port) = ssh_system_addr(ctx, system_id).await?;
    let key_path = ctx.data_dir.join("id_ed25519");
    let request_bytes = encode_ssh_request(action, data.as_deref())?;
    let mut last_err = String::new();
    for attempt in 0..=1 {
        let conn = ssh_get_connection(&key_path, system_id, &host, port).await?;
        let version = conn.version.clone();
        let legacy_get_data = action == ACTION_GET_DATA
            && version
                .as_ref()
                .is_some_and(|v| v.lt(&SemVer::new(0, 13, 0)));
        let exchange = async {
            if legacy_get_data {
                // Agents older than 0.13 send a one-shot CombinedData payload when
                // the shell is opened and ignore wrapped hub requests.
                let response = ssh_shell_exchange(&conn, None).await?;
                let version = version.as_ref().expect("legacy version checked");
                if version.lt(&SemVer::new(0, 12, 0)) {
                    legacy_json_to_cbor_combined(&response).map_err(|err| (err, false))
                } else {
                    Ok(response)
                }
            } else {
                let response = ssh_shell_exchange(&conn, Some(request_bytes.clone())).await?;
                let value = decode_cbor_value(&response).map_err(|err| (err, false))?;
                ssh_response_payload(action, &value).map_err(|err| (err, false))
            }
        };
        match tokio::time::timeout(timeout, exchange).await {
            Ok(Ok(response)) => return Ok(response),
            Ok(Err((err, connection_error))) => {
                last_err = err;
                if connection_error {
                    ssh_drop_connection(system_id, conn);
                    if attempt == 0 {
                        continue;
                    }
                } else {
                    return Err(last_err);
                }
            }
            Err(_) => {
                ssh_drop_connection(system_id, conn);
                return Err("SSH request timed out".into());
            }
        }
    }
    Err(last_err)
}

fn json_value_to_cbor(value: &Value) -> CborValue {
    match value {
        Value::Null => CborValue::Null,
        Value::Bool(v) => CborValue::Bool(*v),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                CborValue::Int(i as i128)
            } else if let Some(u) = n.as_u64() {
                CborValue::Int(u as i128)
            } else {
                CborValue::Float(n.as_f64().unwrap_or(0.0))
            }
        }
        Value::String(s) => CborValue::Text(s.clone()),
        Value::Array(items) => CborValue::Array(items.iter().map(json_value_to_cbor).collect()),
        Value::Object(map) => CborValue::Map(
            map.iter()
                .map(|(k, v)| (CborValue::Text(k.clone()), json_value_to_cbor(v)))
                .collect(),
        ),
    }
}

fn remap_json_object(value: &Value, names: &[(u64, &str)], text_keys: bool) -> CborValue {
    let Some(map) = value.as_object() else {
        return CborValue::Null;
    };
    let mut entries = Vec::new();
    for (key, val) in map {
        if text_keys {
            entries.push((CborValue::Text(key.clone()), json_value_to_cbor(val)));
        } else if let Some((idx, _)) = names.iter().find(|(_, name)| *name == key) {
            entries.push((CborValue::Int(*idx as i128), json_value_to_cbor(val)));
        }
    }
    CborValue::Map(entries)
}

/// Convert the legacy JSON CombinedData format (agents < 0.12) into the
/// integer-keyed CBOR map shape used internally by the hub.
fn legacy_json_to_cbor_combined(bytes: &[u8]) -> Result<Vec<u8>, String> {
    const STATS_NAMES: &[(u64, &str)] = &[
        (0, "cpu"),
        (2, "m"),
        (3, "mu"),
        (4, "mp"),
        (5, "mb"),
        (6, "mz"),
        (7, "s"),
        (8, "su"),
        (9, "d"),
        (10, "du"),
        (11, "dp"),
        (12, "dr"),
        (13, "dw"),
        (16, "ns"),
        (17, "nr"),
        (20, "t"),
        (21, "efs"),
        (22, "g"),
        (26, "b"),
        (28, "la"),
        (29, "bat"),
        (31, "ni"),
        (32, "dio"),
        (33, "cpub"),
        (34, "cpus"),
        (35, "dios"),
        (36, "f"),
        (37, "bats"),
        (39, "z"),
    ];
    const INFO_NAMES: &[(u64, &str)] = &[
        (0, "h"),
        (1, "k"),
        (2, "c"),
        (3, "t"),
        (4, "m"),
        (5, "u"),
        (6, "cpu"),
        (7, "mp"),
        (8, "dp"),
        (9, "b"),
        (10, "v"),
        (11, "p"),
        (12, "g"),
        (13, "dt"),
        (14, "os"),
        (18, "bb"),
        (19, "la"),
        (20, "ct"),
        (21, "efs"),
        (22, "sv"),
        (23, "bat"),
        (24, "rdn"),
        (25, "pu"),
        (26, "wf"),
        (27, "jl"),
        (28, "pve"),
        (29, "pvc"),
        (30, "cn"),
        (31, "ip"),
    ];
    const CONTAINER_NAMES: &[(u64, &str)] = &[
        (0, "n"),
        (1, "c"),
        (2, "m"),
        (3, "ns"),
        (4, "nr"),
        (9, "b"),
        (11, "u"),
        (13, "d"),
    ];
    let value: Value =
        serde_json::from_slice(bytes).map_err(|err| format!("decode legacy JSON: {err}"))?;
    let Some(obj) = value.as_object() else {
        return Err("legacy agent response is not an object".into());
    };
    let mut entries = Vec::new();
    for (key, val) in obj {
        match key.as_str() {
            "stats" => entries.push((
                CborValue::Int(0),
                remap_json_object(val, STATS_NAMES, false),
            )),
            "info" => entries.push((CborValue::Int(1), remap_json_object(val, INFO_NAMES, false))),
            "container" => {
                let items = val
                    .as_array()
                    .map(|items| {
                        items
                            .iter()
                            .map(|item| remap_json_object(item, CONTAINER_NAMES, false))
                            .collect()
                    })
                    .unwrap_or_default();
                entries.push((CborValue::Int(2), CborValue::Array(items)));
            }
            "monitors" => entries.push((CborValue::Int(6), json_value_to_cbor(val))),
            "proxmox" => entries.push((CborValue::Int(7), json_value_to_cbor(val))),
            _ => {}
        }
    }
    encode_cbor_value(&CborValue::Map(entries))
}

pub async fn agent_request_ssh(
    ctx: &RequestCtx,
    system_id: &str,
    action: u8,
    data: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    ssh_request_raw(ctx, system_id, action, data, timeout).await
}

fn should_fallback_to_ssh(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("websocket")
        || lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("closed")
        || lower.contains("canceled")
        || lower.contains("connection")
        || lower.contains("eof")
}

fn should_close_websocket(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("websocket") || lower.contains("closed") || lower.contains("eof")
}

pub async fn request_with_fallback_ctx(
    ctx: &RequestCtx,
    system_id: &str,
    action: u8,
    data: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    if is_agent_connected(system_id) {
        match agent_request(system_id, action, data.clone(), timeout).await {
            Ok(bytes) => return Ok(bytes),
            Err(err) => {
                if !should_fallback_to_ssh(&err) {
                    return Err(err);
                }
                if should_close_websocket(&err) {
                    close_agent_connection(system_id);
                }
                if get_env("DISABLE_SSH").as_deref() == Some("true") {
                    return Err("websocket request failed and SSH is disabled".into());
                }
            }
        }
    }
    ssh_request_raw(ctx, system_id, action, data, timeout).await
}

// ---------------------------------------------------------------------------
// Network monitor configuration sync (internal/hub/systems/network_monitors.go)
// ---------------------------------------------------------------------------

const MIN_VERSION_NETWORK_MONITORS: (u64, u64, u64) = (0, 20, 0);
const MIN_VERSION_MONITOR_IP_VERSION: (u64, u64, u64) = (0, 22, 0);

#[derive(Debug, Clone, PartialEq)]
pub struct MonitorConfig {
    pub id: String,
    pub target: String,
    pub protocol: String,
    pub port: u16,
    pub interval: u16,
    pub server: String,
    pub skip_tls_verify: bool,
    pub ip_version: u8,
    pub status_codes: String,
}

impl MonitorConfig {
    pub fn from_record(rec: &crate::db::Record) -> Self {
        Self {
            id: rec.id.clone(),
            target: rec.get_str("target"),
            protocol: rec.get_str("protocol"),
            port: rec.get_i64("port").clamp(0, u16::MAX as i64) as u16,
            interval: rec.get_i64("interval").clamp(0, u16::MAX as i64) as u16,
            server: rec.get_str("server"),
            skip_tls_verify: rec.get_bool("skipTlsVerify"),
            ip_version: rec.get_i64("ipVersion").clamp(0, 255) as u8,
            status_codes: rec.get_str("statusCodes"),
        }
    }

    fn to_cbor(&self) -> CborValue {
        let mut entries = vec![
            (CborValue::Int(0), CborValue::Text(self.id.clone())),
            (CborValue::Int(1), CborValue::Text(self.target.clone())),
            (CborValue::Int(2), CborValue::Text(self.protocol.clone())),
        ];
        if self.port != 0 {
            entries.push((CborValue::Int(3), CborValue::Int(self.port as i128)));
        }
        entries.push((CborValue::Int(4), CborValue::Int(self.interval as i128)));
        if !self.server.is_empty() {
            entries.push((CborValue::Int(5), CborValue::Text(self.server.clone())));
        }
        if self.skip_tls_verify {
            entries.push((CborValue::Int(6), CborValue::Bool(true)));
        }
        if self.ip_version != 0 {
            entries.push((CborValue::Int(7), CborValue::Int(self.ip_version as i128)));
        }
        if !self.status_codes.is_empty() {
            entries.push((
                CborValue::Int(8),
                CborValue::Text(self.status_codes.clone()),
            ));
        }
        CborValue::Map(entries)
    }
}

fn encode_monitor_sync_replace(configs: &[MonitorConfig]) -> Result<Vec<u8>, String> {
    let items = configs
        .iter()
        .map(MonitorConfig::to_cbor)
        .collect::<Vec<_>>();
    encode_cbor_value(&CborValue::Map(vec![
        (CborValue::Int(0), CborValue::Int(0)),
        (CborValue::Int(2), CborValue::Array(items)),
    ]))
}

fn encode_monitor_sync_upsert(config: &MonitorConfig, run_now: bool) -> Result<Vec<u8>, String> {
    let mut entries = vec![
        (CborValue::Int(0), CborValue::Int(1)),
        (CborValue::Int(1), config.to_cbor()),
    ];
    if run_now {
        entries.push((CborValue::Int(3), CborValue::Bool(true)));
    }
    encode_cbor_value(&CborValue::Map(entries))
}

fn encode_monitor_sync_delete(id: &str) -> Result<Vec<u8>, String> {
    encode_cbor_value(&CborValue::Map(vec![
        (CborValue::Int(0), CborValue::Int(2)),
        (
            CborValue::Int(1),
            CborValue::Map(vec![(CborValue::Int(0), CborValue::Text(id.to_string()))]),
        ),
    ]))
}

fn version_tuple(v: &SemVer) -> (u64, u64, u64) {
    (v.major, v.minor, v.patch)
}

fn connected_version_tuple(system_id: &str) -> Option<(u64, u64, u64)> {
    let ws_version = AGENTS
        .lock()
        .ok()
        .and_then(|map| map.get(system_id).map(|link| link.conn.version.clone()));
    if let Some(version) = ws_version {
        return Some(version_tuple(&version));
    }
    SSH_VERSIONS
        .lock()
        .ok()
        .and_then(|map| map.get(system_id).map(version_tuple))
}

/// Send a full replace sync of the enabled network monitor configs for a system.
pub async fn sync_system_network_monitors(state: &AppState, system_id: &str) -> Result<(), String> {
    let version = connected_version_tuple(system_id);
    if let Some(version) = version
        && version < MIN_VERSION_NETWORK_MONITORS
    {
        return Ok(());
    }
    let ctx = RequestCtx::from_state(state);
    let rows = sqlx::query(
        "SELECT id, target, protocol, COALESCE(port,0) AS port, COALESCE(interval,60) AS interval, \
         COALESCE(server,'') AS server, COALESCE(skipTlsVerify,0) AS skipTlsVerify, \
         COALESCE(ipVersion,0) AS ipVersion, COALESCE(statusCodes,'') AS statusCodes \
         FROM network_monitors WHERE system = ? AND enabled = 1 ORDER BY id",
    )
    .bind(system_id)
    .fetch_all(&state.db)
    .await
    .map_err(|err| err.to_string())?;
    let mut configs = Vec::new();
    for row in rows {
        use sqlx::Row;
        let cfg = MonitorConfig {
            id: row.try_get("id").unwrap_or_default(),
            target: row.try_get("target").unwrap_or_default(),
            protocol: row.try_get("protocol").unwrap_or_default(),
            port: row
                .try_get::<i64, _>("port")
                .unwrap_or(0)
                .clamp(0, u16::MAX as i64) as u16,
            interval: row
                .try_get::<i64, _>("interval")
                .unwrap_or(60)
                .clamp(0, u16::MAX as i64) as u16,
            server: row.try_get("server").unwrap_or_default(),
            skip_tls_verify: row.try_get::<i64, _>("skipTlsVerify").unwrap_or(0) != 0,
            ip_version: row
                .try_get::<i64, _>("ipVersion")
                .unwrap_or(0)
                .clamp(0, 255) as u8,
            status_codes: row.try_get("statusCodes").unwrap_or_default(),
        };
        if version.is_some_and(|v| v < MIN_VERSION_MONITOR_IP_VERSION) && cfg.ip_version != 0 {
            continue;
        }
        configs.push(cfg);
    }
    let data = encode_monitor_sync_replace(&configs)?;
    request_with_fallback_ctx(
        &ctx,
        system_id,
        ACTION_SYNC_NETWORK_MONITORS,
        Some(data),
        Duration::from_secs(5),
    )
    .await?;
    Ok(())
}

/// Sync pending network monitors for a system, retrying on the next update on failure.
pub async fn sync_pending_network_monitors(state: &AppState, system_id: &str) {
    let should_sync = MONITOR_SYNC_PENDING
        .lock()
        .map(|mut pending| pending.remove(system_id))
        .unwrap_or(false);
    if !should_sync {
        return;
    }
    if let Err(err) = sync_system_network_monitors(state, system_id).await {
        if let Ok(mut pending) = MONITOR_SYNC_PENDING.lock() {
            pending.insert(system_id.to_string());
        }
        eprintln!("failed to sync monitors to agent for system {system_id}: {err}");
    }
}

pub fn mark_network_monitors_need_sync(system_id: &str) {
    if let Ok(mut pending) = MONITOR_SYNC_PENDING.lock() {
        pending.insert(system_id.to_string());
    }
}

fn parse_sync_result(value: &CborValue) -> Option<MonitorResultEntry> {
    let result_cv = value.map_get_i(0)?;
    let entries = result_cv.as_map()?;
    if entries.is_empty() {
        return None;
    }
    let cert = result_cv.map_get_i(13).and_then(|cert| {
        if matches!(cert, CborValue::Null) {
            return None;
        }
        Some(CertInfo {
            expires: cert.i64_i(0),
            issuer: cert.str_i(1),
        })
    });
    Some(MonitorResultEntry {
        avg_response: result_cv.i64_i(0),
        avg_response_1h: result_cv.i64_i(1),
        min_response: result_cv.i64_i(2),
        min_response_1h: result_cv.i64_i(3),
        max_response: result_cv.i64_i(4),
        max_response_1h: result_cv.i64_i(5),
        packet_loss: result_cv.f64_i(6),
        packet_loss_1h: result_cv.f64_i(7),
        last_probe_at: result_cv.i64_i(8),
        sample_count: result_cv.i64_i(9),
        total_count: result_cv.i64_i(10),
        success_count: result_cv.i64_i(11),
        response_sum: result_cv.i64_i(12),
        cert,
    })
}

/// Upsert one monitor on a connected agent; returns the immediate probe result.
pub async fn upsert_network_monitor(
    ctx: &RequestCtx,
    system_id: &str,
    config: MonitorConfig,
    run_now: bool,
) -> Result<Option<MonitorResultEntry>, String> {
    let version = connected_version_tuple(system_id);
    if let Some(version) = version {
        if version < MIN_VERSION_NETWORK_MONITORS {
            return Ok(None);
        }
        if version < MIN_VERSION_MONITOR_IP_VERSION && config.ip_version != 0 {
            return Err("agent does not support IP version for monitors; requires 0.22.0".into());
        }
    }
    let timeout = if run_now {
        Duration::from_secs(15)
    } else {
        Duration::from_secs(5)
    };
    let data = encode_monitor_sync_upsert(&config, run_now)?;
    let bytes = request_with_fallback_ctx(
        ctx,
        system_id,
        ACTION_SYNC_NETWORK_MONITORS,
        Some(data),
        timeout,
    )
    .await?;
    let value = decode_cbor_value(&bytes)?;
    Ok(parse_sync_result(&value))
}

pub async fn delete_network_monitor(
    ctx: &RequestCtx,
    system_id: &str,
    id: &str,
) -> Result<(), String> {
    let version = connected_version_tuple(system_id);
    if version.is_some_and(|v| v < MIN_VERSION_NETWORK_MONITORS) {
        return Ok(());
    }
    let data = encode_monitor_sync_delete(id)?;
    request_with_fallback_ctx(
        ctx,
        system_id,
        ACTION_SYNC_NETWORK_MONITORS,
        Some(data),
        Duration::from_secs(5),
    )
    .await?;
    Ok(())
}

#[derive(Default)]
struct SshPollState {
    next_due: Option<Instant>,
    inflight: bool,
    details_fetched: bool,
    last_saved_monitor_probe: HashMap<String, i64>,
}

static SSH_POLL_STATE: LazyLock<Mutex<HashMap<String, SshPollState>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Reset the SSH polling state for a newly created/changed system. A new system
/// waits 11 seconds to give a WebSocket agent time to connect first (matching
/// the Go system manager). Passing `immediate` polls on the next scheduler tick.
pub fn reset_ssh_schedule(system_id: &str, immediate: bool) {
    if let Ok(mut map) = SSH_POLL_STATE.lock() {
        let due = if immediate {
            Instant::now()
        } else {
            Instant::now() + Duration::from_secs(11)
        };
        map.insert(
            system_id.to_string(),
            SshPollState {
                next_due: Some(due),
                ..Default::default()
            },
        );
    }
}

/// Forget all polling/background state for a deleted system.
pub fn remove_ssh_system(system_id: &str) {
    if let Ok(mut map) = SSH_POLL_STATE.lock() {
        map.remove(system_id);
    }
    if let Ok(mut map) = BACKGROUND_SMART.lock() {
        map.remove(system_id);
    }
    if let Ok(mut map) = BACKGROUND_ZFS.lock() {
        map.remove(system_id);
    }
    if let Ok(mut pending) = MONITOR_SYNC_PENDING.lock() {
        pending.remove(system_id);
    }
}

/// Poll non-paused systems without a WebSocket connection over SSH, once per
/// update interval per system (with a staggered initial delay).
pub async fn poll_ssh_systems(state: Arc<AppState>) {
    let rows = match sqlx::query(
        "SELECT id FROM systems WHERE status != 'paused' AND COALESCE(host,'') != '' AND COALESCE(port,'') != '' ORDER BY id",
    )
    .fetch_all(&state.db)
    .await
    {
        Ok(rows) => rows,
        Err(_) => return,
    };
    let ids: HashSet<String> = rows
        .iter()
        .filter_map(|row| row.try_get::<String, _>("id").ok())
        .filter(|id| !id.is_empty())
        .collect();
    let now = Instant::now();
    let count = ids.len().max(1) as u64;
    let stagger_ms = (60_000 / count).min(2_000);
    let mut due: Vec<(String, bool, HashMap<String, i64>)> = Vec::new();
    if let Ok(mut map) = SSH_POLL_STATE.lock() {
        map.retain(|id, _| ids.contains(id));
        for (idx, system_id) in ids.iter().enumerate() {
            let entry = map
                .entry(system_id.clone())
                .or_insert_with(|| SshPollState {
                    next_due: Some(
                        now + Duration::from_secs(11)
                            + Duration::from_millis(stagger_ms * idx as u64),
                    ),
                    ..Default::default()
                });
            if entry.next_due.is_none() {
                entry.next_due = Some(now + Duration::from_secs(11));
            }
            if entry.inflight
                || is_agent_connected(system_id)
                || entry.next_due.is_some_and(|due| due > now)
            {
                continue;
            }
            entry.inflight = true;
            entry.next_due = Some(now + UPDATE_INTERVAL);
            due.push((
                system_id.clone(),
                entry.details_fetched,
                entry.last_saved_monitor_probe.clone(),
            ));
        }
    }
    if due.is_empty() {
        return;
    }
    let ctx = RequestCtx::from_state(&state);
    for (system_id, details_fetched, last_saved_monitor_probe) in due {
        let options = match encode_data_request(60_000, !details_fetched) {
            Ok(options) => options,
            Err(_) => continue,
        };
        let mut next_details_fetched = details_fetched;
        let mut next_saved_probe = last_saved_monitor_probe.clone();
        match ssh_request_raw(
            &ctx,
            &system_id,
            ACTION_GET_DATA,
            Some(options),
            Duration::from_secs(30),
        )
        .await
        {
            Ok(bytes) => match decode_cbor_value(&bytes) {
                Ok(value) => {
                    let mut updater = UpdaterState {
                        details_fetched,
                        last_saved_monitor_probe,
                    };
                    if let Err(err) =
                        apply_combined_data(&state, &system_id, &value, &mut updater).await
                    {
                        eprintln!("SSH agent update failed for system {system_id}: {err}");
                        mark_system_down(&state, &system_id).await;
                    } else {
                        next_details_fetched = updater.details_fetched;
                        next_saved_probe = updater.last_saved_monitor_probe;
                        sync_pending_network_monitors(&state, &system_id).await;
                    }
                }
                Err(err) => {
                    eprintln!("invalid SSH agent response for system {system_id}: {err}");
                    mark_system_down(&state, &system_id).await;
                }
            },
            Err(err) => {
                eprintln!("SSH agent update failed for system {system_id}: {err}");
                mark_system_down(&state, &system_id).await;
            }
        }
        if let Ok(mut map) = SSH_POLL_STATE.lock()
            && let Some(entry) = map.get_mut(&system_id)
        {
            entry.inflight = false;
            entry.details_fetched = next_details_fetched;
            entry.last_saved_monitor_probe = next_saved_probe;
        }
    }
}

pub fn spawn_ssh_poller(state: Arc<AppState>) {
    if get_env("DISABLE_SSH").as_deref() == Some("true") {
        return;
    }
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        loop {
            ticker.tick().await;
            poll_ssh_systems(state.clone()).await;
        }
    });
}

/// Apply an immediate upsert probe result to the stored network_monitors row.
pub async fn save_monitor_result(
    db: &sqlx::SqlitePool,
    monitor_id: &str,
    result: &MonitorResultEntry,
) -> Result<(), String> {
    let now = now_pb_date();
    let cert_json = result.cert.as_ref().map(|cert| {
        if cert.issuer.is_empty() {
            json!({"expires": cert.expires}).to_string()
        } else {
            json!({"expires": cert.expires, "issuer": cert.issuer}).to_string()
        }
    });
    sqlx::query(
        "UPDATE network_monitors SET res = ?, resAvg1h = ?, resMin1h = ?, resMax1h = ?, loss1h = ?, updated = ?, certInfo = COALESCE(?, certInfo) WHERE id = ?",
    )
    .bind(result.avg_response as f64)
    .bind(result.avg_response_1h as f64)
    .bind(result.min_response_1h as f64)
    .bind(result.max_response_1h as f64)
    .bind(result.packet_loss_1h)
    .bind(&now)
    .bind(cert_json)
    .bind(monitor_id)
    .execute(db)
    .await
    .map_err(|err| err.to_string())?;
    Ok(())
}

// ---------------------------------------------------------------------------
// CBOR <-> JSON mapping for agent entity payloads
// ---------------------------------------------------------------------------

fn cv_to_json(value: &CborValue) -> Value {
    match value {
        CborValue::Null => Value::Null,
        CborValue::Bool(b) => Value::Bool(*b),
        CborValue::Int(n) => {
            if *n >= 0 && *n <= u64::MAX as i128 {
                Value::Number(Number::from(*n as u64))
            } else if *n >= i64::MIN as i128 && *n <= i64::MAX as i128 {
                Value::Number(Number::from(*n as i64))
            } else {
                Value::String(n.to_string())
            }
        }
        CborValue::Float(f) => json_num(*f),
        CborValue::Bytes(bytes) => Value::Array(
            bytes
                .iter()
                .map(|b| Value::Number(Number::from(*b)))
                .collect(),
        ),
        CborValue::Text(text) => Value::String(text.clone()),
        CborValue::Array(items) => Value::Array(items.iter().map(cv_to_json).collect()),
        CborValue::Map(entries) => {
            let mut obj = Map::new();
            for (key, val) in entries {
                let name = match key {
                    CborValue::Text(s) => s.clone(),
                    CborValue::Int(n) => n.to_string(),
                    other => format!("{other:?}"),
                };
                obj.insert(name, cv_to_json(val));
            }
            Value::Object(obj)
        }
    }
}

fn map_values_to_json(value: &CborValue, inner: fn(&CborValue) -> Value) -> Value {
    let Some(entries) = value.as_map() else {
        return Value::Null;
    };
    let mut obj = Map::new();
    for (key, val) in entries {
        let Some(name) = key.as_str() else {
            continue;
        };
        let mapped = if matches!(val, CborValue::Null) {
            Value::Null
        } else {
            inner(val)
        };
        obj.insert(name.to_string(), mapped);
    }
    Value::Object(obj)
}

fn fs_stats_to_json(value: &CborValue) -> Value {
    let mut obj = Map::new();
    if let Some(entries) = value.as_map() {
        for (key, val) in entries {
            let Some(key) = key.as_i128() else { continue };
            let name = match key {
                0 => "d",
                1 => "du",
                2 => "r",
                3 => "w",
                6 => "rb",
                7 => "wb",
                8 => "dios",
                9 => "tr",
                10 => "tw",
                11 => "it",
                12 => "iu",
                _ => continue,
            };
            obj.insert(name.to_string(), cv_to_json(val));
        }
    }
    Value::Object(obj)
}

fn gpu_data_to_json(value: &CborValue) -> Value {
    let mut obj = Map::new();
    if let Some(entries) = value.as_map() {
        for (key, val) in entries {
            let Some(key) = key.as_i128() else { continue };
            let name = match key {
                0 => "n",
                1 => "mu",
                2 => "mt",
                3 => "u",
                4 => "p",
                5 => "e",
                6 => "pp",
                _ => continue,
            };
            obj.insert(name.to_string(), cv_to_json(val));
        }
    }
    Value::Object(obj)
}

fn zfs_pool_to_json(value: &CborValue) -> Value {
    let mut obj = Map::new();
    if let Some(entries) = value.as_map() {
        for (key, val) in entries {
            let Some(key) = key.as_i128() else { continue };
            let name = match key {
                0 => "d",
                1 => "du",
                2 => "rb",
                3 => "wb",
                4 => "h",
                5 => "raw",
                6 => "hu",
                7 => "hi",
                8 => "n",
                _ => continue,
            };
            obj.insert(name.to_string(), cv_to_json(val));
        }
    }
    Value::Object(obj)
}

fn wifi_to_json(value: &CborValue) -> Value {
    let mut obj = Map::new();
    if let Some(entries) = value.as_map() {
        for (key, val) in entries {
            let Some(key) = key.as_i128() else { continue };
            let name = match key {
                0 => "s",
                1 => "r",
                2 => "a",
                3 => "p",
                _ => continue,
            };
            obj.insert(name.to_string(), cv_to_json(val));
        }
    }
    Value::Object(obj)
}

fn stats_cbor_to_json(value: &CborValue) -> Value {
    let mut obj = Map::new();
    if let Some(entries) = value.as_map() {
        for (key, val) in entries {
            let Some(key) = key.as_i128() else { continue };
            let (name, json_val) = match key {
                0 => ("cpu", cv_to_json(val)),
                2 => ("m", cv_to_json(val)),
                3 => ("mu", cv_to_json(val)),
                4 => ("mp", cv_to_json(val)),
                5 => ("mb", cv_to_json(val)),
                6 => ("mz", cv_to_json(val)),
                7 => ("s", cv_to_json(val)),
                8 => ("su", cv_to_json(val)),
                9 => ("d", cv_to_json(val)),
                10 => ("du", cv_to_json(val)),
                11 => ("dp", cv_to_json(val)),
                12 => ("dr", cv_to_json(val)),
                13 => ("dw", cv_to_json(val)),
                16 => ("ns", cv_to_json(val)),
                17 => ("nr", cv_to_json(val)),
                20 => ("t", map_values_to_json(val, cv_to_json)),
                21 => ("efs", map_values_to_json(val, fs_stats_to_json)),
                22 => ("g", map_values_to_json(val, gpu_data_to_json)),
                26 => ("b", cv_to_json(val)),
                28 => ("la", cv_to_json(val)),
                29 => ("bat", cv_to_json(val)),
                31 => ("ni", cv_to_json(val)),
                32 => ("dio", cv_to_json(val)),
                33 => ("cpub", cv_to_json(val)),
                34 => ("cpus", cv_to_json(val)),
                35 => ("dios", cv_to_json(val)),
                36 => ("f", cv_to_json(val)),
                37 => ("bats", cv_to_json(val)),
                38 => ("diot", cv_to_json(val)),
                39 => ("z", map_values_to_json(val, zfs_pool_to_json)),
                40 => ("wf", cv_to_json(val)),
                41 => ("mem", cv_to_json(val)),
                42 => ("swap", cv_to_json(val)),
                43 => ("tcp", cv_to_json(val)),
                44 => ("nie", cv_to_json(val)),
                45 => ("it", cv_to_json(val)),
                46 => ("iu", cv_to_json(val)),
                47 => ("swio", cv_to_json(val)),
                _ => continue,
            };
            obj.insert(name.to_string(), json_val);
        }
    }
    Value::Object(obj)
}

fn info_cbor_to_json(value: &CborValue) -> Value {
    let mut obj = Map::new();
    if let Some(entries) = value.as_map() {
        for (key, val) in entries {
            let Some(key) = key.as_i128() else { continue };
            let (name, json_val) = match key {
                0 => ("h", cv_to_json(val)),
                1 => ("k", cv_to_json(val)),
                2 => ("c", cv_to_json(val)),
                3 => ("t", cv_to_json(val)),
                4 => ("m", cv_to_json(val)),
                5 => ("u", cv_to_json(val)),
                6 => ("cpu", cv_to_json(val)),
                7 => ("mp", cv_to_json(val)),
                8 => ("dp", cv_to_json(val)),
                9 => ("b", cv_to_json(val)),
                10 => ("v", cv_to_json(val)),
                11 => ("p", cv_to_json(val)),
                12 => ("g", cv_to_json(val)),
                13 => ("dt", cv_to_json(val)),
                14 => ("os", cv_to_json(val)),
                18 => ("bb", cv_to_json(val)),
                19 => ("la", cv_to_json(val)),
                20 => ("ct", cv_to_json(val)),
                21 => ("efs", cv_to_json(val)),
                22 => ("sv", cv_to_json(val)),
                23 => ("bat", cv_to_json(val)),
                24 => ("rdn", cv_to_json(val)),
                25 => ("pu", cv_to_json(val)),
                26 => ("wf", map_values_to_json(val, wifi_to_json)),
                27 => ("jl", cv_to_json(val)),
                28 => ("pve", cv_to_json(val)),
                29 => ("pvc", cv_to_json(val)),
                30 => ("cn", cv_to_json(val)),
                31 => ("ip", cv_to_json(val)),
                _ => continue,
            };
            obj.insert(name.to_string(), json_val);
        }
    }
    Value::Object(obj)
}

fn json_f64(value: Option<&Value>) -> f64 {
    match value {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(s)) => s.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    }
}

fn json_u64(value: Option<&Value>) -> u64 {
    match value {
        Some(Value::Number(n)) => n
            .as_u64()
            .or_else(|| n.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64))
            .unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<u64>().unwrap_or(0),
        _ => 0,
    }
}

fn json_u64_array(value: Option<&Value>) -> Option<Vec<u64>> {
    let Some(Value::Array(items)) = value else {
        return None;
    };
    Some(
        items
            .iter()
            .map(|item| match item {
                Value::Number(n) => n.as_u64().unwrap_or(0),
                _ => 0,
            })
            .collect(),
    )
}

fn json_f64_3(value: Option<&Value>) -> [f64; 3] {
    let mut out = [0.0; 3];
    if let Some(Value::Array(items)) = value {
        for (idx, item) in items.iter().take(3).enumerate() {
            out[idx] = item.as_f64().unwrap_or(0.0);
        }
    }
    out
}

fn json_u16_vec(value: Option<&Value>) -> Vec<u16> {
    let Some(Value::Array(items)) = value else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            item.as_u64()
                .map(|n| n.min(u16::MAX as u64) as u16)
                .or_else(|| {
                    item.as_f64()
                        .map(|f| f.max(0.0).min(u16::MAX as f64) as u16)
                })
        })
        .collect()
}

fn json_u8_pair(value: Option<&Value>) -> [u8; 2] {
    let mut out = [0u8; 2];
    if let Some(Value::Array(items)) = value {
        for (idx, item) in items.iter().take(2).enumerate() {
            out[idx] = item
                .as_u64()
                .map(|n| n.min(u8::MAX as u64) as u8)
                .unwrap_or(0);
        }
    }
    out
}

#[derive(Debug, Clone, Default)]
struct ContainerEntry {
    id: String,
    name: String,
    image: String,
    ports: String,
    stack: String,
    status: String,
    health: u8,
    cpu: f64,
    mem: f64,
    network_sent: f64,
    network_recv: f64,
    bandwidth: [u64; 2],
    disk_io: Option<[u64; 2]>,
    update_available: bool,
}

fn cbor_u64_pair(value: &CborValue) -> [u64; 2] {
    let mut out = [0u64; 2];
    if let Some(items) = value.as_array() {
        for (idx, item) in items.iter().take(2).enumerate() {
            out[idx] = item.as_u64().unwrap_or(0);
        }
    }
    out
}

fn parse_container(value: &CborValue) -> Option<ContainerEntry> {
    if matches!(value, CborValue::Null) || value.as_map().is_none() {
        return None;
    }
    let bandwidth = value.map_get_i(9).map(cbor_u64_pair).unwrap_or([0, 0]);
    let disk_io = value
        .map_get_i(13)
        .filter(|v| !matches!(v, CborValue::Null))
        .map(cbor_u64_pair);
    let health = value
        .map_get_i(5)
        .and_then(CborValue::as_i64)
        .unwrap_or(0)
        .clamp(0, u8::MAX as i64) as u8;
    Some(ContainerEntry {
        name: value.str_i(0),
        cpu: value.f64_i(1),
        mem: value.f64_i(2),
        network_sent: value.f64_i(3),
        network_recv: value.f64_i(4),
        health,
        status: value.str_i(6),
        id: value.str_i(7),
        image: value.str_i(8),
        bandwidth,
        ports: value.str_i(10),
        update_available: value.bool_i(11),
        stack: value.str_i(12),
        disk_io,
    })
}

fn is_stopped_container(status: &str) -> bool {
    !status.is_empty() && (!status.starts_with("Up") || status.ends_with("(Paused)"))
}

fn is_crashed_container(status: &str) -> bool {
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

fn container_counts(containers: &[ContainerEntry]) -> Option<[u16; 2]> {
    if containers.is_empty() {
        return None;
    }
    let mut running = 0u16;
    let mut issues = 0u16;
    for container in containers {
        if is_stopped_container(&container.status) {
            if is_crashed_container(&container.status) {
                issues += 1;
            }
            continue;
        }
        running += 1;
        if container.health == 3 {
            issues += 1;
        }
    }
    Some([running, issues])
}

fn container_stats_json(container: &ContainerEntry) -> Value {
    let mut obj = Map::new();
    obj.insert("n".into(), json!(container.name));
    obj.insert("c".into(), json_num(container.cpu));
    obj.insert("m".into(), json_num(container.mem));
    if container.network_sent != 0.0 {
        obj.insert("ns".into(), json_num(container.network_sent));
    }
    if container.network_recv != 0.0 {
        obj.insert("nr".into(), json_num(container.network_recv));
    }
    if container.bandwidth != [0, 0] {
        obj.insert(
            "b".into(),
            json!([container.bandwidth[0], container.bandwidth[1]]),
        );
    }
    if let Some(disk_io) = container.disk_io {
        obj.insert("d".into(), json!([disk_io[0], disk_io[1]]));
    }
    if container.update_available {
        obj.insert("u".into(), Value::Bool(true));
    }
    Value::Object(obj)
}

#[derive(Debug, Clone, Default)]
struct DetailsData {
    hostname: String,
    kernel: String,
    cores: i64,
    threads: i64,
    cpu: String,
    os: i64,
    os_name: String,
    arch: String,
    podman: bool,
    memory: u64,
    smart_interval_ns: u64,
    zfs_interval_ns: u64,
    sockets: i64,
}

fn parse_details(value: &CborValue) -> Option<DetailsData> {
    if matches!(value, CborValue::Null) || value.as_map().is_none() {
        return None;
    }
    Some(DetailsData {
        hostname: value.str_i(0),
        kernel: value.str_i(1),
        cores: value.i64_i(2),
        threads: value.i64_i(3),
        cpu: value.str_i(4),
        os: value.i64_i(5),
        os_name: value.str_i(6),
        arch: value.str_i(7),
        podman: value.bool_i(8),
        memory: value.u64_i(9),
        smart_interval_ns: value.u64_i(10),
        zfs_interval_ns: value.u64_i(11),
        sockets: value.i64_i(12),
    })
}

#[derive(Debug, Clone, Default)]
struct SystemdServiceEntry {
    name: String,
    state: i64,
    sub: i64,
    cpu: f64,
    cpu_peak: f64,
    memory: u64,
    memory_peak: u64,
}

fn parse_systemd_services(value: &CborValue) -> Result<Vec<SystemdServiceEntry>, String> {
    let Some(items) = value.as_array() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        if matches!(item, CborValue::Null) || item.as_map().is_none() {
            return Err(format!("null systemd service at index {idx}"));
        }
        out.push(SystemdServiceEntry {
            name: item.str_i(0),
            state: item.i64_i(1),
            cpu: item.f64_i(2),
            memory: item.u64_i(3),
            memory_peak: item.u64_i(4),
            sub: item.i64_i(5),
            cpu_peak: item.f64_i(6),
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, Default)]
struct CertInfo {
    expires: i64,
    issuer: String,
}

#[derive(Debug, Clone, Default)]
pub struct MonitorResultEntry {
    avg_response: i64,
    avg_response_1h: i64,
    min_response: i64,
    min_response_1h: i64,
    max_response: i64,
    max_response_1h: i64,
    packet_loss: f64,
    packet_loss_1h: f64,
    last_probe_at: i64,
    sample_count: i64,
    total_count: i64,
    success_count: i64,
    response_sum: i64,
    cert: Option<CertInfo>,
}

fn parse_monitor_results(value: &CborValue) -> HashMap<String, MonitorResultEntry> {
    let mut out = HashMap::new();
    let Some(entries) = value.as_map() else {
        return out;
    };
    for (key, val) in entries {
        let Some(id) = key.as_str() else {
            continue;
        };
        let cert = val.map_get_i(13).and_then(|cert| {
            if matches!(cert, CborValue::Null) {
                return None;
            }
            Some(CertInfo {
                expires: cert.i64_i(0),
                issuer: cert.str_i(1),
            })
        });
        out.insert(
            id.to_string(),
            MonitorResultEntry {
                avg_response: val.i64_i(0),
                avg_response_1h: val.i64_i(1),
                min_response: val.i64_i(2),
                min_response_1h: val.i64_i(3),
                max_response: val.i64_i(4),
                max_response_1h: val.i64_i(5),
                packet_loss: val.f64_i(6),
                packet_loss_1h: val.f64_i(7),
                last_probe_at: val.i64_i(8),
                sample_count: val.i64_i(9),
                total_count: val.i64_i(10),
                success_count: val.i64_i(11),
                response_sum: val.i64_i(12),
                cert,
            },
        );
    }
    out
}

#[derive(Debug, Clone, Default)]
struct ProxmoxGuestEntry {
    vmid: u64,
    name: String,
    guest_type: String,
    status: String,
    cpu: f64,
    max_cpu: f64,
    mem: u64,
    max_mem: u64,
    disk: u64,
    max_disk: u64,
    net_io: [u64; 2],
    disk_io: [u64; 2],
    uptime: u64,
    tags: String,
    ha_state: String,
}

fn parse_proxmox_guests(value: &CborValue) -> Vec<ProxmoxGuestEntry> {
    let Some(items) = value.as_array() else {
        return Vec::new();
    };
    items
        .iter()
        .filter(|item| !matches!(item, CborValue::Null) && item.as_map().is_some())
        .map(|item| ProxmoxGuestEntry {
            vmid: item.u64_i(0),
            name: item.str_i(1),
            guest_type: item.str_i(2),
            status: item.str_i(3),
            cpu: item.f64_i(4),
            max_cpu: item.f64_i(5),
            mem: item.u64_i(6),
            max_mem: item.u64_i(7),
            disk: item.u64_i(8),
            max_disk: item.u64_i(9),
            net_io: item.map_get_i(10).map(cbor_u64_pair).unwrap_or([0, 0]),
            disk_io: item.map_get_i(11).map(cbor_u64_pair).unwrap_or([0, 0]),
            uptime: item.u64_i(12),
            tags: item.str_i(13),
            ha_state: item.str_i(14),
        })
        .collect()
}

fn proxmox_stats_json(guest: &ProxmoxGuestEntry) -> Value {
    let mem_mb = (guest.mem as f64 / 1_048_576.0 * 100.0).round() / 100.0;
    let mut obj = Map::new();
    obj.insert("i".into(), json!(guest.vmid));
    obj.insert("n".into(), json!(guest.name));
    obj.insert("c".into(), json_num(guest.cpu));
    obj.insert("m".into(), json_num(mem_mb));
    if guest.net_io != [0, 0] {
        obj.insert("b".into(), json!([guest.net_io[0], guest.net_io[1]]));
    }
    if guest.disk_io != [0, 0] {
        obj.insert("d".into(), json!([guest.disk_io[0], guest.disk_io[1]]));
    }
    Value::Object(obj)
}

fn migrate_deprecated_fields(
    stats: &mut Value,
    info: &mut Value,
    details: &mut Option<DetailsData>,
    create_details: bool,
) {
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let Some(stats_obj) = stats.as_object_mut() else {
        return;
    };
    // bandwidth MB -> bytes
    let bw = json_u64_array(stats_obj.get("b")).unwrap_or_default();
    let bw_zero = bw.iter().all(|v| *v == 0);
    if bw_zero {
        let sent = json_f64(stats_obj.get("ns"));
        let recv = json_f64(stats_obj.get("nr"));
        if sent != 0.0 || recv != 0.0 {
            stats_obj.insert(
                "b".into(),
                json!([
                    (sent * 1024.0 * 1024.0) as u64,
                    (recv * 1024.0 * 1024.0) as u64
                ]),
            );
        }
        stats_obj.remove("ns");
        stats_obj.remove("nr");
    }
    // disk IO MB -> bytes
    let dio = json_u64_array(stats_obj.get("dio")).unwrap_or_default();
    let dio_zero = dio.iter().all(|v| *v == 0);
    if dio_zero {
        let read = json_f64(stats_obj.get("dr"));
        let write = json_f64(stats_obj.get("dw"));
        if read != 0.0 || write != 0.0 {
            stats_obj.insert(
                "dio".into(),
                json!([
                    (read * 1024.0 * 1024.0) as u64,
                    (write * 1024.0 * 1024.0) as u64
                ]),
            );
        }
        stats_obj.remove("dr");
        stats_obj.remove("dw");
    }
    // extra filesystems read/write MB -> bytes
    if let Some(Value::Object(extra_fs)) = stats_obj.get_mut("efs") {
        for fs in extra_fs.values_mut() {
            let Some(fs_obj) = fs.as_object_mut() else {
                continue;
            };
            let rb = json_u64(fs_obj.get("rb"));
            let wb = json_u64(fs_obj.get("wb"));
            if rb == 0 && wb == 0 {
                let read = json_f64(fs_obj.get("r"));
                let write = json_f64(fs_obj.get("w"));
                if read != 0.0 || write != 0.0 {
                    fs_obj.insert("rb".into(), json!((read * 1024.0 * 1024.0) as u64));
                    fs_obj.insert("wb".into(), json!((write * 1024.0 * 1024.0) as u64));
                }
            }
            fs_obj.remove("r");
            fs_obj.remove("w");
        }
    }
    // GB -> byte arrays
    let mem = json_u64_array(stats_obj.get("mem")).unwrap_or_default();
    let mem_zero = mem.is_empty() || mem.iter().all(|v| *v == 0);
    if mem_zero {
        let total = json_f64(stats_obj.get("m"));
        let used = json_f64(stats_obj.get("mu"));
        let buff_cache = json_f64(stats_obj.get("mb"));
        let zfs_arc = json_f64(stats_obj.get("mz"));
        if total != 0.0 || used != 0.0 || buff_cache != 0.0 || zfs_arc != 0.0 {
            stats_obj.insert(
                "mem".into(),
                json!([
                    (total * GB) as u64,
                    (used * GB) as u64,
                    (buff_cache * GB) as u64,
                    (zfs_arc * GB) as u64
                ]),
            );
        }
    }
    let swap = json_u64_array(stats_obj.get("swap")).unwrap_or_default();
    let swap_zero = swap.is_empty() || swap.iter().all(|v| *v == 0);
    if swap_zero {
        let total = json_f64(stats_obj.get("s"));
        let used = json_f64(stats_obj.get("su"));
        if total != 0.0 || used != 0.0 {
            stats_obj.insert(
                "swap".into(),
                json!([(total * GB) as u64, (used * GB) as u64]),
            );
        }
    }

    let Some(info_obj) = info.as_object_mut() else {
        return;
    };
    let old_hostname = info_obj
        .get("h")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if details.is_none() && !old_hostname.is_empty() {
        if create_details {
            let mem_bytes = stats_obj
                .get("mem")
                .and_then(Value::as_array)
                .and_then(|items| items.first())
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let get_i = |key: &str| info_obj.get(key).and_then(|v| v.as_i64()).unwrap_or(0);
            let get_s = |key: &str| {
                info_obj
                    .get(key)
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string()
            };
            *details = Some(DetailsData {
                hostname: old_hostname.clone(),
                kernel: get_s("k"),
                cores: get_i("c"),
                threads: get_i("t"),
                cpu: get_s("m"),
                os: get_i("os"),
                os_name: String::new(),
                arch: String::new(),
                podman: info_obj.get("p").and_then(Value::as_bool).unwrap_or(false),
                memory: mem_bytes,
                smart_interval_ns: 0,
                zfs_interval_ns: 0,
                sockets: 0,
            });
        }
        for key in ["h", "k", "c", "m", "p", "os"] {
            info_obj.remove(key);
        }
    }
}

// ---------------------------------------------------------------------------
// System updater and persistence
// ---------------------------------------------------------------------------

struct UpdaterState {
    details_fetched: bool,
    last_saved_monitor_probe: HashMap<String, i64>,
}

async fn system_updater(state: Arc<AppState>, system_id: String, conn: Arc<ConnState>) {
    let mut updater = UpdaterState {
        details_fetched: false,
        last_saved_monitor_probe: HashMap::new(),
    };
    loop {
        if conn.is_closed() {
            break;
        }
        let Some((status, _name)) = load_system_status(&state.db, &system_id).await else {
            conn.close(None);
            break;
        };
        if status != "paused" {
            let result = run_update(&state, &system_id, &conn, &mut updater).await;
            if let Err(err) = result {
                if conn.is_closed() {
                    break;
                }
                eprintln!("agent update failed for system {system_id}: {err}");
                updater.details_fetched = false;
                mark_system_down(&state, &system_id).await;
            }
        } else {
            conn.ping();
        }
        if conn.is_closed() {
            break;
        }
        tokio::select! {
            _ = tokio::time::sleep(UPDATE_INTERVAL) => {}
            _ = conn.closed_notify.notified() => {
                if conn.is_closed() {
                    break;
                }
            }
            _ = conn.wake_notify.notified() => {}
        }
    }
}

async fn load_system_status(db: &sqlx::SqlitePool, system_id: &str) -> Option<(String, String)> {
    let row = sqlx::query("SELECT status, name FROM systems WHERE id = ? LIMIT 1")
        .bind(system_id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()?;
    Some((
        row.try_get("status").unwrap_or_default(),
        row.try_get("name").unwrap_or_default(),
    ))
}

async fn run_update(
    state: &Arc<AppState>,
    system_id: &str,
    conn: &Arc<ConnState>,
    updater: &mut UpdaterState,
) -> Result<(), String> {
    let options = encode_data_request(60_000, !updater.details_fetched)?;
    let payload = request_payload(
        conn,
        ACTION_GET_DATA,
        Some(options),
        WS_DATA_REQUEST_TIMEOUT,
    )
    .await?;
    let value = payload.into_value()?;
    apply_combined_data(state, system_id, &value, updater).await?;
    sync_pending_network_monitors(state, system_id).await;
    Ok(())
}

fn alert_containers_from(containers: &[ContainerEntry]) -> Vec<AlertContainer> {
    containers
        .iter()
        .map(|container| AlertContainer {
            id: container.id.clone(),
            name: container.name.clone(),
            health: container.health,
        })
        .collect()
}

fn build_alert_data(
    info: &Value,
    stats: &Value,
    alert_containers: Vec<AlertContainer>,
) -> AlertCombinedData {
    let stats_model: records_rs::SystemStats =
        serde_json::from_value(stats.clone()).unwrap_or_default();
    let alert_info = AlertSystemInfo {
        cpu: json_f64(info.get("cpu")),
        mem_pct: json_f64(info.get("mp")),
        disk_pct: json_f64(info.get("dp")),
        bandwidth_bytes: json_u64(info.get("bb")),
        gpu_pct: json_f64(info.get("g")),
        dashboard_temp: json_f64(info.get("dt")),
        load_avg: json_f64_3(info.get("la")),
        battery: json_u8_pair(info.get("bat")),
        package_updates: json_u16_vec(info.get("pu")),
        services: json_u16_vec(info.get("sv")),
        inodes_pct: json_f64(info.get("ip")),
    };
    AlertCombinedData {
        info: alert_info,
        stats: stats_model,
        containers: Some(alert_containers),
    }
}

fn swap_used_pct(stats: &Value) -> Option<f64> {
    let swap = json_u64_array(stats.get("swap")).unwrap_or_default();
    let mut total = swap.first().copied().unwrap_or(0) as f64;
    let mut used = swap.get(1).copied().unwrap_or(0) as f64;
    if total == 0.0 {
        total = json_f64(stats.get("s"));
        used = json_f64(stats.get("su"));
    }
    if total <= 0.0 {
        return None;
    }
    Some((used / total * 100.0 * 100.0).round() / 100.0)
}

async fn insert_record_id(
    state: &AppState,
    collection_name: &str,
    fallback_len: usize,
) -> (String, String, String) {
    let now = now_pb_date();
    let id = state
        .find_collection(collection_name)
        .map(|collection| collection.generate_id())
        .unwrap_or_else(|| random_id(fallback_len));
    (id, now.clone(), now)
}

static BACKGROUND_SMART: LazyLock<Mutex<HashMap<String, BackgroundFetchState>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static BACKGROUND_ZFS: LazyLock<Mutex<HashMap<String, BackgroundFetchState>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Debug, Default)]
struct BackgroundFetchState {
    interval_ns: u64,
    last_attempt_ms: i64,
    inflight: bool,
    successful: Option<bool>,
}

fn now_unix_ms() -> i64 {
    Utc::now().timestamp_millis()
}

/// Clear only failed SMART/ZFS cooldown entries so a fresh agent reconnect
/// retries discovery immediately instead of waiting for the failed interval.
pub fn reset_failed_background_fetches(system_id: &str) {
    for table in [&BACKGROUND_SMART, &BACKGROUND_ZFS] {
        if let Ok(mut map) = table.lock()
            && map
                .get(system_id)
                .is_some_and(|entry| entry.successful == Some(false))
        {
            map.remove(system_id);
        }
    }
}

fn background_fetch_due(
    entry: &mut BackgroundFetchState,
    interval_ns: Option<u64>,
    now_ms: i64,
) -> bool {
    const DEFAULT_INTERVAL_NS: u64 = 3_600_000_000_000;
    if let Some(interval_ns) = interval_ns
        && interval_ns > 0
    {
        entry.interval_ns = interval_ns;
    }
    let interval = if entry.interval_ns > 0 {
        entry.interval_ns
    } else {
        DEFAULT_INTERVAL_NS
    };
    let interval_ms = ((interval / 1_000_000) as i64).max(100);
    if entry.inflight {
        return false;
    }
    if entry.last_attempt_ms == 0 || now_ms - entry.last_attempt_ms >= interval_ms {
        entry.last_attempt_ms = now_ms;
        entry.inflight = true;
        true
    } else {
        false
    }
}

fn schedule_background_fetch(
    state: &Arc<AppState>,
    system_id: &str,
    kind: &'static str,
    interval_ns: Option<u64>,
) {
    const DEFAULT_INTERVAL_NS: u64 = 3_600_000_000_000;
    let table = if kind == "smart" {
        &BACKGROUND_SMART
    } else {
        &BACKGROUND_ZFS
    };
    let should_run = {
        let Ok(mut map) = table.lock() else {
            return;
        };
        let entry = map.entry(system_id.to_string()).or_default();
        let now = now_unix_ms();
        background_fetch_due(entry, interval_ns, now)
    };
    if !should_run {
        return;
    }
    let state = state.clone();
    let system_id = system_id.to_string();
    tokio::spawn(async move {
        let result = fetch_and_save_background(&state, &system_id, kind).await;
        let succeeded = result.is_ok();
        if let Err(err) = result {
            eprintln!("background {kind} fetch failed for {system_id}: {err}");
        }
        let map = if kind == "smart" {
            &BACKGROUND_SMART
        } else {
            &BACKGROUND_ZFS
        };
        if let Ok(mut map) = map.lock()
            && let Some(entry) = map.get_mut(&system_id)
        {
            entry.inflight = false;
            entry.successful = Some(succeeded);
        }
    });
}

async fn fetch_and_save_background(
    state: &Arc<AppState>,
    system_id: &str,
    kind: &'static str,
) -> Result<(), String> {
    let ctx = RequestCtx::from_state(state);
    if kind == "smart" {
        let raw = request_with_fallback_ctx(
            &ctx,
            system_id,
            ACTION_GET_SMART_DATA,
            None,
            Duration::from_secs(30),
        )
        .await?;
        let data = smart_data_to_json(&raw)?;
        save_smart_devices(state, system_id, &data).await?;
    } else {
        let request = encode_cbor_value(&CborValue::Map(vec![(
            CborValue::Int(0),
            CborValue::Bool(false),
        )]))?;
        let raw = request_with_fallback_ctx(
            &ctx,
            system_id,
            ACTION_GET_ZFS_DATA,
            Some(request),
            Duration::from_secs(30),
        )
        .await?;
        let data = cbor_to_json(&raw)?;
        save_zfs_pools(state, system_id, &data).await?;
    }
    Ok(())
}

fn schedule_background_fetches(
    state: &Arc<AppState>,
    system_id: &str,
    details: Option<&DetailsData>,
) {
    let smart_interval = details.map(|d| d.smart_interval_ns).filter(|ns| *ns > 0);
    let zfs_interval = details.map(|d| d.zfs_interval_ns).filter(|ns| *ns > 0);
    schedule_background_fetch(state, system_id, "smart", smart_interval);
    schedule_background_fetch(state, system_id, "zfs", zfs_interval);
}

async fn apply_combined_data(
    state: &Arc<AppState>,
    system_id: &str,
    data: &CborValue,
    updater: &mut UpdaterState,
) -> Result<(), String> {
    if data.as_map().is_none() {
        return Err("invalid system data response".into());
    }
    let stats_cv = data.map_get_i(0).cloned().unwrap_or(CborValue::Null);
    let info_cv = data.map_get_i(1).cloned().unwrap_or(CborValue::Null);
    let containers_cv = data.map_get_i(2).cloned().unwrap_or(CborValue::Null);
    let systemd_cv = data.map_get_i(3).cloned().unwrap_or(CborValue::Null);
    let details_cv = data.map_get_i(4).cloned().unwrap_or(CborValue::Null);
    let systemd_updated = data.bool_i(5);
    let monitors_cv = data.map_get_i(6).cloned().unwrap_or(CborValue::Null);
    let proxmox_cv = data.map_get_i(7).cloned().unwrap_or(CborValue::Null);

    // Current system row (and previous info for reboot detection).
    let row = sqlx::query(
        "SELECT COALESCE(CAST(info AS TEXT), '{}') AS info, status, name FROM systems WHERE id = ? LIMIT 1",
    )
    .bind(system_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|err| err.to_string())?
    .ok_or_else(|| format!("system record {system_id} not found"))?;
    let prev_status: String = row.try_get("status").unwrap_or_default();
    let prev_name: String = row.try_get("name").unwrap_or_default();
    if prev_status == "paused" {
        return Ok(());
    }
    let prev_info_raw: String = row.try_get("info").unwrap_or_else(|_| "{}".into());
    let prev_info: Value = serde_json::from_str(&prev_info_raw).unwrap_or_else(|_| json!({}));

    let mut stats_json = stats_cbor_to_json(&stats_cv);
    let mut info_json = info_cbor_to_json(&info_cv);
    let mut details = parse_details(&details_cv);
    migrate_deprecated_fields(
        &mut stats_json,
        &mut info_json,
        &mut details,
        !updater.details_fetched,
    );
    let gpu_present = stats_json
        .get("g")
        .and_then(Value::as_object)
        .is_some_and(|map| !map.is_empty());

    let containers: Vec<ContainerEntry> = containers_cv
        .as_array()
        .map(|items| items.iter().filter_map(parse_container).collect())
        .unwrap_or_default();
    let containers_present = containers_cv.as_array().is_some();

    // Insert system_stats row.
    let stats_id = state
        .find_collection("system_stats")
        .map(|collection| collection.generate_id())
        .unwrap_or_else(|| random_id(15));
    let now = now_pb_date();
    sqlx::query(
        "INSERT INTO system_stats (id, system, stats, type, created, updated) VALUES (?, ?, ?, '1m', ?, ?)",
    )
    .bind(&stats_id)
    .bind(system_id)
    .bind(stats_json.to_string())
    .bind(&now)
    .bind(&now)
    .execute(&state.db)
    .await
    .map_err(|err| err.to_string())?;

    // Containers and container_stats rows.
    if !containers.is_empty() && !containers[0].id.is_empty() {
        let updated = Utc::now().timestamp_millis();
        for container in &containers {
            let net_bytes = if container.bandwidth[0] + container.bandwidth[1] != 0 {
                container.bandwidth[0] + container.bandwidth[1]
            } else {
                ((container.network_sent + container.network_recv) * 1024.0 * 1024.0) as u64
            };
            let disk_io_supported = container.disk_io.is_some();
            let disk_io = container.disk_io.unwrap_or([0, 0]);
            let disk_read = disk_io[0];
            let disk_write = disk_io[1];
            sqlx::query(
                "INSERT INTO containers (id, system, name, image, ports, stack, status, health, cpu, memory, net, diskIo, diskRead, diskWrite, updatable, updated) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT(id) DO UPDATE SET name = excluded.name, image = excluded.image, ports = excluded.ports, stack = excluded.stack, status = excluded.status, health = excluded.health, cpu = excluded.cpu, memory = excluded.memory, net = excluded.net, diskIo = excluded.diskIo, diskRead = excluded.diskRead, diskWrite = excluded.diskWrite, updatable = excluded.updatable, updated = excluded.updated \
                 WHERE containers.system = excluded.system",
            )
            .bind(&container.id)
            .bind(system_id)
            .bind(&container.name)
            .bind(&container.image)
            .bind(&container.ports)
            .bind(&container.stack)
            .bind(&container.status)
            .bind(container.health as i64)
            .bind(container.cpu)
            .bind(container.mem)
            .bind(net_bytes as i64)
            .bind(disk_io_supported)
            .bind(disk_read as i64)
            .bind(disk_write as i64)
            .bind(container.update_available)
            .bind(updated)
            .execute(&state.db)
            .await
            .map_err(|err| err.to_string())?;
        }
    }
    let running_containers: Vec<&ContainerEntry> = containers
        .iter()
        .filter(|container| !is_stopped_container(&container.status))
        .collect();
    if !running_containers.is_empty() {
        let stats_array: Vec<Value> = running_containers
            .iter()
            .map(|container| container_stats_json(container))
            .collect();
        let stats_id = state
            .find_collection("container_stats")
            .map(|collection| collection.generate_id())
            .unwrap_or_else(|| random_id(15));
        let now = now_pb_date();
        sqlx::query(
            "INSERT INTO container_stats (id, system, stats, type, created, updated) VALUES (?, ?, ?, '1m', ?, ?)",
        )
        .bind(&stats_id)
        .bind(system_id)
        .bind(Value::Array(stats_array).to_string())
        .bind(&now)
        .bind(&now)
        .execute(&state.db)
        .await
        .map_err(|err| err.to_string())?;
    }

    // Systemd services snapshot.
    if systemd_updated || systemd_cv.as_array().is_some_and(|items| !items.is_empty()) {
        let services = parse_systemd_services(&systemd_cv)?;
        if services.is_empty() {
            sqlx::query("DELETE FROM systemd_services WHERE system = ?")
                .bind(system_id)
                .execute(&state.db)
                .await
                .map_err(|err| err.to_string())?;
        } else {
            let updated = Utc::now().timestamp_millis();
            for service in &services {
                let id = stable_hash_id(&[system_id, &service.name]);
                sqlx::query(
                    "INSERT INTO systemd_services (id, system, name, state, sub, cpu, cpuPeak, memory, memPeak, updated) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                     ON CONFLICT(id) DO UPDATE SET name = excluded.name, state = excluded.state, sub = excluded.sub, cpu = excluded.cpu, cpuPeak = excluded.cpuPeak, memory = excluded.memory, memPeak = excluded.memPeak, updated = excluded.updated \
                     WHERE systemd_services.system = excluded.system",
                )
                .bind(&id)
                .bind(system_id)
                .bind(&service.name)
                .bind(service.state)
                .bind(service.sub)
                .bind(service.cpu)
                .bind(service.cpu_peak)
                .bind(service.memory as i64)
                .bind(service.memory_peak as i64)
                .bind(updated)
                .execute(&state.db)
                .await
                .map_err(|err| err.to_string())?;
            }
            sqlx::query("DELETE FROM systemd_services WHERE system = ? AND updated < ?")
                .bind(system_id)
                .bind(updated)
                .execute(&state.db)
                .await
                .map_err(|err| err.to_string())?;
        }
    }

    // System details.
    let mut synced_name: Option<String> = None;
    let details_included = details.is_some();
    if let Some(details) = &details {
        let now = now_pb_date();
        let memory = details.memory.min(i64::MAX as u64) as i64;
        sqlx::query(
            "INSERT INTO system_details (id, system, hostname, kernel, cores, threads, cpu, os, os_name, arch, memory, podman, sockets, updated) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(id) DO UPDATE SET hostname = excluded.hostname, kernel = excluded.kernel, cores = excluded.cores, threads = excluded.threads, cpu = excluded.cpu, os = excluded.os, os_name = excluded.os_name, arch = excluded.arch, memory = excluded.memory, podman = excluded.podman, sockets = excluded.sockets, updated = excluded.updated",
        )
        .bind(system_id)
        .bind(system_id)
        .bind(&details.hostname)
        .bind(&details.kernel)
        .bind(details.cores)
        .bind(details.threads)
        .bind(&details.cpu)
        .bind(details.os)
        .bind(&details.os_name)
        .bind(&details.arch)
        .bind(memory)
        .bind(details.podman)
        .bind(details.sockets)
        .bind(&now)
        .execute(&state.db)
        .await
        .map_err(|err| err.to_string())?;
        if get_env("SYNC_SYSTEM_NAMES").as_deref() == Some("true") && !details.hostname.is_empty() {
            synced_name = Some(details.hostname.clone());
        }
    }

    // Network monitors and stats.
    let monitors_present = monitors_cv.as_map().is_some();
    let monitor_results = if monitors_present {
        parse_monitor_results(&monitors_cv)
    } else {
        HashMap::new()
    };
    if monitors_present && !monitor_results.is_empty() {
        let now = now_pb_date();
        let now_millis = Utc::now().timestamp_millis();
        let mut owned = Vec::new();
        for (monitor_id, result) in &monitor_results {
            let cert_json = result.cert.as_ref().map(|cert| {
                if cert.issuer.is_empty() {
                    json!({"expires": cert.expires}).to_string()
                } else {
                    json!({"expires": cert.expires, "issuer": cert.issuer}).to_string()
                }
            });
            let update = sqlx::query(
                "UPDATE network_monitors SET res = ?, resAvg1h = ?, resMin1h = ?, resMax1h = ?, loss1h = ?, updated = ?, certInfo = COALESCE(?, certInfo) WHERE id = ? AND system = ?",
            )
            .bind(result.avg_response as f64)
            .bind(result.avg_response_1h as f64)
            .bind(result.min_response_1h as f64)
            .bind(result.max_response_1h as f64)
            .bind(result.packet_loss_1h)
            .bind(&now)
            .bind(cert_json)
            .bind(monitor_id)
            .bind(system_id)
            .execute(&state.db)
            .await
            .map_err(|err| err.to_string())?;
            if update.rows_affected() > 0 {
                owned.push(monitor_id.clone());
            }
        }
        for monitor_id in owned {
            let Some(result) = monitor_results.get(&monitor_id) else {
                continue;
            };
            let previous = updater
                .last_saved_monitor_probe
                .get(&monitor_id)
                .copied()
                .unwrap_or(0);
            if result.last_probe_at == previous {
                continue;
            }
            let id = random_id(10);
            let insert = sqlx::query(
                "INSERT INTO network_monitor_stats (id, system, monitor, type, created, res_min, res_max, total_count, success_count, res_sum) \
                 VALUES (?, ?, ?, '1m', ?, ?, ?, ?, ?, ?)",
            )
            .bind(&id)
            .bind(system_id)
            .bind(&monitor_id)
            .bind(now_millis)
            .bind(result.min_response as f64)
            .bind(result.max_response as f64)
            .bind(result.total_count)
            .bind(result.success_count)
            .bind(result.response_sum)
            .execute(&state.db)
            .await;
            match insert {
                Ok(_) => {
                    updater
                        .last_saved_monitor_probe
                        .insert(monitor_id, result.last_probe_at);
                }
                Err(err) => {
                    eprintln!("failed to insert network monitor stats: {err}");
                }
            }
        }
    }
    if monitors_present {
        updater
            .last_saved_monitor_probe
            .retain(|id, _| monitor_results.contains_key(id));
    }
    let alert_monitor_results: HashMap<String, MonitorAlertResult> = monitor_results
        .iter()
        .map(|(id, result)| {
            (
                id.clone(),
                MonitorAlertResult {
                    packet_loss_1h: result.packet_loss_1h,
                    last_probe_at: result.last_probe_at,
                    sample_count: result.sample_count,
                },
            )
        })
        .collect();

    // Proxmox guest snapshot (only when Info.Proxmox was reported).
    if info_cv.map_get_i(28).is_some() {
        let guests = parse_proxmox_guests(&proxmox_cv);
        sqlx::query("DELETE FROM pve_guests WHERE system = ?")
            .bind(system_id)
            .execute(&state.db)
            .await
            .map_err(|err| err.to_string())?;
        let updated = Utc::now().timestamp_millis();
        for guest in &guests {
            let id = stable_hash_id(&[system_id, "pve", &guest.vmid.to_string()]);
            sqlx::query(
                "INSERT INTO pve_guests (id, system, vmid, name, type, status, cpu, maxcpu, mem, maxmem, disk, maxdisk, netSent, netRecv, diskRead, diskWrite, uptime, tags, hastate, updated) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT(id) DO NOTHING",
            )
            .bind(&id)
            .bind(system_id)
            .bind(guest.vmid as i64)
            .bind(&guest.name)
            .bind(&guest.guest_type)
            .bind(&guest.status)
            .bind(guest.cpu)
            .bind(guest.max_cpu)
            .bind(guest.mem as i64)
            .bind(guest.max_mem as i64)
            .bind(guest.disk as i64)
            .bind(guest.max_disk as i64)
            .bind(guest.net_io[0] as i64)
            .bind(guest.net_io[1] as i64)
            .bind(guest.disk_io[0] as i64)
            .bind(guest.disk_io[1] as i64)
            .bind(guest.uptime as i64)
            .bind(&guest.tags)
            .bind(&guest.ha_state)
            .bind(updated)
            .execute(&state.db)
            .await
            .map_err(|err| err.to_string())?;
        }
        let running_stats: Vec<Value> = guests
            .iter()
            .filter(|guest| guest.status == "running")
            .map(proxmox_stats_json)
            .collect();
        if !running_stats.is_empty() {
            let stats_id = state
                .find_collection("pve_stats")
                .map(|collection| collection.generate_id())
                .unwrap_or_else(|| random_id(15));
            let now = now_pb_date();
            sqlx::query(
                "INSERT INTO pve_stats (id, system, stats, type, created, updated) VALUES (?, ?, ?, '1m', ?, ?)",
            )
            .bind(&stats_id)
            .bind(system_id)
            .bind(Value::Array(running_stats).to_string())
            .bind(&now)
            .bind(&now)
            .execute(&state.db)
            .await
            .map_err(|err| err.to_string())?;
        }
    }

    // Derived Info fields written with the system record.
    let bandwidth = json_u64_array(stats_json.get("b")).unwrap_or_default();
    let bw_sent = bandwidth.first().copied().unwrap_or(0);
    let bw_recv = bandwidth.get(1).copied().unwrap_or(0);
    let now_secs = Utc::now().timestamp();
    let now = now_pb_date();
    if let Some(info_obj) = info_json.as_object_mut() {
        if let Some(counts) = container_counts(&containers) {
            info_obj.insert("cn".into(), json!([counts[0], counts[1]]));
        } else {
            info_obj.remove("cn");
        }
        info_obj.insert("ls".into(), json!(now_secs));
        info_obj.insert("bs".into(), json!(bw_sent));
        info_obj.insert("br".into(), json!(bw_recv));
        match swap_used_pct(&stats_json) {
            Some(pct) => {
                info_obj.insert("sp".into(), json_num(pct));
            }
            None => {
                info_obj.remove("sp");
            }
        }
        if gpu_present {
            let existing_gpu = info_obj.get("g").and_then(Value::as_f64).unwrap_or(0.0);
            info_obj.insert("g".into(), json_num(existing_gpu));
        } else {
            info_obj.remove("g");
        }
    }
    // Reboot detection uses previous uptime/last seen before overwriting.
    let prev_uptime = json_u64(prev_info.get("u"));
    let current_uptime = json_u64(info_json.get("u"));
    let prev_last_seen = prev_info.get("ls").and_then(Value::as_i64).unwrap_or(0);
    let rebooted = prev_uptime != 0
        && current_uptime != 0
        && current_uptime < prev_uptime
        && now_secs - prev_last_seen <= 3600;

    if let Some(name) = &synced_name {
        sqlx::query(
            "UPDATE systems SET info = ?, status = 'up', name = ?, updated = ? WHERE id = ?",
        )
        .bind(info_json.to_string())
        .bind(name)
        .bind(&now)
        .bind(system_id)
        .execute(&state.db)
        .await
        .map_err(|err| err.to_string())?;
    } else {
        sqlx::query("UPDATE systems SET info = ?, status = 'up', updated = ? WHERE id = ?")
            .bind(info_json.to_string())
            .bind(&now)
            .bind(system_id)
            .execute(&state.db)
            .await
            .map_err(|err| err.to_string())?;
    }
    if details_included {
        updater.details_fetched = true;
    }

    let new_name = synced_name.clone().unwrap_or(prev_name);
    if prev_status != "up"
        && let Err(err) = state
            .alerts
            .handle_status_alerts(&state.db, "up", system_id, &new_name)
            .await
    {
        eprintln!("failed to handle status alerts: {err}");
    }

    // Alert evaluators run after the system is saved as up.
    let alert_containers = alert_containers_from(&containers);
    let alert_data = build_alert_data(&info_json, &stats_json, alert_containers.clone());
    if let Err(err) =
        alert_rules::handle_system_alerts(&state.db, system_id, Some(&alert_data)).await
    {
        eprintln!("failed to handle system alerts: {err}");
    }
    let containers_for_alerts = containers_present.then_some(alert_containers.as_slice());
    if let Err(err) = alert_rules::handle_container_alerts(
        &state.db,
        system_id,
        containers_for_alerts,
        None::<fn(&str) -> Result<String, String>>,
    )
    .await
    {
        eprintln!("failed to handle container alerts: {err}");
    }
    if monitors_present
        && let Err(err) =
            alert_rules::handle_network_monitor_alerts(&state.db, system_id, &alert_monitor_results)
                .await
    {
        eprintln!("failed to handle network monitor alerts: {err}");
    }
    if rebooted && let Err(err) = alert_rules::handle_reboot_alert(&state.db, system_id).await {
        eprintln!("failed to handle reboot alert: {err}");
    }
    schedule_background_fetches(state, system_id, details.as_ref());
    Ok(())
}

pub async fn mark_system_down(state: &AppState, system_id: &str) {
    let row = sqlx::query("SELECT status, name FROM systems WHERE id = ? LIMIT 1")
        .bind(system_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
    let Some(row) = row else {
        return;
    };
    let status: String = row.try_get("status").unwrap_or_default();
    let name: String = row.try_get("name").unwrap_or_default();
    if status == "down" || status == "paused" {
        return;
    }
    if let Err(err) = sqlx::query("UPDATE systems SET status = 'down', updated = ? WHERE id = ?")
        .bind(now_pb_date())
        .bind(system_id)
        .execute(&state.db)
        .await
    {
        eprintln!("failed to mark system {system_id} down: {err}");
        return;
    }
    if let Err(err) =
        alert_rules::cancel_pending_container_alerts_for_system(&state.db, system_id).await
    {
        eprintln!("failed to cancel pending container alerts: {err}");
    }
    if status == "up"
        && let Err(err) = state
            .alerts
            .handle_status_alerts(&state.db, "down", system_id, &name)
            .await
    {
        eprintln!("failed to handle status alerts: {err}");
    }
}

/// Convert a CBOR CombinedData payload (GetData response) into the JSON shape
/// used by the realtime `rt_metrics` topic.
pub fn combined_data_to_json(bytes: &[u8]) -> Result<Value, String> {
    let value = decode_cbor_value(bytes)?;
    if value.as_map().is_none() {
        return Err("invalid combined data payload".into());
    }
    let mut obj = Map::new();
    if let Some(stats) = value.map_get_i(0) {
        obj.insert("stats".into(), stats_cbor_to_json(stats));
    }
    if let Some(info) = value.map_get_i(1) {
        obj.insert("info".into(), info_cbor_to_json(info));
    }
    if let Some(containers) = value.map_get_i(2)
        && let Some(items) = containers.as_array()
    {
        let list: Vec<Value> = items
            .iter()
            .filter_map(parse_container)
            .map(|c| container_stats_json(&c))
            .collect();
        obj.insert("container".into(), Value::Array(list));
    }
    if let Some(details) = value.map_get_i(4)
        && let Some(d) = parse_details(details)
    {
        obj.insert(
            "Details".into(),
            json!({
                "Hostname": d.hostname,
                "Kernel": d.kernel,
                "Cores": d.cores,
                "Threads": d.threads,
                "CpuModel": d.cpu,
                "Os": d.os,
                "OsName": d.os_name,
                "Arch": d.arch,
                "Podman": d.podman,
                "MemoryTotal": d.memory,
                "Sockets": d.sockets,
            }),
        );
    }
    if value.map_get_i(5).and_then(CborValue::as_bool) == Some(true) {
        obj.insert("systemdUpdated".into(), Value::Bool(true));
    }
    if !obj.contains_key("Monitors") {
        obj.insert("Monitors".into(), Value::Null);
    }
    Ok(Value::Object(obj))
}

/// Convert a raw CBOR response payload to JSON for HTTP handlers.
/// Convert the CBOR `Proxmox.GuestDetails` payload (integer keys) into the
/// JSON struct shape expected by the hub API.
pub fn proxmox_guest_details_to_json(bytes: &[u8]) -> Result<Value, String> {
    let value = decode_cbor_value(bytes)?;
    let mut out = Map::new();
    if let Some(guest_type) = value.map_get_i(0) {
        out.insert("type".into(), cv_to_json(guest_type));
    }
    if let Some(status) = value.map_get_i(1)
        && !matches!(status, CborValue::Null)
    {
        out.insert("status".into(), cv_to_json(status));
    }
    if let Some(config) = value.map_get_i(2)
        && !matches!(config, CborValue::Null)
    {
        out.insert("config".into(), cv_to_json(config));
    }
    if let Some(err) = value.map_get_i(3).and_then(CborValue::as_str)
        && !err.is_empty()
    {
        out.insert("configError".into(), Value::String(err.to_string()));
    }
    Ok(Value::Object(out))
}

/// Convert the integer-keyed CBOR `PackageUpdates` payload from the agent into
/// the JSON shape produced by Go's `system.PackageUpdates` struct tags.
pub fn package_updates_to_json(bytes: &[u8]) -> Result<Value, String> {
    let value = decode_cbor_value(bytes)?;
    let mut out = Map::new();
    if let Some(manager) = value.map_get_i(0).and_then(CborValue::as_str)
        && !manager.is_empty()
    {
        out.insert("manager".into(), Value::String(manager.to_string()));
    }
    let checked_at = value.i64_i(1);
    if checked_at != 0 {
        out.insert("checkedAt".into(), json!(checked_at));
    }
    if value.bool_i(2) {
        out.insert("securityKnown".into(), Value::Bool(true));
    }
    let mut packages = Vec::new();
    if let Some(CborValue::Array(items)) = value.map_get_i(3) {
        for item in items {
            let mut pkg = Map::new();
            let name = item.str_i(0);
            pkg.insert("name".into(), Value::String(name));
            let current = item.str_i(1);
            if !current.is_empty() {
                pkg.insert("current".into(), Value::String(current));
            }
            pkg.insert("available".into(), Value::String(item.str_i(2)));
            if item.bool_i(3) {
                pkg.insert("security".into(), Value::Bool(true));
            }
            if item.bool_i(4) {
                pkg.insert("phased".into(), Value::Bool(true));
            }
            packages.push(Value::Object(pkg));
        }
    }
    out.insert("packages".into(), Value::Array(packages));
    Ok(Value::Object(out))
}

/// Convert the integer-keyed CBOR SmartData map returned by the agent into
/// JSON keyed by device serial/identifier with Go `SmartData` JSON tags.
pub fn smart_data_to_json(bytes: &[u8]) -> Result<Value, String> {
    let value = decode_cbor_value(bytes)?;
    let mut out = Map::new();
    if let Some(entries) = value.as_map() {
        for (key, item) in entries {
            let Some(device_key) = key.as_str() else {
                continue;
            };
            let mut device = Map::new();
            let model = item.str_i(1);
            if !model.is_empty() {
                device.insert("mn".into(), Value::String(model));
            }
            let serial = item.str_i(2);
            if !serial.is_empty() {
                device.insert("sn".into(), Value::String(serial));
            }
            let firmware = item.str_i(3);
            if !firmware.is_empty() {
                device.insert("fv".into(), Value::String(firmware));
            }
            let capacity = item.u64_i(4);
            if capacity != 0 {
                device.insert("c".into(), json!(capacity));
            }
            let status = item.str_i(5);
            if !status.is_empty() {
                device.insert("s".into(), Value::String(status));
            }
            let disk_name = item.str_i(6);
            if !disk_name.is_empty() {
                device.insert("dn".into(), Value::String(disk_name));
            }
            let disk_type = item.str_i(7);
            if !disk_type.is_empty() {
                device.insert("dt".into(), Value::String(disk_type));
            }
            let temp = item.u64_i(8);
            if temp != 0 {
                device.insert("t".into(), json!(temp));
            }
            if let Some(CborValue::Array(attrs)) = item.map_get_i(9) {
                let mut attributes = Vec::new();
                for attr in attrs {
                    let mut a = Map::new();
                    let id = attr.u64_i(0);
                    if id != 0 {
                        a.insert("id".into(), json!(id));
                    }
                    a.insert("n".into(), Value::String(attr.str_i(1)));
                    for (key_i, name) in [(2, "v"), (3, "w"), (4, "t")] {
                        let v = attr.u64_i(key_i);
                        if v != 0 {
                            a.insert(name.into(), json!(v));
                        }
                    }
                    a.insert("rv".into(), json!(attr.u64_i(5)));
                    let raw_str = attr.str_i(6);
                    if !raw_str.is_empty() {
                        a.insert("rs".into(), Value::String(raw_str));
                    }
                    let when_failed = attr.str_i(7);
                    if !when_failed.is_empty() {
                        a.insert("wf".into(), Value::String(when_failed));
                    }
                    attributes.push(Value::Object(a));
                }
                if !attributes.is_empty() {
                    device.insert("a".into(), Value::Array(attributes));
                }
            }
            out.insert(device_key.to_string(), Value::Object(device));
        }
    }
    Ok(Value::Object(out))
}

fn attr_power_metrics(device: &Value) -> (u64, u64) {
    let mut hours = 0u64;
    let mut cycles = 0u64;
    if let Some(attrs) = device.get("a").and_then(Value::as_array) {
        for attr in attrs {
            let name = attr
                .get("n")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let raw = attr.get("rv").and_then(Value::as_u64).unwrap_or(0);
            if hours == 0 && (name.contains("poweronhours") || name.contains("power_on_hours")) {
                hours = raw;
            }
            if cycles == 0
                && ((name.contains("power") && name.contains("cycle"))
                    || name.contains("startstopcycles"))
            {
                cycles = raw;
            }
            if hours > 0 && cycles > 0 {
                break;
            }
        }
    }
    (hours, cycles)
}

/// Persist SMART devices from `smart_data_to_json` into `smart_devices`.
pub async fn save_smart_devices(
    state: &AppState,
    system_id: &str,
    data: &Value,
) -> Result<(), String> {
    let Some(devices) = data.as_object() else {
        return Ok(());
    };
    let now = now_pb_date();
    for (key, device) in devices {
        let id = stable_hash_id(&[system_id, key]);
        let disk_name = device.get("dn").and_then(Value::as_str).unwrap_or("");
        let name = if disk_name.is_empty() {
            key.as_str()
        } else {
            disk_name
        };
        let (hours, cycles) = attr_power_metrics(device);
        let attributes = device
            .get("a")
            .map(|v| v.to_string())
            .unwrap_or_else(|| "[]".into());
        sqlx::query(
            "INSERT INTO smart_devices (id, system, name, model, state, capacity, temp, firmware, serial, type, hours, cycles, attributes, updated) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, model=excluded.model, state=excluded.state, capacity=excluded.capacity, temp=excluded.temp, firmware=excluded.firmware, serial=excluded.serial, type=excluded.type, hours=excluded.hours, cycles=excluded.cycles, attributes=excluded.attributes, updated=excluded.updated \
             WHERE smart_devices.system = excluded.system",
        )
        .bind(&id)
        .bind(system_id)
        .bind(name)
        .bind(device.get("mn").and_then(Value::as_str).unwrap_or(""))
        .bind(device.get("s").and_then(Value::as_str).unwrap_or(""))
        .bind(device.get("c").and_then(Value::as_u64).unwrap_or(0) as i64)
        .bind(device.get("t").and_then(Value::as_u64).unwrap_or(0) as i64)
        .bind(device.get("fv").and_then(Value::as_str).unwrap_or(""))
        .bind(device.get("sn").and_then(Value::as_str).unwrap_or(""))
        .bind(device.get("dt").and_then(Value::as_str).unwrap_or(""))
        .bind(hours as i64)
        .bind(cycles as i64)
        .bind(attributes)
        .bind(&now)
        .execute(&state.db)
        .await
        .map_err(|err| err.to_string())?;
    }
    Ok(())
}

/// Persist ZFS pool detail from the agent JSON payload into `zfs_pools`.
pub async fn save_zfs_pools(state: &AppState, system_id: &str, data: &Value) -> Result<(), String> {
    let complete = data
        .get("complete")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let zfs_complete = complete
        || data
            .get("completeBackends")
            .and_then(Value::as_array)
            .map(|items| items.iter().any(|i| i.as_str() == Some("zfs")))
            .unwrap_or(false);
    let Some(pools) = data.get("pools").and_then(Value::as_array) else {
        return Ok(());
    };
    let now = now_pb_date();
    let mut alive = Vec::new();
    for pool in pools {
        let Some(name) = pool.get("name").and_then(Value::as_str) else {
            continue;
        };
        alive.push(name.to_string());
        let id = stable_hash_id(&[system_id, name]);
        let json_field = |key: &str| {
            pool.get(key)
                .filter(|v| !v.is_null())
                .map(|v| v.to_string())
        };
        sqlx::query(
            "INSERT INTO zfs_pools (id, system, name, display_name, health, status, size, alloc, free, raw, scrub, vdevs, datasets, details_updated, updated) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(id) DO UPDATE SET display_name=excluded.display_name, health=excluded.health, status=excluded.status, size=excluded.size, alloc=excluded.alloc, free=excluded.free, raw=excluded.raw, scrub=excluded.scrub, vdevs=excluded.vdevs, datasets=excluded.datasets, details_updated=excluded.details_updated, updated=excluded.updated \
             WHERE zfs_pools.system = excluded.system",
        )
        .bind(&id)
        .bind(system_id)
        .bind(name)
        .bind(pool.get("displayName").and_then(Value::as_str).unwrap_or(name))
        .bind(pool.get("health").and_then(Value::as_str).unwrap_or(""))
        .bind(pool.get("status").and_then(Value::as_str).unwrap_or(""))
        .bind(pool.get("size").and_then(Value::as_u64).unwrap_or(0) as i64)
        .bind(pool.get("alloc").and_then(Value::as_u64).unwrap_or(0) as i64)
        .bind(pool.get("free").and_then(Value::as_u64).unwrap_or(0) as i64)
        .bind(pool.get("raw").and_then(Value::as_bool).unwrap_or(false))
        .bind(json_field("scrub"))
        .bind(json_field("vdevs"))
        .bind(json_field("datasets"))
        .bind(&now)
        .bind(&now)
        .execute(&state.db)
        .await
        .map_err(|err| err.to_string())?;
    }
    if zfs_complete {
        let existing: Vec<(String, String)> =
            sqlx::query_as("SELECT id, name FROM zfs_pools WHERE system = ?")
                .bind(system_id)
                .fetch_all(&state.db)
                .await
                .map_err(|err| err.to_string())?;
        for (id, name) in existing {
            if !alive.iter().any(|alive_name| alive_name == &name) {
                sqlx::query("DELETE FROM zfs_pools WHERE id = ?")
                    .bind(&id)
                    .execute(&state.db)
                    .await
                    .map_err(|err| err.to_string())?;
            }
        }
    }
    Ok(())
}

pub fn cbor_to_json(bytes: &[u8]) -> Result<Value, String> {
    fn convert(value: &CborValue) -> Value {
        match value {
            CborValue::Null => Value::Null,
            CborValue::Bool(b) => Value::Bool(*b),
            CborValue::Int(n) => {
                if *n >= i64::MIN as i128 && *n <= i64::MAX as i128 {
                    json!(*n as i64)
                } else {
                    json!(n.to_string())
                }
            }
            CborValue::Float(f) => json_num(*f),
            CborValue::Bytes(bytes) => {
                use base64::Engine as _;
                Value::String(base64::engine::general_purpose::STANDARD.encode(bytes))
            }
            CborValue::Text(text) => Value::String(text.clone()),
            CborValue::Array(items) => Value::Array(items.iter().map(convert).collect()),
            CborValue::Map(entries) => {
                let mut map = Map::new();
                for (key, val) in entries {
                    let key_str = match key {
                        CborValue::Text(s) => s.clone(),
                        CborValue::Int(n) => n.to_string(),
                        other => {
                            if let Some(s) = other.as_str() {
                                s.to_string()
                            } else {
                                continue;
                            }
                        }
                    };
                    map.insert(key_str, convert(val));
                }
                Value::Object(map)
            }
        }
    }
    let value = decode_cbor_value(bytes)?;
    Ok(convert(&value))
}

/// Encode a JSON value as CBOR data for a hub request. Object keys that parse
/// as integers are emitted as integer map keys (normal form for agent requests).
pub fn json_to_cbor(value: &Value) -> Result<Vec<u8>, String> {
    fn from_json(value: &Value) -> CborValue {
        match value {
            Value::Null => CborValue::Null,
            Value::Bool(b) => CborValue::Bool(*b),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    CborValue::Int(i as i128)
                } else if let Some(u) = n.as_u64() {
                    CborValue::Int(u as i128)
                } else {
                    CborValue::Float(n.as_f64().unwrap_or(0.0))
                }
            }
            Value::String(s) => CborValue::Text(s.clone()),
            Value::Array(items) => CborValue::Array(items.iter().map(from_json).collect()),
            Value::Object(map) => {
                let entries = map
                    .iter()
                    .map(|(k, v)| {
                        let key = k
                            .parse::<i128>()
                            .map(CborValue::Int)
                            .unwrap_or_else(|_| CborValue::Text(k.clone()));
                        (key, from_json(v))
                    })
                    .collect();
                CborValue::Map(entries)
            }
        }
    }
    encode_cbor_value(&from_json(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fingerprint_record(id: &str, system: &str, fingerprint: &str) -> FingerprintRecord {
        FingerprintRecord {
            id: id.into(),
            system: system.into(),
            fingerprint: fingerprint.into(),
            token: "tok".into(),
        }
    }

    #[test]
    fn cbor_round_trip_and_stats_mapping() {
        let value = CborValue::Map(vec![
            (CborValue::Int(0), CborValue::Float(12.5)),
            (CborValue::Int(37), CborValue::Null),
            (CborValue::Int(39), CborValue::Null),
            (CborValue::Int(41), CborValue::Null),
        ]);
        let bytes = encode_cbor_value(&value).unwrap();
        assert_eq!(decode_cbor_value(&bytes).unwrap(), value);

        let stats = CborValue::Map(vec![
            (CborValue::Int(0), CborValue::Float(42.0)),
            (CborValue::Int(2), CborValue::Float(3.5)),
            (CborValue::Int(4), CborValue::Float(55.5)),
            (CborValue::Int(34), CborValue::Bytes(vec![10, 20, 255])),
            (
                CborValue::Int(20),
                CborValue::Map(vec![(
                    CborValue::Text("cpu".into()),
                    CborValue::Float(65.0),
                )]),
            ),
        ]);
        let json = stats_cbor_to_json(&stats);
        assert_eq!(json["cpu"], 42.0);
        assert_eq!(json["m"], 3.5);
        assert_eq!(json["mp"], 55.5);
        assert_eq!(json["cpus"], json!([10, 20, 255]));
        assert_eq!(json["t"]["cpu"], 65.0);
    }

    #[test]
    fn request_encoding_has_expected_keys() {
        let fp_data = encode_fingerprint_request(&[1, 2, 3], true).unwrap();
        let fp = decode_cbor_value(&fp_data).unwrap();
        assert_eq!(fp.map_get_i(0).unwrap().as_bytes(), Some(&[1, 2, 3][..]));
        assert_eq!(fp.map_get_i(1).unwrap().as_bool(), Some(true));

        let req = encode_hub_request(ACTION_GET_DATA, Some(&fp_data), 7).unwrap();
        let parsed = decode_cbor_value(&req).unwrap();
        assert_eq!(parsed.map_get_i(0).unwrap().as_i64(), Some(0));
        assert_eq!(parsed.map_get_i(2).unwrap().as_i64(), Some(7));
        assert_eq!(parsed.map_get_i(1).unwrap(), &fp);
    }

    #[test]
    fn agent_response_tracks_timeout_and_errors() {
        let reply = AgentReply {
            raw: Vec::new(),
            value: CborValue::Map(vec![
                (CborValue::Int(0), CborValue::Int(4)),
                (CborValue::Int(3), CborValue::Text("boom".into())),
            ]),
        };
        let err = response_payload(&SemVer::new(0, 20, 0), ACTION_GET_DATA, reply).unwrap_err();
        assert_eq!(err, "boom");

        let legacy = AgentReply {
            raw: vec![1, 2, 3],
            value: CborValue::Null,
        };
        match response_payload(&SemVer::new(0, 12, 9), ACTION_GET_DATA, legacy).unwrap() {
            ResponsePayload::Raw(bytes) => assert_eq!(bytes, vec![1, 2, 3]),
            _ => panic!("expected legacy raw payload"),
        }
    }

    #[test]
    fn semver_parsing_and_ordering() {
        assert!(SemVer::parse("0.5.0.0.0").is_none());
        assert!(SemVer::parse("1.2").is_none());
        assert!(SemVer::parse("01.2.3").is_none());
        assert!(SemVer::parse("1.2.3").is_some());
        assert!(SemVer::parse("v1.2.3").is_none());
        assert!(SemVer::parse("1.2.3-beta.1+build.5").is_some());
        let pre = SemVer::parse("0.12.9").unwrap();
        let min = min_version_agent_response();
        assert!(pre.lt(&min));
        assert!(SemVer::parse("0.13.0").unwrap().gte(&min));
        assert!(SemVer::parse("0.13.0-alpha.1").unwrap().lt(&min));
        assert!(
            SemVer::parse("0.13.0")
                .unwrap()
                .gte(&SemVer::parse("0.13.0-rc.1").unwrap())
        );
        assert!(
            SemVer::parse("1.0.0-alpha.2")
                .unwrap()
                .lt(&SemVer::parse("1.0.0-alpha.10").unwrap())
        );
    }

    #[test]
    fn fingerprint_matching_mirrors_go_flows() {
        let records = vec![fingerprint_record("fp1", "sys1", "")];
        assert_eq!(
            match_fingerprint_record(&records, "abc", false),
            FingerprintMatch::SetFingerprint(0)
        );

        let records = vec![fingerprint_record("fp1", "sys1", "abc")];
        assert_eq!(
            match_fingerprint_record(&records, "abc", false),
            FingerprintMatch::Existing(0)
        );
        assert_eq!(
            match_fingerprint_record(&records, "other", false),
            FingerprintMatch::NoMatch
        );

        let records = vec![fingerprint_record("fp1", "sys1", "abc")];
        assert_eq!(
            match_fingerprint_record(&records, "other", true),
            FingerprintMatch::CreateNew
        );

        let records = vec![
            fingerprint_record("fp1", "sys1", "abc"),
            fingerprint_record("fp2", "sys2", "def"),
        ];
        assert_eq!(
            match_fingerprint_record(&records, "def", false),
            FingerprintMatch::Existing(1)
        );
        assert_eq!(
            match_fingerprint_record(&records, "xyz", false),
            FingerprintMatch::NoMatch
        );
        assert_eq!(
            match_fingerprint_record(&[], "xyz", true),
            FingerprintMatch::CreateNew
        );
        assert_eq!(
            match_fingerprint_record(&[], "xyz", false),
            FingerprintMatch::NoMatch
        );
    }

    #[test]
    fn details_and_monitor_parsing() {
        let details = CborValue::Map(vec![
            (CborValue::Int(0), CborValue::Text("host".into())),
            (CborValue::Int(2), CborValue::Int(8)),
            (CborValue::Int(8), CborValue::Bool(true)),
            (CborValue::Int(9), CborValue::Int(16_000_000_000)),
        ]);
        let parsed = parse_details(&details).unwrap();
        assert_eq!(parsed.hostname, "host");
        assert_eq!(parsed.cores, 8);
        assert!(parsed.podman);
        assert_eq!(parsed.memory, 16_000_000_000);

        let monitors = CborValue::Map(vec![(
            CborValue::Text("m1".into()),
            CborValue::Map(vec![
                (CborValue::Int(0), CborValue::Int(1234)),
                (CborValue::Int(7), CborValue::Float(2.5)),
                (CborValue::Int(8), CborValue::Int(99)),
                (
                    CborValue::Int(13),
                    CborValue::Map(vec![
                        (CborValue::Int(0), CborValue::Int(1700000000000)),
                        (CborValue::Int(1), CborValue::Text("CA".into())),
                    ]),
                ),
            ]),
        )]);
        let parsed = parse_monitor_results(&monitors);
        let result = parsed.get("m1").unwrap();
        assert_eq!(result.avg_response, 1234);
        assert_eq!(result.packet_loss_1h, 2.5);
        assert_eq!(result.last_probe_at, 99);
        assert_eq!(result.cert.as_ref().unwrap().issuer, "CA");

        let details = CborValue::Map(vec![
            (CborValue::Int(0), CborValue::Text("host".into())),
            (CborValue::Int(10), CborValue::Int(3_600_000_000_000)),
            (CborValue::Int(11), CborValue::Int(600_000_000_000)),
        ]);
        let parsed = parse_details(&details).unwrap();
        assert_eq!(parsed.smart_interval_ns, 3_600_000_000_000);
        assert_eq!(parsed.zfs_interval_ns, 600_000_000_000);
    }

    #[test]
    fn background_fetch_schedule_respects_interval_and_inflight() {
        let mut entry = BackgroundFetchState::default();
        assert!(background_fetch_due(&mut entry, Some(1_000_000_000), 1000));
        assert!(entry.inflight);
        // While in flight, rescheduling is skipped even after the interval.
        assert!(!background_fetch_due(&mut entry, None, 5000));
        entry.inflight = false;
        assert!(!background_fetch_due(&mut entry, None, 1500));
        assert!(background_fetch_due(&mut entry, None, 2100));
        // A new agent interval updates the schedule.
        entry.inflight = false;
        assert!(!background_fetch_due(
            &mut entry,
            Some(10_000_000_000),
            8000
        ));
        assert!(background_fetch_due(&mut entry, Some(5_000_000_000), 8000));
    }

    fn test_ssh_private_key() -> ssh_key::PrivateKey {
        use ssh_key::{Algorithm, LineEnding, PrivateKey, getrandom::SysRng, rand_core::UnwrapErr};
        let mut rng = UnwrapErr(SysRng);
        let _ = LineEnding::LF;
        PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap()
    }

    struct MockSshHandler;

    impl russh::server::Handler for MockSshHandler {
        type Error = russh::Error;

        async fn auth_publickey(
            &mut self,
            _user: &str,
            _key: russh::server::VerifiedPublicKey<'_>,
        ) -> Result<russh::server::Auth, Self::Error> {
            Ok(russh::server::Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            _channel: russh::Channel<russh::server::Msg>,
            reply: russh::server::ChannelOpenHandle,
            _session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn shell_request(
            &mut self,
            channel: russh::ChannelId,
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            let _ = session.channel_success(channel);
            Ok(())
        }

        async fn data(
            &mut self,
            channel: russh::ChannelId,
            data: &[u8],
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            if decode_cbor_value(data).is_ok() {
                let response = encode_cbor_value(&CborValue::Map(vec![(
                    CborValue::Int(1),
                    CborValue::Map(vec![]),
                )]))
                .unwrap();
                let _ = session.data(channel, response);
                let _ = session.eof(channel);
                let _ = session.exit_status_request(channel, 0);
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn ssh_pool_reuses_tcp_and_unix_connections() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let temp = std::env::temp_dir().join(format!("beszel-ssh-pool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let key_path = temp.join("id_ed25519");
        let key = test_ssh_private_key();
        std::fs::write(
            &key_path,
            key.to_openssh(ssh_key::LineEnding::LF).unwrap().as_bytes(),
        )
        .unwrap();
        let server_config = || {
            Arc::new(russh::server::Config {
                keys: vec![test_ssh_private_key()],
                inactivity_timeout: Some(Duration::from_secs(5)),
                auth_rejection_time: Duration::from_millis(50),
                ..Default::default()
            })
        };

        let tcp_hits = Arc::new(AtomicUsize::new(0));
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_listener.local_addr().unwrap().port();
        let tcp_hits_bg = tcp_hits.clone();
        let tcp_config = server_config();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = tcp_listener.accept().await else {
                    break;
                };
                tcp_hits_bg.fetch_add(1, Ordering::SeqCst);
                let config = tcp_config.clone();
                tokio::spawn(async move {
                    let _ = russh::server::run_stream(config, stream, MockSshHandler).await;
                });
            }
        });
        let conn1 = ssh_get_connection(&key_path, "pool-tcp", "127.0.0.1", tcp_port)
            .await
            .unwrap();
        let conn2 = ssh_get_connection(&key_path, "pool-tcp", "127.0.0.1", tcp_port)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&conn1, &conn2));
        let request = encode_ssh_request(ACTION_GET_DATA, None).unwrap();
        let response = ssh_exchange(&conn1, request.clone()).await.unwrap();
        assert!(decode_cbor_value(&response).unwrap().map_get_i(1).is_some());
        let response2 = ssh_exchange(&conn2, request).await.unwrap();
        assert!(
            decode_cbor_value(&response2)
                .unwrap()
                .map_get_i(1)
                .is_some()
        );
        assert_eq!(tcp_hits.load(Ordering::SeqCst), 1);
        ssh_drop_connection("pool-tcp", conn1);

        #[cfg(unix)]
        {
            let unix_hits = Arc::new(AtomicUsize::new(0));
            let socket_path = temp.join("agent.sock");
            let unix_listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
            let unix_hits_bg = unix_hits.clone();
            let unix_config = server_config();
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = unix_listener.accept().await else {
                        break;
                    };
                    unix_hits_bg.fetch_add(1, Ordering::SeqCst);
                    let config = unix_config.clone();
                    tokio::spawn(async move {
                        let _ = russh::server::run_stream(config, stream, MockSshHandler).await;
                    });
                }
            });
            let conn1 =
                ssh_get_connection(&key_path, "pool-unix", socket_path.to_str().unwrap(), 0)
                    .await
                    .unwrap();
            let conn2 =
                ssh_get_connection(&key_path, "pool-unix", socket_path.to_str().unwrap(), 0)
                    .await
                    .unwrap();
            assert!(Arc::ptr_eq(&conn1, &conn2));
            let request = encode_ssh_request(ACTION_GET_DATA, None).unwrap();
            let response = ssh_exchange(&conn1, request).await.unwrap();
            assert!(decode_cbor_value(&response).unwrap().map_get_i(1).is_some());
            assert_eq!(unix_hits.load(Ordering::SeqCst), 1);
            ssh_drop_connection("pool-unix", conn1);
        }
        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn converts_agent_integer_key_payloads_to_go_json_shapes() {
        let updates = CborValue::Map(vec![
            (CborValue::Int(0), CborValue::Text("apt".into())),
            (CborValue::Int(1), CborValue::Int(1700000000)),
            (CborValue::Int(2), CborValue::Bool(true)),
            (
                CborValue::Int(3),
                CborValue::Array(vec![CborValue::Map(vec![
                    (CborValue::Int(0), CborValue::Text("bash".into())),
                    (CborValue::Int(1), CborValue::Text("5.1".into())),
                    (CborValue::Int(2), CborValue::Text("5.2".into())),
                    (CborValue::Int(3), CborValue::Bool(true)),
                    (CborValue::Int(4), CborValue::Bool(true)),
                ])]),
            ),
        ]);
        let bytes = encode_cbor_value(&updates).unwrap();
        let json = package_updates_to_json(&bytes).unwrap();
        assert_eq!(json["manager"], "apt");
        assert_eq!(json["checkedAt"], 1700000000);
        assert_eq!(json["securityKnown"], true);
        assert_eq!(json["packages"][0]["name"], "bash");
        assert_eq!(json["packages"][0]["security"], true);
        assert_eq!(json["packages"][0]["phased"], true);

        let smart = CborValue::Map(vec![(
            CborValue::Text("S1".into()),
            CborValue::Map(vec![
                (CborValue::Int(1), CborValue::Text("Disk".into())),
                (CborValue::Int(2), CborValue::Text("S1".into())),
                (CborValue::Int(5), CborValue::Text("PASSED".into())),
                (CborValue::Int(8), CborValue::Int(35)),
                (
                    CborValue::Int(9),
                    CborValue::Array(vec![CborValue::Map(vec![
                        (CborValue::Int(1), CborValue::Text("Power_On_Hours".into())),
                        (CborValue::Int(5), CborValue::Int(1234)),
                    ])]),
                ),
            ]),
        )]);
        let bytes = encode_cbor_value(&smart).unwrap();
        let json = smart_data_to_json(&bytes).unwrap();
        assert_eq!(json["S1"]["mn"], "Disk");
        assert_eq!(json["S1"]["s"], "PASSED");
        assert_eq!(json["S1"]["a"][0]["n"], "Power_On_Hours");
        assert_eq!(json["S1"]["a"][0]["rv"], 1234);

        let proxmox = CborValue::Map(vec![
            (CborValue::Int(0), CborValue::Text("qemu".into())),
            (
                CborValue::Int(1),
                CborValue::Map(vec![(
                    CborValue::Text("status".into()),
                    CborValue::Text("running".into()),
                )]),
            ),
            (CborValue::Int(3), CborValue::Text("forbidden".into())),
        ]);
        let bytes = encode_cbor_value(&proxmox).unwrap();
        let json = proxmox_guest_details_to_json(&bytes).unwrap();
        assert_eq!(json["type"], "qemu");
        assert_eq!(json["status"]["status"], "running");
        assert_eq!(json["configError"], "forbidden");
    }

    #[test]
    fn ssh_request_and_response_encoding() {
        let req_bytes = encode_ssh_request(
            ACTION_GET_DATA,
            Some(
                &encode_cbor_value(&CborValue::Map(vec![(
                    CborValue::Int(0),
                    CborValue::Int(1000),
                )]))
                .unwrap(),
            ),
        )
        .unwrap();
        let req = decode_cbor_value(&req_bytes).unwrap();
        assert_eq!(req.map_get_i(0).and_then(CborValue::as_i128), Some(0));
        assert_eq!(
            req.map_get_i(1)
                .and_then(|v| v.map_get_i(0))
                .and_then(CborValue::as_i128),
            Some(1000)
        );
        let combined = CborValue::Map(vec![(
            CborValue::Int(1),
            CborValue::Map(vec![(CborValue::Int(0), CborValue::Text("x".into()))]),
        )]);
        let payload = ssh_response_payload(ACTION_GET_DATA, &combined).unwrap();
        let decoded = decode_cbor_value(&payload).unwrap();
        assert!(decoded.map_get_i(0).is_some());
        let error = CborValue::Map(vec![(CborValue::Int(3), CborValue::Text("boom".into()))]);
        assert_eq!(
            ssh_response_payload(ACTION_GET_DATA, &error).unwrap_err(),
            "boom"
        );
        let generic = CborValue::Map(vec![(
            CborValue::Int(7),
            CborValue::Map(vec![(CborValue::Int(0), CborValue::Int(1))]),
        )]);
        assert!(ssh_response_payload(ACTION_GET_SMART_DATA, &generic).is_ok());
    }

    #[test]
    fn get_real_ip_prefers_proxy_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", " 1.2.3.4, 5.6.7.8".parse().unwrap());
        assert_eq!(get_real_ip(&headers, "9.9.9.9"), "1.2.3.4");
        headers.insert("x-real-ip", "2.2.2.2".parse().unwrap());
        assert_eq!(get_real_ip(&headers, "9.9.9.9"), "2.2.2.2");
        headers.insert("cf-connecting-ip", "3.3.3.3".parse().unwrap());
        assert_eq!(get_real_ip(&headers, "9.9.9.9"), "3.3.3.3");
        assert_eq!(get_real_ip(&HeaderMap::new(), "9.9.9.9"), "9.9.9.9");
    }
    #[test]
    fn legacy_json_combined_conversion_maps_fields() {
        let json = serde_json::json!({
            "stats": {"cpu": 12.5, "m": 3.25, "la": [1.0, 2.0, 3.0]},
            "info": {"u": 99, "v": "0.11.5", "cpu": 4.5},
            "container": [{"n": "web", "c": 1.5, "m": 32.0}],
            "monitors": {"m1": {"0": 100}}
        });
        let bytes = serde_json::to_vec(&json).unwrap();
        let cbor = legacy_json_to_cbor_combined(&bytes).unwrap();
        let value = decode_cbor_value(&cbor).unwrap();
        assert_eq!(value.map_get_i(0).unwrap().f64_i(0), 12.5);
        assert_eq!(value.map_get_i(0).unwrap().f64_i(2), 3.25);
        assert_eq!(value.map_get_i(1).unwrap().u64_i(5), 99);
        assert_eq!(value.map_get_i(1).unwrap().str_i(10), "0.11.5");
        let containers = value.map_get_i(2).unwrap().as_array().unwrap();
        assert_eq!(containers[0].str_i(0), "web");
        assert_eq!(containers[0].f64_i(1), 1.5);
        assert!(value.map_get_i(6).is_some());
    }

    #[test]
    fn parses_agent_version_from_ssh_banner() {
        assert_eq!(
            parse_agent_banner_version(b"SSH-2.0-beszel_0.12.4\r\n"),
            SemVer::parse("0.12.4")
        );
        assert!(parse_agent_banner_version(b"SSH-2.0-OpenSSH_9.6").is_none());
        assert!(parse_agent_banner_version(b"").is_none());
    }

    #[test]
    fn failed_background_fetch_resets_on_reconnect() {
        let id = "bg-reset-test";
        if let Ok(mut map) = BACKGROUND_SMART.lock() {
            map.insert(
                id.into(),
                BackgroundFetchState {
                    interval_ns: 1,
                    last_attempt_ms: 123,
                    inflight: false,
                    successful: Some(false),
                },
            );
        }
        if let Ok(mut map) = BACKGROUND_ZFS.lock() {
            map.insert(
                id.into(),
                BackgroundFetchState {
                    interval_ns: 1,
                    last_attempt_ms: 123,
                    inflight: false,
                    successful: Some(true),
                },
            );
        }
        reset_failed_background_fetches(id);
        assert!(!BACKGROUND_SMART.lock().unwrap().contains_key(id));
        assert!(BACKGROUND_ZFS.lock().unwrap().contains_key(id));
        BACKGROUND_ZFS.lock().unwrap().remove(id);
    }

    #[test]
    fn ssh_poll_schedule_reset_and_remove() {
        reset_ssh_schedule("ssh-sched-test", true);
        {
            let map = SSH_POLL_STATE.lock().unwrap();
            let entry = map.get("ssh-sched-test").unwrap();
            assert!(entry.next_due.unwrap() <= Instant::now());
        }
        reset_ssh_schedule("ssh-sched-test", false);
        {
            let map = SSH_POLL_STATE.lock().unwrap();
            let entry = map.get("ssh-sched-test").unwrap();
            assert!(entry.next_due.unwrap() > Instant::now() + Duration::from_secs(9));
        }
        remove_ssh_system("ssh-sched-test");
        assert!(
            !SSH_POLL_STATE
                .lock()
                .unwrap()
                .contains_key("ssh-sched-test")
        );
    }

    struct LegacySshHandler {
        payload: Arc<Vec<u8>>,
    }

    impl russh::server::Handler for LegacySshHandler {
        type Error = russh::Error;

        async fn auth_publickey(
            &mut self,
            _user: &str,
            _key: russh::server::VerifiedPublicKey<'_>,
        ) -> Result<russh::server::Auth, Self::Error> {
            Ok(russh::server::Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            _channel: russh::Channel<russh::server::Msg>,
            reply: russh::server::ChannelOpenHandle,
            _session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn shell_request(
            &mut self,
            channel: russh::ChannelId,
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            let _ = session.channel_success(channel);
            let _ = session.data(channel, self.payload.as_ref().clone());
            let _ = session.eof(channel);
            let _ = session.exit_status_request(channel, 0);
            Ok(())
        }
    }

    async fn spawn_legacy_ssh_agent(
        version: &str,
        payload: Vec<u8>,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let config = Arc::new(russh::server::Config {
            keys: vec![test_ssh_private_key()],
            server_id: russh::SshId::Standard(format!("SSH-2.0-beszel_{version}").into()),
            inactivity_timeout: Some(Duration::from_secs(5)),
            auth_rejection_time: Duration::from_millis(50),
            ..Default::default()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let payload = Arc::new(payload);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let config = config.clone();
                let payload = payload.clone();
                tokio::spawn(async move {
                    let _ = russh::server::run_stream(config, stream, LegacySshHandler { payload })
                        .await;
                });
            }
        });
        (port, handle)
    }

    #[tokio::test]
    async fn ssh_request_handles_legacy_agents_one_shot_cbor_and_json() {
        use sqlx::sqlite::SqlitePoolOptions;
        let temp = std::env::temp_dir().join(format!("beszel-ssh-legacy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let key_path = temp.join("id_ed25519");
        let key = test_ssh_private_key();
        std::fs::write(
            &key_path,
            key.to_openssh(ssh_key::LineEnding::LF).unwrap().as_bytes(),
        )
        .unwrap();
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query("CREATE TABLE systems (id TEXT PRIMARY KEY, host TEXT, port TEXT)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("CREATE TABLE fingerprints (id TEXT PRIMARY KEY, system TEXT, token TEXT, fingerprint TEXT, updated TEXT)")
            .execute(&pool)
            .await
            .unwrap();
        let ctx = RequestCtx {
            db: pool,
            data_dir: temp.clone(),
        };

        let cbor_payload = encode_cbor_value(&CborValue::Map(vec![
            (
                CborValue::Int(0),
                CborValue::Map(vec![(CborValue::Int(0), CborValue::Float(12.5))]),
            ),
            (
                CborValue::Int(1),
                CborValue::Map(vec![(CborValue::Int(10), CborValue::Text("0.12.4".into()))]),
            ),
        ]))
        .unwrap();
        let (port, _server) = spawn_legacy_ssh_agent("0.12.4", cbor_payload).await;
        sqlx::query("INSERT INTO systems VALUES ('legacy-cbor', '127.0.0.1', ?)")
            .bind(port.to_string())
            .execute(&ctx.db)
            .await
            .unwrap();
        let bytes = ssh_request_raw(
            &ctx,
            "legacy-cbor",
            ACTION_GET_DATA,
            Some(vec![0xa0]),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let value = decode_cbor_value(&bytes).unwrap();
        assert_eq!(value.map_get_i(0).unwrap().f64_i(0), 12.5);
        assert_eq!(value.map_get_i(1).unwrap().str_i(10), "0.12.4");
        close_system_ssh("legacy-cbor");
        remove_ssh_system("legacy-cbor");

        let json_payload = serde_json::to_vec(&serde_json::json!({
            "stats": {"cpu": 42.0},
            "info": {"v": "0.11.5", "u": 77}
        }))
        .unwrap();
        let (port, _server) = spawn_legacy_ssh_agent("0.11.5", json_payload).await;
        sqlx::query("INSERT INTO systems VALUES ('legacy-json', '127.0.0.1', ?)")
            .bind(port.to_string())
            .execute(&ctx.db)
            .await
            .unwrap();
        let bytes = ssh_request_raw(
            &ctx,
            "legacy-json",
            ACTION_GET_DATA,
            Some(vec![0xa0]),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let value = decode_cbor_value(&bytes).unwrap();
        assert_eq!(value.map_get_i(0).unwrap().f64_i(0), 42.0);
        assert_eq!(value.map_get_i(1).unwrap().str_i(10), "0.11.5");
        close_system_ssh("legacy-json");
        remove_ssh_system("legacy-json");
        let _ = std::fs::remove_dir_all(&temp);
    }
}
