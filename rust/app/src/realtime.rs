//! PocketBase-compatible realtime SSE subset (ADR-002).
//!
//! Supports `GET /api/realtime` (SSE connect + `PB_CONNECT`) and
//! `POST /api/realtime` (subscription updates), plus collection record
//! broadcasts for create/update/delete. Custom `rt_metrics` topics are
//! validated and accepted; their live agent-fed payload stream depends on the
//! agent transport port.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Mutex;
use std::time::Instant;

use axum::body::{Body, Bytes};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::auth::AuthUser;
use crate::http::percent_decode;
use crate::util::random_string;

#[derive(Debug, Clone, Default)]
pub struct Subscription {
    pub raw: String,
    pub collection: String,
    pub record: Option<String>,
    pub fields: Option<Vec<String>>,
    pub query: HashMap<String, String>,
}

pub fn parse_subscription(raw: &str) -> Subscription {
    let (base, query_str) = match raw.split_once('?') {
        Some((b, q)) => (b, q),
        None => (raw, ""),
    };
    let params = parse_query(query_str);
    let mut option_query: HashMap<String, String> = HashMap::new();
    if let Some(options) = params.get("options")
        && let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(options)
        && let Some(Value::Object(q)) = obj.get("query")
    {
        for (k, v) in q {
            let value = match v {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                _ => continue,
            };
            option_query.insert(k.clone(), value);
        }
    }
    let (collection, rest) = match base.split_once('/') {
        Some((c, r)) => (c, r),
        None => (base, "*"),
    };
    let record = match rest {
        "" | "*" => None,
        id => Some(id.to_string()),
    };
    let fields = option_query.get("fields").and_then(|raw_fields| {
        let list: Vec<String> = raw_fields
            .split(',')
            .map(|f| f.trim().to_string())
            .filter(|f| !f.is_empty())
            .collect();
        (!list.is_empty()).then_some(list)
    });
    Subscription {
        raw: raw.to_string(),
        collection: collection.to_string(),
        record,
        fields,
        query: option_query,
    }
}

fn parse_query(query: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.insert(percent_decode(k), percent_decode(v));
    }
    out
}

struct ClientEntry {
    tx: mpsc::UnboundedSender<Result<Bytes, Infallible>>,
    auth: Option<AuthUser>,
    subscriptions: Vec<Subscription>,
    created_at: Instant,
    last_activity: Instant,
}

#[derive(Default)]
pub struct RealtimeHub {
    clients: Mutex<HashMap<String, ClientEntry>>,
}

pub struct ConnectedClient {
    pub id: String,
    pub receiver: mpsc::UnboundedReceiver<Result<Bytes, Infallible>>,
}

impl RealtimeHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn connect(&self, auth: Option<AuthUser>) -> ConnectedClient {
        let id = random_string(
            40,
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        );
        let (tx, rx) = mpsc::unbounded_channel();
        let connect = format!("id:{id}\nevent:PB_CONNECT\ndata:{{\"clientId\":\"{id}\"}}\n\n");
        let _ = tx.send(Ok(Bytes::from(connect)));
        if let Ok(mut clients) = self.clients.lock() {
            clients.insert(
                id.clone(),
                ClientEntry {
                    tx,
                    auth,
                    subscriptions: Vec::new(),
                    created_at: Instant::now(),
                    last_activity: Instant::now(),
                },
            );
        }
        ConnectedClient { id, receiver: rx }
    }

    /// Reports whether any connected client subscribes to the collection
    /// (optionally filtered by a subscription filter query).
    #[allow(dead_code)]
    pub fn is_active_for_collection(
        &self,
        collection_name: &str,
        mut validate_filter: impl FnMut(&str) -> bool,
    ) -> bool {
        let Ok(clients) = self.clients.lock() else {
            return false;
        };
        for client in clients.values() {
            for sub in &client.subscriptions {
                if sub.collection == collection_name {
                    let filter = sub.query.get("filter").map(String::as_str).unwrap_or("");
                    if validate_filter(filter) {
                        return true;
                    }
                }
            }
        }
        false
    }

    pub fn has_raw_subscription(&self, raw: &str) -> bool {
        let Ok(clients) = self.clients.lock() else {
            return false;
        };
        clients
            .values()
            .any(|client| client.subscriptions.iter().any(|sub| sub.raw == raw))
    }

    /// Broadcasts an arbitrary subscription topic (e.g. `rt_metrics?...`) to
    /// clients subscribed to it and allowed by the callback.
    pub fn broadcast_topic(
        &self,
        raw: &str,
        payload: &Value,
        allowed: impl Fn(&Option<AuthUser>) -> bool,
    ) {
        let Ok(data) = serde_json::to_vec(payload) else {
            return;
        };
        let Ok(mut clients) = self.clients.lock() else {
            return;
        };
        for (client_id, client) in clients.iter_mut() {
            if !client.subscriptions.iter().any(|sub| sub.raw == raw) {
                continue;
            }
            if !allowed(&client.auth) {
                continue;
            }
            let mut frame = Vec::with_capacity(data.len() + raw.len() + client_id.len() + 32);
            frame.extend_from_slice(b"id:");
            frame.extend_from_slice(client_id.as_bytes());
            frame.extend_from_slice(b"\nevent:");
            frame.extend_from_slice(raw.as_bytes());
            frame.extend_from_slice(b"\ndata:");
            frame.extend_from_slice(&data);
            frame.extend_from_slice(b"\n\n");
            if client.tx.send(Ok(Bytes::from(frame))).is_ok() {
                client.last_activity = Instant::now();
            }
        }
    }

    /// Removes and returns true when the client exceeded the idle or max
    /// connection lifetime (mirrors PocketBase's 5 min idle / 30 min max).
    pub fn expire_if_stale(&self, id: &str, idle_secs: u64, max_secs: u64) -> bool {
        let Ok(mut clients) = self.clients.lock() else {
            return false;
        };
        let Some(client) = clients.get(id) else {
            return false;
        };
        let now = Instant::now();
        let stale = now.duration_since(client.last_activity).as_secs() >= idle_secs
            || now.duration_since(client.created_at).as_secs() >= max_secs;
        if stale {
            clients.remove(id);
        }
        stale
    }

    /// Updates subscriptions for an existing client. Returns Err(()) for
    /// unknown client or forbidden auth change (caller maps to PB errors).
    pub fn set_subscriptions(
        &self,
        client_id: &str,
        auth: Option<AuthUser>,
        raw_subscriptions: Vec<String>,
    ) -> Result<(), RealtimeError> {
        let mut clients = self.clients.lock().map_err(|_| RealtimeError::NotFound)?;
        let Some(client) = clients.get_mut(client_id) else {
            return Err(RealtimeError::NotFound);
        };
        if let Some(previous) = &client.auth {
            let same = match &auth {
                Some(current) => {
                    previous.id() == current.id() && previous.collection.id == current.collection.id
                }
                None => false,
            };
            if !same {
                return Err(RealtimeError::Forbidden);
            }
        }
        client.auth = auth;
        client.subscriptions = raw_subscriptions
            .iter()
            .map(|s| parse_subscription(s))
            .collect();
        Ok(())
    }

    /// Sends an `@oauth2` topic message to a specific realtime client.
    pub fn send_oauth2(&self, client_id: &str, payload: &Value) -> bool {
        let Ok(mut clients) = self.clients.lock() else {
            return false;
        };
        let Some(client) = clients.get_mut(client_id) else {
            return false;
        };
        let has_topic = client
            .subscriptions
            .iter()
            .any(|s| s.raw == "@oauth2" || s.collection == "@oauth2");
        if !has_topic {
            return false;
        }
        let Ok(data) = serde_json::to_vec(payload) else {
            return false;
        };
        let mut frame = Vec::with_capacity(data.len() + 32);
        frame.extend_from_slice(b"event:@oauth2\ndata:");
        frame.extend_from_slice(&data);
        frame.extend_from_slice(b"\n\n");
        if client.tx.send(Ok(Bytes::from(frame))).is_ok() {
            client.last_activity = Instant::now();
            true
        } else {
            false
        }
    }

    /// Broadcasts a record event to matching subscribers.
    /// `access(auth, wildcard)` checks collection list/view rules.
    #[allow(clippy::too_many_arguments)]
    pub fn broadcast_record(
        &self,
        action: &str,
        collection: &crate::db::Collection,
        collection_name: &str,
        collection_id: &str,
        record_id: &str,
        record: &Value,
        access: impl Fn(&Option<AuthUser>, bool) -> bool,
    ) {
        let Ok(mut clients) = self.clients.lock() else {
            return;
        };
        for (client_id, client) in clients.iter_mut() {
            for sub in &client.subscriptions {
                let collection_matches =
                    sub.collection == collection_name || sub.collection == collection_id;
                if !collection_matches {
                    continue;
                }
                let wildcard = sub.record.is_none();
                if let Some(target_id) = &sub.record
                    && target_id != record_id
                {
                    continue;
                }
                if !access(&client.auth, wildcard) {
                    continue;
                }
                if let Some(filter) = sub.query.get("filter").filter(|f| !f.is_empty()) {
                    let Ok(expr) = crate::filters::compile_filter(filter, collection) else {
                        continue;
                    };
                    let rec = crate::db::Record {
                        collection: std::sync::Arc::new(collection.clone()),
                        id: record_id.to_string(),
                        fields: record.as_object().cloned().unwrap_or_default(),
                    };
                    if !crate::filters::eval_filter(&expr, &rec) {
                        continue;
                    }
                }
                let mut record_value = record.clone();
                if let Some(fields) = &sub.fields
                    && let Some(obj) = record_value.as_object_mut()
                {
                    obj.retain(|k, _| fields.iter().any(|f| f == k));
                }
                let payload = json!({
                    "action": action,
                    "record": record_value,
                });
                let Ok(data) = serde_json::to_vec(&payload) else {
                    continue;
                };
                let mut frame =
                    Vec::with_capacity(data.len() + sub.raw.len() + client_id.len() + 32);
                frame.extend_from_slice(b"id:");
                frame.extend_from_slice(client_id.as_bytes());
                frame.extend_from_slice(b"\nevent:");
                frame.extend_from_slice(sub.raw.as_bytes());
                frame.extend_from_slice(b"\ndata:");
                frame.extend_from_slice(&data);
                frame.extend_from_slice(b"\n\n");
                if client.tx.send(Ok(Bytes::from(frame))).is_ok() {
                    client.last_activity = Instant::now();
                }
            }
        }
    }
}

#[derive(Debug)]
pub enum RealtimeError {
    NotFound,
    Forbidden,
}

pub fn sse_response(client: ConnectedClient) -> Response<Body> {
    let stream = tokio_stream::wrappers::UnboundedReceiverStream::new(client.receiver);
    let mut resp = Response::new(Body::from_stream(stream));
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Collection, Record};
    use serde_json::Map;
    use std::sync::Arc;

    fn fake_auth(id: &str) -> AuthUser {
        let collection = Arc::new(Collection {
            id: "users_collection".into(),
            name: "users".into(),
            kind: "auth".into(),
            fields: Vec::new(),
            list_rule: None,
            view_rule: None,
            create_rule: None,
            update_rule: None,
            delete_rule: None,
            auth_rule: None,
            options: Value::Null,
        });
        let record = Record {
            collection: Arc::clone(&collection),
            id: id.to_string(),
            fields: Map::new(),
        };
        AuthUser { collection, record }
    }

    fn drain(rx: &mut mpsc::UnboundedReceiver<Result<Bytes, Infallible>>) -> Vec<String> {
        let mut out = Vec::new();
        while let Ok(item) = rx.try_recv() {
            out.push(String::from_utf8_lossy(&item.unwrap()).to_string());
        }
        out
    }

    fn test_collection() -> Collection {
        Collection {
            id: "2hz5ncl8tizk5nx".into(),
            name: "systems".into(),
            kind: "base".into(),
            fields: vec![
                crate::db::FieldDef {
                    name: "id".into(),
                    ty: "text".into(),
                    primary_key: true,
                    ..Default::default()
                },
                crate::db::FieldDef {
                    name: "name".into(),
                    ty: "text".into(),
                    ..Default::default()
                },
            ],
            list_rule: Some("".into()),
            view_rule: Some("".into()),
            create_rule: None,
            update_rule: None,
            delete_rule: None,
            auth_rule: None,
            options: Value::Null,
        }
    }

    #[test]
    fn parses_topics_and_options() {
        let sub = parse_subscription(
            "systems/*?options=%7B%22query%22%3A%7B%22fields%22%3A%22id%2Cname%22%7D%7D",
        );
        assert_eq!(sub.collection, "systems");
        assert_eq!(sub.record, None);
        assert_eq!(sub.fields, Some(vec!["id".into(), "name".into()]));
        let legacy = parse_subscription("alerts");
        assert_eq!(legacy.collection, "alerts");
        assert_eq!(legacy.record, None);
        let one = parse_subscription("alerts/abc123");
        assert_eq!(one.record, Some("abc123".into()));
    }

    #[test]
    fn connect_and_broadcast_protocol() {
        let hub = RealtimeHub::new();
        let mut client = hub.connect(None);
        let connect_frames = drain(&mut client.receiver);
        assert_eq!(connect_frames.len(), 1);
        assert!(connect_frames[0].contains("event:PB_CONNECT"));
        assert!(connect_frames[0].contains(&format!("\"clientId\":\"{}\"", client.id)));

        hub.set_subscriptions(
            &client.id,
            None,
            vec![
                "systems/*?options=%7B%22query%22%3A%7B%22fields%22%3A%22id%2Cname%22%7D%7D".into(),
                "other/abc".into(),
            ],
        )
        .unwrap();
        let record = json!({"id":"sys1","name":"web","host":"127.0.0.1","users":["u1"]});
        let col = test_collection();
        hub.broadcast_record(
            "update",
            &col,
            "systems",
            "2hz5ncl8tizk5nx",
            "sys1",
            &record,
            |_, _| true,
        );
        let frames = drain(&mut client.receiver);
        assert_eq!(frames.len(), 1);
        assert!(frames[0].starts_with(&format!("id:{}\nevent:systems/*?options=", client.id)));
        assert!(frames[0].contains(
            "data:{\"action\":\"update\",\"record\":{\"id\":\"sys1\",\"name\":\"web\"}}"
        ));
    }

    #[test]
    fn respects_access_and_record_topics() {
        let hub = RealtimeHub::new();
        let mut client = hub.connect(Some(fake_auth("u1")));
        let _ = drain(&mut client.receiver);
        hub.set_subscriptions(
            &client.id,
            Some(fake_auth("u1")),
            vec!["systems/sys1".into()],
        )
        .unwrap();
        let record = json!({"id":"sys1","name":"web"});
        let col = test_collection();
        hub.broadcast_record("delete", &col, "systems", "id", "sys1", &record, |_, _| {
            false
        });
        assert!(drain(&mut client.receiver).is_empty());
        hub.broadcast_record("delete", &col, "systems", "id", "sys1", &record, |_, _| {
            true
        });
        assert_eq!(drain(&mut client.receiver).len(), 1);
        hub.broadcast_record("delete", &col, "systems", "id", "sys2", &record, |_, _| {
            true
        });
        assert!(drain(&mut client.receiver).is_empty());
    }

    #[test]
    fn rejects_unknown_client_and_auth_downgrade() {
        let hub = RealtimeHub::new();
        assert!(matches!(
            hub.set_subscriptions("nope", None, vec![]),
            Err(RealtimeError::NotFound)
        ));
        let client = hub.connect(Some(fake_auth("u1")));
        assert!(matches!(
            hub.set_subscriptions(&client.id, None, vec![]),
            Err(RealtimeError::Forbidden)
        ));
        assert!(matches!(
            hub.set_subscriptions(&client.id, Some(fake_auth("u2")), vec![]),
            Err(RealtimeError::Forbidden)
        ));
        assert!(
            hub.set_subscriptions(&client.id, Some(fake_auth("u1")), vec![])
                .is_ok()
        );
    }

    #[test]
    fn subscription_filter_and_idle_expiry() {
        let hub = RealtimeHub::new();
        let mut client = hub.connect(None);
        let _ = drain(&mut client.receiver);
        hub.set_subscriptions(
            &client.id,
            None,
            vec![
                "systems/*?options=%7B%22query%22%3A%7B%22filter%22%3A%22name%3D%27web%27%22%7D%7D"
                    .into(),
            ],
        )
        .unwrap();
        let col = test_collection();
        let matching = json!({"id":"sys1","name":"web"});
        let other = json!({"id":"sys2","name":"db"});
        hub.broadcast_record(
            "update",
            &col,
            "systems",
            &col.id,
            "sys2",
            &other,
            |_, _| true,
        );
        assert!(drain(&mut client.receiver).is_empty());
        hub.broadcast_record(
            "update",
            &col,
            "systems",
            &col.id,
            "sys1",
            &matching,
            |_, _| true,
        );
        assert_eq!(drain(&mut client.receiver).len(), 1);
        assert!(!hub.expire_if_stale(&client.id, 300, 1800));
        {
            let mut clients = hub.clients.lock().unwrap();
            let entry = clients.get_mut(&client.id).unwrap();
            entry.last_activity = Instant::now() - std::time::Duration::from_secs(301);
        }
        assert!(hub.expire_if_stale(&client.id, 300, 1800));
        assert!(hub.set_subscriptions(&client.id, None, vec![]).is_err());
    }

    #[test]
    fn reports_active_collection_subscriptions() {
        let hub = RealtimeHub::new();
        let client = hub.connect(None);
        hub.set_subscriptions(
            &client.id,
            None,
            vec![
                "systems/*?options=%7B%22query%22%3A%7B%22filter%22%3A%22name%3D%27web%27%22%7D%7D"
                    .into(),
            ],
        )
        .unwrap();
        assert!(hub.is_active_for_collection("systems", |f| f.contains("name")));
        assert!(!hub.is_active_for_collection("systems", |f| f.contains("other")));
        assert!(!hub.is_active_for_collection("alerts", |_| true));
    }

    #[test]
    fn broadcasts_custom_realtime_topic() {
        let hub = RealtimeHub::new();
        let mut client = hub.connect(Some(fake_auth("u1")));
        let _ = drain(&mut client.receiver);
        hub.set_subscriptions(
            &client.id,
            Some(fake_auth("u1")),
            vec![r#"rt_metrics?options={"query":{"system":"sys1"}}"#.into()],
        )
        .unwrap();
        let raw = r#"rt_metrics?options={"query":{"system":"sys1"}}"#;
        assert!(hub.has_raw_subscription(raw));
        hub.broadcast_topic(raw, &json!({"stats": {"cpu": 1}}), |auth| auth.is_some());
        let frames = drain(&mut client.receiver);
        assert_eq!(frames.len(), 1);
        assert!(frames[0].contains(&format!("event:{raw}\ndata:")));
        hub.broadcast_topic(raw, &json!({}), |_| false);
        assert!(drain(&mut client.receiver).is_empty());
    }
}
