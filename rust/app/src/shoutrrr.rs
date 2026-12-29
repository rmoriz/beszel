//! Shoutrrr-compatible HTTP notification providers.
//!
//! Parses the service URLs used by Shoutrrr (title/link query parameters are
//! prepared by `notifications::prepare_shoutrrr_url`) and builds or sends the
//! corresponding HTTP request(s). Matrix is handled separately because login
//! and room alias resolution need multiple requests. SMTP and the non-HTTP
//! protocols are dispatched from `notifications`.

use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use reqwest::{Client, Method, Url};
use serde_json::{Map, Value, json};
use sha2::Sha256;

pub(crate) struct HttpSend {
    pub(crate) url: Url,
    pub(crate) method: Method,
    pub(crate) content_type: String,
    pub(crate) body: Vec<u8>,
    pub(crate) headers: Vec<(String, String)>,
}

fn qget(url: &Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.into_owned())
}

fn qpairs(url: &Url) -> Vec<(String, String)> {
    url.query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn bool_true(value: Option<String>, default: bool) -> bool {
    match value.as_deref().map(str::trim) {
        Some(v) if v.eq_ignore_ascii_case("yes") || v.eq_ignore_ascii_case("true") || v == "1" => {
            true
        }
        Some(v) if v.eq_ignore_ascii_case("no") || v.eq_ignore_ascii_case("false") || v == "0" => {
            false
        }
        _ => default,
    }
}

fn split_csv(value: Option<String>) -> Vec<String> {
    value
        .map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn encode_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn title_line(title: Option<&str>, message: &str) -> String {
    match title.map(str::trim).filter(|v| !v.is_empty()) {
        Some(title) if !message.is_empty() => format!("{title}\n{message}"),
        Some(title) => title.to_string(),
        None => message.to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn send(
    url: Url,
    method: Method,
    content_type: &str,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
) -> HttpSend {
    HttpSend {
        url,
        method,
        content_type: content_type.to_string(),
        body,
        headers,
    }
}

fn json_send(url: Url, value: &Value, headers: Vec<(String, String)>) -> HttpSend {
    send(
        url,
        Method::POST,
        "application/json",
        serde_json::to_vec(value).unwrap_or_default(),
        headers,
    )
}

fn form_send(url: Url, pairs: &[(String, String)], headers: Vec<(String, String)>) -> HttpSend {
    let body = pairs
        .iter()
        .map(|(k, v)| format!("{}={}", encode_form(k), encode_form(v)))
        .collect::<Vec<_>>()
        .join("&");
    send(
        url,
        Method::POST,
        "application/x-www-form-urlencoded",
        body.into_bytes(),
        headers,
    )
}

pub(crate) fn encode_form(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'*') {
            out.push(byte as char);
        } else if byte == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn basic_auth_header(username: &str, password: &str) -> String {
    let raw = format!("{username}:{password}");
    format!("Basic {}", base64_encode(raw.as_bytes()))
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
fn base64_decode(value: &str) -> Result<Vec<u8>, String> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes: Vec<u8> = value.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return Err("bad base64 length".into());
    }
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let val = |b: u8| TABLE.iter().position(|&c| c == b).map(|i| i as u8);
        let a = val(chunk[0]).ok_or("bad base64")?;
        let b = val(chunk[1]).ok_or("bad base64")?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2]).ok_or("bad base64")?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3]).ok_or("bad base64")?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

fn is_http_url_scheme(url: &Url) -> bool {
    url.scheme() == "http" || url.scheme() == "https"
}

fn parse_provider_url(raw_url: &str) -> Result<Url, String> {
    let scheme_guess = raw_url
        .split_once(':')
        .map(|(s, _)| s.to_string())
        .unwrap_or_default();
    Url::parse(raw_url)
        .map_err(|_| format!("locating service: unknown service: \"{scheme_guess}\""))
}

/// Build the HTTP requests for a Shoutrrr URL, or return `None` for Matrix
/// (which needs async login/room resolution) and non-HTTP services.
pub fn build_requests(raw_url: &str, message: &str) -> Result<Vec<HttpSend>, String> {
    let url = parse_provider_url(raw_url)?;
    let scheme = url.scheme().to_string();
    let query = qpairs(&url);
    let q = |key: &str| qget(&url, key);

    match scheme.as_str() {
        "generic" | "generic+http" | "generic+https" => {
            let target_raw = match scheme.as_str() {
                "generic+http" => replace_scheme(raw_url, "http"),
                "generic+https" => replace_scheme(raw_url, "https"),
                _ => {
                    if bool_true(q("disabletls"), false) {
                        replace_scheme(raw_url, "http")
                    } else {
                        replace_scheme(raw_url, "https")
                    }
                }
            };
            let mut target = Url::parse(&target_raw)
                .map_err(|_| "invalid generic notification URL".to_string())?;
            target.set_query(None);
            let method_name = q("method").unwrap_or_else(|| "POST".into());
            let method = Method::from_bytes(method_name.to_ascii_uppercase().as_bytes())
                .map_err(|_| "invalid generic notification method".to_string())?;
            let content_type = q("contenttype").unwrap_or_else(|| "text/plain".into());
            let body = if q("template").as_deref() == Some("json") {
                let mut obj = Map::new();
                obj.insert("message".into(), Value::String(message.to_string()));
                for (k, v) in &query {
                    if let Some(key) = k.strip_prefix('$') {
                        obj.insert(key.to_string(), Value::String(v.clone()));
                    }
                }
                serde_json::to_vec(&Value::Object(obj)).unwrap_or_default()
            } else {
                message.as_bytes().to_vec()
            };
            let mut headers = Vec::new();
            if let Some(username) = q("user") {
                let password = q("password").unwrap_or_default();
                headers.push((
                    "Authorization".into(),
                    basic_auth_header(&username, &password),
                ));
            }
            Ok(vec![send(target, method, &content_type, body, headers)])
        }
        "discord" => {
            let token = url.username().to_string();
            let id = url.host_str().unwrap_or("").to_string();
            let mut target_str =
                format!("https://discord.com/api/v10/webhooks/{id}/{token}?wait=true");
            if let Some(thread_id) = q("thread_id") {
                target_str.push_str(&format!("&thread_id={}", encode_segment(&thread_id)));
            }
            let target = Url::parse(&target_str).map_err(|e| e.to_string())?;
            if q("json").as_deref() == Some("yes") || url.path().trim_matches('/') == "raw" {
                return Ok(vec![send(
                    target,
                    Method::POST,
                    "application/json",
                    message.as_bytes().to_vec(),
                    Vec::new(),
                )]);
            }
            let mut payload = Map::new();
            let title = q("title").unwrap_or_default();
            if !title.is_empty() {
                payload.insert(
                    "embeds".into(),
                    json!([{"title": title, "description": message}]),
                );
            } else {
                payload.insert("content".into(), Value::String(message.to_string()));
            }
            if let Some(username) = q("username").filter(|v| !v.is_empty()) {
                payload.insert("username".into(), Value::String(username));
            }
            if let Some(avatar) = q("avatar")
                .or_else(|| q("avatarurl"))
                .filter(|v| !v.is_empty())
            {
                payload.insert("avatar_url".into(), Value::String(avatar));
            }
            if let Some(thread_name) = q("thread_name").filter(|v| !v.is_empty()) {
                payload.insert("thread_name".into(), Value::String(thread_name));
            }
            Ok(vec![json_send(target, &Value::Object(payload), Vec::new())])
        }
        "slack" => build_slack(&url, message, &q),
        "telegram" => build_telegram(&url, message, &q),
        "ntfy" => build_ntfy(&url, message, &q),
        "gotify" => build_gotify(&url, message, &q),
        "bark" => build_bark(&url, message, &q),
        "lark" => build_lark(&url, message, &q),
        "mattermost" => build_mattermost(&url, message, &q),
        "rocketchat" => build_rocketchat(&url, message, &q),
        "googlechat" | "hangouts" => build_googlechat(&url, message, &q),
        "teams" => build_teams(&url, message, &q),
        "wecom" => build_wecom(&url, message, &q),
        "zulip" => build_zulip(&url, message, &q),
        "opsgenie" => build_opsgenie(&url, message, &q),
        "pagerduty" => build_pagerduty(&url, message, &q),
        "homeassistant" => build_homeassistant(&url, message, &q),
        "ifttt" => build_ifttt(&url, message, &q),
        "join" => build_join(&url, message, &q),
        "pushbullet" => build_pushbullet(&url, message, &q),
        "pushover" => build_pushover(&url, message, &q),
        "signalgrid" => build_signalgrid(&url, message, &q),
        "notifiarr" => build_notifiarr(&url, message, &q),
        "twilio" => build_twilio(&url, message, &q),
        "signal" => build_signal(&url, message, &q),
        "logger" => {
            eprintln!("{message}");
            Ok(Vec::new())
        }
        "matrix" => Ok(Vec::new()), // handled asynchronously
        "smtp" | "mqtt" | "mqtts" | "xmpp" | "xmpps" => Err(format!(
            "notification service \"{scheme}\" requires non-HTTP transport"
        )),
        _ => Err(format!("locating service: unknown service: \"{scheme}\"")),
    }
}

fn replace_scheme(raw_url: &str, replacement: &str) -> String {
    if let Some((_, rest)) = raw_url.split_once("://") {
        format!("{replacement}://{rest}")
    } else {
        raw_url.to_string()
    }
}

fn build_slack(
    url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    let username = url.username().to_string();
    let password = url.password().unwrap_or("").to_string();
    let path = url.path().trim_matches('/').to_string();
    let (token_type, token_parts) = if !password.is_empty() {
        (
            if username.is_empty() {
                "hook"
            } else {
                &username
            },
            password,
        )
    } else if !username.is_empty() {
        let (kind, rest) = match username.split_once(':') {
            Some(("xoxb", rest)) => ("xoxb", rest.to_string()),
            Some(("xoxp", rest)) => ("xoxp", rest.to_string()),
            Some(("hook", rest)) => ("hook", rest.to_string()),
            _ => ("hook", username.clone()),
        };
        (kind, rest)
    } else {
        ("hook", format!("{}/{}", url.host_str().unwrap_or(""), path))
    };
    let token_type = token_type.to_string();
    let parts: Vec<&str> = token_parts
        .split(['-', '/'])
        .filter(|p| !p.is_empty())
        .collect();
    if parts.len() < 3 {
        return Err("invalid slack webhook URL".into());
    }
    let target = if token_type.starts_with("xox") {
        Url::parse("https://slack.com/api/chat.postMessage").map_err(|e| e.to_string())?
    } else {
        Url::parse(&format!(
            "https://hooks.slack.com/services/{}/{}/{}",
            parts[0], parts[1], parts[2]
        ))
        .map_err(|e| e.to_string())?
    };
    let title = q("title").unwrap_or_default();
    let lines: Vec<&str> = message.split('\n').collect();
    let attachments: Vec<Value> = lines
        .iter()
        .map(|line| {
            let mut obj = Map::new();
            obj.insert("text".into(), Value::String((*line).to_string()));
            if let Some(color) = q("color").filter(|v| !v.is_empty()) {
                obj.insert("color".into(), Value::String(color));
            }
            Value::Object(obj)
        })
        .collect();
    let mut payload = Map::new();
    payload.insert("text".into(), Value::String(title));
    if !attachments.is_empty() {
        payload.insert("attachments".into(), Value::Array(attachments));
    }
    if let Some(name) = q("botname")
        .or_else(|| q("username"))
        .filter(|v| !v.is_empty())
    {
        payload.insert("username".into(), Value::String(name));
    }
    if let Some(icon) = q("icon")
        .or_else(|| q("icon_emoji"))
        .or_else(|| q("icon_url"))
        .filter(|v| !v.is_empty())
    {
        if icon.starts_with("http://") || icon.starts_with("https://") {
            payload.insert("icon_url".into(), Value::String(icon));
        } else {
            payload.insert("icon_emoji".into(), Value::String(icon));
        }
    }
    if let Some(ts) = q("thread_ts").filter(|v| !v.is_empty()) {
        payload.insert("thread_ts".into(), Value::String(ts));
    }
    if token_type.starts_with("xox") {
        let channel = url.host_str().unwrap_or("");
        if !channel.is_empty() && channel != "webhook" {
            payload.insert("channel".into(), Value::String(channel.to_string()));
        }
    }
    let mut headers = Vec::new();
    if token_type.starts_with("xox") {
        headers.push((
            "Authorization".into(),
            format!("Bearer {}:{}", token_type, parts.join("-"))
                .replacen("xoxb:", "xoxb-", 1)
                .replacen("xoxp:", "xoxp-", 1),
        ));
    }
    Ok(vec![json_send(target, &Value::Object(payload), headers)])
}

fn build_telegram(
    url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    let token = if let Some(password) = url.password() {
        format!("{}:{}", url.username(), password)
    } else {
        url.username().to_string()
    };
    let chats = split_csv(q("chats").or_else(|| q("channels")));
    if chats.is_empty() {
        return Err("no channels defined in config".into());
    }
    let api_url = q("apiurl")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "https://api.telegram.org".into());
    let base = api_url.trim_end_matches('/');
    let target = Url::parse(&format!("{base}/bot{token}/sendMessage"))
        .map_err(|e| format!("invalid telegram API URL: {e}"))?;
    let title = q("title").filter(|v| !v.is_empty());
    let text = match title {
        Some(title) if !message.is_empty() => format!("{title}\n{message}"),
        Some(title) => title,
        None => message.to_string(),
    };
    let parse_mode = match q("parsemode")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "html" => Some("HTML"),
        "markdown" => Some("Markdown"),
        "markdownv2" => Some("MarkdownV2"),
        _ => None,
    };
    let preview = bool_true(q("preview"), true);
    let notification = bool_true(q("notification"), true);
    let mut sends = Vec::new();
    for chat in chats {
        let (chat_id, thread) = if let Some((id, thread)) = chat.rsplit_once(':') {
            if let Ok(thread_id) = thread.parse::<i64>()
                && thread_id > 0
                && !id.is_empty()
            {
                (id.to_string(), Some(thread_id))
            } else {
                (chat.clone(), None)
            }
        } else {
            (chat.clone(), None)
        };
        let mut payload = Map::new();
        payload.insert("chat_id".into(), Value::String(chat_id));
        payload.insert("text".into(), Value::String(text.clone()));
        if let Some(mode) = parse_mode {
            payload.insert("parse_mode".into(), Value::String(mode.into()));
        }
        if !notification {
            payload.insert("disable_notification".into(), Value::Bool(true));
        }
        if !preview {
            payload.insert("link_preview_options".into(), json!({"is_disabled": true}));
        }
        if let Some(thread_id) = thread {
            payload.insert("message_thread_id".into(), json!(thread_id));
        }
        sends.push(json_send(
            target.clone(),
            &Value::Object(payload),
            Vec::new(),
        ));
    }
    Ok(sends)
}

fn build_ntfy(
    url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    let host = url.host_str().unwrap_or("ntfy.sh");
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let disable_tls = bool_true(q("disabletls"), false) || q("scheme").as_deref() == Some("http");
    let scheme = if disable_tls { "http" } else { "https" };
    let topic = url.path().trim_matches('/').to_string();
    if topic.is_empty() {
        return Err("ntfy: topic is required".into());
    }
    let base_host = format!("{scheme}://{host}{port}");
    let (target, body, content_type) = if let Some((dir, leaf)) = topic.rsplit_once('/') {
        let url = Url::parse(&format!("{base_host}/{}/", dir.trim_matches('/')))
            .map_err(|e| e.to_string())?;
        let mut obj = Map::new();
        obj.insert("topic".into(), Value::String(leaf.to_string()));
        obj.insert("message".into(), Value::String(message.to_string()));
        if bool_true(q("markdown"), false) {
            obj.insert("markdown".into(), Value::Bool(true));
        }
        (
            url,
            serde_json::to_vec(&Value::Object(obj)).unwrap_or_default(),
            "application/json",
        )
    } else {
        let url = Url::parse(&format!("{base_host}/{topic}")).map_err(|e| e.to_string())?;
        let content_type = if bool_true(q("markdown"), false) {
            "text/markdown"
        } else {
            "text/plain; charset=utf-8"
        };
        (url, message.as_bytes().to_vec(), content_type)
    };
    let mut headers = Vec::new();
    fn add_header(headers: &mut Vec<(String, String)>, name: &str, value: Option<String>) {
        if let Some(value) = value.filter(|v| !v.is_empty()) {
            headers.push((name.to_string(), value));
        }
    }
    add_header(&mut headers, "Title", q("title"));
    if let Some(priority) = normalize_ntfy_priority(q("priority")) {
        headers.push(("Priority".into(), priority));
    }
    add_header(&mut headers, "Tags", Some(split_csv(q("tags")).join(",")));
    add_header(
        &mut headers,
        "Delay",
        q("delay").or_else(|| q("at")).or_else(|| q("in")),
    );
    add_header(
        &mut headers,
        "Actions",
        Some(split_csv(q("actions")).join(";")),
    );
    add_header(&mut headers, "Click", q("click"));
    add_header(&mut headers, "Attach", q("attach"));
    add_header(&mut headers, "X-Icon", q("icon"));
    add_header(&mut headers, "Filename", q("filename"));
    add_header(&mut headers, "Email", q("email"));
    if !bool_true(q("cache"), true) {
        headers.push(("Cache".into(), "no".into()));
    }
    if !bool_true(q("firebase"), true) {
        headers.push(("Firebase".into(), "no".into()));
    }
    if let Some(token) = q("token").filter(|v| !v.is_empty()) {
        headers.push(("Authorization".into(), format!("Bearer {token}")));
    } else if !url.username().is_empty() {
        headers.push((
            "Authorization".into(),
            basic_auth_header(url.username(), url.password().unwrap_or("")),
        ));
    }
    Ok(vec![send(
        target,
        Method::POST,
        content_type,
        body,
        headers,
    )])
}

fn normalize_ntfy_priority(value: Option<String>) -> Option<String> {
    let value = value?;
    let lower = value.to_ascii_lowercase();
    Some(match lower.as_str() {
        "min" | "1" => "1".into(),
        "low" | "2" => "2".into(),
        "default" | "3" => "3".into(),
        "high" | "4" => "4".into(),
        "max" | "5" => "5".into(),
        other => other.to_string(),
    })
}

fn build_gotify(
    url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    let host = url
        .host_str()
        .ok_or_else(|| "gotify: host is required".to_string())?;
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let mut path = url.path().trim_end_matches('/').to_string();
    let token = path.rsplit('/').next().unwrap_or("").to_string();
    if token.is_empty() {
        return Err("gotify: token is required".into());
    }
    if let Some(pos) = path.rfind('/') {
        path.truncate(pos + 1);
    }
    let scheme = if bool_true(q("disabletls"), false) {
        "http"
    } else {
        "https"
    };
    let use_header = bool_true(q("useheader"), true);
    let mut target =
        Url::parse(&format!("{scheme}://{host}{port}{path}message")).map_err(|e| e.to_string())?;
    if !use_header {
        target.query_pairs_mut().append_pair("token", &token);
    }
    let title = q("title").unwrap_or_else(|| "Shoutrrr notification".into());
    let mut payload = Map::new();
    payload.insert("title".into(), Value::String(title));
    payload.insert("message".into(), Value::String(message.to_string()));
    if let Some(priority) = q("priority").and_then(|v| v.parse::<i64>().ok()) {
        payload.insert("priority".into(), json!(priority));
    }
    if let Some(extras) = q("extras")
        && let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&extras)
    {
        for (k, v) in obj {
            payload.insert(k, v);
        }
    }
    let mut headers = Vec::new();
    if use_header {
        headers.push(("X-Gotify-Key".into(), token));
    }
    Ok(vec![json_send(target, &Value::Object(payload), headers)])
}

fn build_bark(
    url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    let host = url
        .host_str()
        .ok_or_else(|| "bark: host is required".to_string())?;
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let device_key = url.password().unwrap_or("").to_string();
    if device_key.is_empty() {
        return Err("bark: missing device key".into());
    }
    let scheme = if bool_true(q("disabletls"), false) || q("scheme").as_deref() == Some("http") {
        "http"
    } else {
        "https"
    };
    let mut path = url.path().trim_end_matches('/').to_string();
    if path.is_empty() {
        path = String::new();
    }
    let target =
        Url::parse(&format!("{scheme}://{host}{port}{path}/push")).map_err(|e| e.to_string())?;
    let mut payload = Map::new();
    payload.insert("body".into(), Value::String(message.to_string()));
    payload.insert("device_key".into(), Value::String(device_key));
    payload.insert(
        "title".into(),
        Value::String(q("title").unwrap_or_default()),
    );
    for (key, query_key) in [
        ("sound", "sound"),
        ("icon", "icon"),
        ("group", "group"),
        ("url", "url"),
        ("copy", "copy"),
    ] {
        if let Some(value) = q(query_key).filter(|v| !v.is_empty()) {
            payload.insert(key.into(), Value::String(value));
        }
    }
    if let Some(badge) = q("badge").and_then(|v| v.parse::<i64>().ok())
        && badge > 0
    {
        payload.insert("badge".into(), json!(badge));
    }
    Ok(vec![json_send(target, &Value::Object(payload), Vec::new())])
}

fn build_lark(
    url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    let host = url.host_str().unwrap_or("open.larksuite.com");
    let token = url.path().trim_matches('/').to_string();
    if token.is_empty() {
        return Err("lark: token is required".into());
    }
    let target = Url::parse(&format!(
        "https://{host}/open-apis/bot/v2/hook/{}",
        encode_segment(&token)
    ))
    .map_err(|e| e.to_string())?;
    let title = q("title").unwrap_or_default();
    let link = q("link").unwrap_or_default();
    let mut payload = Map::new();
    if title.is_empty() {
        payload.insert("msg_type".into(), Value::String("text".into()));
        payload.insert("content".into(), json!({"text": message}));
    } else {
        let mut content = vec![json!([{"tag": "text", "text": message}])];
        if !link.is_empty() {
            content.push(json!([{"tag": "a", "text": "More Info", "href": link}]));
        }
        payload.insert("msg_type".into(), Value::String("post".into()));
        payload.insert(
            "content".into(),
            json!({"post": {"en_us": {"title": title, "content": content}}}),
        );
    }
    if let Some(secret) = q("secret").filter(|v| !v.is_empty()) {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let timestamp_text = timestamp.to_string();
        let key = format!("{timestamp_text}\n{secret}");
        let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).map_err(|e| e.to_string())?;
        mac.update(b"");
        let sign = base64_encode(&mac.finalize().into_bytes());
        payload.insert("timestamp".into(), Value::String(timestamp_text));
        payload.insert("sign".into(), Value::String(sign));
    }
    Ok(vec![json_send(target, &Value::Object(payload), Vec::new())])
}

fn build_mattermost(
    url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    let host = url
        .host_str()
        .ok_or_else(|| "mattermost: host is required".to_string())?;
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let token = url.path().trim_matches('/').split('/').next().unwrap_or("");
    if token.is_empty() {
        return Err("mattermost: the apiURL does not include enough arguments".into());
    }
    let scheme = if bool_true(q("disabletls"), false) {
        "http"
    } else {
        "https"
    };
    let target =
        Url::parse(&format!("{scheme}://{host}{port}/hooks/{token}")).map_err(|e| e.to_string())?;
    let title = q("title").unwrap_or_default();
    let text = title_line(Some(&title), message);
    if !title.is_empty() && !message.is_empty() && text.starts_with(&title) {
        // Shoutrrr's TitledMessage uses a single newline; title_line already does.
    }
    if text.is_empty() {
        return Err("mattermost: message is empty".into());
    }
    let mut payload = Map::new();
    payload.insert("text".into(), Value::String(text));
    if !url.username().is_empty() {
        payload.insert("username".into(), Value::String(url.username().into()));
    }
    if let Some(channel) = url
        .path()
        .trim_matches('/')
        .split('/')
        .nth(1)
        .filter(|v| !v.is_empty())
    {
        payload.insert("channel".into(), Value::String(channel.to_string()));
    }
    if let Some(icon) = q("icon")
        .or_else(|| q("icon_emoji"))
        .or_else(|| q("icon_url"))
        .filter(|v| !v.is_empty())
    {
        if icon.starts_with("http://") || icon.starts_with("https://") {
            payload.insert("icon_url".into(), Value::String(icon));
        } else {
            payload.insert("icon_emoji".into(), Value::String(icon));
        }
    }
    Ok(vec![json_send(target, &Value::Object(payload), Vec::new())])
}

fn build_rocketchat(
    url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    let host = url
        .host_str()
        .ok_or_else(|| "rocketchat: host is required".to_string())?;
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let segments: Vec<&str> = url.path().trim_matches('/').split('/').collect();
    if segments.len() < 2 || segments[0].is_empty() || segments[1].is_empty() {
        return Err("rocketchat: the apiURL does not include enough arguments".into());
    }
    let scheme = if bool_true(q("disabletls"), false) {
        "http"
    } else {
        "https"
    };
    let target = Url::parse(&format!(
        "{scheme}://{host}{port}/hooks/{}/{}",
        segments[0], segments[1]
    ))
    .map_err(|e| e.to_string())?;
    let mut payload = Map::new();
    payload.insert(
        "text".into(),
        Value::String(title_line(q("title").as_deref(), message)),
    );
    if !url.username().is_empty() {
        payload.insert("username".into(), Value::String(url.username().into()));
    }
    let mut channel = String::new();
    if segments.len() > 2 && !segments[2].is_empty() {
        channel = if segments[2].starts_with('@') {
            segments[2].to_string()
        } else {
            format!("#{}", segments[2])
        };
    } else if !url.fragment().unwrap_or("").is_empty() {
        channel = format!("#{}", url.fragment().unwrap_or(""));
    }
    if !channel.is_empty() {
        payload.insert("channel".into(), Value::String(channel));
    }
    Ok(vec![json_send(target, &Value::Object(payload), Vec::new())])
}

fn build_googlechat(
    url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    let host = url
        .host_str()
        .filter(|v| !v.is_empty())
        .unwrap_or("chat.googleapis.com");
    let path = url.path();
    if path.trim_matches('/').is_empty() {
        return Err("googlechat: missing webhook path".into());
    }
    let key = q("key").ok_or_else(|| "googlechat: missing field 'key'".to_string())?;
    let token = q("token").ok_or_else(|| "googlechat: missing field 'token'".to_string())?;
    let mut target = Url::parse(&format!("https://{host}{path}")).map_err(|e| e.to_string())?;
    target
        .query_pairs_mut()
        .append_pair("key", &key)
        .append_pair("token", &token);
    Ok(vec![json_send(
        target,
        &json!({"text": message}),
        Vec::new(),
    )])
}

fn build_teams(
    url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    let host = q("host")
        .or_else(|| {
            if is_http_url_scheme(url) {
                Some(url.to_string())
            } else if url.host_str().is_some_and(|h| !h.is_empty()) {
                Some(format!("https://{}", url.host_str().unwrap_or("")))
            } else {
                None
            }
        })
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "teams: host is required".to_string())?;
    let target = Url::parse(&host).map_err(|e| format!("teams: invalid host URL: {e}"))?;
    let mut body = Vec::new();
    if let Some(title) = q("title").filter(|v| !v.is_empty()) {
        body.push(json!({
            "type": "TextBlock",
            "text": title,
            "weight": "Bolder",
            "size": "Medium",
            "color": teams_color(q("color").as_deref())
        }));
    }
    for line in message.lines() {
        if line.is_empty() {
            continue;
        }
        body.push(json!({"type": "TextBlock", "text": line, "wrap": true}));
    }
    let payload = json!({
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": null,
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.2",
                "body": body
            }
        }]
    });
    Ok(vec![json_send(target, &payload, Vec::new())])
}

fn teams_color(color: Option<&str>) -> &'static str {
    match color.unwrap_or("").to_ascii_lowercase().as_str() {
        "red" | "attention" | "danger" => "attention",
        "orange" | "yellow" | "warning" | "warn" => "warning",
        "green" | "good" | "success" => "good",
        "blue" | "accent" => "accent",
        "dark" => "dark",
        "light" => "light",
        _ => "default",
    }
}

fn build_wecom(
    url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    if message.len() > 2048 {
        return Err("message exceeds the max length of 2048 bytes".into());
    }
    let key = q("key")
        .or_else(|| url.host_str().map(ToString::to_string))
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "WeCom webhook key cannot be empty".to_string())?;
    let target = Url::parse(&format!(
        "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key={}",
        encode_form(&key)
    ))
    .map_err(|e| e.to_string())?;
    let mut text = Map::new();
    text.insert("content".into(), Value::String(message.to_string()));
    if let Some(mentions) = q("mentioned_list") {
        let list = split_csv(Some(mentions));
        if !list.is_empty() {
            text.insert("mentioned_list".into(), json!(list));
        }
    }
    if let Some(mentions) = q("mentioned_mobile_list") {
        let list = split_csv(Some(mentions));
        if !list.is_empty() {
            text.insert("mentioned_mobile_list".into(), json!(list));
        }
    }
    let payload = json!({"msgtype": "text", "text": Value::Object(text)});
    Ok(vec![json_send(target, &payload, Vec::new())])
}

fn build_zulip(
    url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    let host = url
        .host_str()
        .ok_or_else(|| "zulip: host is required".to_string())?;
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let bot_mail = url.username().to_string();
    let bot_key = url.password().unwrap_or("").to_string();
    if bot_mail.is_empty() || bot_key.is_empty() {
        return Err("zulip: bot mail and API key are required".into());
    }
    let target =
        Url::parse(&format!("https://{host}{port}/api/v1/messages")).map_err(|e| e.to_string())?;
    let mut pairs = Vec::new();
    let msg_type = q("type").unwrap_or_default();
    if msg_type.eq_ignore_ascii_case("direct") {
        pairs.push(("type".into(), "direct".into()));
        let recipients = q("to").or_else(|| q("stream")).unwrap_or_default();
        let parsed = split_csv(Some(recipients));
        if parsed.is_empty() {
            return Err("zulip: missing recipient".into());
        }
        let all_ids = parsed.iter().all(|v| v.parse::<i64>().is_ok_and(|n| n > 0));
        let to = if all_ids {
            serde_json::to_string(
                &parsed
                    .iter()
                    .filter_map(|v| v.parse::<i64>().ok())
                    .collect::<Vec<_>>(),
            )
            .unwrap_or_default()
        } else {
            serde_json::to_string(&parsed).unwrap_or_default()
        };
        pairs.push(("to".into(), to));
    } else {
        let stream = q("stream").unwrap_or_default();
        if stream.is_empty() {
            return Err("zulip: missing recipient".into());
        }
        let topic = q("topic").unwrap_or_default();
        if topic.chars().count() > 60 {
            return Err("zulip: topic exceeds 60 characters".into());
        }
        pairs.push(("type".into(), "stream".into()));
        pairs.push(("to".into(), stream));
        pairs.push(("topic".into(), topic));
    }
    let title = q("title").unwrap_or_default();
    let content = if title.is_empty() {
        message.to_string()
    } else {
        format!("{title}\n\n{message}")
    };
    if content.chars().count() > 10000 {
        return Err("zulip: message exceeds 10000 characters".into());
    }
    pairs.push(("content".into(), content));
    if bool_true(q("read_by_sender"), false) {
        pairs.push(("read_by_sender".into(), "true".into()));
    }
    let headers = vec![(
        "Authorization".into(),
        basic_auth_header(&bot_mail, &bot_key),
    )];
    Ok(vec![form_send(target, &pairs, headers)])
}

fn build_opsgenie(
    url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    let host = url
        .host_str()
        .filter(|v| !v.is_empty())
        .unwrap_or("api.opsgenie.com");
    let api_key = url.path().trim_start_matches('/').to_string();
    if api_key.is_empty() {
        return Err("API key missing from config".into());
    }
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let path = if host.eq_ignore_ascii_case("api.atlassian.com") {
        "/jsm/ops/integration/v2/alerts"
    } else {
        "/v2/alerts"
    };
    let target = Url::parse(&format!("https://{host}{port}{path}")).map_err(|e| e.to_string())?;
    let title_opt = q("title");
    let title = title_opt.clone().unwrap_or_else(|| message.to_string());
    let mut description =
        if title_opt.as_deref().is_none_or(str::is_empty) && message.chars().count() <= 130 {
            String::new()
        } else {
            message.to_string()
        };
    if let Some(extra) = q("description").filter(|v| !v.is_empty()) {
        if !description.is_empty() {
            description.push('\n');
        }
        description.push_str(&extra);
    }
    let alert_title: String = title.chars().take(130).collect();
    let mut payload = Map::new();
    payload.insert("message".into(), Value::String(alert_title));
    for (key, query_key) in [
        ("alias", "alias"),
        ("description", "description"),
        ("entity", "entity"),
        ("source", "source"),
        ("priority", "priority"),
        ("user", "user"),
        ("note", "note"),
    ] {
        let value = if key == "description" {
            (!description.is_empty()).then(|| description.clone())
        } else if key == "priority" {
            q("priority").map(|v| v.to_ascii_uppercase())
        } else {
            q(query_key)
        };
        if let Some(value) = value.filter(|v| !v.is_empty()) {
            payload.insert(key.into(), Value::String(value));
        }
    }
    for (key, query_key) in [("tags", "tags"), ("actions", "actions")] {
        let list = split_csv(q(query_key));
        if !list.is_empty() {
            payload.insert(key.into(), json!(list));
        }
    }
    if let Some(details) = q("details").filter(|v| !v.is_empty()) {
        if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&details) {
            payload.insert("details".into(), Value::Object(obj));
        } else {
            let mut map = Map::new();
            for part in details.split(',') {
                if let Some((k, v)) = part.split_once(':') {
                    map.insert(k.trim().into(), Value::String(v.trim().into()));
                }
            }
            if !map.is_empty() {
                payload.insert("details".into(), Value::Object(map));
            }
        }
    }
    let headers = vec![("Authorization".into(), format!("GenieKey {api_key}"))];
    Ok(vec![json_send(target, &Value::Object(payload), headers)])
}

fn build_pagerduty(
    url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    let host = url
        .host_str()
        .filter(|v| !v.is_empty())
        .unwrap_or("events.pagerduty.com");
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let key = url.path().trim_start_matches('/').to_string();
    if key.is_empty() {
        return Err("pagerduty: integration key is required".into());
    }
    let action = q("action").unwrap_or_else(|| "trigger".into());
    let dedup_key = q("dedup_key").unwrap_or_default();
    if action != "trigger" && dedup_key.is_empty() {
        return Err("pagerduty: dedup_key is required for acknowledge/resolve".into());
    }
    let target =
        Url::parse(&format!("https://{host}{port}/v2/enqueue")).map_err(|e| e.to_string())?;
    let mut payload = Map::new();
    payload.insert("routing_key".into(), Value::String(key));
    payload.insert("event_action".into(), Value::String(action.clone()));
    if !dedup_key.is_empty() {
        payload.insert("dedup_key".into(), Value::String(dedup_key));
    }
    if action == "trigger" {
        let title = q("title").filter(|v| !v.is_empty());
        let summary = title.clone().unwrap_or_else(|| message.to_string());
        if summary.is_empty() {
            return Err("pagerduty: summary is required".into());
        }
        let summary = summary.chars().take(1024).collect::<String>();
        let mut details = q("details")
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        if title.is_some() && !message.is_empty() {
            details.insert("message".into(), Value::String(message.to_string()));
        }
        let mut event = Map::new();
        event.insert("summary".into(), Value::String(summary));
        event.insert(
            "severity".into(),
            Value::String(q("severity").unwrap_or_else(|| "error".into())),
        );
        event.insert(
            "source".into(),
            Value::String(q("source").unwrap_or_else(|| "default".into())),
        );
        if !details.is_empty() {
            event.insert("custom_details".into(), Value::Object(details));
        }
        payload.insert("payload".into(), Value::Object(event));
        if let Some(client) = q("client").filter(|v| !v.is_empty()) {
            payload.insert("client".into(), Value::String(client));
        }
        if let Some(client_url) = q("client_url").filter(|v| !v.is_empty()) {
            payload.insert("client_url".into(), Value::String(client_url));
        }
    }
    Ok(vec![json_send(target, &Value::Object(payload), Vec::new())])
}

fn build_homeassistant(
    url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    let token = url.username().to_string();
    let host = url
        .host_str()
        .ok_or_else(|| "homeassistant: host is required".to_string())?;
    if token.is_empty() {
        return Err("homeassistant: token is required".into());
    }
    let disable_tls = bool_true(q("disabletls"), false);
    let scheme = if disable_tls { "http" } else { "https" };
    let port = url.port().unwrap_or(if disable_tls { 8123 } else { 443 });
    let service = q("service").filter(|v| !v.is_empty());
    let (domain, action): (String, String) = match service {
        None => ("persistent_notification".to_string(), "create".to_string()),
        Some(service) => {
            if let Some((domain, action)) = service.split_once('.') {
                (domain.to_string(), action.to_string())
            } else {
                ("notify".to_string(), service)
            }
        }
    };
    let base_path = url.path().trim_end_matches('/');
    let path = if base_path.is_empty() || base_path == "/" {
        format!("/api/services/{domain}/{action}")
    } else {
        format!("{base_path}/api/services/{domain}/{action}")
    };
    let target =
        Url::parse(&format!("{scheme}://{host}:{port}{path}")).map_err(|e| e.to_string())?;
    let mut payload = Map::new();
    payload.insert("message".into(), Value::String(message.to_string()));
    if let Some(title) = q("title").filter(|v| !v.is_empty()) {
        payload.insert("title".into(), Value::String(title));
    }
    if domain == "persistent_notification" && action == "create" {
        if let Some(nid) = q("nid").filter(|v| !v.is_empty()) {
            payload.insert("notification_id".into(), Value::String(nid));
        }
    } else {
        let targets = split_csv(q("targets"));
        if !targets.is_empty() {
            payload.insert("target".into(), json!(targets));
        }
    }
    let headers = vec![("Authorization".into(), format!("Bearer {token}"))];
    Ok(vec![json_send(target, &Value::Object(payload), headers)])
}

fn build_ifttt(
    url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    let webhook_id = url.host_str().unwrap_or("").to_string();
    if webhook_id.is_empty() {
        return Err("ifttt: webhook key is required".into());
    }
    let events = split_csv(q("events"));
    if events.is_empty() {
        return Err("ifttt: at least one event is required".into());
    }
    let title = q("title").unwrap_or_default();
    let mut values = [
        q("value1").unwrap_or_default(),
        q("value2").unwrap_or_default(),
        q("value3").unwrap_or_default(),
    ];
    let message_value = q("messagevalue")
        .and_then(|v| v.parse::<u8>().ok())
        .unwrap_or(2);
    let title_value = q("titlevalue")
        .and_then(|v| v.parse::<u8>().ok())
        .unwrap_or(0);
    if (1..=3).contains(&message_value) {
        values[(message_value - 1) as usize] = message.to_string();
    }
    if (1..=3).contains(&title_value) {
        values[(title_value - 1) as usize] = title;
    }
    let mut sends = Vec::new();
    for event in events {
        let target = Url::parse(&format!(
            "https://maker.ifttt.com/trigger/{}/with/key/{}",
            encode_segment(&event),
            encode_segment(&webhook_id)
        ))
        .map_err(|e| e.to_string())?;
        let payload = json!({
            "value1": values[0],
            "value2": values[1],
            "value3": values[2]
        });
        sends.push(json_send(target, &payload, Vec::new()));
    }
    Ok(sends)
}

fn build_join(
    _url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    let api_key = _url.password().unwrap_or("").to_string();
    if api_key.is_empty() {
        return Err("join: API key is required".into());
    }
    let devices = split_csv(q("devices"));
    if devices.is_empty() {
        return Err("join: devices are required".into());
    }
    let mut target = Url::parse("https://joinjoaomgcd.appspot.com/_ah/api/messaging/v1/sendPush")
        .map_err(|e| e.to_string())?;
    {
        let mut query = target.query_pairs_mut();
        query.append_pair("deviceIds", &devices.join(","));
        query.append_pair("apikey", &api_key);
        query.append_pair("text", message);
        if let Some(title) = q("title").filter(|v| !v.is_empty()) {
            query.append_pair("title", &title);
        }
        if let Some(icon) = q("icon").filter(|v| !v.is_empty()) {
            query.append_pair("icon", &icon);
        }
    }
    Ok(vec![send(
        target,
        Method::POST,
        "text/plain",
        Vec::new(),
        Vec::new(),
    )])
}

fn build_pushbullet(
    url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    let token = url.host_str().unwrap_or("").to_string();
    if token.is_empty() {
        return Err("pushbullet: access token is required".into());
    }
    let mut targets: Vec<String> = url
        .path()
        .trim_matches('/')
        .split('/')
        .filter(|v| !v.is_empty())
        .map(ToString::to_string)
        .collect();
    if !url.fragment().unwrap_or("").is_empty() {
        targets.push(url.fragment().unwrap_or("").to_string());
    }
    if targets.is_empty() {
        targets.push(String::new());
    }
    let title = q("title").unwrap_or_else(|| "Shoutrrr notification".into());
    let target = Url::parse("https://api.pushbullet.com/v2/pushes").map_err(|e| e.to_string())?;
    let headers = vec![("Access-Token".into(), token)];
    let mut sends = Vec::new();
    for target_name in targets {
        let (email, channel, device) = if let Some(channel) = target_name.strip_prefix('#') {
            (String::new(), channel.to_string(), String::new())
        } else if target_name.contains('@') && target_name.contains('.') {
            (target_name, String::new(), String::new())
        } else {
            (String::new(), String::new(), target_name)
        };
        let payload = json!({
            "type": "note",
            "title": title,
            "body": message,
            "email": email,
            "channel_tag": channel,
            "device_iden": device
        });
        sends.push(json_send(target.clone(), &payload, headers.clone()));
    }
    Ok(sends)
}

fn decode_hex_32(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 {
        return Err(format!(
            "invalid Pushover encryption key: got {} hex characters, want 64",
            value.len()
        ));
    }
    let mut key = [0u8; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        let start = i * 2;
        *byte = u8::from_str_radix(&value[start..start + 2], 16)
            .map_err(|e| format!("invalid Pushover encryption key: {e}"))?;
    }
    Ok(key)
}

fn encrypt_pushover_field(plaintext: &str, key: &[u8; 32]) -> Result<String, String> {
    use aes::Aes256;
    use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use hmac::Mac;
    use std::io::Write;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(plaintext.as_bytes())
        .map_err(|e| format!("Pushover encryption failed: gzip: {e}"))?;
    let mut compressed = encoder
        .finish()
        .map_err(|e| format!("Pushover encryption failed: gzip: {e}"))?;
    let pad_len = 16 - (compressed.len() % 16);
    compressed.extend(std::iter::repeat_n(pad_len as u8, pad_len));
    let iv: [u8; 16] = rand::random();
    let cipher = Aes256::new(&Array::from(*key));
    let mut prev = iv;
    let mut ciphertext = Vec::with_capacity(compressed.len());
    for chunk in compressed.as_chunks::<16>().0 {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ prev[i];
        }
        let mut arr = Array::from(block);
        cipher.encrypt_block(&mut arr);
        let out: [u8; 16] = arr.into();
        ciphertext.extend_from_slice(&out);
        prev = out;
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|e| e.to_string())?;
    mac.update(&iv);
    mac.update(&ciphertext);
    let tag = mac.finalize().into_bytes();
    let mut payload = Vec::with_capacity(16 + ciphertext.len() + 32);
    payload.extend_from_slice(&iv);
    payload.extend_from_slice(&ciphertext);
    payload.extend_from_slice(&tag);
    Ok(base64_encode(&payload))
}

fn build_pushover(
    url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    if message.is_empty() {
        return Err("pushover: message is required".into());
    }
    let user = url.host_str().unwrap_or("").to_string();
    let token = url.password().unwrap_or("").to_string();
    let (user, token) = if user.is_empty() {
        (url.username().to_string(), token)
    } else {
        (user, token)
    };
    if user.is_empty() || token.is_empty() {
        return Err("pushover: user and token are required".into());
    }
    let target =
        Url::parse("https://api.pushover.net/1/messages.json").map_err(|e| e.to_string())?;
    let encryption_key = q("encryptionkey")
        .or_else(|| q("key"))
        .filter(|v| !v.is_empty());
    let key = match encryption_key.as_deref() {
        Some(value) => Some(decode_hex_32(value)?),
        None => None,
    };
    let encrypted_message = match key.as_ref() {
        Some(key) => encrypt_pushover_field(message, key)?,
        None => message.to_string(),
    };
    let mut pairs = vec![
        ("device".into(), split_csv(q("devices")).join(",")),
        ("user".into(), user),
        ("token".into(), token),
        ("message".into(), encrypted_message),
    ];
    if let Some(title) = q("title").filter(|v| !v.is_empty()) {
        let title = match key.as_ref() {
            Some(key) => encrypt_pushover_field(&title, key)?,
            None => title,
        };
        pairs.push(("title".into(), title));
    }
    if key.is_some() {
        pairs.push(("encrypted".into(), "1".into()));
    }
    let priority = q("priority")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    pairs.push(("priority".into(), priority.to_string()));
    if priority == 2 {
        let retry = q("retry")
            .and_then(|v| parse_duration_seconds(&v))
            .unwrap_or(900);
        let expire = q("expire")
            .and_then(|v| parse_duration_seconds(&v))
            .unwrap_or(3600);
        pairs.push(("retry".into(), retry.to_string()));
        pairs.push(("expire".into(), expire.to_string()));
    }
    if let Some(timestamp) = q("timestamp")
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|v| *v > 0)
    {
        pairs.push(("timestamp".into(), timestamp.to_string()));
    }
    Ok(vec![form_send(target, &pairs, Vec::new())])
}

fn parse_duration_seconds(raw: &str) -> Option<i64> {
    let raw = raw.trim();
    if let Ok(seconds) = raw.parse::<i64>() {
        return Some(seconds);
    }
    let (number, suffix) =
        raw.split_at(raw.find(|c: char| !c.is_ascii_digit()).unwrap_or(raw.len()));
    let value = number.parse::<i64>().ok()?;
    let multiplier = match suffix.trim() {
        "s" | "sec" | "secs" | "second" | "seconds" => 1,
        "m" | "min" | "mins" | "minute" | "minutes" => 60,
        "h" | "hr" | "hrs" | "hour" | "hours" => 3600,
        _ => return None,
    };
    Some(value * multiplier)
}

fn build_signalgrid(
    _url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    let client_key = _url.username().to_string();
    let channel = _url.host_str().unwrap_or("").to_string();
    if client_key.is_empty() || channel.is_empty() {
        return Err("signalgrid: client key and channel are required".into());
    }
    let target = Url::parse("https://api.signalgrid.co/v1/push").map_err(|e| e.to_string())?;
    let mut pairs = vec![
        ("client_key".into(), client_key),
        ("channel".into(), channel),
        ("body".into(), message.to_string()),
        ("type".into(), normalize_signalgrid_type(q("type")).into()),
    ];
    if let Some(title) = q("title").filter(|v| !v.is_empty()) {
        pairs.push(("title".into(), title));
    }
    if bool_true(q("critical"), false) {
        pairs.push(("critical".into(), "true".into()));
    }
    Ok(vec![form_send(target, &pairs, Vec::new())])
}

fn normalize_signalgrid_type(value: Option<String>) -> &'static str {
    match value.unwrap_or_default().to_ascii_lowercase().as_str() {
        "crit" | "critical" => "CRIT",
        "warn" | "warning" => "WARN",
        "success" => "SUCCESS",
        _ => "INFO",
    }
}

fn build_notifiarr(
    url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    let api_key = q("apikey")
        .or_else(|| url.host_str().map(ToString::to_string))
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "API key missing from config".to_string())?;
    if message.is_empty() {
        return Err("message is empty".into());
    }
    let name = q("name")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "Shoutrrr".into());
    let channel = q("channel").unwrap_or_default();
    let color = q("color").unwrap_or_default();
    let thumbnail = q("thumbnail").unwrap_or_default();
    let image = q("image").unwrap_or_default();
    let has_discord =
        !channel.is_empty() || !color.is_empty() || !thumbnail.is_empty() || !image.is_empty();
    if !has_discord {
        return Err("no Discord fields present".into());
    }
    let mut discord = Map::new();
    if !channel.is_empty() {
        let channel_id: i64 = channel
            .parse()
            .map_err(|_| format!("invalid channel ID format '{channel}'"))?;
        discord.insert("ids".into(), json!({"channel": channel_id}));
    }
    if !color.is_empty() {
        discord.insert("color".into(), Value::String(color));
    }
    if !thumbnail.is_empty() || !image.is_empty() {
        discord.insert(
            "images".into(),
            json!({"thumbnail": thumbnail, "image": image}),
        );
    }
    discord.insert("text".into(), json!({"description": message}));
    let payload = json!({
        "discord": Value::Object(discord),
        "notification": {"name": name}
    });
    let target = Url::parse(&format!(
        "https://notifiarr.com/api/v1/notification/passthrough/{}",
        encode_segment(&api_key)
    ))
    .map_err(|e| e.to_string())?;
    let headers = vec![("Accept".into(), "application/json".into())];
    Ok(vec![json_send(target, &payload, headers)])
}

fn build_twilio(
    url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    let account_sid = url.username().to_string();
    let auth_token = url.password().unwrap_or("").to_string();
    let from = url.host_str().unwrap_or("").to_string();
    if account_sid.is_empty() || auth_token.is_empty() || from.is_empty() {
        return Err("twilio: account SID, auth token and sender are required".into());
    }
    let mut to_numbers: Vec<String> = url
        .path()
        .trim_matches('/')
        .split('/')
        .filter(|v| !v.is_empty())
        .map(normalize_phone)
        .collect();
    to_numbers.retain(|v| !v.is_empty());
    if to_numbers.is_empty() {
        return Err("twilio: recipient numbers are required".into());
    }
    let title = q("title").unwrap_or_default();
    let body = title_line(Some(&title), message);
    if body.is_empty() {
        return Err("twilio: message is required".into());
    }
    if body.chars().count() > 1600 {
        return Err("twilio: message exceeds 1600 characters".into());
    }
    let api_key = q("apikey").filter(|v| !v.is_empty());
    let auth_user = api_key.as_deref().unwrap_or(&account_sid);
    let target = Url::parse(&format!(
        "https://api.twilio.com/2010-04-01/Accounts/{account_sid}/Messages.json"
    ))
    .map_err(|e| e.to_string())?;
    let headers = vec![(
        "Authorization".into(),
        basic_auth_header(auth_user, &auth_token),
    )];
    let sender_key = if from.starts_with("MG") {
        "MessagingServiceSid"
    } else {
        "From"
    };
    let mut sends = Vec::new();
    for to in to_numbers {
        let pairs = vec![
            ("To".into(), to),
            (sender_key.into(), normalize_sender(&from)),
            ("Body".into(), body.clone()),
        ];
        sends.push(form_send(target.clone(), &pairs, headers.clone()));
    }
    Ok(sends)
}

fn normalize_phone(value: &str) -> String {
    value
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '(' | ')' | '.'))
        .collect()
}

fn normalize_sender(value: &str) -> String {
    if value.chars().any(|c| c.is_ascii_alphabetic()) && !value.starts_with("MG") {
        value.to_string()
    } else {
        normalize_phone(value)
    }
}

fn build_signal(
    url: &Url,
    message: &str,
    q: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<HttpSend>, String> {
    let host = url
        .host_str()
        .filter(|v| !v.is_empty())
        .unwrap_or("localhost");
    let port = url.port().unwrap_or(8080);
    let segments: Vec<String> = url
        .path()
        .trim_matches('/')
        .split('/')
        .filter(|v| !v.is_empty())
        .map(ToString::to_string)
        .collect();
    if segments.len() < 2 {
        return Err("signal: source and at least one recipient are required".into());
    }
    let source = segments[0].clone();
    let mut recipients: Vec<String> = segments[1..].to_vec();
    if let Some(extra) = q("recipients").or_else(|| q("to")) {
        recipients.extend(split_csv(Some(extra)));
    }
    recipients = recipients
        .into_iter()
        .map(|r| r.strip_prefix("u:").unwrap_or(&r).to_string())
        .filter(|r| !r.is_empty())
        .collect();
    if recipients.is_empty() {
        return Err("signal: recipients are required".into());
    }
    let disable_tls = bool_true(q("disabletls"), false);
    let scheme = if disable_tls { "http" } else { "https" };
    let target =
        Url::parse(&format!("{scheme}://{host}:{port}/v2/send")).map_err(|e| e.to_string())?;
    let title = q("title").unwrap_or_default();
    let text = if title.is_empty() {
        message.to_string()
    } else if q("textmode").or_else(|| q("text_mode")).as_deref() == Some("styled") {
        format!("**{title}**\n{message}")
    } else {
        format!("{title}\n{message}")
    };
    let mut payload = Map::new();
    payload.insert("message".into(), Value::String(text));
    payload.insert("number".into(), Value::String(source));
    payload.insert("recipients".into(), json!(recipients));
    if let Some(text_mode) = q("textmode")
        .or_else(|| q("text_mode"))
        .filter(|v| !v.is_empty())
    {
        payload.insert("text_mode".into(), Value::String(text_mode));
    }
    if !bool_true(q("notifyself"), true) {
        payload.insert("notify_self".into(), Value::Bool(false));
    }
    if let Some(attachments) = q("attachments").filter(|v| !v.is_empty()) {
        let list: Vec<String> = attachments
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToString::to_string)
            .collect();
        if !list.is_empty() {
            payload.insert("base64_attachments".into(), json!(list));
        }
    }
    let mut headers = Vec::new();
    if let Some(token) = q("token").or_else(|| q("apikey")).filter(|v| !v.is_empty()) {
        headers.push(("Authorization".into(), format!("Bearer {token}")));
    } else if !url.username().is_empty() {
        headers.push((
            "Authorization".into(),
            basic_auth_header(url.username(), url.password().unwrap_or("")),
        ));
    }
    Ok(vec![json_send(target, &Value::Object(payload), headers)])
}

/// Send requests through the given client.
pub async fn send_requests(client: &Client, requests: Vec<HttpSend>) -> Result<(), String> {
    for request in requests {
        send_one(client, request).await?;
    }
    Ok(())
}

pub async fn send_one(client: &Client, request: HttpSend) -> Result<(), String> {
    let mut builder = client
        .request(request.method, request.url)
        .body(request.body)
        .header(reqwest::header::CONTENT_TYPE, request.content_type);
    for (key, value) in request.headers {
        builder = builder.header(key, value);
    }
    let response = builder.send().await.map_err(|e| {
        let text = e.without_url().to_string();
        if text.contains(crate::notifications::ERR_INTERNAL) {
            crate::notifications::ERR_INTERNAL.to_string()
        } else {
            text
        }
    })?;
    if response.status().as_u16() >= 400 {
        return Err(format!(
            "notification endpoint returned status {}",
            response.status().as_u16()
        ));
    }
    Ok(())
}

/// Send a Matrix notification: password login or access token, optional room
/// alias resolution, then one `m.room.message` event per room.
pub async fn send_matrix(client: &Client, url: &Url, message: &str) -> Result<(), String> {
    let host = url
        .host_str()
        .ok_or_else(|| "matrix: host is required".to_string())?;
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let disable_tls = bool_true(qget(url, "disabletls"), false);
    let scheme = if disable_tls { "http" } else { "https" };
    let base = format!("{scheme}://{host}{port}");
    let access_token = if url.username().is_empty() {
        url.password().unwrap_or("").to_string()
    } else {
        let login_url =
            Url::parse(&format!("{base}/_matrix/client/v3/login")).map_err(|e| e.to_string())?;
        let payload = json!({
            "type": "m.login.password",
            "identifier": {"type": "m.id.user", "user": url.username()},
            "password": url.password().unwrap_or("")
        });
        let body_bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
        let response = client
            .post(login_url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body_bytes)
            .send()
            .await
            .map_err(|e| e.without_url().to_string())?;
        if response.status().as_u16() >= 400 {
            return Err(format!(
                "matrix login returned status {}",
                response.status().as_u16()
            ));
        }
        let body_text = response.text().await.map_err(|e| e.to_string())?;
        let body: Value = serde_json::from_str(&body_text).map_err(|e| e.to_string())?;
        body.get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| "matrix login response missing access_token".to_string())?
            .to_string()
    };
    if access_token.is_empty() {
        return Err("matrix: password or access token is required".into());
    }
    let auth = format!("Bearer {access_token}");
    let mut rooms = split_csv(qget(url, "rooms").or_else(|| qget(url, "room")));
    if rooms.is_empty() {
        let rooms_url = Url::parse(&format!("{base}/_matrix/client/v3/joined_rooms"))
            .map_err(|e| e.to_string())?;
        let response = client
            .get(rooms_url)
            .header("Authorization", &auth)
            .send()
            .await
            .map_err(|e| e.without_url().to_string())?;
        if response.status().as_u16() >= 400 {
            return Err(format!(
                "matrix joined rooms returned status {}",
                response.status().as_u16()
            ));
        }
        let body_text = response.text().await.map_err(|e| e.to_string())?;
        let body: Value = serde_json::from_str(&body_text).map_err(|e| e.to_string())?;
        rooms = body
            .get("joined_rooms")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();
    }
    let mut room_ids = Vec::new();
    for mut room in rooms {
        room = room.trim().to_string();
        if room.is_empty() {
            continue;
        }
        if room.starts_with('!') {
            room_ids.push(room);
            continue;
        }
        if !room.starts_with('#') {
            room = format!("#{room}");
        }
        let lookup = Url::parse(&format!(
            "{base}/_matrix/client/v3/directory/room/{}",
            encode_segment(&room)
        ))
        .map_err(|e| e.to_string())?;
        let response = client
            .get(lookup)
            .header("Authorization", &auth)
            .send()
            .await
            .map_err(|e| e.without_url().to_string())?;
        if response.status().as_u16() >= 400 {
            return Err(format!(
                "matrix room lookup returned status {}",
                response.status().as_u16()
            ));
        }
        let body_text = response.text().await.map_err(|e| e.to_string())?;
        let body: Value = serde_json::from_str(&body_text).map_err(|e| e.to_string())?;
        if let Some(room_id) = body.get("room_id").and_then(Value::as_str) {
            room_ids.push(room_id.to_string());
        }
    }
    let title = qget(url, "title").unwrap_or_default();
    let text = if title.is_empty() {
        message.to_string()
    } else {
        format!("{title}\n\n{message}")
    };
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    for (index, room_id) in room_ids.iter().enumerate() {
        let txn = format!("{started}-{index}");
        let send_url = Url::parse(&format!(
            "{base}/_matrix/client/v3/rooms/{}/send/m.room.message/{}",
            encode_segment(room_id),
            encode_segment(&txn)
        ))
        .map_err(|e| e.to_string())?;
        let payload = json!({"msgtype": "m.text", "body": text});
        let body_bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
        let response = client
            .put(send_url)
            .header("Authorization", &auth)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body_bytes)
            .send()
            .await
            .map_err(|e| e.without_url().to_string())?;
        if response.status().as_u16() >= 400 {
            return Err(format!(
                "matrix send returned status {}",
                response.status().as_u16()
            ));
        }
    }
    Ok(())
}

pub fn is_matrix_url(raw_url: &str) -> bool {
    raw_url
        .split_once(':')
        .map(|(scheme, _)| scheme == "matrix")
        .unwrap_or(false)
}

pub fn is_smtp_url(raw_url: &str) -> bool {
    raw_url
        .split_once(':')
        .map(|(scheme, _)| scheme == "smtp")
        .unwrap_or(false)
}

pub fn is_mqtt_url(raw_url: &str) -> bool {
    raw_url
        .split_once(':')
        .map(|(scheme, _)| scheme == "mqtt" || scheme == "mqtts")
        .unwrap_or(false)
}

pub fn is_xmpp_url(raw_url: &str) -> bool {
    raw_url
        .split_once(':')
        .map(|(scheme, _)| scheme == "xmpp" || scheme == "xmpps")
        .unwrap_or(false)
}

/// Send one MQTT publish using the broker settings encoded in the Shoutrrr URL.
pub async fn send_mqtt(raw_url: &str, message: &str) -> Result<(), String> {
    use rumqttc::{AsyncClient, Event, MqttOptions, Outgoing, Packet, QoS, Transport};

    let url = parse_provider_url(raw_url)?;
    let scheme = url.scheme().to_string();
    let q = |key: &str| qget(&url, key);
    let disable_tls = match q("disabletls") {
        Some(v) => bool_true(Some(v), scheme != "mqtts"),
        None => scheme != "mqtts",
    };
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .unwrap_or("localhost")
        .to_string();
    let port = url.port().unwrap_or(if disable_tls { 1883 } else { 8883 });
    let topic = url
        .path()
        .strip_prefix('/')
        .unwrap_or(url.path())
        .to_string();
    if topic.is_empty() {
        return Err("mqtt: topic is required".into());
    }
    if url.fragment().is_some() || topic.contains('+') || topic.contains('#') {
        return Err("mqtt: topic must not contain wildcards".into());
    }
    if topic.len() > 65535 {
        return Err("mqtt: topic is too long".into());
    }
    let qos_number: u8 = match q("qos") {
        None => 0,
        Some(v) => match v.trim() {
            "0" => 0,
            "1" => 1,
            "2" => 2,
            other => return Err(format!("mqtt: invalid QoS: {other}")),
        },
    };
    let qos = match qos_number {
        0 => QoS::AtMostOnce,
        1 => QoS::AtLeastOnce,
        _ => QoS::ExactlyOnce,
    };
    let retained = bool_true(q("retained"), false);
    let clean_session = bool_true(q("cleansession"), true);
    let client_id = q("clientid")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| format!("shoutrrr{}", crate::util::random_id(12)));

    let mut options = MqttOptions::new(client_id, host, port);
    options.set_keep_alive(Duration::from_secs(20));
    options.set_clean_session(clean_session);
    let username = url.username().to_string();
    let password = url.password().unwrap_or("").to_string();
    if !username.is_empty() || !password.is_empty() {
        options.set_credentials(username, password);
    }
    if !disable_tls {
        let _ =
            rumqttc::tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
        options.set_transport(Transport::tls_with_default_config());
    }

    let (client, mut eventloop) = AsyncClient::new(options, 10);
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match eventloop.poll().await {
                Ok(Event::Incoming(Packet::ConnAck(_))) => break,
                Ok(_) => {}
                Err(err) => return Err(format!("mqtt: connection failed: {err}")),
            }
        }
        client
            .publish(&topic, qos, retained, message.as_bytes().to_vec())
            .await
            .map_err(|e| format!("mqtt: publish failed: {e}"))?;
        loop {
            match eventloop.poll().await {
                Ok(Event::Outgoing(Outgoing::Publish(id))) => {
                    if qos_number == 0 {
                        break;
                    }
                    let _ = id;
                }
                Ok(Event::Incoming(Packet::PubAck(_))) if qos_number == 1 => break,
                Ok(Event::Incoming(Packet::PubComp(_))) if qos_number == 2 => break,
                Ok(_) => {}
                Err(err) => return Err(format!("mqtt: publish failed: {err}")),
            }
        }
        let _ = client.disconnect().await;
        Ok(())
    })
    .await
    .map_err(|_| "mqtt: timed out".to_string())?
}

/// Send an XMPP chat and/or MUC notification using tokio-xmpp.
pub async fn send_xmpp(raw_url: &str, message: &str) -> Result<(), String> {
    use futures::StreamExt;
    use tokio_xmpp::connect::{
        DirectTlsServerConnector, DnsConfig, StartTlsServerConnector, TcpServerConnector,
    };
    use tokio_xmpp::parsers::{
        jid::{BareJid, Jid},
        message::{Lang, Message as XmppMessage},
        muc::Muc,
        presence::Presence,
    };
    use tokio_xmpp::xmlstream::Timeouts;
    use tokio_xmpp::{Client, Event};

    let _ = tokio_xmpp::rustls::crypto::aws_lc_rs::default_provider().install_default();
    let url = parse_provider_url(raw_url)?;
    let scheme = url.scheme().to_string();
    let q = |key: &str| qget(&url, key);
    let host = url
        .host_str()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "xmpp: host is required".to_string())?
        .to_string();
    let user = url.username().to_string();
    if user.is_empty() {
        return Err("xmpp: user is required".into());
    }
    let password = url.password().unwrap_or("").to_string();
    if password.is_empty() {
        return Err("xmpp: password is required".into());
    }
    let port = url
        .port()
        .unwrap_or(if scheme == "xmpps" { 5223 } else { 5222 });
    let disable_tls = bool_true(q("disabletls"), false);
    if disable_tls && scheme == "xmpps" {
        return Err("xmpp: disabletls is not allowed with xmpps".into());
    }
    let to = split_csv(q("to"));
    let rooms = split_csv(q("rooms"));
    if to.is_empty() && rooms.is_empty() {
        return Err("xmpp: at least one recipient or room is required".into());
    }
    let jid_text = if user.contains('@') {
        user
    } else {
        format!("{user}@{host}")
    };
    let jid =
        BareJid::from_str(&jid_text).map_err(|e| format!("xmpp: invalid JID {jid_text}: {e}"))?;
    let localpart = jid_text.split('@').next().unwrap_or("shoutrrr").to_string();
    let nick = q("nick").filter(|v| !v.is_empty()).unwrap_or(localpart);
    let room_password = q("roompassword");
    let dns = DnsConfig::no_srv(&host, port);
    let timeouts = Timeouts::default();
    let mut client = if scheme == "xmpps" {
        Client::new_with_connector(
            jid.clone(),
            password,
            DirectTlsServerConnector::from(dns),
            timeouts,
        )
    } else if disable_tls {
        Client::new_with_connector(
            jid.clone(),
            password,
            TcpServerConnector::from(dns),
            timeouts,
        )
    } else {
        Client::new_with_connector(
            jid.clone(),
            password,
            StartTlsServerConnector::from(dns),
            timeouts,
        )
    };
    let online = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(event) = client.next().await {
            match event {
                Event::Online { .. } => return Ok(()),
                Event::Disconnected(err) => return Err(format!("xmpp: disconnected: {err}")),
                Event::Stanza(_) => {}
            }
        }
        Err("xmpp: connection closed".to_string())
    })
    .await
    .map_err(|_| "xmpp: timed out connecting".to_string())?;
    online?;
    client
        .send_stanza(Presence::available().into())
        .await
        .map_err(|e| format!("xmpp: sending presence failed: {e}"))?;
    let title = q("title").unwrap_or_default();
    let body = title_line(Some(&title), message);
    for target in to {
        let to_jid =
            Jid::from_str(&target).map_err(|e| format!("xmpp: invalid recipient {target}: {e}"))?;
        let stanza = XmppMessage::new(Some(to_jid)).with_body(Lang::from(""), body.clone());
        client
            .send_stanza(stanza.into())
            .await
            .map_err(|e| format!("xmpp: sending message failed: {e}"))?;
    }
    for room in rooms {
        let room_jid =
            Jid::from_str(&room).map_err(|e| format!("xmpp: invalid room {room}: {e}"))?;
        let full_room = Jid::from_str(&format!("{room}/{nick}"))
            .map_err(|e| format!("xmpp: invalid room nickname: {e}"))?;
        let mut join = Muc::new();
        if let Some(password) = room_password.as_ref() {
            join = join.with_password(password.clone());
        }
        let presence = Presence::available()
            .with_to(full_room.clone())
            .with_payload(join);
        client
            .send_stanza(presence.into())
            .await
            .map_err(|e| format!("xmpp: joining room failed: {e}"))?;
        tokio::time::sleep(Duration::from_millis(150)).await;
        let stanza = XmppMessage::new_with_type(
            tokio_xmpp::parsers::message::MessageType::Groupchat,
            Some(room_jid),
        )
        .with_body(Lang::from(""), body.clone());
        client
            .send_stanza(stanza.into())
            .await
            .map_err(|e| format!("xmpp: sending room message failed: {e}"))?;
        let leave =
            Presence::new(tokio_xmpp::parsers::presence::Type::Unavailable).with_to(full_room);
        let _ = client.send_stanza(leave.into()).await;
    }
    let _ = client.send_end().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_ntfy_and_twilio_helpers() {
        assert_eq!(
            normalize_ntfy_priority(Some("high".into())),
            Some("4".into())
        );
        assert_eq!(normalize_ntfy_priority(Some("3".into())), Some("3".into()));
        assert_eq!(normalize_phone("+1 (555) 123-4567"), "+15551234567");
        assert_eq!(parse_duration_seconds("15m"), Some(900));
        assert_eq!(parse_duration_seconds("3600"), Some(3600));
        assert!(decode_hex_32("abcd").is_err());
        let key = [7u8; 32];
        let encrypted = encrypt_pushover_field("hello", &key).unwrap();
        assert!(!encrypted.is_empty());
        let raw = base64_decode(&encrypted).unwrap();
        assert_eq!(raw.len() % 16, 0);
        assert!(raw.len() >= 16 + 16 + 32);
    }

    #[test]
    fn builds_provider_requests() {
        let requests = build_requests(
            "telegram://123:secret@telegram?chats=1:2,@chan&title=Alert",
            "Body",
        )
        .unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].url.as_str(),
            "https://api.telegram.org/bot123:secret/sendMessage"
        );
        let body: Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["chat_id"], "1");
        assert_eq!(body["message_thread_id"], 2);
        assert_eq!(body["text"], "Alert\nBody");
        let body: Value = serde_json::from_slice(&requests[1].body).unwrap();
        assert_eq!(body["chat_id"], "@chan");

        let requests = build_requests("gotify://host/gotify/token?title=Hi", "Body").unwrap();
        assert_eq!(requests[0].url.as_str(), "https://host/gotify/message");
        assert!(
            requests[0]
                .headers
                .iter()
                .any(|(k, v)| k == "X-Gotify-Key" && v == "token")
        );
        let body: Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["title"], "Hi");
        assert_eq!(body["message"], "Body");

        let requests = build_requests("bark://:key@host?title=Hi", "Body").unwrap();
        assert_eq!(requests[0].url.as_str(), "https://host/push");
        let body: Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["device_key"], "key");
        assert_eq!(body["body"], "Body");

        let requests = build_requests(
            "slack://hook:AAAAAAAAA-BBBBBBBBB-123456789123456789123456789@webhook",
            "line1\nline2",
        )
        .unwrap();
        assert_eq!(
            requests[0].url.as_str(),
            "https://hooks.slack.com/services/AAAAAAAAA/BBBBBBBBB/123456789123456789123456789"
        );
        let body: Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["attachments"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn builds_more_provider_requests() {
        let requests =
            build_requests("opsgenie:///key?title=Title&priority=p1", "long body").unwrap();
        assert_eq!(
            requests[0].url.as_str(),
            "https://api.opsgenie.com/v2/alerts"
        );
        assert_eq!(requests[0].headers[0].1, "GenieKey key");
        let body: Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["message"], "Title");
        assert_eq!(body["priority"], "P1");
        assert_eq!(body["description"], "long body");

        let requests = build_requests(
            "pagerduty:///0123456789abcdef0123456789abcdef?title=Disk&severity=critical",
            "disk full",
        )
        .unwrap();
        assert_eq!(
            requests[0].url.as_str(),
            "https://events.pagerduty.com/v2/enqueue"
        );
        let body: Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["event_action"], "trigger");
        assert_eq!(body["payload"]["summary"], "Disk");
        assert_eq!(body["payload"]["custom_details"]["message"], "disk full");

        let requests = build_requests(
            "ifttt://webhookkey?events=one,two&value1=A&messagevalue=3&titlevalue=2&title=Alert",
            "Hello",
        )
        .unwrap();
        assert_eq!(requests.len(), 2);
        let body: Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["value1"], "A");
        assert_eq!(body["value2"], "Alert");
        assert_eq!(body["value3"], "Hello");

        let requests = build_requests("wecom://key?mentioned_list=@all", "hi").unwrap();
        assert!(requests[0].url.as_str().contains("key=key"));
        let body: Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["text"]["mentioned_list"][0], "@all");
    }
    #[tokio::test]
    async fn mqtt_and_xmpp_url_validation_happens_before_network() {
        assert!(
            send_mqtt("mqtt://127.0.0.1/", "x")
                .await
                .unwrap_err()
                .contains("topic")
        );
        assert!(
            send_mqtt("mqtt://127.0.0.1/topic?qos=9", "x")
                .await
                .unwrap_err()
                .contains("QoS")
        );
        assert!(
            send_mqtt("mqtt://127.0.0.1/topic/#frag", "x")
                .await
                .unwrap_err()
                .contains("wildcards")
        );
        assert!(
            send_xmpp("xmpp://127.0.0.1/", "x")
                .await
                .unwrap_err()
                .contains("user")
        );
        assert!(
            send_xmpp("xmpp://user@127.0.0.1/?to=a@b", "x")
                .await
                .unwrap_err()
                .contains("password")
        );
        assert!(
            send_xmpp("xmpp://user:pass@127.0.0.1/", "x")
                .await
                .unwrap_err()
                .contains("recipient")
        );
        assert!(
            send_xmpp("xmpps://user:pass@127.0.0.1/?disabletls=yes&to=a@b", "x")
                .await
                .unwrap_err()
                .contains("not allowed")
        );
    }
}
