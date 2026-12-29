//! Minimal read-only Proxmox VE API client for guest details, ported from
//! `agent/pve/client.go` and `agent/proxmox.go`.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::cbor::Cbor;

const DEFAULT_URL: &str = "https://localhost:8006";
const API_PATH: &str = "/api2/json";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const DETAILS_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug)]
struct PveError {
    status: u16,
    message: String,
}

impl std::fmt::Display for PveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hint = match self.status {
            401 => " (check PROXMOX_TOKEN)",
            403 if self.message.contains(".Audit") => " (the token needs the PVEAuditor role on /)",
            _ => "",
        };
        write!(
            f,
            "proxmox api failed: {} {}{}",
            self.status, self.message, hint
        )
    }
}

struct PveClient {
    base_url: String,
    token: String,
    http: reqwest::Client,
}

impl PveClient {
    fn from_env() -> Result<Self, String> {
        let raw_token = crate::get_env("PROXMOX_TOKEN")
            .unwrap_or_default()
            .trim()
            .to_string();
        if raw_token.is_empty() {
            return Err("Proxmox is not configured".into());
        }
        let token = normalize_token(&raw_token)?;
        let base_url = normalize_url(crate::get_env("PROXMOX_URL").as_deref().unwrap_or(""))?;
        let insecure = crate::get_env("PROXMOX_INSECURE_TLS")
            .map(|v| !v.trim().eq_ignore_ascii_case("false"))
            .unwrap_or(true);
        let http = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .danger_accept_invalid_certs(insecure)
            .build()
            .map_err(|err| err.to_string())?;
        Ok(Self {
            base_url,
            token,
            http,
        })
    }

    async fn get(&self, path: &str) -> Result<Value, PveError> {
        let url = format!("{}{}", self.base_url, path);
        let response = self
            .http
            .get(&url)
            .header("Authorization", format!("PVEAPIToken={}", self.token))
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|err| PveError {
                status: 0,
                message: err.to_string(),
            })?;
        let status = response.status().as_u16();
        let body = response.text().await.unwrap_or_default();
        if status != 200 {
            let message = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| {
                    v.get("message")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                })
                .filter(|m| !m.trim().is_empty())
                .unwrap_or_else(|| body.trim().chars().take(200).collect::<String>());
            return Err(PveError {
                status,
                message: if message.is_empty() {
                    format!("HTTP {status}")
                } else {
                    message
                },
            });
        }
        let envelope: Value = serde_json::from_str(&body).map_err(|err| PveError {
            status,
            message: format!("decode response: {err}"),
        })?;
        Ok(envelope.get("data").cloned().unwrap_or(Value::Null))
    }

    async fn local_node(&self) -> Result<String, PveError> {
        let data = self.get("/cluster/status").await?;
        if let Some(items) = data.as_array() {
            for item in items {
                if item.get("type").and_then(Value::as_str) == Some("node")
                    && item.get("local").and_then(Value::as_i64) == Some(1)
                    && let Some(name) = item.get("name").and_then(Value::as_str)
                    && !name.is_empty()
                {
                    return Ok(name.to_string());
                }
            }
        }
        Err(PveError {
            status: 0,
            message: "proxmox api /cluster/status: no local node".into(),
        })
    }
}

fn normalize_token(raw: &str) -> Result<String, String> {
    let token = raw.trim().trim_start_matches("PVEAPIToken=");
    let invalid = || "invalid Proxmox API token: expected USER@REALM!TOKENID=SECRET".to_string();
    let (before_secret, secret) = token.split_once('=').ok_or_else(invalid)?;
    let (user_realm, token_id) = before_secret.split_once('!').ok_or_else(invalid)?;
    if secret.trim().is_empty()
        || token_id.trim().is_empty()
        || !user_realm.contains('@')
        || user_realm.trim().is_empty()
    {
        return Err(invalid());
    }
    Ok(token.to_string())
}

fn normalize_url(raw: &str) -> Result<String, String> {
    let mut raw = raw.trim().to_string();
    if raw.is_empty() {
        raw = DEFAULT_URL.to_string();
    }
    if !raw.contains("://") {
        raw = format!("https://{raw}");
    }
    let mut url = reqwest::Url::parse(&raw).map_err(|err| format!("invalid Proxmox URL: {err}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("invalid Proxmox URL scheme {:?}", url.scheme()));
    }
    if url.host_str().is_none() {
        return Err("invalid Proxmox URL: missing host".into());
    }
    let path = url.path().trim_end_matches('/').to_string();
    let path = path.strip_suffix(API_PATH).unwrap_or(&path);
    url.set_path(&format!("{path}{API_PATH}"));
    url.set_query(None);
    url.set_fragment(None);
    Ok(url.to_string().trim_end_matches('/').to_string())
}

fn json_to_cbor(value: &Value) -> Cbor {
    match value {
        Value::Null => Cbor::Null,
        Value::Bool(b) => Cbor::Bool(*b),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Cbor::Uint(u)
            } else if let Some(i) = n.as_i64() {
                Cbor::Int(i)
            } else {
                Cbor::Float(n.as_f64().unwrap_or(0.0))
            }
        }
        Value::String(s) => Cbor::Text(s.clone()),
        Value::Array(items) => Cbor::Array(items.iter().map(json_to_cbor).collect()),
        Value::Object(map) => Cbor::Map(
            map.iter()
                .map(|(k, v)| (Cbor::Text(k.clone()), json_to_cbor(v)))
                .collect(),
        ),
    }
}

fn redact_config(config: &mut Value) {
    if let Some(obj) = config.as_object_mut() {
        obj.remove("env");
        obj.remove("args");
        obj.retain(|key, _| !key.starts_with("lxc.environment"));
        if let Some(lxc) = obj.get_mut("lxc").and_then(Value::as_array_mut) {
            lxc.retain(|entry| {
                entry
                    .as_array()
                    .and_then(|pair| pair.first())
                    .and_then(Value::as_str)
                    .map(|key| !key.trim_start().starts_with("lxc.environment"))
                    .unwrap_or(true)
            });
            if lxc.is_empty() {
                obj.remove("lxc");
            }
        }
    }
}

async fn node_name(client: &PveClient) -> Result<String, String> {
    if let Some(node) = crate::get_env("PROXMOX_NODE")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
    {
        return Ok(node);
    }
    match client.local_node().await {
        Ok(node) => Ok(node),
        Err(err) => {
            let host = sysinfo::System::host_name().unwrap_or_default();
            let short = host.split('.').next().unwrap_or("").trim().to_string();
            if short.is_empty() {
                Err(format!(
                    "cannot determine Proxmox node name (set PROXMOX_NODE): {err}"
                ))
            } else {
                Ok(short)
            }
        }
    }
}

pub async fn guest_details(vmid: u32) -> Result<Cbor, String> {
    let client = PveClient::from_env()?;
    let fut = async {
        let node = node_name(&client).await?;
        let resources = client
            .get("/cluster/resources")
            .await
            .map_err(|e| e.to_string())?;
        let mut guest_type: Option<String> = None;
        if let Some(items) = resources.as_array() {
            for item in items {
                let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
                if !matches!(kind, "qemu" | "lxc") {
                    continue;
                }
                if item.get("node").and_then(Value::as_str) == Some(node.as_str())
                    && item.get("vmid").and_then(Value::as_u64) == Some(vmid as u64)
                {
                    guest_type = Some(kind.to_string());
                    break;
                }
            }
        }
        let Some(guest_type) = guest_type else {
            return Err(format!("guest {vmid} not found on node {node}"));
        };
        let base = format!("/nodes/{}/{}/{}", url_path_escape(&node), guest_type, vmid);
        let status = client
            .get(&format!("{base}/status/current"))
            .await
            .map_err(|e| e.to_string())?;
        let mut entries = vec![
            (0, Cbor::Text(guest_type.clone())),
            (1, json_to_cbor(&status)),
        ];
        match client.get(&format!("{base}/config")).await {
            Ok(mut config) => {
                redact_config(&mut config);
                entries.push((2, json_to_cbor(&config)));
            }
            Err(err) if err.status == 403 => {
                entries.push((3, Cbor::Text(err.to_string())));
            }
            Err(err) => return Err(err.to_string()),
        }
        Ok(Cbor::map(entries))
    };
    match tokio::time::timeout(DETAILS_TIMEOUT, fut).await {
        Ok(result) => result,
        Err(_) => Err("the Proxmox API did not respond in time".into()),
    }
}

fn url_path_escape(segment: &str) -> String {
    segment
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_tokens_and_urls() {
        assert_eq!(
            normalize_token("PVEAPIToken=user@pam!monitor=secret").unwrap(),
            "user@pam!monitor=secret"
        );
        assert!(normalize_token("bad").is_err());
        assert_eq!(
            normalize_url("https://localhost:8006/api2/json").unwrap(),
            "https://localhost:8006/api2/json"
        );
        assert_eq!(
            normalize_url("localhost:8006").unwrap(),
            "https://localhost:8006/api2/json"
        );
        assert!(normalize_url("ftp://localhost").is_err());
    }

    #[test]
    fn redacts_sensitive_config_keys() {
        let mut cfg = serde_json::json!({
            "hostname": "vm",
            "env": "SECRET=1",
            "args": "-secret",
            "lxc.environment": "A=B",
            "lxc": [["lxc.environment", "X=Y"], ["lxc.mount.entry", "ok"]]
        });
        redact_config(&mut cfg);
        assert!(cfg.get("env").is_none());
        assert!(cfg.get("args").is_none());
        assert!(cfg.get("lxc.environment").is_none());
        assert_eq!(cfg["lxc"].as_array().unwrap().len(), 1);
        assert_eq!(cfg["lxc"][0][0], "lxc.mount.entry");
    }
}

// ---------------------------------------------------------------------------
// Guest inventory and stats (CombinedData key 7 + Info keys 28/29)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct GuestRate {
    net_out: u64,
    net_in: u64,
    disk_read: u64,
    disk_write: u64,
    uptime: u64,
    net_io: [u64; 2],
    disk_io: [u64; 2],
    sampled_at: Instant,
}

#[derive(Clone, Debug)]
struct GuestStats {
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

static RESOURCE_CACHE: LazyLock<Mutex<Option<(Instant, Value)>>> =
    LazyLock::new(|| Mutex::new(None));
static NODE_CACHE: LazyLock<Mutex<Option<String>>> = LazyLock::new(|| Mutex::new(None));
static RATES: LazyLock<Mutex<HashMap<u64, GuestRate>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
type VmDiskCache = HashMap<u64, (u64, bool, Instant)>;
static VM_DISK_CACHE: LazyLock<Mutex<VmDiskCache>> = LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn is_configured() -> bool {
    crate::get_env("PROXMOX_TOKEN")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
}

fn json_number(value: Option<&Value>) -> f64 {
    match value {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(0.0),
        _ => 0.0,
    }
}

fn json_u64(value: Option<&Value>) -> u64 {
    let n = json_number(value);
    if n > 0.0 { n as u64 } else { 0 }
}

fn update_guest_rates(
    rates: &mut HashMap<u64, GuestRate>,
    guest: &mut GuestStats,
    info: &Value,
    now: Instant,
) {
    if guest.status != "running" {
        return;
    }
    let net_out = json_u64(info.get("netout"));
    let net_in = json_u64(info.get("netin"));
    let disk_read = json_u64(info.get("diskread"));
    let disk_write = json_u64(info.get("diskwrite"));
    let uptime = guest.uptime;
    if let Some(prev) = rates.get_mut(&guest.vmid) {
        let counters_reset = uptime < prev.uptime
            || net_out < prev.net_out
            || net_in < prev.net_in
            || disk_read < prev.disk_read
            || disk_write < prev.disk_write;
        if !counters_reset {
            let mut elapsed = (uptime - prev.uptime) as f64;
            if elapsed == 0.0 {
                if net_out == prev.net_out
                    && net_in == prev.net_in
                    && disk_read == prev.disk_read
                    && disk_write == prev.disk_write
                {
                    if now.duration_since(prev.sampled_at) >= Duration::from_secs(20) {
                        prev.net_io = [0, 0];
                        prev.disk_io = [0, 0];
                    }
                    guest.net_io = prev.net_io;
                    guest.disk_io = prev.disk_io;
                    return;
                }
                elapsed = now.duration_since(prev.sampled_at).as_secs_f64();
                if elapsed <= 0.0 {
                    guest.net_io = prev.net_io;
                    guest.disk_io = prev.disk_io;
                    return;
                }
            }
            let rate = |cur: u64, old: u64| ((cur - old) as f64 / elapsed) as u64;
            prev.net_io = [rate(net_out, prev.net_out), rate(net_in, prev.net_in)];
            prev.disk_io = [
                rate(disk_read, prev.disk_read),
                rate(disk_write, prev.disk_write),
            ];
            prev.net_out = net_out;
            prev.net_in = net_in;
            prev.disk_read = disk_read;
            prev.disk_write = disk_write;
            prev.uptime = uptime;
            prev.sampled_at = now;
            guest.net_io = prev.net_io;
            guest.disk_io = prev.disk_io;
            return;
        }
    }
    rates.insert(
        guest.vmid,
        GuestRate {
            net_out,
            net_in,
            disk_read,
            disk_write,
            uptime,
            net_io: [0, 0],
            disk_io: [0, 0],
            sampled_at: now,
        },
    );
}

fn parse_guests(
    resources: &Value,
    node: &str,
    host_cpus: f64,
    rates: &mut HashMap<u64, GuestRate>,
    now: Instant,
) -> Vec<GuestStats> {
    let Some(items) = resources.as_array() else {
        return Vec::new();
    };
    let mut guests = Vec::new();
    for item in items {
        let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
        if !matches!(kind, "qemu" | "lxc")
            || item.get("node").and_then(Value::as_str) != Some(node)
            || json_u64(item.get("template")) != 0
        {
            continue;
        }
        let vmid = json_u64(item.get("vmid"));
        if vmid == 0 {
            continue;
        }
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .filter(|n| !n.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("{kind} {vmid}"));
        let max_cpu = json_number(item.get("maxcpu"));
        let status = item
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let running = status == "running";
        let cpu_raw = json_number(item.get("cpu"));
        let mut guest = GuestStats {
            vmid,
            name,
            guest_type: kind.to_string(),
            status,
            cpu: if running && host_cpus > 0.0 {
                ((cpu_raw * max_cpu / host_cpus * 100.0).clamp(0.0, 100.0) * 100.0).round() / 100.0
            } else {
                0.0
            },
            max_cpu: (max_cpu * 100.0).round() / 100.0,
            mem: if running {
                json_u64(item.get("mem"))
            } else {
                0
            },
            max_mem: json_u64(item.get("maxmem")),
            disk: if running {
                json_u64(item.get("disk"))
            } else {
                0
            },
            max_disk: json_u64(item.get("maxdisk")),
            net_io: [0, 0],
            disk_io: [0, 0],
            uptime: if running {
                json_u64(item.get("uptime"))
            } else {
                0
            },
            tags: item
                .get("tags")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            ha_state: item
                .get("hastate")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        };
        update_guest_rates(rates, &mut guest, item, now);
        guests.push(guest);
    }
    guests
}

fn parse_disk_size(raw: &str) -> u64 {
    if raw.is_empty() {
        return 0;
    }
    let multiplier: f64 = match raw.as_bytes().last().copied() {
        Some(b'K') | Some(b'k') => (1u64 << 10) as f64,
        Some(b'M') | Some(b'm') => (1u64 << 20) as f64,
        Some(b'G') | Some(b'g') => (1u64 << 30) as f64,
        Some(b'T') | Some(b't') => (1u64 << 40) as f64,
        _ => 1.0,
    };
    let number = match raw.as_bytes().last().copied() {
        Some(b'K' | b'k' | b'M' | b'm' | b'G' | b'g' | b'T' | b't') => &raw[..raw.len() - 1],
        _ => raw,
    };
    let Ok(value) = number.parse::<f64>() else {
        return 0;
    };
    if value <= 0.0 {
        return 0;
    }
    (value * multiplier) as u64
}

fn vm_drive_size(drive: &str) -> (u64, bool) {
    let (volume, opts) = drive.split_once(',').unwrap_or((drive, ""));
    if volume == "none" || volume == "cdrom" || volume.contains(":iso/") {
        return (0, false);
    }
    let mut size = 0u64;
    for opt in opts.split(',') {
        let (key, value) = opt.split_once('=').unwrap_or((opt, ""));
        match key {
            "media" if value == "cdrom" => return (0, false),
            "size" => size = parse_disk_size(value),
            _ => {}
        }
    }
    (size, true)
}

/// Total provisioned QEMU disk bytes from `/nodes/{node}/qemu/{vmid}/config`.
pub fn vm_disk_size(config: &Value) -> (u64, bool) {
    let Some(entries) = config.as_object() else {
        return (0, false);
    };
    let mut total = 0u64;
    let mut complete = true;
    for (key, value) in entries {
        let matches_key = key.starts_with("ide")
            || key.starts_with("sata")
            || key.starts_with("scsi")
            || key.starts_with("virtio");
        if !matches_key {
            continue;
        }
        let Some(drive) = value.as_str() else {
            continue;
        };
        let digits_start = key.find(|c: char| c.is_ascii_digit()).unwrap_or(key.len());
        let number_part = &key[digits_start..];
        if number_part.is_empty() || !number_part.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let (size, is_disk) = vm_drive_size(drive);
        if is_disk {
            total = total.saturating_add(size);
            complete = complete && size > 0;
        }
    }
    (total, complete)
}

fn guest_to_cbor(guest: &GuestStats) -> Cbor {
    let mut entries = vec![
        (0, Cbor::Uint(guest.vmid)),
        (1, Cbor::Text(guest.name.clone())),
        (2, Cbor::Text(guest.guest_type.clone())),
        (3, Cbor::Text(guest.status.clone())),
    ];
    if guest.cpu != 0.0 {
        entries.push((4, Cbor::Float(guest.cpu)));
    }
    if guest.max_cpu != 0.0 {
        entries.push((5, Cbor::Float(guest.max_cpu)));
    }
    if guest.mem != 0 {
        entries.push((6, Cbor::Uint(guest.mem)));
    }
    if guest.max_mem != 0 {
        entries.push((7, Cbor::Uint(guest.max_mem)));
    }
    if guest.disk != 0 {
        entries.push((8, Cbor::Uint(guest.disk)));
    }
    if guest.max_disk != 0 {
        entries.push((9, Cbor::Uint(guest.max_disk)));
    }
    if guest.net_io != [0, 0] {
        entries.push((
            10,
            Cbor::Array(vec![
                Cbor::Uint(guest.net_io[0]),
                Cbor::Uint(guest.net_io[1]),
            ]),
        ));
    }
    if guest.disk_io != [0, 0] {
        entries.push((
            11,
            Cbor::Array(vec![
                Cbor::Uint(guest.disk_io[0]),
                Cbor::Uint(guest.disk_io[1]),
            ]),
        ));
    }
    if guest.uptime != 0 {
        entries.push((12, Cbor::Uint(guest.uptime)));
    }
    if !guest.tags.is_empty() {
        entries.push((13, Cbor::Text(guest.tags.clone())));
    }
    if !guest.ha_state.is_empty() {
        entries.push((14, Cbor::Text(guest.ha_state.clone())));
    }
    Cbor::map(entries)
}

/// Collect inventory and stats for guests on the local Proxmox node.
/// Returns the CBOR guest array and [total, running] counts.
pub async fn get_guests() -> Result<(Cbor, [u16; 2]), String> {
    let client = PveClient::from_env()?;
    let node = if let Some(cached) = NODE_CACHE.lock().ok().and_then(|c| c.clone()) {
        cached
    } else {
        let node = node_name(&client).await?;
        if let Ok(mut cache) = NODE_CACHE.lock() {
            *cache = Some(node.clone());
        }
        node
    };
    let resources = if let Some(resources) = RESOURCE_CACHE.lock().ok().and_then(|cache| {
        cache
            .as_ref()
            .filter(|(at, _)| at.elapsed() < Duration::from_secs(5))
            .map(|(_, value)| value.clone())
    }) {
        resources
    } else {
        let resources = client
            .get("/cluster/resources")
            .await
            .map_err(|err| err.to_string())?;
        if let Ok(mut cache) = RESOURCE_CACHE.lock() {
            *cache = Some((Instant::now(), resources.clone()));
        }
        resources
    };
    let host_cpus = resources
        .as_array()
        .and_then(|items| {
            items.iter().find_map(|item| {
                if item.get("type").and_then(Value::as_str) == Some("node")
                    && item.get("node").and_then(Value::as_str) == Some(node.as_str())
                {
                    let cpus = json_number(item.get("maxcpu"));
                    if cpus > 0.0 { Some(cpus) } else { None }
                } else {
                    None
                }
            })
        })
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get() as f64)
                .unwrap_or(1.0)
        });
    let now = Instant::now();
    let mut guests = {
        let mut rates = RATES.lock().map_err(|_| "proxmox rates unavailable")?;
        let guests = parse_guests(&resources, &node, host_cpus, &mut rates, now);
        let active: std::collections::HashSet<u64> = guests.iter().map(|g| g.vmid).collect();
        rates.retain(|vmid, _| active.contains(vmid));
        guests
    };
    // QEMU maxdisk in /cluster/resources only reflects the boot disk; read
    // guest configs (10 minute cache) to total all attached disks.
    let deadline = Instant::now() + Duration::from_secs(2);
    for guest in guests.iter_mut().filter(|g| g.guest_type == "qemu") {
        let cached = VM_DISK_CACHE
            .lock()
            .ok()
            .and_then(|cache| cache.get(&guest.vmid).cloned());
        let (size, complete) = match cached {
            Some((size, complete, at)) if at.elapsed() < Duration::from_secs(600) => {
                (size, complete)
            }
            cached => {
                if Instant::now() < deadline {
                    match client
                        .get(&format!(
                            "/nodes/{}/qemu/{}/config",
                            url_path_escape(&node),
                            guest.vmid
                        ))
                        .await
                    {
                        Ok(config) => {
                            let (size, complete) = vm_disk_size(&config);
                            if let Ok(mut cache) = VM_DISK_CACHE.lock() {
                                cache.insert(guest.vmid, (size, complete, Instant::now()));
                            }
                            (size, complete)
                        }
                        Err(_) => cached
                            .map(|(size, complete, _)| (size, complete))
                            .unwrap_or((0, false)),
                    }
                } else {
                    cached
                        .map(|(size, complete, _)| (size, complete))
                        .unwrap_or((0, false))
                }
            }
        };
        if size > 0 {
            if complete {
                guest.max_disk = size;
            } else {
                guest.max_disk = guest.max_disk.max(size);
            }
        }
    }
    let running = guests.iter().filter(|g| g.status == "running").count() as u16;
    let total = guests.len().min(u16::MAX as usize) as u16;
    let items = guests.iter().map(guest_to_cbor).collect();
    Ok((Cbor::Array(items), [total, running]))
}

#[cfg(test)]
mod guest_tests {
    use super::*;

    #[test]
    fn parses_vm_disk_config_sizes() {
        let config = serde_json::json!({
            "scsi0": "local-lvm:vm-100-disk-0,size=32G",
            "virtio1": "local-lvm:vm-100-disk-1,size=1450M",
            "ide2": "local:iso/ubuntu.iso,media=cdrom",
            "sata0": "local-lvm:vm-100-disk-2,size=4096",
            "scsi2": "local-lvm:vm-100-disk-3,size=1T",
            "net0": "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr0",
            "unused0": "local-lvm:vm-100-disk-9"
        });
        let (size, complete) = vm_disk_size(&config);
        let expected = (32u64 << 30) + 1450 * (1u64 << 20) + 4096 + (1u64 << 40);
        assert_eq!(size, expected);
        assert!(complete);

        let incomplete = serde_json::json!({
            "scsi0": "local-lvm:vm-100-disk-0,size=8G",
            "scsi1": "/dev/disk/by-id/passthrough"
        });
        let (size, complete) = vm_disk_size(&incomplete);
        assert_eq!(size, 8u64 << 30);
        assert!(!complete);
    }

    #[test]
    fn parses_guest_inventory_and_rates() {
        let resources = serde_json::json!([
            {"type": "node", "node": "pve", "maxcpu": 8},
            {"type": "qemu", "node": "pve", "vmid": 100, "name": "vm1", "status": "running", "cpu": 0.5, "maxcpu": 2, "mem": 100, "maxmem": 200, "disk": 10, "maxdisk": 20, "netin": 100, "netout": 200, "diskread": 50, "diskwrite": 60, "uptime": 10, "tags": "a;b", "hastate": "started"},
            {"type": "lxc", "node": "pve", "vmid": 101, "name": "", "status": "stopped", "maxmem": 50},
            {"type": "qemu", "node": "pve", "vmid": 102, "template": 1},
            {"type": "qemu", "node": "other", "vmid": 103, "status": "running"}
        ]);
        let mut rates = HashMap::new();
        let now = Instant::now();
        let guests = parse_guests(&resources, "pve", 8.0, &mut rates, now);
        assert_eq!(guests.len(), 2);
        let vm = &guests[0];
        assert_eq!(vm.vmid, 100);
        assert_eq!(vm.name, "vm1");
        assert_eq!(vm.cpu, 12.5);
        assert_eq!(vm.max_cpu, 2.0);
        assert_eq!(vm.net_io, [0, 0]);
        let lxc = &guests[1];
        assert_eq!(lxc.name, "lxc 101");
        assert_eq!(lxc.status, "stopped");
        // Second sample computes per-second rates using uptime delta.
        let resources2 = serde_json::json!([
            {"type": "node", "node": "pve", "maxcpu": 8},
            {"type": "qemu", "node": "pve", "vmid": 100, "name": "vm1", "status": "running", "cpu": 0.25, "maxcpu": 2, "mem": 120, "maxmem": 200, "netin": 160, "netout": 300, "diskread": 90, "diskwrite": 120, "uptime": 12}
        ]);
        let guests2 = parse_guests(
            &resources2,
            "pve",
            8.0,
            &mut rates,
            now + Duration::from_secs(2),
        );
        assert_eq!(guests2[0].net_io, [50, 30]);
        assert_eq!(guests2[0].disk_io, [20, 30]);
        let cbor = guest_to_cbor(&guests2[0]);
        assert!(cbor.get(0).is_some());
        assert!(cbor.get(10).is_some());
    }
}
