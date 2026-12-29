use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signature, VerifyingKey};
use futures::{SinkExt, StreamExt};
use tokio::sync::Mutex as AsyncMutex;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use crate::cbor::{Cbor, decode, encode};
use crate::collector::Collector;
use crate::monitor::MonitorManager;
use crate::package_updates::PackageUpdatesManager;
use crate::systemd::SystemdManager;

struct Config {
    keys: Vec<VerifyingKey>,
    token: String,
    hub_url: reqwest::Url,
    hostname: String,
    port: String,
    system_name: String,
}

struct ParsedKeys {
    verifying: Vec<VerifyingKey>,
    ssh: Vec<ssh_key::PublicKey>,
}

#[derive(Clone)]
struct ActionState {
    collector: Arc<AsyncMutex<Collector>>,
    monitors: Arc<MonitorManager>,
    packages: Option<PackageUpdatesManager>,
    systemd: Option<SystemdManager>,
    docker: Option<crate::docker::DockerClient>,
    fingerprint: String,
}

fn read_key_text(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.contains("ssh-") || trimmed.contains("ecdsa-") || trimmed.contains("sk-") {
        return Ok(value.to_string());
    }
    std::fs::read_to_string(trimmed).map_err(|e| format!("failed to read key file: {e}"))
}

fn parse_keys(input: &str) -> Result<ParsedKeys, String> {
    let mut verifying = Vec::new();
    let mut ssh = Vec::new();
    for line in input.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let key = ssh_key::PublicKey::from_openssh(line)
            .map_err(|e| format!("failed to parse key: {line}, error: {e}"))?;
        if let ssh_key::public::KeyData::Ed25519(ed) = key.key_data() {
            let bytes: [u8; 32] = *ed.as_ref();
            let vk = VerifyingKey::from_bytes(&bytes)
                .map_err(|e| format!("invalid ed25519 public key: {e}"))?;
            verifying.push(vk);
            ssh.push(key);
        }
    }
    if verifying.is_empty() {
        return Err("no supported (ed25519) public keys found".to_string());
    }
    Ok(ParsedKeys { verifying, ssh })
}

fn load_keys(
    key_flag: Option<&str>,
    env_key: Option<&str>,
    env_key_file: Option<&str>,
) -> Result<ParsedKeys, String> {
    let text = if let Some(value) = key_flag.filter(|v| !v.is_empty()) {
        read_key_text(value)?
    } else if let Some(value) = env_key.filter(|v| !v.is_empty()) {
        value.to_string()
    } else if let Some(path) = env_key_file.filter(|v| !v.is_empty()) {
        std::fs::read_to_string(path).map_err(|e| format!("failed to read key file: {e}"))?
    } else {
        return Err("no key provided: must set -key flag, KEY env var, or KEY_FILE env var. Use 'beszel-agent help' for usage".to_string());
    };
    parse_keys(&text)
}

fn load_token() -> Result<String, String> {
    if let Some(token) = crate::get_env("TOKEN").filter(|v| !v.is_empty()) {
        return Ok(token);
    }
    let Some(path) = crate::get_env("TOKEN_FILE").filter(|v| !v.is_empty()) else {
        return Err("must set TOKEN or TOKEN_FILE".to_string());
    };
    let content = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let mut token = String::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !token.is_empty() {
            return Err(format!("{path} must contain a single token"));
        }
        token = line.to_string();
    }
    Ok(token)
}

fn parse_hub_url(raw: &str) -> Result<reqwest::Url, String> {
    let mut url = reqwest::Url::parse(raw).map_err(|_| {
        format!(
            "invalid HUB_URL {raw:?}: must include scheme and host (e.g. http://hub.example.com:8090)"
        )
    })?;
    if url.host_str().is_none() {
        return Err(format!(
            "invalid HUB_URL {raw:?}: must include scheme and host (e.g. http://hub.example.com:8090)"
        ));
    }
    match url.scheme() {
        "https" | "wss" => {
            let _ = url.set_scheme("wss");
        }
        "http" | "ws" => {
            let _ = url.set_scheme("ws");
        }
        other => return Err(format!("invalid HUB_URL scheme {other:?}")),
    }
    let existing = url.path().trim_end_matches('/').to_string();
    let path = if existing.is_empty() {
        "/api/beszel/agent-connect".to_string()
    } else {
        format!("{existing}/api/beszel/agent-connect")
    };
    url.set_path(&path);
    Ok(url)
}

fn parse_hub_headers() -> Vec<(String, String)> {
    let Some(raw) = crate::get_env("HUB_HEADERS") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in raw.split([',', '\n', '\r']) {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        if let Some((name, value)) = entry.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if !name.is_empty()
                && !name.eq_ignore_ascii_case("x-token")
                && !name.eq_ignore_ascii_case("x-beszel")
            {
                out.push((name.to_string(), value.to_string()));
            }
        }
    }
    out
}

fn response_map(id: Option<u64>) -> Vec<(i64, Cbor)> {
    let mut m = Vec::new();
    if let Some(id) = id {
        m.push((0, Cbor::Uint(id)));
    }
    m
}

fn agent_response_ok(id: Option<u64>, key: i64, payload: Cbor) -> Cbor {
    let mut m = response_map(id);
    m.push((key, payload));
    Cbor::map(m)
}

fn agent_response_error(id: Option<u64>, error: &str) -> Cbor {
    let mut m = response_map(id);
    m.push((3, Cbor::Text(error.to_string())));
    Cbor::map(m)
}

fn verify_hub_signature(keys: &[VerifyingKey], token: &str, signature: &[u8]) -> bool {
    let Ok(sig_bytes): Result<[u8; 64], _> = signature.try_into() else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_bytes);
    keys.iter()
        .any(|key| key.verify_strict(token.as_bytes(), &sig).is_ok())
}

async fn gather_combined(
    state: &ActionState,
    cache_ms: u64,
    include_details: bool,
    connection_type: u8,
) -> Cbor {
    crate::monitor::mark_hub_request();
    let mut combined = {
        let mut collector = state.collector.lock().await;
        collector.gather(cache_ms, include_details)
    };
    let results = state
        .monitors
        .get_results(cache_ms.min(u16::MAX as u64) as u16);
    let systemd_total_failed = state
        .systemd
        .as_ref()
        .map(|mgr| (mgr.service_count(), mgr.failed_count(), mgr.logs_enabled()));
    let systemd_snapshot = if cache_ms == 60_000 {
        state
            .systemd
            .as_ref()
            .and_then(|mgr| mgr.take_fresh_snapshot(cache_ms))
    } else {
        None
    };
    let package_counts = state
        .packages
        .as_ref()
        .map(PackageUpdatesManager::get_counts)
        .unwrap_or_default();
    let sensor_snapshot = tokio::task::spawn_blocking(crate::sensors::collect_default)
        .await
        .ok();
    let gpu_snapshot = tokio::task::spawn_blocking(crate::gpu::collect_default)
        .await
        .ok()
        .flatten();
    let wifi_snapshot = tokio::task::spawn_blocking(crate::wifi::collect_default)
        .await
        .unwrap_or_default();
    let pool_stats = crate::storage_pools::collect_pool_stats().await;
    let container_stats = if let Some(docker) = state.docker.as_ref() {
        docker
            .get_containers(cache_ms.min(u16::MAX as u64) as u16)
            .await
            .ok()
    } else {
        None
    };
    let proxmox_configured = crate::proxmox::is_configured();
    let proxmox_guests = if proxmox_configured {
        Some(crate::proxmox::get_guests().await)
    } else {
        None
    };
    if let Cbor::Map(entries) = &mut combined {
        entries.retain(|(key, _)| key.as_u64() != Some(6));
        let monitor_entries = results
            .iter()
            .map(|(id, result)| (Cbor::Text(id.clone()), result.to_cbor()))
            .collect();
        entries.push((Cbor::Uint(6), Cbor::Map(monitor_entries)));
        if let Some((_, Cbor::Map(stats))) =
            entries.iter_mut().find(|(key, _)| key.as_u64() == Some(0))
        {
            if let Some(snapshot) = &sensor_snapshot {
                stats.retain(|(key, _)| {
                    !matches!(key.as_u64(), Some(20) | Some(29) | Some(36) | Some(37))
                });
                if !snapshot.temperatures.is_empty() {
                    stats.push((
                        Cbor::Uint(20),
                        Cbor::Map(
                            snapshot
                                .temperatures
                                .iter()
                                .map(|(name, temp)| (Cbor::Text(name.clone()), Cbor::Float(*temp)))
                                .collect(),
                        ),
                    ));
                }
                if !snapshot.fans.is_empty() {
                    stats.push((
                        Cbor::Uint(36),
                        Cbor::Map(
                            snapshot
                                .fans
                                .iter()
                                .map(|(name, rpm)| {
                                    (Cbor::Text(name.clone()), Cbor::Uint(*rpm as u64))
                                })
                                .collect(),
                        ),
                    ));
                }
                if !snapshot.batteries.is_empty() {
                    stats.push((
                        Cbor::Uint(37),
                        Cbor::Map(
                            snapshot
                                .batteries
                                .iter()
                                .map(|(name, pct)| {
                                    (Cbor::Text(name.clone()), Cbor::Uint(*pct as u64))
                                })
                                .collect(),
                        ),
                    ));
                }
                if let Some((percent, state)) = snapshot.primary_battery {
                    stats.push((
                        Cbor::Uint(29),
                        Cbor::Array(vec![Cbor::Uint(percent as u64), Cbor::Uint(state as u64)]),
                    ));
                }
            }
            if let Some(gpu) = &gpu_snapshot
                && !gpu.gpus.is_empty()
            {
                stats.retain(|(key, _)| key.as_u64() != Some(22));
                stats.push((
                    Cbor::Uint(22),
                    Cbor::Map(
                        gpu.gpus
                            .iter()
                            .map(|(id, data)| (Cbor::Text(id.clone()), data.to_cbor()))
                            .collect(),
                    ),
                ));
                let gpu_temps: Vec<(String, f64)> = gpu
                    .gpus
                    .iter()
                    .filter(|(_, data)| data.temperature > 0.0)
                    .map(|(id, data)| {
                        let label = if data.name.is_empty() {
                            id.clone()
                        } else {
                            data.name.clone()
                        };
                        (label, data.temperature)
                    })
                    .collect();
                if !gpu_temps.is_empty() {
                    if let Some((_, Cbor::Map(temps))) =
                        stats.iter_mut().find(|(key, _)| key.as_u64() == Some(20))
                    {
                        for (name, temp) in gpu_temps {
                            if let Some((_, value)) = temps
                                .iter_mut()
                                .find(|(k, _)| k.as_str() == Some(name.as_str()))
                            {
                                *value = Cbor::Float(temp);
                            } else {
                                temps.push((Cbor::Text(name), Cbor::Float(temp)));
                            }
                        }
                    } else {
                        stats.push((
                            Cbor::Uint(20),
                            Cbor::Map(
                                gpu_temps
                                    .into_iter()
                                    .map(|(name, temp)| (Cbor::Text(name), Cbor::Float(temp)))
                                    .collect(),
                            ),
                        ));
                    }
                }
            }
            if !wifi_snapshot.is_empty() {
                stats.retain(|(key, _)| key.as_u64() != Some(40));
                stats.push((
                    Cbor::Uint(40),
                    Cbor::Map(
                        crate::wifi::signals(&wifi_snapshot)
                            .into_iter()
                            .map(|(iface, rssi)| (Cbor::Text(iface), Cbor::Int(rssi)))
                            .collect(),
                    ),
                ));
            }
            if let Cbor::Map(pools) = &pool_stats
                && !pools.is_empty()
            {
                stats.retain(|(key, _)| key.as_u64() != Some(39));
                stats.push((Cbor::Uint(39), Cbor::Map(pools.clone())));
            }
        }
        if let Some((_, Cbor::Map(info))) =
            entries.iter_mut().find(|(key, _)| key.as_u64() == Some(1))
        {
            if !wifi_snapshot.is_empty() {
                info.retain(|(key, _)| key.as_u64() != Some(26));
                info.push((
                    Cbor::Uint(26),
                    Cbor::Map(
                        wifi_snapshot
                            .iter()
                            .map(|(iface, reading)| (Cbor::Text(iface.clone()), reading.to_cbor()))
                            .collect(),
                    ),
                ));
            }
            if let Some(snapshot) = &sensor_snapshot
                && snapshot.dashboard_temp > 0.0
            {
                info.retain(|(key, _)| key.as_u64() != Some(13));
                info.push((
                    Cbor::Uint(13),
                    Cbor::Float((snapshot.dashboard_temp * 100.0).round() / 100.0),
                ));
            } else if let Some(gpu) = &gpu_snapshot
                && gpu.max_temperature > 0.0
            {
                info.retain(|(key, _)| key.as_u64() != Some(13));
                info.push((
                    Cbor::Uint(13),
                    Cbor::Float((gpu.max_temperature * 100.0).round() / 100.0),
                ));
            }
            if let Some(gpu) = &gpu_snapshot {
                let max_usage = gpu.gpus.values().map(|d| d.usage).fold(0.0, f64::max);
                if max_usage > 0.0 {
                    info.retain(|(key, _)| key.as_u64() != Some(12));
                    info.push((
                        Cbor::Uint(12),
                        Cbor::Float((max_usage * 100.0).round() / 100.0),
                    ));
                }
            }
            if let Some((total, failed, logs)) = systemd_total_failed {
                if logs {
                    info.push((Cbor::Uint(27), Cbor::Bool(true)));
                }
                if total > 0 {
                    info.push((
                        Cbor::Uint(22),
                        Cbor::Array(vec![Cbor::Uint(total as u64), Cbor::Uint(failed as u64)]),
                    ));
                } else if systemd_snapshot.is_some() {
                    info.push((
                        Cbor::Uint(22),
                        Cbor::Array(vec![Cbor::Uint(0), Cbor::Uint(0)]),
                    ));
                }
            }
            if !package_counts.is_empty() {
                info.push((
                    Cbor::Uint(25),
                    Cbor::Array(
                        package_counts
                            .iter()
                            .map(|v| Cbor::Uint(*v as u64))
                            .collect(),
                    ),
                ));
            }
            if proxmox_configured {
                info.push((Cbor::Uint(29), Cbor::Bool(true)));
                if let Some(Ok((_, counts))) = &proxmox_guests {
                    info.push((
                        Cbor::Uint(28),
                        Cbor::Array(vec![
                            Cbor::Uint(counts[0] as u64),
                            Cbor::Uint(counts[1] as u64),
                        ]),
                    ));
                }
            }
        }
        if let Some(services) = systemd_snapshot {
            entries.retain(|(key, _)| !matches!(key.as_u64(), Some(3) | Some(5)));
            entries.push((Cbor::Uint(3), Cbor::Array(services)));
            entries.push((Cbor::Uint(5), Cbor::Bool(true)));
        }
        if let Some(containers) = container_stats {
            entries.retain(|(key, _)| key.as_u64() != Some(2));
            entries.push((Cbor::Uint(2), Cbor::Array(containers)));
        }
        if let Some(Ok((guests, _))) = proxmox_guests {
            entries.retain(|(key, _)| key.as_u64() != Some(7));
            entries.push((Cbor::Uint(7), guests));
        }
    }
    if let Cbor::Map(entries) = &mut combined
        && let Some((_, Cbor::Map(info))) =
            entries.iter_mut().find(|(key, _)| key.as_u64() == Some(1))
    {
        info.retain(|(key, _)| key.as_u64() != Some(20));
        info.push((Cbor::Uint(20), Cbor::Uint(connection_type as u64)));
    }
    let _ = health_rs::port::update();
    combined
}

async fn execute_action(
    state: &ActionState,
    action: u8,
    data: Option<&Cbor>,
    connection_type: u8,
) -> Result<Vec<(i64, Cbor)>, String> {
    match action {
        0 => {
            let cache_ms = data
                .and_then(|d| d.get(0))
                .and_then(Cbor::as_u64)
                .unwrap_or(60_000);
            let include_details = data
                .and_then(|d| d.get(1))
                .and_then(Cbor::as_bool)
                .unwrap_or(false);
            let combined = gather_combined(state, cache_ms, include_details, connection_type).await;
            Ok(vec![(1, combined)])
        }
        2 | 3 => {
            let Some(docker) = state.docker.as_ref() else {
                return Ok(vec![(4, Cbor::Text(String::new()))]);
            };
            let container_id = data
                .and_then(|d| d.get(0))
                .and_then(Cbor::as_str)
                .unwrap_or("");
            if container_id.is_empty() {
                return Err("container ID is required".into());
            }
            let text = if action == 2 {
                docker.get_logs(container_id).await?
            } else {
                docker.get_info(container_id).await?
            };
            Ok(vec![(4, Cbor::Text(text))])
        }
        4 => {
            let (data, complete) = crate::smart::get_smart_data().await;
            let mut fields = vec![(5, data)];
            if complete {
                fields.push((8, Cbor::Bool(true)));
            }
            Ok(fields)
        }
        5 => {
            let Some(mgr) = state.systemd.as_ref() else {
                return Err("unsupported action".into());
            };
            let service = data
                .and_then(|d| d.get(0))
                .and_then(Cbor::as_str)
                .unwrap_or("");
            if service.is_empty() {
                return Err("service name is required".into());
            }
            let details = mgr.get_service_details(service).await?;
            Ok(vec![(6, details)])
        }
        6 => {
            let force = data
                .and_then(|d| d.get(0))
                .and_then(Cbor::as_bool)
                .unwrap_or(false);
            let detail = crate::storage_pools::get_zfs_detail(force).await;
            Ok(vec![(7, detail)])
        }
        7 => state
            .monitors
            .handle_sync(data)
            .await
            .map(|payload| vec![(7, payload)]),
        8 => {
            let updates = state
                .packages
                .as_ref()
                .map(PackageUpdatesManager::list)
                .unwrap_or_default();
            Ok(vec![(7, updates.to_cbor())])
        }
        10 => {
            let vmid = data
                .and_then(|d| d.get(0))
                .and_then(Cbor::as_u64)
                .unwrap_or(0);
            if vmid == 0 {
                return Err("vmid is required".into());
            }
            let details = crate::proxmox::guest_details(vmid as u32).await?;
            Ok(vec![(7, details)])
        }
        9 => {
            let Some(mgr) = state.systemd.as_ref() else {
                return Err("unsupported action".into());
            };
            let service = data
                .and_then(|d| d.get(0))
                .and_then(Cbor::as_str)
                .unwrap_or("");
            let logs = mgr.get_service_logs(service).await?;
            Ok(vec![(4, Cbor::Text(logs))])
        }
        other => Err(format!("unknown action: {other}")),
    }
}

async fn connect_and_run(
    cfg: &mut Config,
    state: &ActionState,
    ssh_server: &mut Option<SshServerHandle>,
) -> Result<(), String> {
    let mut request = cfg
        .hub_url
        .as_str()
        .into_client_request()
        .map_err(|e| e.to_string())?;
    let headers = request.headers_mut();
    headers.insert(
        "User-Agent",
        format!("beszel-agent/{VERSION}", VERSION = crate::VERSION)
            .parse()
            .map_err(|e| format!("{e}"))?,
    );
    headers.insert("X-Token", cfg.token.parse().map_err(|e| format!("{e}"))?);
    headers.insert(
        "X-Beszel",
        crate::VERSION.parse().map_err(|e| format!("{e}"))?,
    );
    for (name, value) in parse_hub_headers() {
        if let (Ok(name), Ok(value)) = (
            name.parse::<tokio_tungstenite::tungstenite::http::HeaderName>(),
            value.parse::<tokio_tungstenite::tungstenite::http::HeaderValue>(),
        ) {
            headers.insert(name, value);
        }
    }
    let (ws, _resp) = tokio_tungstenite::connect_async(request)
        .await
        .map_err(|e| format!("websocket connect failed: {e}"))?;
    let (mut sink, mut stream) = ws.split();
    let _ = health_rs::port::update();
    let mut hub_verified = false;
    loop {
        let next = tokio::time::timeout(Duration::from_secs(100), stream.next()).await;
        let msg = match next {
            Ok(Some(Ok(msg))) => msg,
            Ok(Some(Err(err))) => return Err(err.to_string()),
            Ok(None) => return Err("websocket closed".to_string()),
            Err(_) => {
                let _ = sink.send(Message::Ping(Vec::new().into())).await;
                continue;
            }
        };
        match msg {
            Message::Binary(bytes) => {
                let Ok(value) = decode(&bytes) else {
                    continue;
                };
                let Some(action) = value.get(0).and_then(Cbor::as_u64) else {
                    continue;
                };
                let action = u8::try_from(action).unwrap_or(u8::MAX);
                let id = value.get(2).and_then(Cbor::as_u64);
                let data = value.get(1);
                let response = if action == 1 {
                    let signature = data
                        .and_then(|d| d.get(0))
                        .and_then(Cbor::as_bytes)
                        .unwrap_or(&[]);
                    let need_sys = data
                        .and_then(|d| d.get(1))
                        .and_then(Cbor::as_bool)
                        .unwrap_or(false);
                    if !verify_hub_signature(&cfg.keys, &cfg.token, signature) {
                        agent_response_error(id, "invalid signature - check KEY value")
                    } else {
                        hub_verified = true;
                        if let Some(mut handle) = ssh_server.take() {
                            handle.close().await;
                        }
                        let mut fp = vec![(0, Cbor::Text(state.fingerprint.clone()))];
                        if need_sys {
                            fp.push((1, Cbor::Text(cfg.hostname.clone())));
                            fp.push((2, Cbor::Text(cfg.port.clone())));
                            if !cfg.system_name.is_empty() {
                                fp.push((3, Cbor::Text(cfg.system_name.clone())));
                            }
                        }
                        agent_response_ok(id, 2, Cbor::map(fp))
                    }
                } else if !hub_verified {
                    agent_response_error(id, "hub not verified")
                } else {
                    match execute_action(state, action, data, 2).await {
                        Ok(fields) => {
                            let mut response = response_map(id);
                            response.extend(fields);
                            Cbor::map(response)
                        }
                        Err(err) => agent_response_error(id, &err),
                    }
                };
                let bytes = encode(&response).map_err(|e| e.to_string())?;
                sink.send(Message::Binary(bytes.into()))
                    .await
                    .map_err(|e| e.to_string())?;
            }
            Message::Ping(payload) => {
                sink.send(Message::Pong(payload))
                    .await
                    .map_err(|e| e.to_string())?;
            }
            Message::Close(_) => return Err("websocket closed".to_string()),
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// SSH server (agent/server.go)
// ---------------------------------------------------------------------------

async fn ssh_handle_request(state: &ActionState, req: &Cbor) -> Cbor {
    let Some(action) = req.get(0).and_then(Cbor::as_u64) else {
        return agent_response_error(None, "invalid request");
    };
    let Ok(action) = u8::try_from(action) else {
        return agent_response_error(None, "unknown action");
    };
    if action == 1 {
        return agent_response_error(None, "unsupported action");
    }
    match execute_action(state, action, req.get(1), 1).await {
        Ok(fields) => Cbor::map(fields),
        Err(err) => agent_response_error(None, &err),
    }
}

fn parse_hub_version(remote_sshid: &[u8]) -> (u64, u64, u64) {
    let banner = String::from_utf8_lossy(remote_sshid);
    let Some((_, version)) = banner.split_once('_') else {
        return (0, 0, 0);
    };
    let version = version.trim();
    let mut parts = version.split(['.', '-', '+', ' ']);
    let major = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    let patch = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    (major, minor, patch)
}

fn cbor_to_json_basic(value: &Cbor) -> serde_json::Value {
    match value {
        Cbor::Null => serde_json::Value::Null,
        Cbor::Bool(v) => serde_json::Value::Bool(*v),
        Cbor::Uint(v) => serde_json::Value::from(*v),
        Cbor::Int(v) => serde_json::Value::from(*v),
        Cbor::Float(v) => serde_json::Number::from_f64(*v)
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null),
        Cbor::Text(v) => serde_json::Value::String(v.clone()),
        Cbor::Bytes(_) => serde_json::Value::Null,
        Cbor::Array(items) => {
            serde_json::Value::Array(items.iter().map(cbor_to_json_basic).collect())
        }
        Cbor::Map(entries) => {
            let mut map = serde_json::Map::new();
            for (key, val) in entries {
                let name = match key {
                    Cbor::Text(s) => s.clone(),
                    Cbor::Uint(n) => n.to_string(),
                    Cbor::Int(n) => n.to_string(),
                    _ => continue,
                };
                map.insert(name, cbor_to_json_basic(val));
            }
            serde_json::Value::Object(map)
        }
    }
}

fn tagged_map(value: &Cbor, names: &[(u64, &str)]) -> serde_json::Value {
    let mut out = serde_json::Map::new();
    if let Cbor::Map(entries) = value {
        for (key, val) in entries {
            let Some(idx) = key.as_u64() else {
                continue;
            };
            if let Some((_, name)) = names.iter().find(|(k, _)| *k == idx) {
                out.insert((*name).to_string(), cbor_to_json_basic(val));
            }
        }
    }
    serde_json::Value::Object(out)
}

fn combined_to_legacy_json(combined: &Cbor) -> serde_json::Value {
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
        (38, "diot"),
        (39, "z"),
        (40, "wf"),
        (41, "mem"),
        (42, "swap"),
        (43, "tcp"),
        (44, "nie"),
        (45, "it"),
        (46, "iu"),
        (47, "swio"),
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
    let mut out = serde_json::Map::new();
    if let Cbor::Map(entries) = combined {
        for (key, val) in entries {
            let Some(idx) = key.as_u64() else {
                continue;
            };
            match idx {
                0 => {
                    out.insert("stats".into(), tagged_map(val, STATS_NAMES));
                }
                1 => {
                    out.insert("info".into(), tagged_map(val, INFO_NAMES));
                }
                2 => {
                    let containers = match val {
                        Cbor::Array(items) => items
                            .iter()
                            .map(|item| tagged_map(item, CONTAINER_NAMES))
                            .collect(),
                        _ => Vec::new(),
                    };
                    out.insert("container".into(), serde_json::Value::Array(containers));
                }
                6 => {
                    out.insert("monitors".into(), cbor_to_json_basic(val));
                }
                7 => {
                    out.insert("proxmox".into(), cbor_to_json_basic(val));
                }
                _ => {}
            }
        }
    }
    serde_json::Value::Object(out)
}

struct AgentSshHandler {
    state: ActionState,
    allowed: Vec<ssh_key::PublicKey>,
    buffers: HashMap<russh::ChannelId, Vec<u8>>,
    processed: HashSet<russh::ChannelId>,
}

impl AgentSshHandler {
    fn maybe_process(&mut self, channel: russh::ChannelId, handle: russh::server::Handle) {
        if self.processed.contains(&channel) {
            return;
        }
        let Some(buf) = self.buffers.get(&channel) else {
            return;
        };
        let Ok(req) = decode(buf) else {
            return;
        };
        if req.get(0).and_then(Cbor::as_u64).is_none() {
            return;
        }
        self.processed.insert(channel);
        self.buffers.remove(&channel);
        let state = self.state.clone();
        tokio::spawn(async move {
            let response = ssh_handle_request(&state, &req).await;
            if let Ok(bytes) = encode(&response) {
                let _ = handle.data(channel, bytes).await;
            }
            let _ = handle.eof(channel).await;
            let _ = handle.exit_status_request(channel, 0).await;
            let _ = handle.close(channel).await;
        });
    }
}

impl russh::server::Handler for AgentSshHandler {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<russh::server::Auth, Self::Error> {
        let ok = self
            .allowed
            .iter()
            .any(|allowed| allowed.key_data() == key.public_key.key_data());
        if ok {
            Ok(russh::server::Auth::Accept)
        } else {
            Ok(russh::server::Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let id = channel.id();
        self.buffers.insert(id, Vec::new());
        reply.accept().await;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: russh::ChannelId,
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_success(channel);
        let hub_version = parse_hub_version(session.remote_sshid());
        if hub_version < (0, 13, 0) {
            // Legacy hubs (< 0.13) expect an immediate one-shot stats payload.
            self.processed.insert(channel);
            let state = self.state.clone();
            let handle = session.handle();
            tokio::spawn(async move {
                let combined = gather_combined(&state, 60_000, false, 1).await;
                let bytes = if hub_version >= (0, 12, 0) {
                    encode(&combined).unwrap_or_default()
                } else {
                    let json = combined_to_legacy_json(&combined);
                    serde_json::to_vec(&json).unwrap_or_default()
                };
                if !bytes.is_empty() {
                    let _ = handle.data(channel, bytes).await;
                }
                let _ = handle.eof(channel).await;
                let _ = handle.exit_status_request(channel, 0).await;
                let _ = handle.close(channel).await;
            });
        }
        Ok(())
    }

    async fn data(
        &mut self,
        channel: russh::ChannelId,
        data: &[u8],
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.buffers
            .entry(channel)
            .or_default()
            .extend_from_slice(data);
        let handle = session.handle();
        self.maybe_process(channel, handle);
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: russh::ChannelId,
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let handle = session.handle();
        self.maybe_process(channel, handle);
        Ok(())
    }
}

struct SshServerHandle {
    shutdown: tokio::sync::watch::Sender<bool>,
    socket_path: Option<PathBuf>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl SshServerHandle {
    async fn close(&mut self) {
        let _ = self.shutdown.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        if let Some(path) = &self.socket_path {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for SshServerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Some(path) = &self.socket_path {
            let _ = std::fs::remove_file(path);
        }
    }
}

async fn start_ssh_server(
    addr: &str,
    state: ActionState,
    allowed: Vec<ssh_key::PublicKey>,
) -> Result<(SshServerHandle, Option<SocketAddr>), String> {
    let host_key = {
        use ssh_key::{Algorithm, PrivateKey, getrandom::SysRng, rand_core::UnwrapErr};
        let mut rng = UnwrapErr(SysRng);
        PrivateKey::random(&mut rng, Algorithm::Ed25519)
            .map_err(|err| format!("failed to generate SSH host key: {err}"))?
    };
    let config = Arc::new(russh::server::Config {
        server_id: russh::SshId::Standard(format!("SSH-2.0-beszel_{}", crate::VERSION).into()),
        keys: vec![host_key],
        inactivity_timeout: Some(Duration::from_secs(70)),
        auth_rejection_time: Duration::from_millis(100),
        ..Default::default()
    });
    let (shutdown, mut shutdown_rx) = tokio::sync::watch::channel(false);
    if addr.starts_with('/') {
        #[cfg(unix)]
        {
            let path = PathBuf::from(addr);
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = std::fs::create_dir_all(parent);
            }
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(format!("failed to remove old SSH socket: {err}")),
            }
            let listener = tokio::net::UnixListener::bind(&path)
                .map_err(|err| format!("SSH listen failed on {addr}: {err}"))?;
            let task = tokio::spawn(async move {
                let mut tasks = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        accepted = listener.accept() => {
                            match accepted {
                                Ok((stream, _)) => {
                                    let config = config.clone();
                                    let handler = AgentSshHandler {
                                        state: state.clone(),
                                        allowed: allowed.clone(),
                                        buffers: HashMap::new(),
                                        processed: HashSet::new(),
                                    };
                                    tasks.spawn(async move {
                                        if let Err(err) = russh::server::run_stream(config, stream, handler).await {
                                            eprintln!("SSH connection error: {err}");
                                        }
                                    });
                                }
                                Err(err) => {
                                    eprintln!("SSH accept error: {err}");
                                    break;
                                }
                            }
                            while tasks.try_join_next().is_some() {}
                        }
                    }
                }
                tasks.abort_all();
            });
            return Ok((
                SshServerHandle {
                    shutdown,
                    socket_path: Some(path),
                    task: Some(task),
                },
                None,
            ));
        }
        #[cfg(not(unix))]
        {
            return Err("Unix socket SSH listen is not supported on this platform".into());
        }
    }
    let listen = if addr.is_empty() {
        "0.0.0.0:45876".to_string()
    } else if let Some(port) = addr.strip_prefix(':') {
        format!("0.0.0.0:{port}")
    } else if !addr.contains(':') {
        format!("0.0.0.0:{addr}")
    } else {
        addr.to_string()
    };
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .map_err(|err| format!("SSH listen failed on {listen}: {err}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|err| format!("SSH local addr failed: {err}"))?;
    let task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let _ = stream.set_nodelay(true);
                            let config = config.clone();
                            let handler = AgentSshHandler {
                                state: state.clone(),
                                allowed: allowed.clone(),
                                buffers: HashMap::new(),
                                processed: HashSet::new(),
                            };
                            tasks.spawn(async move {
                                if let Err(err) = russh::server::run_stream(config, stream, handler).await {
                                    eprintln!("SSH connection error: {err}");
                                }
                            });
                        }
                        Err(err) => {
                            eprintln!("SSH accept error: {err}");
                            break;
                        }
                    }
                    while tasks.try_join_next().is_some() {}
                }
            }
        }
        tasks.abort_all();
    });
    Ok((
        SshServerHandle {
            shutdown,
            socket_path: None,
            task: Some(task),
        },
        Some(local_addr),
    ))
}
pub async fn run(
    key_flag: Option<String>,
    listen: String,
    hub_url_flag: Option<String>,
) -> Result<(), String> {
    let env_key = crate::get_env("KEY");
    let env_key_file = crate::get_env("KEY_FILE");
    let parsed_keys = load_keys(
        key_flag.as_deref(),
        env_key.as_deref(),
        env_key_file.as_deref(),
    )?;
    let data_dir = crate::find_data_dir().unwrap_or_default();
    let collector = Collector::new();
    let hostname = collector.hostname().to_string();
    let cpu_model = collector.cpu_model().to_string();
    let fingerprint =
        agent_core_rs::port::get_fingerprint(data_dir.clone(), hostname.clone(), cpu_model)?;
    let addr = agent_core_rs::port::get_address(listen)?;
    let port = addr
        .rsplit_once(':')
        .map(|(_, p)| p.to_string())
        .unwrap_or_else(|| "45876".to_string());
    let system_name = crate::get_env("SYSTEM_NAME").unwrap_or_default();
    let packages = PackageUpdatesManager::new(&data_dir);
    let systemd = SystemdManager::new();
    let docker = crate::docker::DockerClient::from_env();
    let action_state = ActionState {
        collector: Arc::new(AsyncMutex::new(collector)),
        monitors: Arc::new(MonitorManager::new()),
        packages,
        systemd,
        docker,
        fingerprint: fingerprint.clone(),
    };
    let disable_ssh = crate::get_env("DISABLE_SSH").as_deref() == Some("true");
    let allowed_keys = parsed_keys.ssh;
    let hub_url_raw = hub_url_flag.or_else(|| crate::get_env("HUB_URL"));
    let token = load_token();
    let ws_config = match (hub_url_raw.filter(|v| !v.is_empty()), token) {
        (Some(raw), Ok(token)) => match parse_hub_url(&raw) {
            Ok(hub_url) => Some(Config {
                keys: parsed_keys.verifying,
                token,
                hub_url,
                hostname,
                port,
                system_name,
            }),
            Err(err) => {
                eprintln!("{err}");
                None
            }
        },
        (Some(_), Err(err)) => {
            eprintln!("WebSocket client not configured: {err}");
            None
        }
        (None, _) => None,
    };
    let Some(mut cfg) = ws_config else {
        // SSH-only mode: the hub dials the agent.
        let _ssh_server = if !disable_ssh {
            match start_ssh_server(&addr, action_state.clone(), allowed_keys.clone()).await {
                Ok((handle, _local_addr)) => Some(handle),
                Err(err) => {
                    eprintln!("{err}");
                    None
                }
            }
        } else {
            None
        };
        let mut ticker = tokio::time::interval(Duration::from_secs(90));
        loop {
            ticker.tick().await;
            let _ = health_rs::port::update();
        }
    };
    let mut ssh_server: Option<SshServerHandle> = None;
    let mut first_attempt = true;
    loop {
        // WebSocket is preferred. Keep the SSH listener up while disconnected
        // so the hub can fall back to it; it is stopped once a WebSocket
        // handshake verifies.
        if !disable_ssh && !first_attempt && ssh_server.is_none() {
            match start_ssh_server(&addr, action_state.clone(), allowed_keys.clone()).await {
                Ok((handle, _local_addr)) => ssh_server = Some(handle),
                Err(err) => eprintln!("{err}"),
            }
        }
        first_attempt = false;
        if let Err(err) = connect_and_run(&mut cfg, &action_state, &mut ssh_server).await {
            eprintln!("{err}");
        }
        if !disable_ssh && ssh_server.is_none() {
            match start_ssh_server(&addr, action_state.clone(), allowed_keys.clone()).await {
                Ok((handle, _local_addr)) => ssh_server = Some(handle),
                Err(err) => eprintln!("{err}"),
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestClient;

    impl russh::client::Handler for TestClient {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _key: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    fn test_state() -> ActionState {
        ActionState {
            collector: Arc::new(AsyncMutex::new(Collector::new())),
            monitors: Arc::new(MonitorManager::new()),
            packages: None,
            systemd: None,
            docker: None,
            fingerprint: "fp".into(),
        }
    }

    fn random_ed25519() -> ssh_key::PrivateKey {
        use ssh_key::{Algorithm, PrivateKey, getrandom::SysRng, rand_core::UnwrapErr};
        let mut rng = UnwrapErr(SysRng);
        PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap()
    }

    #[tokio::test]
    async fn ssh_server_serves_get_data_and_checks_key() {
        let hub_key = random_ed25519();
        let allowed = vec![hub_key.public_key().clone()];
        let (_server, addr) = start_ssh_server("127.0.0.1:0", test_state(), allowed)
            .await
            .unwrap();
        let addr = addr.unwrap();
        let config = Arc::new(russh::client::Config {
            inactivity_timeout: Some(Duration::from_secs(60)),
            ..Default::default()
        });
        let mut session = russh::client::connect(config.clone(), addr, TestClient)
            .await
            .unwrap();
        let auth = session
            .authenticate_publickey(
                "u",
                russh::keys::PrivateKeyWithHashAlg::new(Arc::new(hub_key), None),
            )
            .await
            .unwrap();
        assert!(auth.success());
        let mut channel = session.channel_open_session().await.unwrap();
        channel.request_shell(true).await.unwrap();
        let request = encode(&Cbor::map(vec![
            (0, Cbor::Uint(0)),
            (
                1,
                Cbor::map(vec![(0, Cbor::Uint(60_000)), (1, Cbor::Bool(false))]),
            ),
        ]))
        .unwrap();
        channel.data_bytes(request).await.unwrap();
        channel.eof().await.unwrap();
        let mut response = Vec::new();
        while let Some(msg) = channel.wait().await {
            match msg {
                russh::ChannelMsg::Data { data } => response.extend_from_slice(&data),
                russh::ChannelMsg::Eof
                | russh::ChannelMsg::Close
                | russh::ChannelMsg::ExitStatus { .. } => break,
                _ => {}
            }
        }
        let decoded = decode(&response).unwrap();
        assert!(decoded.get(1).is_some());
        assert!(decoded.get(3).is_none());

        let other_key = random_ed25519();
        let mut bad_session = russh::client::connect(config, addr, TestClient)
            .await
            .unwrap();
        let bad_auth = bad_session
            .authenticate_publickey(
                "u",
                russh::keys::PrivateKeyWithHashAlg::new(Arc::new(other_key), None),
            )
            .await
            .unwrap();
        assert!(!bad_auth.success());
    }
    async fn read_legacy_one_shot(version: &str) -> Vec<u8> {
        let hub_key = random_ed25519();
        let allowed = vec![hub_key.public_key().clone()];
        let (_server, addr) = start_ssh_server("127.0.0.1:0", test_state(), allowed)
            .await
            .unwrap();
        let addr = addr.unwrap();
        let config = Arc::new(russh::client::Config {
            client_id: russh::SshId::Standard(format!("SSH-2.0-beszel_{version}").into()),
            inactivity_timeout: Some(Duration::from_secs(60)),
            ..Default::default()
        });
        let mut session = russh::client::connect(config, addr, TestClient)
            .await
            .unwrap();
        let auth = session
            .authenticate_publickey(
                "u",
                russh::keys::PrivateKeyWithHashAlg::new(Arc::new(hub_key), None),
            )
            .await
            .unwrap();
        assert!(auth.success());
        let mut channel = session.channel_open_session().await.unwrap();
        channel.request_shell(true).await.unwrap();
        let mut response = Vec::new();
        while let Some(msg) = channel.wait().await {
            match msg {
                russh::ChannelMsg::Data { data } => response.extend_from_slice(&data),
                russh::ChannelMsg::Eof
                | russh::ChannelMsg::Close
                | russh::ChannelMsg::ExitStatus { .. } => break,
                _ => {}
            }
        }
        response
    }

    #[tokio::test]
    async fn legacy_ssh_hub_gets_one_shot_cbor_and_json() {
        let cbor_bytes = read_legacy_one_shot("0.12.0").await;
        let combined = decode(&cbor_bytes).unwrap();
        assert!(combined.get(0).is_some());
        let info = combined.get(1).unwrap();
        assert_eq!(info.get(20).and_then(Cbor::as_u64), Some(1));

        let json_bytes = read_legacy_one_shot("0.11.5").await;
        let value: serde_json::Value = serde_json::from_slice(&json_bytes).unwrap();
        assert!(value.get("stats").is_some());
        assert_eq!(value.pointer("/info/ct").and_then(|v| v.as_u64()), Some(1));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ssh_server_listens_on_unix_socket() {
        let dir = std::env::temp_dir().join(format!("beszel-ssh-unix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("agent.sock");
        let hub_key = random_ed25519();
        let allowed = vec![hub_key.public_key().clone()];
        let (_server, addr) = start_ssh_server(sock.to_str().unwrap(), test_state(), allowed)
            .await
            .unwrap();
        assert!(addr.is_none());
        assert!(sock.exists());
        let stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
        let config = Arc::new(russh::client::Config {
            inactivity_timeout: Some(Duration::from_secs(60)),
            ..Default::default()
        });
        let mut session = russh::client::connect_stream(config, stream, TestClient)
            .await
            .unwrap();
        let auth = session
            .authenticate_publickey(
                "u",
                russh::keys::PrivateKeyWithHashAlg::new(Arc::new(hub_key), None),
            )
            .await
            .unwrap();
        assert!(auth.success());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[tokio::test]
    async fn ssh_server_handle_close_releases_listener() {
        let (handle, addr) = start_ssh_server("127.0.0.1:0", test_state(), Vec::new())
            .await
            .unwrap();
        let addr = addr.unwrap();
        let mut handle = handle;
        handle.close().await;
        // The port can be rebound immediately after close.
        tokio::net::TcpListener::bind(addr).await.unwrap();
    }
}
