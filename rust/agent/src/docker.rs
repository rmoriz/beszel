//! Container logs/info handlers backed by the Docker/Podman Engine API
//! (faithful subset of `agent/docker.go`'s log and inspect endpoints).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::cbor::Cbor;

const MAX_TOTAL_LOG_SIZE: usize = 5 * 1024 * 1024;
const MAX_LOG_FRAME_SIZE: u32 = 16 * 1024 * 1024;
const LOGS_TAIL: u32 = 200;
const REQUEST_TIMEOUT: Duration = Duration::from_millis(2100);

#[derive(Clone, Default)]
struct ContainerTracker {
    previous: HashMap<String, ContainerSample>,
}

#[derive(Clone)]
struct ContainerSample {
    cpu_total: u64,
    cpu_system: u64,
    net_sent: u64,
    net_recv: u64,
    io_read: u64,
    io_write: u64,
    at: Instant,
}

#[derive(Clone, Default)]
struct ImageUpdateStatus {
    available: bool,
    checked_at: Option<Instant>,
    checking: bool,
}

const IMAGE_UPDATE_INTERVAL: Duration = Duration::from_secs(3600);

#[derive(Clone)]
pub struct DockerClient {
    http: reqwest::Client,
    base: String,
    unix_socket: Option<String>,
    tracker: Arc<Mutex<ContainerTracker>>,
    image_updates: Arc<Mutex<HashMap<String, ImageUpdateStatus>>>,
    registry_scheme: String,
}

impl DockerClient {
    pub fn from_env() -> Option<Self> {
        let host = match crate::get_env("DOCKER_HOST") {
            Some(value) => {
                let value = value.trim().to_string();
                if value.is_empty() {
                    return None;
                }
                value
            }
            None => default_docker_host()?,
        };
        Self::from_host(&host)
    }

    pub fn from_host(host: &str) -> Option<Self> {
        let host = host.trim();
        let (base, unix_socket) = if let Some(path) = host.strip_prefix("unix://") {
            #[cfg(unix)]
            {
                ("http://localhost".to_string(), Some(path.to_string()))
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                return None;
            }
        } else if let Some(rest) = host.strip_prefix("tcp://") {
            (format!("http://{rest}"), None)
        } else if host.starts_with("http://") || host.starts_with("https://") {
            (host.trim_end_matches('/').to_string(), None)
        } else {
            return None;
        };
        #[allow(unused_mut)]
        let mut builder = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .user_agent("Docker-Client/");
        #[cfg(unix)]
        if let Some(path) = &unix_socket {
            builder = builder.unix_socket(path.as_str());
        }
        let http = builder.build().ok()?;
        Some(Self {
            http,
            base,
            unix_socket,
            tracker: Arc::new(Mutex::new(ContainerTracker::default())),
            image_updates: Arc::new(Mutex::new(HashMap::new())),
            registry_scheme: "https".into(),
        })
    }

    fn validate_container_id(id: &str) -> Result<(), String> {
        if (12..=64).contains(&id.len()) && id.chars().all(|c| c.is_ascii_hexdigit()) {
            Ok(())
        } else {
            Err("invalid container id".into())
        }
    }

    async fn get(&self, path: &str) -> Result<reqwest::Response, String> {
        let url = format!("{}{}", self.base, path);
        self.http.get(url).send().await.map_err(|err| {
            if self.unix_socket.is_some() {
                format!("docker api request failed: {err}")
            } else {
                err.to_string()
            }
        })
    }

    pub async fn get_logs(&self, container_id: &str) -> Result<String, String> {
        Self::validate_container_id(container_id)?;
        let path = format!(
            "/containers/{container_id}/logs?timestamps=1&stdout=1&stderr=1&tail={LOGS_TAIL}"
        );
        let response = self.get(&path).await?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            let body = body.trim().chars().take(1024).collect::<String>();
            return Err(format!("logs request failed: {status}: {body}"));
        }
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let bytes = response.bytes().await.map_err(|err| err.to_string())?;
        let multiplexed = content_type.ends_with("multiplexed-stream") || looks_multiplexed(&bytes);
        let raw = if multiplexed {
            decode_docker_log_stream(&bytes, true)?
        } else {
            let truncated = &bytes[..bytes.len().min(MAX_TOTAL_LOG_SIZE)];
            String::from_utf8_lossy(truncated).into_owned()
        };
        Ok(strip_ansi(&raw))
    }

    pub async fn get_info(&self, container_id: &str) -> Result<String, String> {
        Self::validate_container_id(container_id)?;
        let path = format!("/containers/{container_id}/json");
        let response = self.get(&path).await?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            let body = body.trim().chars().take(1024).collect::<String>();
            return Err(format!("container info request failed: {status}: {body}"));
        }
        let mut value: Value = response.json().await.map_err(|err| err.to_string())?;
        if let Some(config) = value.get_mut("Config").and_then(Value::as_object_mut) {
            config.remove("Env");
        }
        serde_json::to_string(&value).map_err(|err| err.to_string())
    }

    /// Collect running container stats for CombinedData key 2.
    pub async fn get_containers(&self, _cache_time_ms: u16) -> Result<Vec<Cbor>, String> {
        let response = self
            .get("/containers/json")
            .await
            .map_err(|err| err.to_string())?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(format!(
                "container list request failed: {status}: {}",
                body.trim().chars().take(1024).collect::<String>()
            ));
        }
        let list: Value = response.json().await.map_err(|err| err.to_string())?;
        let items = list.as_array().cloned().unwrap_or_default();
        let include_stopped = crate::get_env("DOCKER_STOPPED_CONTAINERS")
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let exclude: Vec<String> = crate::get_env("EXCLUDE_CONTAINERS")
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let images: Vec<String> = items
            .iter()
            .filter_map(|item| item.get("Image").and_then(Value::as_str))
            .map(ToString::to_string)
            .collect();
        self.refresh_image_updates(&images);
        let mut out = Vec::new();
        for item in items {
            let Some(id) = item.get("Id").and_then(Value::as_str) else {
                continue;
            };
            if id.len() < 12 {
                continue;
            }
            let id_short = id[..12].to_string();
            let name = item
                .get("Names")
                .and_then(Value::as_array)
                .and_then(|names| names.first())
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim_start_matches('/')
                .to_string();
            if exclude.iter().any(|pattern| wildcard_match(&name, pattern)) {
                continue;
            }
            let image = item.get("Image").and_then(Value::as_str).unwrap_or("");
            let update_available = self.cached_image_update(image);
            let state = item.get("State").and_then(Value::as_str).unwrap_or("");
            let running = state.is_empty() || state == "running";
            if !running {
                if !include_stopped {
                    continue;
                }
                let (status_text, _health) =
                    parse_docker_status(item.get("Status").and_then(Value::as_str).unwrap_or(""));
                let image = item.get("Image").and_then(Value::as_str).unwrap_or("");
                out.push(container_stats_cbor(
                    &name,
                    &id_short,
                    image,
                    &status_text,
                    0,
                    0.0,
                    0.0,
                    [0, 0],
                    None,
                    &container_ports_string(&item),
                    &container_stack(&item),
                    update_available,
                ));
                continue;
            }
            let stats = match self
                .fetch_container_stats(&id_short, &name, &item, update_available)
                .await
            {
                Ok(stats) => stats,
                Err(err) => {
                    eprintln!("container stats failed for {name}: {err}");
                    continue;
                }
            };
            out.push(stats);
        }
        Ok(out)
    }

    async fn fetch_container_stats(
        &self,
        id_short: &str,
        name: &str,
        info: &Value,
        update_available: bool,
    ) -> Result<Cbor, String> {
        let response = self
            .get(&format!("/containers/{id_short}/stats?stream=0&one-shot=1"))
            .await
            .map_err(|err| err.to_string())?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!("container stats request failed: {status}"));
        }
        let api: Value = response.json().await.map_err(|err| err.to_string())?;
        let cpu_total = api
            .pointer("/cpu_stats/cpu_usage/total_usage")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let cpu_system = api
            .pointer("/cpu_stats/system_cpu_usage")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let mem_usage = api
            .pointer("/memory_stats/usage")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let inactive = api
            .pointer("/memory_stats/stats/inactive_file")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let cache = api
            .pointer("/memory_stats/stats/cache")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let mem_cache = if inactive != 0 { inactive } else { cache };
        let used_memory = mem_usage.saturating_sub(mem_cache);
        const MAX_MEMORY_USAGE: u64 = 1 << 50;
        if used_memory == 0 || used_memory > MAX_MEMORY_USAGE {
            return Err("bad memory stats".into());
        }
        let mut net_sent = 0u64;
        let mut net_recv = 0u64;
        if let Some(networks) = api
            .get("networks")
            .or_else(|| api.get("Networks"))
            .and_then(Value::as_object)
        {
            for network in networks.values() {
                net_sent = net_sent
                    .saturating_add(network.get("tx_bytes").and_then(Value::as_u64).unwrap_or(0));
                net_recv = net_recv
                    .saturating_add(network.get("rx_bytes").and_then(Value::as_u64).unwrap_or(0));
            }
        }
        let blkio_present = api
            .pointer("/blkio_stats/io_service_bytes_recursive")
            .and_then(Value::as_array)
            .is_some();
        let mut io_read = 0u64;
        let mut io_write = 0u64;
        if let Some(entries) = api
            .pointer("/blkio_stats/io_service_bytes_recursive")
            .and_then(Value::as_array)
        {
            for entry in entries {
                let op = entry.get("op").and_then(Value::as_str).unwrap_or("");
                let value = entry.get("value").and_then(Value::as_u64).unwrap_or(0);
                if op.eq_ignore_ascii_case("read") {
                    io_read = io_read.saturating_add(value);
                } else if op.eq_ignore_ascii_case("write") {
                    io_write = io_write.saturating_add(value);
                }
            }
        }
        let now = Instant::now();
        let previous = self
            .tracker
            .lock()
            .ok()
            .and_then(|mut tracker| tracker.previous.remove(id_short));
        let (cpu_pct, bw_sent, bw_recv, disk_io) = match previous {
            Some(prev) => {
                let elapsed = now.duration_since(prev.at).as_secs_f64();
                let cpu_pct = if cpu_system > prev.cpu_system && cpu_total > prev.cpu_total {
                    let cpu_delta = cpu_total - prev.cpu_total;
                    let system_delta = cpu_system - prev.cpu_system;
                    cpu_delta as f64 / system_delta as f64 * 100.0
                } else {
                    0.0
                };
                let (sent, recv) = if elapsed > 0.0 {
                    (
                        (net_sent.saturating_sub(prev.net_sent) as f64 / elapsed) as u64,
                        (net_recv.saturating_sub(prev.net_recv) as f64 / elapsed) as u64,
                    )
                } else {
                    (0, 0)
                };
                let disk = if blkio_present {
                    Some(if elapsed > 0.0 {
                        [
                            (io_read.saturating_sub(prev.io_read) as f64 / elapsed) as u64,
                            (io_write.saturating_sub(prev.io_write) as f64 / elapsed) as u64,
                        ]
                    } else {
                        [0, 0]
                    })
                } else {
                    None
                };
                ((cpu_pct * 100.0).round() / 100.0, sent, recv, disk)
            }
            None => (0.0, 0, 0, if blkio_present { Some([0, 0]) } else { None }),
        };
        if cpu_pct > 100.0 {
            return Err("cpu pct greater than 100".into());
        }
        if let Ok(mut tracker) = self.tracker.lock() {
            tracker.previous.insert(
                id_short.to_string(),
                ContainerSample {
                    cpu_total,
                    cpu_system,
                    net_sent,
                    net_recv,
                    io_read,
                    io_write,
                    at: now,
                },
            );
        }
        let (status_text, health) =
            parse_docker_status(info.get("Status").and_then(Value::as_str).unwrap_or(""));
        let health = info
            .pointer("/Health/Status")
            .and_then(Value::as_str)
            .and_then(parse_docker_health)
            .unwrap_or(health);
        let image = info.get("Image").and_then(Value::as_str).unwrap_or("");
        let mem_mb = ((used_memory as f64 / 1_048_576.0) * 100.0).round() / 100.0;
        Ok(container_stats_cbor(
            name,
            id_short,
            image,
            &status_text,
            health,
            cpu_pct,
            mem_mb,
            [bw_sent, bw_recv],
            disk_io,
            &container_ports_string(info),
            &container_stack(info),
            update_available,
        ))
    }

    // -----------------------------------------------------------------------
    // Container image update checks (docker_image_updates.go / docker_registry.go)
    // -----------------------------------------------------------------------

    fn refresh_image_updates(&self, images: &[String]) {
        if crate::get_env("DOCKER_IMAGE_CHECK").as_deref() == Some("false") {
            return;
        }
        let mut pending: Vec<(String, String)> = Vec::new();
        let active: std::collections::HashSet<String> = images
            .iter()
            .filter_map(|image| normalize_image_reference(image).map(|n| n.key))
            .collect();
        if let Ok(mut cache) = self.image_updates.lock() {
            cache.retain(|key, _| active.contains(key));
            for image in images {
                let Some(normalized) = normalize_image_reference(image) else {
                    continue;
                };
                let entry = cache.entry(normalized.key.clone()).or_default();
                let stale = entry
                    .checked_at
                    .is_none_or(|at| at.elapsed() >= IMAGE_UPDATE_INTERVAL);
                if stale && !entry.checking {
                    entry.checking = true;
                    pending.push((normalized.key, image.clone()));
                }
            }
        }
        if pending.is_empty() {
            return;
        }
        let client = self.clone();
        tokio::spawn(async move {
            let semaphore = Arc::new(tokio::sync::Semaphore::new(2));
            let mut tasks = Vec::new();
            for (key, image) in pending {
                let client = client.clone();
                let semaphore = semaphore.clone();
                tasks.push(tokio::spawn(async move {
                    let Ok(_permit) = semaphore.acquire_owned().await else {
                        return;
                    };
                    let available = client.check_image_update(&image).await.unwrap_or(false);
                    if let Ok(mut cache) = client.image_updates.lock()
                        && let Some(entry) = cache.get_mut(&key)
                    {
                        entry.available = available;
                        entry.checked_at = Some(Instant::now());
                        entry.checking = false;
                    }
                }));
            }
            for task in tasks {
                let _ = task.await;
            }
        });
    }

    #[allow(dead_code)]
    pub async fn refresh_image_updates_now(&self, images: &[String]) {
        for image in images {
            let Some(normalized) = normalize_image_reference(image) else {
                continue;
            };
            let available = self.check_image_update(image).await.unwrap_or(false);
            if let Ok(mut cache) = self.image_updates.lock() {
                let entry = cache.entry(normalized.key).or_default();
                entry.available = available;
                entry.checked_at = Some(Instant::now());
            }
        }
    }

    pub fn cached_image_update(&self, image: &str) -> bool {
        let Some(normalized) = normalize_image_reference(image) else {
            return false;
        };
        self.image_updates
            .lock()
            .ok()
            .and_then(|cache| cache.get(&normalized.key).map(|s| s.available))
            .unwrap_or(false)
    }

    pub async fn check_image_update(&self, image: &str) -> Result<bool, String> {
        let Some(normalized) = normalize_image_reference(image) else {
            // Digest-pinned or invalid references cannot move to a new version.
            return Ok(false);
        };
        let local_digests = self
            .inspect_image_digests(image, &normalized.registry, &normalized.repository)
            .await?;
        let remote_digest = self
            .registry_image_digest(
                &normalized.registry,
                &normalized.repository,
                &normalized.tag,
            )
            .await?;
        Ok(!local_digests.iter().any(|digest| digest == &remote_digest))
    }

    async fn inspect_image_digests(
        &self,
        image: &str,
        registry: &str,
        repository: &str,
    ) -> Result<Vec<String>, String> {
        let encoded = percent_encode_path(image);
        let response = self
            .get(&format!("/images/{encoded}/json"))
            .await
            .map_err(|err| format!("inspect image {image:?}: {err}"))?;
        if !response.status().is_success() {
            return Err(format!(
                "inspect image {image:?} failed: {}",
                response.status()
            ));
        }
        let value: Value = response
            .json()
            .await
            .map_err(|err| format!("decode image inspect {image:?}: {err}"))?;
        let repo_digests: Vec<String> = value
            .get("RepoDigests")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if repo_digests.is_empty() {
            return Err(format!(
                "inspect image {image:?} returned no repository digests"
            ));
        }
        let digests = matching_repository_digests(&repo_digests, registry, repository);
        if digests.is_empty() {
            return Err(format!(
                "inspect image {image:?} returned no valid digest for {registry}/{repository}"
            ));
        }
        Ok(digests)
    }

    async fn registry_image_digest(
        &self,
        registry: &str,
        repository: &str,
        tag: &str,
    ) -> Result<String, String> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|err| err.to_string())?;
        let token = registry_token(&client, registry, repository).await?;
        let host = if registry == "docker.io" {
            "registry-1.docker.io"
        } else {
            registry
        };
        let manifest_url = format!(
            "{}://{host}/v2/{repository}/manifests/{}",
            self.registry_scheme,
            percent_encode_path(tag)
        );
        let mut response = do_manifest_request(&client, &manifest_url, &token).await?;
        if response.status().as_u16() == 401
            && token.is_empty()
            && let Some(challenge) = response
                .headers()
                .get("www-authenticate")
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string)
            && let Ok(challenge_token) = bearer_token_from_challenge(&client, &challenge).await
            && !challenge_token.is_empty()
        {
            response = do_manifest_request(&client, &manifest_url, &challenge_token).await?;
        }
        if response.status().as_u16() != 200 {
            return Err(format!(
                "manifest request for {repository}:{tag} failed: {}",
                response.status()
            ));
        }
        let remote = response
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim()
            .to_string();
        if !valid_digest(&remote) {
            return Err(format!(
                "manifest request for {repository}:{tag} returned invalid digest: {remote}"
            ));
        }
        Ok(remote)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NormalizedImage {
    key: String,
    registry: String,
    repository: String,
    tag: String,
}

fn normalize_image_reference(image: &str) -> Option<NormalizedImage> {
    let image = image.trim();
    if image.is_empty() {
        return None;
    }
    // Digest-pinned references are immutable and never checked for updates.
    if image.contains('@') {
        return None;
    }
    let slash_idx = image.rfind('/');
    let (name_part, tag) = match image.rfind(':') {
        Some(idx) if slash_idx.is_none_or(|slash| idx > slash) => {
            (&image[..idx], &image[idx + 1..])
        }
        _ => (image, "latest"),
    };
    if name_part.is_empty() || tag.is_empty() {
        return None;
    }
    let (registry, repository) = match name_part.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first == "localhost" =>
        {
            let domain = if first == "index.docker.io" {
                "docker.io"
            } else {
                first
            };
            (domain.to_string(), rest.to_string())
        }
        Some(_) => ("docker.io".to_string(), name_part.to_string()),
        None => ("docker.io".to_string(), format!("library/{name_part}")),
    };
    if repository.is_empty() {
        return None;
    }
    let key = format!("{registry}/{repository}:{tag}");
    Some(NormalizedImage {
        key,
        registry,
        repository,
        tag: tag.to_string(),
    })
}

fn canonical_registry(registry: &str) -> &str {
    if registry == "index.docker.io" {
        "docker.io"
    } else {
        registry
    }
}

fn same_registry(left: &str, right: &str) -> bool {
    let left = canonical_registry(left);
    let right = canonical_registry(right);
    left == right
        || (left == "ghcr.io" && right == "lscr.io")
        || (left == "lscr.io" && right == "ghcr.io")
}

fn valid_digest(raw: &str) -> bool {
    let Some((algorithm, encoded)) = raw.split_once(':') else {
        return false;
    };
    if algorithm.is_empty() || encoded.is_empty() {
        return false;
    }
    if !algorithm
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'_' | b'-'))
    {
        return false;
    }
    match algorithm {
        "sha256" => encoded.len() == 64 && encoded.bytes().all(|b| b.is_ascii_hexdigit()),
        "sha384" => encoded.len() == 96 && encoded.bytes().all(|b| b.is_ascii_hexdigit()),
        "sha512" => encoded.len() == 128 && encoded.bytes().all(|b| b.is_ascii_hexdigit()),
        _ => encoded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'_' | b'-' | b'=')),
    }
}

fn matching_repository_digests(
    repo_digests: &[String],
    registry: &str,
    repository: &str,
) -> Vec<String> {
    let mut digests = Vec::new();
    for raw in repo_digests {
        let raw = raw.trim();
        let Some(at) = raw.rfind('@') else {
            continue;
        };
        if at == 0 || at + 1 >= raw.len() || raw[..at].contains('@') {
            continue;
        }
        let repo_part = &raw[..at];
        let Some(parsed) = normalize_image_reference(repo_part) else {
            continue;
        };
        // Tagged references around '@' (e.g. nginx:1.2@sha256:...) are rejected.
        if let Some(colon) = repo_part.rfind(':')
            && colon > repo_part.rfind('/').unwrap_or(0)
        {
            continue;
        }
        if parsed.repository != repository || !same_registry(&parsed.registry, registry) {
            continue;
        }
        let digest = raw[at + 1..].trim();
        if !valid_digest(digest) {
            continue;
        }
        digests.push(digest.to_string());
    }
    digests
}

fn percent_encode_path(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

const IMAGE_MANIFEST_ACCEPT: &str = "application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json";

async fn do_manifest_request(
    client: &reqwest::Client,
    url: &str,
    token: &str,
) -> Result<reqwest::Response, String> {
    let mut request = client.head(url).header("Accept", IMAGE_MANIFEST_ACCEPT);
    if !token.is_empty() {
        request = request.header("Authorization", format!("Bearer {token}"));
    }
    request
        .send()
        .await
        .map_err(|err| format!("fetch manifest failed: {}", err.without_url()))
}

async fn registry_token(
    client: &reqwest::Client,
    registry: &str,
    repository: &str,
) -> Result<String, String> {
    let auth_url = match registry {
        "docker.io" => format!(
            "https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repository}:pull"
        ),
        "ghcr.io" | "lscr.io" => {
            format!("https://ghcr.io/token?service=ghcr.io&scope=repository:{repository}:pull")
        }
        _ => return Ok(String::new()),
    };
    let response = client.get(&auth_url).send().await.map_err(|err| {
        format!(
            "fetch registry auth token for {repository}: {}",
            err.without_url()
        )
    })?;
    if response.status().as_u16() != 200 {
        return Err(format!(
            "registry auth request for {repository} failed: {}",
            response.status()
        ));
    }
    let value: Value = response
        .json()
        .await
        .map_err(|err| format!("decode registry auth response for {repository}: {err}"))?;
    let token = value
        .get("token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if !token.is_empty() {
        return Ok(token);
    }
    let token = value
        .get("access_token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if token.is_empty() {
        return Err(format!(
            "registry auth response for {repository} contained no token"
        ));
    }
    Ok(token)
}

fn parse_bearer_challenge(header: &str) -> Option<HashMap<String, String>> {
    let header = header.trim();
    if header.len() < 6 || !header[..6].eq_ignore_ascii_case("bearer") {
        return None;
    }
    let mut rest = header[6..].trim();
    if rest.is_empty() {
        return None;
    }
    let mut params = HashMap::new();
    while !rest.is_empty() {
        let Some(eq) = rest.find('=') else {
            break;
        };
        if eq == 0 {
            break;
        }
        let key = rest[..eq].trim().to_ascii_lowercase();
        rest = rest[eq + 1..].trim_start();
        let value;
        if let Some(after_quote) = rest.strip_prefix('"') {
            if let Some(end) = after_quote.find('"') {
                value = after_quote[..end].to_string();
                rest = after_quote[end + 1..].trim_start();
            } else {
                value = after_quote.to_string();
                rest = "";
            }
        } else if let Some(comma) = rest.find(',') {
            value = rest[..comma].trim().to_string();
            rest = rest[comma + 1..].trim_start();
        } else {
            value = rest.trim().to_string();
            rest = "";
        }
        params.insert(key, value);
        rest = rest.trim_start().trim_start_matches(',').trim_start();
    }
    Some(params)
}

async fn bearer_token_from_challenge(
    client: &reqwest::Client,
    header: &str,
) -> Result<String, String> {
    let params = parse_bearer_challenge(header).ok_or_else(|| "no bearer challenge".to_string())?;
    let realm = params.get("realm").cloned().unwrap_or_default();
    if realm.is_empty() {
        return Err("bearer challenge missing realm".into());
    }
    let mut url =
        reqwest::Url::parse(&realm).map_err(|err| format!("parse bearer realm: {err}"))?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return Err(format!("bearer realm {realm:?} is not an https URL"));
    }
    if let Some(service) = params.get("service")
        && !service.is_empty()
        && !url.query_pairs().any(|(k, _)| k == "service")
    {
        url.query_pairs_mut().append_pair("service", service);
    }
    if let Some(scope) = params.get("scope")
        && !scope.is_empty()
        && !url.query_pairs().any(|(k, _)| k == "scope")
    {
        url.query_pairs_mut().append_pair("scope", scope);
    }
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|err| format!("fetch registry auth token: {}", err.without_url()))?;
    if response.status().as_u16() != 200 {
        return Err(format!(
            "registry auth request failed: {}",
            response.status()
        ));
    }
    let value: Value = response
        .json()
        .await
        .map_err(|err| format!("decode registry auth response: {err}"))?;
    let token = value
        .get("token")
        .or_else(|| value.get("access_token"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if token.is_empty() {
        return Err("registry auth response contained no token".into());
    }
    Ok(token)
}

fn container_stack(info: &Value) -> String {
    let labels = info.get("Labels").and_then(Value::as_object);
    let Some(labels) = labels else {
        return String::new();
    };
    for key in ["com.docker.stack.namespace", "com.docker.compose.project"] {
        if let Some(value) = labels.get(key).and_then(Value::as_str)
            && !value.is_empty()
        {
            return value.to_string();
        }
    }
    String::new()
}

fn container_ports_string(info: &Value) -> String {
    let Some(ports) = info.get("Ports").and_then(Value::as_array) else {
        return String::new();
    };
    let mut entries: Vec<(u64, String)> = ports
        .iter()
        .filter_map(|port| {
            let public = port.get("PublicPort").and_then(Value::as_u64).unwrap_or(0);
            if public == 0 {
                return None;
            }
            let ip = port
                .get("IP")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            Some((public, ip))
        })
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let mut seen = std::collections::HashSet::new();
    let mut parts = Vec::new();
    for (public, ip) in entries {
        let display_ip = if ip == "0.0.0.0" || ip == "::" {
            ""
        } else {
            &ip
        };
        let key = format!("{display_ip}:{public}");
        if !seen.insert(key) {
            continue;
        }
        if display_ip.is_empty() {
            parts.push(public.to_string());
        } else {
            parts.push(format!("{display_ip}:{public}"));
        }
    }
    parts.join(", ")
}

fn parse_docker_health(status: &str) -> Option<u8> {
    match status.trim().to_ascii_lowercase().as_str() {
        "none" => Some(0),
        "starting" => Some(1),
        "healthy" => Some(2),
        "unhealthy" => Some(3),
        _ => None,
    }
}

fn parse_docker_status(status: &str) -> (String, u8) {
    let trimmed = status.trim();
    if trimmed.is_empty() {
        return (String::new(), 0);
    }
    let trimmed = trimmed.replacen("About ", "", 1);
    let Some(open_idx) = trimmed.rfind('(') else {
        return (trimmed, 0);
    };
    if !trimmed.ends_with(')') {
        return (trimmed, 0);
    }
    let mut status_text = trimmed[..open_idx].trim().to_string();
    if status_text.is_empty() {
        status_text = trimmed.clone();
    }
    let mut health_text = trimmed[open_idx + 1..]
        .trim_end_matches(')')
        .trim()
        .to_string();
    if let Some((prefix, rest)) = health_text.split_once(':')
        && matches!(
            prefix.trim().to_ascii_lowercase().as_str(),
            "health" | "health status"
        )
    {
        health_text = rest.trim().to_string();
    }
    if let Some(health) = parse_docker_health(&health_text) {
        return (status_text, health);
    }
    (trimmed, 0)
}

fn wildcard_match(value: &str, pattern: &str) -> bool {
    fn inner(value: &[u8], pattern: &[u8]) -> bool {
        if pattern.is_empty() {
            return value.is_empty();
        }
        match pattern[0] {
            b'*' => {
                inner(value, &pattern[1..]) || (!value.is_empty() && inner(&value[1..], pattern))
            }
            b'?' => !value.is_empty() && inner(&value[1..], &pattern[1..]),
            c => !value.is_empty() && value[0] == c && inner(&value[1..], &pattern[1..]),
        }
    }
    inner(value.as_bytes(), pattern.as_bytes())
}

#[allow(clippy::too_many_arguments)]
fn container_stats_cbor(
    name: &str,
    id: &str,
    image: &str,
    status: &str,
    health: u8,
    cpu: f64,
    mem: f64,
    bandwidth: [u64; 2],
    disk_io: Option<[u64; 2]>,
    ports: &str,
    stack: &str,
    update_available: bool,
) -> Cbor {
    let mut entries = vec![
        (0, Cbor::Text(name.to_string())),
        (1, Cbor::Float((cpu * 100.0).round() / 100.0)),
        (2, Cbor::Float((mem * 100.0).round() / 100.0)),
        (5, Cbor::Uint(health as u64)),
        (6, Cbor::Text(status.to_string())),
        (7, Cbor::Text(id.to_string())),
        (8, Cbor::Text(image.to_string())),
    ];
    if bandwidth != [0, 0] {
        entries.push((
            9,
            Cbor::Array(vec![Cbor::Uint(bandwidth[0]), Cbor::Uint(bandwidth[1])]),
        ));
    }
    if !ports.is_empty() {
        entries.push((10, Cbor::Text(ports.to_string())));
    }
    if update_available {
        entries.push((11, Cbor::Bool(true)));
    }
    if !stack.is_empty() {
        entries.push((12, Cbor::Text(stack.to_string())));
    }
    if let Some(disk_io) = disk_io {
        entries.push((
            13,
            Cbor::Array(vec![Cbor::Uint(disk_io[0]), Cbor::Uint(disk_io[1])]),
        ));
    }
    Cbor::map(entries)
}

fn default_docker_host() -> Option<String> {
    let mut candidates = vec!["/var/run/docker.sock".to_string()];
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        candidates.push(
            std::path::Path::new(&runtime)
                .join("podman/podman.sock")
                .to_string_lossy()
                .to_string(),
        );
    }
    for path in candidates {
        if std::path::Path::new(&path).exists() {
            return Some(format!("unix://{path}"));
        }
    }
    None
}

fn looks_multiplexed(bytes: &[u8]) -> bool {
    if bytes.len() < 8 {
        return false;
    }
    (bytes[0] == 1 || bytes[0] == 2)
        && bytes[1] == 0
        && bytes[2] == 0
        && bytes[3] == 0
        && u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) <= MAX_LOG_FRAME_SIZE
}

fn decode_docker_log_stream(bytes: &[u8], multiplexed: bool) -> Result<String, String> {
    if !multiplexed {
        let truncated = &bytes[..bytes.len().min(MAX_TOTAL_LOG_SIZE)];
        return Ok(String::from_utf8_lossy(truncated).into_owned());
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 8 <= bytes.len() {
        let frame_len = u32::from_be_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        pos += 8;
        if frame_len == 0 {
            continue;
        }
        if frame_len > MAX_LOG_FRAME_SIZE as usize {
            return Err(format!(
                "log frame size ({frame_len}) exceeds maximum ({MAX_LOG_FRAME_SIZE})"
            ));
        }
        if out.len() + frame_len > MAX_TOTAL_LOG_SIZE {
            break;
        }
        let end = (pos + frame_len).min(bytes.len());
        out.extend_from_slice(&bytes[pos..end]);
        pos += frame_len;
        if end < pos {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn strip_ansi(input: &str) -> String {
    if !input.contains('\x1b') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_image_references_and_digest_pins() {
        let n = normalize_image_reference("nginx").unwrap();
        assert_eq!(n.key, "docker.io/library/nginx:latest");
        assert_eq!(n.registry, "docker.io");
        assert_eq!(n.repository, "library/nginx");
        assert_eq!(n.tag, "latest");
        let n = normalize_image_reference("myorg/app:1.2").unwrap();
        assert_eq!(n.key, "docker.io/myorg/app:1.2");
        let n = normalize_image_reference("ghcr.io/org/app:v1").unwrap();
        assert_eq!(n.key, "ghcr.io/org/app:v1");
        let n = normalize_image_reference("localhost:5000/repo:tag").unwrap();
        assert_eq!(n.registry, "localhost:5000");
        assert_eq!(n.repository, "repo");
        assert_eq!(n.tag, "tag");
        assert!(normalize_image_reference("nginx@sha256:abcdef0123456789").is_none());
        assert!(normalize_image_reference("").is_none());

        let digests = matching_repository_digests(
            &[
                "nginx@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                "docker.io/library/nginx:latest@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
                "other/repo@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into(),
                "nginx@sha256:nothex".into(),
            ],
            "docker.io",
            "library/nginx",
        );
        assert_eq!(digests.len(), 1);
        assert!(digests[0].starts_with("sha256:aaaa"));
    }

    #[test]
    fn parses_bearer_challenges() {
        let params = parse_bearer_challenge(
            r#"Bearer realm="https://auth.example/token",service="registry.example",scope="repository:org/app:pull""#,
        )
        .unwrap();
        assert_eq!(params.get("realm").unwrap(), "https://auth.example/token");
        assert_eq!(params.get("service").unwrap(), "registry.example");
        assert_eq!(params.get("scope").unwrap(), "repository:org/app:pull");
        assert!(parse_bearer_challenge("Basic abc").is_none());
    }

    #[tokio::test]
    async fn checks_image_updates_against_mock_registry() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const LOCAL_DIGEST: &str =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const REMOTE_DIGEST: &str =
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let updated = Arc::new(AtomicBool::new(false));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let updated_bg = updated.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let updated = updated_bg.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]);
                    let mut parts = request.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    if path.starts_with("/images/") && path.ends_with("/json") {
                        let body = serde_json::json!({
                            "RepoDigests": [format!("{addr}/repo@{}", LOCAL_DIGEST)]
                        })
                        .to_string();
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(response.as_bytes()).await;
                    } else if path.starts_with("/v2/repo/manifests/") {
                        let digest = if updated.load(Ordering::SeqCst) {
                            REMOTE_DIGEST
                        } else {
                            LOCAL_DIGEST
                        };
                        let response = if method == "HEAD" {
                            format!(
                                "HTTP/1.1 200 OK\r\nDocker-Content-Digest: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                digest
                            )
                        } else {
                            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_string()
                        };
                        let _ = stream.write_all(response.as_bytes()).await;
                    } else {
                        let _ = stream
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
            }
        });
        let mut client = DockerClient::from_host(&format!("tcp://{addr}")).unwrap();
        client.registry_scheme = "http".into();
        let image = format!("{addr}/repo:latest");
        assert!(!client.check_image_update(&image).await.unwrap());
        updated.store(true, Ordering::SeqCst);
        assert!(client.check_image_update(&image).await.unwrap());
        client
            .refresh_image_updates_now(std::slice::from_ref(&image))
            .await;
        assert!(client.cached_image_update(&image));
        // Digest-pinned references never report an update.
        assert!(
            !client
                .check_image_update(&format!("{image}@sha256:{}", "a".repeat(64)))
                .await
                .unwrap()
        );
    }

    #[test]
    fn validates_container_ids() {
        assert!(DockerClient::validate_container_id("abcdef123456").is_ok());
        assert!(DockerClient::validate_container_id("abc").is_err());
        assert!(DockerClient::validate_container_id("abcdef12345g").is_err());
    }

    #[tokio::test]
    async fn collects_container_stats_with_rates() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let calls = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let calls_bg = calls.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let calls = calls_bg.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]);
                    let path = request
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("")
                        .split('?')
                        .next()
                        .unwrap_or("")
                        .to_string();
                    let body = if path == "/containers/json" {
                        serde_json::json!([{
                            "Id": "0123456789abcdef0123456789abcdef",
                            "Names": ["/web"],
                            "State": "running",
                            "Status": "Up 1 hour (healthy)",
                            "Image": "nginx:latest",
                            "Ports": [{"PublicPort": 8080, "IP": "0.0.0.0"}],
                            "Labels": {"com.docker.compose.project": "proj"}
                        }])
                        .to_string()
                    } else if path.ends_with("/stats") {
                        let n = calls.fetch_add(1, Ordering::SeqCst);
                        let (cpu, sys, net_tx, net_rx, io_r, io_w) = if n == 0 {
                            (100, 1000, 2000, 1000, 100, 200)
                        } else {
                            (300, 2000, 6000, 3000, 400, 800)
                        };
                        serde_json::json!({
                            "cpu_stats": {"cpu_usage": {"total_usage": cpu}, "system_cpu_usage": sys},
                            "memory_stats": {"usage": 200 * 1024 * 1024, "stats": {"inactive_file": 50 * 1024 * 1024}},
                            "networks": {"eth0": {"rx_bytes": net_rx, "tx_bytes": net_tx}},
                            "blkio_stats": {"io_service_bytes_recursive": [
                                {"op": "Read", "value": io_r},
                                {"op": "Write", "value": io_w}
                            ]}
                        })
                        .to_string()
                    } else {
                        "{}".to_string()
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        let client = DockerClient::from_host(&format!("tcp://{addr}")).unwrap();
        let first = client.get_containers(60_000).await.unwrap();
        assert_eq!(first.len(), 1);
        let rendered = crate::cbor::encode(&first[0]).unwrap();
        let decoded = crate::cbor::decode(&rendered).unwrap();
        assert_eq!(decoded.get(0).and_then(|v| v.as_str()), Some("web"));
        assert_eq!(decoded.get(5).and_then(|v| v.as_u64()), Some(2));
        assert_eq!(decoded.get(10).and_then(|v| v.as_str()), Some("8080"));
        assert_eq!(decoded.get(12).and_then(|v| v.as_str()), Some("proj"));
        tokio::time::sleep(Duration::from_millis(60)).await;
        let second = client.get_containers(60_000).await.unwrap();
        let rendered = crate::cbor::encode(&second[0]).unwrap();
        let decoded = crate::cbor::decode(&rendered).unwrap();
        assert_eq!(decoded.get(1).and_then(|v| v.as_f64()), Some(20.0));
        assert_eq!(decoded.get(2).and_then(|v| v.as_f64()), Some(150.0));
        let bandwidth = match decoded.get(9) {
            Some(crate::cbor::Cbor::Array(items)) => items,
            other => panic!("missing bandwidth: {other:?}"),
        };
        assert!(bandwidth[0].as_u64().unwrap() > 0);
        let disk = match decoded.get(13) {
            Some(crate::cbor::Cbor::Array(items)) => items,
            other => panic!("missing disk io: {other:?}"),
        };
        assert!(disk[0].as_u64().unwrap() > 0);
    }

    #[test]
    fn decodes_multiplexed_logs_and_strips_ansi() {
        let mut frame = vec![1, 0, 0, 0];
        frame.extend_from_slice(&5u32.to_be_bytes());
        frame.extend_from_slice(b"hello");
        let out = decode_docker_log_stream(&frame, true).unwrap();
        assert_eq!(out, "hello");
        assert_eq!(strip_ansi("\x1b[31mred\x1b[0m plain"), "red plain");
        assert!(looks_multiplexed(&frame));
    }
}
