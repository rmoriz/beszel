//! Network monitor manager and probe implementations, ported from
//! `agent/network_monitor*.go`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::net::{TcpStream, UdpSocket, lookup_host};
use tokio::sync::{Mutex as AsyncMutex, watch};

use crate::VERSION;
use crate::cbor::Cbor;

const MAX_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_CACHE_TIME_MS: u16 = 60_000;
const RAW_RETENTION_MS: i64 = 61_000;
const BUCKET_COUNT: usize = 61;
const CERT_CHECK_INTERVAL_MS: i64 = 3_600_000;
const MONITOR_IDLE_TIMEOUT_MS: i64 = 180_000;
const MONITOR_FAILURE_LOG_INTERVAL_MS: i64 = 300_000;

pub const SYNC_ACTION_REPLACE: u8 = 0;
pub const SYNC_ACTION_UPSERT: u8 = 1;
pub const SYNC_ACTION_DELETE: u8 = 2;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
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

impl Config {
    fn from_cbor(value: &Cbor) -> Self {
        let get_text = |key: i64| {
            value
                .get(key)
                .and_then(Cbor::as_str)
                .unwrap_or("")
                .to_string()
        };
        let get_u64 = |key: i64| value.get(key).and_then(Cbor::as_u64).unwrap_or(0);
        Self {
            id: get_text(0),
            target: get_text(1),
            protocol: get_text(2),
            port: get_u64(3).min(u16::MAX as u64) as u16,
            interval: get_u64(4).min(u16::MAX as u64) as u16,
            server: get_text(5),
            skip_tls_verify: value.get(6).and_then(Cbor::as_bool).unwrap_or(false),
            ip_version: get_u64(7).min(255) as u8,
            status_codes: get_text(8),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct CertInfo {
    pub expires: i64,
    pub issuer: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct MonitorResult {
    pub avg_response: i64,
    pub avg_response_1h: i64,
    pub min_response: i64,
    pub min_response_1h: i64,
    pub max_response: i64,
    pub max_response_1h: i64,
    pub packet_loss: f64,
    pub packet_loss_1h: f64,
    pub last_probe_at: i64,
    pub sample_count: i64,
    pub total_count: i64,
    pub success_count: i64,
    pub response_sum: i64,
    pub cert: Option<CertInfo>,
}

impl MonitorResult {
    pub fn to_cbor(&self) -> Cbor {
        let mut entries: Vec<(i64, Cbor)> = Vec::new();
        fn push_i(entries: &mut Vec<(i64, Cbor)>, key: i64, value: i64) {
            if value != 0 {
                entries.push((key, Cbor::Int(value)));
            }
        }
        push_i(&mut entries, 0, self.avg_response);
        push_i(&mut entries, 1, self.avg_response_1h);
        push_i(&mut entries, 2, self.min_response);
        push_i(&mut entries, 3, self.min_response_1h);
        push_i(&mut entries, 4, self.max_response);
        push_i(&mut entries, 5, self.max_response_1h);
        if self.packet_loss != 0.0 {
            entries.push((6, Cbor::Float(self.packet_loss)));
        }
        if self.packet_loss_1h != 0.0 {
            entries.push((7, Cbor::Float(self.packet_loss_1h)));
        }
        entries.push((8, Cbor::Int(self.last_probe_at)));
        push_i(&mut entries, 9, self.sample_count);
        entries.push((10, Cbor::Int(self.total_count)));
        entries.push((11, Cbor::Int(self.success_count)));
        entries.push((12, Cbor::Int(self.response_sum)));
        if let Some(cert) = &self.cert {
            let mut cert_entries = vec![(0, Cbor::Int(cert.expires))];
            if !cert.issuer.is_empty() {
                cert_entries.push((1, Cbor::Text(cert.issuer.clone())));
            }
            entries.push((13, Cbor::map(cert_entries)));
        }
        Cbor::map(entries)
    }
}

#[derive(Debug, Clone)]
struct Sample {
    response_us: i64,
    timestamp_ms: i64,
}

#[derive(Debug, Clone)]
struct Aggregate {
    sum_us: i64,
    min_us: i64,
    max_us: i64,
    total_count: i64,
    success_count: i64,
}

impl Aggregate {
    fn new() -> Self {
        Self {
            sum_us: 0,
            min_us: i64::MAX,
            max_us: 0,
            total_count: 0,
            success_count: 0,
        }
    }

    fn add_response(&mut self, response_us: i64) {
        self.total_count += 1;
        if response_us < 0 {
            return;
        }
        self.success_count += 1;
        self.sum_us += response_us;
        if response_us < self.min_us {
            self.min_us = response_us;
        }
        if response_us > self.max_us {
            self.max_us = response_us;
        }
    }

    fn add_aggregate(&mut self, other: &Aggregate) {
        if other.total_count == 0 {
            return;
        }
        self.total_count += other.total_count;
        self.success_count += other.success_count;
        self.sum_us += other.sum_us;
        if other.success_count == 0 {
            return;
        }
        if self.min_us == i64::MAX || other.min_us < self.min_us {
            self.min_us = other.min_us;
        }
        if other.max_us > self.max_us {
            self.max_us = other.max_us;
        }
    }

    fn has_data(&self) -> bool {
        self.total_count > 0
    }

    fn avg_response(&self) -> i64 {
        if self.success_count == 0 {
            0
        } else {
            self.sum_us / self.success_count
        }
    }

    fn loss_percentage(&self) -> f64 {
        if self.total_count == 0 {
            0.0
        } else {
            let pct =
                (self.total_count - self.success_count) as f64 / self.total_count as f64 * 100.0;
            (pct * 100.0).round() / 100.0
        }
    }

    fn result(&self) -> MonitorResult {
        let mut result = MonitorResult {
            avg_response: self.avg_response(),
            min_response: self.min_us,
            max_response: self.max_us,
            packet_loss: self.loss_percentage(),
            total_count: self.total_count,
            success_count: self.success_count,
            response_sum: self.sum_us,
            ..Default::default()
        };
        if self.success_count == 0 {
            result.min_response = 0;
            result.max_response = 0;
        }
        result
    }
}

#[derive(Debug, Clone)]
struct Bucket {
    minute: i64,
    filled: bool,
    stats: Aggregate,
}

impl Default for Bucket {
    fn default() -> Self {
        Self {
            minute: 0,
            filled: false,
            stats: Aggregate::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct History {
    sample_count: i64,
    samples: Vec<Sample>,
    buckets: Vec<Bucket>,
}

impl History {
    fn new() -> Self {
        Self {
            sample_count: 0,
            samples: Vec::new(),
            buckets: vec![Bucket::default(); BUCKET_COUNT],
        }
    }

    fn record(&mut self, sample: Sample) -> MonitorResult {
        self.add_sample(sample.clone());
        self.result(Duration::from_millis(60_000), sample.timestamp_ms)
            .unwrap_or_default()
    }

    fn add_sample(&mut self, sample: Sample) {
        self.sample_count += 1;
        let cutoff = sample.timestamp_ms - RAW_RETENTION_MS;
        let start = self
            .samples
            .iter()
            .position(|s| s.timestamp_ms >= cutoff)
            .unwrap_or(self.samples.len());
        if start > 0 {
            self.samples.drain(0..start);
        }
        let minute = sample.timestamp_ms.div_euclid(60_000);
        let idx = minute.rem_euclid(BUCKET_COUNT as i64) as usize;
        let bucket = &mut self.buckets[idx];
        if !bucket.filled || bucket.minute != minute {
            bucket.minute = minute;
            bucket.filled = true;
            bucket.stats = Aggregate::new();
        }
        bucket.stats.add_response(sample.response_us);
        self.samples.push(sample);
    }

    fn aggregate_since(&self, duration_ms: i64, now: i64) -> Aggregate {
        let cutoff = now - duration_ms;
        if duration_ms <= RAW_RETENTION_MS {
            let mut agg = Aggregate::new();
            for sample in &self.samples {
                if sample.timestamp_ms >= cutoff {
                    agg.add_response(sample.response_us);
                }
            }
            agg
        } else {
            let start_minute = cutoff.div_euclid(60_000);
            let end_minute = now.div_euclid(60_000);
            let mut agg = Aggregate::new();
            for bucket in &self.buckets {
                if bucket.filled && bucket.minute >= start_minute && bucket.minute <= end_minute {
                    agg.add_aggregate(&bucket.stats);
                }
            }
            agg
        }
    }

    fn latest_aggregate(&self) -> Aggregate {
        let mut agg = Aggregate::new();
        if let Some(sample) = self.samples.last() {
            agg.add_response(sample.response_us);
        }
        agg
    }

    fn result(&self, duration: Duration, now: i64) -> Option<MonitorResult> {
        let duration_ms = duration.as_millis() as i64;
        let mut agg = self.aggregate_since(duration_ms, now);
        if !agg.has_data() {
            agg = self.latest_aggregate();
        }
        let hour = self.aggregate_since(3_600_000, now);
        if !agg.has_data() {
            return None;
        }
        let mut result = agg.result();
        if let Some(last) = self.samples.last() {
            result.last_probe_at = last.timestamp_ms;
        }
        result.avg_response_1h = hour.avg_response();
        result.min_response_1h = hour.min_us;
        result.max_response_1h = hour.max_us;
        result.packet_loss_1h = hour.loss_percentage();
        result.sample_count = self.sample_count;
        if hour.success_count == 0 {
            result.min_response_1h = 0;
            result.max_response_1h = 0;
        }
        Some(result)
    }
}

#[derive(Default)]
struct CertState {
    cert: Option<CertInfo>,
    unsent: bool,
    checking: bool,
    next_check_ms: i64,
}

struct Task {
    config: Config,
    history: Arc<Mutex<History>>,
    cert: Arc<Mutex<CertState>>,
    probe_lock: Arc<AsyncMutex<()>>,
    cancel: watch::Sender<bool>,
    cancelled: Arc<AtomicBool>,
    failure_log_ms: AtomicI64,
}

impl Task {
    fn new(config: Config) -> Self {
        let (cancel, _) = watch::channel(false);
        Self {
            config,
            history: Arc::new(Mutex::new(History::new())),
            cert: Arc::new(Mutex::new(CertState::default())),
            probe_lock: Arc::new(AsyncMutex::new(())),
            cancel,
            cancelled: Arc::new(AtomicBool::new(false)),
            failure_log_ms: AtomicI64::new(0),
        }
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        let _ = self.cancel.send(true);
    }

    async fn run_probe(&self) -> Option<MonitorResult> {
        let _guard = self.probe_lock.lock().await;
        if self.cancelled.load(Ordering::SeqCst) {
            return None;
        }
        let probe_result = probe_config(&self.config).await;
        if self.cancelled.load(Ordering::SeqCst) {
            return None;
        }
        let now = now_ms();
        let response_us = match probe_result {
            Ok(us) => {
                self.failure_log_ms.store(0, Ordering::SeqCst);
                us
            }
            Err(err) => {
                let now_unix = now;
                let last = self.failure_log_ms.load(Ordering::SeqCst);
                if last == 0
                    || now_unix < last
                    || now_unix - last >= MONITOR_FAILURE_LOG_INTERVAL_MS
                {
                    self.failure_log_ms.store(now_unix, Ordering::SeqCst);
                    eprintln!(
                        "monitor failed: {err} (target={}, protocol={})",
                        self.config.target, self.config.protocol
                    );
                }
                -1
            }
        };
        let mut history = self.history.lock().ok()?;
        Some(history.record(Sample {
            response_us,
            timestamp_ms: now,
        }))
    }

    async fn refresh_cert(&self) {
        if !cert_check_enabled(&self.config) {
            return;
        }
        {
            let Ok(mut state) = self.cert.lock() else {
                return;
            };
            if state.checking || now_ms() < state.next_check_ms {
                return;
            }
            state.checking = true;
        }
        let info = check_cert(&self.config.target, self.config.ip_version).await;
        let Ok(mut state) = self.cert.lock() else {
            return;
        };
        state.checking = false;
        if self.cancelled.load(Ordering::SeqCst) {
            return;
        }
        state.next_check_ms = now_ms() + CERT_CHECK_INTERVAL_MS;
        match info {
            Ok(info) => {
                state.cert = Some(info);
                state.unsent = true;
            }
            Err(err) => {
                eprintln!(
                    "certificate check failed: {err} (target={})",
                    self.config.target
                );
            }
        }
    }

    fn cert_info(&self) -> Option<CertInfo> {
        self.cert.lock().ok()?.cert.clone()
    }

    fn take_unsent_cert(&self) -> Option<CertInfo> {
        let mut state = self.cert.lock().ok()?;
        if !state.unsent {
            return None;
        }
        state.unsent = false;
        state.cert.clone()
    }

    fn start(self: &Arc<Self>) {
        let interval = if self.config.interval < 1 {
            30_000
        } else {
            self.config.interval as u64 * 1000
        };
        // Initial delay between half an interval and a full interval.
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u64)
            .unwrap_or(0);
        let half = interval / 2;
        let delay = if interval > 0 {
            half + (seed % interval.max(1))
        } else {
            0
        };
        let task = self.clone();
        let mut cancel_rx = task.cancel.subscribe();
        tokio::spawn(async move {
            tokio::select! {
                _ = cancel_rx.changed() => return,
                _ = tokio::time::sleep(Duration::from_millis(delay)) => {}
            }
            if task.cancelled.load(Ordering::SeqCst) {
                return;
            }
            task.run_probe().await;
            task.refresh_cert().await;
            let mut ticker = tokio::time::interval(Duration::from_millis(interval));
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = cancel_rx.changed() => return,
                    _ = ticker.tick() => {
                        if task.cancelled.load(Ordering::SeqCst) {
                            return;
                        }
                        if task.manager_idle() {
                            continue;
                        }
                        task.run_probe().await;
                        task.refresh_cert().await;
                    }
                }
            }
        });
    }

    fn manager_idle(&self) -> bool {
        manager_last_request_ms().load(Ordering::SeqCst) != 0
            && now_ms() - manager_last_request_ms().load(Ordering::SeqCst)
                >= MONITOR_IDLE_TIMEOUT_MS
    }
}

static LAST_HUB_REQUEST_MS: AtomicI64 = AtomicI64::new(0);

fn manager_last_request_ms() -> &'static AtomicI64 {
    &LAST_HUB_REQUEST_MS
}

pub fn mark_hub_request() {
    LAST_HUB_REQUEST_MS.store(now_ms(), Ordering::SeqCst);
}

pub struct MonitorManager {
    monitors: Mutex<HashMap<String, Arc<Task>>>,
}

impl Default for MonitorManager {
    fn default() -> Self {
        Self::new()
    }
}

impl MonitorManager {
    pub fn new() -> Self {
        Self {
            monitors: Mutex::new(HashMap::new()),
        }
    }

    pub fn sync_monitors(&self, configs: Vec<Config>) {
        let Ok(mut monitors) = self.monitors.lock() else {
            return;
        };
        let mut new_map: HashMap<String, Config> = HashMap::new();
        for cfg in configs {
            if !cfg.id.is_empty() {
                new_map.insert(cfg.id.clone(), cfg);
            }
        }
        let old_ids: Vec<String> = monitors.keys().cloned().collect();
        for id in old_ids {
            if !new_map.contains_key(&id)
                && let Some(task) = monitors.remove(&id)
            {
                task.cancel();
            }
        }
        for (id, cfg) in new_map {
            if let Some(task) = monitors.get(&id)
                && task.config == cfg
            {
                continue;
            }
            if let Some(old) = monitors.remove(&id) {
                old.cancel();
            }
            let task = Arc::new(Task::new(cfg));
            task.start();
            monitors.insert(id, task);
        }
    }

    pub async fn upsert_monitor(
        &self,
        config: Config,
        run_now: bool,
    ) -> Result<Option<MonitorResult>, String> {
        if config.id.is_empty() {
            return Err("missing monitor ID".into());
        }
        let (existing, same_config) = {
            let Ok(mut monitors) = self.monitors.lock() else {
                return Err("monitor manager unavailable".into());
            };
            if let Some(task) = monitors.get(&config.id)
                && task.config == config
            {
                (task.clone(), true)
            } else {
                if let Some(old) = monitors.remove(&config.id) {
                    old.cancel();
                }
                let task = Arc::new(Task::new(config));
                monitors.insert(task.config.id.clone(), task.clone());
                (task, false)
            }
        };
        if same_config {
            if !run_now {
                return Ok(None);
            }
            return Ok(existing.run_now().await);
        }
        if run_now {
            let result = existing.run_now().await;
            existing.start();
            return Ok(result);
        }
        existing.start();
        Ok(None)
    }

    pub fn delete_monitor(&self, id: &str) {
        if id.is_empty() {
            return;
        }
        if let Ok(mut monitors) = self.monitors.lock()
            && let Some(task) = monitors.remove(id)
        {
            task.cancel();
        }
    }

    pub fn get_results(&self, duration_ms: u16) -> HashMap<String, MonitorResult> {
        let Ok(monitors) = self.monitors.lock() else {
            return HashMap::new();
        };
        let now = now_ms();
        let duration = Duration::from_millis(duration_ms as u64);
        let mut out = HashMap::new();
        for (id, task) in monitors.iter() {
            let Ok(history) = task.history.lock() else {
                continue;
            };
            if let Some(mut result) = history.result(duration, now) {
                if duration_ms == DEFAULT_CACHE_TIME_MS {
                    result.cert = task.take_unsent_cert();
                }
                out.insert(id.clone(), result);
            }
        }
        out
    }

    pub async fn handle_sync(&self, data: Option<&Cbor>) -> Result<Cbor, String> {
        let Some(data) = data else {
            return Err("missing monitor sync request".into());
        };
        let action = data.get(0).and_then(Cbor::as_u64).unwrap_or(0) as u8;
        match action {
            SYNC_ACTION_REPLACE => {
                let configs = data
                    .get(2)
                    .and_then(|value| match value {
                        Cbor::Array(items) => {
                            Some(items.iter().map(Config::from_cbor).collect::<Vec<Config>>())
                        }
                        _ => None,
                    })
                    .unwrap_or_default();
                self.sync_monitors(configs);
                Ok(Cbor::Map(vec![]))
            }
            SYNC_ACTION_UPSERT => {
                let config = data.get(1).map(Config::from_cbor).unwrap_or(Config {
                    id: String::new(),
                    target: String::new(),
                    protocol: String::new(),
                    port: 0,
                    interval: 0,
                    server: String::new(),
                    skip_tls_verify: false,
                    ip_version: 0,
                    status_codes: String::new(),
                });
                let run_now = data.get(3).and_then(Cbor::as_bool).unwrap_or(false);
                match self.upsert_monitor(config, run_now).await? {
                    Some(result) => Ok(Cbor::map(vec![(0, result.to_cbor())])),
                    None => Ok(Cbor::Map(vec![])),
                }
            }
            SYNC_ACTION_DELETE => {
                let id = data
                    .get(1)
                    .and_then(|cfg| cfg.get(0))
                    .and_then(Cbor::as_str)
                    .unwrap_or("");
                if id.is_empty() {
                    return Err("missing monitor ID for delete".into());
                }
                self.delete_monitor(id);
                Ok(Cbor::Map(vec![]))
            }
            other => Err(format!("unknown monitor sync action: {other}")),
        }
    }

    #[allow(dead_code)]
    pub fn stop(&self) {
        if let Ok(mut monitors) = self.monitors.lock() {
            for (_, task) in monitors.drain() {
                task.cancel();
            }
        }
    }
}

impl Task {
    async fn run_now(&self) -> Option<MonitorResult> {
        let (mut result, ()) = tokio::join!(self.run_probe(), self.refresh_cert());
        let result = result.as_mut()?;
        result.cert = self.cert_info();
        Some(result.clone())
    }
}

fn valid_ip_version(ip_version: u8) -> bool {
    matches!(ip_version, 0 | 4 | 6)
}

fn lookup_error(ip_version: u8, host: &str) -> String {
    if ip_version == 0 {
        format!("no address found for {host}")
    } else {
        format!("no IPv{ip_version} address for {host}")
    }
}

async fn resolve_ips(host: &str, ip_version: u8) -> Result<Vec<IpAddr>, String> {
    let addrs = lookup_host((host, 0))
        .await
        .map_err(|_| lookup_error(ip_version, host))?;
    let mut out = Vec::new();
    for addr in addrs {
        let ip = addr.ip();
        let matched = match ip_version {
            4 => ip.is_ipv4(),
            6 => ip.is_ipv6(),
            _ => true,
        };
        if matched && !out.contains(&ip) {
            out.push(ip);
        }
    }
    if out.is_empty() {
        return Err(lookup_error(ip_version, host));
    }
    Ok(out)
}

async fn probe_config(config: &Config) -> Result<i64, String> {
    if !valid_ip_version(config.ip_version) {
        return Err(format!("unknown monitor IP version: {}", config.ip_version));
    }
    match config.protocol.as_str() {
        "icmp" => monitor_icmp(config).await,
        "tcp" => monitor_tcp(config).await,
        "http" => monitor_http(config).await,
        "dns" => monitor_dns(config).await,
        other => Err(format!("unknown monitor protocol: {other}")),
    }
}

async fn monitor_tcp(config: &Config) -> Result<i64, String> {
    let ips = tokio::time::timeout(
        PROBE_TIMEOUT,
        resolve_ips(&config.target, config.ip_version),
    )
    .await
    .map_err(|_| format!("DNS lookup for {} timed out", config.target))??;
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let start = Instant::now();
    let mut last_err = String::new();
    for (idx, ip) in ips.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let slice = remaining / (ips.len() - idx) as u32;
        let addr = SocketAddr::new(*ip, config.port);
        match tokio::time::timeout(
            slice.max(Duration::from_millis(1)),
            TcpStream::connect(addr),
        )
        .await
        {
            Ok(Ok(stream)) => {
                drop(stream);
                return Ok(start.elapsed().as_micros() as i64);
            }
            Ok(Err(err)) => last_err = err.to_string(),
            Err(_) => last_err = "connection timed out".into(),
        }
    }
    Err(if last_err.is_empty() {
        "connection failed".into()
    } else {
        last_err
    })
}

fn dns_server_addr(server: &str) -> String {
    if server.starts_with('[') && server.contains("]:") {
        return server.to_string();
    }
    if server.matches(':').count() == 1 {
        return server.to_string();
    }
    if server.contains(':') {
        format!("[{server}]:53")
    } else {
        format!("{server}:53")
    }
}

fn build_dns_query(id: u16, target: &str, qtype: u16) -> Vec<u8> {
    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes()); // recursion desired
    packet.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    packet.extend_from_slice(&0u16.to_be_bytes()); // ancount
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    for label in target.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let len = label.len().min(63);
        packet.push(len as u8);
        packet.extend_from_slice(&label.as_bytes()[..len]);
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // IN
    packet
}

async fn dns_query_server(server: &str, target: &str, qtype: u16) -> Result<bool, String> {
    let addr = dns_server_addr(server);
    let socket = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|err| err.to_string())?;
    let id = (now_ms() as u16) ^ (qtype.wrapping_mul(7919));
    let query = build_dns_query(id, target, qtype);
    socket
        .send_to(&query, &addr)
        .await
        .map_err(|err| err.to_string())?;
    let mut buf = [0u8; 2048];
    let (n, _) = socket
        .recv_from(&mut buf)
        .await
        .map_err(|err| err.to_string())?;
    if n < 12 {
        return Err("short DNS response".into());
    }
    let resp_id = u16::from_be_bytes([buf[0], buf[1]]);
    if resp_id != id {
        return Err("DNS response ID mismatch".into());
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let rcode = flags & 0x000f;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]);
    if rcode != 0 {
        return Ok(false);
    }
    Ok(ancount > 0)
}

async fn custom_dns_lookup(server: &str, target: &str, ip_version: u8) -> Result<(), String> {
    let qtypes: Vec<u16> = match ip_version {
        4 => vec![1],
        6 => vec![28],
        _ => vec![1, 28],
    };
    let mut last_err = None;
    for qtype in qtypes {
        match dns_query_server(server, target, qtype).await {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(err) => last_err = Some(err),
        }
    }
    if let Some(err) = last_err {
        return Err(format!("DNS lookup for {target} failed: {err}"));
    }
    Err(lookup_error(ip_version, target))
}

async fn monitor_dns(config: &Config) -> Result<i64, String> {
    let start = Instant::now();
    let lookup = async {
        if config.server.is_empty() {
            resolve_ips(&config.target, config.ip_version)
                .await
                .map(|_| ())
        } else {
            custom_dns_lookup(&config.server, &config.target, config.ip_version).await
        }
    };
    tokio::time::timeout(PROBE_TIMEOUT, lookup)
        .await
        .map_err(|_| format!("DNS lookup for {} timed out", config.target))??;
    Ok(start.elapsed().as_micros() as i64)
}

fn http_status_accepted(spec: &str, code: u16) -> bool {
    if spec.is_empty() {
        return code < 400;
    }
    for entry in spec.split(',') {
        let entry = entry.trim();
        let (low, high) = match entry.split_once('-') {
            Some((low, high)) => (low.trim(), Some(high.trim())),
            None => (entry, None),
        };
        let Ok(first) = low.parse::<u16>() else {
            continue;
        };
        let last = match high {
            Some(high) => match high.parse::<u16>() {
                Ok(v) => v,
                Err(_) => continue,
            },
            None => first,
        };
        if code >= first && code <= last {
            return true;
        }
    }
    false
}

async fn monitor_http(config: &Config) -> Result<i64, String> {
    let parsed = reqwest::Url::parse(&config.target).map_err(|err| err.to_string())?;
    let host = parsed.host_str().unwrap_or("").to_string();
    let mut builder = reqwest::Client::builder()
        .timeout(MAX_PROBE_TIMEOUT)
        .danger_accept_invalid_certs(config.skip_tls_verify)
        .user_agent(format!("Beszel-Agent/{VERSION} (+https://beszel.dev)"));
    if config.ip_version != 0 && !host.is_empty() {
        let ips = resolve_ips(&host, config.ip_version).await?;
        if let Some(ip) = ips.first() {
            builder = builder.resolve(&host, SocketAddr::new(*ip, 0));
        }
    }
    let client = builder.build().map_err(|err| err.to_string())?;
    let start = Instant::now();
    let response = client
        .get(parsed)
        .send()
        .await
        .map_err(|err| err.to_string())?;
    let status = response.status();
    if !http_status_accepted(&config.status_codes, status.as_u16()) {
        return Err(format!("HTTP error: {status}"));
    }
    Ok(start.elapsed().as_micros() as i64)
}

fn parse_ping_response(output: &str) -> Result<i64, String> {
    let lower = output.to_lowercase();
    let bytes = lower.as_bytes();
    let mut best: Option<f64> = None;
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'm' && idx + 1 < bytes.len() && bytes[idx + 1] == b's' {
            // walk backwards over whitespace and number
            let mut j = idx;
            while j > 0 && bytes[j - 1].is_ascii_whitespace() {
                j -= 1;
            }
            let number_end = j;
            while j > 0
                && (bytes[j - 1].is_ascii_digit() || bytes[j - 1] == b'.' || bytes[j - 1] == b',')
            {
                j -= 1;
            }
            let mut number = lower[j..number_end].replace(',', ".");
            // Require a preceding '=' or '<'
            let mut k = j;
            while k > 0 && bytes[k - 1].is_ascii_whitespace() {
                k -= 1;
            }
            if k > 0 && (bytes[k - 1] == b'=' || bytes[k - 1] == b'<') {
                if number.is_empty() {
                    number = "1".into();
                }
                if let Ok(ms) = number.parse::<f64>()
                    && !best.is_some_and(|b| b <= ms)
                {
                    best = Some(ms);
                }
            }
            idx += 2;
            continue;
        }
        idx += 1;
    }
    let ms = best.ok_or_else(|| "ping output contains no round-trip time".to_string())?;
    Ok((ms * 1000.0).round() as i64)
}

fn ping_command(target: &str, is_ipv6: bool) -> (String, Vec<String>) {
    let family = if is_ipv6 { "-6" } else { "-4" };
    match std::env::consts::OS {
        "windows" => (
            "ping".into(),
            vec![
                family.into(),
                "-n".into(),
                "1".into(),
                "-w".into(),
                "3000".into(),
                target.into(),
            ],
        ),
        "linux" => (
            "ping".into(),
            vec![
                family.into(),
                "-n".into(),
                "-c".into(),
                "1".into(),
                target.into(),
            ],
        ),
        _ => {
            let command = if is_ipv6 { "ping6" } else { "ping" };
            (
                command.into(),
                vec!["-n".into(), "-c".into(), "1".into(), target.into()],
            )
        }
    }
}

async fn monitor_icmp(config: &Config) -> Result<i64, String> {
    let ips = tokio::time::timeout(
        PROBE_TIMEOUT,
        resolve_ips(&config.target, config.ip_version),
    )
    .await
    .map_err(|_| format!("DNS lookup for {} timed out", config.target))??;
    let chosen = if config.ip_version == 6 {
        ips[0]
    } else if let Some(v4) = ips.iter().find(|ip| ip.is_ipv4()) {
        *v4
    } else {
        ips[0]
    };
    let is_ipv6 = chosen.is_ipv6();
    let target = chosen.to_string();
    let (command, args) = ping_command(&target, is_ipv6);
    let command_for_error = command.clone();
    let result = tokio::time::timeout(
        PROBE_TIMEOUT + Duration::from_millis(500),
        tokio::task::spawn_blocking(move || {
            // SPAWNS: original monitorICMPExec uses the system ping command as fallback
            duct::cmd(&command, args)
                .env("LC_ALL", "C")
                .stdout_capture()
                .stderr_capture()
                .unchecked()
                .run()
        }),
    )
    .await
    .map_err(|_| "ping timed out".to_string())?
    .map_err(|err| err.to_string())?;
    let output = result.map_err(|err| err.to_string())?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let first = stderr.lines().next().unwrap_or("").trim();
        return Err(if first.is_empty() {
            format!("{command_for_error} failed")
        } else {
            format!("{command_for_error} failed: {first}")
        });
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_ping_response(&text)
}

fn cert_check_enabled(config: &Config) -> bool {
    config.protocol == "http"
        && config.target.len() > 8
        && config.target[..8].eq_ignore_ascii_case("https://")
}

// ---------------------------------------------------------------------------
// Minimal X.509 DER parsing for expiry + issuer CN (certificate checks)
// ---------------------------------------------------------------------------

fn der_tlv(data: &[u8], pos: usize) -> Result<(u8, usize, usize, usize), String> {
    if pos + 2 > data.len() {
        return Err("truncated DER".into());
    }
    let tag = data[pos];
    let first = data[pos + 1];
    let (len, header) = if first & 0x80 == 0 {
        (first as usize, 2)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || pos + 2 + count > data.len() {
            return Err("invalid DER length".into());
        }
        let mut len = 0usize;
        for i in 0..count {
            len = (len << 8) | data[pos + 2 + i] as usize;
        }
        (len, 2 + count)
    };
    let content_start = pos + header;
    let content_end = content_start.checked_add(len).ok_or("DER overflow")?;
    if content_end > data.len() {
        return Err("DER length out of bounds".into());
    }
    Ok((tag, content_start, content_end, content_end))
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn parse_asn1_time(tag: u8, text: &str) -> Result<i64, String> {
    let (year, rest) = match tag {
        0x17 => {
            if text.len() < 12 {
                return Err("short UTCTime".into());
            }
            let yy: i64 = text[0..2].parse().map_err(|_| "bad UTCTime")?;
            let year = if yy < 50 { 2000 + yy } else { 1900 + yy };
            (year, &text[2..])
        }
        0x18 => {
            if text.len() < 14 {
                return Err("short GeneralizedTime".into());
            }
            let year: i64 = text[0..4].parse().map_err(|_| "bad GeneralizedTime")?;
            (year, &text[4..])
        }
        _ => return Err("unexpected time tag".into()),
    };
    if rest.len() < 10 {
        return Err("short time value".into());
    }
    let month: i64 = rest[0..2].parse().map_err(|_| "bad month")?;
    let day: i64 = rest[2..4].parse().map_err(|_| "bad day")?;
    let hour: i64 = rest[4..6].parse().map_err(|_| "bad hour")?;
    let minute: i64 = rest[6..8].parse().map_err(|_| "bad minute")?;
    let second: i64 = rest[8..10].parse().map_err(|_| "bad second")?;
    let days = days_from_civil(year, month, day);
    Ok((days * 86_400 + hour * 3600 + minute * 60 + second) * 1000)
}

fn parse_name_cn(name: &[u8]) -> String {
    // Name ::= SEQUENCE OF SET OF SEQUENCE { OID, value }
    let Ok((_tag, start, end, _)) = der_tlv(name, 0) else {
        return String::new();
    };
    let mut pos = start;
    while pos < end {
        let Ok((_set_tag, set_start, set_end, next)) = der_tlv(name, pos) else {
            break;
        };
        pos = next;
        let mut inner = set_start;
        while inner < set_end {
            let Ok((_seq_tag, seq_start, seq_end, seq_next)) = der_tlv(name, inner) else {
                break;
            };
            inner = seq_next;
            let Ok((_oid_tag, oid_start, oid_end, oid_next)) = der_tlv(name, seq_start) else {
                continue;
            };
            if seq_end <= name.len()
                && name[oid_start..oid_end] == [0x55, 0x04, 0x03]
                && let Ok((_val_tag, val_start, val_end, _)) = der_tlv(name, oid_next)
                && val_end <= seq_end
            {
                return String::from_utf8_lossy(&name[val_start..val_end]).to_string();
            }
        }
    }
    String::new()
}

fn parse_certificate_info(der: &[u8]) -> Result<CertInfo, String> {
    let (_tag, cert_start, cert_end, _) = der_tlv(der, 0)?;
    let (_tbs_tag, tbs_start, tbs_end, _) = der_tlv(der, cert_start)?;
    let mut pos = tbs_start;
    let (tag, _s, _e, next) = der_tlv(der, pos)?;
    if tag == 0xa0 {
        pos = next; // version
    }
    let (_tag, _s, _e, next) = der_tlv(der, pos)?;
    pos = next; // serial
    let (_tag, _s, _e, next) = der_tlv(der, pos)?;
    pos = next; // signature
    let (_tag, _s, _e, next) = der_tlv(der, pos)?;
    pos = next; // signature
    let issuer_tlv_start = pos;
    let (_issuer_tag, _issuer_start, issuer_end, _) = der_tlv(der, pos.min(cert_end))?;
    let issuer = parse_name_cn(&der[issuer_tlv_start..issuer_end.min(der.len())]);
    // parse validity after issuer
    let mut validity_pos = issuer_end;
    while validity_pos < tbs_end {
        let (tag, start, end, next) = der_tlv(der, validity_pos)?;
        if tag == 0x30 {
            // validity: notBefore then notAfter
            let (tag1, s1, e1, n1) = der_tlv(&der[..end], start)?;
            let text1 = std::str::from_utf8(&der[s1..e1]).unwrap_or("");
            let _not_before = parse_asn1_time(tag1, text1)?;
            let (tag2, s2, e2, _) = der_tlv(&der[..end], n1)?;
            let text2 = std::str::from_utf8(&der[s2..e2]).unwrap_or("");
            let not_after = parse_asn1_time(tag2, text2)?;
            return Ok(CertInfo {
                expires: not_after,
                issuer,
            });
        }
        validity_pos = next;
    }
    Err("validity not found".into())
}

#[derive(Debug)]
struct NoVerify;

impl tokio_rustls::rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[tokio_rustls::rustls::pki_types::CertificateDer<'_>],
        _server_name: &tokio_rustls::rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: tokio_rustls::rustls::pki_types::UnixTime,
    ) -> Result<tokio_rustls::rustls::client::danger::ServerCertVerified, tokio_rustls::rustls::Error>
    {
        Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

async fn check_cert(target: &str, ip_version: u8) -> Result<CertInfo, String> {
    let url = reqwest::Url::parse(target).map_err(|err| err.to_string())?;
    if !url.scheme().eq_ignore_ascii_case("https") {
        return Err(format!(
            "certificate check requires an https target: {target}"
        ));
    }
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| format!("missing host in target: {target}"))?
        .to_string();
    let port = url.port().unwrap_or(443);
    let ips = tokio::time::timeout(PROBE_TIMEOUT, resolve_ips(&host, ip_version))
        .await
        .map_err(|_| format!("DNS lookup for {host} timed out"))??;
    let mut last_err = String::new();
    let mut stream = None;
    for ip in ips {
        let addr = SocketAddr::new(ip, port);
        match tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => {
                stream = Some(s);
                break;
            }
            Ok(Err(err)) => last_err = err.to_string(),
            Err(_) => last_err = "connection timed out".into(),
        }
    }
    let tcp = stream.ok_or_else(|| {
        if last_err.is_empty() {
            "connection failed".into()
        } else {
            last_err
        }
    })?;
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let config = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| err.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(host)
        .map_err(|err| err.to_string())?;
    let tls = tokio::time::timeout(MAX_PROBE_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| "tls handshake timed out".to_string())?
        .map_err(|err| err.to_string())?;
    let certs = tls
        .get_ref()
        .1
        .peer_certificates()
        .ok_or_else(|| "no peer certificates".to_string())?;
    let leaf = certs
        .first()
        .ok_or_else(|| "no peer certificates".to_string())?;
    parse_certificate_info(leaf.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_aggregates_samples_and_loss() {
        let mut h = History::new();
        let t = 1_700_000_000_000i64;
        let r1 = h.record(Sample {
            response_us: 1000,
            timestamp_ms: t,
        });
        assert_eq!(r1.avg_response, 1000);
        assert_eq!(r1.total_count, 1);
        let r2 = h.record(Sample {
            response_us: -1,
            timestamp_ms: t + 1000,
        });
        assert_eq!(r2.total_count, 2);
        assert_eq!(r2.success_count, 1);
        assert_eq!(r2.packet_loss, 50.0);
        assert_eq!(r2.min_response, 1000);
        let long = h
            .result(Duration::from_secs(3600), t + 1000)
            .expect("hour result");
        assert_eq!(long.sample_count, 2);
        assert_eq!(long.packet_loss_1h, 50.0);
    }

    #[test]
    fn parses_ping_values_and_bounds() {
        assert_eq!(
            parse_ping_response("64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.5 ms").unwrap(),
            12500
        );
        assert_eq!(
            parse_ping_response("Reply from 1.1.1.1: time<1ms").unwrap(),
            1000
        );
        assert_eq!(parse_ping_response("time=1,5 ms").unwrap(), 1500);
    }

    #[test]
    fn status_codes_match_ranges() {
        assert!(http_status_accepted("", 200));
        assert!(!http_status_accepted("", 400));
        assert!(http_status_accepted("200-299,401", 204));
        assert!(http_status_accepted("200-299,401", 401));
        assert!(!http_status_accepted("200-299,401", 302));
        assert!(!http_status_accepted("bad", 200));
    }

    #[tokio::test]
    async fn tcp_probe_connects_to_local_listener() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let cfg = Config {
            id: "tcp1".into(),
            target: "127.0.0.1".into(),
            protocol: "tcp".into(),
            port,
            interval: 1,
            server: String::new(),
            skip_tls_verify: false,
            ip_version: 4,
            status_codes: String::new(),
        };
        let us = probe_config(&cfg).await.unwrap();
        assert!(us >= 0);
        let mut bad = cfg.clone();
        bad.port = 1;
        assert!(probe_config(&bad).await.is_err());
    }

    #[tokio::test]
    async fn http_probe_honors_status_codes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await;
                    let _ = tokio::io::AsyncWriteExt::write_all(
                        &mut stream,
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                });
            }
        });
        let mut cfg = Config {
            id: "http1".into(),
            target: format!("http://127.0.0.1:{port}/"),
            protocol: "http".into(),
            port: 0,
            interval: 1,
            server: String::new(),
            skip_tls_verify: false,
            ip_version: 0,
            status_codes: "200-299".into(),
        };
        assert!(probe_config(&cfg).await.is_ok());
        cfg.status_codes = "500-599".into();
        assert!(probe_config(&cfg).await.is_err());
    }

    #[tokio::test]
    async fn manager_upsert_runs_now_and_delete_removes_monitor() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                drop(stream);
            }
        });
        let manager = MonitorManager::new();
        let cfg = Config {
            id: "m1".into(),
            target: "127.0.0.1".into(),
            protocol: "tcp".into(),
            port,
            interval: 60,
            server: String::new(),
            skip_tls_verify: false,
            ip_version: 4,
            status_codes: String::new(),
        };
        let result = manager.upsert_monitor(cfg, true).await.unwrap();
        assert!(result.is_some());
        let results = manager.get_results(1000);
        assert!(results.contains_key("m1"));
        assert_eq!(results["m1"].total_count, 1);
        manager.delete_monitor("m1");
        assert!(!manager.get_results(1000).contains_key("m1"));
    }

    #[tokio::test]
    async fn sync_request_replaces_and_deletes_monitors() {
        let manager = MonitorManager::new();
        let replace = Cbor::map(vec![
            (0, Cbor::Uint(0)),
            (
                2,
                Cbor::Array(vec![Cbor::map(vec![
                    (0, Cbor::Text("m1".into())),
                    (1, Cbor::Text("127.0.0.1".into())),
                    (2, Cbor::Text("tcp".into())),
                    (3, Cbor::Uint(1)),
                ])]),
            ),
        ]);
        manager.handle_sync(Some(&replace)).await.unwrap();
        let delete = Cbor::map(vec![
            (0, Cbor::Uint(2)),
            (1, Cbor::map(vec![(0, Cbor::Text("m1".into()))])),
        ]);
        manager.handle_sync(Some(&delete)).await.unwrap();
        assert!(manager.get_results(1000).is_empty());
    }

    #[test]
    fn parses_sync_request_configs() {
        let request = Cbor::map(vec![
            (0, Cbor::Uint(1)),
            (
                1,
                Cbor::map(vec![
                    (0, Cbor::Text("mid".into())),
                    (1, Cbor::Text("example.com".into())),
                    (2, Cbor::Text("tcp".into())),
                    (3, Cbor::Uint(443)),
                    (4, Cbor::Uint(60)),
                ]),
            ),
            (3, Cbor::Bool(true)),
        ]);
        let cfg = Config::from_cbor(request.get(1).unwrap());
        assert_eq!(cfg.id, "mid");
        assert_eq!(cfg.port, 443);
        assert_eq!(cfg.interval, 60);
        assert!(request.get(3).and_then(Cbor::as_bool) == Some(true));
    }
}
