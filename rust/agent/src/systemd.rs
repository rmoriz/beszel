//! Linux systemd service manager, ported from `agent/systemd.go` using
//! `systemctl`/`journalctl` (real command-backed collector).

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::cbor::Cbor;

const LOG_TAIL: &str = "200";
const MAX_LOG_SIZE: usize = 5 * 1024 * 1024;
const REFRESH_INTERVAL: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Default)]
struct Service {
    name: String,
    state: u8,
    cpu: f64,
    mem: u64,
    mem_peak: u64,
    sub: u8,
    cpu_peak: f64,
    prev_cpu_nsec: u64,
    prev_time: Option<Instant>,
}

impl Service {
    fn to_cbor(&self) -> Cbor {
        Cbor::map(vec![
            (0, Cbor::Text(self.name.clone())),
            (1, Cbor::Uint(self.state as u64)),
            (2, Cbor::Float(self.cpu)),
            (3, Cbor::Uint(self.mem)),
            (4, Cbor::Uint(self.mem_peak)),
            (5, Cbor::Uint(self.sub as u64)),
            (6, Cbor::Float(self.cpu_peak)),
        ])
    }

    fn update_cpu(&mut self, cpu_usage_nsec: u64) {
        let now = Instant::now();
        let Some(prev_time) = self.prev_time else {
            self.prev_cpu_nsec = cpu_usage_nsec;
            self.prev_time = Some(now);
            return;
        };
        if cpu_usage_nsec < self.prev_cpu_nsec {
            self.cpu = 0.0;
            self.prev_cpu_nsec = cpu_usage_nsec;
            self.prev_time = Some(now);
            return;
        }
        let elapsed_ns = now.duration_since(prev_time).as_nanos() as u64;
        if elapsed_ns == 0 {
            self.prev_cpu_nsec = cpu_usage_nsec;
            self.prev_time = Some(now);
            return;
        }
        let cores = std::thread::available_parallelism()
            .map(|n| n.get() as u64)
            .unwrap_or(1);
        let delta = cpu_usage_nsec - self.prev_cpu_nsec;
        let percent = (delta as f64 / (elapsed_ns * cores) as f64) * 100.0;
        self.cpu = (percent * 100.0).round() / 100.0;
        if self.cpu > self.cpu_peak {
            self.cpu_peak = self.cpu;
        }
        self.prev_cpu_nsec = cpu_usage_nsec;
        self.prev_time = Some(now);
    }
}

struct Inner {
    services: HashMap<String, Service>,
    fresh: bool,
}

#[derive(Clone)]
pub struct SystemdManager {
    inner: Arc<Mutex<Inner>>,
    logs_enabled: bool,
    patterns: Vec<String>,
}

impl SystemdManager {
    pub fn new() -> Option<Self> {
        if !cfg!(target_os = "linux") {
            return None;
        }
        if crate::get_env("SKIP_SYSTEMD").as_deref() == Some("true") {
            return None;
        }
        if !is_systemd_available() {
            return None;
        }
        let manager = Self {
            inner: Arc::new(Mutex::new(Inner {
                services: HashMap::new(),
                fresh: false,
            })),
            logs_enabled: systemd_logs_enabled(),
            patterns: get_service_patterns(),
        };
        let bg = manager.clone();
        tokio::spawn(async move {
            bg.refresh().await;
            loop {
                tokio::time::sleep(REFRESH_INTERVAL).await;
                bg.refresh().await;
            }
        });
        Some(manager)
    }

    pub fn logs_enabled(&self) -> bool {
        self.logs_enabled
    }

    pub fn service_count(&self) -> u16 {
        self.inner
            .lock()
            .map(|inner| inner.services.len() as u16)
            .unwrap_or(0)
    }

    pub fn failed_count(&self) -> u16 {
        self.inner
            .lock()
            .map(|inner| inner.services.values().filter(|svc| svc.state == 2).count() as u16)
            .unwrap_or(0)
    }

    /// Returns the service snapshot once per refresh when the caller asked for
    /// the default cache interval, mirroring Go's `hasFreshStats` semantics.
    pub fn take_fresh_snapshot(&self, cache_time_ms: u64) -> Option<Vec<Cbor>> {
        if cache_time_ms != 60_000 {
            return None;
        }
        let mut inner = self.inner.lock().ok()?;
        if !inner.fresh {
            return None;
        }
        inner.fresh = false;
        let mut services: Vec<&Service> = inner.services.values().collect();
        services.sort_by(|a, b| a.name.cmp(&b.name));
        Some(services.into_iter().map(Service::to_cbor).collect())
    }

    async fn refresh(&self) {
        let patterns = self.patterns.clone();
        let previous: HashMap<String, Service> = self
            .inner
            .lock()
            .map(|inner| inner.services.clone())
            .unwrap_or_default();
        let result =
            tokio::task::spawn_blocking(move || collect_services(&patterns, previous)).await;
        let Ok(Ok(services)) = result else {
            return;
        };
        if let Ok(mut inner) = self.inner.lock() {
            inner.services = services;
            inner.fresh = true;
        }
    }

    pub async fn get_service_details(&self, service_name: &str) -> Result<Cbor, String> {
        let unit = service_unit_name(service_name);
        let unit_clone = unit.clone();
        let out = tokio::task::spawn_blocking(move || {
            // SPAWNS: original systemd manager queries unit properties over dbus
            duct::cmd("systemctl", ["show", "--no-pager", &unit_clone])
                .stdout_capture()
                .stderr_capture()
                .unchecked()
                .run()
        })
        .await
        .map_err(|err| err.to_string())?
        .map_err(|err| format!("systemctl show failed: {err}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let message = stderr.trim();
            return Err(if message.is_empty() {
                "systemctl show failed".to_string()
            } else {
                format!("systemctl show failed: {message}")
            });
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let props = parse_show_properties(&stdout);
        if props
            .get("LoadState")
            .is_some_and(|state| state == "not-found" || state == "error")
        {
            return Err(format!("unit {unit} not found"));
        }
        let mut entries: Vec<(Cbor, Cbor)> = Vec::new();
        for (key, value) in props {
            entries.push((Cbor::Text(key), property_to_cbor(&value)));
        }
        // Timer schedules: derive TimerSchedule from the raw trigger properties
        // when systemd reports them, and mirror the Go-added job fields.
        if is_timer_unit(&unit)
            && let Some(schedule) = timer_schedule_from_props(&stdout)
        {
            entries.retain(|(key, _)| key.as_str() != Some("TimerSchedule"));
            entries.push((
                Cbor::Text("TimerSchedule".into()),
                Cbor::Array(schedule.into_iter().map(Cbor::Text).collect()),
            ));
        }
        Ok(Cbor::Map(entries))
    }

    pub async fn get_service_logs(&self, service_name: &str) -> Result<String, String> {
        if !self.logs_enabled {
            return Err("systemd logs disabled".into());
        }
        let unit = {
            let inner = self
                .inner
                .lock()
                .map_err(|_| "systemd manager unavailable".to_string())?;
            let unit = service_unit_name(service_name);
            if inner.services.contains_key(&unit) {
                Some(unit)
            } else {
                inner
                    .services
                    .iter()
                    .find(|(_, svc)| svc.name == service_name)
                    .map(|(unit, _)| unit.clone())
            }
        };
        let Some(unit) = unit else {
            return Err(format!("service {service_name:?} is not monitored"));
        };
        let unit_clone = unit.clone();
        let run = tokio::task::spawn_blocking(move || {
            // SPAWNS: original systemd manager reads recent journal entries
            duct::cmd(
                "journalctl",
                [
                    "--quiet",
                    "--no-pager",
                    "--output=short-iso",
                    "--unit",
                    &unit_clone,
                    "--lines",
                    LOG_TAIL,
                ],
            )
            .stdout_capture()
            .stderr_capture()
            .unchecked()
            .run()
        });
        let output = tokio::time::timeout(Duration::from_millis(2100), run)
            .await
            .map_err(|_| "journalctl timed out".to_string())?
            .map_err(|err| err.to_string())?
            .map_err(|err| format!("journalctl failed: {err}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let message = stderr.trim();
            return Err(if message.is_empty() {
                "journalctl failed".into()
            } else {
                format!("journalctl failed: {message}")
            });
        }
        let mut stdout = output.stdout;
        if stdout.len() > MAX_LOG_SIZE {
            stdout.truncate(MAX_LOG_SIZE);
        }
        Ok(String::from_utf8_lossy(&stdout).into_owned())
    }
}

pub fn is_systemd_available() -> bool {
    for path in [
        "/run/systemd/system",
        "/run/dbus/system_bus_socket",
        "/var/run/dbus/system_bus_socket",
    ] {
        if Path::new(path).exists() {
            return true;
        }
    }
    std::fs::read_to_string("/proc/1/comm")
        .map(|comm| comm.trim() == "systemd")
        .unwrap_or(false)
}

fn systemd_logs_enabled() -> bool {
    if crate::get_env("SKIP_SYSTEMD_LOGS").as_deref() == Some("true") {
        return false;
    }
    // SPAWNS: original probes journal readability with journalctl
    let probe = duct::cmd(
        "journalctl",
        ["--system", "--quiet", "--no-pager", "--lines", "1"],
    )
    .stdout_null()
    .stderr_null()
    .unchecked()
    .run();
    probe.is_ok()
}

pub fn get_service_patterns() -> Vec<String> {
    let mut patterns = Vec::new();
    if let Some(env) = crate::get_env("SERVICE_PATTERNS")
        && !env.is_empty()
    {
        for raw in env.split(',') {
            let mut pattern = raw.trim().to_string();
            if pattern.is_empty() {
                continue;
            }
            if !pattern.ends_with("timer") && !pattern.ends_with(".service") {
                pattern.push_str(".service");
            }
            patterns.push(pattern);
        }
    }
    if patterns.is_empty() {
        patterns.push("*.service".into());
    }
    patterns
}

pub fn service_unit_name(name: &str) -> String {
    if name.ends_with(".service") || is_timer_unit(name) {
        name.to_string()
    } else {
        format!("{name}.service")
    }
}

fn is_timer_unit(name: &str) -> bool {
    name.ends_with(".timer")
}

pub fn unescape_service_name(name: &str) -> String {
    if !name.contains("\\x") {
        return name.to_string();
    }
    let bytes = name.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 3 < bytes.len()
            && bytes[i] == b'\\'
            && bytes[i + 1] == b'x'
            && let Ok(byte) = u8::from_str_radix(&name[i + 2..i + 4], 16)
        {
            out.push(byte);
            i += 4;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_service_state(status: &str) -> u8 {
    match status {
        "active" => 0,
        "inactive" => 1,
        "failed" => 2,
        "activating" => 3,
        "deactivating" => 4,
        "reloading" => 5,
        _ => 1,
    }
}

fn parse_service_sub_state(sub: &str) -> u8 {
    match sub {
        "dead" => 0,
        "running" => 1,
        "exited" => 2,
        "failed" => 3,
        "waiting" => 5,
        "elapsed" => 6,
        _ => 4,
    }
}

fn matches_pattern(name: &str, pattern: &str) -> bool {
    fn inner(name: &[u8], pattern: &[u8]) -> bool {
        if pattern.is_empty() {
            return name.is_empty();
        }
        match pattern[0] {
            b'*' => inner(name, &pattern[1..]) || (!name.is_empty() && inner(&name[1..], pattern)),
            b'?' => !name.is_empty() && inner(&name[1..], &pattern[1..]),
            c => !name.is_empty() && name[0] == c && inner(&name[1..], &pattern[1..]),
        }
    }
    inner(name.as_bytes(), pattern.as_bytes())
}

fn parse_u64_value(raw: &str) -> u64 {
    match raw.trim() {
        "" => 0,
        "18446744073709551615" => 0,
        v => v.parse::<u64>().unwrap_or(0),
    }
}

pub fn parse_show_blocks(out: &str) -> Vec<HashMap<String, String>> {
    let mut blocks = Vec::new();
    let mut current = HashMap::new();
    for line in out.lines() {
        let line = line.trim_end();
        if line.trim().is_empty() {
            if !current.is_empty() {
                blocks.push(std::mem::take(&mut current));
            }
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            current.insert(key.trim().to_string(), value.to_string());
        }
    }
    if !current.is_empty() {
        blocks.push(current);
    }
    blocks
}

pub fn parse_show_properties(out: &str) -> HashMap<String, String> {
    let mut props = HashMap::new();
    for line in out.lines() {
        if let Some((key, value)) = line.split_once('=') {
            props.insert(key.trim().to_string(), value.to_string());
        }
    }
    props
}

fn property_to_cbor(value: &str) -> Cbor {
    let trimmed = value.trim();
    if trimmed == "true" {
        return Cbor::Bool(true);
    }
    if trimmed == "false" {
        return Cbor::Bool(false);
    }
    if trimmed == "18446744073709551615" {
        return Cbor::Null;
    }
    if !trimmed.is_empty()
        && trimmed
            .strip_prefix('-')
            .unwrap_or(trimmed)
            .bytes()
            .all(|b| b.is_ascii_digit())
    {
        if let Ok(n) = trimmed.parse::<u64>() {
            return Cbor::Uint(n);
        }
        if let Ok(n) = trimmed.parse::<i64>() {
            return Cbor::Int(n);
        }
    }
    Cbor::Text(value.to_string())
}

fn timer_schedule_from_props(out: &str) -> Option<Vec<String>> {
    let props = parse_show_properties(out);
    let mut schedule = Vec::new();
    for key in ["TimersCalendar", "TimersMonotonic"] {
        let Some(raw) = props.get(key) else {
            continue;
        };
        for part in raw.split(['{', '}']) {
            let part = part.trim();
            if let Some((setting, value)) = part.split_once('=') {
                let setting = setting.trim();
                let value = value.split(';').next().unwrap_or(value).trim();
                if setting.is_empty() || value.is_empty() {
                    continue;
                }
                schedule.push(format!("{setting}={value}"));
            }
        }
    }
    if schedule.is_empty() {
        None
    } else {
        Some(schedule)
    }
}

fn collect_services(
    patterns: &[String],
    mut previous: HashMap<String, Service>,
) -> Result<HashMap<String, Service>, String> {
    // SPAWNS: original systemd manager lists loaded units
    let list = duct::cmd(
        "systemctl",
        [
            "list-units",
            "--all",
            "--no-legend",
            "--plain",
            "--no-pager",
            "--type=service",
            "--type=timer",
        ],
    )
    .stdout_capture()
    .stderr_capture()
    .unchecked()
    .run()
    .map_err(|err| err.to_string())?;
    if !list.status.success() {
        return Err("systemctl list-units failed".into());
    }
    let stdout = String::from_utf8_lossy(&list.stdout);
    let mut units: Vec<(String, String, String)> = Vec::new();
    for line in stdout.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let name = fields[0];
        let load = fields[1];
        let active = fields[2];
        let sub = fields[3];
        if load != "loaded" {
            continue;
        }
        if !patterns.iter().any(|p| matches_pattern(name, p)) {
            continue;
        }
        units.push((name.to_string(), active.to_string(), sub.to_string()));
    }
    if units.is_empty() {
        previous.clear();
        return Ok(previous);
    }
    let mut args: Vec<String> = vec![
        "show".into(),
        "--no-pager".into(),
        "--property=Id,ActiveState,SubState,ActiveEnterTimestampMonotonic,MemoryCurrent,MemoryPeak,CPUUsageNSec".into(),
    ];
    for (name, _, _) in &units {
        args.push(name.clone());
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    // SPAWNS: original systemd manager queries unit properties over dbus
    let show = duct::cmd("systemctl", arg_refs)
        .stdout_capture()
        .stderr_capture()
        .unchecked()
        .run()
        .map_err(|err| err.to_string())?;
    if !show.status.success() {
        return Err("systemctl show failed".into());
    }
    let blocks = parse_show_blocks(&String::from_utf8_lossy(&show.stdout));
    let by_id: HashMap<String, HashMap<String, String>> = blocks
        .into_iter()
        .filter_map(|block| {
            let id = block.get("Id")?.clone();
            Some((id, block))
        })
        .collect();
    let mut current: HashMap<String, Service> = HashMap::new();
    for (unit_name, active, sub) in &units {
        let props = by_id.get(unit_name);
        let active_state = props
            .and_then(|p| p.get("ActiveState"))
            .map(String::as_str)
            .unwrap_or(active.as_str());
        let keep = if active_state == "failed" {
            true
        } else {
            let ts = props
                .and_then(|p| p.get("ActiveEnterTimestampMonotonic"))
                .map(|v| parse_u64_value(v))
                .unwrap_or(0);
            ts != 0 && ts != u64::MAX
        };
        if !keep {
            if active_state == "inactive" {
                previous.remove(unit_name);
            }
            continue;
        }
        let mut service = previous.remove(unit_name).unwrap_or_else(|| Service {
            name: unescape_service_name(unit_name.trim_end_matches(".service")),
            ..Default::default()
        });
        service.state = parse_service_state(active_state);
        service.sub = parse_service_sub_state(
            props
                .and_then(|p| p.get("SubState"))
                .map(String::as_str)
                .unwrap_or(sub.as_str()),
        );
        if !is_timer_unit(unit_name) {
            let mem = props
                .and_then(|p| p.get("MemoryCurrent"))
                .map(|v| parse_u64_value(v))
                .unwrap_or(0);
            let mut mem_peak = props
                .and_then(|p| p.get("MemoryPeak"))
                .map(|v| parse_u64_value(v))
                .unwrap_or(0);
            if mem > mem_peak {
                mem_peak = mem;
            }
            service.mem = mem;
            if mem_peak > service.mem_peak {
                service.mem_peak = mem_peak;
            }
            let cpu = props
                .and_then(|p| p.get("CPUUsageNSec"))
                .map(|v| parse_u64_value(v))
                .unwrap_or(0);
            service.update_cpu(cpu);
        }
        current.insert(unit_name.clone(), service);
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_names_and_escaping() {
        assert!(matches_pattern("nginx.service", "*.service"));
        assert!(!matches_pattern("nginx.timer", "*.service"));
        assert!(matches_pattern("foo.timer", "*.timer"));
        assert_eq!(service_unit_name("nginx"), "nginx.service");
        assert_eq!(service_unit_name("nginx.service"), "nginx.service");
        assert_eq!(service_unit_name("backup.timer"), "backup.timer");
        assert_eq!(unescape_service_name("test\\x2dservice"), "test-service");
    }

    #[test]
    fn parses_show_properties_and_timer_schedule() {
        let out = "Id=nginx.service\nActiveState=active\nSubState=running\nMemoryCurrent=1048576\nMemoryPeak=18446744073709551615\nCPUUsageNSec=1000\nTimersCalendar={ OnCalendar=*-*-* 06:00:00 ; next_elapse=1 }\n";
        let props = parse_show_properties(out);
        assert_eq!(props.get("Id").unwrap(), "nginx.service");
        assert_eq!(parse_u64_value("18446744073709551615"), 0);
        assert_eq!(parse_u64_value("1048576"), 1048576);
        let schedule = timer_schedule_from_props(out).unwrap();
        assert_eq!(schedule, vec!["OnCalendar=*-*-* 06:00:00"]);
        let cbor = property_to_cbor("true");
        assert_eq!(cbor, Cbor::Bool(true));
        assert_eq!(property_to_cbor("42"), Cbor::Uint(42));
        assert_eq!(property_to_cbor("18446744073709551615"), Cbor::Null);
    }

    #[test]
    fn parses_show_blocks_and_states() {
        let out = "Id=a.service\nActiveState=active\n\nId=b.timer\nActiveState=inactive\n";
        let blocks = parse_show_blocks(out);
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[1].get("Id").unwrap(), "b.timer");
        assert_eq!(parse_service_state("failed"), 2);
        assert_eq!(parse_service_sub_state("running"), 1);
    }
}
