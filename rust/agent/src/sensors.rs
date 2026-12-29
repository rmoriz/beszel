//! Linux sensor/fan/battery collection from sysfs (hwmon, thermal zones,
//! power_supply), aligned with `agent/sensors.go`, `agent/fans.go` and
//! `agent/battery/battery_linux.go`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct SensorSnapshot {
    pub temperatures: BTreeMap<String, f64>,
    pub dashboard_temp: f64,
    pub fans: BTreeMap<String, u16>,
    pub batteries: BTreeMap<String, u8>,
    pub primary_battery: Option<(u8, u8)>,
}

#[derive(Debug, Clone, Default)]
struct SensorFilter {
    names: Vec<String>,
    blacklist: bool,
}

impl SensorFilter {
    fn parse(raw: Option<&str>) -> Self {
        let Some(raw) = raw else {
            return Self::default();
        };
        let mut value = raw.trim().to_string();
        let mut blacklist = false;
        if let Some(rest) = value.strip_prefix('-') {
            blacklist = true;
            value = rest.to_string();
        }
        let names = value
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        Self { names, blacklist }
    }

    fn allows(&self, name: &str) -> bool {
        if self.names.is_empty() {
            return true;
        }
        let matched = self
            .names
            .iter()
            .any(|pattern| wildcard_match(name, pattern));
        if self.blacklist { !matched } else { matched }
    }
}

fn wildcard_match(value: &str, pattern: &str) -> bool {
    fn inner(v: &[u8], p: &[u8]) -> bool {
        if p.is_empty() {
            return v.is_empty();
        }
        match p[0] {
            b'*' => inner(v, &p[1..]) || (!v.is_empty() && inner(&v[1..], p)),
            b'?' => !v.is_empty() && inner(&v[1..], &p[1..]),
            c => !v.is_empty() && v[0] == c && inner(&v[1..], &p[1..]),
        }
    }
    inner(value.as_bytes(), pattern.as_bytes())
}

fn read_string(path: &Path) -> String {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn read_u64(path: &Path) -> Option<u64> {
    read_string(path).parse::<u64>().ok()
}

fn glob_prefix(dir: &Path, prefix: &str, suffix: &str) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                return false;
            };
            path.is_file() && name.starts_with(prefix) && name.ends_with(suffix)
        })
        .collect();
    paths.sort();
    paths
}

fn is_gpu_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    ["nvidia", "amdgpu", "radeon", "i915", "nouveau", "gpu"]
        .iter()
        .any(|needle| lower.contains(needle))
}

fn collect_temperatures(
    sys_root: &Path,
    filter: &SensorFilter,
    primary: &str,
    skip_gpu: bool,
    snapshot: &mut SensorSnapshot,
) {
    let hwmon_root = sys_root.join("class/hwmon");
    let mut files = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&hwmon_root) {
        let mut dirs: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        for dir in dirs {
            let found = glob_prefix(&dir, "temp", "_input");
            if found.is_empty() {
                files.extend(glob_prefix(&dir.join("device"), "temp", "_input"));
            } else {
                files.extend(found);
            }
        }
    }
    let mut raw: Vec<(String, f64)> = Vec::new();
    if files.is_empty() {
        let thermal_root = sys_root.join("class/thermal");
        if let Ok(entries) = std::fs::read_dir(&thermal_root) {
            let mut zones: Vec<PathBuf> = entries
                .filter_map(|entry| entry.ok().map(|e| e.path()))
                .filter(|p| p.is_dir())
                .collect();
            zones.sort();
            for zone in zones {
                let Some(name) = zone.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if !name.starts_with("thermal_zone") {
                    continue;
                }
                let Some(value) = read_u64(&zone.join("temp")) else {
                    continue;
                };
                let kind = read_string(&zone.join("type"));
                if kind.is_empty() {
                    continue;
                }
                raw.push((kind, value as f64 / 1000.0));
            }
        }
    } else {
        for file in files {
            let Some(parent) = file.parent() else {
                continue;
            };
            let Some(filename) = file.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let base = filename.split('_').next().unwrap_or("");
            let label_raw = read_string(&parent.join(format!("{base}_label")));
            let label = label_raw
                .to_lowercase()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join("_");
            let chip = read_string(&parent.join("name"));
            if chip.is_empty() {
                continue;
            }
            let key = if label.is_empty() {
                chip.clone()
            } else {
                format!("{chip}_{label}")
            };
            let Some(value) = read_u64(&file) else {
                continue;
            };
            raw.push((key, value as f64 / 1000.0));
        }
    }
    let mut claimed = std::collections::HashSet::new();
    for (idx, (raw_key, mut temperature)) in raw.into_iter().enumerate() {
        let mut key = raw_key.clone();
        if !claimed.insert(key.clone()) {
            key = format!("{raw_key}_{idx}");
            claimed.insert(key.clone());
        }
        if temperature != 0.0 && temperature < 1.0 {
            temperature *= 1000.0;
        }
        if temperature <= 0.0 || temperature >= 200.0 {
            continue;
        }
        if !filter.allows(&key) {
            continue;
        }
        if skip_gpu && is_gpu_name(&key) {
            continue;
        }
        if primary.is_empty() {
            if temperature > snapshot.dashboard_temp {
                snapshot.dashboard_temp = temperature;
            }
        } else if key == primary {
            snapshot.dashboard_temp = temperature;
        }
        snapshot
            .temperatures
            .insert(key, (temperature * 100.0).round() / 100.0);
    }
}

fn collect_fans(
    sys_root: &Path,
    filter: &SensorFilter,
    skip_gpu: bool,
    snapshot: &mut SensorSnapshot,
) {
    let hwmon_root = sys_root.join("class/hwmon");
    let Ok(entries) = std::fs::read_dir(&hwmon_root) else {
        return;
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for dir in dirs {
        let mut inputs = glob_prefix(&dir, "fan", "_input");
        let mut sensor_dir = dir.clone();
        if inputs.is_empty() {
            sensor_dir = dir.join("device");
            inputs = glob_prefix(&sensor_dir, "fan", "_input");
        }
        if inputs.is_empty() {
            continue;
        }
        let mut chip = read_string(&sensor_dir.join("name"));
        if chip.is_empty() {
            chip = read_string(&dir.join("name"));
        }
        if chip.is_empty() {
            chip = dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();
        }
        for input in inputs {
            let Some(base) = input
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.trim_end_matches("_input"))
            else {
                continue;
            };
            let label = read_string(&sensor_dir.join(format!("{base}_label")));
            let key = if label.is_empty() {
                format!("{chip}_{base}")
            } else {
                format!("{chip}_{label}")
            };
            if skip_gpu && is_gpu_name(&chip) {
                continue;
            }
            if !filter.allows(&key) {
                continue;
            }
            if let Some(rpm) = read_u64(&input) {
                snapshot.fans.insert(key, rpm.min(u16::MAX as u64) as u16);
            }
        }
    }
}

fn collect_batteries(sys_root: &Path, snapshot: &mut SensorSnapshot) {
    let root = sys_root.join("class/power_supply");
    let Ok(entries) = std::fs::read_dir(&root) else {
        return;
    };
    let mut entries: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .collect();
    entries.sort();
    let mut batteries: Vec<(String, u8, u8, bool, u64)> = Vec::new();
    let mut name_counts = std::collections::HashMap::new();
    for (idx, path) in entries.into_iter().enumerate() {
        if read_string(&path.join("type")) != "Battery" {
            continue;
        }
        let Some(capacity) = read_string(&path.join("capacity")).parse::<i64>().ok() else {
            continue;
        };
        let capacity = capacity.clamp(0, 100) as u8;
        let mut name = read_string(&path.join("model_name"));
        if name.is_empty() {
            name = read_string(&path.join("model"));
        }
        if name.is_empty() {
            name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();
        }
        if name.is_empty() {
            name = format!("Battery {}", idx + 1);
        }
        let count = name_counts.entry(name.clone()).or_insert(0);
        *count += 1;
        if *count > 1 {
            name = format!("{name} ({count})");
        }
        let status = read_string(&path.join("status"));
        let state = match status.as_str() {
            "Empty" => 1,
            "Full" => 2,
            "Charging" => 3,
            "Discharging" => 4,
            "Not charging" => 5,
            _ => 0,
        };
        let system = read_string(&path.join("scope")) != "Device";
        let mut full_capacity = 0u64;
        for file in ["charge_full", "energy_full"] {
            if let Some(value) = read_u64(&path.join(file))
                && value > 0
            {
                full_capacity = value;
                break;
            }
        }
        batteries.push((name, capacity, state, system, full_capacity));
    }
    for (name, percent, _state, _, _) in &batteries {
        snapshot.batteries.insert(name.clone(), *percent);
    }
    if let Some(primary) = batteries.iter().max_by(|a, b| {
        (a.4 > 0)
            .cmp(&(b.4 > 0))
            .then(a.4.cmp(&b.4))
            .then(a.3.cmp(&b.3))
            .then(b.0.cmp(&a.0))
    }) {
        snapshot.primary_battery = Some((primary.1, primary.2));
    }
}

pub fn collect_from(sys_root: &Path, env: &impl Fn(&str) -> Option<String>) -> SensorSnapshot {
    let mut snapshot = SensorSnapshot::default();
    let sensors_env = env("SENSORS");
    let skip_sensors = sensors_env.as_deref() == Some("");
    let skip_gpu = env("SKIP_GPU").as_deref() == Some("true");
    let primary = env("PRIMARY_SENSOR").unwrap_or_default();
    if !skip_sensors {
        let filter = SensorFilter::parse(sensors_env.as_deref());
        collect_temperatures(sys_root, &filter, primary.trim(), skip_gpu, &mut snapshot);
    }
    let fans_env = env("FAN_SENSORS");
    let skip_fans = fans_env.as_deref() == Some("");
    if !skip_fans {
        let filter = SensorFilter::parse(fans_env.as_deref());
        collect_fans(sys_root, &filter, skip_gpu, &mut snapshot);
    }
    collect_batteries(sys_root, &mut snapshot);
    snapshot
}

fn plist_sanitize(xml: &str) -> String {
    xml.chars()
        .map(|c| {
            if c.is_control() && !matches!(c, '\n' | '\r' | '\t') {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn plist_i64(dict: &plist::Dictionary, key: &str) -> Option<i64> {
    match dict.get(key)? {
        plist::Value::Integer(v) => (*v).as_signed(),
        plist::Value::Real(v) => Some(*v as i64),
        _ => None,
    }
}

fn plist_bool(dict: &plist::Dictionary, key: &str) -> bool {
    match dict.get(key) {
        Some(plist::Value::Boolean(v)) => *v,
        Some(plist::Value::Integer(v)) => (*v).as_signed().unwrap_or(0) != 0,
        _ => false,
    }
}

/// Apply macOS `ioreg -n AppleSmartBattery -r -a` plist output to a snapshot.
#[allow(dead_code)]
pub fn apply_mac_battery_plist(xml: &str, snapshot: &mut SensorSnapshot) -> bool {
    let sanitized = plist_sanitize(xml);
    let Ok(value) = plist::Value::from_reader_xml(sanitized.as_bytes()) else {
        return false;
    };
    let dicts: Vec<&plist::Dictionary> = match &value {
        plist::Value::Array(items) => items
            .iter()
            .filter_map(plist::Value::as_dictionary)
            .collect(),
        plist::Value::Dictionary(dict) => vec![dict],
        _ => Vec::new(),
    };
    let mut batteries: Vec<(String, u8, u8, u64)> = Vec::new();
    let mut name_counts = std::collections::HashMap::new();
    for dict in dicts {
        let max_capacity = plist_i64(dict, "MaxCapacity").unwrap_or(0);
        if max_capacity <= 0 {
            continue;
        }
        let current = plist_i64(dict, "CurrentCapacity").unwrap_or(0);
        let percent = ((current as f64 / max_capacity as f64 * 100.0).clamp(0.0, 100.0)) as u8;
        let external = plist_bool(dict, "ExternalConnected");
        let charging = plist_bool(dict, "IsCharging");
        let full = plist_bool(dict, "FullyCharged");
        let state = if !external {
            4
        } else if charging {
            3
        } else if current == 0 {
            1
        } else if !full {
            5
        } else {
            2
        };
        let base = "Primary".to_string();
        let count = name_counts.entry("Primary".to_string()).or_insert(0);
        *count += 1;
        let name = if *count > 1 {
            format!("{base} ({count})")
        } else {
            base
        };
        batteries.push((name, percent, state, max_capacity as u64));
    }
    if batteries.is_empty() {
        return false;
    }
    let primary = batteries
        .iter()
        .max_by_key(|(_, _, _, capacity)| *capacity)
        .cloned();
    for (name, percent, _, _) in &batteries {
        snapshot.batteries.insert(name.clone(), *percent);
    }
    if let Some((_, percent, state, _)) = primary {
        snapshot.primary_battery = Some((percent, state));
    }
    true
}

/// Convert a FreeBSD sysctl deci-Kelvin reading to Celsius.
#[allow(dead_code)]
pub fn freebsd_deci_kelvin_to_celsius(value: u32) -> Option<f64> {
    if value <= 2731 {
        return None;
    }
    let temp = (value as i64 - 2731) as f64 / 10.0;
    if temp <= 0.0 || temp >= 200.0 {
        None
    } else {
        Some(temp)
    }
}

/// Add FreeBSD CPU/ACPI thermal zone sysctl temperatures.
#[allow(dead_code)]
pub fn collect_freebsd_temps(
    read_sysctl: &impl Fn(&str) -> Option<u32>,
    snapshot: &mut SensorSnapshot,
) {
    let cpu_count = read_sysctl("hw.ncpu").unwrap_or(0).min(64);
    for cpu in 0..cpu_count {
        let name = format!("dev.cpu.{cpu}.temperature");
        if let Some(value) = read_sysctl(&name)
            && let Some(temp) = freebsd_deci_kelvin_to_celsius(value)
        {
            snapshot.temperatures.insert(format!("cpu.{cpu}"), temp);
        }
    }
    for zone in 0..16 {
        let name = format!("hw.acpi.thermal.tz{zone}.temperature");
        if let Some(value) = read_sysctl(&name)
            && let Some(temp) = freebsd_deci_kelvin_to_celsius(value)
        {
            snapshot
                .temperatures
                .insert(format!("acpi.thermal.tz{zone}"), temp);
        }
    }
}

#[cfg(target_os = "freebsd")]
fn freebsd_sysctl_u32(name: &str) -> Option<u32> {
    // SPAWNS: FreeBSD sysctl reader for CPU/ACPI thermal zone temperatures
    let output = duct::cmd("sysctl", &["-n", name])
        .stdout_capture()
        .stderr_null()
        .unchecked()
        .run()
        .ok()?;
    String::from_utf8_lossy(&output.stdout).trim().parse().ok()
}

/// Apply Windows `Get-CimInstance Win32_Battery | ConvertTo-Json` output.
#[allow(dead_code)]
pub fn apply_windows_battery_json(json: &str, snapshot: &mut SensorSnapshot) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(json.trim()) else {
        return false;
    };
    let items: Vec<&serde_json::Value> = match &value {
        serde_json::Value::Array(items) => items.iter().collect(),
        serde_json::Value::Object(_) => vec![&value],
        _ => Vec::new(),
    };
    let mut added = false;
    for (idx, item) in items.iter().enumerate() {
        let Some(percent) = item
            .get("EstimatedChargeRemaining")
            .and_then(serde_json::Value::as_i64)
        else {
            continue;
        };
        let status = item
            .get("BatteryStatus")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        let state = match status {
            3 => 2,
            6..=9 => 3,
            1 | 4 | 5 | 11 => 4,
            _ => 0,
        };
        let percent = percent.clamp(0, 100) as u8;
        let name = format!("Battery {}", idx + 1);
        snapshot.batteries.insert(name, percent);
        if snapshot.primary_battery.is_none() {
            snapshot.primary_battery = Some((percent, state));
        }
        added = true;
    }
    added
}

/// Parse Windows thermal-zone temperatures from PowerShell output (deci-Kelvin).
#[allow(dead_code)]
pub fn parse_windows_thermal_temps(text: &str, snapshot: &mut SensorSnapshot) -> bool {
    let mut added = false;
    for (idx, line) in text.lines().enumerate() {
        let Ok(raw) = line.trim().parse::<i64>() else {
            continue;
        };
        if raw <= 2731 {
            continue;
        }
        let temp = (raw as f64 - 2731.5) / 10.0;
        if temp > 0.0 && temp < 200.0 {
            snapshot
                .temperatures
                .insert(format!("thermal.zone{idx}"), temp);
            added = true;
        }
    }
    added
}

#[allow(dead_code)]
fn command_output_timeout(
    name: &str,
    args: &[&str],
    timeout: std::time::Duration,
) -> Option<String> {
    let args_owned: Vec<String> = args.iter().map(ToString::to_string).collect();
    // SPAWNS: platform sensor/battery utilities (ioreg, powershell, sysctl)
    let handle = duct::cmd(name, args_owned)
        .stdout_capture()
        .stderr_null()
        .unchecked()
        .start()
        .ok()?;
    match handle.wait_timeout(timeout) {
        Ok(Some(output)) => Some(String::from_utf8_lossy(&output.stdout).into_owned()),
        _ => {
            let _ = handle.kill();
            let output = handle.wait().ok()?;
            Some(String::from_utf8_lossy(&output.stdout).into_owned())
        }
    }
}

#[cfg(target_os = "macos")]
fn collect_mac_battery(snapshot: &mut SensorSnapshot) {
    if let Some(output) = command_output_timeout(
        "ioreg",
        &["-n", "AppleSmartBattery", "-r", "-a"],
        std::time::Duration::from_secs(3),
    ) {
        apply_mac_battery_plist(&output, snapshot);
    }
}

#[cfg(not(target_os = "macos"))]
fn collect_mac_battery(_snapshot: &mut SensorSnapshot) {}

/// Parse LibreHardwareMonitor helper lines (`name|value` temperatures and
/// `fan|name|rpm` fans), matching `agent/sensors_windows.go`.
#[allow(dead_code)]
pub fn parse_lhm_lines(text: &str) -> (Vec<(String, f64)>, BTreeMap<String, u16>) {
    let mut temps = Vec::new();
    let mut fans = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() == 3 && parts[0] == "fan" {
            let name = parts[1].trim();
            if let Ok(rpm) = parts[2].trim().parse::<f64>()
                && !rpm.is_nan()
                && rpm >= 0.0
                && !name.is_empty()
            {
                fans.insert(
                    name.to_string(),
                    rpm.round().clamp(0.0, u16::MAX as f64) as u16,
                );
            }
            continue;
        }
        if parts.len() != 2 {
            continue;
        }
        let name = parts[0].trim();
        let Ok(value) = parts[1].trim().parse::<f64>() else {
            continue;
        };
        if name.is_empty() || !(0.0..=150.0).contains(&value) || value <= 0.0 {
            continue;
        }
        temps.push((name.to_string(), value));
    }
    (temps, fans)
}

#[allow(dead_code)]
fn query_lhm_helper(path: &str, timeout: std::time::Duration) -> Option<String> {
    // SPAWNS: LibreHardwareMonitor .NET helper (one query per call, exits on EOF)
    let handle = duct::cmd(path, Vec::<String>::new())
        .stdin_bytes("getTemps\n")
        .stdout_capture()
        .stderr_null()
        .unchecked()
        .start()
        .ok()?;
    match handle.wait_timeout(timeout) {
        Ok(Some(output)) => Some(String::from_utf8_lossy(&output.stdout).into_owned()),
        _ => {
            let _ = handle.kill();
            let output = handle.wait().ok()?;
            Some(String::from_utf8_lossy(&output.stdout).into_owned())
        }
    }
}

#[cfg(target_os = "windows")]
mod lhm_embedded {
    include!(concat!(env!("OUT_DIR"), "/lhm_assets.rs"));
}

fn remove_outdated_lhm(base_dir: &std::path::Path, keep: &str) {
    let Ok(entries) = std::fs::read_dir(base_dir) else {
        return;
    };
    const EXTS: [&str; 6] = [".exe", ".dll", ".config", ".pdb", ".xml", ".sys"];
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if entry.path().is_dir() {
            if name.starts_with("lhm-") && name != keep {
                let _ = std::fs::remove_dir_all(entry.path());
            }
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if EXTS.iter().any(|ext| lower.ends_with(ext)) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

#[allow(dead_code)]
fn extract_lhm_assets(
    base_dir: &std::path::Path,
    version: &str,
    assets: &[(&str, &[u8])],
) -> std::io::Result<std::path::PathBuf> {
    if assets.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no embedded LHM helper assets",
        ));
    }
    let dir_name = format!("lhm-{version}");
    let dest = base_dir.join(&dir_name);
    std::fs::create_dir_all(&dest)?;
    for (name, bytes) in assets {
        let path = dest.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Copy missing files only (matching the Go agent): temp cleaners skip
        // files in use, so they can remove a DLL while leaving the exe behind.
        if !path.exists() {
            std::fs::write(&path, bytes)?;
        }
    }
    remove_outdated_lhm(base_dir, &dir_name);
    Ok(dest.join("beszel_lhm.exe"))
}

#[allow(dead_code)]
fn find_lhm_helper() -> Option<String> {
    if let Some(path) = crate::get_env("LHM_HELPER").filter(|v| !v.is_empty())
        && std::path::Path::new(&path).is_file()
    {
        return Some(path);
    }
    let base = std::env::var_os("TEMP")
        .or_else(|| std::env::var_os("TMP"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("beszel");
    #[cfg(target_os = "windows")]
    {
        if let Ok(exe) = extract_lhm_assets(&base, crate::VERSION, lhm_embedded::LHM_ASSETS)
            && exe.is_file()
        {
            return Some(exe.to_string_lossy().into_owned());
        }
    }
    let entries = std::fs::read_dir(&base).ok()?;
    let mut best: Option<(std::time::SystemTime, String)> = None;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("lhm-") {
            continue;
        }
        let exe = entry.path().join("beszel_lhm.exe");
        if let Ok(meta) = std::fs::metadata(&exe)
            && let Ok(modified) = meta.modified()
        {
            best = Some((modified, exe.to_string_lossy().into_owned()));
        }
    }
    best.map(|(_, path)| path)
}

#[allow(dead_code)]
fn apply_lhm_helper_output(output: &str, snapshot: &mut SensorSnapshot) -> bool {
    let (temps, fans) = parse_lhm_lines(output);
    let mut added = false;
    for (name, value) in temps {
        snapshot.temperatures.insert(name, value);
        added = true;
    }
    for (name, rpm) in fans {
        snapshot.fans.insert(name, rpm);
        added = true;
    }
    added
}

#[cfg(target_os = "windows")]
fn collect_windows_sensors(snapshot: &mut SensorSnapshot) {
    if crate::get_env("LHM").as_deref() == Some("true")
        && let Some(helper) = find_lhm_helper()
        && let Some(output) = query_lhm_helper(&helper, std::time::Duration::from_secs(3))
    {
        apply_lhm_helper_output(&output, snapshot);
    }
    if let Some(output) = command_output_timeout(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-CimInstance Win32_Battery | Select-Object EstimatedChargeRemaining,BatteryStatus | ConvertTo-Json -Compress",
        ],
        std::time::Duration::from_secs(4),
    ) {
        apply_windows_battery_json(&output, snapshot);
    }
    if let Some(output) = command_output_timeout(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-CimInstance -Namespace root/WMI -ClassName MSAcpi_ThermalZoneTemperature).CurrentTemperature",
        ],
        std::time::Duration::from_secs(4),
    ) {
        parse_windows_thermal_temps(&output, snapshot);
    }
}

#[cfg(not(target_os = "windows"))]
fn collect_windows_sensors(_snapshot: &mut SensorSnapshot) {}

pub fn collect_default() -> SensorSnapshot {
    let sys_root = crate::get_env("SYS_SENSORS")
        .or_else(|| std::env::var("HOST_SYS").ok())
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "/sys".to_string());
    let mut snapshot = collect_from(Path::new(&sys_root), &crate::get_env);
    if cfg!(target_os = "macos") {
        collect_mac_battery(&mut snapshot);
    }
    if cfg!(target_os = "windows") {
        collect_windows_sensors(&mut snapshot);
    }
    #[cfg(target_os = "freebsd")]
    {
        let skip_sensors = crate::get_env("SENSORS").as_deref() == Some("");
        if !skip_sensors {
            let mut freebsd = SensorSnapshot::default();
            collect_freebsd_temps(&freebsd_sysctl_u32, &mut freebsd);
            snapshot.temperatures.extend(freebsd.temperatures);
        }
    }
    snapshot
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, content).unwrap();
    }

    #[test]
    fn collects_hwmon_temps_fans_and_batteries() {
        let root = std::env::temp_dir().join(format!("beszel-sensors-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        write(&root.join("class/hwmon/hwmon0/name"), "coretemp\n");
        write(&root.join("class/hwmon/hwmon0/temp1_input"), "45000\n");
        write(&root.join("class/hwmon/hwmon0/temp1_label"), "Core 0\n");
        write(&root.join("class/hwmon/hwmon0/temp2_input"), "50000\n");
        write(&root.join("class/hwmon/hwmon0/fan1_input"), "1200\n");
        write(&root.join("class/hwmon/hwmon0/fan1_label"), "cpu fan\n");
        write(&root.join("class/power_supply/BAT0/type"), "Battery\n");
        write(&root.join("class/power_supply/BAT0/capacity"), "75\n");
        write(
            &root.join("class/power_supply/BAT0/status"),
            "Discharging\n",
        );
        write(&root.join("class/power_supply/BAT0/model_name"), "Bat\n");
        let env = |key: &str| -> Option<String> {
            match key {
                "SENSORS" => Some("coretemp*".to_string()),
                "SKIP_GPU" => Some("true".to_string()),
                _ => None,
            }
        };
        let snapshot = collect_from(&root, &env);
        assert_eq!(snapshot.temperatures.len(), 2);
        assert_eq!(snapshot.temperatures["coretemp_core_0"], 45.0);
        assert_eq!(snapshot.temperatures["coretemp"], 50.0);
        assert_eq!(snapshot.dashboard_temp, 50.0);
        assert_eq!(snapshot.fans["coretemp_cpu fan"], 1200);
        assert_eq!(snapshot.batteries["Bat"], 75);
        assert_eq!(snapshot.primary_battery, Some((75, 4)));

        let blacklist = |key: &str| -> Option<String> {
            if key == "SENSORS" {
                Some("-coretemp_core_0".to_string())
            } else {
                None
            }
        };
        let snapshot = collect_from(&root, &blacklist);
        assert!(!snapshot.temperatures.contains_key("coretemp_core_0"));
        assert!(snapshot.temperatures.contains_key("coretemp"));

        let disabled = |key: &str| -> Option<String> {
            match key {
                "SENSORS" | "FAN_SENSORS" | "SKIP_GPU" => Some(String::new()),
                _ => None,
            }
        };
        let snapshot = collect_from(&root, &disabled);
        assert!(snapshot.temperatures.is_empty());
        assert!(snapshot.fans.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn falls_back_to_thermal_zones() {
        let root = std::env::temp_dir().join(format!("beszel-thermal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        write(
            &root.join("class/thermal/thermal_zone0/type"),
            "x86_pkg_temp\n",
        );
        write(&root.join("class/thermal/thermal_zone0/temp"), "52000\n");
        let snapshot = collect_from(&root, &|_| None);
        assert_eq!(snapshot.temperatures["x86_pkg_temp"], 52.0);
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn parses_mac_battery_plist() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><array><dict>
<key>CurrentCapacity</key><integer>80</integer>
<key>MaxCapacity</key><integer>100</integer>
<key>FullyCharged</key><false/>
<key>IsCharging</key><true/>
<key>ExternalConnected</key><true/>
</dict></array></plist>"#;
        let mut snapshot = SensorSnapshot::default();
        assert!(apply_mac_battery_plist(xml, &mut snapshot));
        assert_eq!(snapshot.batteries.get("Primary"), Some(&80));
        assert_eq!(snapshot.primary_battery, Some((80, 3)));

        // Ghost battery with zero capacity is skipped.
        let ghost = r#"<?xml version="1.0"?><plist version="1.0"><array><dict>
<key>CurrentCapacity</key><integer>0</integer><key>MaxCapacity</key><integer>0</integer>
</dict></array></plist>"#;
        let mut empty = SensorSnapshot::default();
        assert!(!apply_mac_battery_plist(ghost, &mut empty));
        assert!(!apply_mac_battery_plist("not a plist", &mut empty));
    }

    #[test]
    fn collects_freebsd_sysctl_temperatures() {
        assert_eq!(freebsd_deci_kelvin_to_celsius(2931), Some(20.0));
        assert_eq!(freebsd_deci_kelvin_to_celsius(2731), None);
        assert_eq!(freebsd_deci_kelvin_to_celsius(5000), None);
        let values = |name: &str| -> Option<u32> {
            match name {
                "hw.ncpu" => Some(2),
                "dev.cpu.0.temperature" => Some(3231),
                "dev.cpu.1.temperature" => Some(2731),
                "hw.acpi.thermal.tz0.temperature" => Some(3131),
                _ => None,
            }
        };
        let mut snapshot = SensorSnapshot::default();
        collect_freebsd_temps(&values, &mut snapshot);
        assert_eq!(snapshot.temperatures.get("cpu.0"), Some(&50.0));
        assert!(!snapshot.temperatures.contains_key("cpu.1"));
        assert_eq!(snapshot.temperatures.get("acpi.thermal.tz0"), Some(&40.0));
    }

    #[test]
    fn parses_windows_battery_and_thermal_outputs() {
        let json = r#"[{"EstimatedChargeRemaining":75,"BatteryStatus":6},{"EstimatedChargeRemaining":40,"BatteryStatus":1}]"#;
        let mut snapshot = SensorSnapshot::default();
        assert!(apply_windows_battery_json(json, &mut snapshot));
        assert_eq!(snapshot.batteries.get("Battery 1"), Some(&75));
        assert_eq!(snapshot.batteries.get("Battery 2"), Some(&40));
        assert_eq!(snapshot.primary_battery, Some((75, 3)));

        let temps = "3031\n2931\n0\n";
        let mut snapshot = SensorSnapshot::default();
        assert!(parse_windows_thermal_temps(temps, &mut snapshot));
        assert!((snapshot.temperatures.get("thermal.zone0").copied().unwrap() - 30.0).abs() < 0.1);
        assert!((snapshot.temperatures.get("thermal.zone1").copied().unwrap() - 20.0).abs() < 0.1);
        assert!(!snapshot.temperatures.contains_key("thermal.zone2"));
    }
    #[cfg(unix)]
    #[test]
    fn extracts_embedded_lhm_assets_and_cleans_old_versions() {
        let base = std::env::temp_dir().join(format!(
            "beszel-lhm-extract-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(base.join("lhm-old")).unwrap();
        std::fs::create_dir_all(base.join("beszel-smartctl")).unwrap();
        std::fs::write(base.join("beszel_lhm.exe"), b"stale").unwrap();
        let exe = extract_lhm_assets(
            &base,
            "9.9.9",
            &[
                ("beszel_lhm.exe", b"exe"),
                ("LibreHardwareMonitorLib.dll", b"dll"),
            ],
        )
        .unwrap();
        assert!(exe.ends_with("lhm-9.9.9/beszel_lhm.exe"));
        assert_eq!(std::fs::read(&exe).unwrap(), b"exe");
        assert_eq!(
            std::fs::read(base.join("lhm-9.9.9/LibreHardwareMonitorLib.dll")).unwrap(),
            b"dll"
        );
        assert!(!base.join("lhm-old").exists());
        assert!(!base.join("beszel_lhm.exe").exists());
        assert!(base.join("beszel-smartctl").exists());
        let _ = std::fs::remove_dir_all(&base);
        assert!(extract_lhm_assets(&base, "9.9.9", &[]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn queries_lhm_helper_script_output() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("beszel-lhm-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let script = dir.join("lhm.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\nread line\nprintf 'CPU Package|47.5\\nfan|CPU Fan|900\\n\\n'\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let out =
            query_lhm_helper(script.to_str().unwrap(), std::time::Duration::from_secs(2)).unwrap();
        let mut snapshot = SensorSnapshot::default();
        assert!(apply_lhm_helper_output(&out, &mut snapshot));
        assert_eq!(snapshot.temperatures.get("CPU Package"), Some(&47.5));
        assert_eq!(snapshot.fans.get("CPU Fan"), Some(&900));
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn parses_lhm_sensor_and_fan_lines() {
        let text = "CPU Package|45.5\nNVMe|bad\nTooHot|200\n|30\nfan|CPU Fan|1200.4\nfan|Bad|-1\n";
        let (temps, fans) = parse_lhm_lines(text);
        assert_eq!(temps, vec![("CPU Package".to_string(), 45.5)]);
        assert_eq!(fans.get("CPU Fan"), Some(&1200));
        assert!(!fans.contains_key("Bad"));
    }
}
