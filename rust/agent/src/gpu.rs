//! Linux GPU collection via nvidia-smi and AMD/Intel DRM sysfs, ported from
//! the relevant collectors in `agent/gpu*.go`.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

use crate::cbor::Cbor;

#[derive(Debug, Clone, Default)]
pub struct GpuData {
    pub name: String,
    pub memory_used_mb: f64,
    pub memory_total_mb: f64,
    pub usage: f64,
    pub power: f64,
    pub power_pkg: f64,
    pub temperature: f64,
    pub engines: BTreeMap<String, f64>,
}

impl GpuData {
    pub fn to_cbor(&self) -> Cbor {
        let mut entries = vec![(0, Cbor::Text(self.name.clone()))];
        if self.memory_used_mb != 0.0 {
            entries.push((
                1,
                Cbor::Float((self.memory_used_mb * 100.0).round() / 100.0),
            ));
        }
        if self.memory_total_mb != 0.0 {
            entries.push((
                2,
                Cbor::Float((self.memory_total_mb * 100.0).round() / 100.0),
            ));
        }
        if self.usage != 0.0 {
            entries.push((3, Cbor::Float((self.usage * 100.0).round() / 100.0)));
        }
        if self.power != 0.0 {
            entries.push((4, Cbor::Float((self.power * 100.0).round() / 100.0)));
        }
        if !self.engines.is_empty() {
            entries.push((
                5,
                Cbor::Map(
                    self.engines
                        .iter()
                        .map(|(k, v)| (Cbor::Text(k.clone()), Cbor::Float(*v)))
                        .collect(),
                ),
            ));
        }
        if self.power_pkg != 0.0 {
            entries.push((6, Cbor::Float((self.power_pkg * 100.0).round() / 100.0)));
        }
        Cbor::map(entries)
    }
}

#[derive(Debug, Clone, Default)]
pub struct GpuSnapshot {
    pub gpus: BTreeMap<String, GpuData>,
    pub max_temperature: f64,
}

fn read_string(path: &Path) -> String {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn read_f64(path: &Path) -> Option<f64> {
    read_string(path).parse::<f64>().ok()
}

fn read_u64(path: &Path) -> Option<u64> {
    read_string(path).parse::<u64>().ok()
}

fn bytes_to_mb(bytes: f64) -> f64 {
    bytes / 1_048_576.0
}

fn card_dirs(drm_root: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(drm_root) else {
        return Vec::new();
    };
    let mut cards: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                return false;
            };
            name.starts_with("card") && !name.contains('-') && path.is_dir()
        })
        .collect();
    cards.sort();
    cards
}

pub fn parse_nvidia_smi(output: &str) -> BTreeMap<String, GpuData> {
    let mut gpus = BTreeMap::new();
    for line in output.lines() {
        let fields: Vec<&str> = line.trim().split(',').map(str::trim).collect();
        if fields.len() < 7 {
            continue;
        }
        let id = fields[0].to_string();
        let temperature = fields[2].parse::<f64>().unwrap_or(0.0);
        let memory_used = fields[3].parse::<f64>().unwrap_or(0.0);
        let memory_total = fields[4].parse::<f64>().unwrap_or(0.0);
        let usage = fields[5].parse::<f64>().unwrap_or(0.0);
        let power = fields[6].parse::<f64>().unwrap_or(0.0);
        let name = fields[1]
            .strip_prefix("NVIDIA ")
            .unwrap_or(fields[1])
            .strip_suffix(" Laptop GPU")
            .unwrap_or(fields[1].strip_prefix("NVIDIA ").unwrap_or(fields[1]))
            .to_string();
        gpus.insert(
            id,
            GpuData {
                name,
                memory_used_mb: memory_used / 1.024,
                memory_total_mb: memory_total / 1.024,
                usage,
                power,
                temperature,
                ..Default::default()
            },
        );
    }
    gpus
}

fn command_output_with_timeout(
    name: &str,
    args: &[&str],
    timeout: std::time::Duration,
) -> Option<String> {
    // Spawn in a thread with channel timeout so a hung GPU tool cannot stall collection.
    let (tx, rx) = std::sync::mpsc::channel();
    let name_owned = name.to_string();
    let args_owned: Vec<String> = args.iter().map(ToString::to_string).collect();
    std::thread::spawn(move || {
        // SPAWNS: original GPU manager runs nvidia-smi / rocm-smi utilities
        let result = duct::cmd(&name_owned, &args_owned)
            .stdout_capture()
            .stderr_null()
            .unchecked()
            .run()
            .ok()
            .map(|out| String::from_utf8_lossy(&out.stdout).into_owned());
        let _ = tx.send(result);
    });
    rx.recv_timeout(timeout).ok().flatten()
}

fn parse_number(raw: &str) -> f64 {
    raw.trim()
        .trim_end_matches(['C', 'W', '%'])
        .trim()
        .parse::<f64>()
        .unwrap_or(0.0)
}

fn find_token_number(text: &str, marker: &str) -> Option<f64> {
    let idx = text.find(marker)?;
    let rest = text[idx + marker.len()..].trim_start();
    let end = rest
        .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-' || c == '+'))
        .unwrap_or(rest.len());
    rest[..end].parse::<f64>().ok()
}

/// Parse `rocm-smi --json` output into GPU entries keyed by GUID/id.
pub fn parse_rocm_smi(output: &str) -> BTreeMap<String, GpuData> {
    let mut gpus = BTreeMap::new();
    let Ok(value) = serde_json::from_str::<serde_json::Value>(output) else {
        return gpus;
    };
    let Some(map) = value.as_object() else {
        return gpus;
    };
    for (key, item) in map {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let field = |name: &str| obj.get(name).and_then(|v| v.as_str()).unwrap_or("");
        let id = {
            let guid = field("GUID");
            if guid.is_empty() {
                key.clone()
            } else {
                guid.to_string()
            }
        };
        let power_raw = {
            let pkg = field("Average Graphics Package Power (W)");
            if pkg.is_empty() {
                field("Current Socket Graphics Package Power (W)")
            } else {
                pkg
            }
        };
        let memory_used = parse_number(field("VRAM Total Used Memory (B)")) / 1_048_576.0;
        let memory_total = parse_number(field("VRAM Total Memory (B)")) / 1_048_576.0;
        gpus.insert(
            id,
            GpuData {
                name: field("Card series").to_string(),
                temperature: parse_number(field("Temperature (Sensor edge) (C)")),
                memory_used_mb: (memory_used * 100.0).round() / 100.0,
                memory_total_mb: (memory_total * 100.0).round() / 100.0,
                usage: parse_number(field("GPU use (%)")),
                power: parse_number(power_raw),
                ..Default::default()
            },
        );
    }
    gpus
}

/// Parse one `tegrastats` line (NVIDIA Jetson).
pub fn parse_tegrastats(output: &str) -> BTreeMap<String, GpuData> {
    let mut gpu = GpuData {
        name: "GPU".into(),
        ..Default::default()
    };
    let mut valid = false;
    if let Some(ram) = output.find("RAM ") {
        let rest = &output[ram + 4..];
        let rest = rest.split_whitespace().next().unwrap_or("");
        if let Some((used, total)) = rest.split_once('/') {
            gpu.memory_used_mb = parse_number(used);
            gpu.memory_total_mb = parse_number(total.trim_end_matches("MB"));
            valid = true;
        }
    }
    if let Some(idx) = output.find("GR3D_FREQ ") {
        let rest = &output[idx + "GR3D_FREQ ".len()..];
        gpu.usage = parse_number(rest.split('%').next().unwrap_or(""));
        valid = true;
    }
    for marker in ["tj@", "GPU@"] {
        if let Some(temp) = find_token_number(output, marker) {
            gpu.temperature = temp;
            valid = true;
            break;
        }
    }
    for marker in ["GPU_SOC ", "CPU_GPU_CV "] {
        if let Some(idx) = output.find(marker) {
            let rest = &output[idx + marker.len()..];
            let token = rest.split_whitespace().next().unwrap_or("");
            let val = token.trim_end_matches("mW");
            if let Ok(mw) = val.parse::<f64>() {
                gpu.power = mw / 1000.0;
                valid = true;
                break;
            }
        }
    }
    if gpu.power == 0.0
        && let Some(idx) = output.find("VDD_SYS_GPU ")
    {
        let rest = &output[idx + "VDD_SYS_GPU ".len()..];
        let token = rest.split_whitespace().next().unwrap_or("");
        if let Some((mw, _)) = token.split_once('/')
            && let Ok(v) = mw.parse::<f64>()
        {
            gpu.power = v / 1000.0;
            valid = true;
        }
    }
    let mut gpus = BTreeMap::new();
    if valid {
        gpus.insert("0".into(), gpu);
    }
    gpus
}

/// Parse one `macmon pipe` JSON line (Apple GPU).
pub fn parse_macmon_line(line: &str) -> BTreeMap<String, GpuData> {
    let mut gpus = BTreeMap::new();
    let Ok(value) = serde_json::from_str::<serde_json::Value>(line.trim()) else {
        return gpus;
    };
    let gpu_power = value
        .get("gpu_power")
        .and_then(serde_json::Value::as_f64)
        .unwrap_or(0.0);
    let ram_power = value
        .get("gpu_ram_power")
        .and_then(serde_json::Value::as_f64)
        .unwrap_or(0.0);
    let usage_raw = value
        .get("gpu_usage")
        .and_then(serde_json::Value::as_array)
        .and_then(|items| items.get(1))
        .and_then(serde_json::Value::as_f64)
        .unwrap_or(0.0);
    let usage = if usage_raw <= 1.0 {
        usage_raw * 100.0
    } else {
        usage_raw
    };
    let temp = value
        .pointer("/temp/gpu_temp_avg")
        .and_then(serde_json::Value::as_f64)
        .unwrap_or(0.0);
    if usage == 0.0 && gpu_power == 0.0 && temp == 0.0 {
        return gpus;
    }
    gpus.insert(
        "0".into(),
        GpuData {
            name: "Apple GPU".into(),
            usage,
            power: gpu_power + ram_power,
            temperature: temp,
            ..Default::default()
        },
    );
    gpus
}

/// Parse `powermetrics --samplers gpu_power` output (Apple GPU).
pub fn parse_powermetrics_data(output: &str) -> BTreeMap<String, GpuData> {
    let mut idle = None;
    let mut power_mw = None;
    for line in output.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("GPU idle residency:") {
            let token = rest.split_whitespace().next().unwrap_or("");
            idle = parse_number(token.trim_end_matches('%')).into();
        } else if let Some(rest) = line.strip_prefix("GPU Power:") {
            power_mw = find_token_number(rest, "").or_else(|| {
                rest.split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<f64>().ok())
            });
        }
    }
    if idle.is_none() && power_mw.is_none() {
        return BTreeMap::new();
    }
    let mut gpus = BTreeMap::new();
    let mut gpu = GpuData {
        name: "Apple GPU".into(),
        ..Default::default()
    };
    if let Some(idle) = idle {
        gpu.usage = 100.0 - idle;
    }
    if let Some(mw) = power_mw {
        gpu.power = mw / 1000.0;
    }
    gpus.insert("0".into(), gpu);
    gpus
}

/// Parse `nvtop -lP` JSON snapshots.
pub fn parse_nvtop_data(output: &str) -> BTreeMap<String, GpuData> {
    let mut gpus = BTreeMap::new();
    let mut parsed_any = false;
    let mut index = 0usize;
    for chunk in output.split('\n') {
        let chunk = chunk.trim();
        if chunk.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<serde_json::Value>(chunk) else {
            continue;
        };
        let snapshots = if let Some(items) = value.as_array() {
            items.clone()
        } else if value.is_object() {
            vec![value]
        } else {
            continue;
        };
        for sample in snapshots {
            let Some(obj) = sample.as_object() else {
                continue;
            };
            let str_field = |name: &str| obj.get(name).and_then(|v| v.as_str());
            let name = str_field("device_name").unwrap_or("GPU");
            let mut gpu = GpuData {
                name: name.to_string(),
                ..Default::default()
            };
            if let Some(v) = str_field("temp") {
                gpu.temperature = parse_number(v);
            }
            if let Some(v) = str_field("mem_used") {
                gpu.memory_used_mb = parse_number(v) / 1_048_576.0;
            }
            if let Some(v) = str_field("mem_total") {
                gpu.memory_total_mb = parse_number(v) / 1_048_576.0;
            }
            if let Some(v) = str_field("gpu_util") {
                gpu.usage = parse_number(v);
            }
            if let Some(v) = str_field("power_draw") {
                gpu.power = parse_number(v);
            }
            for (key, engine) in [
                ("encode_decode", "ENC/DEC"),
                ("encode", "ENC"),
                ("decode", "DEC"),
            ] {
                if let Some(v) = str_field(key) {
                    gpu.engines.insert(engine.to_string(), parse_number(v));
                }
            }
            gpus.insert(format!("n{index}"), gpu);
            index += 1;
            parsed_any = true;
        }
    }
    if !parsed_any {
        return BTreeMap::new();
    }
    gpus
}

/// Parse an `intel_gpu_top -J` JSON object/array stream. Only the needed
/// fields (`power.GPU`, `power.Package`, `engines.*.busy`) are read.
pub fn parse_intel_gpu_top(output: &str) -> BTreeMap<String, GpuData> {
    let mut gpu = GpuData {
        name: "GPU".into(),
        ..Default::default()
    };
    let mut valid = false;
    let bytes = output.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'{' {
            i += 1;
            continue;
        }
        let start = i;
        let mut depth = 0i32;
        let mut in_string = false;
        let mut escaped = false;
        while i < bytes.len() {
            let c = bytes[i];
            i += 1;
            if in_string {
                if escaped {
                    escaped = false;
                } else if c == b'\\' {
                    escaped = true;
                } else if c == b'"' {
                    in_string = false;
                }
                continue;
            }
            match c {
                b'"' => in_string = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
        }
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes[start..i]) else {
            continue;
        };
        if let Some(power) = value.get("power").and_then(|p| p.as_object()) {
            let gpu_w = power.get("GPU").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let pkg_w = power.get("Package").and_then(|v| v.as_f64()).unwrap_or(0.0);
            if (0.0..=5000.0).contains(&gpu_w) && (0.0..=5000.0).contains(&pkg_w) {
                gpu.power = gpu_w;
                gpu.power_pkg = pkg_w;
                valid = true;
            }
        }
        if let Some(engines) = value.get("engines").and_then(|e| e.as_object()) {
            for (key, engine) in engines {
                let class = match key.rsplit_once('/') {
                    Some((prefix, suffix)) if suffix.parse::<u32>().is_ok() => prefix.to_string(),
                    _ => key.clone(),
                };
                let busy = engine.get("busy").and_then(|v| v.as_f64()).unwrap_or(0.0);
                *gpu.engines.entry(class).or_insert(0.0) += busy;
                valid = true;
            }
        }
    }
    let mut gpus = BTreeMap::new();
    if valid {
        gpus.insert("i0".into(), gpu);
    }
    gpus
}

fn command_output_for_duration(
    name: &str,
    args: &[&str],
    duration: std::time::Duration,
) -> Option<String> {
    let args_owned: Vec<String> = args.iter().map(ToString::to_string).collect();
    // SPAWNS: long-running GPU utilities (macmon pipe / tegrastats) for one sample
    let handle = duct::cmd(name, args_owned)
        .stdout_capture()
        .stderr_null()
        .unchecked()
        .start()
        .ok()?;
    match handle.wait_timeout(duration) {
        Ok(Some(output)) => Some(String::from_utf8_lossy(&output.stdout).into_owned()),
        _ => {
            let _ = handle.kill();
            let output = handle.wait().ok()?;
            Some(String::from_utf8_lossy(&output.stdout).into_owned())
        }
    }
}

fn find_in_paths(name: &str) -> Option<String> {
    if let Ok(paths) = std::env::var("PATH") {
        for dir in paths.split(':') {
            let candidate = Path::new(dir).join(name);
            if candidate.is_file() {
                return Some(candidate.to_string_lossy().into_owned());
            }
        }
    }
    for prefix in [
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/home/linuxbrew/.linuxbrew/bin",
    ] {
        let candidate = Path::new(prefix).join(name);
        if candidate.is_file() {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    None
}

fn collect_rocm_smi() -> Option<BTreeMap<String, GpuData>> {
    let output = command_output_with_timeout(
        "rocm-smi",
        &[
            "--showid",
            "--showtemp",
            "--showuse",
            "--showpower",
            "--showproductname",
            "--showmeminfo",
            "vram",
            "--json",
        ],
        std::time::Duration::from_secs(3),
    )?;
    let gpus = parse_rocm_smi(&output);
    if gpus.is_empty() { None } else { Some(gpus) }
}

fn collect_tegrastats() -> Option<BTreeMap<String, GpuData>> {
    let output = command_output_for_duration(
        "tegrastats",
        &["--interval", "1000"],
        std::time::Duration::from_millis(2200),
    )?;
    let last = output.lines().last().unwrap_or("");
    let gpus = parse_tegrastats(last);
    if gpus.is_empty() { None } else { Some(gpus) }
}

fn collect_macmon() -> Option<BTreeMap<String, GpuData>> {
    let path = find_in_paths("macmon").unwrap_or_else(|| "macmon".to_string());
    let output = command_output_for_duration(
        &path,
        &["pipe", "-i", "2500"],
        std::time::Duration::from_millis(3200),
    )?;
    let mut combined = BTreeMap::new();
    for line in output.lines().rev() {
        let gpus = parse_macmon_line(line);
        if !gpus.is_empty() {
            combined.extend(gpus);
            break;
        }
    }
    if combined.is_empty() {
        None
    } else {
        Some(combined)
    }
}

fn collect_powermetrics() -> Option<BTreeMap<String, GpuData>> {
    let output = command_output_with_timeout(
        "powermetrics",
        &["--samplers", "gpu_power", "-i", "500", "-n", "1"],
        std::time::Duration::from_secs(4),
    )?;
    let gpus = parse_powermetrics_data(&output);
    if gpus.is_empty() { None } else { Some(gpus) }
}

fn collect_nvtop() -> Option<BTreeMap<String, GpuData>> {
    let output = command_output_for_duration(
        "nvtop",
        &["-lP", "-d", "30"],
        std::time::Duration::from_millis(1500),
    )?;
    let gpus = parse_nvtop_data(&output);
    if gpus.is_empty() { None } else { Some(gpus) }
}

fn collect_intel_gpu_top() -> Option<BTreeMap<String, GpuData>> {
    let output = command_output_for_duration(
        "intel_gpu_top",
        &["-s", "3300", "-J"],
        std::time::Duration::from_millis(4200),
    )?;
    let gpus = parse_intel_gpu_top(&output);
    if gpus.is_empty() { None } else { Some(gpus) }
}

fn collect_nvidia_smi() -> Option<BTreeMap<String, GpuData>> {
    let output = command_output_with_timeout(
        "nvidia-smi",
        &[
            "--query-gpu=index,name,temperature.gpu,memory.used,memory.total,utilization.gpu,power.draw",
            "--format=csv,noheader,nounits",
        ],
        std::time::Duration::from_secs(3),
    )?;
    Some(parse_nvidia_smi(&output))
}

fn hwmon_dirs(device: &Path) -> Vec<PathBuf> {
    let root = device.join("hwmon");
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    dirs
}

fn collect_amd_sysfs(drm_root: &Path, gpus: &mut BTreeMap<String, GpuData>) {
    for card in card_dirs(drm_root) {
        let device = card.join("device");
        let vendor = read_string(&device.join("vendor"));
        if vendor != "0x1002" {
            continue;
        }
        let usage = read_f64(&device.join("gpu_busy_percent"));
        let mem_used = read_f64(&device.join("mem_info_vram_used"));
        let mem_total = read_f64(&device.join("mem_info_vram_total"));
        if usage.is_none() && mem_used.is_none() {
            let mut temp = 0.0;
            for hwmon in hwmon_dirs(&device) {
                if let Some(value) = read_f64(&hwmon.join("temp1_input")) {
                    temp = value / 1000.0;
                    break;
                }
            }
            if temp <= 0.0 {
                continue;
            }
        }
        let id = card
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        let mut mem_used = mem_used.unwrap_or(0.0);
        let mut mem_total = mem_total.unwrap_or(0.0);
        // APU heuristic: small dedicated VRAM also uses GTT/system memory.
        if mem_total > 0.0
            && mem_total < (2u64 << 30) as f64
            && let (Some(gtt_used), Some(gtt_total)) = (
                read_f64(&device.join("mem_info_gtt_used")),
                read_f64(&device.join("mem_info_gtt_total")),
            )
        {
            mem_used += gtt_used;
            mem_total += gtt_total;
        }
        let mut temp = 0.0;
        let mut power = 0.0;
        for hwmon in hwmon_dirs(&device) {
            if let Some(value) = read_f64(&hwmon.join("temp1_input")) {
                temp = value / 1000.0;
            }
            if let Some(value) = read_f64(&hwmon.join("power1_average"))
                .or_else(|| read_f64(&hwmon.join("power1_input")))
            {
                power += value / 1_000_000.0;
            }
        }
        let mut name = read_string(&device.join("product_name"));
        if name.is_empty() {
            let device_id = read_string(&device.join("device"));
            name = if device_id.is_empty() {
                format!("AMD GPU {id}")
            } else {
                format!(
                    "AMD GPU {}",
                    device_id.trim_start_matches("0x").to_uppercase()
                )
            };
        }
        gpus.insert(
            id,
            GpuData {
                name,
                memory_used_mb: bytes_to_mb(mem_used),
                memory_total_mb: bytes_to_mb(mem_total),
                usage: usage.unwrap_or(0.0),
                power,
                temperature: temp,
                ..Default::default()
            },
        );
    }
}

static INTEL_ENERGY: LazyLock<Mutex<HashMap<String, (u64, Instant)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn energy_power(key: &str, microjoules: u64, now: Instant) -> Option<f64> {
    let mut map = INTEL_ENERGY.lock().ok()?;
    let previous = map.insert(key.to_string(), (microjoules, now));
    let (prev, at) = previous?;
    if microjoules < prev {
        return None;
    }
    let elapsed = now.duration_since(at).as_secs_f64();
    if elapsed <= 0.0 {
        return None;
    }
    Some((microjoules - prev) as f64 / 1_000_000.0 / elapsed)
}

fn collect_intel_sysfs(drm_root: &Path, gpus: &mut BTreeMap<String, GpuData>, now: Instant) {
    for card in card_dirs(drm_root) {
        let device = card.join("device");
        let vendor = read_string(&device.join("vendor"));
        if !vendor.eq_ignore_ascii_case("0x8086") {
            continue;
        }
        let Some(hwmon) = hwmon_dirs(&device)
            .into_iter()
            .find(|dir| dir.join("energy1_input").is_file())
        else {
            continue;
        };
        let Some(energy) = read_u64(&hwmon.join("energy1_input")) else {
            continue;
        };
        let id = card
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        let power = energy_power(&id, energy, now).unwrap_or(0.0);
        let mut power_pkg = 0.0;
        if let Ok(entries) = std::fs::read_dir(&hwmon) {
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.starts_with("energy")
                    && name.ends_with("_input")
                    && name != "energy1_input"
                    && let Some(value) = read_u64(&path)
                {
                    power_pkg = energy_power(&format!("{id}:{name}"), value, now).unwrap_or(0.0);
                    break;
                }
            }
        }
        let mut temp = 0.0;
        for hwmon_dir in hwmon_dirs(&device) {
            if let Ok(entries) = std::fs::read_dir(&hwmon_dir) {
                let mut temps: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.starts_with("temp") && n.ends_with("_input"))
                    })
                    .collect();
                temps.sort();
                for path in temps {
                    if let Some(value) = read_f64(&path)
                        && value > 0.0
                    {
                        temp = value / 1000.0;
                        break;
                    }
                }
            }
            if temp > 0.0 {
                break;
            }
        }
        let usage = read_f64(&device.join("gpu_busy_percent"));
        let mem_used = [
            "mem_info_vram_used",
            "mem_info_lmem_used",
            "mem_info_local_mem_used",
        ]
        .iter()
        .find_map(|name| read_f64(&device.join(name)));
        let mem_total = [
            "mem_info_vram_total",
            "mem_info_lmem_total",
            "mem_info_local_mem_total",
        ]
        .iter()
        .find_map(|name| read_f64(&device.join(name)));
        let mut name = read_string(&device.join("product_name"));
        if name.is_empty() {
            name = read_string(&device.join("name"));
        }
        if name.is_empty() {
            name = format!("Intel GPU {id}");
        }
        gpus.insert(
            id,
            GpuData {
                name,
                memory_used_mb: bytes_to_mb(mem_used.unwrap_or(0.0)),
                memory_total_mb: bytes_to_mb(mem_total.unwrap_or(0.0)),
                usage: usage.unwrap_or(0.0),
                power,
                power_pkg,
                temperature: temp,
                ..Default::default()
            },
        );
    }
}

#[allow(dead_code)]
pub fn collect_from(drm_root: &Path, nvidia_output: Option<&str>) -> GpuSnapshot {
    let mut snapshot = GpuSnapshot::default();
    if let Some(output) = nvidia_output {
        snapshot.gpus.extend(parse_nvidia_smi(output));
    } else if let Some(gpus) = collect_nvidia_smi() {
        snapshot.gpus.extend(gpus);
    }
    collect_amd_sysfs(drm_root, &mut snapshot.gpus);
    collect_intel_sysfs(drm_root, &mut snapshot.gpus, Instant::now());
    snapshot.max_temperature = snapshot
        .gpus
        .values()
        .map(|gpu| gpu.temperature)
        .fold(0.0, f64::max);
    snapshot
}

pub fn collect_default() -> Option<GpuSnapshot> {
    if crate::get_env("SKIP_GPU").as_deref() == Some("true") {
        return None;
    }
    let raw_collector = crate::get_env("GPU_COLLECTOR").unwrap_or_default();
    let collectors: Vec<String> = raw_collector
        .split(',')
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty())
        .collect();
    let wants = |name: &str| {
        collectors
            .iter()
            .any(|c| c == name || c.replace('_', "-") == name)
    };
    let default = collectors.is_empty();
    let mut snapshot = GpuSnapshot::default();
    let mut add = |result: Option<BTreeMap<String, GpuData>>| {
        if let Some(gpus) = result {
            snapshot.gpus.extend(gpus);
        }
    };

    if default || wants("nvml") {
        add(collect_nvml());
    }
    if default || wants("nvidia-smi") || wants("nvidia") {
        add(collect_nvidia_smi());
    }
    if default || wants("rocm-smi") || wants("rocm") {
        add(collect_rocm_smi());
    }
    if default || wants("tegrastats") {
        add(collect_tegrastats());
    }
    if default || wants("intel_gpu_top") || wants("intel-gpu-top") {
        add(collect_intel_gpu_top());
    }
    if default || wants("nvtop") {
        add(collect_nvtop());
    }
    if default || wants("macmon") {
        add(collect_macmon());
    }
    if default || wants("powermetrics") {
        add(collect_powermetrics());
    }
    if default || wants("amd_sysfs") || wants("amd-sysfs") {
        let drm_root = std::path::Path::new("/sys/class/drm");
        collect_amd_sysfs(drm_root, &mut snapshot.gpus);
    }
    if default || wants("intel_sysfs") || wants("intel-sysfs") {
        let drm_root = std::path::Path::new("/sys/class/drm");
        collect_intel_sysfs(drm_root, &mut snapshot.gpus, Instant::now());
    }
    if snapshot.gpus.is_empty() {
        return None;
    }
    snapshot.max_temperature = snapshot
        .gpus
        .values()
        .map(|gpu| gpu.temperature)
        .fold(0.0, f64::max);
    Some(snapshot)
}

#[cfg(all(
    any(target_os = "linux", target_os = "windows"),
    target_arch = "x86_64"
))]
mod nvml {
    use super::GpuData;
    use libloading::Library;
    use std::collections::BTreeMap;

    type NvmlReturn = i32;
    type NvmlDevice = *mut std::ffi::c_void;

    #[repr(C)]
    struct MemoryV1 {
        total: u64,
        free: u64,
        used: u64,
    }

    #[repr(C)]
    struct MemoryV2 {
        version: u32,
        total: u64,
        reserved: u64,
        free: u64,
        used: u64,
    }

    #[repr(C)]
    struct Utilization {
        gpu: u32,
        memory: u32,
    }

    #[repr(C)]
    struct PciInfo {
        bus_id: [u8; 16],
        domain: u32,
        bus: u32,
        device: u32,
        pci_device_id: u32,
        pci_sub_system_id: u32,
    }

    struct Functions {
        _lib: Library,
        init: unsafe extern "C" fn() -> NvmlReturn,
        shutdown: unsafe extern "C" fn() -> NvmlReturn,
        get_count: unsafe extern "C" fn(*mut u32) -> NvmlReturn,
        get_handle: unsafe extern "C" fn(u32, *mut NvmlDevice) -> NvmlReturn,
        get_name: unsafe extern "C" fn(NvmlDevice, *mut u8, u32) -> NvmlReturn,
        get_memory_v1: Option<unsafe extern "C" fn(NvmlDevice, *mut MemoryV1) -> NvmlReturn>,
        get_memory_v2: Option<unsafe extern "C" fn(NvmlDevice, *mut MemoryV2) -> NvmlReturn>,
        get_utilization: unsafe extern "C" fn(NvmlDevice, *mut Utilization) -> NvmlReturn,
        get_temperature: unsafe extern "C" fn(NvmlDevice, i32, *mut u32) -> NvmlReturn,
        get_power: unsafe extern "C" fn(NvmlDevice, *mut u32) -> NvmlReturn,
        get_pci: unsafe extern "C" fn(NvmlDevice, *mut PciInfo) -> NvmlReturn,
    }

    unsafe fn load_fn<T: Copy>(lib: &Library, names: &[&[u8]]) -> Option<T> {
        for name in names {
            if let Ok(symbol) = unsafe { lib.get::<T>(name) } {
                return Some(*symbol);
            }
        }
        None
    }

    fn open_library() -> Option<Functions> {
        let paths: &[&str] = if cfg!(target_os = "windows") {
            &["nvml.dll"]
        } else {
            &["libnvidia-ml.so.1", "libnvidia-ml.so"]
        };
        let mut lib = None;
        for path in paths {
            if let Ok(loaded) = unsafe { Library::new(path) } {
                lib = Some(loaded);
                break;
            }
        }
        let lib = lib?;
        unsafe {
            let init = load_fn(&lib, &[b"nvmlInit_v2\0", b"nvmlInit\0"])?;
            let shutdown = load_fn(&lib, &[b"nvmlShutdown\0"])?;
            let get_count = load_fn(&lib, &[b"nvmlDeviceGetCount_v2\0", b"nvmlDeviceGetCount\0"])?;
            let get_handle = load_fn(
                &lib,
                &[
                    b"nvmlDeviceGetHandleByIndex_v2\0",
                    b"nvmlDeviceGetHandleByIndex\0",
                ],
            )?;
            let get_name = load_fn(&lib, &[b"nvmlDeviceGetName\0"])?;
            let get_memory_v2 = load_fn(&lib, &[b"nvmlDeviceGetMemoryInfo_v2\0"]);
            let get_memory_v1 = load_fn(&lib, &[b"nvmlDeviceGetMemoryInfo\0"]);
            let get_utilization = load_fn(&lib, &[b"nvmlDeviceGetUtilizationRates\0"])?;
            let get_temperature = load_fn(&lib, &[b"nvmlDeviceGetTemperature\0"])?;
            let get_power = load_fn(&lib, &[b"nvmlDeviceGetPowerUsage\0"])?;
            let get_pci = load_fn(&lib, &[b"nvmlDeviceGetPciInfo\0"])?;
            Some(Functions {
                _lib: lib,
                init,
                shutdown,
                get_count,
                get_handle,
                get_name,
                get_memory_v1,
                get_memory_v2,
                get_utilization,
                get_temperature,
                get_power,
                get_pci,
            })
        }
    }

    #[cfg(target_os = "linux")]
    fn gpu_active(bdf: &str) -> bool {
        if bdf.is_empty() {
            return true;
        }
        let base = format!("/sys/bus/pci/devices/{bdf}");
        let status =
            std::fs::read_to_string(format!("{base}/power/runtime_status")).unwrap_or_default();
        let status = status.trim();
        if !status.is_empty() && status != "active" && status != "resuming" {
            return false;
        }
        if let Ok(entries) = std::fs::read_dir(format!("{base}/drm")) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if !name.starts_with("card") {
                    continue;
                }
                if let Ok(pstate) = std::fs::read_to_string(entry.path().join("device/power_state"))
                    && pstate.trim() != "D0"
                {
                    return false;
                }
            }
        }
        true
    }

    #[cfg(not(target_os = "linux"))]
    fn gpu_active(_bdf: &str) -> bool {
        true
    }

    pub(super) fn collect() -> Option<BTreeMap<String, GpuData>> {
        let funcs = open_library()?;
        unsafe {
            if (funcs.init)() != 0 {
                return None;
            }
        }
        struct Guard<'a>(&'a Functions);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                unsafe {
                    let _ = (self.0.shutdown)();
                }
            }
        }
        let _guard = Guard(&funcs);
        let mut count = 0u32;
        if unsafe { (funcs.get_count)(&mut count) } != 0 {
            return None;
        }
        let mut gpus = BTreeMap::new();
        for index in 0..count {
            let mut device: NvmlDevice = std::ptr::null_mut();
            if unsafe { (funcs.get_handle)(index, &mut device) } != 0 {
                continue;
            }
            let mut name_buf = [0u8; 64];
            let mut name = String::new();
            if unsafe { (funcs.get_name)(device, name_buf.as_mut_ptr(), 64) } == 0 {
                let end = name_buf
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(name_buf.len());
                name = String::from_utf8_lossy(&name_buf[..end]).into_owned();
                name = name
                    .strip_prefix("NVIDIA ")
                    .unwrap_or(&name)
                    .strip_suffix(" Laptop GPU")
                    .unwrap_or_else(|| name.strip_prefix("NVIDIA ").unwrap_or(&name))
                    .to_string();
            }
            let mut pci = PciInfo {
                bus_id: [0; 16],
                domain: 0,
                bus: 0,
                device: 0,
                pci_device_id: 0,
                pci_sub_system_id: 0,
            };
            let mut bdf = String::new();
            if unsafe { (funcs.get_pci)(device, &mut pci) } == 0 {
                let end = pci
                    .bus_id
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(pci.bus_id.len());
                bdf = String::from_utf8_lossy(&pci.bus_id[..end]).to_ascii_lowercase();
            }
            if !gpu_active(&bdf) {
                continue;
            }
            let mut utilization = Utilization { gpu: 0, memory: 0 };
            if unsafe { (funcs.get_utilization)(device, &mut utilization) } != 0 {
                continue;
            }
            let mut temperature = 0u32;
            let _ = unsafe { (funcs.get_temperature)(device, 0, &mut temperature) };
            let mut memory_used = 0u64;
            let mut memory_total = 0u64;
            if utilization.gpu > 0 {
                if let Some(get_memory_v2) = funcs.get_memory_v2 {
                    let mut memory = MemoryV2 {
                        version: 0x0200_0028,
                        total: 0,
                        reserved: 0,
                        free: 0,
                        used: 0,
                    };
                    if unsafe { get_memory_v2(device, &mut memory) } == 0 {
                        memory_used = memory.used;
                        memory_total = memory.total;
                    }
                } else if let Some(get_memory_v1) = funcs.get_memory_v1 {
                    let mut memory = MemoryV1 {
                        total: 0,
                        free: 0,
                        used: 0,
                    };
                    if unsafe { get_memory_v1(device, &mut memory) } == 0 {
                        memory_used = memory.used;
                        memory_total = memory.total;
                    }
                }
            }
            let mut power_mw = 0u32;
            let power = if unsafe { (funcs.get_power)(device, &mut power_mw) } == 0 {
                power_mw as f64 / 1000.0
            } else {
                0.0
            };
            gpus.insert(
                index.to_string(),
                GpuData {
                    name,
                    memory_used_mb: (memory_used as f64 / 1_048_576.0 / 1.024 * 100.0).round()
                        / 100.0,
                    memory_total_mb: (memory_total as f64 / 1_048_576.0 / 1.024 * 100.0).round()
                        / 100.0,
                    usage: utilization.gpu as f64,
                    power,
                    temperature: temperature as f64,
                    ..Default::default()
                },
            );
        }
        if gpus.is_empty() { None } else { Some(gpus) }
    }
}

#[cfg(all(
    any(target_os = "linux", target_os = "windows"),
    target_arch = "x86_64"
))]
fn collect_nvml() -> Option<BTreeMap<String, GpuData>> {
    nvml::collect()
}

#[cfg(not(all(
    any(target_os = "linux", target_os = "windows"),
    target_arch = "x86_64"
)))]
fn collect_nvml() -> Option<BTreeMap<String, GpuData>> {
    None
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
    fn parses_nvidia_smi_output() {
        let out = "0, NVIDIA GeForce RTX 4090, 55, 2048, 24576, 37, 120.5\n\
                   1, NVIDIA GeForce RTX 4070 Laptop GPU, 60, 1024, 8192, 10, 30\n";
        let gpus = parse_nvidia_smi(out);
        assert_eq!(gpus.len(), 2);
        assert_eq!(gpus["0"].name, "GeForce RTX 4090");
        assert_eq!(gpus["0"].memory_used_mb.round(), 2000.0);
        assert_eq!(gpus["0"].memory_total_mb.round(), 24000.0);
        assert_eq!(gpus["0"].usage, 37.0);
        assert_eq!(gpus["0"].power, 120.5);
        assert_eq!(gpus["0"].temperature, 55.0);
        assert_eq!(gpus["1"].name, "GeForce RTX 4070");
    }

    #[test]
    fn collects_amd_intel_sysfs_fixtures() {
        let root = std::env::temp_dir().join(format!("beszel-gpu-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let amd = root.join("card0/device");
        write(&amd.join("vendor"), "0x1002\n");
        write(&amd.join("product_name"), "Radeon RX 7900\n");
        write(&amd.join("gpu_busy_percent"), "25\n");
        write(&amd.join("mem_info_vram_used"), "1048576\n");
        write(&amd.join("mem_info_vram_total"), "2097152\n");
        write(&amd.join("hwmon/hwmon0/temp1_input"), "50000\n");
        write(&amd.join("hwmon/hwmon0/power1_average"), "50000000\n");

        let intel = root.join("card1/device");
        write(&intel.join("vendor"), "0x8086\n");
        write(&intel.join("product_name"), "Intel Arc\n");
        write(&intel.join("gpu_busy_percent"), "12.5\n");
        write(&intel.join("mem_info_vram_used"), "2097152\n");
        write(&intel.join("mem_info_vram_total"), "8388608\n");
        write(&intel.join("hwmon/hwmon0/name"), "xe\n");
        write(&intel.join("hwmon/hwmon0/energy1_input"), "1000000\n");
        write(&intel.join("hwmon/hwmon0/temp1_input"), "42000\n");
        // First Intel read records the baseline; second computes power.
        let first = collect_from(&root, Some(""));
        assert_eq!(first.gpus.len(), 2);
        let amd_data = &first.gpus["card0"];
        assert_eq!(amd_data.name, "Radeon RX 7900");
        assert_eq!(amd_data.usage, 25.0);
        assert_eq!(amd_data.memory_used_mb, 1.0);
        assert_eq!(amd_data.memory_total_mb, 2.0);
        assert_eq!(amd_data.temperature, 50.0);
        assert_eq!(amd_data.power, 50.0);
        let intel_data = &first.gpus["card1"];
        assert_eq!(intel_data.name, "Intel Arc");
        assert_eq!(intel_data.usage, 12.5);
        assert_eq!(intel_data.memory_used_mb, 2.0);
        assert_eq!(intel_data.temperature, 42.0);
        assert_eq!(first.max_temperature, 50.0);
        write(&intel.join("hwmon/hwmon0/energy1_input"), "2000000\n");
        std::thread::sleep(std::time::Duration::from_millis(5));
        let second = collect_from(&root, Some(""));
        assert!(second.gpus["card1"].power > 0.0);
        let cbor = second.gpus["card0"].to_cbor();
        assert!(cbor.get(0).is_some());
        assert!(cbor.get(3).is_some());
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn parses_rocm_smi_json() {
        let out = r#"{"card0": {"Temperature (Sensor edge) (C)": "49.0", "Current Socket Graphics Package Power (W)": "28.159", "GPU use (%)": "12", "VRAM Total Memory (B)": "536870912", "VRAM Total Used Memory (B)": "445550592", "Card series": "Rembrandt [Radeon 680M]", "GUID": "34756"}}"#;
        let gpus = parse_rocm_smi(out);
        let gpu = gpus.get("34756").unwrap();
        assert_eq!(gpu.name, "Rembrandt [Radeon 680M]");
        assert!((gpu.temperature - 49.0).abs() < 0.01);
        assert!((gpu.power - 28.159).abs() < 0.01);
        assert!((gpu.usage - 12.0).abs() < 0.01);
        assert!((gpu.memory_used_mb - 424.95).abs() < 0.5);
        assert!((gpu.memory_total_mb - 512.0).abs() < 0.1);
    }

    #[test]
    fn parses_tegrastats_line() {
        let out = "11-14-2024 22:54:33 RAM 1024/4096MB GR3D_FREQ 80% tj@70C VDD_GPU_SOC 1000mW";
        let gpus = parse_tegrastats(out);
        let gpu = gpus.get("0").unwrap();
        assert_eq!(gpu.name, "GPU");
        assert!((gpu.memory_used_mb - 1024.0).abs() < 0.1);
        assert!((gpu.memory_total_mb - 4096.0).abs() < 0.1);
        assert!((gpu.usage - 80.0).abs() < 0.1);
        assert!((gpu.temperature - 70.0).abs() < 0.1);
        assert!((gpu.power - 1.0).abs() < 0.01);
    }

    #[test]
    fn parses_macmon_and_powermetrics() {
        let line = r#"{"gpu_power":0.010859241709113121,"gpu_ram_power":0.000965250947047025,"gpu_usage":[503,0.013633215799927711],"temp":{"gpu_temp_avg":29.44516944885254}}"#;
        let gpus = parse_macmon_line(line);
        let gpu = gpus.get("0").unwrap();
        assert_eq!(gpu.name, "Apple GPU");
        assert!((gpu.usage - 1.3633).abs() < 0.05);
        assert!((gpu.power - 0.011824).abs() < 0.0005);
        assert!((gpu.temperature - 29.445).abs() < 0.01);

        let out = "**** GPU usage ****\nGPU HW active residency: 0.97%\nGPU idle residency: 99.03%\nGPU Power: 4 mW\n";
        let gpus = parse_powermetrics_data(out);
        let gpu = gpus.get("0").unwrap();
        assert!((gpu.usage - 0.97).abs() < 0.01);
        assert!((gpu.power - 0.004).abs() < 0.0001);
        let partial = parse_powermetrics_data("GPU Power: 120 mW\n");
        assert!((partial.get("0").unwrap().power - 0.12).abs() < 0.001);
        assert!(parse_powermetrics_data("nothing").is_empty());
    }

    #[test]
    fn parses_nvtop_and_intel_gpu_top() {
        let nvtop = r#"[{"device_name":"NVIDIA RTX","temp":"55C","power_draw":"120.5W","gpu_util":"42%","mem_used":"1073741824","mem_total":"8589934592","encode":"5%"}]"#;
        let gpus = parse_nvtop_data(nvtop);
        let gpu = gpus.get("n0").unwrap();
        assert_eq!(gpu.name, "NVIDIA RTX");
        assert!((gpu.temperature - 55.0).abs() < 0.1);
        assert!((gpu.power - 120.5).abs() < 0.1);
        assert!((gpu.usage - 42.0).abs() < 0.1);
        assert!((gpu.memory_used_mb - 1024.0).abs() < 1.0);
        assert!((gpu.engines.get("ENC").copied().unwrap() - 5.0).abs() < 0.1);

        let intel = r#"[{"power":{"GPU":1.5,"Package":3.25},"engines":{"Render/3D/0":{"busy":12.5},"Video/1":{"busy":2.0}}}]"#;
        let gpus = parse_intel_gpu_top(intel);
        let gpu = gpus.get("i0").unwrap();
        assert!((gpu.power - 1.5).abs() < 0.01);
        assert!((gpu.power_pkg - 3.25).abs() < 0.01);
        assert!((gpu.engines.get("Render/3D").copied().unwrap() - 12.5).abs() < 0.1);
        assert!((gpu.engines.get("Video").copied().unwrap() - 2.0).abs() < 0.1);
    }
}
