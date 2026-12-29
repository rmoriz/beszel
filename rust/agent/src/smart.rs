//! SMART collection for the GetSmartData action. Runs `smartctl --scan-open`
//! and `smartctl -a --json` like `agent/smart.go` / `agent/smart_parse.go`.

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{LazyLock, Mutex};

use serde_json::Value;

use crate::cbor::Cbor;

#[derive(Debug, Clone, Default)]
struct SmartAttribute {
    id: u64,
    name: String,
    value: u64,
    worst: u64,
    threshold: u64,
    raw_value: u64,
    raw_string: String,
    when_failed: String,
}

#[derive(Debug, Clone, Default)]
struct SmartData {
    model_name: String,
    serial_number: String,
    firmware_version: String,
    capacity: u64,
    smart_status: String,
    disk_name: String,
    disk_type: String,
    temperature: u64,
    attributes: Vec<SmartAttribute>,
}

impl SmartData {
    fn to_cbor(&self) -> Cbor {
        let mut entries = Vec::new();
        fn push_text(entries: &mut Vec<(i64, Cbor)>, key: i64, value: &str) {
            if !value.is_empty() {
                entries.push((key, Cbor::Text(value.to_string())));
            }
        }
        push_text(&mut entries, 1, &self.model_name);
        push_text(&mut entries, 2, &self.serial_number);
        push_text(&mut entries, 3, &self.firmware_version);
        if self.capacity != 0 {
            entries.push((4, Cbor::Uint(self.capacity)));
        }
        push_text(&mut entries, 5, &self.smart_status);
        push_text(&mut entries, 6, &self.disk_name);
        push_text(&mut entries, 7, &self.disk_type);
        if self.temperature != 0 {
            entries.push((8, Cbor::Uint(self.temperature)));
        }
        if !self.attributes.is_empty() {
            let attributes = self
                .attributes
                .iter()
                .map(|attr| {
                    let mut a = Vec::new();
                    if attr.id != 0 {
                        a.push((0, Cbor::Uint(attr.id)));
                    }
                    a.push((1, Cbor::Text(attr.name.clone())));
                    if attr.value != 0 {
                        a.push((2, Cbor::Uint(attr.value)));
                    }
                    if attr.worst != 0 {
                        a.push((3, Cbor::Uint(attr.worst)));
                    }
                    if attr.threshold != 0 {
                        a.push((4, Cbor::Uint(attr.threshold)));
                    }
                    a.push((5, Cbor::Uint(attr.raw_value)));
                    if !attr.raw_string.is_empty() {
                        a.push((6, Cbor::Text(attr.raw_string.clone())));
                    }
                    if !attr.when_failed.is_empty() {
                        a.push((7, Cbor::Text(attr.when_failed.clone())));
                    }
                    Cbor::map(a)
                })
                .collect();
            entries.push((9, Cbor::Array(attributes)));
        }
        Cbor::map(entries)
    }
}

fn command_exists(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|path| std::env::split_paths(&path).any(|dir| dir.join(name).is_file()))
        .unwrap_or(false)
}

fn smartctl_path() -> String {
    crate::get_env("SMARTCTL_PATH")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "smartctl".to_string())
}

fn run_smartctl_status(args: &[&str]) -> Option<(String, i32)> {
    // SPAWNS: original SMART manager invokes smartctl to scan/query devices
    let output = duct::cmd(smartctl_path(), args)
        .env("LC_ALL", "C")
        .stdout_capture()
        .stderr_capture()
        .unchecked()
        .run()
        .ok()?;
    Some((
        String::from_utf8_lossy(&output.stdout).into_owned(),
        output.status.code().unwrap_or(0),
    ))
}

fn run_smartctl(args: &[&str]) -> Option<String> {
    run_smartctl_status(args).map(|(out, _)| out)
}

fn is_standby_output(text: &str, exit_code: i32) -> bool {
    if exit_code & 2 == 0 {
        return false;
    }
    // smartctl exit bit 1 plus its "Device is in X mode" message, matching the
    // Go implementation (covers STANDBY, SLEEP, LOW-POWER IDLE, etc.).
    let upper = text.to_ascii_uppercase();
    upper.contains("DEVICE IS IN ") && upper.contains(" MODE")
}

fn smartctl_args(name: &str, dtype: &str, standby: bool) -> Vec<String> {
    let mut args = Vec::new();
    if !dtype.is_empty() {
        args.push("-d".to_string());
        args.push(dtype.to_string());
    }
    args.push("-a".into());
    args.push("--json=c".into());
    let lower = dtype.to_ascii_lowercase();
    if lower == "ata" || lower == "sat" {
        args.push("-l".into());
        args.push("devstat".into());
    }
    if standby {
        args.push("-n".into());
        args.push("standby".into());
    }
    args.push(name.to_string());
    args
}

#[derive(Default)]
struct SmartCache {
    last: HashMap<String, SmartData>,
    woken: HashSet<String>,
}

static SMART_CACHE: LazyLock<Mutex<SmartCache>> =
    LazyLock::new(|| Mutex::new(SmartCache::default()));

fn cached_smart(key: &str) -> Option<SmartData> {
    SMART_CACHE
        .lock()
        .ok()
        .and_then(|c| c.last.get(key).cloned())
}

fn store_smart(key: &str, data: &SmartData) {
    if let Ok(mut cache) = SMART_CACHE.lock() {
        cache.last.insert(key.to_string(), data.clone());
    }
}

fn mark_woken(key: &str) -> bool {
    SMART_CACHE
        .lock()
        .map(|mut cache| cache.woken.insert(key.to_string()))
        .unwrap_or(false)
}

fn scan_devices() -> Vec<(String, String)> {
    if let Some(raw) = crate::get_env("SMART_DEVICES") {
        if raw.trim().is_empty() {
            return Vec::new();
        }
        return parse_configured_devices(&raw);
    }
    if !command_exists(&smartctl_path()) && crate::get_env("SMARTCTL_PATH").is_none() {
        return Vec::new();
    }
    let Some(out) = run_smartctl(&["--scan-open", "--json"]) else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<Value>(&out) else {
        return Vec::new();
    };
    parse_scan_devices(&value)
}

fn parse_configured_devices(raw: &str) -> Vec<(String, String)> {
    raw.split(',')
        .filter_map(|entry| {
            let entry = entry.trim();
            if entry.is_empty() {
                return None;
            }
            let (name, dtype) = match entry.split_once(':') {
                Some((name, dtype)) => (name.trim(), dtype.trim().to_ascii_lowercase()),
                None => (entry, String::new()),
            };
            if name.is_empty() {
                None
            } else {
                Some((name.to_string(), dtype))
            }
        })
        .collect()
}

fn parse_scan_devices(value: &Value) -> Vec<(String, String)> {
    value
        .get("devices")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    let name = item.get("name").and_then(Value::as_str)?;
                    let dtype = item
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if name.is_empty() {
                        None
                    } else {
                        Some((name.to_string(), dtype))
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

fn read_trimmed(path: &Path) -> String {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn parse_hex_or_dec_byte(raw: &str) -> Option<u8> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u8::from_str_radix(hex, 16).ok()
    } else {
        raw.parse::<u8>().ok()
    }
}

fn emmc_status(pre_eol: u8) -> &'static str {
    match pre_eol {
        1 => "PASSED",
        2 => "WARNING",
        3 => "FAILED",
        _ => "UNKNOWN",
    }
}

fn emmc_pre_eol_string(value: u8) -> String {
    match value {
        1 => "0x01 (normal)".into(),
        2 => "0x02 (warning)".into(),
        3 => "0x03 (urgent)".into(),
        other => format!("0x{other:02x}"),
    }
}

fn emmc_life_time_string(value: u8) -> String {
    match value {
        0 => "0x00 (not reported)".into(),
        1..=10 => format!("0x{value:02x} ({}-{}% used)", (value - 1) * 10, value * 10),
        11 => "0x0b (>100% used)".into(),
        other => format!("0x{other:02x}"),
    }
}

fn read_emmc_health(root: &Path, block: &str) -> Option<SmartData> {
    let device = root.join("class/block").join(block).join("device");
    let pre_eol = read_trimmed(&device.join("pre_eol_info"));
    let pre_eol_val = parse_hex_or_dec_byte(&pre_eol);
    let life_a_path = device.join("device_life_time_est_typ_a");
    let life_b_path = device.join("device_life_time_est_typ_b");
    let (life_a, life_b, has_life) =
        if let Ok(content) = std::fs::read_to_string(device.join("life_time")) {
            let fields: Vec<&str> = content.split_whitespace().collect();
            if fields.len() >= 2 {
                let a = parse_hex_or_dec_byte(fields[0]);
                let b = parse_hex_or_dec_byte(fields[1]);
                if a.is_some() || b.is_some() {
                    (a.unwrap_or(0), b.unwrap_or(0), true)
                } else {
                    (0, 0, false)
                }
            } else {
                (0, 0, false)
            }
        } else {
            let a = parse_hex_or_dec_byte(&read_trimmed(&life_a_path));
            let b = parse_hex_or_dec_byte(&read_trimmed(&life_b_path));
            (a.unwrap_or(0), b.unwrap_or(0), a.is_some() || b.is_some())
        };
    if pre_eol_val.is_none() && !has_life {
        return None;
    }
    let pre_eol = pre_eol_val.unwrap_or(0);
    let model = read_trimmed(&device.join("name"));
    let serial = read_trimmed(&device.join("serial"));
    let revision = read_trimmed(&device.join("prv"));
    let capacity = read_trimmed(&root.join("class/block").join(block).join("size"))
        .parse::<u64>()
        .ok()
        .filter(|sectors| *sectors > 0)
        .map(|sectors| sectors.saturating_mul(512))
        .unwrap_or(0);
    let dev_path = format!("/dev/{block}");
    Some(SmartData {
        model_name: model,
        serial_number: serial,
        firmware_version: revision,
        capacity,
        smart_status: emmc_status(pre_eol).to_string(),
        disk_name: dev_path,
        disk_type: "emmc".into(),
        attributes: vec![
            SmartAttribute {
                name: "PreEOLInfo".into(),
                raw_value: pre_eol as u64,
                raw_string: emmc_pre_eol_string(pre_eol),
                ..Default::default()
            },
            SmartAttribute {
                name: "DeviceLifeTimeEstA".into(),
                raw_value: life_a as u64,
                raw_string: emmc_life_time_string(life_a),
                ..Default::default()
            },
            SmartAttribute {
                name: "DeviceLifeTimeEstB".into(),
                raw_value: life_b as u64,
                raw_string: emmc_life_time_string(life_b),
                ..Default::default()
            },
        ],
        ..Default::default()
    })
}

fn is_emmc_name(name: &str) -> bool {
    name.strip_prefix("mmcblk")
        .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
}

fn collect_emmc(root: &Path) -> Vec<(String, SmartData)> {
    let Ok(entries) = std::fs::read_dir(root.join("class/block")) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| is_emmc_name(n))
        .collect();
    names.sort();
    let mut out = Vec::new();
    for name in names {
        if let Some(data) = read_emmc_health(root, &name) {
            let key = if data.serial_number.is_empty() {
                data.disk_name.clone()
            } else {
                data.serial_number.clone()
            };
            out.push((key, data));
        }
    }
    out
}

fn is_mdraid_name(name: &str) -> bool {
    name.strip_prefix("md")
        .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
}

#[derive(Default)]
struct MdraidHealth {
    level: String,
    array_state: String,
    degraded: u64,
    faulty_disks: u64,
    populated_disks: u64,
    raid_disks: u64,
    sync_action: String,
    sync_completed: String,
    sync_speed: String,
    mismatch_cnt: u64,
    capacity: u64,
}

fn mdraid_status(h: &MdraidHealth) -> &'static str {
    let state = h.array_state.trim().to_ascii_lowercase();
    if matches!(state.as_str(), "inactive" | "faulty" | "broken" | "stopped") {
        return "FAILED";
    }
    let action = h.sync_action.trim().to_ascii_lowercase();
    if matches!(action.as_str(), "resync" | "recover" | "reshape") {
        return "WARNING";
    }
    if h.faulty_disks > 0 {
        return "FAILED";
    }
    if h.degraded > 0 {
        let sparse = h.populated_disks > 0
            && h.raid_disks > h.populated_disks
            && (h.raid_disks - h.populated_disks) > h.populated_disks;
        let mirror_redundant = h.level.eq_ignore_ascii_case("raid1")
            && h.degraded < h.raid_disks
            && h.raid_disks - h.degraded >= 2;
        if sparse || mirror_redundant {
            return "WARNING";
        }
        return "FAILED";
    }
    if h.mismatch_cnt > 0 {
        return "WARNING";
    }
    match state.as_str() {
        "clean" | "active" | "active-idle" | "write-pending" | "read-auto" | "readonly" => "PASSED",
        _ => "UNKNOWN",
    }
}

fn read_mdraid(root: &Path, block: &str) -> Option<SmartData> {
    let md = root.join("block").join(block).join("md");
    let array_state = read_trimmed(&md.join("array_state"));
    if array_state.is_empty() {
        return None;
    }
    let (mut faulty, mut populated) = (0u64, 0u64);
    if let Ok(entries) = std::fs::read_dir(&md) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("dev-") {
                continue;
            }
            populated += 1;
            if read_trimmed(&entry.path().join("state")).contains("faulty") {
                faulty += 1;
            }
        }
    }
    let u = |name: &str| read_trimmed(&md.join(name)).parse::<u64>().ok();
    let capacity = read_trimmed(&root.join("block").join(block).join("size"))
        .parse::<u64>()
        .ok()
        .filter(|s| *s > 0)
        .map(|s| s.saturating_mul(512))
        .unwrap_or(0);
    let health = MdraidHealth {
        level: read_trimmed(&md.join("level")),
        array_state,
        degraded: u("degraded").unwrap_or(0),
        faulty_disks: faulty,
        populated_disks: populated,
        raid_disks: u("raid_disks").unwrap_or(0),
        sync_action: read_trimmed(&md.join("sync_action")),
        sync_completed: read_trimmed(&md.join("sync_completed")),
        sync_speed: read_trimmed(&md.join("sync_speed")),
        mismatch_cnt: u("mismatch_cnt").unwrap_or(0),
        capacity,
    };
    let mut attrs = Vec::new();
    fn push_str_attr(attrs: &mut Vec<SmartAttribute>, name: &str, value: &str) {
        if !value.is_empty() {
            attrs.push(SmartAttribute {
                name: name.into(),
                raw_string: value.to_string(),
                ..Default::default()
            });
        }
    }
    push_str_attr(&mut attrs, "ArrayState", &health.array_state);
    push_str_attr(&mut attrs, "RaidLevel", &health.level);
    if health.raid_disks > 0 {
        attrs.push(SmartAttribute {
            name: "RaidDisks".into(),
            raw_value: health.raid_disks,
            ..Default::default()
        });
    }
    if health.degraded > 0 {
        attrs.push(SmartAttribute {
            name: "Degraded".into(),
            raw_value: health.degraded,
            ..Default::default()
        });
    }
    if health.faulty_disks > 0 {
        attrs.push(SmartAttribute {
            name: "FaultyDisks".into(),
            raw_value: health.faulty_disks,
            ..Default::default()
        });
    }
    push_str_attr(&mut attrs, "SyncAction", &health.sync_action);
    push_str_attr(&mut attrs, "SyncCompleted", &health.sync_completed);
    push_str_attr(&mut attrs, "SyncSpeed", &health.sync_speed);
    if health.mismatch_cnt > 0 {
        attrs.push(SmartAttribute {
            name: "MismatchCount".into(),
            raw_value: health.mismatch_cnt,
            ..Default::default()
        });
    }
    let model = if health.level.is_empty() {
        "Linux MD RAID".to_string()
    } else {
        format!("Linux MD RAID ({})", health.level)
    };
    Some(SmartData {
        model_name: model,
        capacity: health.capacity,
        smart_status: mdraid_status(&health).to_string(),
        disk_name: format!("/dev/{block}"),
        disk_type: "mdraid".into(),
        attributes: attrs,
        ..Default::default()
    })
}

fn collect_mdraid(root: &Path) -> Vec<(String, SmartData)> {
    let Ok(entries) = std::fs::read_dir(root.join("block")) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| is_mdraid_name(n))
        .collect();
    names.sort();
    let mut out = Vec::new();
    for name in names {
        if let Some(data) = read_mdraid(root, &name) {
            out.push((format!("mdraid:{name}"), data));
        }
    }
    out
}

fn parse_json_u64(value: Option<&Value>) -> u64 {
    match value {
        Some(Value::Number(n)) => n
            .as_u64()
            .or_else(|| n.as_i64().map(|v| v.max(0) as u64))
            .unwrap_or(0),
        Some(Value::String(s)) => s.parse().unwrap_or(0),
        _ => 0,
    }
}

fn parse_smartctl(value: &Value, requested_type: &str) -> Option<SmartData> {
    let serial = value
        .get("serial_number")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if serial.is_empty() {
        return None;
    }
    let model_name = value
        .get("model_name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| value.get("scsi_model_name").and_then(Value::as_str))
        .unwrap_or("")
        .to_string();
    for field in [
        value.get("scsi_vendor").and_then(Value::as_str),
        value.get("scsi_product").and_then(Value::as_str),
        value.get("model_name").and_then(Value::as_str),
        value.get("scsi_model_name").and_then(Value::as_str),
    ]
    .into_iter()
    .flatten()
    {
        let upper = field.to_ascii_uppercase();
        if ["IET", "VIRTUAL", "QEMU", "VBOX", "VMWARE", "MSFT"]
            .iter()
            .any(|needle| upper.contains(needle))
        {
            return None;
        }
    }
    let firmware = value
        .get("firmware_version")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| value.get("scsi_revision").and_then(Value::as_str))
        .unwrap_or("")
        .to_string();
    let capacity = parse_json_u64(value.pointer("/user_capacity/bytes"));
    let capacity = if capacity > 0 {
        capacity
    } else {
        parse_json_u64(value.get("nvme_total_capacity"))
    };
    let protocol = value
        .pointer("/device/protocol")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_uppercase();
    let dtype = value
        .pointer("/device/type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let passed = value
        .pointer("/smart_status/passed")
        .and_then(Value::as_bool);
    let smart_status = match passed {
        Some(true) => "PASSED".to_string(),
        Some(false) => "FAILED".to_string(),
        None => "UNKNOWN".to_string(),
    };
    let nvme_log = value.get("nvme_smart_health_information_log");
    let mut temperature = value
        .pointer("/temperature/current")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .clamp(0, 255) as u64;
    if temperature == 0
        && let Some(temp) = nvme_log
            .and_then(|l| l.get("temperature"))
            .and_then(Value::as_i64)
    {
        temperature = temp.clamp(0, 255) as u64;
    }
    let disk_name = value
        .pointer("/device/name")
        .or_else(|| value.pointer("/device/info_name"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let disk_type = if requested_type.is_empty() {
        dtype
    } else {
        requested_type.to_string()
    };
    let mut attributes = Vec::new();
    let protocol_kind =
        if protocol == "NVME" || nvme_log.is_some() || disk_type.eq_ignore_ascii_case("nvme") {
            "nvme"
        } else if protocol == "SCSI" || value.get("scsi_error_counter_log").is_some() {
            "scsi"
        } else {
            "ata"
        };
    match protocol_kind {
        "nvme" => {
            if let Some(log) = nvme_log {
                let push = |attributes: &mut Vec<SmartAttribute>, name: &str, raw: u64| {
                    attributes.push(SmartAttribute {
                        name: name.to_string(),
                        raw_value: raw,
                        ..Default::default()
                    });
                };
                push(
                    &mut attributes,
                    "CriticalWarning",
                    parse_json_u64(log.get("critical_warning")),
                );
                push(&mut attributes, "Temperature", temperature);
                push(
                    &mut attributes,
                    "AvailableSpare",
                    parse_json_u64(log.get("available_spare")),
                );
                push(
                    &mut attributes,
                    "AvailableSpareThreshold",
                    parse_json_u64(log.get("available_spare_threshold")),
                );
                push(
                    &mut attributes,
                    "PercentageUsed",
                    parse_json_u64(log.get("percentage_used")),
                );
                for (field, name) in [
                    ("data_units_read", "DataUnitsRead"),
                    ("data_units_written", "DataUnitsWritten"),
                    ("host_reads", "HostReads"),
                    ("host_writes", "HostWrites"),
                    ("controller_busy_time", "ControllerBusyTime"),
                    ("power_cycles", "PowerCycles"),
                    ("power_on_hours", "PowerOnHours"),
                    ("unsafe_shutdowns", "UnsafeShutdowns"),
                    ("media_errors", "MediaErrors"),
                    ("num_err_log_entries", "NumErrLogEntries"),
                    ("warning_temp_time", "WarningTempTime"),
                    ("critical_comp_time", "CriticalCompTime"),
                ] {
                    push(&mut attributes, name, parse_json_u64(log.get(field)));
                }
            }
        }
        "scsi" => {
            let push = |attributes: &mut Vec<SmartAttribute>, name: &str, raw: u64| {
                attributes.push(SmartAttribute {
                    name: name.to_string(),
                    raw_value: raw,
                    ..Default::default()
                });
            };
            push(
                &mut attributes,
                "PowerOnHours",
                parse_json_u64(value.pointer("/power_on_time/hours")),
            );
            push(
                &mut attributes,
                "PowerOnMinutes",
                parse_json_u64(value.pointer("/power_on_time/minutes")),
            );
            push(
                &mut attributes,
                "GrownDefectList",
                parse_json_u64(value.get("scsi_grown_defect_list")),
            );
            push(
                &mut attributes,
                "StartStopCycles",
                parse_json_u64(
                    value.pointer("/scsi_start_stop_cycle_counter/accumulated_start_stop_cycles"),
                ),
            );
            push(
                &mut attributes,
                "LoadUnloadCycles",
                parse_json_u64(
                    value.pointer("/scsi_start_stop_cycle_counter/accumulated_load_unload_cycles"),
                ),
            );
        }
        _ => {
            if let Some(table) = value
                .pointer("/ata_smart_attributes/table")
                .and_then(Value::as_array)
            {
                for item in table {
                    let raw_obj = item.get("raw");
                    let raw_string = raw_obj
                        .and_then(|r| r.get("string"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let mut raw_value = parse_json_u64(raw_obj.and_then(|r| r.get("value")));
                    if raw_value == 0 && !raw_string.is_empty() {
                        let digits: String = raw_string
                            .split_whitespace()
                            .next()
                            .unwrap_or("")
                            .chars()
                            .take_while(|c| c.is_ascii_digit())
                            .collect();
                        if let Ok(parsed) = digits.parse::<u64>() {
                            raw_value = parsed;
                        }
                    }
                    attributes.push(SmartAttribute {
                        id: parse_json_u64(item.get("id")),
                        name: item
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        value: parse_json_u64(item.get("value")),
                        worst: parse_json_u64(item.get("worst")),
                        threshold: parse_json_u64(item.get("thresh")),
                        raw_value,
                        raw_string,
                        when_failed: item
                            .get("when_failed")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                    });
                }
            }
        }
    }
    if protocol_kind == "ata" && attributes.is_empty() && passed.is_none() && temperature == 0 {
        return None;
    }
    Some(SmartData {
        model_name,
        serial_number: serial,
        firmware_version: firmware,
        capacity,
        smart_status,
        disk_name,
        disk_type,
        temperature,
        attributes,
    })
}

/// Collect SMART data for all detected/configured devices. Returns the
/// device map and whether every discovered device was collected.
pub async fn get_smart_data() -> (Cbor, bool) {
    let result = tokio::task::spawn_blocking(|| {
        if cfg!(target_os = "linux") || cfg!(target_os = "macos") {
            collect_smart()
        } else {
            (Vec::new(), false)
        }
    })
    .await;
    let (entries, complete) = result.unwrap_or_default();
    let is_empty = entries.is_empty();
    (Cbor::Map(entries), complete && !is_empty)
}

fn collect_smart() -> (Vec<(Cbor, Cbor)>, bool) {
    if let Some(raw) = crate::get_env("SMART_DEVICES")
        && raw.trim().is_empty()
    {
        return (Vec::new(), false);
    }
    let mut entries: Vec<(Cbor, Cbor)> = Vec::new();
    let mut keys: HashSet<String> = HashSet::new();
    let mut complete = false;
    #[cfg(target_os = "linux")]
    {
        let root = std::path::Path::new("/sys");
        for (key, data) in collect_emmc(root) {
            keys.insert(key.clone());
            entries.push((Cbor::Text(key), data.to_cbor()));
            complete = true;
        }
        for (key, data) in collect_mdraid(root) {
            keys.insert(key.clone());
            entries.push((Cbor::Text(key), data.to_cbor()));
            complete = true;
        }
    }
    let _ = &mut complete;
    let _ = &keys;
    let has_smartctl = command_exists(&smartctl_path())
        || crate::get_env("SMARTCTL_PATH").is_some()
        || crate::get_env("SMART_DEVICES").is_some();
    if has_smartctl {
        let devices = scan_devices();
        if !devices.is_empty() {
            complete = true;
        }
        for (name, dtype) in devices {
            let target_key = format!("{dtype} {name}");
            let args = smartctl_args(&name, &dtype, true);
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let output = run_smartctl_status(&arg_refs);
            let standby = output
                .as_ref()
                .is_some_and(|(out, code)| is_standby_output(out, *code));
            let data = if standby {
                if let Some(cached) = cached_smart(&target_key) {
                    Some(cached)
                } else if mark_woken(&target_key) {
                    let wake_args = smartctl_args(&name, &dtype, false);
                    let wake_refs: Vec<&str> = wake_args.iter().map(String::as_str).collect();
                    run_smartctl(&wake_refs)
                        .and_then(|out| serde_json::from_str::<Value>(&out).ok())
                        .and_then(|value| parse_smartctl(&value, &dtype))
                } else {
                    None
                }
            } else {
                output
                    .and_then(|(out, _)| serde_json::from_str::<Value>(&out).ok())
                    .and_then(|value| parse_smartctl(&value, &dtype))
            };
            let Some(data) = data else {
                complete = false;
                continue;
            };
            if !standby || cached_smart(&target_key).is_some() {
                store_smart(&target_key, &data);
            }
            let entry_key = if data.serial_number.is_empty() {
                target_key.clone()
            } else {
                data.serial_number.clone()
            };
            if !keys.insert(entry_key.clone()) {
                continue;
            }
            entries.push((Cbor::Text(entry_key), data.to_cbor()));
        }
    }
    let complete = complete && !entries.is_empty();
    (entries, complete)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scan_and_configured_devices() {
        let scan: Value = serde_json::from_str(
            r#"{"devices":[{"name":"/dev/sda","type":"sat"},{"name":"/dev/nvme0","type":"nvme"}]}"#,
        )
        .unwrap();
        let devices = parse_scan_devices(&scan);
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].0, "/dev/sda");
        let configured = parse_configured_devices("/dev/sda:ata, /dev/sdb");
        assert_eq!(configured[0].1, "ata");
        assert_eq!(configured[1].0, "/dev/sdb");
    }

    #[test]
    fn parses_ata_and_nvme_smartctl_json() {
        let ata: Value = serde_json::from_str(
            r#"{"device":{"name":"/dev/sda","type":"sat","protocol":"ATA"},"model_name":"Disk","serial_number":"S1","firmware_version":"1.0","user_capacity":{"bytes":1000},"smart_status":{"passed":true},"temperature":{"current":35},"ata_smart_attributes":{"table":[{"id":5,"name":"Reallocated_Sector_Ct","value":100,"worst":100,"thresh":10,"raw":{"value":2,"string":"2"}}]}}"#,
        )
        .unwrap();
        let data = parse_smartctl(&ata, "sat").unwrap();
        assert_eq!(data.serial_number, "S1");
        assert_eq!(data.smart_status, "PASSED");
        assert_eq!(data.temperature, 35);
        assert_eq!(data.attributes.len(), 1);
        assert_eq!(data.attributes[0].raw_value, 2);
        let cbor = data.to_cbor();
        assert!(cbor.get(1).is_some());
        assert!(cbor.get(9).is_some());

        let nvme: Value = serde_json::from_str(
            r#"{"device":{"name":"/dev/nvme0","type":"nvme","protocol":"NVME"},"model_name":"NVMe","serial_number":"S2","firmware_version":"2.0","smart_status":{"passed":true},"nvme_smart_health_information_log":{"critical_warning":0,"temperature":40,"available_spare":100,"percentage_used":3,"power_on_hours":100}}"#,
        )
        .unwrap();
        let data = parse_smartctl(&nvme, "nvme").unwrap();
        assert_eq!(data.temperature, 40);
        assert!(
            data.attributes
                .iter()
                .any(|a| a.name == "PercentageUsed" && a.raw_value == 3)
        );

        let virtual_disk: Value = serde_json::from_str(
            r#"{"device":{"name":"/dev/vda","type":"sat"},"model_name":"QEMU HARDDISK","serial_number":"S3"}"#,
        )
        .unwrap();
        assert!(parse_smartctl(&virtual_disk, "").is_none());
    }
    #[test]
    fn parses_standby_and_args() {
        assert!(is_standby_output(
            r#"{"smartctl":{"exit_status":2,"messages":[{"string":"Device is in STANDBY mode, exit(2)"}]}}"#,
            2
        ));
        assert!(is_standby_output(
            r#"{"smartctl":{"messages":[{"string":"Device is in SLEEP mode, exit(2)"}]}}"#,
            2
        ));
        assert!(is_standby_output(
            r#"{"smartctl":{"messages":[{"string":"Device is in LOW-POWER IDLE mode, exit(2)"}]}}"#,
            2
        ));
        assert!(!is_standby_output("permission denied", 2));
        assert!(!is_standby_output("standby mode", 0));
        assert_eq!(
            smartctl_args("/dev/sda", "sat", true),
            vec![
                "-d", "sat", "-a", "--json=c", "-l", "devstat", "-n", "standby", "/dev/sda"
            ]
        );
        assert_eq!(
            smartctl_args("/dev/nvme0", "nvme", false),
            vec!["-d", "nvme", "-a", "--json=c", "/dev/nvme0"]
        );
    }

    fn temp_sysroot(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "beszel-smart-sys-{}-{}-{}",
            label,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn collects_emmc_and_mdraid_sysfs() {
        let root = temp_sysroot("emmc");
        let dev = root.join("class/block/mmcblk0/device");
        std::fs::create_dir_all(&dev).unwrap();
        std::fs::write(dev.join("pre_eol_info"), "0x02\n").unwrap();
        std::fs::write(dev.join("life_time"), "0x04 0x05\n").unwrap();
        std::fs::write(dev.join("name"), "H26M52103FMR\n").unwrap();
        std::fs::write(dev.join("serial"), "01234567\n").unwrap();
        std::fs::write(dev.join("prv"), "0x08\n").unwrap();
        std::fs::write(root.join("class/block/mmcblk0/size"), "1024\n").unwrap();
        let emmc = collect_emmc(&root);
        assert_eq!(emmc.len(), 1);
        let (key, data) = &emmc[0];
        assert_eq!(key, "01234567");
        assert_eq!(data.disk_type, "emmc");
        assert_eq!(data.disk_name, "/dev/mmcblk0");
        assert_eq!(data.smart_status, "WARNING");
        assert_eq!(data.capacity, 1024 * 512);
        assert!(data.attributes.len() >= 3);

        let md = root.join("block/md0/md");
        std::fs::create_dir_all(&md).unwrap();
        std::fs::write(md.join("array_state"), "active\n").unwrap();
        std::fs::write(md.join("level"), "raid1\n").unwrap();
        std::fs::write(md.join("raid_disks"), "2\n").unwrap();
        std::fs::write(md.join("degraded"), "0\n").unwrap();
        std::fs::write(md.join("sync_action"), "resync\n").unwrap();
        std::fs::write(md.join("sync_completed"), "10%\n").unwrap();
        std::fs::write(md.join("sync_speed"), "100M\n").unwrap();
        std::fs::write(md.join("mismatch_cnt"), "0\n").unwrap();
        for dev_name in ["dev-sda", "dev-sdb"] {
            let p = md.join(dev_name);
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join("state"), "in_sync\n").unwrap();
        }
        std::fs::write(root.join("block/md0/size"), "2048\n").unwrap();
        let mdraid = collect_mdraid(&root);
        assert_eq!(mdraid.len(), 1);
        let (key, data) = &mdraid[0];
        assert_eq!(key, "mdraid:md0");
        assert_eq!(data.disk_type, "mdraid");
        assert_eq!(data.disk_name, "/dev/md0");
        assert_eq!(data.smart_status, "WARNING");
        assert_eq!(data.capacity, 2048 * 512);
        assert!(data.attributes.len() >= 5);
        let _ = std::fs::remove_dir_all(&root);
    }
}
