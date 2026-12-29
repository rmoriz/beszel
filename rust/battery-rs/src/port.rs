//! The Rust port of `agent/battery/`.
//!
//! Ported from `agent/battery/battery.go` and `agent/battery/battery_darwin.go`.
//! The Linux, Windows and unsupported-platform files are not compiled or gated on
//! macOS; see the platform notes on `get_battery_stats`.

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::collections::HashMap;
use std::io::ErrorKind;
use std::process::ExitStatus;

use serde::Deserialize;
use serde_json::{Map, Value};

/// Battery states from `battery.go`.
const STATE_UNKNOWN: u8 = 0;
const STATE_EMPTY: u8 = 1;
const STATE_FULL: u8 = 2;
const STATE_CHARGING: u8 = 3;
const STATE_DISCHARGING: u8 = 4;
const STATE_IDLE: u8 = 5;

/// `errNoBatteries` (`battery.go:32`).
const ERR_NO_BATTERIES: &str = "no readable batteries";

/// Internal `Battery` (`battery.go:23`). The name is kept as bytes so invalid
/// UTF-8 from firmware/sysfs can be stripped exactly like Go strings.
#[derive(Clone, Debug, Default)]
struct Battery {
    name: Vec<u8>,
    percent: u8,
    state: u8,
    full_charge_capacity: u64,
    has_full_charge_capacity: bool,
    system: bool,
}

impl Battery {
    fn from_json(value: &Value) -> Battery {
        let Some(object) = value.as_object() else {
            // Go's encoding/json leaves the zero value for JSON null.
            return Battery::default();
        };
        Battery {
            name: object
                .get("Name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .as_bytes()
                .to_vec(),
            percent: object.get("Percent").and_then(Value::as_u64).unwrap_or(0) as u8,
            state: object.get("State").and_then(Value::as_u64).unwrap_or(0) as u8,
            full_charge_capacity: object
                .get("FullChargeCapacity")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            has_full_charge_capacity: object
                .get("HasFullChargeCapacity")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            system: object
                .get("System")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }
    }

    fn to_json(&self) -> Value {
        let mut object = Map::new();
        object.insert(
            "Name".into(),
            Value::String(String::from_utf8_lossy(&self.name).into_owned()),
        );
        object.insert("Percent".into(), Value::from(self.percent));
        object.insert("State".into(), Value::from(self.state));
        object.insert(
            "FullChargeCapacity".into(),
            Value::from(self.full_charge_capacity),
        );
        object.insert(
            "HasFullChargeCapacity".into(),
            Value::Bool(self.has_full_charge_capacity),
        );
        object.insert("System".into(), Value::Bool(self.system));
        Value::Object(object)
    }
}

/// Port of `Primary` (`agent/battery/battery.go:56`).
///
/// Go's nil slice crosses JSON as null, so the parameter accepts either shape.
pub fn primary(batteries: Option<Vec<Value>>) -> Result<Value, String> {
    let batteries = batteries.unwrap_or_default();
    if batteries.is_empty() {
        return Ok(Value::Array(vec![
            Battery::default().to_json(),
            Value::Bool(false),
        ]));
    }
    let mut ordered: Vec<Battery> = batteries.iter().map(Battery::from_json).collect();
    // Go uses sort.SliceStable; Rust's sort_by is also stable.
    ordered.sort_by(primary_order);
    let first = ordered
        .first()
        .map(Battery::to_json)
        .unwrap_or_else(|| Battery::default().to_json());
    Ok(Value::Array(vec![first, Value::Bool(true)]))
}

/// Comparator from `Primary` (`battery.go:61-73`): reported capacity first, then
/// larger capacity, then system-scoped, then name.
fn primary_order(a: &Battery, b: &Battery) -> Ordering {
    if a.has_full_charge_capacity != b.has_full_charge_capacity {
        return b.has_full_charge_capacity.cmp(&a.has_full_charge_capacity);
    }
    if a.has_full_charge_capacity && a.full_charge_capacity != b.full_charge_capacity {
        return b.full_charge_capacity.cmp(&a.full_charge_capacity);
    }
    if a.system != b.system {
        return b.system.cmp(&a.system);
    }
    a.name.cmp(&b.name)
}

/// `strings.ToValidUTF8(s, "")`: drop invalid UTF-8 bytes, keeping every valid
/// sequence that follows them byte for byte.
fn to_valid_utf8(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match std::str::from_utf8(&bytes[at..]) {
            Ok(valid) => {
                out.push_str(valid);
                break;
            }
            Err(err) => {
                let good = err.valid_up_to();
                out.push_str(&String::from_utf8_lossy(&bytes[at..at + good]));
                at += good;
                if at < bytes.len() {
                    // Go's utf8.DecodeRune advances one byte for an invalid sequence.
                    at += 1;
                }
            }
        }
    }
    out
}

/// Port of `normalizeBatteries` (`agent/battery/battery.go:35`).
fn normalize_batteries(batteries: &mut [Battery]) {
    let mut name_counts: HashMap<Vec<u8>, usize> = HashMap::new();
    for (index, battery) in batteries.iter_mut().enumerate() {
        let stripped = to_valid_utf8(&battery.name);
        let mut name = stripped.trim().to_string();
        if name.is_empty() {
            name = format!("Battery {}", index + 1);
        }
        let base = name.as_bytes().to_vec();
        let count = name_counts.entry(base).or_insert(0);
        *count += 1;
        if *count > 1 {
            name = format!("{name} ({count})");
        }
        battery.name = name.into_bytes();
    }
}

/// Go `unicode.IsPrint`: letters, marks, numbers, punctuation, symbols and ASCII
/// space. XML controls, separators, noncharacters, format characters and private
/// use are replaced with a space by `sanitizeXML`.
fn is_go_print(ch: char) -> bool {
    if ch == ' ' {
        return true;
    }
    if ch.is_ascii() {
        return ch.is_ascii_graphic();
    }
    if ch == '\u{FFFD}' {
        return true;
    }
    if ch.is_control() || ch.is_whitespace() {
        return false;
    }
    let code = ch as u32;
    // Noncharacters U+FDD0..FDEF and the last two code points of every plane.
    if matches!(ch, '\u{FDD0}'..='\u{FDEF}') || (code & 0xFFFE) == 0xFFFE {
        return false;
    }
    // Format characters and private-use code points are not printable in Go.
    if is_format_control(code) || is_private_use(code) {
        return false;
    }
    true
}

fn is_format_control(code: u32) -> bool {
    matches!(
        code,
        0x00AD
            | 0x061C
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

fn is_private_use(code: u32) -> bool {
    matches!(code, 0xE000..=0xF8FF | 0xF0000..=0xFFFFD | 0x100000..=0x10FFFD)
}

/// Port of `sanitizeXML` (`agent/battery/battery.go:79`).
///
/// `bytes.Map` in Go decodes UTF-8 with invalid bytes as U+FFFD (which is
/// printable) and maps every non-printable rune to a space.
fn sanitize_xml(bytes: &[u8]) -> Vec<u8> {
    let mut out = String::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match std::str::from_utf8(&bytes[at..]) {
            Ok(valid) => {
                for ch in valid.chars() {
                    out.push(if is_go_print(ch) { ch } else { ' ' });
                }
                break;
            }
            Err(err) => {
                let good = err.valid_up_to();
                if let Ok(valid) = std::str::from_utf8(&bytes[at..at + good]) {
                    for ch in valid.chars() {
                        out.push(if is_go_print(ch) { ch } else { ' ' });
                    }
                }
                at += good;
                if at < bytes.len() {
                    // Invalid byte -> RuneError U+FFFD, printable in Go.
                    out.push('\u{FFFD}');
                    at += 1;
                }
            }
        }
    }
    out.into_bytes()
}

/// Decoded fields of one `AppleSmartBattery` plist dictionary
/// (`battery_darwin.go:11`).
#[derive(Clone, Debug, Default, Deserialize)]
struct MacBattery {
    #[serde(rename = "CurrentCapacity", default)]
    current_capacity: i64,
    #[serde(rename = "MaxCapacity", default)]
    max_capacity: i64,
    #[serde(rename = "FullyCharged", default)]
    fully_charged: bool,
    #[serde(rename = "IsCharging", default)]
    is_charging: bool,
    #[serde(rename = "ExternalConnected", default)]
    external_connected: bool,
}

/// Port of `readMacBatteries` (`agent/battery/battery_darwin.go:19`).
fn read_mac_batteries() -> Result<Vec<MacBattery>, String> {
    let output = duct::cmd("ioreg", ["-n", "AppleSmartBattery", "-r", "-a"]) // SPAWNS: the original runs ioreg via os/exec
        .stdin_null()
        .stdout_capture()
        .stderr_capture()
        .unchecked()
        .run()
        .map_err(go_exec_error)?;
    if !output.status.success() {
        return Err(go_status_error(&output.status));
    }
    if output.stdout.is_empty() {
        return Ok(Vec::new());
    }
    let sanitized = sanitize_xml(&output.stdout);
    plist::from_bytes::<Vec<MacBattery>>(&sanitized).map_err(|err| err.to_string())
}

/// Go `os/exec` start error text.
fn go_exec_error(err: std::io::Error) -> String {
    let resolved = resolved_program_path("ioreg");
    if err.kind() == ErrorKind::NotFound && resolved.is_none() {
        return "exec: \"ioreg\": executable file not found in $PATH".into();
    }
    let program = resolved
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| "ioreg".to_string());
    let reason = match err.raw_os_error() {
        Some(code) => go_errno_text(code),
        None => err.to_string(),
    };
    format!("fork/exec {program}: {reason}")
}

/// Go `exec.LookPath`'s executable search along `PATH`.
#[cfg(unix)]
fn resolved_program_path(name: &str) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    if name.contains('/') {
        return Some(PathBuf::from(name));
    }
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let dir = if dir.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            dir
        };
        let candidate = dir.join(name);
        if let Ok(meta) = std::fs::metadata(&candidate)
            && !meta.is_dir()
            && meta.permissions().mode() & 0o111 != 0
        {
            return Some(candidate);
        }
    }
    None
}

#[cfg(not(unix))]
fn resolved_program_path(_name: &str) -> Option<std::path::PathBuf> {
    None
}

fn go_errno_text(code: i32) -> String {
    let text = match code {
        1 => "operation not permitted",
        2 => "no such file or directory",
        7 => "argument list too long",
        8 => "exec format error",
        12 => "cannot allocate memory",
        13 => "permission denied",
        20 => "not a directory",
        _ => return format!("errno {code}"),
    };
    text.to_string()
}

/// Go `ExitError.Error()` text. Signal names follow Go's `syscall.Signal`.
fn go_status_error(status: &ExitStatus) -> String {
    if let Some(code) = status.code() {
        return format!("exit status {code}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            let name = match signal {
                1 => "hangup",
                2 => "interrupt",
                3 => "quit",
                4 => "illegal instruction",
                6 => "aborted",
                8 => "floating point exception",
                9 => "killed",
                11 => "segmentation fault",
                13 => "broken pipe",
                14 => "alarm clock",
                15 => "terminated",
                _ => return format!("signal: {signal}"),
            };
            return format!("signal: {name}");
        }
    }
    "exit status 1".into()
}

/// Port of `GetBatteryStats` (`agent/battery/battery_darwin.go:40`).
///
/// Only the macOS implementation is ported and gated here; the Linux sysfs,
/// Windows SetupAPI and unsupported-platform stubs take other `cfg` branches in
/// the original and need their own platform validation.
pub fn get_battery_stats() -> Result<Vec<Value>, String> {
    let batteries = read_mac_batteries()?;
    let batteries = convert_mac_batteries(batteries)?;
    Ok(batteries.iter().map(Battery::to_json).collect())
}

/// Battery conversion from `GetBatteryStats` after the plist decode.
fn convert_mac_batteries(mac_batteries: Vec<MacBattery>) -> Result<Vec<Battery>, String> {
    if mac_batteries.is_empty() {
        return Err(ERR_NO_BATTERIES.into());
    }
    let mut result = Vec::with_capacity(mac_batteries.len());
    for battery in mac_batteries {
        if battery.max_capacity <= 0 {
            // Skip ghost batteries with 0 capacity
            // (https://github.com/distatus/battery/issues/34).
            continue;
        }
        let percent = ((battery.current_capacity as f64) / (battery.max_capacity as f64) * 100.0)
            .clamp(0.0, 100.0);
        let mut state = STATE_UNKNOWN;
        if !battery.external_connected {
            state = STATE_DISCHARGING;
        } else if battery.is_charging {
            state = STATE_CHARGING;
        } else if battery.current_capacity == 0 {
            state = STATE_EMPTY;
        } else if !battery.fully_charged {
            state = STATE_IDLE;
        } else if battery.fully_charged {
            state = STATE_FULL;
        }
        result.push(Battery {
            name: b"Primary".to_vec(),
            percent: percent as u8,
            state,
            full_charge_capacity: battery.max_capacity as u64,
            has_full_charge_capacity: true,
            system: true,
        });
    }
    if result.is_empty() {
        return Err(ERR_NO_BATTERIES.into());
    }
    normalize_batteries(&mut result);
    Ok(result)
}

/// Port of `HasReadableBattery` (`agent/battery/battery_darwin.go:34`).
pub fn has_readable_battery() -> Result<bool, String> {
    Ok(matches!(get_battery_stats(), Ok(batteries) if !batteries.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn battery(name: &str, capacity: u64, has_capacity: bool, system: bool) -> Battery {
        Battery {
            name: name.as_bytes().to_vec(),
            full_charge_capacity: capacity,
            has_full_charge_capacity: has_capacity,
            system,
            ..Battery::default()
        }
    }

    fn primary_name(batteries: Vec<Battery>) -> String {
        let values = batteries
            .into_iter()
            .map(|battery| battery.to_json())
            .collect();
        let value = primary(Some(values)).expect("primary");
        let array = value.as_array().expect("array");
        array[0]["Name"].as_str().unwrap_or("").to_string()
    }

    #[test]
    fn primary_selection_mirrors_battery_test() {
        assert_eq!(
            primary_name(vec![
                battery("Small", 20, true, true),
                battery("Large", 80, true, false),
            ]),
            "Large"
        );
        assert_eq!(
            primary_name(vec![
                battery("Unknown", 0, false, true),
                battery("Known", 1, true, false),
            ]),
            "Known"
        );
        assert_eq!(
            primary_name(vec![
                battery("Peripheral", 50, true, false),
                battery("System", 50, true, true),
            ]),
            "System"
        );
        assert_eq!(
            primary_name(vec![
                battery("Zed", 0, false, false),
                battery("Alpha", 0, false, false)
            ]),
            "Alpha"
        );
    }

    #[test]
    fn primary_empty_and_nil_match_go() {
        let empty = primary(None).expect("primary");
        let expected = json!([
            {
                "Name": "",
                "Percent": 0,
                "State": 0,
                "FullChargeCapacity": 0,
                "HasFullChargeCapacity": false,
                "System": false
            },
            false
        ]);
        assert_eq!(empty, expected);
        assert_eq!(primary(Some(Vec::new())).expect("primary"), expected);
    }

    #[test]
    fn primary_is_stable_for_equal_batteries() {
        let one = Battery {
            name: b"same".to_vec(),
            percent: 10,
            ..Battery::default()
        };
        let two = Battery {
            name: b"same".to_vec(),
            percent: 20,
            ..Battery::default()
        };
        let values = vec![one.to_json(), two.to_json()];
        let value = primary(Some(values)).expect("primary");
        assert_eq!(
            value.as_array().map(|a| a[0]["Percent"].clone()),
            Some(json!(10))
        );
    }

    #[test]
    fn primary_reported_ranks_over_missing_and_zero_values() {
        let values = vec![
            json!({"Name": "A", "Percent": 0, "State": 0, "FullChargeCapacity": 0, "HasFullChargeCapacity": false, "System": true}),
            json!({"Name": "B", "Percent": 0, "State": 0, "FullChargeCapacity": 0, "HasFullChargeCapacity": true, "System": false}),
        ];
        let value = primary(Some(values)).expect("primary");
        assert_eq!(
            value.as_array().map(|a| a[0]["Name"].clone()),
            Some(json!("B"))
        );
    }

    #[test]
    fn normalize_fallback_names_and_duplicates() {
        let mut batteries = vec![
            Battery::default(),
            Battery::default(),
            battery("Mouse", 0, false, false),
            battery("Mouse", 0, false, false),
        ];
        normalize_batteries(&mut batteries);
        let names: Vec<String> = batteries
            .iter()
            .map(|battery| String::from_utf8_lossy(&battery.name).into_owned())
            .collect();
        assert_eq!(names, ["Battery 1", "Battery 2", "Mouse", "Mouse (2)"]);
    }

    #[test]
    fn normalize_strips_invalid_utf8_and_trims() {
        let mut batteries = vec![
            Battery {
                name: b"LNV-5B11K63024@\xd0".to_vec(),
                ..Battery::default()
            },
            Battery {
                name: b"\xff\xfe".to_vec(),
                ..Battery::default()
            },
            Battery {
                name: b"  Mouse  ".to_vec(),
                ..Battery::default()
            },
            battery("Mouse", 0, false, false),
        ];
        normalize_batteries(&mut batteries);
        assert_eq!(batteries[0].name, b"LNV-5B11K63024@");
        assert_eq!(batteries[1].name, b"Battery 2");
        assert_eq!(batteries[2].name, b"Mouse");
        assert_eq!(batteries[3].name, b"Mouse (2)");
        for battery in &batteries {
            assert!(std::str::from_utf8(&battery.name).is_ok());
        }
    }

    fn mac_state(battery: MacBattery) -> u8 {
        convert_mac_batteries(vec![battery]).expect("battery")[0].state
    }

    #[test]
    fn mac_battery_states_and_capacity() {
        let result = convert_mac_batteries(vec![MacBattery {
            current_capacity: 105,
            max_capacity: 100,
            is_charging: true,
            external_connected: true,
            ..MacBattery::default()
        }])
        .expect("battery");
        assert_eq!(result[0].percent, 100);
        assert_eq!(result[0].state, STATE_CHARGING);
        assert_eq!(result[0].full_charge_capacity, 100);
        assert_eq!(result[0].name, b"Primary");
        assert!(result[0].has_full_charge_capacity);
        assert!(result[0].system);

        assert_eq!(
            mac_state(MacBattery {
                current_capacity: 50,
                max_capacity: 100,
                external_connected: false,
                is_charging: true,
                ..MacBattery::default()
            }),
            STATE_DISCHARGING
        );
        assert_eq!(
            mac_state(MacBattery {
                current_capacity: 50,
                max_capacity: 100,
                external_connected: true,
                is_charging: true,
                ..MacBattery::default()
            }),
            STATE_CHARGING
        );
        assert_eq!(
            mac_state(MacBattery {
                current_capacity: 0,
                max_capacity: 100,
                external_connected: true,
                ..MacBattery::default()
            }),
            STATE_EMPTY
        );
        assert_eq!(
            mac_state(MacBattery {
                current_capacity: 50,
                max_capacity: 100,
                external_connected: true,
                fully_charged: false,
                ..MacBattery::default()
            }),
            STATE_IDLE
        );
        assert_eq!(
            mac_state(MacBattery {
                current_capacity: 100,
                max_capacity: 100,
                external_connected: true,
                fully_charged: true,
                ..MacBattery::default()
            }),
            STATE_FULL
        );
    }

    #[test]
    fn mac_battery_clamps_negative_and_skips_ghosts() {
        let negative = MacBattery {
            current_capacity: -5,
            max_capacity: 100,
            external_connected: false,
            ..MacBattery::default()
        };
        let result = convert_mac_batteries(vec![negative]).expect("battery");
        assert_eq!(result[0].percent, 0);

        let ghost = MacBattery {
            current_capacity: 50,
            max_capacity: 0,
            external_connected: true,
            ..MacBattery::default()
        };
        assert_eq!(
            convert_mac_batteries(vec![ghost]).expect_err("no readable batteries"),
            "no readable batteries"
        );
        assert_eq!(
            convert_mac_batteries(Vec::new()).expect_err("no readable batteries"),
            "no readable batteries"
        );
    }

    #[test]
    fn mac_battery_multiple_names_are_normalized() {
        let one = MacBattery {
            current_capacity: 50,
            max_capacity: 100,
            external_connected: true,
            fully_charged: true,
            ..MacBattery::default()
        };
        let result = convert_mac_batteries(vec![one.clone(), one]).expect("batteries");
        let values: Vec<Value> = result.iter().map(Battery::to_json).collect();
        assert_eq!(values[0]["Name"], "Primary");
        assert_eq!(values[1]["Name"], "Primary (2)");
    }

    #[derive(Deserialize)]
    struct CapacityDoc {
        #[serde(rename = "CurrentCapacity")]
        current_capacity: i64,
    }

    #[test]
    fn sanitize_xml_matches_issue_3016() {
        let mut doc = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<array>
	<dict>
		<key>SerialString</key>
		<string>PD"#
            .to_vec();
        doc.extend_from_slice(&[0x0e, 0x1b, 0xf8]);
        doc.extend_from_slice("\u{FFFF}".as_bytes());
        doc.extend_from_slice(
            b"</string>\n\t\t<key>CurrentCapacity</key>\n\t\t<integer>83</integer>\n\t</dict>\n</array>\n</plist>\n",
        );
        let decoded: Vec<CapacityDoc> =
            plist::from_bytes(&sanitize_xml(&doc)).expect("sanitized plist parses");
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].current_capacity, 83);
    }

    #[test]
    fn status_and_errno_errors_match_go_text() {
        assert_eq!(go_errno_text(2), "no such file or directory");
        assert_eq!(go_errno_text(13), "permission denied");
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(
                go_status_error(&ExitStatus::from_raw(3 << 8)),
                "exit status 3"
            );
            assert_eq!(go_status_error(&ExitStatus::from_raw(9)), "signal: killed");
        }
    }

    #[test]
    fn sanitize_xml_keeps_printable_text_and_blanks_controls() {
        assert_eq!(sanitize_xml(b"a\tb\nc\x7f"), b"a b c ");
        let text = "aé😀〜".as_bytes();
        assert_eq!(sanitize_xml(text), text);
        assert!(!is_go_print('\u{00A0}'));
        assert!(!is_go_print('\u{FFFF}'));
        assert!(is_go_print(' '));
    }
}
