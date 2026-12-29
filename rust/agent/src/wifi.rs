//! Wi-Fi station/AP readings (`agent/wifi`).
//!
//! The agent reports connected station interfaces in `Info` key 26 and the
//! RSSI dBm values in `Stats` key 40. Failures return an empty map.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::time::Duration;

use crate::cbor::Cbor;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct WifiReading {
    pub ssid: String,
    pub signal: Option<f64>,
    pub ap: bool,
    pub profile: String,
}

impl WifiReading {
    pub fn to_cbor(&self) -> Cbor {
        let mut entries = Vec::new();
        if !self.ssid.is_empty() {
            entries.push((0, Cbor::Text(self.ssid.clone())));
        }
        if let Some(signal) = self.signal {
            entries.push((1, Cbor::Float(signal)));
        }
        if self.ap {
            entries.push((2, Cbor::Bool(true)));
        }
        if !self.profile.is_empty() {
            entries.push((3, Cbor::Text(self.profile.clone())));
        }
        Cbor::map(entries)
    }
}

pub fn signals(snapshot: &BTreeMap<String, WifiReading>) -> BTreeMap<String, i64> {
    let mut result = BTreeMap::new();
    for (id, reading) in snapshot {
        if let Some(signal) = reading.signal {
            result.insert(id.clone(), (signal.round() as i64).clamp(-128, 127));
        }
    }
    result
}

fn skip_from_env() -> bool {
    crate::get_env("SKIP_WIFI").as_deref() == Some("true")
}

fn command_output(name: &str, args: &[&str]) -> Option<String> {
    let args_owned: Vec<String> = args.iter().map(ToString::to_string).collect();
    // SPAWNS: platform Wi-Fi query utilities (osascript/iw/netsh)
    let handle = duct::cmd(name, args_owned)
        .stdout_capture()
        .stderr_null()
        .unchecked()
        .start()
        .ok()?;
    match handle.wait_timeout(Duration::from_secs(2)) {
        Ok(Some(output)) => Some(String::from_utf8_lossy(&output.stdout).into_owned()),
        _ => {
            let _ = handle.kill();
            let output = handle.wait().ok()?;
            Some(String::from_utf8_lossy(&output.stdout).into_owned())
        }
    }
}

pub fn collect_default() -> BTreeMap<String, WifiReading> {
    if skip_from_env() {
        return BTreeMap::new();
    }
    #[cfg(target_os = "macos")]
    {
        return collect_macos();
    }
    #[cfg(target_os = "windows")]
    {
        return collect_windows();
    }
    #[cfg(target_os = "linux")]
    {
        return collect_linux();
    }
    #[allow(unreachable_code)]
    BTreeMap::new()
}

/// Parse the JSON emitted by the macOS CoreWLAN JXA script:
/// `{"en0":{"s":"SSID","r":-55,"p":"Profile"?}}`.
pub fn parse_macos_wifi_json(output: &str) -> BTreeMap<String, WifiReading> {
    let mut result = BTreeMap::new();
    let Ok(value) = serde_json::from_str::<serde_json::Value>(output.trim()) else {
        return result;
    };
    let Some(map) = value.as_object() else {
        return result;
    };
    for (iface, item) in map {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let ssid = obj
            .get("s")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let profile = obj
            .get("p")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let signal = obj
            .get("r")
            .and_then(|v| v.as_f64())
            .filter(|s| *s >= -150.0 && *s < 0.0);
        let ap = obj.get("a").and_then(|v| v.as_bool()).unwrap_or(false);
        result.insert(
            iface.clone(),
            WifiReading {
                ssid,
                signal,
                ap,
                profile,
            },
        );
    }
    result
}

#[cfg(target_os = "macos")]
fn collect_macos() -> BTreeMap<String, WifiReading> {
    const SCRIPT: &str = r#"ObjC.import('CoreWLAN');
var result = {};
var interfaces = $.CWWiFiClient.sharedWiFiClient.interfaces;
if (interfaces) {
 for (var i = 0; i < interfaces.count; i++) {
  var iface = interfaces.objectAtIndex(i);
  if (!iface.powerOn || Number(iface.interfaceMode) !== 1) continue;
  var name = ObjC.unwrap(iface.interfaceName);
  if (!name) continue;
  var reading = {};
  var ssid = ObjC.unwrap(iface.ssid);
  if (ssid) reading.s = ssid;
  var signal = Number(iface.rssiValue);
  if (signal >= -150 && signal < 0) reading.r = signal;
  result[name] = reading;
 }
}
JSON.stringify(result);"#;
    command_output("/usr/bin/osascript", &["-l", "JavaScript", "-e", SCRIPT])
        .map(|out| parse_macos_wifi_json(&out))
        .unwrap_or_default()
}

/// Parse `iw dev` output into interface -> (ssid, type, channel info).
pub fn parse_iw_dev(output: &str) -> BTreeMap<String, (String, String)> {
    let mut result = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in output.lines() {
        let line = line.trim();
        if let Some(name) = line.strip_prefix("Interface ") {
            current = Some(name.trim().to_string());
            if let Some(iface) = &current {
                result
                    .entry(iface.clone())
                    .or_insert_with(|| (String::new(), String::new()));
            }
        } else if let Some(ssid) = line.strip_prefix("ssid ") {
            if let Some(iface) = &current
                && let Some(entry) = result.get_mut(iface)
            {
                entry.0 = ssid.trim().to_string();
            }
        } else if let Some(kind) = line.strip_prefix("type ")
            && let Some(iface) = &current
            && let Some(entry) = result.get_mut(iface)
        {
            entry.1 = kind.trim().to_string();
        }
    }
    result
}

/// Parse one `iw dev <iface> link` output.
pub fn parse_iw_link(output: &str) -> Option<(String, Option<f64>, bool)> {
    let text = output.trim();
    if !text.starts_with("Connected to") && !text.contains("SSID:") {
        return None;
    }
    let mut ssid = String::new();
    let mut signal = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("SSID:") {
            ssid = rest.trim().to_string();
        } else if let Some(rest) = line.strip_prefix("signal:") {
            let value = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<f64>().ok());
            if value.is_some_and(|v| (-150.0..0.0).contains(&v)) {
                signal = value;
            }
        }
    }
    if ssid.is_empty() && signal.is_none() {
        return None;
    }
    let is_ap = text.contains("type AP") || text.contains("mode: Master");
    Some((ssid, signal, is_ap))
}

#[cfg(target_os = "linux")]
fn collect_linux() -> BTreeMap<String, WifiReading> {
    let Some(dev_output) = command_output("iw", &["dev"]) else {
        return BTreeMap::new();
    };
    let mut result = BTreeMap::new();
    for (iface, (ssid, kind)) in parse_iw_dev(&dev_output) {
        let link = command_output("iw", &["dev", &iface, "link"]).unwrap_or_default();
        let is_ap = kind == "AP";
        if let Some((link_ssid, signal, link_ap)) = parse_iw_link(&link) {
            result.insert(
                iface,
                WifiReading {
                    ssid: if !link_ssid.is_empty() {
                        link_ssid
                    } else {
                        ssid
                    },
                    signal,
                    ap: is_ap || link_ap,
                    profile: String::new(),
                },
            );
        } else if is_ap && !ssid.is_empty() {
            result.insert(
                iface,
                WifiReading {
                    ssid,
                    signal: None,
                    ap: true,
                    profile: String::new(),
                },
            );
        }
    }
    result
}

/// Parse `netsh wlan show interfaces` output (English).
pub fn parse_netsh_wifi(output: &str) -> BTreeMap<String, WifiReading> {
    let mut result = BTreeMap::new();
    let mut name = String::new();
    let mut reading = WifiReading::default();
    let mut connected = false;
    let mut flush = |name: &str, reading: &mut WifiReading, connected: &mut bool| {
        if !name.is_empty() && (*connected || !reading.ssid.is_empty() || reading.signal.is_some())
        {
            result.insert(name.to_string(), std::mem::take(reading));
        }
        *connected = false;
    };
    for raw in output.lines() {
        let line = raw.trim();
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "Name" => {
                flush(&name, &mut reading, &mut connected);
                name = value.to_string();
            }
            "State" => {
                connected = value.eq_ignore_ascii_case("connected");
            }
            "SSID" => {
                reading.ssid = value.to_string();
            }
            "Profile" => {
                if reading.profile.is_empty() && value != reading.ssid {
                    reading.profile = value.to_string();
                }
            }
            "Signal" => {
                if let Some(percent) = value
                    .strip_suffix('%')
                    .and_then(|v| v.trim().parse::<f64>().ok())
                {
                    reading.signal = Some(percent / 2.0 - 100.0);
                }
            }
            _ => {}
        }
    }
    flush(&name, &mut reading, &mut connected);
    result
}

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
mod windows_native {
    use super::{BTreeMap, WifiReading};
    use std::ffi::c_void;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    impl Guid {
        #[allow(dead_code)]
        fn to_string(&self) -> String {
            format!(
                "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                self.data1,
                self.data2,
                self.data3,
                self.data4[0],
                self.data4[1],
                self.data4[2],
                self.data4[3],
                self.data4[4],
                self.data4[5],
                self.data4[6],
                self.data4[7],
            )
        }
    }

    #[repr(C)]
    struct WlanInterfaceInfo {
        guid: Guid,
        description: [u16; 256],
        state: u32,
    }

    #[repr(C)]
    struct WlanConnection {
        state: u32,
        is_state: u32,
        mode: u32,
        profile: [u16; 256],
        ssid_len: u32,
        ssid: [u8; 32],
    }

    type OpenFn = unsafe extern "system" fn(u32, *mut c_void, *mut u32, *mut *mut c_void) -> u32;
    type CloseFn = unsafe extern "system" fn(*mut c_void, *mut c_void) -> u32;
    type EnumFn = unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> u32;
    type QueryFn = unsafe extern "system" fn(
        *mut c_void,
        *const Guid,
        u32,
        *mut c_void,
        *mut u32,
        *mut *mut c_void,
        *mut u32,
    ) -> u32;
    type FreeFn = unsafe extern "system" fn(*mut c_void);
    type GuidToLuidFn = unsafe extern "system" fn(*const Guid, *mut u64) -> u32;
    type LuidToAliasFn = unsafe extern "system" fn(*mut u64, *mut u16, usize) -> u32;

    unsafe fn wide_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    pub(super) fn collect() -> Option<BTreeMap<String, WifiReading>> {
        unsafe {
            let wlan = libloading::Library::new("wlanapi.dll").ok()?;
            let iphlp = libloading::Library::new("iphlpapi.dll").ok()?;
            let open: OpenFn = *wlan.get(b"WlanOpenHandle\0").ok()?;
            let close: CloseFn = *wlan.get(b"WlanCloseHandle\0").ok()?;
            let enum_fn: EnumFn = *wlan.get(b"WlanEnumInterfaces\0").ok()?;
            let query: QueryFn = *wlan.get(b"WlanQueryInterface\0").ok()?;
            let free: FreeFn = *wlan.get(b"WlanFreeMemory\0").ok()?;
            let guid_to_luid: GuidToLuidFn = *iphlp.get(b"ConvertInterfaceGuidToLuid\0").ok()?;
            let luid_to_alias: LuidToAliasFn = *iphlp.get(b"ConvertInterfaceLuidToAlias\0").ok()?;

            let mut handle: *mut c_void = std::ptr::null_mut();
            let mut negotiated = 0u32;
            if open(2, std::ptr::null_mut(), &mut negotiated, &mut handle) != 0 {
                return None;
            }
            let mut list: *mut c_void = std::ptr::null_mut();
            if enum_fn(handle, std::ptr::null_mut(), &mut list) != 0 || list.is_null() {
                close(handle, std::ptr::null_mut());
                return None;
            }
            let count = *(list as *const u32) as usize;
            let result = if count <= 1024 {
                let interfaces = std::slice::from_raw_parts(
                    (list as *const u8).add(8) as *const WlanInterfaceInfo,
                    count,
                );
                let mut result = BTreeMap::new();
                for iface in interfaces {
                    if iface.state != 1 {
                        continue;
                    }
                    let mut reading = WifiReading::default();
                    let mut data: *mut c_void = std::ptr::null_mut();
                    let mut size = 0u32;
                    if query(
                        handle,
                        &iface.guid,
                        7,
                        std::ptr::null_mut(),
                        &mut size,
                        &mut data,
                        std::ptr::null_mut(),
                    ) == 0
                        && !data.is_null()
                    {
                        if size as usize >= std::mem::size_of::<WlanConnection>() {
                            let conn = &*(data as *const WlanConnection);
                            if conn.state == 1 && conn.ssid_len <= 32 {
                                reading.ssid =
                                    String::from_utf8_lossy(&conn.ssid[..conn.ssid_len as usize])
                                        .into_owned();
                                let profile = wide_string(&conn.profile);
                                if profile != reading.ssid {
                                    reading.profile = profile;
                                }
                            }
                        }
                        free(data);
                    }
                    let mut data: *mut c_void = std::ptr::null_mut();
                    let mut size = 0u32;
                    if query(
                        handle,
                        &iface.guid,
                        0x1000_0102,
                        std::ptr::null_mut(),
                        &mut size,
                        &mut data,
                        std::ptr::null_mut(),
                    ) == 0
                        && !data.is_null()
                    {
                        if size >= 4 {
                            let signal = *(data as *const i32) as f64;
                            if (-150.0..0.0).contains(&signal) {
                                reading.signal = Some(signal);
                            }
                        }
                        free(data);
                    }
                    let name = iface_name(iface.guid, guid_to_luid, luid_to_alias);
                    result.insert(name, reading);
                }
                result
            } else {
                BTreeMap::new()
            };
            free(list);
            close(handle, std::ptr::null_mut());
            if result.is_empty() {
                None
            } else {
                Some(result)
            }
        }
    }

    unsafe fn iface_name(
        guid: Guid,
        guid_to_luid: GuidToLuidFn,
        luid_to_alias: LuidToAliasFn,
    ) -> String {
        let mut luid = 0u64;
        if unsafe { guid_to_luid(&guid, &mut luid) } == 0 {
            let mut alias = [0u16; 257];
            if unsafe { luid_to_alias(&mut luid, alias.as_mut_ptr(), alias.len()) } == 0 {
                let name = unsafe { wide_string(&alias) };
                if !name.is_empty() {
                    return name;
                }
            }
        }
        guid.to_string()
    }
}

#[cfg(target_os = "windows")]
fn collect_windows() -> BTreeMap<String, WifiReading> {
    #[cfg(target_arch = "x86_64")]
    if let Some(readings) = windows_native::collect() {
        return readings;
    }
    command_output("netsh", &["wlan", "show", "interfaces"])
        .map(|out| parse_netsh_wifi(&out))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_macos_wifi_json() {
        let out = r#"{"en0":{"s":"HomeNet","r":-57},"en1":{"s":"Bad","r":12,"p":"Work"}}"#;
        let map = parse_macos_wifi_json(out);
        let en0 = map.get("en0").unwrap();
        assert_eq!(en0.ssid, "HomeNet");
        assert_eq!(en0.signal, Some(-57.0));
        let en1 = map.get("en1").unwrap();
        assert_eq!(en1.signal, None);
        assert_eq!(en1.profile, "Work");
        let signals = signals(&map);
        assert_eq!(signals.get("en0"), Some(&-57));
        assert!(!signals.contains_key("en1"));
        assert!(parse_macos_wifi_json("not json").is_empty());
    }

    #[test]
    fn parses_iw_dev_and_link() {
        let dev = "phy#0\n\tInterface wlan0\n\t\tifindex 3\n\t\ttype managed\n\t\tsSID Home\n";
        // The parser matches the exact lower-case field used by iw.
        let dev = dev.replace("sSID Home", "ssid Home");
        let map = parse_iw_dev(&dev);
        assert_eq!(map.get("wlan0").unwrap().0, "Home");
        assert_eq!(map.get("wlan0").unwrap().1, "managed");

        let link = "Connected to aa:bb:cc:dd:ee:ff (on wlan0)\n\tSSID: Home\n\tfreq: 5180\n\tsignal: -61 dBm\n";
        let (ssid, signal, ap) = parse_iw_link(link).unwrap();
        assert_eq!(ssid, "Home");
        assert_eq!(signal, Some(-61.0));
        assert!(!ap);
        assert!(parse_iw_link("Not connected.").is_none());
    }

    #[test]
    fn parses_netsh_wifi_output() {
        let out = "There is 1 interface on the system:\n\n    Name                   : Wi-Fi\n    Description            : Intel Wi-Fi\n    State                  : connected\n    SSID                   : Office\n    BSSID                  : 00:11:22:33:44:55\n    Profile                : OfficeProfile\n    Signal                 : 80% \n\n";
        let map = parse_netsh_wifi(out);
        let wifi = map.get("Wi-Fi").unwrap();
        assert_eq!(wifi.ssid, "Office");
        assert_eq!(wifi.profile, "OfficeProfile");
        assert_eq!(wifi.signal, Some(-60.0));
        assert!(
            parse_netsh_wifi(
                "There is 1 interface on the system:\n    Name : Wi-Fi\n    State : disconnected\n"
            )
            .is_empty()
        );
    }
}
