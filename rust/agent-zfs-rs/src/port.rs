//! The Rust port of `agent/zfs/`.
//!
//! On non-Linux, non-FreeBSD hosts (macOS, Windows, OpenBSD) the collectors
//! that need kernel interfaces report `unsupported operation`, matching
//! `zfs_unsupported.go`. The root-dataset parsing and status parsing are
//! ported from `zfs.go` and `zfs_status.go`; the Linux procfs readers follow
//! `zfs_linux.go`; FreeBSD `ARCSize` uses the `sysctl` utility instead of
//! `unix.SysctlUint64`.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
use std::collections::BTreeSet;
#[cfg(target_os = "linux")]
use std::fs::File;
use std::io::ErrorKind;
#[cfg(target_os = "linux")]
use std::io::Read;
use std::process::ExitStatus;
use std::time::Duration;

use serde_json::{Value, json};

#[cfg(target_os = "linux")]
const ERR_NO_ZFS: &str = "zfs utilities unavailable";
const ERR_UNSUPPORTED: &str = "unsupported operation";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// Data types (matching the Go structs and their JSON field names).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PoolStat {
    display_name: String,
    mount_id: String,
    io_device: String,
    raw: bool,
    name: String,
    size: u64,
    alloc: u64,
    free: u64,
    health: String,
}

impl PoolStat {
    fn into_json(self) -> Value {
        json!({
            "DisplayName": self.display_name,
            "MountID": self.mount_id,
            "IODevice": self.io_device,
            "Raw": self.raw,
            "Name": self.name,
            "Size": self.size,
            "Alloc": self.alloc,
            "Free": self.free,
            "Health": self.health,
        })
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PoolKernelStat {
    name: String,
    health: String,
    n_read: u64,
    n_write: u64,
}

#[cfg(target_os = "linux")]
impl PoolKernelStat {
    fn into_json(self) -> Value {
        json!({
            "Name": self.name,
            "Health": self.health,
            "NRead": self.n_read,
            "NWrite": self.n_write,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Dataset {
    name: String,
    used: u64,
    avail: u64,
    mountpoint: String,
}

impl Dataset {
    fn into_json(self) -> Value {
        json!({
            "Name": self.name,
            "Used": self.used,
            "Avail": self.avail,
            "Mountpoint": self.mountpoint,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PoolStatus {
    name: String,
    state: String,
    status: String,
    scrub: ScrubStatus,
    vdevs: Vec<VdevStatus>,
}

impl PoolStatus {
    fn into_json(self) -> Value {
        // A nil Go slice marshals as null, so keep the distinction between
        // "no vdev rows" (nil) and a populated list.
        let vdevs = if self.vdevs.is_empty() {
            Value::Null
        } else {
            Value::Array(self.vdevs.into_iter().map(VdevStatus::into_json).collect())
        };
        json!({
            "Name": self.name,
            "State": self.state,
            "Status": self.status,
            "Scrub": {
                "State": self.scrub.state,
                "Progress": self.scrub.progress,
                "Errors": self.scrub.errors,
            },
            "Vdevs": vdevs,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ScrubStatus {
    state: String,
    progress: String,
    errors: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct VdevStatus {
    name: String,
    state: String,
    read_errs: u64,
    write_errs: u64,
    checksum_errs: u64,
}

impl VdevStatus {
    fn into_json(self) -> Value {
        json!({
            "Name": self.name,
            "State": self.state,
            "ReadErrs": self.read_errs,
            "WriteErrs": self.write_errs,
            "ChecksumErrs": self.checksum_errs,
        })
    }
}

// ---------------------------------------------------------------------------
// Go string helpers.
// ---------------------------------------------------------------------------

fn is_go_space_u32(r: u32) -> bool {
    matches!(
        r,
        0x09 | 0x0A | 0x0B | 0x0C | 0x0D | 0x20 | 0x85 | 0xA0 | 0x1680 | 0x2000
            ..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000
    )
}

fn is_go_space_char(c: char) -> bool {
    is_go_space_u32(c as u32)
}

fn trim_go_space(s: &str) -> &str {
    let mut first: Option<usize> = None;
    let mut last = 0usize;
    for (i, c) in s.char_indices() {
        if !is_go_space_char(c) {
            if first.is_none() {
                first = Some(i);
            }
            last = i + c.len_utf8();
        }
    }
    match first {
        Some(start) => &s[start..last],
        None => "",
    }
}

fn go_fields(s: &str) -> Vec<&str> {
    s.split(is_go_space_char)
        .filter(|part| !part.is_empty())
        .collect()
}

fn join_go_fields(s: &str) -> String {
    go_fields(s).join(" ")
}

fn is_go_print(r: u32) -> bool {
    if r <= 0xFF {
        return (0x20..=0x7E).contains(&r) || ((0xA1..=0xFF).contains(&r) && r != 0xAD);
    }
    if r > 0x10FFFF {
        return false;
    }
    if is_go_space_u32(r) {
        return false;
    }
    if matches!(
        r,
        0x0600..=0x0605
            | 0x061C
            | 0x06DD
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
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    ) {
        return false;
    }
    if matches!(r, 0xE000..=0xF8FF | 0xF0000..=0xFFFFD | 0x100000..=0x10FFFD) {
        return false;
    }
    if matches!(r, 0xFDD0..=0xFDEF) || (r & 0xFFFF) >= 0xFFFE {
        return false;
    }
    true
}

/// Port of `strconv.Quote` for a valid UTF-8 string.
fn go_quote(s: &str) -> String {
    const LOWERHEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::new();
    out.push('"');
    for ch in s.chars() {
        let r = ch as u32;
        if ch == '"' {
            out.push_str("\\\"");
        } else if ch == '\\' {
            out.push_str("\\\\");
        } else if is_go_print(r) {
            out.push(ch);
        } else {
            match r {
                0x07 => out.push_str("\\a"),
                0x08 => out.push_str("\\b"),
                0x0C => out.push_str("\\f"),
                0x0A => out.push_str("\\n"),
                0x0D => out.push_str("\\r"),
                0x09 => out.push_str("\\t"),
                0x0B => out.push_str("\\v"),
                _ => {
                    if r < 0x20 || r == 0x7f {
                        out.push_str("\\x");
                        let n = r as u8;
                        out.push(LOWERHEX[(n >> 4) as usize] as char);
                        out.push(LOWERHEX[(n & 15) as usize] as char);
                    } else if r < 0x10000 {
                        out.push_str("\\u");
                        for shift in (0..4).rev() {
                            let nib = ((r >> (shift * 4)) & 0xF) as usize;
                            out.push(LOWERHEX[nib] as char);
                        }
                    } else {
                        out.push_str("\\U");
                        for shift in (0..8).rev() {
                            let nib = ((r >> (shift * 4)) & 0xF) as usize;
                            out.push(LOWERHEX[nib] as char);
                        }
                    }
                }
            }
        }
    }
    out.push('"');
    out
}

/// Port of `strconv.ParseUint(s, 10, 64)`.
fn parse_go_uint(s: &str) -> Result<u64, String> {
    let syntax = || format!("strconv.ParseUint: parsing {}: invalid syntax", go_quote(s));
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Err(syntax());
    }
    let mut n: u64 = 0;
    let mut overflow = false;
    for &c in bytes {
        if !c.is_ascii_digit() {
            return Err(syntax());
        }
        let d = (c - b'0') as u64;
        if !overflow {
            match n.checked_mul(10).and_then(|v| v.checked_add(d)) {
                Some(v) => n = v,
                None => overflow = true,
            }
        }
    }
    if overflow {
        return Err(format!(
            "strconv.ParseUint: parsing {}: value out of range",
            go_quote(s)
        ));
    }
    Ok(n)
}

/// Go `bufio.Scanner` line splitting (ScanLines), including the default
/// 64 KiB token limit. Lines are returned without the trailing newline/CR.
fn scan_lines(data: &[u8]) -> Result<Vec<String>, String> {
    const MAX_TOKEN: usize = 64 * 1024;
    let mut lines = Vec::new();
    let mut start = 0usize;
    while start < data.len() {
        let rel_end = data[start..].iter().position(|&b| b == b'\n');
        let end = match rel_end {
            Some(i) => start + i,
            None => data.len(),
        };
        let mut line = &data[start..end];
        if line.last() == Some(&b'\r') {
            line = &line[..line.len() - 1];
        }
        if line.len() > MAX_TOKEN {
            return Err("bufio.Scanner: token too long".to_string());
        }
        lines.push(String::from_utf8_lossy(line).into_owned());
        match rel_end {
            Some(_) => start = end + 1,
            None => break,
        }
    }
    Ok(lines)
}

// ---------------------------------------------------------------------------
// Command execution (port of commandOutput).
// ---------------------------------------------------------------------------

enum CmdError {
    Other(String),
    Exit { message: String, stderr: Vec<u8> },
}

impl CmdError {
    fn message(&self) -> String {
        match self {
            CmdError::Other(msg) => msg.clone(),
            CmdError::Exit { message, .. } => message.clone(),
        }
    }
}

fn spawn_error(name: &str, err: &std::io::Error) -> String {
    match err.kind() {
        ErrorKind::NotFound => {
            if name.contains('/') {
                format!("fork/exec {name}: no such file or directory")
            } else {
                format!("exec: \"{name}\": executable file not found in $PATH")
            }
        }
        ErrorKind::PermissionDenied => {
            if name.contains('/') {
                format!("fork/exec {name}: permission denied")
            } else {
                format!("exec: \"{name}\": permission denied")
            }
        }
        _ => format!("exec: \"{name}\": {err}"),
    }
}

fn exit_status_message(status: &ExitStatus) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            let name = match sig {
                1 => "hangup",
                2 => "interrupt",
                3 => "quit",
                6 => "aborted",
                9 => "killed",
                11 => "segmentation fault",
                13 => "broken pipe",
                14 => "alarm clock",
                15 => "terminated",
                _ => return format!("signal: {sig}"),
            };
            return format!("signal: {name}");
        }
    }
    match status.code() {
        Some(code) => format!("exit status {code}"),
        None => "exit status 1".to_string(),
    }
}

fn command_output(name: &str, args: &[&str]) -> Result<Vec<u8>, CmdError> {
    // SPAWNS: the original runs zpool/zfs through os/exec
    let expression = duct::cmd(name, args.iter().copied())
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .stdin_null()
        .stdout_capture()
        .stderr_capture()
        .unchecked();
    let handle = match expression.start() {
        Ok(handle) => handle,
        Err(e) => return Err(CmdError::Other(spawn_error(name, &e))),
    };
    match handle.wait_timeout(COMMAND_TIMEOUT) {
        Ok(Some(output)) => {
            if output.status.success() {
                Ok(output.stdout.clone())
            } else {
                Err(CmdError::Exit {
                    message: exit_status_message(&output.status),
                    stderr: output.stderr.clone(),
                })
            }
        }
        Ok(None) => {
            let _ = handle.kill();
            let _ = handle.wait();
            Err(CmdError::Other(format!(
                "{name} timed out after 10s: context deadline exceeded"
            )))
        }
        Err(e) => {
            let _ = handle.kill();
            let _ = handle.wait();
            Err(CmdError::Other(e.to_string()))
        }
    }
}

// ---------------------------------------------------------------------------
// ZFS utilities (zfs.go).
// ---------------------------------------------------------------------------

#[cfg(not(target_os = "linux"))]
fn check_zfs_device() -> Result<(), String> {
    Ok(())
}

/// Port of `PoolStats` (`agent/zfs/zfs.go:73`).
pub fn pool_stats() -> Result<Vec<Value>, String> {
    check_zfs_device()?;
    let out = match command_output(
        "zpool",
        &["list", "-Hp", "-o", "name,size,alloc,free,health"],
    ) {
        Ok(out) => out,
        Err(err) => {
            if let CmdError::Exit { stderr, .. } = &err
                && bytes_contains(stderr, b"no pools available")
            {
                return Ok(Vec::new());
            }
            return Err(format!("zpool list: {}", err.message()));
        }
    };
    let mut pools = parse_zpool_list_output(&out)?;
    if pools.is_empty() {
        return Ok(Vec::new());
    }
    apply_root_dataset_capacity(&mut pools);
    Ok(pools.into_iter().map(PoolStat::into_json).collect())
}

fn bytes_contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn apply_root_dataset_capacity(pools: &mut [PoolStat]) {
    let mut roots: std::collections::HashMap<String, Dataset> = std::collections::HashMap::new();
    if let Ok(out) = command_output(
        "zfs",
        &["list", "-Hp", "-d", "0", "-o", "name,used,avail,refquota"],
    ) {
        roots = parse_root_dataset_output(&out);
    }
    for pool in pools.iter_mut() {
        match roots.get(&pool.name) {
            Some(root) => {
                pool.size = root.used.wrapping_add(root.avail);
                pool.alloc = root.used;
                pool.free = root.avail;
            }
            None => pool.raw = true,
        }
    }
}

fn parse_root_dataset_output(out: &[u8]) -> std::collections::HashMap<String, Dataset> {
    let mut roots = std::collections::HashMap::new();
    let Ok(lines) = scan_lines(out) else {
        return roots;
    };
    for raw_line in lines {
        let trimmed = trim_go_space(&raw_line);
        let fields: Vec<&str> = trimmed.split('\t').collect();
        if fields.len() != 4 || (fields[3] != "0" && fields[3] != "none") {
            continue;
        }
        let Ok(used) = parse_go_uint(fields[1]) else {
            continue;
        };
        let Ok(avail) = parse_go_uint(fields[2]) else {
            continue;
        };
        roots.insert(
            fields[0].to_string(),
            Dataset {
                name: fields[0].to_string(),
                used,
                avail,
                mountpoint: String::new(),
            },
        );
    }
    roots
}

/// Port of `Datasets` (`agent/zfs/zfs.go:141`).
pub fn datasets() -> Result<Vec<Value>, String> {
    check_zfs_device()?;
    let out = match command_output("zfs", &["list", "-Hp", "-o", "name,used,avail,mountpoint"]) {
        Ok(out) => out,
        Err(err) => return Err(format!("zfs list: {}", err.message())),
    };
    let datasets = parse_zfs_list_output(&out)?;
    Ok(datasets.into_iter().map(Dataset::into_json).collect())
}

fn parse_zpool_list_output(out: &[u8]) -> Result<Vec<PoolStat>, String> {
    let mut pools = Vec::new();
    for raw_line in scan_lines(out)? {
        let line = trim_go_space(&raw_line);
        if line.is_empty() {
            continue;
        }
        if line == "no pools available" && pools.is_empty() {
            return Ok(Vec::new());
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() < 5 {
            return Err(format!("unexpected zpool list line: {}", go_quote(line)));
        }
        let size = parse_go_uint(fields[1])
            .map_err(|e| format!("parsing size for pool {}: {e}", go_quote(fields[0])))?;
        let alloc = parse_go_uint(fields[2])
            .map_err(|e| format!("parsing alloc for pool {}: {e}", go_quote(fields[0])))?;
        let free = parse_go_uint(fields[3])
            .map_err(|e| format!("parsing free for pool {}: {e}", go_quote(fields[0])))?;
        pools.push(PoolStat {
            name: fields[0].to_string(),
            size,
            alloc,
            free,
            health: fields[4].to_string(),
            ..Default::default()
        });
    }
    Ok(pools)
}

fn parse_zfs_list_output(out: &[u8]) -> Result<Vec<Dataset>, String> {
    let mut datasets = Vec::new();
    for raw_line in scan_lines(out)? {
        let line = trim_go_space(&raw_line);
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.splitn(4, '\t').collect();
        if fields.len() < 4 {
            return Err(format!("unexpected zfs list line: {}", go_quote(line)));
        }
        let used = parse_go_uint(fields[1])
            .map_err(|e| format!("parsing used for dataset {}: {e}", go_quote(fields[0])))?;
        let avail = parse_go_uint(fields[2])
            .map_err(|e| format!("parsing avail for dataset {}: {e}", go_quote(fields[0])))?;
        datasets.push(Dataset {
            name: fields[0].to_string(),
            used,
            avail,
            mountpoint: fields[3].to_string(),
        });
    }
    Ok(datasets)
}

// ---------------------------------------------------------------------------
// zpool status parsing (zfs_status.go).
// ---------------------------------------------------------------------------

/// Port of `PoolStatuses` (`agent/zfs/zfs_status.go:45`).
pub fn pool_statuses() -> Result<Vec<Value>, String> {
    let out = match command_output("zpool", &["status"]) {
        Ok(out) => out,
        Err(err) => return Err(format!("zpool status: {}", err.message())),
    };
    let pools = parse_zpool_status_output(&out)?;
    Ok(pools.into_iter().map(PoolStatus::into_json).collect())
}

fn is_regex_space(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | 0x0C | b'\r' | b' ')
}

/// First submatch of `(\d+\.\d+)%\s+done`.
fn find_progress(s: &str) -> Option<String> {
    let b = s.as_bytes();
    for start in 0..b.len() {
        let mut i = start;
        let d0 = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == d0 || i >= b.len() || b[i] != b'.' {
            continue;
        }
        i += 1;
        let d1 = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == d1 || i >= b.len() || b[i] != b'%' {
            continue;
        }
        let capture_end = i;
        i += 1;
        let ws = i;
        while i < b.len() && is_regex_space(b[i]) {
            i += 1;
        }
        if i == ws {
            continue;
        }
        if b[i..].starts_with(b"done") {
            return Some(s[d0..capture_end].to_string());
        }
    }
    None
}

/// First submatch of `with\s+(\d+)\s+errors`.
fn find_with_errors(s: &str) -> Option<&str> {
    let b = s.as_bytes();
    for start in 0..b.len() {
        if !b[start..].starts_with(b"with") {
            continue;
        }
        let mut i = start + 4;
        let ws1 = i;
        while i < b.len() && is_regex_space(b[i]) {
            i += 1;
        }
        if i == ws1 {
            continue;
        }
        let d0 = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == d0 {
            continue;
        }
        let d1 = i;
        let ws2 = i;
        while i < b.len() && is_regex_space(b[i]) {
            i += 1;
        }
        if i == ws2 {
            continue;
        }
        if b[i..].starts_with(b"errors") {
            return Some(&s[d0..d1]);
        }
    }
    None
}

fn parse_scan_line(line: &str) -> ScrubStatus {
    let state = if line.contains("in progress") {
        "SCANNING"
    } else if line.contains("canceled") {
        "CANCELED"
    } else if line.contains("repaired") || line.contains("resilvered") {
        "FINISHED"
    } else {
        "NONE"
    };
    let mut scrub = ScrubStatus {
        state: state.to_string(),
        ..Default::default()
    };
    if let Some(progress) = find_progress(line) {
        scrub.progress = format!("{progress}%");
    }
    if let Some(errors) = find_with_errors(line)
        && let Ok(n) = parse_go_uint(errors)
    {
        scrub.errors = n;
    }
    scrub
}

fn parse_vdev_line(line: &str, pool_name: &str) -> Option<VdevStatus> {
    let fields = go_fields(line);
    if fields.len() < 5 {
        return None;
    }
    if fields[0] == pool_name {
        return None;
    }
    let read = parse_go_uint(fields[2]).ok()?;
    let write = parse_go_uint(fields[3]).ok()?;
    let cksum = parse_go_uint(fields[4]).ok()?;
    Some(VdevStatus {
        name: fields[0].to_string(),
        state: fields[1].to_string(),
        read_errs: read,
        write_errs: write,
        checksum_errs: cksum,
    })
}

fn parse_zpool_status_output(out: &[u8]) -> Result<Vec<PoolStatus>, String> {
    let mut pools: Vec<PoolStatus> = Vec::new();
    let mut current: Option<usize> = None;
    let mut in_config = false;
    let mut in_status = false;
    let mut scan_continuation = false;

    for line in scan_lines(out)? {
        let trimmed = trim_go_space(&line);
        if let Some(rest) = trimmed.strip_prefix("pool:") {
            pools.push(PoolStatus {
                name: trim_go_space(rest).to_string(),
                ..Default::default()
            });
            current = Some(pools.len() - 1);
            in_config = false;
            in_status = false;
            scan_continuation = false;
            continue;
        }
        let Some(idx) = current else {
            continue;
        };
        if let Some(rest) = trimmed.strip_prefix("state:") {
            pools[idx].state = trim_go_space(rest).to_string();
        } else if let Some(rest) = trimmed.strip_prefix("status:") {
            pools[idx].status = join_go_fields(rest);
            in_status = true;
        } else if trimmed.starts_with("action:") || trimmed.starts_with("see:") {
            in_status = false;
        } else if trimmed.starts_with("scan:") {
            pools[idx].scrub = parse_scan_line(trimmed);
            scan_continuation = true;
            in_status = false;
        } else if trimmed == "config:" {
            in_config = true;
            in_status = false;
            scan_continuation = false;
        } else if in_status
            && !trimmed.is_empty()
            && (line.starts_with(' ') || line.starts_with('\t'))
        {
            let appended = format!("{} {}", pools[idx].status, join_go_fields(trimmed));
            pools[idx].status = trim_go_space(&appended).to_string();
        } else if in_status {
            in_status = false;
        } else if scan_continuation {
            if let Some(progress) = find_progress(trimmed) {
                pools[idx].scrub.progress = format!("{progress}%");
                scan_continuation = false;
            } else if !line.starts_with('\t') {
                scan_continuation = false;
            }
        } else if in_config && (line.is_empty() || line.starts_with(' ') || line.starts_with('\t'))
        {
            if !trimmed.is_empty()
                && !trimmed.starts_with("NAME")
                && let Some(vdev) = parse_vdev_line(trimmed, &pools[idx].name)
            {
                pools[idx].vdevs.push(vdev);
            }
        } else if in_config {
            in_config = false;
        }
    }
    Ok(pools)
}

// ---------------------------------------------------------------------------
// Platform entry points.
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
const PROC_ZFS_PATH: &str = "/proc/spl/kstat/zfs";
#[cfg(target_os = "linux")]
const LPL_ZFS_PATH: &str = "/proc/lpl/kstat/zfs";
#[cfg(target_os = "linux")]
const DEV_ZFS_PATH: &str = "/dev/zfs";

#[cfg(target_os = "linux")]
fn kstat_root() -> String {
    if std::fs::metadata(PROC_ZFS_PATH).is_ok() {
        return PROC_ZFS_PATH.to_string();
    }
    if std::fs::metadata(LPL_ZFS_PATH).is_ok() {
        return LPL_ZFS_PATH.to_string();
    }
    PROC_ZFS_PATH.to_string()
}

#[cfg(target_os = "linux")]
fn check_zfs_device() -> Result<(), String> {
    match std::fs::metadata(DEV_ZFS_PATH) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Err(ERR_NO_ZFS.to_string()),
        Err(e) => Err(go_path_error("stat", DEV_ZFS_PATH, &e)),
    }
}

#[cfg(target_os = "linux")]
fn go_errno(err: &std::io::Error) -> String {
    match err.raw_os_error() {
        Some(1) => "operation not permitted".to_string(),
        Some(2) => "no such file or directory".to_string(),
        Some(9) => "bad file descriptor".to_string(),
        Some(13) => "permission denied".to_string(),
        Some(16) => "resource busy".to_string(),
        Some(17) => "file exists".to_string(),
        Some(18) => "cross-device link".to_string(),
        Some(20) => "not a directory".to_string(),
        Some(21) => "is a directory".to_string(),
        Some(22) => "invalid argument".to_string(),
        Some(24) => "too many open files".to_string(),
        Some(28) => "no space left on device".to_string(),
        Some(30) => "read-only file system".to_string(),
        _ => match err.kind() {
            ErrorKind::NotFound => "no such file or directory".to_string(),
            ErrorKind::PermissionDenied => "permission denied".to_string(),
            _ => err.to_string(),
        },
    }
}

#[cfg(target_os = "linux")]
fn go_path_error(op: &str, path: &str, err: &std::io::Error) -> String {
    format!("{op} {path}: {}", go_errno(err))
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct PErr {
    msg: String,
    not_found: bool,
    no_io: bool,
}

#[cfg(target_os = "linux")]
impl PErr {
    fn new(msg: String) -> Self {
        Self {
            msg,
            not_found: false,
            no_io: false,
        }
    }

    fn from_io(op: &str, path: &str, err: &std::io::Error) -> Self {
        Self {
            msg: go_path_error(op, path, err),
            not_found: err.kind() == ErrorKind::NotFound,
            no_io: false,
        }
    }

    fn no_pool_io(msg: String) -> Self {
        Self {
            msg,
            not_found: false,
            no_io: true,
        }
    }
}

#[cfg(target_os = "linux")]
fn read_lines(path: &str) -> Result<Vec<String>, PErr> {
    let mut file = File::open(path).map_err(|e| PErr::from_io("open", path, &e))?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)
        .map_err(|e| PErr::from_io("read", path, &e))?;
    scan_lines(&data).map_err(PErr::new)
}

#[cfg(target_os = "linux")]
pub fn arc_size() -> Result<u64, String> {
    let path = format!("{}/arcstats", kstat_root());
    let lines = read_lines(&path).map_err(|e| e.msg)?;
    for line in lines {
        if line.starts_with("size") {
            let fields = go_fields(&line);
            if fields.len() < 3 {
                return Err(format!("unexpected arcstats size format: {line}"));
            }
            return parse_go_uint(fields[2]);
        }
    }
    Err("size field not found in arcstats".to_string())
}

#[cfg(target_os = "freebsd")]
pub fn arc_size() -> Result<u64, String> {
    // SPAWNS: same sysctl query as unix.SysctlUint64, without linking libc directly
    let output = duct::cmd("/sbin/sysctl", ["-n", "kstat.zfs.misc.arcstats.size"])
        .stdout_capture()
        .stderr_capture()
        .unchecked()
        .run()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_go_uint(trim_go_space(&text))
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
pub fn arc_size() -> Result<u64, String> {
    Err(ERR_UNSUPPORTED.to_string())
}

#[cfg(target_os = "linux")]
fn glob_pool_files(root: &str, partial: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return out;
    };
    let mut pools: Vec<String> = entries
        .filter_map(|entry| {
            entry
                .ok()
                .map(|e| e.file_name().to_string_lossy().into_owned())
        })
        .collect();
    pools.sort();
    for pool in pools {
        let pool_path = format!("{root}/{pool}");
        if let Some(prefix) = partial.strip_suffix('*') {
            let Ok(entries) = std::fs::read_dir(&pool_path) else {
                continue;
            };
            let mut names: Vec<String> = entries
                .filter_map(|entry| {
                    entry
                        .ok()
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                })
                .collect();
            names.sort();
            for name in names {
                if name.starts_with(prefix) {
                    out.push(format!("{pool_path}/{name}"));
                }
            }
        } else {
            let path = format!("{pool_path}/{partial}");
            if std::fs::symlink_metadata(&path).is_ok() {
                out.push(path);
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn read_pool_io_stats(path: &str) -> Result<(u64, u64), PErr> {
    let lines = read_lines(path)?;
    let mut arc_read = 0u64;
    let mut arc_write = 0u64;
    let mut direct_read = 0u64;
    let mut direct_write = 0u64;
    let mut found: u8 = 0;
    for line in lines {
        let fields = go_fields(&line);
        if fields.len() < 3 {
            continue;
        }
        match fields[0] {
            "arc_read_bytes" | "direct_read_bytes" | "arc_write_bytes" | "direct_write_bytes" => {}
            _ => continue,
        }
        let value = parse_go_uint(fields[2])
            .map_err(|e| PErr::new(format!("parsing {} in {}: {e}", fields[0], path)))?;
        match fields[0] {
            "arc_read_bytes" => {
                arc_read = value;
                found |= 1 << 0;
            }
            "direct_read_bytes" => {
                direct_read = value;
                found |= 1 << 1;
            }
            "arc_write_bytes" => {
                arc_write = value;
                found |= 1 << 2;
            }
            "direct_write_bytes" => {
                direct_write = value;
                found |= 1 << 3;
            }
            _ => {}
        }
    }
    if found == 0 {
        return Err(PErr::no_pool_io(format!("no pool I/O counters in {path}")));
    }
    if found != 0x0f {
        return Err(PErr::new(format!("incomplete pool I/O counters in {path}")));
    }
    Ok((
        arc_read.wrapping_add(direct_read),
        arc_write.wrapping_add(direct_write),
    ))
}

#[cfg(target_os = "linux")]
fn read_pool_io(path: &str) -> Result<(u64, u64), PErr> {
    let lines = read_lines(path)?;
    let mut idx = 0usize;
    while idx < lines.len() {
        let fields = go_fields(&lines[idx]);
        idx += 1;
        if fields.len() < 2 || fields[0] != "nread" {
            continue;
        }
        if idx >= lines.len() {
            break;
        }
        let values = go_fields(&lines[idx]);
        idx += 1;
        if values.len() < 2 {
            break;
        }
        let nread = parse_go_uint(values[0])
            .map_err(|e| PErr::new(format!("parsing nread in {path}: {e}")))?;
        let nwrite = parse_go_uint(values[1])
            .map_err(|e| PErr::new(format!("parsing nwritten in {path}: {e}")))?;
        return Ok((nread, nwrite));
    }
    Err(PErr::new(format!("I/O counters not found in {path}")))
}

#[cfg(target_os = "linux")]
fn read_objset_io(path: &str) -> Result<(u64, u64), PErr> {
    let lines = read_lines(path)?;
    let mut nread = 0u64;
    let mut nwrite = 0u64;
    let mut found_read = false;
    let mut found_write = false;
    for line in lines {
        let fields = go_fields(&line);
        if fields.len() < 3 {
            continue;
        }
        let is_read = match fields[0] {
            "nread" => {
                found_read = true;
                true
            }
            "nwritten" => {
                found_write = true;
                false
            }
            _ => continue,
        };
        let value = parse_go_uint(fields[2])
            .map_err(|e| PErr::new(format!("parsing {} in {}: {e}", fields[0], path)))?;
        if is_read {
            nread = value;
        } else {
            nwrite = value;
        }
    }
    if !found_read || !found_write {
        return Err(PErr::new(format!("incomplete I/O counters in {path}")));
    }
    Ok((nread, nwrite))
}

#[cfg(target_os = "linux")]
fn read_pool_objsets(pool_dir: &str) -> Result<(u64, u64), PErr> {
    let paths = glob_pool_files(pool_dir, "objset-*");
    if paths.is_empty() {
        return Err(PErr::new(format!(
            "dataset I/O counters not found in {pool_dir}"
        )));
    }
    let mut total_read = 0u64;
    let mut total_write = 0u64;
    let mut objsets_read = 0usize;
    for path in paths {
        match read_objset_io(&path) {
            Ok((nread, nwrite)) => {
                total_read = total_read.wrapping_add(nread);
                total_write = total_write.wrapping_add(nwrite);
                objsets_read += 1;
            }
            Err(e) if e.not_found => continue,
            Err(e) => return Err(e),
        }
    }
    if objsets_read == 0 {
        return Err(PErr::new(format!(
            "dataset I/O counters not found in {pool_dir}"
        )));
    }
    Ok((total_read, total_write))
}

#[cfg(target_os = "linux")]
fn read_pool_counters(pool_dir: &str) -> Result<(u64, u64), PErr> {
    let iostats = format!("{pool_dir}/iostats");
    let first = match read_pool_io_stats(&iostats) {
        Ok(v) => return Ok(v),
        Err(e) => e,
    };
    if !first.not_found && !first.no_io {
        return Err(first);
    }
    let io = format!("{pool_dir}/io");
    match read_pool_io(&io) {
        Ok(v) => return Ok(v),
        Err(e) if !e.not_found => return Err(e),
        Err(_) => {}
    }
    read_pool_objsets(pool_dir)
}

#[cfg(target_os = "linux")]
fn read_state_file(path: &str) -> Result<Vec<u8>, String> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(go_path_error("open", path, &e)),
    };
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)
        .map_err(|e| go_path_error("read", path, &e))?;
    Ok(buf)
}

#[cfg(target_os = "linux")]
pub fn pool_kernel_stats() -> Result<Vec<Value>, String> {
    let root = kstat_root();
    let mut pool_dirs: BTreeSet<String> = BTreeSet::new();
    for filename in ["state", "io", "iostats", "objset-*"] {
        for path in glob_pool_files(&root, filename) {
            if let Some(idx) = path.rfind('/') {
                pool_dirs.insert(path[..idx].to_string());
            }
        }
    }
    if pool_dirs.is_empty() {
        return Err(ERR_NO_ZFS.to_string());
    }
    let mut pools: Vec<PoolKernelStat> = Vec::new();
    for pool_dir in pool_dirs {
        let (nread, nwrite) = match read_pool_counters(&pool_dir) {
            Ok(v) => v,
            Err(e) if e.not_found => continue, // pool may have been exported after the glob
            Err(e) => return Err(e.msg),
        };
        let state = read_state_file(&format!("{pool_dir}/state"))?;
        let health = trim_go_space(&String::from_utf8_lossy(&state)).to_uppercase();
        let name = pool_dir.rsplit('/').next().unwrap_or_default().to_string();
        pools.push(PoolKernelStat {
            name,
            health,
            n_read: nread,
            n_write: nwrite,
        });
    }
    if pools.is_empty() {
        return Err(ERR_NO_ZFS.to_string());
    }
    Ok(pools.into_iter().map(PoolKernelStat::into_json).collect())
}

#[cfg(not(target_os = "linux"))]
pub fn pool_kernel_stats() -> Result<Vec<Value>, String> {
    Err(ERR_UNSUPPORTED.to_string())
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const ZPOOL_LIST: &str = "tank\t23999000000000\t12000000000000\t11999000000000\tONLINE\n\
rpool\t1200000000000\t900000000000\t300000000000\tDEGRADED\n";

    const ZFS_LIST: &str = "tank\t12000000000000\t11999000000000\t/tank\n\
tank/apps\t1000000000000\t11999000000000\t/tank/apps\n\
tank/backup\t2000000000000\t11999000000000\t/tank/backup\n\
tank/media\t1000000000000\t11999000000000\t/tank/my media\n\
rpool\t900000000000\t300000000000\t-\n\
rpool/ROOT\t1000000000\t300000000000\t-\n\
rpool/ROOT/pve-1\t890000000000\t300000000000\t/\n\
rpool/data\t9000000000\t300000000000\t-\n\
rpool/data/subvol-100-disk-0\t400000000000\t300000000000\t/subvol-100-disk-0\n";

    const ZPOOL_STATUS: &str = "  pool: tank\n state: ONLINE\n  scan: scrub repaired 0B in 00:05:12 with 0 errors on Sun Jun  1 02:00:12 2025\nconfig:\n\n\tNAME        STATE     READ WRITE CKSUM\n\ttank        ONLINE       0     0     0\n\t  mirror-0  ONLINE       0     0     0\n\t    sda     ONLINE       0     0     0\n\t    sdb     ONLINE       0     0     0\n\nerrors: No known data errors\n\n  pool: rpool\n state: DEGRADED\n status: One or more devices could not be used because the label is missing or\n\tinvalid.  Sufficient replicas exist for the pool to continue functioning in a\n\tdegraded state.\n  scan: scrub in progress since Sun Jun  8 01:00:00 2025\n\t1.20T / 12.0T scanned at 1.10G/s, 1.20T / 12.0T issued at 1.10G/s\n\t0B repaired, 10.00% done, 02:43:38 to go\nconfig:\n\n\tNAME        STATE     READ WRITE CKSUM\n\trpool       DEGRADED     0     0     0\n\t  mirror-0  DEGRADED     0     0     0\n\t    sda     ONLINE       0     0     0\n\t    sdb     FAULTED      1     2     3\n\nerrors: 1 data errors, use '-v' for a list\n\n  pool: pve1storage\n state: ONLINE\nstatus: One or more devices has experienced an unrecoverable error.  An\n\tattempt was made to correct the error.  Applications are unaffected.\naction: Determine if the device needs to be replaced, and clear the errors\n\tusing 'zpool clear' or replace the device with 'zpool replace'.\n   see: https://openzfs.github.io/openzfs-docs/msg/ZFS-8000-9P\n  scan: scrub repaired 208K in 15:18:53 with 0 errors on Thu Oct  1 15:40:36 2026\nconfig:\n\n\tNAME         STATE     READ WRITE CKSUM\n\tpve1storage  ONLINE       0     0     0\n\t  raidz2-0   ONLINE       0     0     0\n\t    sda      ONLINE       0     0     0\n\t    sdb      ONLINE       0     0     1\n\nerrors: No known data errors\n";

    #[test]
    fn parse_zpool_list_output_fixture() {
        let pools = parse_zpool_list_output(ZPOOL_LIST.as_bytes()).unwrap();
        assert_eq!(pools.len(), 2);
        assert_eq!(
            pools[0],
            PoolStat {
                name: "tank".into(),
                size: 23999000000000,
                alloc: 12000000000000,
                free: 11999000000000,
                health: "ONLINE".into(),
                ..Default::default()
            }
        );
        assert_eq!(
            pools[1],
            PoolStat {
                name: "rpool".into(),
                size: 1200000000000,
                alloc: 900000000000,
                free: 300000000000,
                health: "DEGRADED".into(),
                ..Default::default()
            }
        );
    }

    #[test]
    fn parse_zpool_list_edges() {
        let pools = parse_zpool_list_output(b"tank\t100\t50\t50\tONLINE\n\n").unwrap();
        assert_eq!(pools.len(), 1);
        assert_eq!(pools[0].name, "tank");
        assert!(
            parse_zpool_list_output(b"no pools available\n")
                .unwrap()
                .is_empty()
        );
        assert!(parse_zpool_list_output(b"tank\t100\t50\n").is_err());
        let err = parse_zpool_list_output(b"tank\tnotanumber\t50\t50\tONLINE\n").unwrap_err();
        assert!(err.starts_with("parsing size for pool \"tank\":"), "{err}");
        assert!(!err.contains("unexpected"));
    }

    #[test]
    fn parse_root_dataset_output_cases() {
        let roots = parse_root_dataset_output(
            b"tank\t40\t60\t0\nbackup\t5\t15\tnone\nquota\t40\t10\t20\nbroken\tnotanumber\t60\t0\nshort\t40\t60\n",
        );
        assert_eq!(roots.len(), 2);
        assert_eq!(
            roots.get("tank"),
            Some(&Dataset {
                name: "tank".into(),
                used: 40,
                avail: 60,
                mountpoint: String::new()
            })
        );
        assert_eq!(
            roots.get("backup"),
            Some(&Dataset {
                name: "backup".into(),
                used: 5,
                avail: 15,
                mountpoint: String::new()
            })
        );
    }

    #[test]
    fn parse_zfs_list_output_fixture() {
        let datasets = parse_zfs_list_output(ZFS_LIST.as_bytes()).unwrap();
        assert_eq!(datasets.len(), 9);
        assert_eq!(datasets[3].mountpoint, "/tank/my media");
        assert_eq!(datasets[4].mountpoint, "-");
        assert_eq!(datasets[0].used, 12000000000000);
        assert_eq!(datasets[0].avail, 11999000000000);
    }

    #[test]
    fn parse_scan_line_cases() {
        let finished = parse_scan_line(
            "scan: scrub repaired 0B in 00:05:12 with 0 errors on Sun Jun  1 02:00:12 2025",
        );
        assert_eq!(finished.state, "FINISHED");
        let errors = parse_scan_line(
            "scan: scrub repaired 10G in 01:00:00 with 3 errors on Sun Jun  1 02:00:12 2025",
        );
        assert_eq!(errors.errors, 3);
        assert_eq!(
            parse_scan_line("scan: scrub in progress since Sun Jun  8 01:00:00 2025").state,
            "SCANNING"
        );
        assert_eq!(
            parse_scan_line("scan: scrub canceled on Sun Jun  1 02:00:12 2025").state,
            "CANCELED"
        );
        assert_eq!(
            parse_scan_line(
                "scan: resilvered 1.23G in 00:01:00 with 0 errors on Sun Jun  1 02:00:12 2025"
            )
            .state,
            "FINISHED"
        );
        assert_eq!(parse_scan_line("scan: none requested").state, "NONE");
    }

    #[test]
    fn parse_zpool_status_output_fixture() {
        let pools = parse_zpool_status_output(ZPOOL_STATUS.as_bytes()).unwrap();
        assert_eq!(pools.len(), 3);

        let tank = &pools[0];
        assert_eq!(tank.name, "tank");
        assert_eq!(tank.state, "ONLINE");
        assert_eq!(tank.status, "");
        assert_eq!(tank.scrub.state, "FINISHED");
        assert_eq!(tank.scrub.progress, "");
        assert_eq!(tank.scrub.errors, 0);
        assert_eq!(tank.vdevs.len(), 3);
        assert_eq!(tank.vdevs[0].name, "mirror-0");
        assert_eq!(tank.vdevs[1].name, "sda");
        assert_eq!(tank.vdevs[2].name, "sdb");

        let rpool = &pools[1];
        assert_eq!(rpool.name, "rpool");
        assert_eq!(rpool.state, "DEGRADED");
        assert_eq!(
            rpool.status,
            "One or more devices could not be used because the label is missing or invalid. Sufficient replicas exist for the pool to continue functioning in a degraded state."
        );
        assert_eq!(rpool.scrub.state, "SCANNING");
        assert_eq!(rpool.scrub.progress, "10.00%");
        assert_eq!(rpool.vdevs.len(), 3);
        assert_eq!(rpool.vdevs[2].state, "FAULTED");
        assert_eq!(rpool.vdevs[2].read_errs, 1);
        assert_eq!(rpool.vdevs[2].write_errs, 2);
        assert_eq!(rpool.vdevs[2].checksum_errs, 3);

        let pve = &pools[2];
        assert_eq!(pve.name, "pve1storage");
        assert_eq!(pve.state, "ONLINE");
        assert_eq!(
            pve.status,
            "One or more devices has experienced an unrecoverable error. An attempt was made to correct the error. Applications are unaffected."
        );
        assert_eq!(pve.scrub.state, "FINISHED");
        assert_eq!(pve.vdevs.len(), 3);
        assert_eq!(pve.vdevs[0].name, "raidz2-0");
        assert_eq!(pve.vdevs[2].checksum_errs, 1);
    }

    #[test]
    fn empty_status_vdevs_serialize_as_null() {
        let pool = parse_zpool_status_output(b"  pool: tank\n state: ONLINE\nconfig:\n\n").unwrap();
        assert_eq!(pool.len(), 1);
        let value = pool.into_iter().next().unwrap().into_json();
        assert!(value["Vdevs"].is_null());
    }

    #[test]
    fn go_uint_parse_errors() {
        assert_eq!(parse_go_uint("18446744073709551615").unwrap(), u64::MAX);
        assert_eq!(
            parse_go_uint("18446744073709551616").unwrap_err(),
            "strconv.ParseUint: parsing \"18446744073709551616\": value out of range"
        );
        assert_eq!(
            parse_go_uint("-1").unwrap_err(),
            "strconv.ParseUint: parsing \"-1\": invalid syntax"
        );
        assert!(parse_go_uint("").is_err());
    }

    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    #[test]
    fn unsupported_kernel_entries() {
        assert_eq!(arc_size().unwrap_err(), "unsupported operation");
        assert_eq!(pool_kernel_stats().unwrap_err(), "unsupported operation");
    }
}
