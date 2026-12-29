//! The Rust port of `agent/` (the bridgeable exports only).
//!
//! `GetFingerprint`, `SaveFingerprint`, `DeleteFingerprint`, `GetAddress` and
//! `GetNetwork` are ported from `agent/fingerprint.go` and `agent/server.go`.
//! `GotDataDir`, `ParseKeys`, the agent object and the other pointer/variadic
//! exports stay in Go (see README.md).

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::Path;

const FINGERPRINT_FILE_NAME: &str = "fingerprint";
const KNOWN_BAD_UUID: &str = "03000200-0400-0500-0006-000700080009";
const CPU_MODEL_FALLBACK_KEYS: [&str; 2] = ["cpu model", "system type"];

/// Port of `GetFingerprint` (`agent/fingerprint.go:27`).
pub fn get_fingerprint(
    data_dir: String,
    hostname: String,
    cpu_model: String,
) -> Result<String, String> {
    if !data_dir.is_empty()
        && let Some(fp) = read_fingerprint(&data_dir)
    {
        return Ok(fp);
    }
    let fp = generate_fingerprint(&hostname, &cpu_model);
    if !data_dir.is_empty() {
        let _ = save_fingerprint(data_dir, fp.clone());
    }
    Ok(fp)
}

/// Port of `SaveFingerprint` (`agent/fingerprint.go:78`).
pub fn save_fingerprint(data_dir: String, fingerprint: String) -> Result<(), String> {
    let path = join_go(&[&data_dir, FINGERPRINT_FILE_NAME]);
    write_file_go(&path, fingerprint.as_bytes())
}

/// Port of `DeleteFingerprint` (`agent/fingerprint.go:84`).
pub fn delete_fingerprint(data_dir: String) -> Result<(), String> {
    let path = join_go(&[&data_dir, FINGERPRINT_FILE_NAME]);
    match remove_go(&path) {
        Ok(()) => Ok(()),
        Err(err) if err == "no such file or directory" => Ok(()),
        Err(err) => Err(format!("remove {path}: {err}")),
    }
}

/// Port of `GetAddress` (`agent/server.go:261`).
pub fn get_address(addr: String) -> Result<String, String> {
    Ok(get_address_with(&addr, &get_env))
}

/// Port of `GetNetwork` (`agent/server.go:282`).
pub fn get_network(addr: String) -> Result<String, String> {
    Ok(get_network_with(&addr, &get_env))
}

fn get_address_with(addr: &str, lookup: &impl Fn(&str) -> Option<String>) -> String {
    let mut addr = addr.to_string();
    if addr.is_empty() {
        addr = lookup("LISTEN").unwrap_or_default();
    }
    if addr.is_empty() {
        addr = lookup("PORT").unwrap_or_default();
    }
    if addr.is_empty() {
        return ":45876".to_string();
    }
    if get_network_with(&addr, lookup) != "unix" && !addr.contains(':') {
        addr = format!(":{addr}");
    }
    addr
}

fn get_network_with(addr: &str, lookup: &impl Fn(&str) -> Option<String>) -> String {
    if let Some(network) = lookup("NETWORK")
        && !network.is_empty()
    {
        return network;
    }
    if addr.starts_with('/') {
        return "unix".to_string();
    }
    "tcp".to_string()
}

// agent/utils/utils.go GetEnv: BESZEL_AGENT_<key> if set (even empty), else <key>.
fn get_env(key: &str) -> Option<String> {
    let prefixed = format!("BESZEL_AGENT_{key}");
    if let Some(value) = env::var_os(&prefixed) {
        return Some(value.to_string_lossy().into_owned());
    }
    env::var_os(key).map(|value| value.to_string_lossy().into_owned())
}

fn read_fingerprint(data_dir: &str) -> Option<String> {
    let path = join_go(&[data_dir, FINGERPRINT_FILE_NAME]);
    let bytes = fs::read(Path::new(&path)).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    // Go strings.TrimSpace; Rust's trim covers the same Unicode spaces.
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn generate_fingerprint(hostname: &str, cpu_model: &str) -> String {
    let mut fingerprint = host_id();
    if fingerprint
        .as_deref()
        .is_none_or(|id| id.is_empty() || id == KNOWN_BAD_UUID)
    {
        let hostname = if hostname.is_empty() {
            os_hostname()
        } else {
            hostname.to_string()
        };
        let cpu_model = if cpu_model.is_empty() {
            let mut model = cpu_info_model_name();
            if model.is_empty() {
                model = get_cpu_model_from_cpuinfo();
            }
            model
        } else {
            cpu_model.to_string()
        };
        fingerprint = Some(format!("{hostname}{cpu_model}"));
    }
    let fingerprint = fingerprint.unwrap_or_default();
    let digest = sha256(fingerprint.as_bytes());
    hex_encode(&digest[..24])
}

fn host_id() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        // SPAWNS: the original's gopsutil HostID runs ioreg through os/exec
        let out = command_stdout("ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"])?;
        let text = String::from_utf8_lossy(&out);
        parse_ioreg_host_id(&text)
    }
    #[cfg(target_os = "linux")]
    {
        // gopsutil HostID on Linux: /sys/class/dmi/id/product_uuid, then
        // /etc/machine-id (formatted as a UUID), then the boot_id fallback.
        let sys_product_uuid = host_path("HOST_SYS", "/sys", "class/dmi/id/product_uuid");
        if path_exists(&sys_product_uuid)
            && let Some(lines) = read_gopsutil_lines(&sys_product_uuid)
            && let Some(first) = lines.first()
            && !first.is_empty()
        {
            return Some(lower_go(first));
        }
        let machine_id = host_path("HOST_ETC", "/etc", "machine-id");
        if path_exists(&machine_id)
            && let Some(lines) = read_gopsutil_lines(&machine_id)
            && let Some(first) = lines.first()
            && first.len() == 32
        {
            return Some(format!(
                "{}-{}-{}-{}-{}",
                &first[0..8],
                &first[8..12],
                &first[12..16],
                &first[16..20],
                &first[20..32]
            ));
        }
        let boot_id = host_path("HOST_PROC", "/proc", "sys/kernel/random/boot_id");
        if let Some(lines) = read_gopsutil_lines(&boot_id)
            && let Some(first) = lines.first()
            && !first.is_empty()
        {
            return Some(lower_go(first));
        }
        None
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

#[cfg(any(target_os = "macos", test))]
fn parse_ioreg_host_id(text: &str) -> Option<String> {
    for line in text.split('\n') {
        if line.contains("IOPlatformUUID") {
            let parts: Vec<&str> = line.split_inclusive("\" = \"").collect();
            if parts.len() == 2 {
                let uuid = parts[1].trim_end_matches('"');
                return Some(lower_go(uuid));
            }
        }
    }
    None
}

fn lower_go(s: &str) -> String {
    // strings.ToLower lowers each rune alone; Go maps U+0130 to "i", not Rust's "i\u{307}".
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == '\u{130}' {
            out.push('i');
        } else {
            out.extend(ch.to_lowercase());
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn host_path(env_key: &str, default_root: &str, child: &str) -> String {
    let root = env::var_os(env_key)
        .map(|value| value.to_string_lossy().into_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| default_root.to_string());
    join_go(&[&root, child])
}

#[cfg(target_os = "linux")]
fn path_exists(path: &str) -> bool {
    fs::metadata(Path::new(path)).is_ok()
}

#[cfg(target_os = "linux")]
fn read_gopsutil_lines(path: &str) -> Option<Vec<String>> {
    let bytes = fs::read(Path::new(path)).ok()?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let mut lines = Vec::new();
    for line in text.split_inclusive('\n') {
        lines.push(line.trim_matches('\n').to_string());
    }
    Some(lines)
}

fn os_hostname() -> String {
    #[cfg(target_os = "macos")]
    {
        sysctl_string("kern.hostname").unwrap_or_default()
    }
    #[cfg(target_os = "linux")]
    {
        match fs::read("/proc/sys/kernel/hostname") {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                text.trim_end_matches('\n').to_string()
            }
            Err(_) => String::new(),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        String::new()
    }
}

fn cpu_info_model_name() -> String {
    #[cfg(target_os = "macos")]
    {
        // gopsutil cpu.Info reads machdep.cpu.brand_string through sysctl.
        sysctl_string("machdep.cpu.brand_string").unwrap_or_default()
    }
    #[cfg(target_os = "linux")]
    {
        let path = host_path("HOST_PROC", "/proc", "cpuinfo");
        let Ok(bytes) = fs::read(&path) else {
            return String::new();
        };
        parse_linux_cpu_info_model(&String::from_utf8_lossy(&bytes))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        String::new()
    }
}

#[cfg(target_os = "linux")]
fn parse_linux_cpu_info_model(text: &str) -> String {
    let mut processor_name = String::new();
    let mut model_name = String::new();
    let mut started = false;
    for line in text.split('\n') {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "Processor" => processor_name = value.to_string(),
            "processor" | "cpu number" => {
                if started {
                    break;
                }
                started = true;
                model_name = processor_name.clone();
            }
            "Model Name" | "model name" | "cpu" | "uarch" => {
                model_name = value.to_string();
            }
            _ => {}
        }
    }
    model_name
}

#[cfg(target_os = "macos")]
fn sysctl_string(name: &str) -> Option<String> {
    // SPAWNS: the original's gopsutil reads sysctl values (os/exec equivalent on this port host)
    let out = command_stdout("/usr/sbin/sysctl", &["-n", name])?;
    let text = String::from_utf8_lossy(&out).into_owned();
    let value = text.strip_suffix('\n').unwrap_or(&text);
    Some(value.to_string())
}

#[cfg(any(target_os = "macos", test))]
fn command_stdout(program: &str, args: &[&str]) -> Option<Vec<u8>> {
    // SPAWNS: the original runs ioreg/sysctl via os/exec (gopsutil)
    let expression = duct::cmd(program, args.iter().copied())
        .stdin_null()
        .stdout_capture()
        .stderr_null();
    let output = expression.run().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(output.stdout)
}

// getCpuModelFromCpuinfo reads /proc/cpuinfo and returns a CPU model string.
fn get_cpu_model_from_cpuinfo() -> String {
    let Ok(bytes) = fs::read("/proc/cpuinfo") else {
        return String::new();
    };
    parse_cpu_model(&bytes)
}

// parseCpuModel scans /proc/cpuinfo content; all keys are matched at the start
// of a line and values are joined with " / ".
fn parse_cpu_model(content: &[u8]) -> String {
    let lines = read_lines(content);
    let mut parts: Vec<String> = Vec::new();
    for key in CPU_MODEL_FALLBACK_KEYS {
        for line in &lines {
            let Some(after) = line.strip_prefix(key) else {
                continue;
            };
            let after = after.trim();
            if after.len() < 2 || !after.starts_with(':') {
                continue;
            }
            let value = after[1..].trim();
            if !value.is_empty() {
                parts.push(value.to_string());
                break;
            }
        }
    }
    parts.join(" / ")
}

// bufio.Scanner's ScanLines behavior: drop a trailing \r, and no final empty
// token after a trailing newline. Timestamp-free and stops at a line longer
// than Scanner's 64 KiB token limit.
fn read_lines(content: &[u8]) -> Vec<String> {
    const MAX_TOKEN: usize = 64 * 1024;
    let text = String::from_utf8_lossy(content);
    let mut lines = Vec::new();
    let mut start = 0usize;
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i <= bytes.len() {
        if i == bytes.len() {
            if start < i {
                let line = &text[start..i];
                let line = line.strip_suffix('\r').unwrap_or(line);
                if line.len() <= MAX_TOKEN {
                    lines.push(line.to_string());
                }
            }
            break;
        }
        if bytes[i] == b'\n' {
            let line = &text[start..i];
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.len() > MAX_TOKEN {
                break;
            }
            lines.push(line.to_string());
            start = i + 1;
        }
        i += 1;
    }
    lines
}

// ---------------------------------------------------------------------------
// Filesystem helpers matching Go's os.WriteFile / os.Remove error text.
// ---------------------------------------------------------------------------

fn write_file_go(path: &str, data: &[u8]) -> Result<(), String> {
    if path.contains('\0') {
        return Err(path_error("open", path, "invalid argument"));
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o644);
    }
    let mut file = options
        .open(Path::new(path))
        .map_err(|err| path_error("open", path, &go_errno(&err)))?;
    file.write_all(data)
        .map_err(|err| path_error("write", path, &go_errno(&err)))?;
    Ok(())
}

// Go os.Remove tries unlink then rmdir; rmdir(ENOTDIR) keeps the unlink error.
// Returns the bare errno text, or Err so the caller can format "remove path: ...".
fn remove_go(path: &str) -> Result<(), String> {
    if path.contains('\0') {
        return Err("invalid argument".to_string());
    }
    let unlink_err = match fs::remove_file(Path::new(path)) {
        Ok(()) => return Ok(()),
        Err(err) => err,
    };
    match fs::remove_dir(Path::new(path)) {
        Ok(()) => Ok(()),
        Err(rmdir_err) => {
            let rmdir_errno = rmdir_err.raw_os_error();
            // rmdir(file) returns ENOTDIR on macOS/Linux; then unlink's
            // error is the one Go reports.
            if rmdir_errno == Some(20) {
                Err(go_errno(&unlink_err))
            } else {
                Err(go_errno(&rmdir_err))
            }
        }
    }
}

fn path_error(op: &str, path: &str, err: &str) -> String {
    format!("{op} {path}: {err}")
}

fn go_errno(err: &io::Error) -> String {
    if let Some(code) = err.raw_os_error() {
        return errno_string(code);
    }
    match err.kind() {
        ErrorKind::NotFound => "no such file or directory".to_string(),
        ErrorKind::PermissionDenied => "permission denied".to_string(),
        ErrorKind::AlreadyExists => "file exists".to_string(),
        ErrorKind::InvalidInput => "invalid argument".to_string(),
        ErrorKind::Interrupted => "interrupted system call".to_string(),
        ErrorKind::WouldBlock => "resource temporarily unavailable".to_string(),
        ErrorKind::TimedOut => "operation timed out".to_string(),
        _ => err.to_string(),
    }
}

fn errno_string(code: i32) -> String {
    let text = match code {
        1 => "operation not permitted",
        2 => "no such file or directory",
        4 => "interrupted system call",
        5 => "input/output error",
        6 => "no such device or address",
        7 => "argument list too long",
        8 => "exec format error",
        9 => "bad file descriptor",
        10 => "no child processes",
        11 if cfg!(target_os = "linux") => "resource temporarily unavailable",
        11 => "resource deadlock avoided",
        12 => "cannot allocate memory",
        13 => "permission denied",
        14 => "bad address",
        16 => "resource busy",
        17 => "file exists",
        18 => "cross-device link",
        19 => "no such device",
        20 => "not a directory",
        21 => "is a directory",
        22 => "invalid argument",
        23 => "too many open files in system",
        24 => "too many open files",
        25 => "inappropriate ioctl for device",
        27 => "file too large",
        28 => "no space left on device",
        29 => "illegal seek",
        30 => "read-only file system",
        32 => "broken pipe",
        36 if cfg!(target_os = "linux") => "file name too long",
        39 if cfg!(target_os = "linux") => "directory not empty",
        40 if cfg!(target_os = "linux") => "too many levels of symbolic links",
        62 if cfg!(target_os = "macos") => "too many levels of symbolic links",
        63 if cfg!(target_os = "macos") => "file name too long",
        66 if cfg!(target_os = "macos") => "directory not empty",
        _ => return format!("errno {code}"),
    };
    text.to_string()
}

// path/filepath.Join on Unix: ignore empty elements, join with "/", Clean.
fn join_go(elem: &[&str]) -> String {
    if let Some(i) = elem.iter().position(|e| !e.is_empty()) {
        return clean_path(&elem[i..].join("/"));
    }
    String::new()
}

// path/filepath.Clean on Unix.
fn clean_path(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let bytes = path.as_bytes();
    let rooted = bytes[0] == b'/';
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut r = 0usize;
    let mut dotdot = 0usize;
    if rooted {
        out.push(b'/');
        r = 1;
        dotdot = 1;
    }
    while r < bytes.len() {
        if bytes[r] == b'/' || (bytes[r] == b'.' && (r + 1 == bytes.len() || bytes[r + 1] == b'/'))
        {
            r += 1;
        } else if bytes[r] == b'.'
            && r + 1 < bytes.len()
            && bytes[r + 1] == b'.'
            && (r + 2 == bytes.len() || bytes[r + 2] == b'/')
        {
            r += 2;
            if out.len() > dotdot {
                while out.len() > dotdot && out.last() != Some(&b'/') {
                    out.pop();
                }
                if out.len() > dotdot && out.last() == Some(&b'/') {
                    out.pop();
                }
            } else if !rooted {
                if !out.is_empty() {
                    out.push(b'/');
                }
                out.extend_from_slice(b"..");
                dotdot = out.len();
            }
        } else {
            if (rooted && out.len() != 1) || (!rooted && !out.is_empty()) {
                out.push(b'/');
            }
            while r < bytes.len() && bytes[r] != b'/' {
                out.push(bytes[r]);
                r += 1;
            }
        }
    }
    if out.is_empty() {
        out.push(b'.');
    }
    match String::from_utf8(out) {
        Ok(cleaned) => cleaned,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    }
}

// ---------------------------------------------------------------------------
// SHA-256 (crypto/sha256) and hex (encoding/hex) for the fingerprint.
// ---------------------------------------------------------------------------

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut message = Vec::with_capacity(data.len() + 72);
    message.extend_from_slice(data);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for block in message.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static N: AtomicU32 = AtomicU32::new(0);

    fn temp(tag: &str) -> std::path::PathBuf {
        let p = env::temp_dir().join(format!(
            "agent-core-rs-{}-{tag}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn sha256_vectors() {
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_encode(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            hex_encode(&sha256(&vec![b'a'; 1_000_000])),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn parse_cpu_model_cases() {
        let cases = [
            (
                "processor               : 0\ncpu model               : MIPS 24Kc V7.4\nBogoMIPS                : 452.19\nsystem type             : Atheros AR7161 rev 2\n",
                "MIPS 24Kc V7.4 / Atheros AR7161 rev 2",
            ),
            (
                "system type             : Broadcom BCM47xx\nprocessor               : 0\nBogoMIPS                : 296.11",
                "Broadcom BCM47xx",
            ),
            (
                "processor               : 0\ncpu model               : MIPS 34Kc V2.15\nBogoMIPS                : 300.00",
                "MIPS 34Kc V2.15",
            ),
            (
                "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Core(TM) i5-8250U CPU @ 1.60GHz\n",
                "",
            ),
            ("", ""),
            (
                "processor               : 0\ncpu model               :   MIPS 34Kc V2.15\nBogoMIPS                : 300.00",
                "MIPS 34Kc V2.15",
            ),
            (
                "processor               : 0\ncpu model               :\nBogoMIPS                : 300.00",
                "",
            ),
            ("cpu model: value\r\n", "value"),
            ("cpu model : value\n", "value"),
            ("x cpu model: value\n", ""),
        ];
        for (input, want) in cases {
            assert_eq!(parse_cpu_model(input.as_bytes()), want);
        }
    }

    #[test]
    fn join_and_clean_paths() {
        assert_eq!(
            join_go(&["/opt", "homebrew", "bin", ""]),
            "/opt/homebrew/bin"
        );
        assert_eq!(join_go(&["", "fingerprint"]), "fingerprint");
        assert_eq!(join_go(&["/", "fingerprint"]), "/fingerprint");
        assert_eq!(join_go(&["a/b/", "fingerprint"]), "a/b/fingerprint");
        assert_eq!(join_go(&[".", "fingerprint"]), "fingerprint");
        assert_eq!(join_go(&["/a/../b", "fingerprint"]), "/b/fingerprint");
        assert_eq!(clean_path(""), ".");
        assert_eq!(clean_path("a/./b//c/.."), "a/b");
    }

    #[test]
    fn fingerprint_file_roundtrip() {
        let dir = temp("fp");
        let dir_s = dir.to_string_lossy().into_owned();

        // Missing file plus dataDir generates and saves.
        let generated = get_fingerprint(dir_s.clone(), String::new(), String::new()).unwrap();
        assert_eq!(generated.len(), 48);
        assert!(generated.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(
            fs::read(dir.join("fingerprint")).unwrap(),
            generated.as_bytes()
        );

        // Saved value wins over host properties, trimmed of surrounding space.
        fs::write(dir.join("fingerprint"), b"  abc123  \n").unwrap();
        assert_eq!(
            get_fingerprint(dir_s.clone(), "h".into(), "c".into()).unwrap(),
            "abc123"
        );

        // Empty file means generate and overwrite.
        fs::write(dir.join("fingerprint"), b"").unwrap();
        assert_eq!(
            get_fingerprint(dir_s.clone(), "h".into(), "c".into()).unwrap(),
            generated
        );

        // Save overwrites exactly, with no newline added, 0644 on Unix.
        save_fingerprint(dir_s.clone(), "new-value".into()).unwrap();
        assert_eq!(fs::read(dir.join("fingerprint")).unwrap(), b"new-value");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join("fingerprint"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o644);
        }

        // Delete is idempotent and also removes an empty directory like os.Remove.
        delete_fingerprint(dir_s.clone()).unwrap();
        delete_fingerprint(dir_s.clone()).unwrap();
        assert!(fs::read(dir.join("fingerprint")).is_err());
        fs::create_dir(dir.join("fingerprint")).unwrap();
        delete_fingerprint(dir_s.clone()).unwrap();
        assert!(!dir.join("fingerprint").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_error_messages() {
        let dir = temp("err");
        let missing_parent = dir.join("missing").to_string_lossy().into_owned();
        let err = save_fingerprint(missing_parent.clone(), "x".into()).unwrap_err();
        assert_eq!(
            err,
            format!("open {missing_parent}/fingerprint: no such file or directory")
        );
        let nonempty = dir.join("busy");
        fs::create_dir_all(nonempty.join("fingerprint")).unwrap();
        fs::write(nonempty.join("fingerprint").join("x"), b"x").unwrap();
        let err = delete_fingerprint(nonempty.to_string_lossy().into_owned()).unwrap_err();
        assert!(
            err.ends_with("/busy/fingerprint: directory not empty"),
            "{err}"
        );
        // A file where the data dir should be: ENOTDIR is not "not exist".
        let file = dir.join("file");
        fs::write(&file, b"").unwrap();
        let err = delete_fingerprint(file.to_string_lossy().into_owned()).unwrap_err();
        assert!(err.ends_with("/file/fingerprint: not a directory"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_and_fallback() {
        assert_eq!(
            parse_ioreg_host_id(
                "  | \"IOPlatformUUID\" = \"87CE0EBD-9FD4-55B0-933F-783C7F8FB8A6\"\n"
            ),
            Some("87ce0ebd-9fd4-55b0-933f-783c7f8fb8a6".to_string())
        );
        assert_eq!(parse_ioreg_host_id("nothing here"), None);
        assert_eq!(lower_go("\u{130}stanbul"), "istanbul");
        assert_eq!(
            parse_ioreg_host_id("x \"IOPlatformUUID\" = \"A\" \" = \"B\""),
            None
        );
        // Host ID always wins on this macOS host and ignores hostname/cpuModel.
        let expected = hex_encode(&sha256(b"87ce0ebd-9fd4-55b0-933f-783c7f8fb8a6")[..24]);
        if host_id().as_deref() == Some("87ce0ebd-9fd4-55b0-933f-783c7f8fb8a6") {
            assert_eq!(
                get_fingerprint(String::new(), "h".into(), "c".into()).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn env_precedence() {
        let lookup = |key: &str| -> Option<String> {
            match key {
                "LISTEN" => Some("1.2.3.4:9090".into()),
                "PORT" => Some("7070".into()),
                "NETWORK" => None,
                _ => None,
            }
        };
        assert_eq!(get_address_with("", &lookup), "1.2.3.4:9090");
        assert_eq!(get_address_with("8080", &lookup), ":8080");
        assert_eq!(
            get_address_with("/tmp/beszel.sock", &lookup),
            "/tmp/beszel.sock"
        );
        assert_eq!(get_address_with("[::1]:1", &lookup), "[::1]:1");
        assert_eq!(get_network_with("8080", &lookup), "tcp");
        assert_eq!(get_network_with("/tmp/beszel.sock", &lookup), "unix");
        let empty_network = |key: &str| -> Option<String> {
            match key {
                "NETWORK" => Some(String::new()),
                _ => None,
            }
        };
        assert_eq!(get_network_with("/x", &empty_network), "unix");
        let unix_network = |key: &str| -> Option<String> {
            match key {
                "NETWORK" => Some("tcp4".into()),
                _ => None,
            }
        };
        assert_eq!(get_network_with("/x", &unix_network), "tcp4");
        let no_listen = |key: &str| -> Option<String> {
            match key {
                "LISTEN" => Some(String::new()),
                "PORT" => Some("7070".into()),
                _ => None,
            }
        };
        assert_eq!(get_address_with("", &no_listen), ":7070");
        let no_env = |_key: &str| -> Option<String> { None };
        assert_eq!(get_address_with("", &no_env), ":45876");
        assert_eq!(get_address_with("8080", &no_env), ":8080");
    }
}
