//! The Rust port of `agent/utils/` (the general helpers in `utils.go`).
//!
//! The Linux-only cgroup helpers in `cgroup_linux.go` are not part of the
//! bridge on this host and are not included here.

#![forbid(unsafe_code)]

use std::env;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::path::Path;

use serde_json::json;

/// Port of `BytesToMegabytes` (`agent/utils/utils.go:25`).
pub fn bytes_to_megabytes(b: f64) -> Result<f64, String> {
    two_decimals(b / 1_048_576.0)
}

/// Port of `BytesToGigabytes` (`agent/utils/utils.go:30`).
pub fn bytes_to_gigabytes(b: u64) -> Result<f64, String> {
    two_decimals(b as f64 / 1_073_741_824.0)
}

/// Port of `TwoDecimals` (`agent/utils/utils.go:35`).
pub fn two_decimals(value: f64) -> Result<f64, String> {
    Ok((value * 100.0).round() / 100.0)
}

/// Port of `ReadStringFile` (`agent/utils/utils.go:45`).
pub fn read_string_file(path: String) -> Result<String, String> {
    Ok(read_string_file_ok_inner(&path).0)
}

/// Port of `ReadStringFileOK` (`agent/utils/utils.go:51`).
pub fn read_string_file_ok(path: String) -> Result<serde_json::Value, String> {
    let (content, ok) = read_string_file_ok_inner(&path);
    Ok(json!([content, ok]))
}

/// Port of `ReadStringFileLimited` (`agent/utils/utils.go:61`).
pub fn read_string_file_limited(path: String, max_size: i64) -> Result<String, String> {
    let mut file = open_go(&path)?;
    // Go makes the slice after opening, and panics on a negative or huge size;
    // return an error so the port never cancels a call through a Rust panic.
    let Ok(max) = usize::try_from(max_size) else {
        return Err("makeslice: len out of range".to_string());
    };
    let mut buf: Vec<u8> = Vec::new();
    if buf.try_reserve_exact(max).is_err() {
        return Err("runtime: out of memory".to_string());
    }
    buf.resize(max, 0);
    let n = match file.read(&mut buf) {
        Ok(n) => n,
        Err(err) => return Err(path_error("read", &path, &go_errno(&err))),
    };
    Ok(trim_space_go(&decode_go_string(&buf[..n])))
}

/// Port of `FileExists` (`agent/utils/utils.go:80`).
pub fn file_exists(path: String) -> Result<bool, String> {
    Ok(stat_go(&path).is_ok())
}

/// Port of `ReadUintFile` (`agent/utils/utils.go:86`).
pub fn read_uint_file(path: String) -> Result<serde_json::Value, String> {
    let (raw, ok) = read_string_file_ok_inner(&path);
    if !ok {
        return Ok(json!([0, false]));
    }
    match parse_uint64_decimal(&raw) {
        Some(value) => Ok(json!([value, true])),
        None => Ok(json!([0, false])),
    }
}

/// Port of `LookPathHomebrew` (`agent/utils/utils.go:99`).
pub fn look_path_homebrew(file: String) -> Result<String, String> {
    match look_path(&file) {
        Ok(found) => Ok(found),
        Err(look_err) => {
            #[cfg(target_os = "macos")]
            let homebrew_path = Some(join_go(&["/opt", "homebrew", "bin", &file]));
            #[cfg(target_os = "linux")]
            let homebrew_path = Some(join_go(&["/home", "linuxbrew", ".linuxbrew", "bin", &file]));
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            let homebrew_path: Option<String> = None;
            if let Some(path) = homebrew_path
                && stat_go(&path).is_ok()
            {
                return Ok(path);
            }
            Err(look_err)
        }
    }
}

fn read_string_file_ok_inner(path: &str) -> (String, bool) {
    match read_all_go(path) {
        Some(bytes) => (trim_space_go(&decode_go_string(&bytes)), true),
        None => (String::new(), false),
    }
}

fn read_all_go(path: &str) -> Option<Vec<u8>> {
    let mut file = open_go(path).ok()?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

// Go's strings.TrimSpace uses unicode.IsSpace: the same set as Rust's trim.
fn trim_space_go(s: &str) -> String {
    s.trim().to_string()
}

// Decodes bytes as Go's JSON encoder treats a Go string: one U+FFFD per
// invalid UTF-8 byte.
fn decode_go_string(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match std::str::from_utf8(&bytes[i..]) {
            Ok(valid) => {
                out.push_str(valid);
                break;
            }
            Err(err) => {
                let n = err.valid_up_to();
                if let Ok(valid) = std::str::from_utf8(&bytes[i..i + n]) {
                    out.push_str(valid);
                }
                i += n;
                if i < bytes.len() {
                    out.push('\u{fffd}');
                    i += 1;
                }
            }
        }
    }
    out
}

fn open_go(path: &str) -> Result<File, String> {
    if path.contains('\0') {
        return Err(path_error("open", path, "invalid argument"));
    }
    File::open(Path::new(path)).map_err(|err| path_error("open", path, &go_errno(&err)))
}

fn stat_go(path: &str) -> Result<fs::Metadata, String> {
    if path.contains('\0') {
        return Err(path_error("stat", path, "invalid argument"));
    }
    fs::metadata(Path::new(path)).map_err(|err| path_error("stat", path, &go_errno(&err)))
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
        9 => "bad file descriptor",
        11 if cfg!(target_os = "linux") => "resource temporarily unavailable",
        12 => "cannot allocate memory",
        13 => "permission denied",
        14 => "bad address",
        16 => "resource busy",
        17 => "file exists",
        20 => "not a directory",
        21 => "is a directory",
        22 => "invalid argument",
        23 => "too many open files in system",
        24 => "too many open files",
        28 => "no space left on device",
        29 => "illegal seek",
        30 => "read-only file system",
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

fn parse_uint64_decimal(s: &str) -> Option<u64> {
    // strconv.ParseUint(s, 10, 64): no sign or underscores, ASCII digits only.
    if s.is_empty() {
        return None;
    }
    let mut n: u64 = 0;
    for b in s.bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(n)
}

fn look_path(file: &str) -> Result<String, String> {
    if matches!(file, "" | "." | "..") {
        return Err(look_path_error(file, "executable file not found in $PATH"));
    }
    if file.contains('/') {
        return match find_executable(file) {
            Ok(()) => Ok(file.to_string()),
            Err(err) => Err(look_path_error(file, &err)),
        };
    }
    let path_env = env::var_os("PATH")
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !path_env.is_empty() {
        for dir in path_env.split(':') {
            let dir = if dir.is_empty() { "." } else { dir };
            let candidate = join_go(&[dir, file]);
            if find_executable(&candidate).is_ok() {
                if !candidate.starts_with('/') {
                    if godebug_execerrdot_disabled() {
                        return Ok(candidate);
                    }
                    return Err(look_path_error(
                        file,
                        "cannot run executable found relative to current directory",
                    ));
                }
                return Ok(candidate);
            }
        }
    }
    Err(look_path_error(file, "executable file not found in $PATH"))
}

fn look_path_error(file: &str, err: &str) -> String {
    format!("exec: {}: {err}", quote_go(file))
}

fn godebug_execerrdot_disabled() -> bool {
    let mut disabled = false;
    let godebug = env::var_os("GODEBUG")
        .map(|v| v.to_string_lossy().into_owned())
        .unwrap_or_default();
    for setting in godebug.split(',') {
        if let Some(value) = setting.strip_prefix("execerrdot=") {
            disabled = value == "0";
        }
    }
    disabled
}

fn find_executable(file: &str) -> Result<(), String> {
    let meta = stat_go(file)?;
    let mode = file_mode(&meta);
    if meta.is_dir() {
        return Err("is a directory".to_string());
    }
    #[cfg(unix)]
    {
        use nix::errno::Errno;
        use nix::fcntl::{AT_FDCWD, AtFlags};
        use nix::unistd::{AccessFlags, faccessat};
        // Go 1.27: unix.Eaccess -> faccessat(AT_FDCWD, path, X_OK, AT_EACCESS),
        // falling back to mode bits for ENOSYS/EPERM.
        let check = faccessat(
            AT_FDCWD,
            Path::new(file),
            AccessFlags::X_OK,
            AtFlags::AT_EACCESS,
        );
        match check {
            Ok(()) => Ok(()),
            Err(errno) if errno == Errno::ENOSYS || errno == Errno::EPERM => {
                fallback_mode_check(mode)
            }
            Err(errno) => Err(errno_string(errno as i32)),
        }
    }
    #[cfg(not(unix))]
    {
        fallback_mode_check(mode)
    }
}

fn fallback_mode_check(mode: u32) -> Result<(), String> {
    if mode & 0o111 != 0 {
        return Ok(());
    }
    Err("permission denied".to_string())
}

#[cfg(unix)]
fn file_mode(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode()
}

#[cfg(not(unix))]
fn file_mode(meta: &fs::Metadata) -> u32 {
    if meta.permissions().readonly() {
        0
    } else {
        0o111
    }
}

// path/filepath.Join on Unix: drop leading empty elements, join with "/", Clean.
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

// strconv.Quote, used by os/exec.Error.
fn quote_go(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        append_escaped_rune(&mut out, ch);
    }
    out.push('"');
    out
}

fn append_escaped_rune(out: &mut String, r: char) {
    if r == '"' || r == '\\' {
        out.push('\\');
        out.push(r);
        return;
    }
    if go_is_print(r) {
        out.push(r);
        return;
    }
    match r {
        '\u{0007}' => out.push_str("\\a"),
        '\u{0008}' => out.push_str("\\b"),
        '\u{000c}' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\u{000b}' => out.push_str("\\v"),
        _ => {
            let code = r as u32;
            if code < 0x20 || code == 0x7f {
                out.push_str(&format!("\\x{code:02x}"));
            } else if code < 0x10000 {
                out.push_str(&format!("\\u{code:04x}"));
            } else {
                out.push_str(&format!("\\U{code:08x}"));
            }
        }
    }
}

// strconv.IsPrint: Unicode L, M, N, P, S plus ASCII space.
fn go_is_print(r: char) -> bool {
    let first = unicode_general_category::get_general_category(r)
        .abbreviation()
        .as_bytes()[0];
    r == ' ' || matches!(first, b'L' | b'M' | b'N' | b'P' | b'S')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static N: AtomicU32 = AtomicU32::new(0);

    fn temp(tag: &str) -> std::path::PathBuf {
        let p = env::temp_dir().join(format!(
            "agent-utils-rs-{}-{tag}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn write(dir: &Path, name: &str, data: &[u8]) -> String {
        let p = dir.join(name);
        fs::write(&p, data).unwrap();
        p.to_string_lossy().into_owned()
    }

    #[test]
    fn rounding_helpers() {
        assert_eq!(two_decimals(1.234).unwrap(), 1.23);
        assert_eq!(two_decimals(1.235).unwrap(), 1.24);
        assert_eq!(two_decimals(-1.235).unwrap(), -1.24);
        assert_eq!(two_decimals(123.456).unwrap(), 123.46);
        assert_eq!(two_decimals(0.0).unwrap(), 0.0);
        assert!(two_decimals(f64::NAN).unwrap().is_nan());
        assert_eq!(two_decimals(f64::INFINITY).unwrap(), f64::INFINITY);
        assert_eq!(two_decimals(-1e308 * 100.0).unwrap(), f64::NEG_INFINITY);
        assert_eq!(bytes_to_megabytes(1_048_576.0).unwrap(), 1.0);
        assert_eq!(bytes_to_megabytes(524_288.0).unwrap(), 0.5);
        assert_eq!(bytes_to_megabytes(1_073_741_824.0).unwrap(), 1024.0);
        assert_eq!(bytes_to_gigabytes(1_073_741_824).unwrap(), 1.0);
        assert_eq!(bytes_to_gigabytes(536_870_912).unwrap(), 0.5);
        assert_eq!(bytes_to_gigabytes(2_147_483_648).unwrap(), 2.0);
    }

    #[test]
    fn uint_parsing_and_files() {
        assert_eq!(parse_uint64_decimal("0"), Some(0));
        assert_eq!(parse_uint64_decimal("18446744073709551615"), Some(u64::MAX));
        assert_eq!(parse_uint64_decimal("18446744073709551616"), None);
        assert_eq!(parse_uint64_decimal(""), None);
        assert_eq!(parse_uint64_decimal("+1"), None);
        assert_eq!(parse_uint64_decimal("-1"), None);
        assert_eq!(parse_uint64_decimal("1_0"), None);
        assert_eq!(parse_uint64_decimal("abc"), None);

        let dir = temp("files");
        let path = write(&dir, "u", b" 12345\n");
        assert!(file_exists(path.clone()).unwrap());
        assert_eq!(read_uint_file(path.clone()).unwrap(), json!([12345, true]));
        assert_eq!(read_string_file(path.clone()).unwrap(), "12345");
        assert_eq!(read_string_file_ok(path).unwrap(), json!(["12345", true]));
        let bad = write(&dir, "bad", b"18446744073709551616");
        assert_eq!(read_uint_file(bad).unwrap(), json!([0, false]));
        let missing = dir.join("missing").to_string_lossy().into_owned();
        assert!(!file_exists(missing.clone()).unwrap());
        assert_eq!(read_string_file(missing.clone()).unwrap(), "");
        assert_eq!(
            read_string_file_ok(missing.clone()).unwrap(),
            json!(["", false])
        );
        assert_eq!(read_uint_file(missing.clone()).unwrap(), json!([0, false]));
        assert_eq!(
            read_string_file_limited(missing.clone(), 4),
            Err(format!("open {missing}: no such file or directory"))
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn limited_reads() {
        let dir = temp("limited");
        let path = write(&dir, "t", b"  hello world  ");
        assert_eq!(read_string_file_limited(path.clone(), 7).unwrap(), "hello");
        assert_eq!(
            read_string_file_limited(path.clone(), 100).unwrap(),
            "hello world"
        );
        assert_eq!(read_string_file_limited(path.clone(), 0).unwrap(), "");
        assert_eq!(
            read_string_file_limited(path, -1),
            Err("makeslice: len out of range".to_string())
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn quoting_and_paths() {
        assert_eq!(quote_go("\u{feff}bom\n"), "\"\\ufeffbom\\n\"");
        assert_eq!(quote_go("tab\tsep"), "\"tab\\tsep\"");
        assert_eq!(quote_go("e\u{301}"), "\"e\u{301}\"");
        assert_eq!(quote_go("a\u{a0}b"), "\"a\\u00a0b\"");
        assert_eq!(quote_go("a\x00\x7fb"), "\"a\\x00\\x7fb\"");
        assert_eq!(quote_go("😀"), "\"😀\"");
        assert_eq!(quote_go("\u{378}"), "\"\\u0378\"");
        assert_eq!(quote_go("a\u{378}b"), "\"a\\u0378b\"");
        assert_eq!(quote_go("a\u{200d}b"), "\"a\\u200db\"");
        assert_eq!(clean_path("/opt/../homebrew/bin/"), "/homebrew/bin");
        assert_eq!(clean_path(""), ".");
        assert_eq!(clean_path("a/./b//c/.."), "a/b");
        assert_eq!(
            join_go(&["/opt", "homebrew", "bin", ""]),
            "/opt/homebrew/bin"
        );
        assert_eq!(
            join_go(&["/opt", "homebrew", "bin", "../x"]),
            "/opt/homebrew/x"
        );
    }

    #[test]
    fn look_path_edges() {
        let name = "definitely-not-a-real-executable-xyz";
        assert_eq!(
            look_path_homebrew(name.to_string()),
            Err(format!(
                "exec: \"{name}\": executable file not found in $PATH"
            ))
        );
        assert_eq!(
            look_path_homebrew("line1\nline2".to_string()),
            Err("exec: \"line1\\nline2\": executable file not found in $PATH".to_string())
        );
        let dir = temp("look");
        let exe = write(&dir, "tool", b"#!/bin/sh\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert_eq!(look_path_homebrew(exe.clone()).unwrap(), exe);
        let plain = write(&dir, "plain", b"x");
        assert_eq!(
            look_path_homebrew(plain.clone()),
            Err(format!("exec: {}: permission denied", quote_go(&plain)))
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Execute bits for "other" only: the owner's access(X_OK) fails,
            // even though a mode-bit check would have accepted it.
            let other_exec = write(&dir, "other_exec", b"x");
            fs::set_permissions(&other_exec, fs::Permissions::from_mode(0o001)).unwrap();
            let probe = write(&dir, "probe", b"");
            fs::set_permissions(&probe, fs::Permissions::from_mode(0o000)).unwrap();
            let is_root =
                nix::unistd::access(Path::new(&probe), nix::unistd::AccessFlags::R_OK).is_ok();
            if !is_root {
                assert_eq!(
                    look_path_homebrew(other_exec.clone()),
                    Err(format!(
                        "exec: {}: permission denied",
                        quote_go(&other_exec)
                    ))
                );
            }
            let owner_exec = write(&dir, "owner_exec", b"x");
            fs::set_permissions(&owner_exec, fs::Permissions::from_mode(0o500)).unwrap();
            assert_eq!(look_path_homebrew(owner_exec.clone()).unwrap(), owner_exec);
        }
        let missing = format!("{}/nope", dir.to_string_lossy());
        assert_eq!(
            look_path_homebrew(missing.clone()),
            Err(format!(
                "exec: \"{missing}\": stat {missing}: no such file or directory"
            ))
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
