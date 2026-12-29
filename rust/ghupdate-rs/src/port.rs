//! The Rust port of `internal/ghupdate/`.
//!
//! Only the bridgeable exports are ported here: `ColorPrint` and `HandleSELinuxContext`.
//! `ColorPrintf` (variadic), `Update` (uses `Config`) and `FetchLatestRelease`
//! (uses `context.Context`) stay in Go.

#![forbid(unsafe_code)]

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write;
use std::process::ExitStatus;

const COLOR_YELLOW: &str = "\x1b[33m";
const COLOR_RESET: &str = "\x1b[0m";
const SELINUX_ENABLED_MESSAGE: &str = "SELinux is enabled; applying context…";

/// Port of `ColorPrint` (`internal/ghupdate/ghupdate.go:38`).
///
/// Go: `fmt.Println(color + text + colorReset)`. Writes the exact bytes plus one newline to
/// `stdout`, which the bridge forwards to the caller's stdout.
pub fn color_print(color: String, text: String, stdout: &mut String) -> Result<(), String> {
    stdout.push_str(&color);
    stdout.push_str(&text);
    stdout.push_str(COLOR_RESET);
    stdout.push('\n');
    Ok(())
}

/// Port of `HandleSELinuxContext` (`internal/ghupdate/selinux.go:10`).
pub fn handle_se_linux_context(path: String) -> Result<(), String> {
    let path_env = std::env::var_os("PATH");
    let execerr_dot_disabled = execerr_dot_disabled_from_env();
    let mut stdout = std::io::stdout().lock();
    handle_se_linux_context_with(
        &path,
        path_env.as_deref(),
        execerr_dot_disabled,
        &mut stdout,
    )
}

fn handle_se_linux_context_with(
    path: &str,
    path_env: Option<&OsStr>,
    execerr_dot_disabled: bool,
    stdout: &mut dyn Write,
) -> Result<(), String> {
    let Ok(getenforce) = look_path_in("getenforce", path_env, execerr_dot_disabled) else {
        // SELinux not enabled or getenforce not available.
        return Ok(());
    };
    let Ok(output) = output_command(&getenforce) else {
        // getenforce failed: SELinux is unavailable or disabled.
        return Ok(());
    };
    let state = String::from_utf8_lossy(&output);
    if state.trim() == "Disabled" {
        return Ok(());
    }

    let _ = write_color_line(COLOR_YELLOW, SELINUX_ENABLED_MESSAGE, stdout);

    // Try persistent context via semanage+restorecon.
    if try_semanage_restorecon_with(path, path_env, execerr_dot_disabled) {
        return Ok(());
    }

    // Fallback to temporary context via chcon.
    let chcon_path = match look_path_in("chcon", path_env, execerr_dot_disabled) {
        Ok(path) => path,
        Err(_) => {
            return Err("no SELinux tools available (semanage/restorecon or chcon)".to_string());
        }
    };
    if let Err(err) = status_command(&chcon_path, &["-t", "bin_t", path]) {
        return Err(format!("chcon failed: {err}"));
    }
    Ok(())
}

/// Port of `trySemanageRestorecon` (`internal/ghupdate/selinux.go:41`).
fn try_semanage_restorecon_with(
    path: &str,
    path_env: Option<&OsStr>,
    execerr_dot_disabled: bool,
) -> bool {
    let Ok(semanage_path) = look_path_in("semanage", path_env, execerr_dot_disabled) else {
        return false;
    };
    let Ok(restorecon_path) = look_path_in("restorecon", path_env, execerr_dot_disabled) else {
        return false;
    };

    // Add the fcontext rule; if it already exists, try to modify it instead.
    if status_command(&semanage_path, &["fcontext", "-a", "-t", "bin_t", path]).is_err()
        && status_command(&semanage_path, &["fcontext", "-m", "-t", "bin_t", path]).is_err()
    {
        return false;
    }

    // Apply the context with restorecon.
    if status_command(&restorecon_path, &["-v", path]).is_err() {
        return false;
    }
    true
}

fn write_color_line(color: &str, text: &str, stdout: &mut dyn Write) -> Result<(), String> {
    let mut line = String::new();
    color_print(color.to_string(), text.to_string(), &mut line)?;
    // Go's ColorPrint ignores the fmt.Println write error.
    let _ = stdout.write_all(line.as_bytes());
    Ok(())
}

/// Go `os/exec.LookPath` along `path_env`.
fn look_path_in(
    name: &str,
    path_env: Option<&OsStr>,
    execerr_dot_disabled: bool,
) -> Result<OsString, String> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(format!(
            "exec: \"{name}\": executable file not found in $PATH"
        ));
    }
    if name.contains('/') {
        let value = OsStr::new(name);
        if is_executable(value) {
            return Ok(OsString::from(name));
        }
        return Err(format!(
            "exec: \"{name}\": stat {name}: no such file or directory"
        ));
    }
    let Some(path_env) = path_env else {
        return Err(format!(
            "exec: \"{name}\": executable file not found in $PATH"
        ));
    };

    for dir in split_path_list(path_env) {
        let dir = if dir.is_empty() {
            OsString::from(".")
        } else {
            dir
        };
        let candidate = go_join(&dir, name);
        if !is_executable(&candidate) {
            continue;
        }
        if !path_is_abs(&candidate) && !execerr_dot_disabled {
            return Err(format!(
                "exec: \"{name}\": cannot run executable found relative to current directory"
            ));
        }
        return Ok(candidate);
    }
    Err(format!(
        "exec: \"{name}\": executable file not found in $PATH"
    ))
}

#[cfg(unix)]
fn split_path_list(path: &OsStr) -> Vec<OsString> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    let bytes = path.as_bytes();
    if bytes.is_empty() {
        return Vec::new();
    }
    bytes
        .split(|&byte| byte == b':')
        .map(|part| OsString::from_vec(part.to_vec()))
        .collect()
}

#[cfg(not(unix))]
fn split_path_list(path: &OsStr) -> Vec<OsString> {
    std::env::split_paths(path)
        .map(|part| part.into_os_string())
        .collect()
}

#[cfg(unix)]
fn go_join(dir: &OsStr, name: &str) -> OsString {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    let mut bytes = dir.as_bytes().to_vec();
    if !bytes.is_empty() {
        bytes.push(b'/');
    }
    bytes.extend_from_slice(name.as_bytes());
    OsString::from_vec(clean_path_bytes(&bytes))
}

#[cfg(not(unix))]
fn go_join(dir: &OsStr, name: &str) -> OsString {
    std::path::Path::new(dir).join(name).into_os_string()
}

/// Go `filepath.Clean` for slash-separated paths.
#[cfg(unix)]
fn clean_path_bytes(input: &[u8]) -> Vec<u8> {
    if input.is_empty() {
        return b".".to_vec();
    }
    let rooted = input[0] == b'/';
    let mut parts: Vec<&[u8]> = Vec::new();
    for part in input.split(|&byte| byte == b'/') {
        match part {
            b"" | b"." => {}
            b".." => {
                if let Some(last) = parts.last() {
                    if *last != b".." {
                        parts.pop();
                    } else if !rooted {
                        parts.push(part);
                    }
                } else if !rooted {
                    parts.push(part);
                }
            }
            _ => parts.push(part),
        }
    }
    let mut out = Vec::new();
    if rooted {
        out.push(b'/');
    }
    for (index, part) in parts.iter().enumerate() {
        if index > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(part);
    }
    if out.is_empty() {
        out.push(b'.');
    }
    out
}

#[cfg(unix)]
fn is_executable(path: &OsStr) -> bool {
    use std::os::unix::fs::PermissionsExt;

    match fs::metadata(path) {
        Ok(meta) => !meta.is_dir() && meta.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

#[cfg(not(unix))]
fn is_executable(path: &OsStr) -> bool {
    let _ = path;
    false
}

#[cfg(unix)]
fn path_is_abs(path: &OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt;

    path.as_bytes().first() == Some(&b'/')
}

#[cfg(not(unix))]
fn path_is_abs(path: &OsStr) -> bool {
    std::path::Path::new(path).is_absolute()
}

/// Go `internal/godebug`'s `execerrdot` setting from `GODEBUG`.
fn execerr_dot_disabled_from_env() -> bool {
    let Ok(godebug) = std::env::var("GODEBUG") else {
        return false;
    };
    let mut value: Option<&str> = None;
    for setting in godebug.split(',') {
        if let Some((key, val)) = setting.split_once('=')
            && key == "execerrdot"
        {
            value = Some(val);
        }
    }
    value == Some("0")
}

/// Runs a command like Go's `exec.Command(program, args...).Run()`/`Output()`.
fn run_command(
    program: &OsStr,
    args: &[&str],
    capture_stdout: bool,
) -> Result<(ExitStatus, Vec<u8>), String> {
    // SPAWNS: the original runs SELinux tools through os/exec
    let base = duct::cmd(program, args.iter().copied())
        .stdin_null()
        .unchecked();
    let expression = if capture_stdout {
        base.stdout_capture().stderr_capture()
    } else {
        base.stdout_null().stderr_null()
    };
    let handle = expression
        .start()
        .map_err(|err| spawn_error(program, &err))?;
    match handle.wait() {
        Ok(output) => {
            let status = output.status;
            let stdout = output.stdout.clone();
            if !status.success() {
                return Err(exit_status_error(&status));
            }
            Ok((status, stdout))
        }
        Err(err) => Err(err.to_string()),
    }
}

fn output_command(program: &OsStr) -> Result<Vec<u8>, String> {
    run_command(program, &[], true).map(|(_, stdout)| stdout)
}

fn status_command(program: &OsStr, args: &[&str]) -> Result<(), String> {
    run_command(program, args, false).map(|_| ())
}

fn spawn_error(program: &OsStr, err: &std::io::Error) -> String {
    let reason = match err.raw_os_error() {
        Some(code) => go_errno_text(code),
        None => err.to_string(),
    };
    format!("fork/exec {}: {reason}", program.to_string_lossy())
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
        21 => "is a directory",
        22 => "invalid argument",
        26 => "text file busy",
        _ => return format!("errno {code}"),
    };
    text.to_string()
}

/// Go `ExitError.Error()` (`os.ProcessState.String()`).
fn exit_status_error(status: &ExitStatus) -> String {
    if let Some(code) = status.code() {
        return format!("exit status {code}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;

        if let Some(signal) = status.signal() {
            return match signal_name(signal) {
                Some(name) => format!("signal: {name}"),
                None => format!("signal: signal {signal}"),
            };
        }
    }
    "exit status 1".to_string()
}

/// Go `syscall.Signal.String()` names.
#[cfg(target_os = "linux")]
fn signal_name(signal: i32) -> Option<&'static str> {
    Some(match signal {
        1 => "hangup",
        2 => "interrupt",
        3 => "quit",
        4 => "illegal instruction",
        5 => "trace/breakpoint trap",
        6 => "aborted",
        7 => "bus error",
        8 => "floating point exception",
        9 => "killed",
        10 => "user defined signal 1",
        11 => "segmentation fault",
        12 => "user defined signal 2",
        13 => "broken pipe",
        14 => "alarm clock",
        15 => "terminated",
        16 => "stack fault",
        17 => "child exited",
        18 => "continued",
        19 => "stopped (signal)",
        20 => "stopped",
        21 => "stopped (tty input)",
        22 => "stopped (tty output)",
        23 => "urgent I/O condition",
        24 => "CPU time limit exceeded",
        25 => "file size limit exceeded",
        26 => "virtual timer expired",
        27 => "profiling timer expired",
        28 => "window changed",
        29 => "I/O possible",
        30 => "power failure",
        31 => "bad system call",
        _ => return None,
    })
}

/// Go `syscall.Signal.String()` names.
#[cfg(any(target_os = "macos", target_os = "ios"))]
fn signal_name(signal: i32) -> Option<&'static str> {
    Some(match signal {
        1 => "hangup",
        2 => "interrupt",
        3 => "quit",
        4 => "illegal instruction",
        5 => "trace/BPT trap",
        6 => "abort trap",
        7 => "EMT trap",
        8 => "floating point exception",
        9 => "killed",
        10 => "bus error",
        11 => "segmentation fault",
        12 => "bad system call",
        13 => "broken pipe",
        14 => "alarm clock",
        15 => "terminated",
        16 => "urgent I/O condition",
        17 => "suspended (signal)",
        18 => "suspended",
        19 => "continued",
        20 => "child exited",
        21 => "stopped (tty input)",
        22 => "stopped (tty output)",
        23 => "I/O possible",
        24 => "cputime limit exceeded",
        25 => "filesize limit exceeded",
        26 => "virtual timer expired",
        27 => "profiling timer expired",
        28 => "window size changes",
        29 => "information request",
        30 => "user defined signal 1",
        31 => "user defined signal 2",
        _ => return None,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
fn signal_name(signal: i32) -> Option<&'static str> {
    let _ = signal;
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Component, Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT_TEMP: AtomicUsize = AtomicUsize::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let id = NEXT_TEMP.fetch_add(1, Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("ghupdate-rs-{label}-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn relative_path(base: &Path, target: &Path) -> PathBuf {
        let base_parts: Vec<_> = base.components().collect();
        let target_parts: Vec<_> = target.components().collect();
        let common = base_parts
            .iter()
            .zip(&target_parts)
            .take_while(|(a, b)| a == b)
            .count();
        let mut out = PathBuf::new();
        for part in &base_parts[common..] {
            if matches!(part, Component::Normal(_)) {
                out.push("..");
            }
        }
        for part in &target_parts[common..] {
            out.push(part.as_os_str());
        }
        out
    }

    #[cfg(unix)]
    fn write_script(dir: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write script");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod script");
        path
    }

    #[test]
    fn color_print_matches_fmt_println() {
        let mut out = String::new();
        color_print("\x1b[33m".to_string(), "hello".to_string(), &mut out).expect("print");
        assert_eq!(out, "\x1b[33mhello\x1b[0m\n");

        let mut empty = String::new();
        color_print(String::new(), String::new(), &mut empty).expect("print");
        assert_eq!(empty, "\x1b[0m\n");

        let mut unicode = String::new();
        color_print("c".to_string(), "héllo…\nline".to_string(), &mut unicode).expect("print");
        assert_eq!(unicode, "chéllo…\nline\x1b[0m\n");
    }

    #[cfg(unix)]
    #[test]
    fn look_path_finds_executable_and_skips_non_executables() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("lookpath");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        let non_exec = bin_dir.join("tool");
        fs::write(&non_exec, "no").expect("write non-exec");
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).expect("chmod");
        fs::create_dir_all(bin_dir.join("dir-tool")).expect("dir tool");

        let path_env = OsString::from(format!("{}:{}", dir.display(), bin_dir.display()));
        assert!(look_path_in("tool", Some(&path_env), false).is_err());

        let tool = write_script(&bin_dir, "tool", "exit 0");
        let found = look_path_in("tool", Some(&path_env), false).expect("found");
        assert_eq!(found, tool.into_os_string());

        let missing = look_path_in("absent", Some(&path_env), false);
        assert_eq!(
            missing.expect_err("missing"),
            "exec: \"absent\": executable file not found in $PATH"
        );
        let empty_path = look_path_in("absent", Some(OsStr::new("")), false);
        assert!(empty_path.is_err());
        let no_path = look_path_in("absent", None, false);
        assert!(no_path.is_err());

        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn look_path_rejects_relative_candidates_unless_godebug_allows() {
        let dir = temp_dir("dotpath");
        let _script = write_script(&dir, "reltool", "exit 0");
        let cwd = std::env::current_dir().expect("cwd");
        let relative = relative_path(&cwd, &dir);
        let path_env = relative.into_os_string();
        let denied = look_path_in("reltool", Some(&path_env), false);
        assert_eq!(
            denied.expect_err("relative"),
            "exec: \"reltool\": cannot run executable found relative to current directory"
        );
        let allowed = look_path_in("reltool", Some(&path_env), true).expect("allowed");
        assert!(Path::new(&allowed).is_relative());
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn clean_and_join_match_filepath() {
        assert_eq!(clean_path_bytes(b""), b".");
        assert_eq!(clean_path_bytes(b"/"), b"/");
        assert_eq!(clean_path_bytes(b"//a///b/."), b"/a/b");
        assert_eq!(clean_path_bytes(b"a/../b"), b"b");
        assert_eq!(clean_path_bytes(b"../a"), b"../a");
        assert_eq!(clean_path_bytes(b"/../../a"), b"/a");
        let joined = go_join(OsStr::new("/usr/bin/"), "chcon");
        assert_eq!(joined, OsString::from("/usr/bin/chcon"));
        let dot = go_join(OsStr::new("."), "chcon");
        assert_eq!(dot, OsString::from("chcon"));
    }

    #[cfg(unix)]
    #[test]
    fn missing_getenforce_is_a_noop() {
        let dir = temp_dir("noget");
        let path_env = dir.clone().into_os_string();
        let mut stdout = Vec::new();
        let result = handle_se_linux_context_with("/any/path", Some(&path_env), false, &mut stdout);
        assert!(result.is_ok());
        assert!(stdout.is_empty());
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn disabled_selinux_returns_without_printing() {
        let dir = temp_dir("disabled");
        write_script(&dir, "getenforce", "printf 'Disabled\\n'");
        let path_env = dir.clone().into_os_string();
        let mut stdout = Vec::new();
        let result =
            handle_se_linux_context_with("/some path/binary", Some(&path_env), false, &mut stdout);
        assert!(result.is_ok());
        assert!(stdout.is_empty());
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn failing_getenforce_is_a_noop() {
        let dir = temp_dir("failing-get");
        write_script(&dir, "getenforce", "printf 'Enforcing\\n'; exit 1");
        let path_env = dir.clone().into_os_string();
        let mut stdout = Vec::new();
        let result =
            handle_se_linux_context_with("/some/path", Some(&path_env), false, &mut stdout);
        assert!(result.is_ok());
        assert!(stdout.is_empty());
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn semanage_and_restorecon_are_used_when_available() {
        let dir = temp_dir("semanage");
        let log = dir.join("log");
        let log_q = log.display().to_string();
        write_script(&dir, "getenforce", "printf 'Enforcing\\n'");
        write_script(
            &dir,
            "semanage",
            &format!("printf 'semanage %s\\n' \"$*\" >> '{log_q}'"),
        );
        write_script(
            &dir,
            "restorecon",
            &format!("printf 'restorecon %s\\n' \"$*\" >> '{log_q}'"),
        );
        write_script(&dir, "chcon", "exit 9");
        let path_env = dir.clone().into_os_string();
        let path = "/opt/bin/my 'quoted' ünicode path";
        let mut stdout = Vec::new();
        let result = handle_se_linux_context_with(path, Some(&path_env), false, &mut stdout);
        assert!(result.is_ok());
        assert_eq!(
            String::from_utf8(stdout).expect("utf8"),
            "\x1b[33mSELinux is enabled; applying context…\x1b[0m\n"
        );
        let calls = fs::read_to_string(&log).expect("log");
        assert_eq!(
            calls,
            format!("semanage fcontext -a -t bin_t {path}\nrestorecon -v {path}\n")
        );
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn semanage_modify_fallback_and_chcon_fallback() {
        let dir = temp_dir("fallback");
        let log = dir.join("log");
        let log_q = log.display().to_string();
        write_script(&dir, "getenforce", "printf 'Enforcing\\n'");
        write_script(
            &dir,
            "semanage",
            &format!(
                "printf 'semanage %s\\n' \"$*\" >> '{log_q}'\n\
                 case \"$2\" in -a) exit 1 ;; esac"
            ),
        );
        write_script(
            &dir,
            "restorecon",
            &format!("printf 'restorecon %s\\n' \"$*\" >> '{log_q}'"),
        );
        let path_env = dir.clone().into_os_string();
        let mut stdout = Vec::new();
        let result = handle_se_linux_context_with("/bin/app", Some(&path_env), false, &mut stdout);
        assert!(result.is_ok());
        let calls = fs::read_to_string(&log).expect("log");
        assert_eq!(
            calls,
            "semanage fcontext -a -t bin_t /bin/app\nsemanage fcontext -m -t bin_t /bin/app\nrestorecon -v /bin/app\n"
        );

        // Both semanage operations fail: fall back to chcon.
        fs::write(&log, "").expect("clear log");
        write_script(
            &dir,
            "semanage",
            &format!("printf 'semanage %s\\n' \"$*\" >> '{log_q}'\nexit 1"),
        );
        write_script(
            &dir,
            "chcon",
            &format!("printf 'chcon %s\\n' \"$*\" >> '{log_q}'"),
        );
        let mut stdout = Vec::new();
        let result = handle_se_linux_context_with("/bin/app", Some(&path_env), false, &mut stdout);
        assert!(result.is_ok());
        let calls = fs::read_to_string(&log).expect("log");
        assert_eq!(
            calls,
            "semanage fcontext -a -t bin_t /bin/app\nsemanage fcontext -m -t bin_t /bin/app\nchcon -t bin_t /bin/app\n"
        );
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn chcon_error_and_missing_tools_errors_match_go() {
        let dir = temp_dir("errors");
        write_script(&dir, "getenforce", "printf 'Permissive\\n'");
        let path_env = dir.clone().into_os_string();
        let mut stdout = Vec::new();
        let result = handle_se_linux_context_with("/bin/app", Some(&path_env), false, &mut stdout);
        assert_eq!(
            result.expect_err("no tools"),
            "no SELinux tools available (semanage/restorecon or chcon)"
        );

        write_script(&dir, "chcon", "exit 7");
        let mut stdout = Vec::new();
        let result = handle_se_linux_context_with("/bin/app", Some(&path_env), false, &mut stdout);
        assert_eq!(result.expect_err("chcon"), "chcon failed: exit status 7");

        // A failing command in place of semanage triggers both attempts then chcon.
        write_script(&dir, "semanage", "exit 3");
        write_script(&dir, "restorecon", "exit 0");
        write_script(&dir, "chcon", "exit 0");
        let mut stdout = Vec::new();
        let result = handle_se_linux_context_with("/bin/app", Some(&path_env), false, &mut stdout);
        assert!(result.is_ok());
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn missing_executable_spawn_error_matches_go() {
        let missing = OsStr::new("/nonexistent/ghupdate-rs-command");
        let err = status_command(missing, &["arg"]).expect_err("spawn");
        assert_eq!(
            err,
            "fork/exec /nonexistent/ghupdate-rs-command: no such file or directory"
        );
    }

    #[cfg(unix)]
    #[test]
    fn running_script_receives_arguments_without_shell_expansion() {
        let dir = temp_dir("args");
        let log = dir.join("log");
        let log_q = log.display().to_string();
        let script = write_script(
            &dir,
            "logger",
            &format!("printf '%s\\n' \"$*\" >> '{log_q}'"),
        );
        let path = "/tmp/a b 'c' \"d\" ünicode";
        status_command(script.as_os_str(), &["-t", "bin_t", path]).expect("run");
        let calls = fs::read_to_string(&log).expect("log");
        assert_eq!(calls, format!("-t bin_t {path}\n"));
        fs::remove_dir_all(&dir).expect("cleanup");
    }
}
