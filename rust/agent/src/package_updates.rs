//! Package update detection, ported from `agent/package_updates.go`.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::cbor::Cbor;

const DEFAULT_INTERVAL_SECS: u64 = 3600;
const PACMAN_SYNC_INTERVAL: Duration = Duration::from_secs(12 * 3600);
const XBPS_SYNC_INTERVAL: Duration = Duration::from_secs(12 * 3600);

#[derive(Debug, Clone, Default, PartialEq)]
pub struct PackageUpdate {
    pub name: String,
    pub current: String,
    pub available: String,
    pub security: bool,
    pub phased: bool,
}

#[derive(Debug, Clone, Default)]
pub struct PackageUpdates {
    pub manager: String,
    pub checked_at: i64,
    pub security_known: bool,
    pub packages: Vec<PackageUpdate>,
}

impl PackageUpdates {
    pub fn to_cbor(&self) -> Cbor {
        let mut entries = Vec::new();
        if !self.manager.is_empty() {
            entries.push((0, Cbor::Text(self.manager.clone())));
        }
        if self.checked_at != 0 {
            entries.push((1, Cbor::Int(self.checked_at)));
        }
        if self.security_known {
            entries.push((2, Cbor::Bool(true)));
        }
        let packages = self
            .packages
            .iter()
            .map(|pkg| {
                let mut p = vec![
                    (0, Cbor::Text(pkg.name.clone())),
                    (2, Cbor::Text(pkg.available.clone())),
                ];
                if !pkg.current.is_empty() {
                    p.push((1, Cbor::Text(pkg.current.clone())));
                }
                if pkg.security {
                    p.push((3, Cbor::Bool(true)));
                }
                if pkg.phased {
                    p.push((4, Cbor::Bool(true)));
                }
                Cbor::map(p)
            })
            .collect();
        entries.push((3, Cbor::Array(packages)));
        Cbor::map(entries)
    }
}

#[derive(Debug, Clone, Default)]
struct CheckResult {
    counts: Vec<u16>,
    packages: Vec<PackageUpdate>,
    security_known: bool,
}

struct Inner {
    name: &'static str,
    kind: Kind,
    interval: Duration,
    counts: Vec<u16>,
    packages: Vec<PackageUpdate>,
    security_known: bool,
    checked_at: Option<i64>,
    running: bool,
}

#[derive(Clone)]
enum Kind {
    Apt,
    Dnf {
        data_dir: String,
    },
    Zypper {
        data_dir: String,
    },
    Pacman {
        data_dir: String,
        last_sync: Arc<Mutex<Option<Instant>>>,
    },
    Apk,
    Xbps {
        last_sync: Arc<Mutex<Option<Instant>>>,
        synced: Arc<Mutex<Vec<PackageUpdate>>>,
    },
}

#[derive(Clone)]
pub struct PackageUpdatesManager {
    inner: Arc<Mutex<Inner>>,
}

impl PackageUpdatesManager {
    pub fn new(data_dir: &str) -> Option<Self> {
        if !cfg!(target_os = "linux") || running_in_container() {
            return None;
        }
        let interval = package_updates_interval()?;
        let (name, kind) = detect_package_manager(data_dir)?;
        Some(Self {
            inner: Arc::new(Mutex::new(Inner {
                name,
                kind,
                interval,
                counts: Vec::new(),
                packages: Vec::new(),
                security_known: false,
                checked_at: None,
                running: false,
            })),
        })
    }

    pub fn get_counts(&self) -> Vec<u16> {
        let should_refresh = {
            let Ok(mut inner) = self.inner.lock() else {
                return Vec::new();
            };
            let stale = match inner.checked_at {
                None => true,
                Some(at) => {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    now - at >= inner.interval.as_secs() as i64
                }
            };
            if !inner.running && stale {
                inner.running = true;
                true
            } else {
                false
            }
        };
        if should_refresh {
            let inner = self.inner.clone();
            tokio::spawn(async move {
                let (kind, name) = {
                    let Ok(guard) = inner.lock() else {
                        return;
                    };
                    (guard.kind.clone(), guard.name)
                };
                let result = tokio::task::spawn_blocking(move || run_check(&kind))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or_default();
                let checked_at = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                if let Ok(mut guard) = inner.lock() {
                    guard.counts = result.counts;
                    guard.packages = result.packages;
                    guard.security_known = result.security_known;
                    guard.checked_at = Some(checked_at);
                    guard.running = false;
                    guard.name = name;
                }
            });
        }
        self.inner
            .lock()
            .map(|inner| inner.counts.clone())
            .unwrap_or_default()
    }

    pub fn list(&self) -> PackageUpdates {
        let Ok(inner) = self.inner.lock() else {
            return PackageUpdates::default();
        };
        PackageUpdates {
            manager: inner.name.to_string(),
            checked_at: inner.checked_at.unwrap_or(0),
            security_known: inner.security_known,
            packages: inner.packages.clone(),
        }
    }
}

fn running_in_container() -> bool {
    Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists()
}

pub(crate) fn parse_go_duration(raw: &str) -> Option<Duration> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s == "0" {
        return Some(Duration::ZERO);
    }
    if s.starts_with('-') {
        return None;
    }
    let mut total = 0.0f64;
    let mut rest = s;
    let mut parsed = false;
    while !rest.is_empty() {
        let num_end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        if num_end == 0 {
            return None;
        }
        let value: f64 = rest[..num_end].parse().ok()?;
        rest = &rest[num_end..];
        let unit_end = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        if unit_end == 0 {
            return None;
        }
        let unit = &rest[..unit_end];
        rest = &rest[unit_end..];
        let factor = match unit {
            "ns" => 1e-9,
            "us" | "µs" | "μs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            _ => return None,
        };
        total += value * factor;
        parsed = true;
    }
    if !parsed || total < 0.0 {
        return None;
    }
    Some(Duration::from_secs_f64(total))
}

fn package_updates_interval() -> Option<Duration> {
    let Some(raw) = crate::get_env("PACKAGE_UPDATES_INTERVAL") else {
        return Some(Duration::from_secs(DEFAULT_INTERVAL_SECS));
    };
    match parse_go_duration(&raw) {
        Some(d) if d.is_zero() => None,
        Some(d) => Some(d),
        None => Some(Duration::from_secs(DEFAULT_INTERVAL_SECS)),
    }
}

fn command_exists(name: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| dir.join(name).is_file())
}

fn detect_package_manager(data_dir: &str) -> Option<(&'static str, Kind)> {
    if command_exists("apt-get")
        && duct::cmd("dpkg-query", ["-W", "apt"])
            .stdout_null()
            .stderr_null()
            .run()
            .is_ok()
    {
        return Some(("apt", Kind::Apt));
    }
    if command_exists("dnf") {
        return Some((
            "dnf",
            Kind::Dnf {
                data_dir: data_dir.to_string(),
            },
        ));
    }
    if command_exists("zypper") {
        return Some((
            "zypper",
            Kind::Zypper {
                data_dir: data_dir.to_string(),
            },
        ));
    }
    if command_exists("checkupdates") {
        return Some((
            "pacman",
            Kind::Pacman {
                data_dir: data_dir.to_string(),
                last_sync: Arc::new(Mutex::new(None)),
            },
        ));
    }
    if command_exists("apk") {
        return Some(("apk", Kind::Apk));
    }
    if command_exists("xbps-install") {
        return Some((
            "xbps",
            Kind::Xbps {
                last_sync: Arc::new(Mutex::new(None)),
                synced: Arc::new(Mutex::new(Vec::new())),
            },
        ));
    }
    None
}

fn run_package_command(
    name: &str,
    args: &[&str],
    envs: &[(&str, String)],
    ok_codes: &[i32],
) -> Result<String, String> {
    let mut cmd = duct::cmd(name, args).env("LC_ALL", "C");
    for (key, value) in envs {
        cmd = cmd.env(key, value);
    }
    // SPAWNS: original package update checker runs read-only package manager commands
    let output = cmd
        .stdout_capture()
        .stderr_capture()
        .unchecked()
        .run()
        .map_err(|err| err.to_string())?;
    let code = output.status.code().unwrap_or(-1);
    if output.status.success() || ok_codes.contains(&code) {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let message = stderr.trim();
    Err(if message.is_empty() {
        format!("{name} failed (exit {code})")
    } else {
        format!("{name}: exit {code}: {message}")
    })
}

fn run_check(kind: &Kind) -> Result<CheckResult, String> {
    match kind {
        Kind::Apt => check_apt(),
        Kind::Dnf { data_dir } => check_dnf(data_dir),
        Kind::Zypper { data_dir } => check_zypper(data_dir),
        Kind::Pacman {
            data_dir,
            last_sync,
        } => check_pacman(data_dir, last_sync),
        Kind::Apk => check_apk(),
        Kind::Xbps { last_sync, synced } => check_xbps(last_sync, synced),
    }
}

fn count_security(packages: &[PackageUpdate]) -> u16 {
    packages
        .iter()
        .filter(|pkg| pkg.security && !pkg.phased)
        .count() as u16
}

fn count_installable(packages: &[PackageUpdate]) -> u16 {
    packages.iter().filter(|pkg| !pkg.phased).count() as u16
}

fn apt_counts(packages: &[PackageUpdate]) -> Vec<u16> {
    let installable = count_installable(packages);
    let security = count_security(packages);
    let mut counts = vec![installable, security];
    let phased = packages.len() as u16 - installable;
    if phased > 0 {
        counts.push(phased);
    }
    counts
}

fn check_apt() -> Result<CheckResult, String> {
    let out = run_package_command("apt-get", &["-s", "-V", "dist-upgrade"], &[], &[])?;
    let packages = parse_apt_simulate(&out);
    Ok(CheckResult {
        counts: apt_counts(&packages),
        packages,
        security_known: true,
    })
}

fn check_dnf(data_dir: &str) -> Result<CheckResult, String> {
    let mut envs = Vec::new();
    if !data_dir.is_empty() {
        envs.push(("XDG_STATE_HOME", format!("{data_dir}/state")));
        envs.push(("XDG_CACHE_HOME", format!("{data_dir}/cache")));
        let _ = std::fs::remove_dir_all(format!("{data_dir}/cache/libdnf5"));
    }
    let base_args = ["-q", "-C", "check-update"];
    let out = match run_package_command("dnf", &base_args, &envs, &[100]) {
        Ok(out) => out,
        Err(first_err) => {
            let retry_args = [
                "-q",
                "-C",
                "--setopt=skip_if_unavailable=True",
                "check-update",
            ];
            match run_package_command("dnf", &retry_args, &envs, &[100]) {
                Ok(out) => out,
                Err(_) => return Err(first_err),
            }
        }
    };
    let mut packages = parse_dnf_check_update(&out);
    if !packages.is_empty() {
        let mut args: Vec<String> = vec![
            "-q".into(),
            "--qf".into(),
            "%{NAME}.%{ARCH} %|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\\n".into(),
        ];
        for pkg in &packages {
            args.push(pkg.name.clone());
        }
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        if let Ok(out) = run_package_command("rpm", &arg_refs, &[], &[]) {
            let installed = parse_rpm_installed(&out);
            for pkg in &mut packages {
                if let Some(current) = installed.get(&pkg.name) {
                    pkg.current = current.clone();
                }
            }
        }
    }
    let mut result = CheckResult {
        counts: Vec::new(),
        packages,
        security_known: false,
    };
    let sec_args = ["-q", "-C", "check-update", "--security"];
    if let Ok(out) = run_package_command("dnf", &sec_args, &envs, &[100]) {
        let security: std::collections::HashSet<String> = parse_dnf_check_update(&out)
            .into_iter()
            .map(|pkg| pkg.name)
            .collect();
        for pkg in &mut result.packages {
            pkg.security = security.contains(&pkg.name);
        }
        result.security_known = true;
    }
    for pkg in &mut result.packages {
        pkg.name = trim_rpm_arch(&pkg.name).to_string();
    }
    result.counts = vec![result.packages.len() as u16];
    if result.security_known {
        result.counts.push(count_security(&result.packages));
    }
    Ok(result)
}

fn check_zypper(data_dir: &str) -> Result<CheckResult, String> {
    let solv = if data_dir.is_empty() {
        String::new()
    } else {
        format!("{data_dir}/zypp-solv")
    };
    let mut args: Vec<&str> = vec!["--no-refresh", "-q"];
    if !solv.is_empty() {
        args.push("--solv-cache-dir");
        args.push(&solv);
    }
    let mut list_args = args.clone();
    list_args.push("list-updates");
    let out = run_package_command("zypper", &list_args, &[], &[])?;
    let packages = parse_zypper_list_updates(&out);
    let mut counts = vec![packages.len() as u16];
    let mut patch_args = args.clone();
    patch_args.extend(["--category", "security", "list-patches"]);
    // zypper list-patches takes options before command; this matches Go's order.
    if let Ok(pout) = run_package_command("zypper", &patch_args, &[], &[]) {
        counts.push(parse_zypper_table(&pout));
    }
    Ok(CheckResult {
        counts,
        packages,
        security_known: false,
    })
}

fn check_pacman(
    data_dir: &str,
    last_sync: &Arc<Mutex<Option<Instant>>>,
) -> Result<CheckResult, String> {
    let sync_dir = if data_dir.is_empty() {
        String::new()
    } else {
        format!("{data_dir}/checkup-db/sync")
    };
    let mut sync = {
        let guard = last_sync.lock().map_err(|_| "pacman state unavailable")?;
        guard
            .map(|at| at.elapsed() >= PACMAN_SYNC_INTERVAL)
            .unwrap_or(true)
    };
    if !sync && !sync_dir.is_empty() && !Path::new(&sync_dir).exists() {
        sync = true;
    }
    let envs: Vec<(&str, String)> = if data_dir.is_empty() {
        Vec::new()
    } else {
        vec![("CHECKUPDATES_DB", format!("{data_dir}/checkup-db"))]
    };
    let args: &[&str] = if sync { &[] } else { &["-n"] };
    let out = run_package_command("checkupdates", args, &envs, &[2])?;
    if sync && let Ok(mut guard) = last_sync.lock() {
        *guard = Some(Instant::now());
    }
    let packages = parse_pacman_check_updates(&out);
    Ok(CheckResult {
        counts: vec![packages.len() as u16],
        packages,
        security_known: false,
    })
}

fn check_apk() -> Result<CheckResult, String> {
    let out = run_package_command("apk", &["--no-network", "-u", "list"], &[], &[])?;
    let packages = parse_apk_upgradable(&out);
    Ok(CheckResult {
        counts: vec![packages.len() as u16],
        packages,
        security_known: false,
    })
}

fn check_xbps(
    last_sync: &Arc<Mutex<Option<Instant>>>,
    synced: &Arc<Mutex<Vec<PackageUpdate>>>,
) -> Result<CheckResult, String> {
    let sync = {
        let guard = last_sync.lock().map_err(|_| "xbps state unavailable")?;
        guard
            .map(|at| at.elapsed() >= XBPS_SYNC_INTERVAL)
            .unwrap_or(true)
    };
    if sync {
        let out = run_package_command("xbps-install", &["-Mun"], &[], &[])?;
        let mut updates = parse_xbps_simulate(&out);
        let installed_out = run_package_command("xbps-query", &["-l"], &[], &[])?;
        let installed = parse_xbps_installed(&installed_out);
        for pkg in &mut updates {
            if let Some(current) = installed.get(&pkg.name) {
                pkg.current = current.clone();
            }
        }
        if let Ok(mut guard) = synced.lock() {
            *guard = updates;
        }
        if let Ok(mut guard) = last_sync.lock() {
            *guard = Some(Instant::now());
        }
    }
    let installed_out = run_package_command("xbps-query", &["-l"], &[], &[])?;
    let installed = parse_xbps_installed(&installed_out);
    let snapshot = synced.lock().map(|g| g.clone()).unwrap_or_default();
    let packages: Vec<PackageUpdate> = snapshot
        .into_iter()
        .filter(|pkg| installed.get(&pkg.name).is_some_and(|v| v == &pkg.current))
        .collect();
    Ok(CheckResult {
        counts: vec![packages.len() as u16],
        packages,
        security_known: false,
    })
}

pub fn parse_apt_simulate(out: &str) -> Vec<PackageUpdate> {
    let mut packages: Vec<PackageUpdate> = Vec::new();
    let mut deferred: Vec<PackageUpdate> = Vec::new();
    let mut in_deferred = false;
    for line in out.lines() {
        if in_deferred {
            if !line.starts_with(' ') {
                in_deferred = false;
            } else {
                deferred.extend(parse_apt_deferred_line(line));
                continue;
            }
        }
        if line.starts_with("The following upgrades have been deferred due to phasing:") {
            in_deferred = true;
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4
            || fields[0] != "Inst"
            || !fields[2].starts_with('[')
            || !fields[3].starts_with('(')
        {
            continue;
        }
        let start = line.find('(');
        let end = line.find(')');
        let security = match (start, end) {
            (Some(start), Some(end)) if end > start => line[start..end].contains("-security"),
            _ => false,
        };
        packages.push(PackageUpdate {
            name: fields[1].to_string(),
            current: fields[2].trim_matches(['[', ']']).to_string(),
            available: fields[3].trim_start_matches('(').to_string(),
            security,
            phased: false,
        });
    }
    for d in deferred {
        if let Some(existing) = packages.iter_mut().find(|pkg| pkg.name == d.name) {
            existing.phased = true;
        } else {
            packages.push(d);
        }
    }
    packages
}

fn parse_apt_deferred_line(line: &str) -> Vec<PackageUpdate> {
    let trimmed = line.trim();
    if let Some((name, versions)) = trimmed.split_once(" (") {
        let versions = versions.trim_end_matches(')');
        if let Some((current, available)) = versions.split_once(" => ") {
            return vec![PackageUpdate {
                name: name.to_string(),
                current: current.to_string(),
                available: available.to_string(),
                security: false,
                phased: true,
            }];
        }
    }
    trimmed
        .split_whitespace()
        .map(|name| PackageUpdate {
            name: name.to_string(),
            phased: true,
            ..Default::default()
        })
        .collect()
}

pub fn parse_dnf_check_update(out: &str) -> Vec<PackageUpdate> {
    let mut packages = Vec::new();
    let mut wrapped_name = String::new();
    for line in out.lines() {
        if line.starts_with("Obsoleting") {
            break;
        }
        let mut fields: Vec<String> = line.split_whitespace().map(ToString::to_string).collect();
        if !wrapped_name.is_empty() && fields.len() == 2 {
            fields = vec![wrapped_name.clone(), fields[0].clone(), fields[1].clone()];
        }
        wrapped_name.clear();
        if fields.len() == 3 && fields[0].contains('.') {
            packages.push(PackageUpdate {
                name: fields[0].clone(),
                available: fields[1].clone(),
                ..Default::default()
            });
        } else if fields.len() == 1 && fields[0].contains('.') && !line.starts_with(' ') {
            wrapped_name = fields[0].clone();
        }
    }
    packages
}

pub fn parse_rpm_installed(out: &str) -> HashMap<String, String> {
    let mut installed = HashMap::new();
    for line in out.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() == 2 {
            installed.insert(fields[0].to_string(), fields[1].to_string());
        }
    }
    installed
}

pub fn trim_rpm_arch(name: &str) -> &str {
    match name.rfind('.') {
        Some(i) if i > 0 => &name[..i],
        _ => name,
    }
}

pub fn parse_zypper_table(out: &str) -> u16 {
    let mut count = 0u16;
    let mut in_table = false;
    for line in out.lines() {
        if !in_table {
            if line.starts_with("--") && line.contains("-+-") {
                in_table = true;
            }
        } else if line.contains('|') {
            count += 1;
        } else {
            break;
        }
    }
    count
}

pub fn parse_zypper_list_updates(out: &str) -> Vec<PackageUpdate> {
    let mut packages = Vec::new();
    let mut header: Vec<String> = Vec::new();
    let mut name_col: i32 = -1;
    let mut current_col: i32 = -1;
    let mut available_col: i32 = -1;
    let mut in_table = false;
    for line in out.lines() {
        if !in_table {
            if line.starts_with("--") && line.contains("-+-") {
                for (i, col) in header.iter().enumerate() {
                    match col.trim() {
                        "Name" => name_col = i as i32,
                        "Current Version" => current_col = i as i32,
                        "Available Version" => available_col = i as i32,
                        _ => {}
                    }
                }
                if name_col < 0 || available_col < 0 {
                    return Vec::new();
                }
                in_table = true;
            } else {
                header = line.split('|').map(ToString::to_string).collect();
            }
        } else if line.contains('|') {
            let cols: Vec<&str> = line.split('|').collect();
            if cols.len() != header.len() {
                continue;
            }
            let current = if current_col >= 0 {
                cols[current_col as usize].trim().to_string()
            } else {
                String::new()
            };
            packages.push(PackageUpdate {
                name: cols[name_col as usize].trim().to_string(),
                current,
                available: cols[available_col as usize].trim().to_string(),
                ..Default::default()
            });
        } else {
            break;
        }
    }
    packages
}

pub fn parse_pacman_check_updates(out: &str) -> Vec<PackageUpdate> {
    let mut packages = Vec::new();
    for line in out.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 4 && fields[2] == "->" {
            packages.push(PackageUpdate {
                name: fields[0].to_string(),
                current: fields[1].to_string(),
                available: fields[3].to_string(),
                ..Default::default()
            });
        }
    }
    packages
}

pub fn parse_apk_upgradable(out: &str) -> Vec<PackageUpdate> {
    const MARKER: &str = "[upgradable from:";
    let mut packages = Vec::new();
    for line in out.lines() {
        let Some(i) = line.find(MARKER) else {
            continue;
        };
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        let (name, available) = split_apk_name_version(fields[0]);
        let current_part = line[i + MARKER.len()..].trim().trim_end_matches(']').trim();
        let (_, current) = split_apk_name_version(current_part);
        packages.push(PackageUpdate {
            name: name.to_string(),
            current: current.to_string(),
            available: available.to_string(),
            ..Default::default()
        });
    }
    packages
}

fn split_apk_name_version(s: &str) -> (&str, &str) {
    let Some(rel) = s.rfind('-') else {
        return (s, "");
    };
    if rel == 0 || !s[rel + 1..].starts_with('r') {
        return (s, "");
    }
    let Some(ver) = s[..rel].rfind('-') else {
        return (s, "");
    };
    if ver == 0 {
        return (s, "");
    }
    (&s[..ver], &s[ver + 1..])
}

pub fn parse_xbps_simulate(out: &str) -> Vec<PackageUpdate> {
    let mut packages = Vec::new();
    for line in out.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 || fields[1] != "update" {
            continue;
        }
        let (name, ver) = parse_xbps_name_version(fields[0]);
        packages.push(PackageUpdate {
            name: name.to_string(),
            available: ver.to_string(),
            ..Default::default()
        });
    }
    packages
}

pub fn parse_xbps_installed(out: &str) -> HashMap<String, String> {
    let mut installed = HashMap::new();
    for line in out.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        let (name, ver) = parse_xbps_name_version(fields[1]);
        installed.insert(name.to_string(), ver.to_string());
    }
    installed
}

fn parse_xbps_name_version(s: &str) -> (&str, &str) {
    match s.rfind('-') {
        Some(i) => (&s[..i], &s[i + 1..]),
        None => (s, ""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_apt_simulate_with_phasing() {
        let out = concat!(
            "Inst libc6 [2.35-1] (2.35-2 Ubuntu:22.04/jammy-security [amd64])\n",
            "Inst newpkg (1.0 Ubuntu:22.04 [amd64])\n",
            "The following upgrades have been deferred due to phasing:\n",
            "  python3 (3.10.1 => 3.10.2)\n",
        );
        let packages = parse_apt_simulate(out);
        assert_eq!(packages.len(), 2);
        let libc = &packages[0];
        assert_eq!(libc.name, "libc6");
        assert_eq!(libc.current, "2.35-1");
        assert_eq!(libc.available, "2.35-2");
        assert!(libc.security);
        let py = &packages[1];
        assert_eq!(py.name, "python3");
        assert!(py.phased);
        assert_eq!(apt_counts(&packages), vec![1, 1, 1]);
    }

    #[test]
    fn parses_dnf_and_rpm_output() {
        let out = concat!(
            "bash.x86_64 5.2-1 updates\n",
            "very-long-package-name.x86_64\n",
            "6.1-2 updates\n",
            "Obsoleting Packages\n",
            "old.x86_64 1.0 repo\n",
        );
        let packages = parse_dnf_check_update(out);
        assert_eq!(packages.len(), 2);
        assert_eq!(packages[0].name, "bash.x86_64");
        assert_eq!(packages[1].name, "very-long-package-name.x86_64");
        assert_eq!(trim_rpm_arch("bash.x86_64"), "bash");
        let installed = parse_rpm_installed("bash.x86_64 5.1-0\npackage x is not installed\n");
        assert_eq!(installed.get("bash.x86_64").unwrap(), "5.1-0");
    }

    #[test]
    fn parses_zypper_pacman_apk_xbps() {
        let zypper = "Name | Current Version | Available Version | Repository\n\
                      ------+-+-----+-+-----+-+-----\n\
                      bash | 5.1 | 5.2 | repo\n";
        let packages = parse_zypper_list_updates(zypper);
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "bash");
        assert_eq!(parse_zypper_table(zypper), 1);

        let pacman = parse_pacman_check_updates("bash 5.1-1 -> 5.2-1\n");
        assert_eq!(pacman[0].available, "5.2-1");

        let apk = parse_apk_upgradable(
            "musl-1.2.5-r3 aarch64 {musl} (MIT) [upgradable from: musl-1.2.5-r0]\n",
        );
        assert_eq!(apk[0].name, "musl");
        assert_eq!(apk[0].current, "1.2.5-r0");
        assert_eq!(apk[0].available, "1.2.5-r3");

        let xbps = parse_xbps_simulate("libgbm-26.2.4_1 update x86_64 repo 1 2\n");
        assert_eq!(xbps[0].name, "libgbm");
        assert_eq!(xbps[0].available, "26.2.4_1");
        let installed = parse_xbps_installed("ii xbps-0.60.7_1 XBPS\n");
        assert_eq!(installed.get("xbps").unwrap(), "0.60.7_1");
    }

    #[test]
    fn parses_go_durations() {
        assert_eq!(parse_go_duration("30m"), Some(Duration::from_secs(1800)));
        assert_eq!(parse_go_duration("6h"), Some(Duration::from_secs(21600)));
        assert_eq!(parse_go_duration("0"), Some(Duration::ZERO));
        assert_eq!(parse_go_duration("-1h"), None);
        assert_eq!(parse_go_duration("bad"), None);
    }
}
