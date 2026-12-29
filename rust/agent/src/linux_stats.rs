#![allow(dead_code)]

//! Linux `/proc`, cgroup and sysfs collectors for CPU breakdown, per-core
//! usage, disk I/O, inodes, TCP states, NIC error counters, swap I/O and extra
//! filesystems. Parsing helpers are pure so they can be covered by fixture tests.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::cbor::Cbor;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct CpuSample {
    pub fields: [u64; 8], // user nice system idle iowait irq softirq steal
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DiskStat {
    pub name: String,
    pub reads: u64,
    pub read_sectors: u64,
    pub read_time_ms: u64,
    pub writes: u64,
    pub write_sectors: u64,
    pub write_time_ms: u64,
    pub io_time_ms: u64,
    pub weighted_io_ms: u64,
}

impl DiskStat {
    pub fn read_bytes(&self) -> u64 {
        self.read_sectors.saturating_mul(512)
    }

    pub fn write_bytes(&self) -> u64 {
        self.write_sectors.saturating_mul(512)
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DiskDelta {
    pub read_bytes_per_s: u64,
    pub write_bytes_per_s: u64,
    pub read_total: u64,
    pub write_total: u64,
    pub io_stats: [f64; 6],
}

pub fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

pub fn parse_proc_stat(text: &str) -> Option<(CpuSample, Vec<CpuSample>)> {
    let mut total = None;
    let mut cores = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        if key == "cpu" {
            let mut fields = [0u64; 8];
            for (idx, part) in parts.take(8).enumerate() {
                fields[idx] = part.parse().unwrap_or(0);
            }
            total = Some(CpuSample { fields });
        } else if let Some(rest) = key.strip_prefix("cpu")
            && rest.chars().all(|c| c.is_ascii_digit())
            && !rest.is_empty()
        {
            let mut fields = [0u64; 8];
            for (idx, part) in parts.take(8).enumerate() {
                fields[idx] = part.parse().unwrap_or(0);
            }
            cores.push(CpuSample { fields });
        }
    }
    total.map(|total| (total, cores))
}

fn cpu_delta(prev: &CpuSample, cur: &CpuSample) -> Option<([f64; 8], f64)> {
    let mut delta = [0u64; 8];
    let mut sum = 0u64;
    for idx in 0..8 {
        delta[idx] = cur.fields[idx].saturating_sub(prev.fields[idx]);
        sum = sum.saturating_add(delta[idx]);
    }
    if sum == 0 {
        return None;
    }
    let pct = |v: u64| round2(v as f64 / sum as f64 * 100.0);
    // Order: user, system, iowait, steal, idle, irq, softirq, nice.
    let breakdown = [
        pct(delta[0]),
        pct(delta[2]),
        pct(delta[4]),
        pct(delta[7]),
        pct(delta[3]),
        pct(delta[5]),
        pct(delta[6]),
        pct(delta[1]),
    ];
    let busy = sum.saturating_sub(delta[3]);
    let busy_pct = round2(busy as f64 / sum as f64 * 100.0);
    Some((breakdown, busy_pct))
}

pub fn cpu_usage(
    prev_total: &CpuSample,
    prev_cores: &[CpuSample],
    cur_total: &CpuSample,
    cur_cores: &[CpuSample],
) -> Option<([f64; 8], Vec<u8>)> {
    let (breakdown, _) = cpu_delta(prev_total, cur_total)?;
    let mut per_core = Vec::new();
    for (idx, cur) in cur_cores.iter().enumerate() {
        if let Some(prev) = prev_cores.get(idx)
            && let Some((_, busy)) = cpu_delta(prev, cur)
        {
            per_core.push(busy.round().clamp(0.0, 100.0) as u8);
        }
    }
    Some((breakdown, per_core))
}

pub fn parse_diskstats(text: &str) -> HashMap<String, DiskStat> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 14 {
            continue;
        }
        let name = fields[2].to_string();
        let n = |idx: usize| {
            fields
                .get(idx)
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0)
        };
        out.insert(
            name.clone(),
            DiskStat {
                name,
                reads: n(3),
                read_sectors: n(5),
                read_time_ms: n(6),
                writes: n(7),
                write_sectors: n(9),
                write_time_ms: n(10),
                io_time_ms: n(12),
                weighted_io_ms: n(13),
            },
        );
    }
    out
}

fn wrap_delta(cur: u64, prev: u64) -> u64 {
    // Linux prints diskstats time fields as 32-bit counters that wrap.
    cur.wrapping_sub(prev) & 0xffff_ffff
}

pub fn disk_delta(prev: &DiskStat, cur: &DiskStat, elapsed_secs: f64) -> DiskDelta {
    let secs = elapsed_secs.max(0.001);
    let read_bytes = cur.read_bytes().saturating_sub(prev.read_bytes());
    let write_bytes = cur.write_bytes().saturating_sub(prev.write_bytes());
    let read_ops = cur.reads.saturating_sub(prev.reads);
    let write_ops = cur.writes.saturating_sub(prev.writes);
    let read_time = wrap_delta(cur.read_time_ms, prev.read_time_ms) as f64;
    let write_time = wrap_delta(cur.write_time_ms, prev.write_time_ms) as f64;
    let io_time = wrap_delta(cur.io_time_ms, prev.io_time_ms) as f64;
    let weighted = wrap_delta(cur.weighted_io_ms, prev.weighted_io_ms) as f64;
    let window_ms = secs * 1000.0;
    let io_stats = [
        round2(read_time / window_ms * 100.0),
        round2(write_time / window_ms * 100.0),
        round2(io_time / window_ms * 100.0),
        if read_ops > 0 {
            round2(read_time / read_ops as f64)
        } else {
            0.0
        },
        if write_ops > 0 {
            round2(write_time / write_ops as f64)
        } else {
            0.0
        },
        round2(weighted / window_ms * 100.0),
    ];
    DiskDelta {
        read_bytes_per_s: (read_bytes as f64 / secs).round() as u64,
        write_bytes_per_s: (write_bytes as f64 / secs).round() as u64,
        read_total: cur.read_bytes(),
        write_total: cur.write_bytes(),
        io_stats,
    }
}

/// Parse `/proc/self/mounts` and return the block device for `/`.
pub fn root_device(mounts: &str) -> Option<String> {
    for line in mounts.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 2 && fields[1] == "/" {
            return Some(fields[0].to_string());
        }
    }
    None
}

pub fn normalize_device_name(device: &str) -> String {
    let base = device.rsplit('/').next().unwrap_or(device);
    if (base.starts_with("nvme") || base.starts_with("mmcblk") || base.starts_with("loop"))
        && let Some((disk, part)) = base.rsplit_once('p')
        && !part.is_empty()
        && part.chars().all(|c| c.is_ascii_digit())
    {
        return disk.to_string();
    }
    for prefix in ["sd", "hd", "vd", "xvd"] {
        if base.starts_with(prefix) {
            let letters: String = base.chars().take_while(|c| !c.is_ascii_digit()).collect();
            if letters.len() < base.len()
                && base[letters.len()..].chars().all(|c| c.is_ascii_digit())
            {
                return letters;
            }
        }
    }
    base.to_string()
}

/// Parse TCP connection counters the way the Go agent does: established from
/// `/proc/net/snmp` `CurrEstab`, time_wait from `/proc/net/sockstat`, and total
/// from IPv4+IPv6 `inuse` plus `tw` (cheap fixed-cost kernel counters).
pub fn parse_tcp_connections(sockstat: &str, sockstat6: &str, snmp: &str) -> Option<[u32; 3]> {
    let inuse4 = proc_key_value(sockstat, "TCP:", "inuse")?;
    let tw = proc_key_value(sockstat, "TCP:", "tw")?;
    let inuse6 = proc_key_value(sockstat6, "TCP6:", "inuse").unwrap_or(0);
    let established = snmp_value(snmp, "Tcp:", "CurrEstab")?;
    Some([
        established,
        tw,
        inuse4.saturating_add(inuse6).saturating_add(tw),
    ])
}

fn next_field(s: &str) -> (&str, &str) {
    let s = s.trim_start_matches(' ');
    match s.find(' ') {
        Some(i) => (&s[..i], &s[i..]),
        None => (s, ""),
    }
}

fn parse_u32_field(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

fn line_after_prefix<'a>(data: &'a str, prefix: &str) -> Option<&'a str> {
    let mut rest = data;
    while let Some((line, tail)) = rest.split_once('\n') {
        if let Some(v) = line.strip_prefix(prefix) {
            return Some(v);
        }
        rest = tail;
    }
    if let Some(v) = rest.strip_prefix(prefix) {
        return Some(v);
    }
    None
}

fn proc_key_value(data: &str, prefix: &str, key: &str) -> Option<u32> {
    let mut line = line_after_prefix(data, prefix)?;
    loop {
        let (name, rest) = next_field(line);
        let (value, rest2) = next_field(rest);
        if name.is_empty() {
            return None;
        }
        if name == key {
            return parse_u32_field(value);
        }
        line = rest2;
    }
}

fn snmp_value(data: &str, prefix: &str, key: &str) -> Option<u32> {
    let mut lines = data.lines();
    while let Some(line) = lines.next() {
        let Some(mut header) = line.strip_prefix(prefix) else {
            continue;
        };
        let value_line = lines.next()?;
        let mut values = value_line.strip_prefix(prefix)?;
        loop {
            let (name, rest) = next_field(header);
            let (value, rest_vals) = next_field(values);
            if name.is_empty() {
                return None;
            }
            if name == key {
                return parse_u32_field(value);
            }
            header = rest;
            values = rest_vals;
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct DiskMount {
    pub mount: String,
    pub device: String,
    pub total: u64,
    pub avail: u64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ExtraFsUsage {
    pub key: String,
    pub display_name: String,
    pub device: String,
    pub total: u64,
    pub used: u64,
    pub inodes_total: u64,
    pub inodes_used: u64,
}

#[cfg(target_os = "linux")]
fn statvfs_inodes(path: &str) -> (u64, u64) {
    use std::ffi::CString;
    let Ok(c_path) = CString::new(path) else {
        return (0, 0);
    };
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return (0, 0);
    }
    let total = stat.f_files as u64;
    let used = total.saturating_sub(stat.f_ffree as u64);
    (total, used)
}

#[cfg(not(target_os = "linux"))]
fn statvfs_inodes(_path: &str) -> (u64, u64) {
    (0, 0)
}

pub fn parse_extra_fs_setting(raw: &str) -> Vec<(String, String)> {
    raw.split(',')
        .filter_map(|entry| {
            let entry = entry.trim();
            if entry.is_empty() {
                return None;
            }
            if let Some((dev, name)) = entry.split_once("__") {
                Some((dev.trim().to_string(), name.trim().to_string()))
            } else {
                Some((entry.to_string(), String::new()))
            }
        })
        .collect()
}

fn device_basename(device: &str) -> String {
    device.rsplit('/').next().unwrap_or(device).to_string()
}

pub fn extra_filesystems(env_extra: Option<&str>, disks: &[DiskMount]) -> Vec<ExtraFsUsage> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let root = disks.iter().find(|d| d.mount == "/");
    let add = |out: &mut Vec<ExtraFsUsage>,
               seen: &mut HashSet<String>,
               disk: &DiskMount,
               key: String,
               custom: &str| {
        if disk.total == 0 || disk.mount == "/" {
            return;
        }
        // Mirror Go pruneDuplicateRootExtraFilesystems: skip extras that only
        // mirror root usage.
        if let Some(root) = root
            && root.total == disk.total
            && root
                .total
                .saturating_sub(root.avail)
                .abs_diff(disk.total.saturating_sub(disk.avail))
                <= 16 * 1024 * 1024
        {
            return;
        }
        if !seen.insert(key.clone()) {
            return;
        }
        let (inodes_total, inodes_used) = statvfs_inodes(&disk.mount);
        out.push(ExtraFsUsage {
            key,
            display_name: custom.to_string(),
            device: disk.device.clone(),
            total: disk.total,
            used: disk.total.saturating_sub(disk.avail),
            inodes_total,
            inodes_used,
        });
    };
    let find_disk = |token: &str| -> Option<&DiskMount> {
        disks.iter().find(|d| {
            d.mount == token
                || d.device == token
                || (!d.device.is_empty() && d.device.ends_with(token))
        })
    };
    if let Some(raw) = env_extra {
        for (dev, custom) in parse_extra_fs_setting(raw) {
            if let Some(disk) = find_disk(&dev) {
                let key = if disk.device.is_empty() {
                    device_basename(&dev)
                } else {
                    device_basename(&disk.device)
                };
                add(&mut out, &mut seen, disk, key, &custom);
            }
        }
    }
    for disk in disks {
        let Some(rest) = disk.mount.strip_prefix("/extra-filesystems/") else {
            continue;
        };
        if rest.is_empty() || rest.contains('/') {
            continue;
        }
        let (folder_device, custom) = parse_extra_fs_setting(rest)
            .into_iter()
            .next()
            .unwrap_or_else(|| (rest.to_string(), String::new()));
        let key = if !disk.device.is_empty() {
            device_basename(&disk.device)
        } else {
            folder_device
        };
        let display = if custom.is_empty() { "" } else { &custom };
        add(&mut out, &mut seen, disk, key, display);
    }
    out
}

fn parse_kv_lines(text: &str) -> HashMap<String, u64> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        if let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) {
            out.insert(key.to_string(), val);
        }
    }
    out
}

fn parse_vmstat_swap(text: &str) -> Option<(u64, u64)> {
    let map = parse_kv_lines(text);
    let swap_in = *map.get("pswpin")?;
    let swap_out = *map.get("pswpout")?;
    Some((swap_in, swap_out))
}

/// Parse `/proc/self/cgroup` and return true when the process is in a cgroup v2
/// hierarchy (`0::` entry).
pub fn in_cgroup_v2(cgroup_text: &str) -> bool {
    cgroup_text.lines().any(|line| line.starts_with("0::"))
}

fn mountinfo_fields(path: &str) -> Vec<&str> {
    path.split_whitespace().collect()
}

/// Find the cgroup2 mount point from `/proc/self/mountinfo`.
pub fn cgroup_v2_mountpoint(mountinfo: &str) -> Option<String> {
    for line in mountinfo.lines() {
        let (left, right) = line.split_once(" - ")?;
        let fields = mountinfo_fields(left);
        let post: Vec<&str> = right.split_whitespace().collect();
        if fields.len() >= 5 && post.first().copied() == Some("cgroup2") {
            return Some(fields[4].to_string());
        }
    }
    None
}

/// Find a cgroup v1 controller mount point from `/proc/self/mountinfo`.
pub fn cgroup_v1_mountpoint(mountinfo: &str, controller: &str) -> Option<String> {
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let fields = mountinfo_fields(left);
        let post: Vec<&str> = right.split_whitespace().collect();
        if fields.len() < 5 || post.first().copied() != Some("cgroup") {
            continue;
        }
        let options = post.get(2).copied().unwrap_or("");
        if options.split(',').any(|c| c == controller) {
            return Some(fields[4].to_string());
        }
    }
    None
}

pub fn parse_cpu_list(list: &str) -> u64 {
    let mut total = 0u64;
    for part in list.trim().split(',') {
        let (lo, hi) = match part.split_once('-') {
            Some((lo, hi)) => (lo.parse::<u64>().ok(), hi.parse::<u64>().ok()),
            None => {
                let v = part.trim().parse::<u64>().ok();
                (v, v)
            }
        };
        if let (Some(lo), Some(hi)) = (lo, hi)
            && hi >= lo
        {
            total += hi - lo + 1;
        }
    }
    total
}

#[derive(Debug, Clone)]
pub struct CgroupCpuSample {
    pub usage_us: u64,
    pub user_us: u64,
    pub system_us: u64,
    pub cores: f64,
}

fn cpuset_count(dir: &Path) -> u64 {
    for name in ["cpuset.cpus.effective", "cpuset.cpus"] {
        if let Ok(raw) = std::fs::read_to_string(dir.join(name)) {
            let count = parse_cpu_list(&raw);
            if count > 0 {
                return count;
            }
        }
    }
    0
}

fn cpu_quota_cores(dir: &Path) -> Option<f64> {
    if let Ok(raw) = std::fs::read_to_string(dir.join("cpu.max")) {
        let fields: Vec<&str> = raw.split_whitespace().collect();
        if fields.len() == 2
            && fields[0] != "max"
            && let (Ok(quota), Ok(period)) = (fields[0].parse::<f64>(), fields[1].parse::<f64>())
            && quota > 0.0
            && period > 0.0
        {
            return Some(quota / period);
        }
    }
    if let (Ok(quota), Ok(period)) = (
        std::fs::read_to_string(dir.join("cpu.cfs_quota_us")),
        std::fs::read_to_string(dir.join("cpu.cfs_period_us")),
    ) && let (Ok(quota), Ok(period)) =
        (quota.trim().parse::<i64>(), period.trim().parse::<i64>())
        && quota > 0
        && period > 0
    {
        return Some(quota as f64 / period as f64);
    }
    None
}

fn cpu_cgroup_cores(dir: &Path) -> f64 {
    let mut cores = std::thread::available_parallelism()
        .map(|n| n.get() as f64)
        .unwrap_or(1.0);
    let cpuset = cpuset_count(dir);
    if cpuset > 0 && (cpuset as f64) < cores {
        cores = cpuset as f64;
    }
    if let Some(quota) = cpu_quota_cores(dir)
        && quota < cores
    {
        cores = quota;
    }
    if cores <= 0.0 { 1.0 } else { cores }
}

fn read_cgroup_v2_cpu_sample(dir: &Path) -> Option<CgroupCpuSample> {
    let stat = parse_kv_lines(&std::fs::read_to_string(dir.join("cpu.stat")).ok()?);
    let usage_us = *stat.get("usage_usec")?;
    Some(CgroupCpuSample {
        usage_us,
        user_us: *stat.get("user_usec").unwrap_or(&0),
        system_us: *stat.get("system_usec").unwrap_or(&0),
        cores: cpu_cgroup_cores(dir),
    })
}

fn read_cgroup_v1_cpu_sample(dir: &Path) -> Option<CgroupCpuSample> {
    let usage_ns = std::fs::read_to_string(dir.join("cpuacct.usage"))
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()?;
    let mut sample = CgroupCpuSample {
        usage_us: usage_ns / 1000,
        user_us: 0,
        system_us: 0,
        cores: cpu_cgroup_cores(dir),
    };
    if let Ok(stat) = std::fs::read_to_string(dir.join("cpuacct.stat")) {
        let map = parse_kv_lines(&stat);
        sample.user_us = map.get("user").copied().unwrap_or(0) * 1_000_000 / 100;
        sample.system_us = map.get("system").copied().unwrap_or(0) * 1_000_000 / 100;
    }
    Some(sample)
}

pub fn cgroup_cpu_percent(
    prev: &CgroupCpuSample,
    cur: &CgroupCpuSample,
    elapsed_secs: f64,
) -> Option<(f64, [f64; 8])> {
    if elapsed_secs <= 0.0 || cur.usage_us < prev.usage_us {
        return None;
    }
    let cores = if cur.cores > 0.0 { cur.cores } else { 1.0 };
    let window = elapsed_secs * 1_000_000.0 * cores;
    if window <= 0.0 {
        return None;
    }
    let clamp = |v: f64| round2(v.clamp(0.0, 100.0));
    let total = clamp((cur.usage_us - prev.usage_us) as f64 / window * 100.0);
    let user = clamp(cur.user_us.saturating_sub(prev.user_us) as f64 / window * 100.0);
    let system = clamp(cur.system_us.saturating_sub(prev.system_us) as f64 / window * 100.0);
    let idle = clamp(100.0 - total);
    Some((total, [user, system, 0.0, 0.0, idle, 0.0, 0.0, 0.0]))
}

#[derive(Debug, Clone, Copy)]
pub struct CgroupMemory {
    pub total: u64,
    pub used: u64,
    pub buff_cache: u64,
}

pub fn cgroup_memory_metrics(
    usage: u64,
    raw_limit: &str,
    stat_text: &str,
    v2: bool,
    host_total: u64,
) -> Option<CgroupMemory> {
    let stat = parse_kv_lines(stat_text);
    let cache_key = if v2 { "file" } else { "total_cache" };
    let shmem_key = if v2 { "shmem" } else { "total_shmem" };
    let cache_raw = *stat.get(cache_key)?;
    let shmem = *stat.get(shmem_key)?;
    let cache = cache_raw.saturating_sub(shmem).min(usage);
    let mut total = if v2 && raw_limit == "max" {
        0
    } else {
        let limit = raw_limit.trim().parse::<u64>().ok()?;
        if !v2 && (limit >= (1u64 << 63) - (1 << 20) || limit == 2_147_479_552) {
            0
        } else if !v2 && limit == 0 {
            return None;
        } else {
            limit
        }
    };
    if host_total > 0 && (total == 0 || host_total < total) {
        total = host_total;
    }
    if total == 0 {
        return None;
    }
    Some(CgroupMemory {
        total,
        used: usage.saturating_sub(cache),
        buff_cache: cache,
    })
}

#[derive(Default)]
struct CgroupPaths {
    v2: Option<PathBuf>,
    v1_cpuacct: Option<PathBuf>,
    v1_memory: Option<PathBuf>,
}

fn detect_lxc(proc_root: &str) -> bool {
    if let Ok(mountinfo) = std::fs::read_to_string(format!("{proc_root}/self/mountinfo")) {
        for line in mountinfo.lines() {
            let Some((left, right)) = line.split_once(" - ") else {
                continue;
            };
            let fields: Vec<&str> = left.split_whitespace().collect();
            let post: Vec<&str> = right.split_whitespace().collect();
            if fields.len() >= 5
                && fields[4] == "/proc/stat"
                && post.first().copied() == Some("fuse.lxcfs")
            {
                return true;
            }
        }
    }
    if std::env::var("container").ok().as_deref() == Some("lxc") {
        return true;
    }
    std::fs::read_to_string("/run/systemd/container")
        .map(|v| v.trim() == "lxc")
        .unwrap_or(false)
}

fn resolve_cgroup_paths(proc_root: &str) -> CgroupPaths {
    let mountinfo =
        std::fs::read_to_string(format!("{proc_root}/self/mountinfo")).unwrap_or_default();
    let cgroup_text =
        std::fs::read_to_string(format!("{proc_root}/self/cgroup")).unwrap_or_default();
    let v2 = if in_cgroup_v2(&cgroup_text) {
        Some(PathBuf::from(
            cgroup_v2_mountpoint(&mountinfo).unwrap_or_else(|| "/sys/fs/cgroup".to_string()),
        ))
    } else {
        None
    };
    CgroupPaths {
        v2,
        v1_cpuacct: cgroup_v1_mountpoint(&mountinfo, "cpuacct").map(PathBuf::from),
        v1_memory: cgroup_v1_mountpoint(&mountinfo, "memory").map(PathBuf::from),
    }
}

#[derive(Default)]
pub struct LinuxState {
    cpu_prev: Option<(CpuSample, Vec<CpuSample>)>,
    disk_prev: Option<(Instant, HashMap<String, DiskStat>)>,
    nic_prev: Option<HashMap<String, [u64; 4]>>,
    swap_prev: Option<(Instant, u64, u64)>,
    root_device_override: Option<String>,
    root_disk_name: Option<String>,
    use_cgroup: bool,
    cgroup: CgroupPaths,
    cgroup_cpu_prev: Option<(CgroupCpuSample, Instant)>,
}

impl LinuxState {
    pub fn new() -> Self {
        let raw_filesystem = crate::get_env("FILESYSTEM");
        let (root_device_override, root_disk_name) = match raw_filesystem {
            Some(raw) => {
                if let Some((dev, name)) = raw.split_once("__") {
                    let dev = dev.trim().to_string();
                    let name = name.trim().to_string();
                    (
                        (!dev.is_empty()).then_some(dev),
                        (!name.is_empty()).then_some(name),
                    )
                } else {
                    let dev = raw.trim().to_string();
                    ((!dev.is_empty()).then_some(dev), None)
                }
            }
            None => (None, None),
        };
        let force = crate::get_env("USE_CGROUP")
            .map(|v| v == "true" || v == "1")
            .unwrap_or(false);
        let proc_root = crate::get_env("HOST_PROC").unwrap_or_else(|| "/proc".to_string());
        let use_cgroup = force || detect_lxc(&proc_root);
        let mut state = Self {
            root_device_override,
            root_disk_name,
            use_cgroup,
            cgroup: resolve_cgroup_paths(&proc_root),
            ..Default::default()
        };
        if use_cgroup {
            let now = Instant::now();
            if let Some(sample) = state.read_cgroup_cpu() {
                state.cgroup_cpu_prev = Some((sample, now));
            }
        }
        state.seed();
        state
    }

    fn proc_root() -> String {
        crate::get_env("HOST_PROC").unwrap_or_else(|| "/proc".to_string())
    }

    fn sys_root() -> String {
        crate::get_env("HOST_SYS").unwrap_or_else(|| "/sys".to_string())
    }

    fn seed(&mut self) {
        if let Ok(text) = std::fs::read_to_string(format!("{}/stat", Self::proc_root()))
            && let Some(sample) = parse_proc_stat(&text)
        {
            self.cpu_prev = Some(sample);
        }
        if let Ok(text) = std::fs::read_to_string(format!("{}/diskstats", Self::proc_root())) {
            self.disk_prev = Some((Instant::now(), parse_diskstats(&text)));
        }
        self.nic_prev = Some(read_nic_errors(&Self::sys_root(), &[]));
    }

    fn read_cgroup_cpu(&self) -> Option<CgroupCpuSample> {
        if let Some(dir) = &self.cgroup.v2
            && let Some(sample) = read_cgroup_v2_cpu_sample(dir)
        {
            return Some(sample);
        }
        self.cgroup
            .v1_cpuacct
            .as_deref()
            .and_then(read_cgroup_v1_cpu_sample)
    }

    /// Container CPU metrics derived from cgroup accounting when running in LXC
    /// or when `USE_CGROUP=true`.
    pub fn cgroup_cpu(&mut self, now: Instant) -> Option<(f64, [f64; 8])> {
        if !self.use_cgroup {
            return None;
        }
        let cur = self.read_cgroup_cpu()?;
        let result = self.cgroup_cpu_prev.as_ref().and_then(|(prev, at)| {
            let elapsed = now.duration_since(*at).as_secs_f64();
            cgroup_cpu_percent(prev, &cur, elapsed)
        });
        self.cgroup_cpu_prev = Some((cur, now));
        result
    }

    /// Container memory limits when `USE_CGROUP=true` (LXC keeps host /proc/meminfo).
    pub fn cgroup_memory(&self, host_total: u64) -> Option<CgroupMemory> {
        if !self.use_cgroup {
            return None;
        }
        let raw_limit = crate::get_env("USE_CGROUP")
            .map(|v| v == "true")
            .unwrap_or(false);
        if !raw_limit {
            return None;
        }
        if let Some(dir) = &self.cgroup.v2
            && let Ok(usage) = std::fs::read_to_string(dir.join("memory.current"))
            && let Ok(limit) = std::fs::read_to_string(dir.join("memory.max"))
            && let Ok(stat) = std::fs::read_to_string(dir.join("memory.stat"))
            && let Some(metrics) = cgroup_memory_metrics(
                usage.trim().parse().ok()?,
                limit.trim(),
                &stat,
                true,
                host_total,
            )
        {
            return Some(metrics);
        }
        if let Some(dir) = &self.cgroup.v1_memory
            && let Ok(usage) = std::fs::read_to_string(dir.join("memory.usage_in_bytes"))
            && let Ok(limit) = std::fs::read_to_string(dir.join("memory.limit_in_bytes"))
            && let Ok(stat) = std::fs::read_to_string(dir.join("memory.stat"))
        {
            return cgroup_memory_metrics(
                usage.trim().parse().ok()?,
                limit.trim(),
                &stat,
                false,
                host_total,
            );
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply(
        &mut self,
        stats: &mut Vec<(i64, Cbor)>,
        info: &mut Vec<(i64, Cbor)>,
        disks: &[DiskMount],
        network_names: &[String],
        cgroup_breakdown: Option<&[f64; 8]>,
        now: Instant,
    ) {
        let proc_root = Self::proc_root();
        let sys_root = Self::sys_root();
        if let Some(name) = &self.root_disk_name {
            replace_entry(info, 24, Cbor::Text(name.clone()));
        }
        // CPU breakdown and per-core usage.
        if let Some(breakdown) = cgroup_breakdown {
            replace_entry(
                stats,
                33,
                Cbor::Array(breakdown.iter().map(|v| Cbor::Float(*v)).collect()),
            );
            stats.retain(|(key, _)| *key != 34);
        } else if let Ok(text) = std::fs::read_to_string(format!("{proc_root}/stat"))
            && let Some((cur_total, cur_cores)) = parse_proc_stat(&text)
        {
            if let Some((prev_total, prev_cores)) = &self.cpu_prev
                && let Some((breakdown, cores)) =
                    cpu_usage(prev_total, prev_cores, &cur_total, &cur_cores)
            {
                replace_entry(
                    stats,
                    33,
                    Cbor::Array(breakdown.into_iter().map(Cbor::Float).collect()),
                );
                if !cores.is_empty() {
                    replace_entry(
                        stats,
                        34,
                        Cbor::Array(cores.into_iter().map(|v| Cbor::Uint(v as u64)).collect()),
                    );
                }
            }
            self.cpu_prev = Some((cur_total, cur_cores));
        }
        // Disk I/O rates and counters.
        let counters = std::fs::read_to_string(format!("{proc_root}/diskstats"))
            .map(|t| parse_diskstats(&t))
            .unwrap_or_default();
        let root_mounts = std::fs::read_to_string(format!("{proc_root}/self/mounts"))
            .ok()
            .and_then(|m| root_device(&m));
        let root_raw = self
            .root_device_override
            .clone()
            .or(root_mounts)
            .or_else(|| {
                disks
                    .iter()
                    .find(|d| d.mount == "/")
                    .map(|d| d.device.clone())
            });
        let find_io_key = |device: &str| -> Option<String> {
            let wanted = normalize_device_name(device);
            if wanted.is_empty() {
                return None;
            }
            if counters.contains_key(device) {
                return Some(device.to_string());
            }
            counters
                .keys()
                .find(|name| normalize_device_name(name) == wanted)
                .cloned()
        };
        let root_key = root_raw.as_deref().and_then(find_io_key).or_else(|| {
            // Go's last-resort heuristic picks the most active device.
            counters
                .values()
                .max_by_key(|s| s.read_bytes().saturating_add(s.write_bytes()))
                .map(|s| s.name.clone())
        });
        let prev_map_at = self.disk_prev.take();
        let elapsed = prev_map_at
            .as_ref()
            .map(|(at, _)| now.duration_since(*at).as_secs_f64())
            .unwrap_or(0.0);
        let prev_map = prev_map_at.map(|(_, map)| map).unwrap_or_default();
        if let Some(key) = &root_key
            && let Some(cur) = counters.get(key)
        {
            replace_entry(
                stats,
                38,
                Cbor::Array(vec![
                    Cbor::Uint(cur.read_bytes()),
                    Cbor::Uint(cur.write_bytes()),
                ]),
            );
            if let Some(prev_stat) = prev_map.get(key)
                && elapsed > 0.0
            {
                let delta = disk_delta(prev_stat, cur, elapsed);
                replace_entry(
                    stats,
                    32,
                    Cbor::Array(vec![
                        Cbor::Uint(delta.read_bytes_per_s),
                        Cbor::Uint(delta.write_bytes_per_s),
                    ]),
                );
                replace_entry(
                    stats,
                    35,
                    Cbor::Array(delta.io_stats.into_iter().map(Cbor::Float).collect()),
                );
            }
        }
        // Root filesystem inodes.
        let (inodes_total, inodes_used) = statvfs_inodes("/");
        if inodes_total > 0 {
            replace_entry(stats, 45, Cbor::Float(inodes_total as f64));
            replace_entry(stats, 46, Cbor::Float(inodes_used as f64));
            replace_entry(
                info,
                31,
                Cbor::Float(round2(inodes_used as f64 / inodes_total as f64 * 100.0)),
            );
        }
        // TCP socket states.
        let read_net = |name: &str| {
            std::fs::read_to_string(format!("{proc_root}/net/{name}")).unwrap_or_default()
        };
        if let Some(counts) = parse_tcp_connections(
            &read_net("sockstat"),
            &read_net("sockstat6"),
            &read_net("snmp"),
        ) {
            replace_entry(
                stats,
                43,
                Cbor::Array(counts.into_iter().map(|v| Cbor::Uint(v as u64)).collect()),
            );
        }
        // NIC error/discard deltas since the previous sample.
        let cur_errors = read_nic_errors(&sys_root, network_names);
        let mut deltas = Vec::new();
        for name in network_names {
            let Some(cur) = cur_errors.get(name) else {
                continue;
            };
            let old = self
                .nic_prev
                .as_ref()
                .and_then(|prev| prev.get(name))
                .copied()
                .unwrap_or([0; 4]);
            let delta = [
                cur[0].saturating_sub(old[0]),
                cur[1].saturating_sub(old[1]),
                cur[2].saturating_sub(old[2]),
                cur[3].saturating_sub(old[3]),
            ];
            deltas.push((
                Cbor::Text(name.clone()),
                Cbor::Array(delta.into_iter().map(Cbor::Uint).collect()),
            ));
        }
        if deltas.is_empty() {
            stats.retain(|(key, _)| *key != 44);
        } else {
            replace_entry(stats, 44, Cbor::Map(deltas));
        }
        self.nic_prev = Some(cur_errors);
        // Swap I/O rates [in, out] bytes/sec from /proc/vmstat.
        if let Ok(vmstat) = std::fs::read_to_string(format!("{proc_root}/vmstat"))
            && let Some((swap_in, swap_out)) = parse_vmstat_swap(&vmstat)
        {
            if let Some((at, prev_in, prev_out)) = self.swap_prev {
                let secs = now.duration_since(at).as_secs_f64();
                if secs > 0.0 && swap_in >= prev_in && swap_out >= prev_out {
                    let page = 4096u64;
                    let in_rate = ((swap_in - prev_in) as f64 * page as f64 / secs).round() as u64;
                    let out_rate =
                        ((swap_out - prev_out) as f64 * page as f64 / secs).round() as u64;
                    replace_entry(
                        stats,
                        47,
                        Cbor::Array(vec![Cbor::Uint(in_rate), Cbor::Uint(out_rate)]),
                    );
                }
            }
            self.swap_prev = Some((now, swap_in, swap_out));
        }
        // Extra filesystems with per-filesystem usage, inodes and disk I/O.
        let env_extra = crate::get_env("EXTRA_FILESYSTEMS");
        let extras = extra_filesystems(env_extra.as_deref(), disks);
        if !extras.is_empty() {
            let mut fs_map = Vec::new();
            let mut pct_map = Vec::new();
            for extra in extras {
                let gib = |v: u64| round2(v as f64 / 1_073_741_824.0);
                let total_gib = gib(extra.total);
                let used_gib = gib(extra.used);
                let mut fs = vec![(0, Cbor::Float(total_gib)), (1, Cbor::Float(used_gib))];
                if extra.inodes_total > 0 {
                    fs.push((11, Cbor::Float(extra.inodes_total as f64)));
                    fs.push((12, Cbor::Float(extra.inodes_used as f64)));
                }
                if let Some(io_key) = find_io_key(&extra.device)
                    && let Some(cur) = counters.get(&io_key)
                {
                    fs.push((9, Cbor::Uint(cur.read_bytes())));
                    fs.push((10, Cbor::Uint(cur.write_bytes())));
                    if let Some(prev_stat) = prev_map.get(&io_key)
                        && elapsed > 0.0
                    {
                        let delta = disk_delta(prev_stat, cur, elapsed);
                        fs.push((6, Cbor::Uint(delta.read_bytes_per_s)));
                        fs.push((7, Cbor::Uint(delta.write_bytes_per_s)));
                        fs.push((
                            8,
                            Cbor::Array(delta.io_stats.into_iter().map(Cbor::Float).collect()),
                        ));
                    }
                }
                let output_key = if extra.display_name.is_empty() {
                    extra.key.clone()
                } else {
                    extra.display_name.clone()
                };
                fs_map.push((Cbor::Text(output_key.clone()), Cbor::map(fs)));
                let pct = if extra.total > 0 {
                    round2(extra.used as f64 / extra.total as f64 * 100.0)
                } else {
                    0.0
                };
                pct_map.push((Cbor::Text(output_key), Cbor::Float(pct)));
            }
            replace_entry(stats, 21, Cbor::Map(fs_map));
            replace_entry(info, 21, Cbor::Map(pct_map));
        }
        // Store all current disk counters as the next baseline.
        self.disk_prev = Some((now, counters));
    }
}

fn replace_entry(entries: &mut Vec<(i64, Cbor)>, key: i64, value: Cbor) {
    entries.retain(|(k, _)| *k != key);
    entries.push((key, value));
}

fn read_nic_errors(sys_root: &str, networks: &[String]) -> HashMap<String, [u64; 4]> {
    let mut names: Vec<String> = networks.to_vec();
    if names.is_empty()
        && let Ok(entries) = std::fs::read_dir(format!("{sys_root}/class/net"))
    {
        names = entries
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
    }
    let mut out = HashMap::new();
    for name in names {
        let base = format!("{sys_root}/class/net/{name}/statistics");
        let read = |file: &str| -> u64 {
            std::fs::read_to_string(format!("{base}/{file}"))
                .ok()
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0)
        };
        let values = [
            read("tx_errors"),
            read("rx_errors"),
            read("tx_dropped"),
            read("rx_dropped"),
        ];
        if values != [0; 4] || Path::new(&base).is_dir() {
            out.insert(name, values);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_and_computes_breakdown_and_per_core() {
        let prev =
            "cpu 100 20 30 800 10 5 5 0\ncpu0 50 10 15 400 5 2 3 0\ncpu1 50 10 15 400 5 3 2 0\n";
        let cur =
            "cpu 110 25 35 840 12 7 6 2\ncpu0 55 12 18 420 6 3 3 0\ncpu1 55 13 17 420 6 4 3 2\n";
        let (pt, pc) = parse_proc_stat(prev).unwrap();
        let (ct, cc) = parse_proc_stat(cur).unwrap();
        let (breakdown, cores) = cpu_usage(&pt, &pc, &ct, &cc).unwrap();
        assert_eq!(cores.len(), 2);
        assert!(cores[0] >= 30 && cores[0] <= 45);
        assert!(breakdown[4] > 50.0); // idle dominates
        assert_eq!(breakdown.len(), 8);
        assert!(cpu_usage(&pt, &pc, &pt, &pc).is_none());
    }

    #[test]
    fn parses_diskstats_and_disk_delta_with_32bit_wrap() {
        let wrap = 1u64 << 32;
        let prev = "   8       0 sda 1000 0 20000 900 500 0 10000 700 0 400 0\n".to_string();
        let cur = format!(
            "   8       0 sda 1010 0 21200 {} 520 0 10400 {} 0 {} {}\n",
            (wrap - 1000 + 300) % wrap,
            (wrap - 1000 + 400) % wrap,
            (wrap - 1000 + 1200) % wrap,
            (wrap - 1000 + 3000) % wrap
        );
        let pmap = parse_diskstats(&prev);
        let cmap = parse_diskstats(&cur);
        let p = pmap.get("sda").unwrap();
        let c = cmap.get("sda").unwrap();
        let mut p2 = p.clone();
        p2.read_time_ms = wrap - 1000;
        p2.write_time_ms = wrap - 1000;
        p2.io_time_ms = wrap - 1000;
        p2.weighted_io_ms = wrap - 1000;
        let d = disk_delta(&p2, c, 60.0);
        assert!((d.io_stats[0] - 0.5).abs() < 0.01);
        assert!((d.io_stats[1] - 0.67).abs() < 0.01);
        assert!((d.io_stats[2] - 2.0).abs() < 0.01);
        assert!((d.io_stats[3] - 30.0).abs() < 0.01);
        assert!((d.io_stats[4] - 20.0).abs() < 0.01);
        assert!((d.io_stats[5] - 5.0).abs() < 0.01);
        assert_eq!(d.read_bytes_per_s, 10240);
        assert_eq!(d.write_bytes_per_s, 3413);
    }

    #[test]
    fn normalizes_devices_and_parses_tcp_and_extra_fs() {
        assert_eq!(normalize_device_name("/dev/sda1"), "sda");
        assert_eq!(normalize_device_name("/dev/nvme0n1p2"), "nvme0n1");
        assert_eq!(normalize_device_name("/dev/mmcblk0p1"), "mmcblk0");
        assert_eq!(
            root_device("proc /proc proc rw 0 0\n/dev/sda2 / ext4 rw 0 0\n").as_deref(),
            Some("/dev/sda2")
        );
        let sockstat = "TCP: inuse 19 orphan 0 tw 2 alloc 49 mem 1330\nTCP6: inuse 3 orphan 0 tw 0 alloc 4 mem 10\n";
        let snmp = "Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs\nTcp: 1 200 120000 -1 10 20 0 0 22 100 200\nTcpExt: SyncookiesSent\nTcpExt: 0\n";
        assert_eq!(parse_tcp_connections(sockstat, "", snmp), Some([22, 2, 21]));
        assert_eq!(
            parse_tcp_connections(sockstat, "TCP6: inuse 3\n", snmp),
            Some([22, 2, 24])
        );
        assert!(parse_tcp_connections("", "", snmp).is_none());
        assert_eq!(
            parse_extra_fs_setting("/dev/sdb1__data, /mnt/foo"),
            vec![
                ("/dev/sdb1".to_string(), "data".to_string()),
                ("/mnt/foo".to_string(), String::new())
            ]
        );
        let disks = vec![
            DiskMount {
                mount: "/".into(),
                device: "/dev/sda2".into(),
                total: 100u64 << 30,
                avail: 50u64 << 30,
            },
            DiskMount {
                mount: "/mnt/storage".into(),
                device: "/dev/sdb1".into(),
                total: 10u64 << 30,
                avail: 4u64 << 30,
            },
            DiskMount {
                mount: "/extra-filesystems/data".into(),
                device: "/dev/sdc1".into(),
                total: 20u64 << 30,
                avail: 5u64 << 30,
            },
        ];
        let extras = extra_filesystems(Some("/dev/sdb1__data2"), &disks);
        assert_eq!(extras.len(), 2);
        let env_extra = extras.iter().find(|e| e.key == "sdb1").unwrap();
        assert_eq!(env_extra.display_name, "data2");
        assert_eq!(env_extra.used, 6u64 << 30);
        assert!(extras.iter().any(|e| e.key == "sdc1"));
    }

    #[test]
    fn parses_cgroup_cpu_memory_and_mountinfo() {
        let mountinfo = "36 35 0:31 / /sys/fs/cgroup rw,nosuid - cgroup2 cgroup2 rw\n37 35 0:32 / /sys/fs/cgroup/cpu,cpuacct rw - cgroup cgroup rw,cpuacct,cpu\n38 35 0:33 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n";
        assert_eq!(
            cgroup_v2_mountpoint(mountinfo).as_deref(),
            Some("/sys/fs/cgroup")
        );
        assert_eq!(
            cgroup_v1_mountpoint(mountinfo, "cpuacct").as_deref(),
            Some("/sys/fs/cgroup/cpu,cpuacct")
        );
        assert_eq!(
            cgroup_v1_mountpoint(mountinfo, "memory").as_deref(),
            Some("/sys/fs/cgroup/memory")
        );
        assert!(in_cgroup_v2("0::/init.scope\n"));
        assert!(!in_cgroup_v2("12:cpu:/foo\n"));
        assert_eq!(parse_cpu_list("0-3,5,8-9"), 7);
        let prev = CgroupCpuSample {
            usage_us: 1_000_000,
            user_us: 600_000,
            system_us: 300_000,
            cores: 2.0,
        };
        let cur = CgroupCpuSample {
            usage_us: 1_500_000,
            user_us: 800_000,
            system_us: 500_000,
            cores: 2.0,
        };
        let (total, breakdown) = cgroup_cpu_percent(&prev, &cur, 1.0).unwrap();
        assert_eq!(total, 25.0);
        assert_eq!(breakdown[0], 10.0);
        assert_eq!(breakdown[1], 10.0);
        assert_eq!(breakdown[4], 75.0);
        // v2 unlimited limit falls back to host total; file cache is subtracted,
        // shmem remains charged as used memory.
        let mem = cgroup_memory_metrics(1000, "max", "file 400\nshmem 100\n", true, 8192).unwrap();
        assert_eq!(mem.total, 8192);
        assert_eq!(mem.buff_cache, 300);
        assert_eq!(mem.used, 700);
        let mem_limited =
            cgroup_memory_metrics(1000, "2048", "file 400\nshmem 100\n", true, 8192).unwrap();
        assert_eq!(mem_limited.total, 2048);
        // v1 LONG_MAX sentinel is unlimited.
        let mem_v1 = cgroup_memory_metrics(
            500,
            "9223372036854771712",
            "total_cache 200\ntotal_shmem 50\n",
            false,
            4096,
        )
        .unwrap();
        assert_eq!(mem_v1.total, 4096);
        assert_eq!(mem_v1.used, 350);
        assert!(parse_vmstat_swap("pswpin 10\npswpout 20\n").is_some());
    }
}
