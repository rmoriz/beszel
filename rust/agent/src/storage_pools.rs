//! ZFS detail collection for the GetZfsData action, backed by
//! `zpool list`, `zpool status`, and `zfs list` like `agent/storage_pool.go`
//! and `agent/zfs`.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::cbor::Cbor;

const DETAIL_INTERVAL: Duration = Duration::from_secs(3600);

static CACHE: LazyLock<Mutex<Option<(Instant, Cbor)>>> = LazyLock::new(|| Mutex::new(None));

#[derive(Debug, Clone, Default)]
struct Pool {
    name: String,
    size: u64,
    alloc: u64,
    free: u64,
    health: String,
    raw: bool,
}

#[derive(Debug, Clone, Default)]
struct Dataset {
    name: String,
    used: u64,
    avail: u64,
    mountpoint: String,
}

#[derive(Debug, Clone, Default)]
struct PoolStatus {
    status: String,
    scrub_state: String,
    scrub_progress: String,
    scrub_errors: u64,
    vdevs: Vec<(String, String, u64, u64, u64)>,
}

pub async fn get_zfs_detail(force: bool) -> Cbor {
    if !force
        && let Ok(cache) = CACHE.lock()
        && let Some((at, data)) = cache.as_ref()
        && at.elapsed() < DETAIL_INTERVAL
    {
        return data.clone();
    }
    let previous = CACHE
        .lock()
        .ok()
        .and_then(|c| c.as_ref().map(|(_, d)| d.clone()));
    match tokio::task::spawn_blocking(collect_detail).await {
        Ok(Ok(data)) => {
            if let Ok(mut cache) = CACHE.lock() {
                *cache = Some((Instant::now(), data.clone()));
            }
            data
        }
        Ok(Err(err)) => {
            eprintln!("ZFS detail collection failed: {err}");
            previous.unwrap_or_else(empty_detail)
        }
        Err(err) => {
            eprintln!("ZFS detail task failed: {err}");
            previous.unwrap_or_else(empty_detail)
        }
    }
}

fn empty_detail() -> Cbor {
    json_to_cbor(&json!({
        "pools": [],
        "complete": true,
        "completeBackends": ["zfs"]
    }))
}

fn run_command(name: &str, args: &[&str]) -> Result<String, String> {
    // SPAWNS: original ZFS backend runs zpool/zfs CLI utilities
    let output = duct::cmd(name, args)
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .stdout_capture()
        .stderr_capture()
        .unchecked()
        .run()
        .map_err(|err| format!("{name}: {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("no pools available") {
            return Ok(String::new());
        }
        return Err(format!("{name} failed: {}", stderr.trim()));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn collect_detail() -> Result<Cbor, String> {
    let list = match run_command(
        "zpool",
        &["list", "-Hp", "-o", "name,size,alloc,free,health"],
    ) {
        Ok(out) => out,
        Err(err) if err.contains("No such file") || err.contains("not found") => {
            return Ok(empty_detail());
        }
        Err(err) => return Err(err),
    };
    let mut pools = parse_zpool_list(&list);
    if pools.is_empty() {
        return Ok(empty_detail());
    }
    // Prefer root dataset usable capacity when available.
    if let Ok(roots) = run_command(
        "zfs",
        &["list", "-Hp", "-d", "0", "-o", "name,used,avail,refquota"],
    ) {
        let roots = parse_root_datasets(&roots);
        for pool in &mut pools {
            if let Some((used, avail)) = roots.get(&pool.name) {
                pool.size = used + avail;
                pool.alloc = *used;
                pool.free = *avail;
                pool.raw = false;
            } else {
                pool.raw = true;
            }
        }
    } else {
        for pool in &mut pools {
            pool.raw = true;
        }
    }
    let datasets = run_command("zfs", &["list", "-Hp", "-o", "name,used,avail,mountpoint"])
        .map(|out| parse_datasets(&out))
        .unwrap_or_default();
    let statuses = run_command("zpool", &["status", "-p"])
        .map(|out| parse_zpool_status(&out))
        .unwrap_or_default();
    let status_by_pool: HashMap<String, PoolStatus> = statuses;
    let mut pool_values = Vec::new();
    for pool in &pools {
        let mut value = json!({
            "displayName": pool.name,
            "raw": pool.raw,
            "name": pool.name,
            "health": pool.health,
            "size": pool.size,
            "alloc": pool.alloc,
            "free": pool.free,
        });
        if let Some(status) = status_by_pool.get(&pool.name) {
            if !status.status.is_empty() {
                value["status"] = Value::String(status.status.clone());
            }
            if !status.scrub_state.is_empty() && status.scrub_state != "NONE" {
                value["scrub"] = json!({
                    "state": status.scrub_state,
                    "progress": status.scrub_progress,
                    "errors": status.scrub_errors,
                });
            }
            if !status.vdevs.is_empty() {
                let vdevs: Vec<Value> = status
                    .vdevs
                    .iter()
                    .map(|(name, state, read, write, cksum)| {
                        json!({
                            "name": name,
                            "state": state,
                            "readErrs": read,
                            "writeErrs": write,
                            "checksumErrs": cksum,
                        })
                    })
                    .collect();
                value["vdevs"] = Value::Array(vdevs);
            }
        }
        let pool_datasets: Vec<Value> = datasets
            .iter()
            .filter(|ds| pool_of_dataset(&ds.name) == pool.name)
            .map(|ds| {
                json!({
                    "name": ds.name,
                    "used": ds.used,
                    "avail": ds.avail,
                    "mount": ds.mountpoint,
                })
            })
            .collect();
        if !pool_datasets.is_empty() {
            value["datasets"] = Value::Array(pool_datasets);
        }
        pool_values.push(value);
    }
    // Btrfs filesystem details (including scrub records and device error counters).
    let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let disks = sysinfo::Disks::new_with_refreshed_list();
    let usage_lookup = |mountpoint: &str| -> Option<(u64, u64)> {
        if mountpoint.is_empty() {
            return None;
        }
        let disk = disks
            .list()
            .iter()
            .find(|d| d.mount_point().to_string_lossy() == mountpoint)?;
        let total = disk.total_space();
        let available = disk.available_space();
        if total == 0 {
            return None;
        }
        Some((total.saturating_sub(available), available))
    };
    let btrfs_filesystems = crate::btrfs::collect_filesystems_full(
        std::path::Path::new("/sys"),
        &mounts,
        &mountinfo,
        std::path::Path::new("/var/lib/btrfs"),
        usage_lookup,
    );
    for fs in btrfs_filesystems {
        let mut value = json!({
            "displayName": fs.name,
            "raw": fs.raw,
            "name": format!("b:{}", fs.uuid),
            "health": fs.health,
            "size": fs.size,
            "alloc": fs.alloc,
            "free": fs.size.saturating_sub(fs.alloc),
        });
        if !fs.scrub.state.is_empty() {
            value["scrub"] = json!({
                "state": fs.scrub.state,
                "progress": fs.scrub.progress,
                "errors": fs.scrub.errors,
            });
        }
        if !fs.devices.is_empty() {
            let vdevs: Vec<Value> = fs
                .devices
                .iter()
                .map(|dev| {
                    json!({
                        "name": dev.name,
                        "state": dev.state,
                        "readErrs": dev.read_errs,
                        "writeErrs": dev.write_errs,
                        "checksumErrs": dev.corruption_errs,
                    })
                })
                .collect();
            value["vdevs"] = Value::Array(vdevs);
        }
        pool_values.push(value);
    }
    Ok(json_to_cbor(&json!({
        "pools": pool_values,
        "complete": true,
        "completeBackends": ["zfs", "btrfs"]
    })))
}

fn parse_zpool_list(out: &str) -> Vec<Pool> {
    let mut pools = Vec::new();
    for line in out.lines() {
        let line = line.trim();
        if line.is_empty() || line == "no pools available" {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() < 5 {
            continue;
        }
        let Ok(size) = fields[1].parse::<u64>() else {
            continue;
        };
        let Ok(alloc) = fields[2].parse::<u64>() else {
            continue;
        };
        let Ok(free) = fields[3].parse::<u64>() else {
            continue;
        };
        pools.push(Pool {
            name: fields[0].to_string(),
            size,
            alloc,
            free,
            health: fields[4].to_string(),
            raw: false,
        });
    }
    pools
}

fn parse_root_datasets(out: &str) -> HashMap<String, (u64, u64)> {
    let mut roots = HashMap::new();
    for line in out.lines() {
        let fields: Vec<&str> = line.trim().split('\t').collect();
        if fields.len() != 4 || (fields[3] != "0" && fields[3] != "none") {
            continue;
        }
        let (Ok(used), Ok(avail)) = (fields[1].parse::<u64>(), fields[2].parse::<u64>()) else {
            continue;
        };
        roots.insert(fields[0].to_string(), (used, avail));
    }
    roots
}

fn parse_datasets(out: &str) -> Vec<Dataset> {
    let mut datasets = Vec::new();
    for line in out.lines() {
        let fields: Vec<&str> = line.trim().split('\t').collect();
        if fields.len() < 4 {
            continue;
        }
        let Ok(used) = fields[1].parse::<u64>() else {
            continue;
        };
        let Ok(avail) = fields[2].parse::<u64>() else {
            continue;
        };
        datasets.push(Dataset {
            name: fields[0].to_string(),
            used,
            avail,
            mountpoint: fields[3].to_string(),
        });
    }
    datasets
}

fn pool_of_dataset(name: &str) -> &str {
    name.split('/').next().unwrap_or(name)
}

fn parse_zpool_status(out: &str) -> HashMap<String, PoolStatus> {
    let mut statuses: HashMap<String, PoolStatus> = HashMap::new();
    let mut current: Option<String> = None;
    let mut in_config = false;
    for line in out.lines() {
        if let Some(rest) = line.strip_prefix("  pool: ") {
            let name = rest.trim().to_string();
            statuses.entry(name.clone()).or_default();
            current = Some(name);
            in_config = false;
            continue;
        }
        let Some(pool_name) = current.as_ref() else {
            continue;
        };
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("state: ") {
            if let Some(status) = statuses.get_mut(pool_name) {
                status.status = rest.trim().to_string();
            }
            continue;
        }
        if trimmed.starts_with("scan:") || trimmed.starts_with("scrub:") {
            if let Some(status) = statuses.get_mut(pool_name) {
                parse_scan_line(trimmed, status);
            }
            continue;
        }
        if trimmed == "config:" {
            in_config = true;
            continue;
        }
        if in_config {
            if trimmed.starts_with("errors:") {
                in_config = false;
                continue;
            }
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with("NAME ") {
                continue;
            }
            let fields: Vec<&str> = trimmed.split_whitespace().collect();
            if fields.len() >= 5
                && let (Ok(read), Ok(write), Ok(cksum)) = (
                    fields[fields.len() - 3].parse::<u64>(),
                    fields[fields.len() - 2].parse::<u64>(),
                    fields[fields.len() - 1].parse::<u64>(),
                )
            {
                let name_end = fields.len() - 4;
                let name = fields[..name_end].join(" ");
                let state = fields[name_end].to_string();
                if let Some(status) = statuses.get_mut(pool_name) {
                    status.vdevs.push((name, state, read, write, cksum));
                }
            }
        }
    }
    for status in statuses.values_mut() {
        if status.scrub_state.is_empty() {
            status.scrub_state = "NONE".into();
        }
    }
    statuses
}

fn parse_scan_line(line: &str, status: &mut PoolStatus) {
    let lower = line.to_ascii_lowercase();
    status.scrub_state =
        if lower.contains("scrub in progress") || lower.contains("resilver in progress") {
            "SCANNING".into()
        } else if lower.contains("scrub repaired")
            || lower.contains("scrub finished")
            || lower.contains("resilvered")
            || lower.contains("scrub canceled")
        {
            "FINISHED".into()
        } else {
            "NONE".into()
        };
    if let Some(pct) = line.find('%') {
        let bytes = line.as_bytes();
        let mut start = pct;
        while start > 0
            && (bytes[start - 1].is_ascii_digit()
                || bytes[start - 1] == b'.'
                || bytes[start - 1] == b' ')
        {
            start -= 1;
        }
        let token = line[start..=pct].trim();
        if !token.is_empty() && token.bytes().any(|b| b.is_ascii_digit()) {
            status.scrub_progress = token.to_string();
        }
    }
    if let Some(idx) = lower.find("with ") {
        let rest = &lower[idx + 5..];
        let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(errors) = num.parse::<u64>() {
            status.scrub_errors = errors;
        }
    }
}

fn json_to_cbor(value: &Value) -> Cbor {
    match value {
        Value::Null => Cbor::Null,
        Value::Bool(b) => Cbor::Bool(*b),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Cbor::Uint(u)
            } else if let Some(i) = n.as_i64() {
                Cbor::Int(i)
            } else {
                Cbor::Float(n.as_f64().unwrap_or(0.0))
            }
        }
        Value::String(s) => Cbor::Text(s.clone()),
        Value::Array(items) => Cbor::Array(items.iter().map(json_to_cbor).collect()),
        Value::Object(map) => Cbor::Map(
            map.iter()
                .map(|(k, v)| (Cbor::Text(k.clone()), json_to_cbor(v)))
                .collect(),
        ),
    }
}

// ---------------------------------------------------------------------------
// Combined ZFS/Btrfs pool stats for Stats key 39
// ---------------------------------------------------------------------------

fn pool_stats_cbor(total_gib: f64, used_gib: f64, health: &str, raw: bool, display: &str) -> Cbor {
    let mut entries = vec![(0, Cbor::Float(total_gib)), (1, Cbor::Float(used_gib))];
    if !health.is_empty() {
        entries.push((4, Cbor::Text(health.to_string())));
    }
    if raw {
        entries.push((5, Cbor::Bool(true)));
    }
    if !display.is_empty() {
        entries.push((8, Cbor::Text(display.to_string())));
    }
    Cbor::map(entries)
}

fn collect_pool_stats_blocking() -> Cbor {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let mut entries: Vec<(Cbor, Cbor)> = Vec::new();
    // ZFS pools
    if let Ok(list) = run_command(
        "zpool",
        &["list", "-Hp", "-o", "name,size,alloc,free,health"],
    ) && !list.trim().is_empty()
    {
        let mut pools = parse_zpool_list(&list);
        if let Ok(roots) = run_command(
            "zfs",
            &["list", "-Hp", "-d", "0", "-o", "name,used,avail,refquota"],
        ) {
            let roots = parse_root_datasets(&roots);
            for pool in &mut pools {
                if let Some((used, avail)) = roots.get(&pool.name) {
                    pool.size = used + avail;
                    pool.alloc = *used;
                    pool.free = *avail;
                    pool.raw = false;
                } else {
                    pool.raw = true;
                }
            }
        } else {
            for pool in &mut pools {
                pool.raw = true;
            }
        }
        for pool in pools {
            entries.push((
                Cbor::Text(pool.name.clone()),
                pool_stats_cbor(
                    pool.size as f64 / GIB,
                    pool.alloc as f64 / GIB,
                    &pool.health,
                    pool.raw,
                    &pool.name,
                ),
            ));
        }
    }
    // Btrfs filesystems
    let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    let disks = sysinfo::Disks::new_with_refreshed_list();
    let usage_lookup = |mountpoint: &str| -> Option<(u64, u64)> {
        if mountpoint.is_empty() {
            return None;
        }
        let disk = disks
            .list()
            .iter()
            .find(|d| d.mount_point().to_string_lossy() == mountpoint)?;
        let total = disk.total_space();
        let available = disk.available_space();
        if total == 0 {
            return None;
        }
        let used = total.saturating_sub(available);
        Some((used, available))
    };
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let filesystems = crate::btrfs::collect_filesystems_full(
        std::path::Path::new("/sys"),
        &mounts,
        &mountinfo,
        std::path::Path::new("/var/lib/btrfs"),
        usage_lookup,
    );
    for fs in filesystems {
        entries.push((
            Cbor::Text(format!("b:{}", fs.uuid)),
            pool_stats_cbor(
                fs.size as f64 / GIB,
                fs.alloc as f64 / GIB,
                &fs.health,
                fs.raw,
                &fs.name,
            ),
        ));
    }
    Cbor::Map(entries)
}

pub async fn collect_pool_stats() -> Cbor {
    tokio::task::spawn_blocking(collect_pool_stats_blocking)
        .await
        .unwrap_or_else(|_| Cbor::Map(vec![]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_zpool_list_roots_and_datasets() {
        let out = "tank\t1000\t400\t600\tONLINE\n";
        let pools = parse_zpool_list(out);
        assert_eq!(pools.len(), 1);
        assert_eq!(pools[0].name, "tank");
        assert_eq!(pools[0].alloc, 400);
        assert_eq!(pools[0].health, "ONLINE");

        let roots = parse_root_datasets("tank\t300\t500\t0\nother\t1\t2\t100\n");
        assert_eq!(roots.get("tank"), Some(&(300, 500)));
        assert!(!roots.contains_key("other"));

        let datasets = parse_datasets("tank/data\t100\t200\t/mnt/data\ntank\t300\t500\t/tank\n");
        assert_eq!(datasets.len(), 2);
        assert_eq!(datasets[0].mountpoint, "/mnt/data");
    }

    #[test]
    fn parses_zpool_status_with_vdevs_and_scrub() {
        let out = "  pool: tank\n state: ONLINE\n scan: scrub repaired 0B in 00:01:00 with 0 errors on Sun\nconfig:\n\n\tNAME        STATE     READ WRITE CKSUM\n\ttank        ONLINE       0     0     0\n\t  sda       ONLINE       1     2     3\n\nerrors: No known data errors\n";
        let statuses = parse_zpool_status(out);
        let status = statuses.get("tank").unwrap();
        assert_eq!(status.status, "ONLINE");
        assert_eq!(status.scrub_state, "FINISHED");
        assert_eq!(status.vdevs.len(), 2);
        assert_eq!(status.vdevs[1].0, "sda");
        assert_eq!(status.vdevs[1].4, 3);
    }
}
