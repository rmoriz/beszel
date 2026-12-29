//! Btrfs filesystem inventory from sysfs, ported from `agent/btrfs`.

use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct BtrfsScrub {
    pub state: String,
    pub progress: String,
    pub errors: u64,
}

#[derive(Debug, Clone, Default)]
pub struct BtrfsFilesystem {
    pub uuid: String,
    pub name: String,
    pub size: u64,
    pub alloc: u64,
    pub raw: bool,
    pub health: String,
    pub nread: u64,
    pub nwrite: u64,
    pub devices: Vec<BtrfsDevice>,
    pub scrub: BtrfsScrub,
}

#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
pub struct BtrfsDevice {
    pub name: String,
    pub state: String,
    pub read_errs: u64,
    pub write_errs: u64,
    pub corruption_errs: u64,
}

fn read_string(path: &Path) -> String {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn read_u64(path: &Path) -> Option<u64> {
    read_string(path).parse::<u64>().ok()
}

pub fn parse_mounts(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in raw.lines() {
        let mut fields = line.split_whitespace();
        let Some(source) = fields.next() else {
            continue;
        };
        let Some(mountpoint) = fields.next() else {
            continue;
        };
        map.insert(source.to_string(), mountpoint.to_string());
        if let Some(name) = Path::new(source).file_name().and_then(|n| n.to_str()) {
            map.entry(name.to_string())
                .or_insert_with(|| mountpoint.to_string());
        }
    }
    map
}

/// Enumerate btrfs filesystems using a sysfs root, `/proc/self/mounts` text,
/// `/proc/self/mountinfo` text, scrub-state directory and optional usage lookup.
pub fn collect_filesystems_full(
    sys_root: &Path,
    mounts_text: &str,
    mountinfo_text: &str,
    scrub_dir: &Path,
    usage_lookup: impl Fn(&str) -> Option<(u64, u64)>,
) -> Vec<BtrfsFilesystem> {
    let fs_root = sys_root.join("fs/btrfs");
    let Ok(entries) = std::fs::read_dir(&fs_root) else {
        return Vec::new();
    };
    let mut mounts = parse_mounts(mounts_text);
    for (key, value) in parse_mountinfo_uuids(mountinfo_text) {
        mounts.entry(key).or_insert(value);
    }
    let mut dirs: Vec<_> = entries
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.is_dir())
        .collect();
    dirs.sort();
    let mut out = Vec::new();
    for dir in dirs {
        let Some(uuid) = dir
            .file_name()
            .and_then(|n| n.to_str())
            .map(ToString::to_string)
        else {
            continue;
        };
        if uuid == "features" {
            continue;
        }
        let mut fs =
            read_filesystem_with_scrub(&dir, uuid.clone(), &mounts, &usage_lookup, Some(scrub_dir));
        fs.uuid = uuid;
        out.push(fs);
    }
    out
}

/// Enumerate btrfs filesystems using a sysfs root and `/proc/self/mounts` text.
#[allow(dead_code)]
pub fn collect_filesystems(
    sys_root: &Path,
    mounts_text: &str,
    usage_lookup: impl Fn(&str) -> Option<(u64, u64)>,
) -> Vec<BtrfsFilesystem> {
    collect_filesystems_full(
        sys_root,
        mounts_text,
        "",
        Path::new("/var/lib/btrfs"),
        usage_lookup,
    )
}

/// Parse `/proc/self/mountinfo`, resolving each btrfs mount source's UUID via
/// BTRFS_IOC_FS_INFO. Produces `uuid:<uuid>` -> mountpoint entries.
pub fn parse_mountinfo_uuids(raw: &str) -> HashMap<String, String> {
    let mut mounts = HashMap::new();
    let mut resolved_devices = std::collections::HashSet::new();
    for line in raw.lines() {
        let Some((before, after)) = line.split_once(" - ") else {
            continue;
        };
        let fields: Vec<&str> = before.split_whitespace().collect();
        let fs: Vec<&str> = after.split_whitespace().collect();
        if fields.len() < 6 || fs.len() < 3 || fs[0] != "btrfs" {
            continue;
        }
        let device = fields[2];
        if !resolved_devices.insert(device.to_string()) {
            continue;
        }
        let path = unescape_mount_path(fields[4]);
        let uuid = mount_uuid(&path);
        if uuid.is_empty() {
            resolved_devices.remove(device);
            continue;
        }
        mounts.entry(format!("uuid:{uuid}")).or_insert(path);
    }
    mounts
}

fn unescape_mount_path(path: &str) -> String {
    path.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn read_filesystem_with_scrub(
    dir: &Path,
    uuid: String,
    mounts: &HashMap<String, String>,
    usage_lookup: &impl Fn(&str) -> Option<(u64, u64)>,
    scrub_dir: Option<&Path>,
) -> BtrfsFilesystem {
    let mut fs = read_filesystem(dir, uuid.clone(), mounts, usage_lookup);
    let raw_alloc = fs.alloc;
    if let Some(scrub_dir) = scrub_dir {
        let scrub_path = scrub_dir.join(format!("scrub.status.{uuid}"));
        if let Ok(content) = std::fs::read_to_string(&scrub_path) {
            let age = std::fs::metadata(&scrub_path)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|m| std::time::SystemTime::now().duration_since(m).ok());
            fs.scrub = read_scrub_content(&content, raw_alloc, age);
        }
    }
    fs
}

/// Parse btrfs-progs' scrub status record:
/// header line `scrub status:1`, then one `fsid:devid|key:value|...` line per device.
pub fn read_scrub_content(
    content: &str,
    raw_used: u64,
    age: Option<std::time::Duration>,
) -> BtrfsScrub {
    let Some((header, records)) = content.split_once('\n') else {
        return BtrfsScrub::default();
    };
    if header.trim() != "scrub status:1" || records.trim().is_empty() {
        return BtrfsScrub::default();
    }
    let mut finished = true;
    let mut canceled = false;
    let mut errors = 0u64;
    let mut scrubbed = 0u64;
    for line in records.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split('|');
        let _ = parts.next();
        let mut done = false;
        for field in parts {
            let Some((key, value)) = field.split_once(':') else {
                continue;
            };
            let number = value.trim().parse::<u64>().unwrap_or(0);
            match key.trim() {
                "read_errors" | "csum_errors" | "verify_errors" | "super_errors" => {
                    errors = errors.saturating_add(number);
                }
                "data_bytes_scrubbed" | "tree_bytes_scrubbed" => {
                    scrubbed = scrubbed.saturating_add(number);
                }
                "canceled" if number > 0 => canceled = true,
                "finished" if number > 0 => done = true,
                _ => {}
            }
        }
        finished = finished && done;
    }
    if canceled {
        return BtrfsScrub {
            state: "CANCELED".into(),
            progress: String::new(),
            errors,
        };
    }
    if finished {
        return BtrfsScrub {
            state: "FINISHED".into(),
            progress: String::new(),
            errors,
        };
    }
    if age.is_some_and(|age| age > std::time::Duration::from_secs(60)) {
        return BtrfsScrub::default();
    }
    let progress = if raw_used > 0 {
        let pct = (100.0 * scrubbed as f64 / raw_used as f64).min(100.0);
        format!("{pct:.2}%")
    } else {
        String::new()
    };
    BtrfsScrub {
        state: "SCANNING".into(),
        progress,
        errors,
    }
}

fn read_filesystem(
    dir: &Path,
    uuid: String,
    mounts: &HashMap<String, String>,
    usage_lookup: &impl Fn(&str) -> Option<(u64, u64)>,
) -> BtrfsFilesystem {
    let mut fs = BtrfsFilesystem {
        uuid: uuid.clone(),
        name: read_string(&dir.join("label")),
        health: "UNKNOWN".into(),
        ..Default::default()
    };
    let mut raw_alloc = 0u64;
    for kind in ["data", "metadata", "system"] {
        raw_alloc += read_u64(&dir.join(format!("allocation/{kind}/disk_used"))).unwrap_or(0);
    }
    let mut mountpoint = mounts
        .get(&format!("uuid:{uuid}"))
        .cloned()
        .unwrap_or_default();
    if fs.name.is_empty() {
        fs.name = mountpoint.clone();
    }
    let mut backing_size = 0u64;
    let mut device_names = Vec::new();
    if let Ok(devices) = std::fs::read_dir(dir.join("devices")) {
        for dev in devices.flatten() {
            let name = dev.file_name().to_string_lossy().to_string();
            device_names.push(name.clone());
            if mountpoint.is_empty()
                && let Some(mp) = mounts.get(&name)
            {
                mountpoint = mp.clone();
            }
            if fs.name.is_empty() {
                fs.name = mountpoint.clone();
            }
            let dev_dir = dir.join("devices").join(&name);
            if let Some(size) = read_u64(&dev_dir.join("size")) {
                backing_size = backing_size.saturating_add(size.saturating_mul(512));
            }
            let stat = read_string(&dev_dir.join("stat"));
            let fields: Vec<&str> = stat.split_whitespace().collect();
            if fields.len() >= 7 {
                fs.nread = fs
                    .nread
                    .saturating_add(fields[2].parse::<u64>().unwrap_or(0).saturating_mul(512));
                fs.nwrite = fs
                    .nwrite
                    .saturating_add(fields[6].parse::<u64>().unwrap_or(0).saturating_mul(512));
            }
        }
    }
    let mut capacity_available = false;
    let mut health_known = false;
    let mut io_device = String::new();
    let mut devinfo_present = true;
    if let Ok(devids) = std::fs::read_dir(dir.join("devinfo")) {
        let mut ids: Vec<_> = devids.flatten().map(|e| e.path()).collect();
        ids.sort();
        if !ids.is_empty() {
            capacity_available = true;
            health_known = true;
        }
        for dev_dir in ids {
            let devid_name = dev_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();
            if read_u64(&dev_dir.join("replace_target")) == Some(1) {
                continue;
            }
            let missing = read_string(&dev_dir.join("missing"));
            let mut state = "ONLINE".to_string();
            if missing == "1" {
                state = "MISSING".into();
                fs.health = "DEGRADED".into();
            } else if missing != "0" {
                state = "UNKNOWN".into();
                health_known = false;
            }
            let mut device = BtrfsDevice {
                name: format!("devid {devid_name}"),
                state,
                ..Default::default()
            };
            let errors = read_string(&dev_dir.join("error_stats"));
            for line in errors.lines() {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() == 2 {
                    let value = fields[1].parse::<u64>().unwrap_or(0);
                    match fields[0] {
                        "read_errs" => device.read_errs = value,
                        "write_errs" => device.write_errs = value,
                        "corruption_errs" => device.corruption_errs = value,
                        _ => {}
                    }
                }
            }
            fs.devices.push(device);
        }
    } else {
        devinfo_present = false;
        health_known = false;
    }
    if !devinfo_present && !mountpoint.is_empty() {
        let attached = if device_names.is_empty() {
            -1i64
        } else {
            device_names.len() as i64
        };
        let (io_capacity, io_health, devices, size, degraded) =
            ioctl_devices(&mountpoint, attached);
        if io_capacity || io_health {
            capacity_available = io_capacity;
            health_known = io_health;
            if degraded {
                fs.health = "DEGRADED".into();
            }
            if io_capacity {
                fs.size = size;
            }
            if !devices.is_empty() {
                fs.devices = devices;
            }
        }
    }
    if !capacity_available {
        fs.size = backing_size;
    }
    if fs.health != "DEGRADED" && health_known {
        fs.health = "ONLINE".into();
    }
    // A single online device also exposes its kernel name for duplicate-chart de-dup.
    if device_names.len() == 1 && fs.devices.len() == 1 && fs.health == "ONLINE" {
        io_device = device_names[0].clone();
    }
    let raw_used = raw_alloc;
    fs.size = backing_size;
    fs.alloc = raw_used;
    fs.raw = true;
    if let Some((used, available)) = usage_lookup(&mountpoint) {
        fs.size = used.saturating_add(available);
        fs.alloc = used;
        fs.raw = false;
    }
    if fs.name.is_empty() {
        fs.name = uuid;
    }
    let _ = io_device;
    fs
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct FsInfoArgs {
    max_id: u64,
    num_devices: u64,
    fsid: [u8; 16],
    reserved: [u8; 992],
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct DevInfoArgs {
    devid: u64,
    uuid: [u8; 16],
    bytes_used: u64,
    total_bytes: u64,
    reserved: [u8; 3032],
    path: [u8; 1024],
}

#[cfg(target_os = "linux")]
fn ioctl_fs_info(path: &str) -> Option<FsInfoArgs> {
    use std::os::unix::io::AsRawFd;
    let file = std::fs::File::open(path).ok()?;
    let mut args = FsInfoArgs {
        max_id: 0,
        num_devices: 0,
        fsid: [0; 16],
        reserved: [0; 992],
    };
    // BTRFS_IOC_FS_INFO = _IOR(0x94, 31, 1024)
    let request: libc::c_ulong = 0x8400_941f;
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), request as _, &mut args) };
    if rc == 0 { Some(args) } else { None }
}

#[cfg(target_os = "linux")]
fn ioctl_dev_info(path: &str, devid: u64) -> Result<DevInfoArgs, i32> {
    use std::os::unix::io::AsRawFd;
    let file = std::fs::File::open(path).map_err(|err| err.raw_os_error().unwrap_or(0))?;
    let mut args = DevInfoArgs {
        devid,
        uuid: [0; 16],
        bytes_used: 0,
        total_bytes: 0,
        reserved: [0; 3032],
        path: [0; 1024],
    };
    // BTRFS_IOC_DEV_INFO = _IOWR(0x94, 30, 4096)
    let request: libc::c_ulong = 0xd000_941e;
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), request as _, &mut args) };
    if rc == 0 {
        Ok(args)
    } else {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    }
}

#[cfg(target_os = "linux")]
fn mount_uuid(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let Some(info) = ioctl_fs_info(path) else {
        return String::new();
    };
    let id = info.fsid;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        id[0],
        id[1],
        id[2],
        id[3],
        id[4],
        id[5],
        id[6],
        id[7],
        id[8],
        id[9],
        id[10],
        id[11],
        id[12],
        id[13],
        id[14],
        id[15]
    )
}

#[cfg(not(target_os = "linux"))]
fn mount_uuid(_path: &str) -> String {
    String::new()
}

#[cfg(target_os = "linux")]
fn ioctl_devices(mountpoint: &str, attached: i64) -> (bool, bool, Vec<BtrfsDevice>, u64, bool) {
    let Some(info) = ioctl_fs_info(mountpoint) else {
        return (false, false, Vec::new(), 0, false);
    };
    if info.num_devices == 0 {
        return (false, false, Vec::new(), 0, false);
    }
    let mut devices = Vec::new();
    let mut size = 0u64;
    let mut probed = 0u64;
    let mut missing = 0u64;
    let mut degraded = false;
    for devid in 1..=info.max_id {
        if probed >= info.num_devices {
            break;
        }
        match ioctl_dev_info(mountpoint, devid) {
            Err(errno) if errno == libc::ENODEV => continue,
            Err(_) => return (false, false, Vec::new(), 0, false),
            Ok(dev) => {
                probed += 1;
                size = size.saturating_add(dev.total_bytes);
                let path_len = dev
                    .path
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(dev.path.len());
                let path = String::from_utf8_lossy(&dev.path[..path_len]).to_string();
                let is_missing = path.is_empty() || path.starts_with("<missing");
                let state = if is_missing {
                    missing += 1;
                    degraded = true;
                    "MISSING"
                } else {
                    "ONLINE"
                };
                devices.push(BtrfsDevice {
                    name: format!("devid {devid}"),
                    state: state.to_string(),
                    ..Default::default()
                });
            }
        }
    }
    if probed != info.num_devices {
        return (false, false, Vec::new(), 0, false);
    }
    if attached >= 0 && (attached as u64) + missing < info.num_devices {
        degraded = true;
        for member in &mut devices {
            if member.state == "ONLINE" {
                member.state = "UNKNOWN".into();
            }
        }
    }
    (true, true, devices, size, degraded)
}

#[cfg(not(target_os = "linux"))]
fn ioctl_devices(_mountpoint: &str, _attached: i64) -> (bool, bool, Vec<BtrfsDevice>, u64, bool) {
    (false, false, Vec::new(), 0, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, content).unwrap();
    }

    #[test]
    fn parses_sysfs_filesystem_and_usage_override() {
        let root = std::env::temp_dir().join(format!("beszel-btrfs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let fsdir = root.join("fs/btrfs/11111111-2222-3333-4444-555555555555");
        write(&fsdir.join("label"), "data\n");
        write(&fsdir.join("allocation/data/disk_used"), "1000\n");
        write(&fsdir.join("allocation/metadata/disk_used"), "200\n");
        write(&fsdir.join("devices/sda1/size"), "2048\n");
        write(&fsdir.join("devices/sda1/stat"), "1 0 10 0 2 0 20\n");
        write(&fsdir.join("devinfo/1/missing"), "0\n");
        write(
            &fsdir.join("devinfo/1/error_stats"),
            "read_errs 3\nwrite_errs 4\ncorruption_errs 5\n",
        );
        let mounts = "/dev/sda1 /mnt/data btrfs rw 0 0\n";
        let fses = collect_filesystems(&root, mounts, |mp| {
            if mp == "/mnt/data" {
                Some((700, 300))
            } else {
                None
            }
        });
        assert_eq!(fses.len(), 1);
        let fs = &fses[0];
        assert_eq!(fs.name, "data");
        assert_eq!(fs.size, 1000);
        assert_eq!(fs.alloc, 700);
        assert!(!fs.raw);
        assert_eq!(fs.health, "ONLINE");
        assert_eq!(fs.nread, 10 * 512);
        assert_eq!(fs.nwrite, 20 * 512);
        assert_eq!(fs.devices.len(), 1);
        assert_eq!(fs.devices[0].name, "devid 1");
        assert_eq!(fs.devices[0].read_errs, 3);
        assert_eq!(fs.devices[0].corruption_errs, 5);

        // Without a usage lookup the raw backing size and allocation are used.
        let raw = collect_filesystems(&root, mounts, |_| None);
        assert!(raw[0].raw);
        assert_eq!(raw[0].size, 2048 * 512);
        assert_eq!(raw[0].alloc, 1200);

        write(&fsdir.join("devinfo/1/missing"), "1\n");
        let degraded = collect_filesystems(&root, mounts, |_| None);
        assert_eq!(degraded[0].health, "DEGRADED");
        assert_eq!(degraded[0].devices[0].state, "MISSING");
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn parses_scrub_status_records() {
        let content = "scrub status:1\nfsid1:1|finished:0|data_bytes_scrubbed:25|read_errors:1|csum_errors:2|tree_bytes_scrubbed:25|canceled:0\n";
        let scrub = read_scrub_content(content, 100, Some(std::time::Duration::from_secs(5)));
        assert_eq!(scrub.state, "SCANNING");
        assert_eq!(scrub.progress, "50.00%");
        assert_eq!(scrub.errors, 3);

        let finished = "scrub status:1\nfsid1:1|finished:1|data_bytes_scrubbed:100|canceled:0\n";
        let scrub = read_scrub_content(finished, 100, Some(std::time::Duration::from_secs(9999)));
        assert_eq!(scrub.state, "FINISHED");

        let canceled = "scrub status:1\nfsid1:1|finished:0|canceled:1|verify_errors:4\n";
        let scrub = read_scrub_content(canceled, 100, None);
        assert_eq!(scrub.state, "CANCELED");
        assert_eq!(scrub.errors, 4);

        let stale = "scrub status:1\nfsid1:1|finished:0|data_bytes_scrubbed:10\n";
        assert_eq!(
            read_scrub_content(stale, 100, Some(std::time::Duration::from_secs(120))).state,
            ""
        );
        assert_eq!(read_scrub_content("bad header\n", 100, None).state, "");
    }

    #[test]
    fn unescapes_mount_paths() {
        assert_eq!(
            unescape_mount_path("/mnt/my\\040disk\\134x"),
            "/mnt/my disk\\x"
        );
    }
}
