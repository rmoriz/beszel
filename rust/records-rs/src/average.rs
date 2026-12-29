//! Averaging helpers for stats records.

use std::collections::BTreeMap;

use sqlx::{Row, SqliteConnection, SqlitePool};

use crate::types::{
    Battery, ContainerStats, FsStats, GpuData, GuestStats, MonitorStats, StatsRecord, SystemStats,
    ZfsPool,
};

const GB: f64 = 1024.0 * 1024.0 * 1024.0;

// Round float to two decimals, matching Go's math.Round(value*100)/100.
fn two_decimals(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

// memoryBytes returns memory bytes, swap bytes, and max used memory bytes for a record,
// converting the deprecated GB fields of records created before 0.21.1.
fn memory_bytes(stats: &SystemStats) -> ([u64; 4], [u64; 2], u64) {
    let mut mem = stats.mem_bytes;
    let mut swap = stats.swap_bytes;
    let mut max_used = stats.max_mem_bytes;
    if mem == [0; 4] {
        mem = [
            (stats.mem * GB) as u64,
            (stats.mem_used * GB) as u64,
            (stats.mem_buff_cache * GB) as u64,
            (stats.mem_zfs_arc * GB) as u64,
        ];
    }
    if swap == [0; 2] {
        swap = [(stats.swap * GB) as u64, (stats.swap_used * GB) as u64];
    }
    if max_used == 0 {
        max_used = (stats.max_mem * GB) as u64;
    }
    (mem, swap, max_used)
}

fn bytes_to_gigabytes(bytes: u64) -> f64 {
    two_decimals(bytes as f64 / GB)
}

fn has_battery(legacy: Battery, batteries: &Option<BTreeMap<String, u8>>) -> bool {
    legacy != [0, 0] || batteries.as_ref().is_some_and(|m| !m.is_empty())
}

/// Calculate the average stats of system_stats records.
/// Records must be in creation order: some fields keep the value of the last record.
pub fn average_system_stats(records: &[StatsRecord]) -> SystemStats {
    let mut stats = Vec::with_capacity(records.len());
    for record in records {
        match serde_json::from_slice::<Option<SystemStats>>(&record.stats) {
            Ok(Some(s)) => stats.push(s),
            Ok(None) => stats.push(SystemStats::default()),
            Err(_) => continue,
        }
    }
    average_system_stats_slice(&stats)
}

/// Compute the average of a slice of system stats.
pub fn average_system_stats_slice(records: &[SystemStats]) -> SystemStats {
    let mut sum = SystemStats::default();
    let count = records.len();
    if count == 0 {
        return sum;
    }
    let count_f = count as f64;
    let count_u = count as u64;

    let mut wifi_sums: BTreeMap<String, i64> = BTreeMap::new();
    let mut wifi_counts: BTreeMap<String, i64> = BTreeMap::new();
    let mut battery_sum: u64 = 0;
    let mut battery_count: u64 = 0;
    let mut battery_sums: BTreeMap<String, u64> = BTreeMap::new();
    let mut battery_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut cpu_cores_sums: Vec<u64> = Vec::new();
    let mut cpu_breakdown_sums: Vec<f64> = Vec::new();
    let mut temp_counts: BTreeMap<String, f64> = BTreeMap::new();
    let mut fan_sums: Option<BTreeMap<String, u64>> = None;
    let mut fan_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut inode_count: f64 = 0.0;
    let mut fs_inode_counts: BTreeMap<String, f64> = BTreeMap::new();
    let mut zfs_pool_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut zfs_capacity_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut swap_io_sum = [0u64; 2];
    let mut swap_io_count: u64 = 0;
    let mut tcp_sums = [0u64; 3];
    let mut tcp_count: u64 = 0;

    for stats in records {
        if let Some(wifi) = &stats.wifi {
            for (id, signal) in wifi {
                *wifi_sums.entry(id.clone()).or_insert(0) += i64::from(*signal);
                *wifi_counts.entry(id.clone()).or_insert(0) += 1;
            }
        }

        sum.cpu += stats.cpu;
        if let Some(breakdown) = &stats.cpu_breakdown {
            if cpu_breakdown_sums.len() < breakdown.len() {
                cpu_breakdown_sums.resize(breakdown.len(), 0.0);
            }
            for (j, value) in breakdown.iter().enumerate() {
                cpu_breakdown_sums[j] += *value;
            }
        }

        let (mem_bytes, swap_bytes, max_mem_bytes) = memory_bytes(stats);
        for (j, value) in mem_bytes.iter().enumerate() {
            sum.mem_bytes[j] = sum.mem_bytes[j].wrapping_add(*value);
        }
        sum.swap_bytes[0] = sum.swap_bytes[0].wrapping_add(swap_bytes[0]);
        sum.swap_bytes[1] = sum.swap_bytes[1].wrapping_add(swap_bytes[1]);
        sum.mem_pct += stats.mem_pct;
        if let Some(swap_io) = stats.swap_io {
            swap_io_sum[0] = swap_io_sum[0].wrapping_add(swap_io[0]);
            swap_io_sum[1] = swap_io_sum[1].wrapping_add(swap_io[1]);
            swap_io_count += 1;
        }
        sum.disk_total += stats.disk_total;
        sum.disk_used += stats.disk_used;
        sum.disk_pct += stats.disk_pct;
        if stats.inodes_total > 0.0 {
            sum.inodes_total += stats.inodes_total;
            sum.inodes_used += stats.inodes_used;
            inode_count += 1.0;
        }
        sum.network_sent += stats.network_sent;
        sum.network_recv += stats.network_recv;
        for i in 0..3 {
            sum.load_avg[i] += stats.load_avg[i];
        }
        for i in 0..2 {
            sum.bandwidth[i] = sum.bandwidth[i].wrapping_add(stats.bandwidth[i]);
            sum.disk_io[i] = sum.disk_io[i].wrapping_add(stats.disk_io[i]);
        }
        for i in 0..6 {
            sum.disk_io_stats[i] += stats.disk_io_stats[i];
        }
        if stats.tcp_connections != [0; 3] {
            for i in 0..3 {
                tcp_sums[i] = tcp_sums[i].wrapping_add(u64::from(stats.tcp_connections[i]));
            }
            tcp_count += 1;
        }
        if has_battery(stats.battery, &stats.batteries) {
            battery_sum = battery_sum.wrapping_add(u64::from(stats.battery[0]));
            battery_count += 1;
            sum.battery[1] = stats.battery[1];
        }
        if let Some(batteries) = &stats.batteries {
            for (name, percent) in batteries {
                let total = battery_sums.entry(name.clone()).or_insert(0);
                *total = total.wrapping_add(u64::from(*percent));
                *battery_counts.entry(name.clone()).or_insert(0) += 1;
            }
        }

        if let Some(cores) = &stats.cpu_cores_usage {
            if cpu_cores_sums.len() < cores.len() {
                cpu_cores_sums.resize(cores.len(), 0);
            }
            for (j, value) in cores.iter().enumerate() {
                cpu_cores_sums[j] = cpu_cores_sums[j].wrapping_add(u64::from(*value));
            }
        }

        // Set peak values.
        sum.max_cpu = sum.max_cpu.max(stats.max_cpu).max(stats.cpu);
        sum.max_mem_bytes = sum.max_mem_bytes.max(max_mem_bytes).max(mem_bytes[1]);
        sum.max_network_sent = sum
            .max_network_sent
            .max(stats.max_network_sent)
            .max(stats.network_sent);
        sum.max_network_recv = sum
            .max_network_recv
            .max(stats.max_network_recv)
            .max(stats.network_recv);
        for i in 0..2 {
            sum.max_bandwidth[i] = sum.max_bandwidth[i]
                .max(stats.max_bandwidth[i])
                .max(stats.bandwidth[i]);
            sum.max_disk_io[i] = sum.max_disk_io[i]
                .max(stats.max_disk_io[i])
                .max(stats.disk_io[i]);
            sum.disk_io_total[i] = sum.disk_io_total[i].max(stats.disk_io_total[i]);
        }
        for i in 0..6 {
            sum.max_disk_io_stats[i] = sum.max_disk_io_stats[i]
                .max(stats.max_disk_io_stats[i])
                .max(stats.disk_io_stats[i]);
        }

        // Accumulate network interfaces.
        if sum.network_interfaces.is_none() {
            sum.network_interfaces = Some(BTreeMap::new());
        }
        if let Some(interfaces) = &stats.network_interfaces {
            let sum_interfaces = sum
                .network_interfaces
                .as_mut()
                .expect("network interfaces initialized");
            for (key, value) in interfaces {
                let entry = sum_interfaces.entry(key.clone()).or_insert([0; 4]);
                entry[0] = entry[0].wrapping_add(value[0]);
                entry[1] = entry[1].wrapping_add(value[1]);
                entry[2] = entry[2].max(value[2]);
                entry[3] = entry[3].max(value[3]);
            }
        }

        // Sum network interface errors and discards. These are event counts, so they are not averaged.
        if let Some(errors) = &stats.network_interface_errors {
            if !errors.is_empty() && sum.network_interface_errors.is_none() {
                sum.network_interface_errors = Some(BTreeMap::new());
            }
            if let Some(sum_errors) = sum.network_interface_errors.as_mut() {
                for (key, value) in errors {
                    let counts = sum_errors.entry(key.clone()).or_insert([0; 4]);
                    for i in 0..4 {
                        counts[i] = counts[i].wrapping_add(value[i]);
                    }
                }
            }
        }

        // Accumulate temperatures.
        if let Some(temps) = &stats.temperatures {
            let sum_temps = sum.temperatures.get_or_insert_with(BTreeMap::new);
            for (key, value) in temps {
                *sum_temps.entry(key.clone()).or_insert(0.0) += *value;
                *temp_counts.entry(key.clone()).or_insert(0.0) += 1.0;
            }
        }

        // Accumulate fan speeds.
        if let Some(fans) = &stats.fans {
            let sums = fan_sums.get_or_insert_with(BTreeMap::new);
            for (key, value) in fans {
                let total = sums.entry(key.clone()).or_insert(0);
                *total = total.wrapping_add(u64::from(*value));
                *fan_counts.entry(key.clone()).or_insert(0) += 1;
            }
        }

        // Accumulate extra filesystem stats.
        if let Some(extra_fs) = &stats.extra_fs {
            let sum_extra = sum.extra_fs.get_or_insert_with(BTreeMap::new);
            for (key, value) in extra_fs {
                let Some(value) = value else {
                    continue;
                };
                let fs_entry = sum_extra
                    .entry(key.clone())
                    .or_insert_with(|| Some(FsStats::default()));
                let Some(fs) = fs_entry.as_mut() else {
                    continue;
                };
                fs.disk_total += value.disk_total;
                fs.disk_used += value.disk_used;
                if value.inodes_total > 0.0 {
                    fs.inodes_total += value.inodes_total;
                    fs.inodes_used += value.inodes_used;
                    *fs_inode_counts.entry(key.clone()).or_insert(0.0) += 1.0;
                }
                fs.disk_read_bytes = fs.disk_read_bytes.wrapping_add(value.disk_read_bytes);
                fs.disk_write_bytes = fs.disk_write_bytes.wrapping_add(value.disk_write_bytes);
                fs.max_disk_read_bytes = fs
                    .max_disk_read_bytes
                    .max(value.max_disk_read_bytes)
                    .max(value.disk_read_bytes);
                fs.max_disk_write_bytes = fs
                    .max_disk_write_bytes
                    .max(value.max_disk_write_bytes)
                    .max(value.disk_write_bytes);
                fs.total_read = fs.total_read.max(value.total_read);
                fs.total_write = fs.total_write.max(value.total_write);
                for i in 0..6 {
                    fs.disk_io_stats[i] += value.disk_io_stats[i];
                    fs.max_disk_io_stats[i] = fs.max_disk_io_stats[i]
                        .max(value.max_disk_io_stats[i])
                        .max(value.disk_io_stats[i]);
                }
            }
        }

        // Accumulate ZFS pool stats.
        if let Some(pools) = &stats.zfs_pools {
            let sum_pools = sum.zfs_pools.get_or_insert_with(BTreeMap::new);
            for (name, value) in pools {
                let Some(value) = value else {
                    continue;
                };
                let pool_entry = sum_pools.entry(name.clone()).or_insert_with(|| {
                    Some(ZfsPool {
                        hide_usage: value.hide_usage,
                        hide_io: value.hide_io,
                        ..ZfsPool::default()
                    })
                });
                let Some(pool) = pool_entry.as_mut() else {
                    continue;
                };
                // Never average physical and usable capacity into the same value.
                if pool.raw != value.raw {
                    pool.total = 0.0;
                    pool.used = 0.0;
                    zfs_capacity_counts.insert(name.clone(), 0);
                }
                pool.hide_usage = pool.hide_usage && value.hide_usage;
                pool.hide_io = pool.hide_io && value.hide_io;
                pool.display_name = value.display_name.clone();
                pool.raw = value.raw;
                *zfs_capacity_counts.entry(name.clone()).or_insert(0) += 1;
                pool.total += value.total;
                pool.used += value.used;
                pool.read_bytes = pool.read_bytes.wrapping_add(value.read_bytes);
                pool.write_bytes = pool.write_bytes.wrapping_add(value.write_bytes);
                if !value.health.is_empty() {
                    pool.health = value.health.clone();
                }
                *zfs_pool_counts.entry(name.clone()).or_insert(0) += 1;
            }
        }

        // Accumulate GPU data.
        if let Some(gpus) = &stats.gpu_data {
            let sum_gpus = sum.gpu_data.get_or_insert_with(BTreeMap::new);
            for (id, value) in gpus {
                let gpu = sum_gpus.entry(id.clone()).or_insert_with(|| GpuData {
                    name: value.name.clone(),
                    ..GpuData::default()
                });
                gpu.temperature += value.temperature;
                gpu.memory_used += value.memory_used;
                gpu.memory_total += value.memory_total;
                gpu.usage += value.usage;
                gpu.power += value.power;
                gpu.power_pkg += value.power_pkg;
                gpu.count += value.count;
                if let Some(engines) = &value.engines {
                    let sum_engines = gpu.engines.get_or_insert_with(BTreeMap::new);
                    for (engine_key, engine_value) in engines {
                        *sum_engines.entry(engine_key.clone()).or_insert(0.0) += *engine_value;
                    }
                }
            }
        }
    }

    // Compute averages.
    sum.cpu = two_decimals(sum.cpu / count_f);
    for value in &mut sum.mem_bytes {
        *value /= count_u;
    }
    sum.mem_pct = two_decimals(sum.mem_pct / count_f);
    sum.swap_bytes[0] /= count_u;
    sum.swap_bytes[1] /= count_u;
    sum.mem = bytes_to_gigabytes(sum.mem_bytes[0]);
    sum.mem_used = bytes_to_gigabytes(sum.mem_bytes[1]);
    sum.mem_buff_cache = bytes_to_gigabytes(sum.mem_bytes[2]);
    sum.mem_zfs_arc = bytes_to_gigabytes(sum.mem_bytes[3]);
    sum.max_mem = bytes_to_gigabytes(sum.max_mem_bytes);
    sum.swap = bytes_to_gigabytes(sum.swap_bytes[0]);
    sum.swap_used = bytes_to_gigabytes(sum.swap_bytes[1]);
    if let (Some(in_bytes), Some(out_bytes)) = (
        swap_io_sum[0].checked_div(swap_io_count),
        swap_io_sum[1].checked_div(swap_io_count),
    ) {
        sum.swap_io = Some([in_bytes, out_bytes]);
    }
    sum.disk_total = two_decimals(sum.disk_total / count_f);
    sum.disk_used = two_decimals(sum.disk_used / count_f);
    sum.disk_pct = two_decimals(sum.disk_pct / count_f);
    if inode_count > 0.0 {
        sum.inodes_total = two_decimals(sum.inodes_total / inode_count);
        sum.inodes_used = two_decimals(sum.inodes_used / inode_count);
    }
    for value in &mut sum.disk_io {
        *value /= count_u;
    }
    for value in &mut sum.disk_io_stats {
        *value = two_decimals(*value / count_f);
    }
    sum.network_sent = two_decimals(sum.network_sent / count_f);
    sum.network_recv = two_decimals(sum.network_recv / count_f);
    for value in &mut sum.load_avg {
        *value = two_decimals(*value / count_f);
    }
    sum.bandwidth[0] /= count_u;
    sum.bandwidth[1] /= count_u;
    if tcp_count > 0 {
        for i in 0..3 {
            sum.tcp_connections[i] = (tcp_sums[i] as f64 / tcp_count as f64).round() as u32;
        }
    }
    if let Some(average) = battery_sum.checked_div(battery_count) {
        sum.battery[0] = average as u8;
    }
    if !battery_sums.is_empty() {
        let mut batteries = BTreeMap::new();
        for (name, total) in &battery_sums {
            let count = battery_counts.get(name).copied().unwrap_or(0);
            batteries.insert(name.clone(), (total / count) as u8);
        }
        sum.batteries = Some(batteries);
    }

    // Average network interfaces.
    if let Some(interfaces) = sum.network_interfaces.as_mut() {
        for value in interfaces.values_mut() {
            value[0] /= count_u;
            value[1] /= count_u;
        }
    }

    // Average temperatures.
    if let Some(temps) = sum.temperatures.as_mut() {
        for (key, value) in temps.iter_mut() {
            let count = temp_counts.get(key).copied().unwrap_or(1.0);
            *value = two_decimals(*value / count);
        }
    }

    // Average fan speeds.
    if let Some(sums) = fan_sums {
        let mut fans = BTreeMap::new();
        for (key, value) in sums {
            let count = fan_counts.get(&key).copied().unwrap_or(1);
            fans.insert(key, (value / count) as u16);
        }
        sum.fans = Some(fans);
    }

    // Average extra filesystem stats.
    if let Some(extra_fs) = sum.extra_fs.as_mut() {
        for (key, fs_entry) in extra_fs.iter_mut() {
            let Some(fs) = fs_entry else {
                continue;
            };
            fs.disk_total = two_decimals(fs.disk_total / count_f);
            fs.disk_used = two_decimals(fs.disk_used / count_f);
            if let Some(inode_count) = fs_inode_counts.get(key).copied()
                && inode_count > 0.0
            {
                fs.inodes_total = two_decimals(fs.inodes_total / inode_count);
                fs.inodes_used = two_decimals(fs.inodes_used / inode_count);
            }
            fs.disk_read_bytes /= count_u;
            fs.disk_write_bytes /= count_u;
            for value in &mut fs.disk_io_stats {
                *value = two_decimals(*value / count_f);
            }
        }
    }

    // Average ZFS pool stats.
    if let Some(pools) = sum.zfs_pools.as_mut() {
        for (name, pool_entry) in pools.iter_mut() {
            let Some(pool) = pool_entry else {
                continue;
            };
            let entry_count = zfs_pool_counts.get(name).copied().unwrap_or(1);
            let capacity_count = zfs_capacity_counts.get(name).copied().unwrap_or(1);
            pool.total = two_decimals(pool.total / capacity_count as f64);
            pool.used = two_decimals(pool.used / capacity_count as f64);
            pool.read_bytes /= entry_count;
            pool.write_bytes /= entry_count;
        }
    }

    // Average GPU data.
    if let Some(gpus) = sum.gpu_data.as_mut() {
        for gpu in gpus.values_mut() {
            gpu.temperature = two_decimals(gpu.temperature / count_f);
            gpu.memory_used = two_decimals(gpu.memory_used / count_f);
            gpu.memory_total = two_decimals(gpu.memory_total / count_f);
            gpu.usage = two_decimals(gpu.usage / count_f);
            gpu.power = two_decimals(gpu.power / count_f);
            gpu.power_pkg = two_decimals(gpu.power_pkg / count_f);
            gpu.count = two_decimals(gpu.count / count_f);
            if let Some(engines) = gpu.engines.as_mut() {
                for value in engines.values_mut() {
                    *value = two_decimals(*value / count_f);
                }
            }
        }
    }

    // Average per-core usage.
    if !cpu_cores_sums.is_empty() {
        let avg = cpu_cores_sums
            .iter()
            .map(|value| ((*value as f64) / count_f).round() as u8)
            .collect();
        sum.cpu_cores_usage = Some(avg);
    }

    // Average CPU breakdown.
    if !cpu_breakdown_sums.is_empty() {
        let avg = cpu_breakdown_sums
            .iter()
            .map(|value| two_decimals(*value / count_f))
            .collect();
        sum.cpu_breakdown = Some(avg);
    }

    // RSSI averages exclude records where the interface was absent.
    if !wifi_sums.is_empty() {
        let mut wifi = BTreeMap::new();
        for (id, total) in wifi_sums {
            let count = wifi_counts.get(&id).copied().unwrap_or(1);
            wifi.insert(id, (total as f64 / count as f64).round() as i8);
        }
        sum.wifi = Some(wifi);
    }

    sum
}

/// Calculate the average stats of container_stats records.
/// Records must be in creation order, matching the averaging of system stats.
pub fn average_container_stats(records: &[StatsRecord]) -> Vec<ContainerStats> {
    let mut all_stats = Vec::with_capacity(records.len());
    for record in records {
        match serde_json::from_slice::<Option<Vec<ContainerStats>>>(&record.stats) {
            Ok(stats) => all_stats.push(stats.unwrap_or_default()),
            Err(_) => return Vec::new(),
        }
    }
    average_container_stats_slice(&all_stats)
}

/// Compute the average of container stats across multiple time periods.
pub fn average_container_stats_slice(records: &[Vec<ContainerStats>]) -> Vec<ContainerStats> {
    if records.is_empty() {
        return Vec::new();
    }
    let mut sums: BTreeMap<String, ContainerStats> = BTreeMap::new();
    let mut no_disk_io: BTreeMap<String, i64> = BTreeMap::new();
    let count = records.len() as f64;

    for container_stats in records {
        for stat in container_stats {
            let sum = sums
                .entry(stat.name.clone())
                .or_insert_with(|| ContainerStats {
                    name: stat.name.clone(),
                    ..ContainerStats::default()
                });
            sum.cpu += stat.cpu;
            sum.mem += stat.mem;
            let mut sent_bytes = stat.bandwidth[0];
            let mut recv_bytes = stat.bandwidth[1];
            if sent_bytes == 0
                && recv_bytes == 0
                && (stat.network_sent != 0.0 || stat.network_recv != 0.0)
            {
                sent_bytes = (stat.network_sent * 1024.0 * 1024.0) as u64;
                recv_bytes = (stat.network_recv * 1024.0 * 1024.0) as u64;
            }
            sum.bandwidth[0] = sum.bandwidth[0].wrapping_add(sent_bytes);
            sum.bandwidth[1] = sum.bandwidth[1].wrapping_add(recv_bytes);
            let Some(disk_io) = stat.disk_io else {
                *no_disk_io.entry(stat.name.clone()).or_insert(0) += 1;
                continue;
            };
            if sum.disk_io.is_none() {
                sum.disk_io = Some([0, 0]);
            }
            let sum_disk_io = sum.disk_io.as_mut().expect("disk io initialized");
            sum_disk_io[0] = sum_disk_io[0].wrapping_add(disk_io[0]);
            sum_disk_io[1] = sum_disk_io[1].wrapping_add(disk_io[1]);
        }
    }

    let mut result = Vec::with_capacity(sums.len());
    for (name, value) in sums {
        // A container missing from a record was not running and counts as zero, like the other metrics.
        // Records without disk I/O data, e.g. from an older agent, are left out of the average.
        let mut disk_io = value.disk_io;
        if let Some(disk_io) = disk_io.as_mut() {
            let disk_io_count =
                (records.len() as i64 - no_disk_io.get(&name).copied().unwrap_or(0)) as f64;
            disk_io[0] = (disk_io[0] as f64 / disk_io_count) as u64;
            disk_io[1] = (disk_io[1] as f64 / disk_io_count) as u64;
        }
        result.push(ContainerStats {
            name,
            cpu: two_decimals(value.cpu / count),
            mem: two_decimals(value.mem / count),
            bandwidth: [
                (value.bandwidth[0] as f64 / count) as u64,
                (value.bandwidth[1] as f64 / count) as u64,
            ],
            disk_io,
            ..ContainerStats::default()
        });
    }
    result
}

/// Calculate the average stats of pve_stats records.
/// Records must be in creation order so the latest guest name is kept.
pub fn average_proxmox_stats(records: &[StatsRecord]) -> Vec<GuestStats> {
    let mut all_stats = Vec::with_capacity(records.len());
    for record in records {
        match serde_json::from_slice::<Option<Vec<GuestStats>>>(&record.stats) {
            Ok(stats) => all_stats.push(stats.unwrap_or_default()),
            Err(_) => return Vec::new(),
        }
    }
    average_proxmox_stats_slice(&all_stats)
}

/// Average guest stats by VMID across records. Only running guests are stored, so a guest
/// missing from a record was not running and counts as zero.
pub fn average_proxmox_stats_slice(records: &[Vec<GuestStats>]) -> Vec<GuestStats> {
    if records.is_empty() {
        return Vec::new();
    }
    struct GuestSum {
        name: String,
        cpu: f64,
        mem: f64,
        net_io: [f64; 2],
        disk_io: [f64; 2],
    }
    let mut sums: BTreeMap<u32, GuestSum> = BTreeMap::new();
    for guests in records {
        for guest in guests {
            let sum = sums.entry(guest.vmid).or_insert_with(|| GuestSum {
                name: String::new(),
                cpu: 0.0,
                mem: 0.0,
                net_io: [0.0; 2],
                disk_io: [0.0; 2],
            });
            sum.name = guest.name.clone();
            sum.cpu += guest.cpu;
            sum.mem += guest.mem;
            for j in 0..2 {
                sum.net_io[j] += guest.net_io[j] as f64;
                sum.disk_io[j] += guest.disk_io[j] as f64;
            }
        }
    }

    let count = records.len() as f64;
    sums.into_iter()
        .map(|(vmid, sum)| GuestStats {
            vmid,
            name: sum.name,
            cpu: two_decimals(sum.cpu / count),
            mem: two_decimals(sum.mem / count),
            net_io: [
                (sum.net_io[0] / count) as u64,
                (sum.net_io[1] / count) as u64,
            ],
            disk_io: [
                (sum.disk_io[0] / count) as u64,
                (sum.disk_io[1] / count) as u64,
            ],
        })
        .collect()
}

/// Merge probe counts and response sums for a monitor, preserving their weights through
/// every retention tier. Failed probes do not contribute latency.
///
/// `created_after` is exclusive and in Unix milliseconds.
pub async fn average_monitor_stats(
    pool: &SqlitePool,
    monitor_id: &str,
    record_type: &str,
    created_after: i64,
) -> Result<(MonitorStats, i64), String> {
    let mut conn = pool.acquire().await.map_err(|err| err.to_string())?;
    average_monitor_stats_conn(&mut conn, monitor_id, record_type, created_after)
        .await
        .map_err(|err| err.to_string())
}

pub(crate) async fn average_monitor_stats_conn(
    conn: &mut SqliteConnection,
    monitor_id: &str,
    record_type: &str,
    created_after: i64,
) -> Result<(MonitorStats, i64), sqlx::Error> {
    let row = sqlx::query(
        "SELECT COUNT(*) AS count, \
         CAST(COALESCE(SUM(total_count), 0) AS INTEGER) AS total_count, \
         CAST(COALESCE(SUM(success_count), 0) AS INTEGER) AS success_count, \
         CAST(COALESCE(SUM(res_sum), 0) AS INTEGER) AS res_sum, \
         CAST(COALESCE(MIN(CASE WHEN success_count > 0 THEN res_min END), 0) AS REAL) AS res_min, \
         CAST(COALESCE(MAX(CASE WHEN success_count > 0 THEN res_max END), 0) AS REAL) AS res_max \
         FROM network_monitor_stats \
         WHERE monitor = ? AND type = ? AND created > ?",
    )
    .bind(monitor_id)
    .bind(record_type)
    .bind(created_after)
    .fetch_one(conn)
    .await?;

    let count: i64 = row.try_get("count")?;
    let mut stats = MonitorStats {
        res_avg: 0.0,
        res_min: row.try_get("res_min")?,
        res_max: row.try_get("res_max")?,
        loss: 0.0,
        total_count: row.try_get("total_count")?,
        success_count: row.try_get("success_count")?,
        response_sum: row.try_get("res_sum")?,
    };
    if stats.success_count > 0 {
        stats.res_avg = two_decimals(stats.response_sum as f64 / stats.success_count as f64);
    }
    if stats.total_count > 0 {
        stats.loss = two_decimals(
            (stats.total_count - stats.success_count) as f64 * 100.0 / stats.total_count as f64,
        );
    }
    Ok((stats, count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::array_is_zero;

    #[test]
    fn two_decimals_rounds_like_go() {
        let cases = [
            (1.234_567, 1.23),
            (1.235, 1.24),
            (1.0, 1.0),
            (0.0, 0.0),
            (-1.234_567, -1.23),
            (-1.235, -1.23),
        ];
        for (input, expected) in cases {
            let result = two_decimals(input);
            assert!(
                (result - expected).abs() <= 0.02,
                "two_decimals({input}) = {result}"
            );
        }
    }

    #[test]
    fn has_battery_detects_legacy_and_named() {
        assert!(!has_battery([0, 0], &None));
        assert!(has_battery([0, 1], &None));
        assert!(has_battery(
            [0, 0],
            &Some(BTreeMap::from([("Primary".to_string(), 0)]))
        ));
        assert!(!has_battery([0, 0], &Some(BTreeMap::new())));
    }

    #[test]
    fn shared_array_zero_helper() {
        assert!(array_is_zero(&[0u64, 0, 0]));
        assert!(!array_is_zero(&[0u64, 1, 0]));
    }
}
