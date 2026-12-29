use std::collections::BTreeMap;

use records_rs::{
    ContainerStats, FsStats, GpuData, GuestStats, StatsRecord, SystemStats, ZfsPool,
    average_container_stats, average_container_stats_slice, average_proxmox_stats,
    average_proxmox_stats_slice, average_system_stats, average_system_stats_slice,
};

const GB: u64 = 1024 * 1024 * 1024;

fn map<V>(entries: impl IntoIterator<Item = (&'static str, V)>) -> BTreeMap<String, V> {
    entries
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect()
}

fn opt_map<V>(entries: impl IntoIterator<Item = (&'static str, V)>) -> Option<BTreeMap<String, V>> {
    Some(map(entries))
}

fn stats() -> SystemStats {
    SystemStats::default()
}

#[test]
fn average_system_stats_slice_empty() {
    assert_eq!(average_system_stats_slice(&[]), SystemStats::default());
}

#[test]
fn average_system_stats_slice_single_record() {
    let input = vec![SystemStats {
        cpu: 45.67,
        mem_bytes: [16000, 8500, 2000, 0],
        mem_pct: 53.12,
        swap_bytes: [4000, 1000],
        disk_total: 500.0,
        disk_used: 250.0,
        disk_pct: 50.0,
        network_sent: 10.5,
        network_recv: 20.25,
        load_avg: [1.5, 2.0, 3.5],
        bandwidth: [1000, 2000],
        disk_io: [500, 600],
        battery: [80, 1],
        ..Default::default()
    }];
    let result = average_system_stats_slice(&input);
    assert_eq!(result.cpu, 45.67);
    assert_eq!(result.mem_bytes, [16000, 8500, 2000, 0]);
    assert_eq!(result.mem_pct, 53.12);
    assert_eq!(result.swap_bytes, [4000, 1000]);
    assert_eq!(result.disk_total, 500.0);
    assert_eq!(result.disk_used, 250.0);
    assert_eq!(result.disk_pct, 50.0);
    assert_eq!(result.network_sent, 10.5);
    assert_eq!(result.network_recv, 20.25);
    assert_eq!(result.load_avg, [1.5, 2.0, 3.5]);
    assert_eq!(result.bandwidth, [1000, 2000]);
    assert_eq!(result.disk_io, [500, 600]);
    assert_eq!(result.battery[0], 80);
    assert_eq!(result.battery[1], 1);
}

#[test]
fn average_system_stats_slice_inodes() {
    let input = vec![
        SystemStats {
            extra_fs: opt_map([
                (
                    "/data",
                    Some(FsStats {
                        disk_total: 100.0,
                        ..Default::default()
                    }),
                ),
                (
                    "/boot",
                    Some(FsStats {
                        disk_total: 1.0,
                        ..Default::default()
                    }),
                ),
            ]),
            ..Default::default()
        },
        SystemStats {
            inodes_total: 1000.0,
            inodes_used: 600.0,
            ..Default::default()
        },
        SystemStats {
            inodes_total: 1000.0,
            inodes_used: 800.0,
            extra_fs: opt_map([
                (
                    "/data",
                    Some(FsStats {
                        disk_total: 100.0,
                        inodes_total: 2000.0,
                        inodes_used: 500.0,
                        ..Default::default()
                    }),
                ),
                (
                    "/boot",
                    Some(FsStats {
                        disk_total: 1.0,
                        ..Default::default()
                    }),
                ),
            ]),
            ..Default::default()
        },
    ];
    let result = average_system_stats_slice(&input);
    assert_eq!(result.inodes_total, 1000.0);
    assert_eq!(result.inodes_used, 700.0);
    let extra = result.extra_fs.unwrap();
    let data = extra.get("/data").unwrap().as_ref().unwrap();
    let boot = extra.get("/boot").unwrap().as_ref().unwrap();
    assert_eq!(data.inodes_total, 2000.0);
    assert_eq!(data.inodes_used, 500.0);
    assert_eq!(boot.inodes_total, 0.0);
    assert_eq!(boot.inodes_used, 0.0);
}

#[test]
fn average_system_stats_slice_basic_averaging() {
    let input = vec![
        SystemStats {
            cpu: 20.0,
            mem_bytes: [16000, 6000, 1000, 500],
            mem_pct: 37.5,
            swap_bytes: [4000, 1000],
            disk_total: 500.0,
            disk_used: 200.0,
            disk_pct: 40.0,
            network_sent: 10.0,
            network_recv: 20.0,
            load_avg: [1.0, 2.0, 3.0],
            bandwidth: [1000, 2000],
            disk_io: [400, 600],
            battery: [80, 1],
            ..Default::default()
        },
        SystemStats {
            cpu: 40.0,
            mem_bytes: [16000, 10000, 3000, 1500],
            mem_pct: 62.5,
            swap_bytes: [4000, 3000],
            disk_total: 500.0,
            disk_used: 300.0,
            disk_pct: 60.0,
            network_sent: 30.0,
            network_recv: 40.0,
            load_avg: [3.0, 4.0, 5.0],
            bandwidth: [3000, 4000],
            disk_io: [600, 800],
            battery: [60, 1],
            ..Default::default()
        },
    ];
    let result = average_system_stats_slice(&input);
    assert_eq!(result.cpu, 30.0);
    assert_eq!(result.mem_bytes, [16000, 8000, 2000, 1000]);
    assert_eq!(result.mem_pct, 50.0);
    assert_eq!(result.swap_bytes, [4000, 2000]);
    assert_eq!(result.disk_total, 500.0);
    assert_eq!(result.disk_used, 250.0);
    assert_eq!(result.disk_pct, 50.0);
    assert_eq!(result.network_sent, 20.0);
    assert_eq!(result.network_recv, 30.0);
    assert_eq!(result.load_avg, [2.0, 3.0, 4.0]);
    assert_eq!(result.bandwidth, [2000, 3000]);
    assert_eq!(result.disk_io, [500, 700]);
    assert_eq!(result.battery[0], 70);
    assert_eq!(result.battery[1], 1);
}

#[test]
fn average_system_stats_slice_peak_values() {
    let input = vec![
        SystemStats {
            cpu: 20.0,
            max_cpu: 25.0,
            mem_bytes: [16000, 6000, 0, 0],
            max_mem_bytes: 7000,
            network_sent: 10.0,
            max_network_sent: 15.0,
            network_recv: 20.0,
            max_network_recv: 25.0,
            bandwidth: [1000, 2000],
            max_bandwidth: [1500, 2500],
            disk_io: [400, 600],
            max_disk_io: [500, 700],
            disk_io_stats: [10.0, 20.0, 30.0, 5.0, 8.0, 12.0],
            max_disk_io_stats: [15.0, 25.0, 35.0, 6.0, 9.0, 14.0],
            ..Default::default()
        },
        SystemStats {
            cpu: 40.0,
            max_cpu: 50.0,
            mem_bytes: [16000, 10000, 0, 0],
            max_mem_bytes: 12000,
            network_sent: 30.0,
            max_network_sent: 35.0,
            network_recv: 40.0,
            max_network_recv: 45.0,
            bandwidth: [3000, 4000],
            max_bandwidth: [3500, 4500],
            disk_io: [600, 800],
            max_disk_io: [650, 850],
            disk_io_stats: [50.0, 60.0, 70.0, 15.0, 18.0, 22.0],
            max_disk_io_stats: [55.0, 65.0, 75.0, 16.0, 19.0, 23.0],
            ..Default::default()
        },
    ];
    let result = average_system_stats_slice(&input);
    assert_eq!(result.max_cpu, 50.0);
    assert_eq!(result.max_mem_bytes, 12000);
    assert_eq!(result.max_network_sent, 35.0);
    assert_eq!(result.max_network_recv, 45.0);
    assert_eq!(result.max_bandwidth, [3500, 4500]);
    assert_eq!(result.max_disk_io, [650, 850]);
    assert_eq!(result.disk_io_stats, [30.0, 40.0, 50.0, 10.0, 13.0, 17.0]);
    assert_eq!(
        result.max_disk_io_stats,
        [55.0, 65.0, 75.0, 16.0, 19.0, 23.0]
    );
}

#[test]
fn average_system_stats_slice_disk_io_stats() {
    let input = vec![
        SystemStats {
            cpu: 10.0,
            disk_io_stats: [10.0, 20.0, 30.0, 5.0, 8.0, 12.0],
            max_disk_io_stats: [12.0, 22.0, 32.0, 6.0, 9.0, 13.0],
            ..Default::default()
        },
        SystemStats {
            cpu: 20.0,
            disk_io_stats: [30.0, 40.0, 50.0, 15.0, 18.0, 22.0],
            max_disk_io_stats: [28.0, 38.0, 48.0, 14.0, 17.0, 21.0],
            ..Default::default()
        },
        SystemStats {
            cpu: 30.0,
            disk_io_stats: [20.0, 30.0, 40.0, 10.0, 12.0, 16.0],
            max_disk_io_stats: [25.0, 35.0, 45.0, 11.0, 13.0, 17.0],
            ..Default::default()
        },
    ];
    let result = average_system_stats_slice(&input);
    assert_eq!(result.disk_io_stats, [20.0, 30.0, 40.0, 10.0, 12.67, 16.67]);
    assert_eq!(
        result.max_disk_io_stats,
        [30.0, 40.0, 50.0, 15.0, 18.0, 22.0]
    );
}

#[test]
fn average_system_stats_slice_peak_from_current_values() {
    let result = average_system_stats_slice(&[
        SystemStats {
            cpu: 95.0,
            max_cpu: 80.0,
            mem_bytes: [20000, 15000, 0, 0],
            max_mem_bytes: 10000,
            ..Default::default()
        },
        SystemStats {
            cpu: 10.0,
            max_cpu: 20.0,
            mem_bytes: [20000, 5000, 0, 0],
            max_mem_bytes: 8000,
            ..Default::default()
        },
    ]);
    assert_eq!(result.max_cpu, 95.0);
    assert_eq!(result.max_mem_bytes, 15000);
}

#[test]
fn average_system_stats_slice_disk_io_peak_from_current_values() {
    let result = average_system_stats_slice(&[
        SystemStats {
            cpu: 10.0,
            disk_io_stats: [95.0, 90.0, 85.0, 50.0, 60.0, 80.0],
            max_disk_io_stats: [80.0, 80.0, 80.0, 40.0, 50.0, 70.0],
            ..Default::default()
        },
        SystemStats {
            cpu: 20.0,
            disk_io_stats: [10.0, 10.0, 10.0, 5.0, 6.0, 8.0],
            max_disk_io_stats: [20.0, 20.0, 20.0, 10.0, 12.0, 16.0],
            ..Default::default()
        },
    ]);
    assert_eq!(
        result.max_disk_io_stats,
        [95.0, 90.0, 85.0, 50.0, 60.0, 80.0]
    );
}

#[test]
fn average_system_stats_slice_legacy_memory_fields() {
    let input = vec![
        SystemStats {
            mem: 16.0,
            mem_used: 6.0,
            mem_buff_cache: 2.0,
            mem_zfs_arc: 1.0,
            max_mem: 7.0,
            swap: 4.0,
            swap_used: 1.0,
            ..Default::default()
        },
        SystemStats {
            mem_bytes: [16 * GB, 10 * GB, 4 * GB, 3 * GB],
            swap_bytes: [4 * GB, 3 * GB],
            ..Default::default()
        },
    ];
    let result = average_system_stats_slice(&input);
    assert_eq!(result.mem_bytes, [16 * GB, 8 * GB, 3 * GB, 2 * GB]);
    assert_eq!(result.swap_bytes, [4 * GB, 2 * GB]);
    assert_eq!(result.max_mem_bytes, 10 * GB);
}

#[test]
fn average_system_stats_slice_deprecated_memory_fields() {
    let input = vec![
        SystemStats {
            mem_bytes: [16 * GB, 6 * GB, 2 * GB, GB],
            max_mem_bytes: 7 * GB,
            swap_bytes: [4 * GB, GB],
            ..Default::default()
        },
        SystemStats {
            mem_bytes: [16 * GB, 4 * GB, 3 * GB, 0],
            swap_bytes: [4 * GB, 0],
            ..Default::default()
        },
    ];
    let result = average_system_stats_slice(&input);
    assert_eq!(result.mem, 16.0);
    assert_eq!(result.mem_used, 5.0);
    assert_eq!(result.mem_buff_cache, 2.5);
    assert_eq!(result.mem_zfs_arc, 0.5);
    assert_eq!(result.max_mem, 7.0);
    assert_eq!(result.swap, 4.0);
    assert_eq!(result.swap_used, 0.5);
}

#[test]
fn average_system_stats_slice_temperatures() {
    let input = vec![
        SystemStats {
            cpu: 10.0,
            temperatures: opt_map([("cpu", 60.0), ("gpu", 70.0)]),
            ..Default::default()
        },
        SystemStats {
            cpu: 20.0,
            temperatures: opt_map([("cpu", 80.0), ("gpu", 90.0)]),
            ..Default::default()
        },
        SystemStats {
            cpu: 30.0,
            ..Default::default()
        },
    ];
    let temps = average_system_stats_slice(&input).temperatures.unwrap();
    assert_eq!(temps.get("cpu"), Some(&70.0));
    assert_eq!(temps.get("gpu"), Some(&80.0));
}

#[test]
fn average_system_stats_slice_temperature_sensor_in_some_records() {
    let input = vec![
        SystemStats {
            temperatures: opt_map([("cpu", 60.0), ("gpu", 70.0)]),
            ..Default::default()
        },
        SystemStats {
            temperatures: opt_map([("cpu", 80.0)]),
            ..Default::default()
        },
        SystemStats {
            temperatures: opt_map([("cpu", 70.0), ("gpu", 90.0)]),
            ..Default::default()
        },
    ];
    let temps = average_system_stats_slice(&input).temperatures.unwrap();
    assert_eq!(temps.get("cpu"), Some(&70.0));
    assert_eq!(temps.get("gpu"), Some(&80.0));
}

#[test]
fn average_system_stats_slice_fans() {
    let input = vec![
        SystemStats {
            fans: opt_map([("cpu", 60_000u16), ("case", 1_000)]),
            ..Default::default()
        },
        SystemStats {
            fans: opt_map([("cpu", 50_000u16), ("case", 2_000)]),
            ..Default::default()
        },
        SystemStats {
            cpu: 30.0,
            ..Default::default()
        },
    ];
    let fans = average_system_stats_slice(&input).fans.unwrap();
    assert_eq!(fans.get("cpu"), Some(&55_000));
    assert_eq!(fans.get("case"), Some(&1_500));
}

#[test]
fn average_system_stats_slice_fan_in_some_records() {
    let input = vec![
        SystemStats {
            fans: opt_map([("cpu", 1_000u16), ("case", 800)]),
            ..Default::default()
        },
        SystemStats {
            fans: opt_map([("cpu", 2_000u16)]),
            ..Default::default()
        },
        SystemStats {
            fans: opt_map([("cpu", 3_000u16), ("case", 1_200)]),
            ..Default::default()
        },
    ];
    let fans = average_system_stats_slice(&input).fans.unwrap();
    assert_eq!(fans.get("cpu"), Some(&2_000));
    assert_eq!(fans.get("case"), Some(&1_000));
}

#[test]
fn average_system_stats_slice_tcp_connections() {
    let input = vec![
        SystemStats {
            tcp_connections: [10, 4, 20],
            ..Default::default()
        },
        SystemStats {
            tcp_connections: [15, 7, 31],
            ..Default::default()
        },
        SystemStats {
            cpu: 30.0,
            ..Default::default()
        },
    ];
    let result = average_system_stats_slice(&input);
    assert_eq!(result.tcp_connections, [13, 6, 26]);
    let empty = average_system_stats_slice(&[stats(), stats()]);
    assert_eq!(empty.tcp_connections, [0, 0, 0]);
}

#[test]
fn average_system_stats_slice_network_interfaces() {
    let input = vec![
        SystemStats {
            cpu: 10.0,
            network_interfaces: opt_map([
                ("eth0", [100, 200, 150, 250]),
                ("eth1", [50, 60, 70, 80]),
            ]),
            ..Default::default()
        },
        SystemStats {
            cpu: 20.0,
            network_interfaces: opt_map([
                ("eth0", [200, 400, 300, 500]),
                ("eth1", [150, 160, 170, 180]),
            ]),
            ..Default::default()
        },
    ];
    let interfaces = average_system_stats_slice(&input)
        .network_interfaces
        .unwrap();
    assert_eq!(interfaces.get("eth0"), Some(&[150, 300, 300, 500]));
    assert_eq!(interfaces.get("eth1"), Some(&[100, 110, 170, 180]));
}

#[test]
fn average_system_stats_slice_network_interface_errors() {
    let input = vec![
        SystemStats {
            network_interface_errors: opt_map([("eth0", [0, 1, 0, 2])]),
            ..Default::default()
        },
        SystemStats::default(),
        SystemStats {
            network_interface_errors: opt_map([("eth0", [0, 0, 3, 1]), ("eth1", [5, 0, 0, 0])]),
            ..Default::default()
        },
    ];
    let result = average_system_stats_slice(&input);
    let errors = result.network_interface_errors.clone().unwrap();
    assert_eq!(errors.get("eth0"), Some(&[0, 1, 3, 3]));
    assert_eq!(errors.get("eth1"), Some(&[5, 0, 0, 0]));
    // input should not be modified
    assert_eq!(
        input[0]
            .network_interface_errors
            .as_ref()
            .unwrap()
            .get("eth0"),
        Some(&[0, 1, 0, 2])
    );
    assert!(
        average_system_stats_slice(&[stats(), stats()])
            .network_interface_errors
            .is_none()
    );
}

#[test]
fn average_system_stats_slice_extra_fs() {
    let input = vec![
        SystemStats {
            cpu: 10.0,
            extra_fs: opt_map([(
                "/data",
                Some(FsStats {
                    disk_total: 1000.0,
                    disk_used: 400.0,
                    inodes_total: 10000.0,
                    inodes_used: 4000.0,
                    disk_read_bytes: 5000,
                    disk_write_bytes: 10000,
                    max_disk_read_bytes: 6000,
                    max_disk_write_bytes: 11000,
                    disk_io_stats: [10.0, 20.0, 30.0, 5.0, 8.0, 12.0],
                    max_disk_io_stats: [12.0, 22.0, 32.0, 6.0, 9.0, 13.0],
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        },
        SystemStats {
            cpu: 20.0,
            extra_fs: opt_map([(
                "/data",
                Some(FsStats {
                    disk_total: 1000.0,
                    disk_used: 600.0,
                    inodes_total: 10000.0,
                    inodes_used: 6000.0,
                    disk_read_bytes: 15000,
                    disk_write_bytes: 20000,
                    max_disk_read_bytes: 16000,
                    max_disk_write_bytes: 21000,
                    disk_io_stats: [50.0, 60.0, 70.0, 15.0, 18.0, 22.0],
                    max_disk_io_stats: [55.0, 65.0, 75.0, 16.0, 19.0, 23.0],
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        },
    ];
    let result = average_system_stats_slice(&input);
    let extra = result.extra_fs.unwrap();
    let fs = extra.get("/data").unwrap().as_ref().unwrap();
    assert_eq!(fs.disk_total, 1000.0);
    assert_eq!(fs.disk_used, 500.0);
    assert_eq!(fs.inodes_total, 10000.0);
    assert_eq!(fs.inodes_used, 5000.0);
    assert_eq!(fs.disk_read_bytes, 10000);
    assert_eq!(fs.disk_write_bytes, 15000);
    assert_eq!(fs.max_disk_read_bytes, 16000);
    assert_eq!(fs.max_disk_write_bytes, 21000);
    assert_eq!(fs.disk_io_stats, [30.0, 40.0, 50.0, 10.0, 13.0, 17.0]);
    assert_eq!(fs.max_disk_io_stats, [55.0, 65.0, 75.0, 16.0, 19.0, 23.0]);
}

#[test]
fn average_system_stats_slice_extra_fs_peaks_from_current_values() {
    let result = average_system_stats_slice(&[
        SystemStats {
            cpu: 10.0,
            extra_fs: opt_map([(
                "/data",
                Some(FsStats {
                    disk_io_stats: [95.0, 90.0, 85.0, 50.0, 60.0, 80.0],
                    max_disk_io_stats: [80.0, 80.0, 80.0, 40.0, 50.0, 70.0],
                    disk_read_bytes: 50000,
                    max_disk_read_bytes: 10000,
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        },
        SystemStats {
            cpu: 20.0,
            extra_fs: opt_map([(
                "/data",
                Some(FsStats {
                    disk_io_stats: [10.0, 10.0, 10.0, 5.0, 6.0, 8.0],
                    max_disk_io_stats: [20.0, 20.0, 20.0, 10.0, 12.0, 16.0],
                    disk_read_bytes: 5000,
                    max_disk_read_bytes: 20000,
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        },
    ]);
    let extra = result.extra_fs.unwrap();
    let fs = extra.get("/data").unwrap().as_ref().unwrap();
    assert_eq!(fs.max_disk_io_stats, [95.0, 90.0, 85.0, 50.0, 60.0, 80.0]);
    assert_eq!(fs.max_disk_read_bytes, 50000);
}

#[test]
fn average_system_stats_slice_nil_extrafs_entry() {
    let input = vec![
        SystemStats {
            extra_fs: opt_map([
                ("bad", None),
                (
                    "sda",
                    Some(FsStats {
                        disk_total: 100.0,
                        disk_used: 50.0,
                        ..Default::default()
                    }),
                ),
            ]),
            ..Default::default()
        },
        SystemStats {
            extra_fs: opt_map([(
                "sda",
                Some(FsStats {
                    disk_total: 100.0,
                    disk_used: 70.0,
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        },
    ];
    let result = average_system_stats_slice(&input);
    let extra = result.extra_fs.unwrap();
    assert!(!extra.contains_key("bad"));
    assert_eq!(extra.get("sda").unwrap().as_ref().unwrap().disk_used, 60.0);
}

#[test]
fn average_system_stats_slice_gpu_data() {
    let input = vec![
        SystemStats {
            cpu: 10.0,
            gpu_data: opt_map([(
                "gpu0",
                GpuData {
                    name: "RTX 4090".to_string(),
                    temperature: 60.0,
                    memory_used: 4.0,
                    memory_total: 24.0,
                    usage: 30.0,
                    power: 200.0,
                    count: 1.0,
                    engines: opt_map([("3D", 50.0), ("Video", 10.0)]),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        },
        SystemStats {
            cpu: 20.0,
            gpu_data: opt_map([(
                "gpu0",
                GpuData {
                    name: "RTX 4090".to_string(),
                    temperature: 80.0,
                    memory_used: 8.0,
                    memory_total: 24.0,
                    usage: 70.0,
                    power: 300.0,
                    count: 1.0,
                    engines: opt_map([("3D", 90.0), ("Video", 30.0)]),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        },
    ];
    let result = average_system_stats_slice(&input);
    let gpu = result.gpu_data.unwrap().remove("gpu0").unwrap();
    assert_eq!(gpu.name, "RTX 4090");
    assert_eq!(gpu.temperature, 70.0);
    assert_eq!(gpu.memory_used, 6.0);
    assert_eq!(gpu.memory_total, 24.0);
    assert_eq!(gpu.usage, 50.0);
    assert_eq!(gpu.power, 250.0);
    assert_eq!(gpu.count, 1.0);
    let engines = gpu.engines.unwrap();
    assert_eq!(engines.get("3D"), Some(&70.0));
    assert_eq!(engines.get("Video"), Some(&20.0));
}

#[test]
fn average_system_stats_slice_gpu_power_pkg() {
    let input = vec![
        SystemStats {
            gpu_data: opt_map([(
                "0",
                GpuData {
                    name: "Intel iGPU".to_string(),
                    power: 2.0,
                    power_pkg: 10.0,
                    count: 1.0,
                    ..Default::default()
                },
            )]),
            ..Default::default()
        },
        SystemStats {
            gpu_data: opt_map([(
                "0",
                GpuData {
                    name: "Intel iGPU".to_string(),
                    power: 4.0,
                    power_pkg: 20.0,
                    count: 1.0,
                    ..Default::default()
                },
            )]),
            ..Default::default()
        },
    ];
    let result = average_system_stats_slice(&input);
    let gpu = result.gpu_data.unwrap().remove("0").unwrap();
    assert_eq!(gpu.power, 3.0);
    assert_eq!(gpu.power_pkg, 15.0);
}

#[test]
fn average_system_stats_slice_multiple_gpus() {
    let input = vec![
        SystemStats {
            cpu: 10.0,
            gpu_data: opt_map([
                (
                    "gpu0",
                    GpuData {
                        name: "GPU A".to_string(),
                        usage: 20.0,
                        temperature: 50.0,
                        ..Default::default()
                    },
                ),
                (
                    "gpu1",
                    GpuData {
                        name: "GPU B".to_string(),
                        usage: 60.0,
                        temperature: 70.0,
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        },
        SystemStats {
            cpu: 20.0,
            gpu_data: opt_map([
                (
                    "gpu0",
                    GpuData {
                        name: "GPU A".to_string(),
                        usage: 40.0,
                        temperature: 60.0,
                        ..Default::default()
                    },
                ),
                (
                    "gpu1",
                    GpuData {
                        name: "GPU B".to_string(),
                        usage: 80.0,
                        temperature: 80.0,
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        },
    ];
    let result = average_system_stats_slice(&input);
    let gpus = result.gpu_data.unwrap();
    assert_eq!(gpus.get("gpu0").unwrap().usage, 30.0);
    assert_eq!(gpus.get("gpu0").unwrap().temperature, 55.0);
    assert_eq!(gpus.get("gpu1").unwrap().usage, 70.0);
    assert_eq!(gpus.get("gpu1").unwrap().temperature, 75.0);
}

#[test]
fn average_system_stats_slice_cpu_cores_usage_and_rounding() {
    let result = average_system_stats_slice(&[
        SystemStats {
            cpu: 10.0,
            cpu_cores_usage: Some(vec![10, 20, 30, 40]),
            ..Default::default()
        },
        SystemStats {
            cpu: 20.0,
            cpu_cores_usage: Some(vec![30, 40, 50, 60]),
            ..Default::default()
        },
    ]);
    assert_eq!(result.cpu_cores_usage, Some(vec![20, 30, 40, 50]));

    let rounded = average_system_stats_slice(&[
        SystemStats {
            cpu: 10.0,
            cpu_cores_usage: Some(vec![11]),
            ..Default::default()
        },
        SystemStats {
            cpu: 20.0,
            cpu_cores_usage: Some(vec![20]),
            ..Default::default()
        },
    ]);
    assert_eq!(rounded.cpu_cores_usage, Some(vec![16]));
}

#[test]
fn average_system_stats_slice_cpu_breakdown() {
    let result = average_system_stats_slice(&[
        SystemStats {
            cpu: 10.0,
            cpu_breakdown: Some(vec![5.0, 3.0, 1.0, 0.5, 90.5]),
            ..Default::default()
        },
        SystemStats {
            cpu: 20.0,
            cpu_breakdown: Some(vec![15.0, 7.0, 3.0, 1.5, 73.5]),
            ..Default::default()
        },
    ]);
    assert_eq!(result.cpu_breakdown, Some(vec![10.0, 5.0, 2.0, 1.0, 82.0]));
}

#[test]
fn average_system_stats_slice_swap_io() {
    let result = average_system_stats_slice(&[
        SystemStats {
            swap_io: Some([100, 300]),
            ..Default::default()
        },
        SystemStats {
            swap_io: Some([0, 500]),
            ..Default::default()
        },
        SystemStats {
            cpu: 10.0,
            ..Default::default()
        },
    ]);
    assert_eq!(result.swap_io, Some([50, 400]));

    let missing = average_system_stats_slice(&[
        SystemStats {
            cpu: 10.0,
            ..Default::default()
        },
        SystemStats {
            cpu: 20.0,
            ..Default::default()
        },
    ]);
    assert_eq!(missing.swap_io, None);

    let zero = average_system_stats_slice(&[SystemStats {
        swap_io: Some([0, 0]),
        ..Default::default()
    }]);
    let encoded = serde_json::to_string(&zero).unwrap();
    assert!(encoded.contains("\"swio\":[0,0]"), "{encoded}");
}

#[test]
fn average_system_stats_slice_battery() {
    let result = average_system_stats_slice(&[
        SystemStats {
            cpu: 10.0,
            battery: [100, 1],
            ..Default::default()
        },
        SystemStats {
            cpu: 20.0,
            battery: [90, 0],
            ..Default::default()
        },
    ]);
    assert_eq!(result.battery, [95, 0]);

    let independent = average_system_stats_slice(&[
        SystemStats {
            battery: [80, 4],
            batteries: opt_map([("Primary", 80u8), ("Mouse", 0)]),
            ..Default::default()
        },
        SystemStats {
            battery: [60, 3],
            batteries: opt_map([("Primary", 60u8)]),
            ..Default::default()
        },
        SystemStats {
            battery: [30, 4],
            batteries: opt_map([("Mouse", 40u8)]),
            ..Default::default()
        },
        SystemStats::default(),
    ]);
    assert_eq!(
        independent.batteries,
        Some(map([("Primary", 70u8), ("Mouse", 20u8)]))
    );
    assert_eq!(independent.battery, [56, 4]);

    let zero = average_system_stats_slice(&[
        SystemStats {
            battery: [0, 1],
            batteries: opt_map([("Primary", 0u8)]),
            ..Default::default()
        },
        SystemStats::default(),
    ]);
    assert_eq!(zero.battery, [0, 1]);
    assert_eq!(zero.batteries, Some(map([("Primary", 0u8)])));
}

#[test]
fn average_system_stats_slice_three_records_rounding() {
    let input = vec![
        SystemStats {
            cpu: 10.0,
            mem_bytes: [8000, 1000, 0, 0],
            ..Default::default()
        },
        SystemStats {
            cpu: 20.0,
            mem_bytes: [8000, 2000, 0, 0],
            ..Default::default()
        },
        SystemStats {
            cpu: 30.0,
            mem_bytes: [8000, 2000, 0, 0],
            ..Default::default()
        },
    ];
    let result = average_system_stats_slice(&input);
    assert_eq!(result.cpu, 20.0);
    assert_eq!(result.mem_bytes, [8000, 1666, 0, 0]);
}

#[test]
fn average_system_stats_slice_mixed_optional_fields() {
    let result = average_system_stats_slice(&[
        SystemStats {
            cpu: 10.0,
            cpu_cores_usage: Some(vec![50, 60]),
            cpu_breakdown: Some(vec![5.0, 3.0, 1.0, 0.5, 90.5]),
            gpu_data: opt_map([(
                "gpu0",
                GpuData {
                    name: "GPU".to_string(),
                    usage: 40.0,
                    ..Default::default()
                },
            )]),
            ..Default::default()
        },
        SystemStats {
            cpu: 20.0,
            ..Default::default()
        },
    ]);
    assert_eq!(result.cpu, 15.0);
    assert_eq!(result.cpu_cores_usage, Some(vec![25, 30]));
    assert_eq!(result.cpu_breakdown, Some(vec![2.5, 1.5, 0.5, 0.25, 45.25]));
    assert_eq!(result.gpu_data.unwrap().get("gpu0").unwrap().usage, 20.0);
}

#[test]
fn average_system_stats_slice_zfs() {
    let result = average_system_stats_slice(&[
        SystemStats {
            zfs_pools: opt_map([(
                "tank",
                Some(ZfsPool {
                    total: 100.0,
                    used: 40.0,
                    read_bytes: 100,
                    write_bytes: 200,
                    health: "ONLINE".to_string(),
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        },
        SystemStats::default(),
        SystemStats {
            zfs_pools: opt_map([
                (
                    "tank",
                    Some(ZfsPool {
                        total: 120.0,
                        used: 60.0,
                        read_bytes: 300,
                        write_bytes: 400,
                        health: "DEGRADED".to_string(),
                        ..Default::default()
                    }),
                ),
                (
                    "backup",
                    Some(ZfsPool {
                        total: 50.0,
                        used: 10.0,
                        read_bytes: 25,
                        write_bytes: 50,
                        health: "ONLINE".to_string(),
                        ..Default::default()
                    }),
                ),
            ]),
            ..Default::default()
        },
    ]);
    let pools = result.zfs_pools.unwrap();
    assert_eq!(pools.len(), 2);
    assert_eq!(
        pools.get("tank").unwrap().as_ref().unwrap(),
        &ZfsPool {
            total: 110.0,
            used: 50.0,
            read_bytes: 200,
            write_bytes: 300,
            health: "DEGRADED".to_string(),
            ..Default::default()
        }
    );
    assert_eq!(
        pools.get("backup").unwrap().as_ref().unwrap(),
        &ZfsPool {
            total: 50.0,
            used: 10.0,
            read_bytes: 25,
            write_bytes: 50,
            health: "ONLINE".to_string(),
            ..Default::default()
        }
    );
}

#[test]
fn average_system_stats_slice_zfs_capacity_modes_and_flags() {
    for raw in [false, true] {
        let result = average_system_stats_slice(&[
            SystemStats {
                zfs_pools: opt_map([(
                    "pool",
                    Some(ZfsPool {
                        total: 200.0,
                        used: 40.0,
                        raw: !raw,
                        read_bytes: 100,
                        ..Default::default()
                    }),
                )]),
                ..Default::default()
            },
            SystemStats {
                zfs_pools: opt_map([(
                    "pool",
                    Some(ZfsPool {
                        total: 100.0,
                        used: 10.0,
                        raw,
                        read_bytes: 300,
                        ..Default::default()
                    }),
                )]),
                ..Default::default()
            },
        ]);
        let pools = result.zfs_pools.unwrap();
        assert_eq!(
            pools.get("pool").unwrap().as_ref().unwrap(),
            &ZfsPool {
                total: 100.0,
                used: 10.0,
                raw,
                read_bytes: 200,
                ..Default::default()
            }
        );
    }

    for hide in [false, true] {
        let result = average_system_stats_slice(&[
            SystemStats {
                zfs_pools: opt_map([(
                    "pool",
                    Some(ZfsPool {
                        hide_usage: true,
                        hide_io: true,
                        ..Default::default()
                    }),
                )]),
                ..Default::default()
            },
            SystemStats {
                zfs_pools: opt_map([(
                    "pool",
                    Some(ZfsPool {
                        hide_usage: hide,
                        hide_io: hide,
                        ..Default::default()
                    }),
                )]),
                ..Default::default()
            },
        ]);
        let pools = result.zfs_pools.unwrap();
        let pool = pools.get("pool").unwrap().as_ref().unwrap();
        assert_eq!(pool.hide_usage, hide);
        assert_eq!(pool.hide_io, hide);
    }
}

#[test]
fn average_system_stats_slice_btrfs_display_name() {
    let result = average_system_stats_slice(&[
        SystemStats {
            zfs_pools: opt_map([(
                "b:uuid",
                Some(ZfsPool {
                    display_name: "before".to_string(),
                    used: 10.0,
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        },
        SystemStats {
            zfs_pools: opt_map([(
                "b:uuid",
                Some(ZfsPool {
                    display_name: "after".to_string(),
                    used: 20.0,
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        },
    ]);
    let pools = result.zfs_pools.unwrap();
    let pool = pools.get("b:uuid").unwrap().as_ref().unwrap();
    assert_eq!(pool.display_name, "after");
    assert_eq!(pool.used, 15.0);
}

#[test]
fn average_system_stats_slice_ten_records() {
    let mut input = Vec::new();
    for i in 0..10 {
        input.push(SystemStats {
            cpu: (i * 10) as f64,
            mem_bytes: [16000, 4000 + i as u64 * 1000, 0, 0],
            mem_pct: (25 + i) as f64,
            disk_total: 500.0,
            disk_used: 250.0,
            disk_pct: 50.0,
            network_sent: i as f64,
            network_recv: (i * 2) as f64,
            bandwidth: [i as u64 * 1000, i as u64 * 2000],
            load_avg: [i as f64, i as f64 * 0.5, i as f64 * 0.25],
            ..Default::default()
        });
    }
    let result = average_system_stats_slice(&input);
    assert_eq!(result.cpu, 45.0);
    assert_eq!(result.mem_bytes, [16000, 8500, 0, 0]);
    assert_eq!(result.max_mem_bytes, 13000);
    assert_eq!(result.mem_pct, 29.5);
    assert_eq!(result.disk_total, 500.0);
    assert_eq!(result.disk_used, 250.0);
    assert_eq!(result.disk_pct, 50.0);
    assert_eq!(result.network_sent, 4.5);
    assert_eq!(result.network_recv, 9.0);
    assert_eq!(result.bandwidth, [4500, 9000]);
}

#[test]
fn wi_fi_average_available_samples() {
    let input = vec![
        SystemStats {
            wifi: opt_map([("wlan0", -40i8)]),
            ..Default::default()
        },
        SystemStats::default(),
        SystemStats {
            wifi: opt_map([("wlan0", -61i8), ("wlan1", -80i8)]),
            ..Default::default()
        },
    ];
    let result = average_system_stats_slice(&input);
    let wifi = result.wifi.unwrap();
    assert_eq!(wifi.len(), 2);
    assert_eq!(wifi.get("wlan0"), Some(&-51));
    assert_eq!(wifi.get("wlan1"), Some(&-80));
    // input not mutated
    assert_eq!(input[0].wifi.as_ref().unwrap().get("wlan0"), Some(&-40));
    assert_eq!(
        average_system_stats_slice(&[stats(), stats()])
            .wifi
            .map_or(0, |m| m.len()),
        0
    );
}

#[test]
fn average_system_stats_records_json() {
    let result = average_system_stats(&[
        StatsRecord::from(r#"{"cpu":10}"#),
        StatsRecord::from(r#"{"cpu":20}"#),
        StatsRecord::from(r#"{"cpu":30}"#),
        StatsRecord::from("not json"),
    ]);
    assert_eq!(result.cpu, 20.0);
}

#[test]
fn average_system_stats_records_null_skipped_like_go() {
    let result = average_system_stats(&[
        StatsRecord::from("null"),
        StatsRecord::from(r#"{"cpu":10}"#),
    ]);
    assert_eq!(result.cpu, 5.0);
}

#[test]
fn json_shape_omitzero_and_null_semantics() {
    let default = SystemStats::default();
    let encoded = serde_json::to_string(&default).unwrap();
    // Fixed-length LoadAvg with omitempty is always emitted by Go.
    assert!(encoded.contains("\"la\":[0.0,0.0,0.0]"), "{encoded}");
    assert!(!encoded.contains("cpum"), "{encoded}");
    assert!(!encoded.contains("\"ti\""));
    assert!(!encoded.contains("\"bat\""));

    let with_swap_io = SystemStats {
        swap_io: Some([0, 0]),
        ..Default::default()
    };
    let encoded = serde_json::to_string(&with_swap_io).unwrap();
    assert!(encoded.contains("\"swio\":[0,0]"), "{encoded}");

    let c = ContainerStats {
        name: "nginx".to_string(),
        ..Default::default()
    };
    assert!(!serde_json::to_string(&c).unwrap().contains("\"d\""));
    let c = ContainerStats {
        disk_io: Some([0, 0]),
        ..Default::default()
    };
    assert!(serde_json::to_string(&c).unwrap().contains("\"d\":[0,0]"));

    // null maps/slices/pointers deserialize like Go nil.
    let parsed: SystemStats = serde_json::from_str(
        r#"{"cpu":null,"la":null,"mem":null,"efs":null,"z":null,"bats":null,"cpus":null,"swio":null,"bat":null}"#,
    )
    .unwrap();
    assert_eq!(parsed.cpu, 0.0);
    assert_eq!(parsed.load_avg, [0.0, 0.0, 0.0]);
    assert_eq!(parsed.mem_bytes, [0; 4]);
    assert!(parsed.extra_fs.is_none());
    assert!(parsed.zfs_pools.is_none());
    assert!(parsed.batteries.is_none());
    assert!(parsed.cpu_cores_usage.is_none());
    assert!(parsed.swap_io.is_none());
    assert_eq!(parsed.battery, [0, 0]);
}

// --- Container stats ---

fn disk_io(read: u64, write: u64) -> Option<[u64; 2]> {
    Some([read, write])
}

#[test]
fn average_container_stats_slice_empty() {
    assert!(average_container_stats_slice(&[]).is_empty());
}

#[test]
fn average_container_stats_slice_single_record() {
    let input = vec![vec![ContainerStats {
        name: "nginx".to_string(),
        cpu: 5.0,
        mem: 128.0,
        bandwidth: [1000, 2000],
        disk_io: disk_io(3000, 4000),
        ..Default::default()
    }]];
    let result = average_container_stats_slice(&input);
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].name, "nginx");
    assert_eq!(result[0].cpu, 5.0);
    assert_eq!(result[0].mem, 128.0);
    assert_eq!(result[0].bandwidth, [1000, 2000]);
    assert_eq!(result[0].disk_io, Some([3000, 4000]));
}

#[test]
fn average_container_stats_slice_disk_io_samples_only() {
    let nginx = |disk_io| ContainerStats {
        name: "nginx".to_string(),
        disk_io,
        ..Default::default()
    };
    let result = average_container_stats_slice(&[
        vec![nginx(None)],
        vec![nginx(None)],
        vec![nginx(disk_io(100, 200))],
        vec![nginx(disk_io(300, 400))],
    ]);
    assert_eq!(result[0].disk_io, Some([200, 300]));

    let zero = average_container_stats_slice(&[
        vec![nginx(disk_io(0, 0))],
        vec![nginx(disk_io(100, 200))],
    ]);
    assert_eq!(zero[0].disk_io, Some([50, 100]));

    let missing = average_container_stats_slice(&[vec![nginx(None)], vec![nginx(None)]]);
    assert_eq!(missing[0].disk_io, None);
}

#[test]
fn average_container_stats_slice_disk_io_counts_per_container() {
    let input = vec![
        vec![
            ContainerStats {
                name: "nginx".to_string(),
                disk_io: disk_io(100, 1000),
                ..Default::default()
            },
            ContainerStats {
                name: "redis".to_string(),
                ..Default::default()
            },
        ],
        vec![
            ContainerStats {
                name: "nginx".to_string(),
                disk_io: disk_io(300, 3000),
                ..Default::default()
            },
            ContainerStats {
                name: "redis".to_string(),
                disk_io: disk_io(900, 90),
                ..Default::default()
            },
        ],
        vec![ContainerStats {
            name: "nginx".to_string(),
            ..Default::default()
        }],
    ];
    let result = average_container_stats_slice(&input);
    assert_eq!(result.len(), 2);
    assert_eq!(result[0].name, "nginx");
    assert_eq!(result[0].disk_io, Some([200, 2000]));
    assert_eq!(result[1].name, "redis");
    assert_eq!(result[1].disk_io, Some([450, 45]));
}

#[test]
fn average_container_stats_slice_absent_container_counts_as_zero() {
    let result = average_container_stats_slice(&[
        vec![ContainerStats {
            name: "job".to_string(),
            cpu: 100.0,
            bandwidth: [400, 800],
            disk_io: disk_io(400, 800),
            ..Default::default()
        }],
        vec![],
        vec![],
        vec![],
    ]);
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].cpu, 25.0);
    assert_eq!(result[0].bandwidth, [100, 200]);
    assert_eq!(result[0].disk_io, Some([100, 200]));
}

#[test]
fn average_container_stats_slice_disk_io_survives_repeated_rollup() {
    let first = average_container_stats_slice(&[
        vec![ContainerStats {
            name: "nginx".to_string(),
            disk_io: disk_io(100, 200),
            ..Default::default()
        }],
        vec![ContainerStats {
            name: "nginx".to_string(),
            disk_io: disk_io(300, 400),
            ..Default::default()
        }],
    ]);
    let second = average_container_stats_slice(&[first.clone(), first]);
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].disk_io, Some([200, 300]));
}

#[test]
fn average_container_stats_slice_basic_and_missing() {
    let input = vec![
        vec![
            ContainerStats {
                name: "nginx".to_string(),
                cpu: 10.0,
                mem: 100.0,
                bandwidth: [1000, 2000],
                ..Default::default()
            },
            ContainerStats {
                name: "redis".to_string(),
                cpu: 5.0,
                mem: 64.0,
                bandwidth: [500, 1000],
                ..Default::default()
            },
        ],
        vec![
            ContainerStats {
                name: "nginx".to_string(),
                cpu: 20.0,
                mem: 200.0,
                bandwidth: [3000, 4000],
                ..Default::default()
            },
            ContainerStats {
                name: "redis".to_string(),
                cpu: 15.0,
                mem: 128.0,
                bandwidth: [1500, 2000],
                ..Default::default()
            },
        ],
    ];
    let result = average_container_stats_slice(&input);
    assert_eq!(result[0].name, "nginx");
    assert_eq!(result[0].cpu, 15.0);
    assert_eq!(result[0].mem, 150.0);
    assert_eq!(result[0].bandwidth, [2000, 3000]);
    assert_eq!(result[1].name, "redis");
    assert_eq!(result[1].cpu, 10.0);
    assert_eq!(result[1].mem, 96.0);
    assert_eq!(result[1].bandwidth, [1000, 1500]);

    let partial = average_container_stats_slice(&[
        vec![
            ContainerStats {
                name: "nginx".to_string(),
                cpu: 10.0,
                mem: 100.0,
                ..Default::default()
            },
            ContainerStats {
                name: "redis".to_string(),
                cpu: 5.0,
                mem: 64.0,
                ..Default::default()
            },
        ],
        vec![ContainerStats {
            name: "nginx".to_string(),
            cpu: 20.0,
            mem: 200.0,
            ..Default::default()
        }],
    ]);
    assert_eq!(partial[0].cpu, 15.0);
    assert_eq!(partial[1].cpu, 2.5);
    assert_eq!(partial[1].mem, 32.0);
}

#[test]
fn average_container_stats_slice_deprecated_network_fields() {
    let input = vec![
        vec![ContainerStats {
            name: "nginx".to_string(),
            cpu: 10.0,
            mem: 100.0,
            network_sent: 1.0,
            network_recv: 2.0,
            ..Default::default()
        }],
        vec![ContainerStats {
            name: "nginx".to_string(),
            cpu: 20.0,
            mem: 200.0,
            network_sent: 3.0,
            network_recv: 4.0,
            ..Default::default()
        }],
    ];
    let result = average_container_stats_slice(&input);
    assert_eq!(result[0].bandwidth, [2 * 1_048_576, 3 * 1_048_576]);

    let mixed = average_container_stats_slice(&[
        vec![ContainerStats {
            name: "nginx".to_string(),
            bandwidth: [5000, 6000],
            network_sent: 99.0,
            network_recv: 99.0,
            ..Default::default()
        }],
        vec![ContainerStats {
            name: "nginx".to_string(),
            bandwidth: [7000, 8000],
            ..Default::default()
        }],
    ]);
    assert_eq!(mixed[0].bandwidth, [6000, 7000]);
}

#[test]
fn average_container_stats_slice_three_and_many() {
    let three = average_container_stats_slice(&[
        vec![ContainerStats {
            name: "app".to_string(),
            cpu: 1.0,
            mem: 100.0,
            ..Default::default()
        }],
        vec![ContainerStats {
            name: "app".to_string(),
            cpu: 2.0,
            mem: 200.0,
            ..Default::default()
        }],
        vec![ContainerStats {
            name: "app".to_string(),
            cpu: 3.0,
            mem: 300.0,
            ..Default::default()
        }],
    ]);
    assert_eq!(three[0].cpu, 2.0);
    assert_eq!(three[0].mem, 200.0);

    let many = average_container_stats_slice(&[
        vec![
            ContainerStats {
                name: "a".to_string(),
                cpu: 10.0,
                mem: 100.0,
                ..Default::default()
            },
            ContainerStats {
                name: "b".to_string(),
                cpu: 20.0,
                mem: 200.0,
                ..Default::default()
            },
            ContainerStats {
                name: "c".to_string(),
                cpu: 30.0,
                mem: 300.0,
                ..Default::default()
            },
            ContainerStats {
                name: "d".to_string(),
                cpu: 40.0,
                mem: 400.0,
                ..Default::default()
            },
        ],
        vec![
            ContainerStats {
                name: "a".to_string(),
                cpu: 20.0,
                mem: 200.0,
                ..Default::default()
            },
            ContainerStats {
                name: "b".to_string(),
                cpu: 30.0,
                mem: 300.0,
                ..Default::default()
            },
            ContainerStats {
                name: "c".to_string(),
                cpu: 40.0,
                mem: 400.0,
                ..Default::default()
            },
            ContainerStats {
                name: "d".to_string(),
                cpu: 50.0,
                mem: 500.0,
                ..Default::default()
            },
        ],
    ]);
    assert_eq!(many.len(), 4);
    assert_eq!(many[0].cpu, 15.0);
    assert_eq!(many[1].cpu, 25.0);
    assert_eq!(many[2].cpu, 35.0);
    assert_eq!(many[3].cpu, 45.0);
}

#[test]
fn average_container_stats_records_json() {
    let result = average_container_stats(&[
        StatsRecord::from(r#"[{"n":"web","c":10,"m":100},{"n":"db","c":30,"m":300}]"#),
        StatsRecord::from(r#"[{"n":"web","c":20,"m":200}]"#),
    ]);
    assert_eq!(result.len(), 2);
    assert_eq!(result[0].name, "db");
    assert_eq!(result[0].cpu, 15.0);
    assert_eq!(result[0].mem, 150.0);
    assert_eq!(result[1].name, "web");
    assert_eq!(result[1].cpu, 15.0);
    assert_eq!(result[1].mem, 150.0);
}

#[test]
fn average_container_stats_records_invalid_json_returns_empty() {
    let result = average_container_stats(&[
        StatsRecord::from(r#"[{"n":"web","c":10}]"#),
        StatsRecord::from("not json"),
    ]);
    assert!(result.is_empty());
}

// --- Proxmox stats ---

#[test]
fn average_proxmox_stats_slice_averages_by_vmid() {
    assert!(average_proxmox_stats_slice(&[]).is_empty());
    let result = average_proxmox_stats_slice(&[
        vec![
            GuestStats {
                vmid: 101,
                name: "db".to_string(),
                cpu: 10.0,
                mem: 100.0,
                net_io: [100, 200],
                disk_io: [300, 400],
            },
            GuestStats {
                vmid: 100,
                name: "web".to_string(),
                cpu: 20.0,
                mem: 200.0,
                ..Default::default()
            },
        ],
        vec![GuestStats {
            vmid: 101,
            name: "db-renamed".to_string(),
            cpu: 30.0,
            mem: 300.0,
            net_io: [300, 400],
            disk_io: [500, 600],
        }],
    ]);
    assert_eq!(result.len(), 2);
    assert_eq!(
        result[0],
        GuestStats {
            vmid: 100,
            name: "web".to_string(),
            cpu: 10.0,
            mem: 100.0,
            net_io: [0, 0],
            disk_io: [0, 0],
        }
    );
    assert_eq!(
        result[1],
        GuestStats {
            vmid: 101,
            name: "db-renamed".to_string(),
            cpu: 20.0,
            mem: 200.0,
            net_io: [200, 300],
            disk_io: [400, 500],
        }
    );
}

#[test]
fn average_proxmox_stats_invalid_json() {
    let result = average_proxmox_stats(&[StatsRecord::from("not json")]);
    assert!(result.is_empty());
    let valid = average_proxmox_stats(&[
        StatsRecord::from(r#"[{"i":100,"n":"g","c":10,"m":20}]"#),
        StatsRecord::from(r#"[{"i":100,"n":"g2","c":20,"m":40}]"#),
    ]);
    assert_eq!(valid.len(), 1);
    assert_eq!(valid[0].vmid, 100);
    assert_eq!(valid[0].name, "g2");
    assert_eq!(valid[0].cpu, 15.0);
    assert_eq!(valid[0].mem, 30.0);
}
