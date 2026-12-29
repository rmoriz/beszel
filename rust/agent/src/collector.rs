use std::collections::HashMap;
use std::time::{Duration, Instant};

use sysinfo::{Disks, Networks, System};

use crate::cbor::Cbor;

fn two(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn gib(v: u64) -> f64 {
    two(v as f64 / 1_073_741_824.0)
}

type NetPrev = (HashMap<String, (u64, u64)>, Instant);

pub struct Collector {
    sys: System,
    hostname: String,
    kernel: String,
    os_name: String,
    cpu_model: String,
    cores: u64,
    threads: u64,
    started: Instant,
    prev_net: Option<NetPrev>,
    cache: HashMap<u64, (Instant, Cbor)>,
    #[cfg(target_os = "linux")]
    linux_state: crate::linux_stats::LinuxState,
}

impl Collector {
    pub fn new() -> Self {
        let mut sys = System::new_all();
        sys.refresh_all();
        let hostname = System::host_name().unwrap_or_default();
        let kernel = System::kernel_version().unwrap_or_default();
        let os_name = System::long_os_version().unwrap_or_default();
        let cpu_model = sys
            .cpus()
            .first()
            .map(|c| c.brand().to_string())
            .unwrap_or_default();
        let threads = sys.cpus().len() as u64;
        let cores = sys.physical_core_count().unwrap_or(threads as usize) as u64;
        Self {
            sys,
            hostname,
            kernel,
            os_name,
            cpu_model,
            cores,
            threads,
            started: Instant::now(),
            prev_net: None,
            cache: HashMap::new(),
            #[cfg(target_os = "linux")]
            linux_state: crate::linux_stats::LinuxState::new(),
        }
    }

    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    pub fn cpu_model(&self) -> &str {
        &self.cpu_model
    }

    fn os_code() -> u64 {
        match std::env::consts::OS {
            "linux" => 0,
            "macos" => 1,
            "windows" => 2,
            "freebsd" => 3,
            "openbsd" => 4,
            _ => 0,
        }
    }

    #[allow(unused_mut)]
    pub fn gather(&mut self, cache_time_ms: u64, include_details: bool) -> Cbor {
        if cache_time_ms > 0
            && let Some((at, data)) = self.cache.get(&cache_time_ms)
            && at.elapsed() < Duration::from_millis(cache_time_ms / 2)
        {
            return data.clone();
        }
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        let disks = Disks::new_with_refreshed_list();
        let networks = Networks::new_with_refreshed_list();
        let now = Instant::now();

        let mut cpu = self.sys.global_cpu_info().cpu_usage() as f64;
        let mut total_mem = self.sys.total_memory();
        let mut used_mem = self.sys.used_memory();
        let mut free_mem = self.sys.free_memory();
        let mut load = System::load_average();
        #[cfg(target_os = "openbsd")]
        if let Some(openbsd) = crate::bsd::collect_default() {
            if openbsd.cpu_pct > 0.0 {
                cpu = openbsd.cpu_pct;
            }
            if openbsd.memory_total > 0 {
                total_mem = openbsd.memory_total;
                used_mem = openbsd.memory_used;
                free_mem = openbsd.memory_free;
            }
            load.one = openbsd.load[0];
            load.five = openbsd.load[1];
            load.fifteen = openbsd.load[2];
        }
        let mut buff_cache = total_mem.saturating_sub(used_mem + free_mem);
        #[cfg(target_os = "linux")]
        let mut cgroup_breakdown: Option<[f64; 8]> = None;
        #[cfg(target_os = "linux")]
        {
            if let Some(mem) = self.linux_state.cgroup_memory(total_mem) {
                total_mem = mem.total;
                used_mem = mem.used;
                buff_cache = mem.buff_cache;
            }
            if let Some((cgroup_cpu, breakdown)) = self.linux_state.cgroup_cpu(now) {
                cpu = cgroup_cpu;
                cgroup_breakdown = Some(breakdown);
            }
        }
        let mem_pct = if total_mem > 0 {
            two(used_mem as f64 / total_mem as f64 * 100.0)
        } else {
            0.0
        };
        let total_swap = self.sys.total_swap();
        let used_swap = self.sys.used_swap();
        let swap_array = Cbor::Array(vec![Cbor::Uint(total_swap), Cbor::Uint(used_swap)]);

        let mut disk_total = 0u64;
        let mut disk_used = 0u64;
        let mut disk_entries: Vec<crate::linux_stats::DiskMount> = Vec::new();
        for disk in disks.list() {
            let total = disk.total_space();
            let avail = disk.available_space();
            if total == 0 {
                continue;
            }
            let mount = disk.mount_point().to_string_lossy().to_string();
            let device = disk.name().to_string_lossy().to_string();
            disk_entries.push(crate::linux_stats::DiskMount {
                mount: mount.clone(),
                device,
                total,
                avail,
            });
            if mount == "/" || disk_total == 0 {
                disk_total = total;
                disk_used = total.saturating_sub(avail);
            }
        }
        let disk_pct = if disk_total > 0 {
            two(disk_used as f64 / disk_total as f64 * 100.0)
        } else {
            0.0
        };

        let mut bytes_sent = 0u64;
        let mut bytes_recv = 0u64;
        let mut net_names: Vec<String> = Vec::new();
        let mut nic_entries: Vec<(Cbor, Cbor)> = Vec::new();
        let mut next_prev: HashMap<String, (u64, u64)> = HashMap::new();
        let prev_net = self.prev_net.take();
        let mut rate_sent_int = 0u64;
        let mut rate_recv_int = 0u64;
        for (name, data) in networks.list() {
            let sent = data.total_transmitted();
            let recv = data.total_received();
            bytes_sent = bytes_sent.saturating_add(sent);
            bytes_recv = bytes_recv.saturating_add(recv);
            net_names.push(name.clone());
            next_prev.insert(name.clone(), (sent, recv));
            let (up, down) = match &prev_net {
                Some((prev, at)) => match prev.get(name) {
                    Some((prev_sent, prev_recv)) => {
                        let secs = now.duration_since(*at).as_secs_f64().max(0.001);
                        (
                            (sent.saturating_sub(*prev_sent) as f64 / secs).floor() as u64,
                            (recv.saturating_sub(*prev_recv) as f64 / secs).floor() as u64,
                        )
                    }
                    None => (0, 0),
                },
                None => (0, 0),
            };
            rate_sent_int = rate_sent_int.saturating_add(up);
            rate_recv_int = rate_recv_int.saturating_add(down);
            nic_entries.push((
                Cbor::Text(name.clone()),
                Cbor::Array(vec![
                    Cbor::Uint(up),
                    Cbor::Uint(down),
                    Cbor::Uint(sent),
                    Cbor::Uint(recv),
                ]),
            ));
        }
        self.prev_net = Some((next_prev, now));
        let (rate_sent, rate_recv) = (two(rate_sent_int as f64), two(rate_recv_int as f64));

        let uptime = System::uptime();

        let mut stats_entries = vec![
            (0, Cbor::Float(two(cpu))),
            (2, Cbor::Float(gib(total_mem))),
            (3, Cbor::Float(gib(used_mem))),
            (4, Cbor::Float(mem_pct)),
            (5, Cbor::Float(gib(buff_cache))),
            (7, Cbor::Float(gib(total_swap))),
            (8, Cbor::Float(gib(used_swap))),
            (9, Cbor::Float(gib(disk_total))),
            (10, Cbor::Float(gib(disk_used))),
            (11, Cbor::Float(disk_pct)),
            (16, Cbor::Float(rate_sent)),
            (17, Cbor::Float(rate_recv)),
            (20, Cbor::map(vec![])),
            (21, Cbor::map(vec![])),
            (22, Cbor::map(vec![])),
            (
                26,
                Cbor::Array(vec![Cbor::Uint(bytes_sent), Cbor::Uint(bytes_recv)]),
            ),
            (
                28,
                Cbor::Array(vec![
                    Cbor::Float(two(load.one)),
                    Cbor::Float(two(load.five)),
                    Cbor::Float(two(load.fifteen)),
                ]),
            ),
            (29, Cbor::Array(vec![Cbor::Uint(0), Cbor::Uint(0)])),
            (31, Cbor::Map(nic_entries)),
            (32, Cbor::Array(vec![Cbor::Uint(0), Cbor::Uint(0)])),
            (38, Cbor::Array(vec![Cbor::Uint(0), Cbor::Uint(0)])),
            (40, Cbor::Map(vec![])),
            (
                41,
                Cbor::Array(vec![
                    Cbor::Uint(total_mem),
                    Cbor::Uint(used_mem),
                    Cbor::Uint(buff_cache),
                    Cbor::Uint(0),
                ]),
            ),
            (42, swap_array),
            (
                43,
                Cbor::Array(vec![Cbor::Uint(0), Cbor::Uint(0), Cbor::Uint(0)]),
            ),
            (45, Cbor::Uint(0)),
            (46, Cbor::Uint(0)),
        ];

        let mut info_entries = vec![
            (0, Cbor::Text(self.hostname.clone())),
            (1, Cbor::Text(self.kernel.clone())),
            (2, Cbor::Uint(self.cores)),
            (3, Cbor::Uint(self.threads)),
            (4, Cbor::Text(self.cpu_model.clone())),
            (5, Cbor::Uint(uptime)),
            (6, Cbor::Float(two(cpu))),
            (7, Cbor::Float(mem_pct)),
            (8, Cbor::Float(disk_pct)),
            (10, Cbor::Text(crate::VERSION.to_string())),
            (14, Cbor::Uint(Self::os_code())),
            (18, Cbor::Uint(bytes_sent)),
            (
                19,
                Cbor::Array(vec![
                    Cbor::Float(two(load.one)),
                    Cbor::Float(two(load.five)),
                    Cbor::Float(two(load.fifteen)),
                ]),
            ),
            (20, Cbor::Uint(2)),
            (23, Cbor::Array(vec![Cbor::Uint(0), Cbor::Uint(0)])),
        ];
        #[cfg(target_os = "linux")]
        self.linux_state.apply(
            &mut stats_entries,
            &mut info_entries,
            &disk_entries,
            &net_names,
            cgroup_breakdown.as_ref(),
            now,
        );
        #[cfg(not(target_os = "linux"))]
        let _ = &disk_entries;
        let stats = Cbor::map(stats_entries);
        let info = Cbor::map(info_entries);
        let mut combined = vec![(0, stats), (1, info)];
        if include_details {
            let interval_ns = |name: &str| -> Option<u64> {
                let raw = crate::get_env(name)?;
                let duration = crate::package_updates::parse_go_duration(&raw)?;
                if duration.is_zero() {
                    None
                } else {
                    Some(u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX))
                }
            };
            let mut detail_entries = vec![
                (0, Cbor::Text(self.hostname.clone())),
                (1, Cbor::Text(self.kernel.clone())),
                (2, Cbor::Uint(self.cores)),
                (3, Cbor::Uint(self.threads)),
                (4, Cbor::Text(self.cpu_model.clone())),
                (5, Cbor::Uint(Self::os_code())),
                (6, Cbor::Text(self.os_name.clone())),
                (7, Cbor::Text(std::env::consts::ARCH.to_string())),
                (9, Cbor::Uint(total_mem)),
            ];
            if let Some(ns) = interval_ns("SMART_INTERVAL") {
                detail_entries.push((10, Cbor::Uint(ns)));
            }
            if let Some(ns) = interval_ns("ZFS_INTERVAL") {
                detail_entries.push((11, Cbor::Uint(ns)));
            }
            combined.push((4, Cbor::map(detail_entries)));
        }
        let data = Cbor::map(combined);
        self.cache
            .insert(cache_time_ms, (Instant::now(), data.clone()));
        let _ = self.started;
        data
    }
}
