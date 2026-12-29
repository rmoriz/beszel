# System metrics — Rust crate research

Date: 2026-12-27 (crate metadata queried from crates.io API, docs.rs, and upstream source on this date)

Scope: agent-side OS and hardware metrics for the Rust port of Beszel. This covers
everything under `agent/` that reads host/kernel/hardware state: base system metrics,
temperatures/fans, GPUs, SMART/eMMC/mdraid, ZFS, Btrfs, Docker/Podman containers,
Proxmox, systemd, batteries, Wi-Fi, netlink/ethtool, and the dynamic-loading (`purego`)
usage. Hub storage/auth/realtime is out of scope.

Related decisions: ADR-006 (platform parity: Linux, macOS first, then Windows,
FreeBSD, OpenBSD; CGO-free single binaries) and ADR-008 (crate choice by research).
The Go module pins `gopsutil/v4 v4.26.11`, `purego v0.11.3`, `mdlayher/wifi v0.10.0`,
`mdlayher/genetlink v1.4.0`, `mdlayher/netlink v1.11.2`, `safchain/ethtool v0.7.0`,
`coreos/go-systemd/v22 v22.8.0`, `howett.net/plist v1.0.1` (`go.mod`).

## Recommendation summary

| Area | Recommended approach / crates | Version (verified) | License | Platforms covered | Verdict |
|---|---|---|---|---|---|
| Base host/CPU/memory/disk/network | **Not a single drop-in.** Use a thin native layer per OS plus `sysinfo` only for the pieces whose semantics match; `procfs` on Linux if desired | `sysinfo 0.40.5`, `procfs 0.18.0` | MIT; MIT/Apache-2.0 | sysinfo: Linux, macOS, Windows, FreeBSD, NetBSD, Android, iOS (not OpenBSD); procfs: Linux | `sysinfo` is useful but cannot replace gopsutil wholesale (no CPU time breakdown, no detailed disk I/O, no inodes, no per-NIC drops, no OpenBSD, stateful single refresh interval) |
| Linux `/proc`/sysfs helpers | `std::fs`, `libc`, `nix`/`rustix` for sockets/ioctls; `procfs 0.18.0` optional | `libc 0.2.192`, `nix 0.32.0`, `rustix 1.1.7` | MIT/Apache; MIT; Apache/MIT | libc all Unix; nix/rustix Unix/Linux (use `libc` directly on OpenBSD) | Keep parsing/quirks explicit; procfs covers `CpuTime`, `Meminfo`, `DiskStat` |
| Platform syscalls | `mach2` (macOS), `sysctl` (macOS/Linux/FreeBSD; **not OpenBSD**), `libc::sysctl` on OpenBSD, `windows`/`windows-sys` on Windows | `mach2 0.8.1`, `sysctl 0.7.1`, `windows 0.101.0` | BSD-2/MIT/Apache; MIT; MIT/Apache | macOS; BSD/Linux; Windows | Direct platform readers preserve gopsutil numbers |
| Temperatures | Linux direct hwmon/thermal sysfs (own parser matching gopsutil keys); macOS `objc2-io-kit` or sysinfo-style SMC/HID; Windows LHM helper plus `wmi` fallback; FreeBSD sysctl; OpenBSD none | `objc2-io-kit 0.3.2`, `wmi 0.18.4` | Zlib/Apache/MIT; MIT/Apache | Linux/macOS/Windows/FreeBSD | `sysinfo::Components` changes sensor keys and has no fans; `lm-sensors` links C libsensors |
| Fans | Direct Linux `/sys/class/hwmon` parser; Windows LHM helper (existing .NET process); no crate | — | — | Linux, Windows | No maintained cross-platform fan crate; `libmedium` is optional Linux hwmon helper |
| GPU | `nvml-wrapper 0.13.0` for NVML; direct sysfs for AMD/Intel; keep `nvidia-smi`, `rocm-smi`, `tegrastats`, `intel_gpu_top`, `nvtop`, `macmon`/`powermetrics` external collectors | `nvml-wrapper 0.13.0` | MIT/Apache-2.0 | NVML: Linux/Windows; sysfs: Linux; macOS tools | `nvml-wrapper` replaces purego; no crate covers AMD/Intel sysfs or Apple power tools |
| SMART / eMMC / mdraid | **No crate.** Keep invoking `smartctl` and port the existing JSON parser + attempt/standby logic (`serde_json`); Linux sysfs for eMMC/mdraid | — | — | Linux/Windows/macOS/FreeBSD via smartctl; sysfs Linux | `smartctl-rs` is a thin wrapper, `smartmon` is GPL-2.0 and only exposes identify data |
| ZFS | **No crate.** Keep `zpool`/`zfs` commands and `/proc/spl/kstat/zfs` (Linux) / `kstat.zfs.misc.arcstats.size` sysctl (FreeBSD) | — | — | Linux/FreeBSD | `zfs`/`zfskit` do not match the existing command/kstat behavior |
| Btrfs | **No crate.** Direct sysfs plus `BTRFS_IOC_*` ioctls via `nix`/`libc` | `nix 0.32.0` optional | MIT | Linux | `btrfs` crate is from 2017; ioctl ABI and sysfs logic must stay explicit |
| Docker / Podman | `bollard 0.22.0` (Tokio, `pipe` + `http` default features) **or** direct HTTP over `hyperlocal`/reqwest+named pipe | `bollard 0.22.0` | Apache-2.0 | Linux/macOS/Windows (Unix socket / named pipe / TCP) | `bollard` supports Docker and Podman; keep requests unversioned (`*_defaults`) and port all stats/delta/stream logic |
| Proxmox | `reqwest 0.13.5` with rustls, or `ureq 3.6.1` if the agent is synchronous | `reqwest 0.13.5`, `ureq 3.6.1` | MIT/Apache-2.0 | HTTP/TLS all platforms | No Proxmox crate needed; the Go client is a small JSON-over-HTTPS client |
| systemd | `zbus 6.9.0` (pure Rust) with hand-written proxies; `zbus_systemd` optional; keep `journalctl` subprocess | `zbus 6.9.0` | MIT | Linux | Reject `systemd` crate (links libsystemd, LGPL-2.1+ exception, breaks self-contained binary goal) |
| Battery | `plist 1.11.0` for macOS ioreg/diskutil plists + direct sysfs/Windows APIs; optional `starship-battery 0.12.0` only behind a parity adapter | `plist 1.11.0`, `starship-battery 0.12.0` | MIT; ISC | Linux/macOS/Windows/FreeBSD (starship-battery); original: Linux/macOS/Windows only | Direct port best for exact percentages/states; `starship-battery` is the maintained fallback |
| Wi-Fi | Linux: `wl-nl80211 0.9.0` (with `neli` / `netlink-packet-*` primitives) or raw `neli`; Windows: `windows 0.101.0` WLAN feature; macOS: keep `osascript` JXA or use `objc2-core-wlan` | `wl-nl80211 0.9.0`, `windows 0.101.0` | MIT; MIT/Apache | Linux; Windows; macOS | `wl-nl80211` covers nl80211 scan/station; verify targeted GET_STATION flags or use `neli` directly |
| Netlink / ethtool | `neli 0.7.5` + `netlink-packet-generic 0.5.0` + `netlink-packet-nl80211` if hand-rolling; `ethtool 0.4.0` is **not sufficient** for `ETHTOOL_GSTATS` | `ethtool 0.4.0`, `neli 0.7.5`, `rtnetlink 0.24.0` | MIT; BSD-3; MIT | Linux | Implement `SIOCETHTOOL`/`ETHTOOL_GSTATS` ioctl directly via `libc`/`nix`; use `ethtool` crate only for its supported netlink requests |
| Dynamic loading (purego replacement) | `nvml-wrapper` already uses `libloading`; add `libloading 0.9.1` directly only for custom `dlopen` needs | `libloading 0.9.1` | ISC | Linux/macOS/Windows | Pure Rust FFI (`extern "C"`, `objc2`) replaces purego; no Go-callback registration needed |

---

## 1. What the Go agent actually collects

Inventory from the Go sources (test files excluded):

| Area | Go files | Mechanism | Platforms |
|---|---|---|---|
| Host/OS/kernel/CPU model/sockets/threads | `agent/system.go`, `agent/fingerprint.go` | `gopsutil/host` (`PlatformInformation`, `KernelVersion`, `KernelArch`, `HostID`), `gopsutil/cpu` (`Info`, `Counts`), Docker `/info` for Linux OS/kernel, `/etc/os-release`, `uname -v` on OpenBSD, `/proc/cpuinfo` fallback | All; custom OpenBSD/FreeBSD branches |
| CPU totals/breakdown/per-core | `agent/cpu.go`, `agent/cpu_linux.go`, `agent/utils/cgroup_linux.go` | `gopsutil/cpu.Times(false/true)`; Linux cgroup v2 `cpu.stat`/v1 `cpuacct` accounting (LXC detection + `USE_CGROUP`), affinity/cpuset/quota cores | Linux, macOS, Windows, FreeBSD, OpenBSD |
| Uptime | `agent/uptime_linux.go`, `agent/uptime_stub.go` | `/proc/uptime` on Linux (LXC virtualized), fallback `gopsutil/host.Uptime` | All |
| Load average | `agent/system.go` | `gopsutil/load.Avg` | All (Windows is a synthetic 5s ProcessorQueueLength rolling average in gopsutil) |
| Memory/swap | `agent/memory.go`, `agent/memory_linux.go` | `gopsutil/mem.VirtualMemory`, `SwapMemory`; cgroup v2 `memory.current`/`memory.max`/`memory.stat` and v1 equivalents; host ZFS ARC subtraction via `zfs.ARCSize()` (Linux `/proc/spl/kstat/zfs/arcstats`) | All; cgroup/ZFS details Linux |
| Swap I/O | `agent/swap_io_linux.go` | `/proc/vmstat` or cgroup v2 `memory.stat` `pswpin`/`pswpout` (pages), scoped to cgroup when USE_CGROUP/LXC and not root cgroup | Linux only |
| Disk usage/inodes/filesystems | `agent/disk.go`, `agent/disk_darwin.go` | `gopsutil/disk.Partitions(false)` + `Usage`, `diskutil info -plist` for APFS physical disk mapping, ZFS dataset overrides | All |
| Disk I/O | `agent/disk.go` | `gopsutil/disk.IOCounters(names...)`; Linux `/proc/diskstats` fields (sectors, ReadTime, WriteTime, IoTime, WeightedIO, counts); rates/util%/await computed in Agent | All; fields differ per OS |
| Network counters/errors | `agent/network.go`, `agent/network_counters_linux.go` | `gopsutil/net.IOCounters(true)` (`BytesSent/Recv`, `Errout/Errin`, `Dropout/Dropin`); Linux correction for `nvethernet` via `safchain/ethtool.Stats` (`ETHTOOL_GSTATS`) | All; Nvidia correction Linux |
| TCP connection counts | `agent/tcp_linux.go` | `/proc/net/snmp` + `/proc/net/sockstat{,6}` | Linux only |
| Temperatures | `agent/sensors.go`, `agent/sensors_windows.go`, `agent/sensors_freebsd*.go`, `agent/lhm/` | gopsutil sensors: Linux hwmon/thermal sysfs, macOS SMC (x86) / IOHIDEventSystemClient (arm64), Windows WMI `MSAcpi_ThermalZoneTemperature` fallback; FreeBSD custom sysctl `dev.cpu.N.temperature`/`hw.acpi.thermal.tzN.temperature`; Windows optional embedded LibreHardwareMonitor .NET helper (`LHM=true`) | Linux/macOS/Windows/FreeBSD; OpenBSD empty |
| Fans | `agent/fans.go`, `agent/fans_linux.go`, `agent/fans_windows.go`, `agent/fans_other.go` | Linux `/sys/class/hwmon` `fan*_input` walk with chip/label names; Windows from LHM helper; other platforms empty | Linux/Windows |
| GPUs | `agent/gpu*.go` | External tools `nvidia-smi`, `nvtop`, `intel_gpu_top`, `rocm-smi`, `tegrastats`, `macmon`, `powermetrics`; NVML via `purego` (amd64 glibc Linux / Windows); sysfs for AMD (`/sys/class/drm`) and Intel (`/sys/class/drm`, Xe) | Linux/Windows/macOS (tool-dependent) |
| SMART/eMMC/mdraid | `agent/smart*.go`, `agent/emmc_linux.go`, `agent/mdraid_linux.go` | `smartctl --scan -j`, `smartctl -a --json=c -l devstat [-n standby]` with retry/attempt/standby logic; Linux sysfs `/sys/class/block` for eMMC and mdraid health/capacity | smartctl: all with binary; sysfs: Linux |
| ZFS | `agent/zfs/*.go`, `agent/storage_pool.go` | `zpool list -Hp -o name,size,alloc,free,health`, `zpool status`, `zfs list -Hp`; Linux `/proc/spl/kstat/zfs` (or QNAP `/proc/lpl/kstat/zfs`), `/dev/zfs` probe; FreeBSD sysctl `kstat.zfs.misc.arcstats.size` | Linux/FreeBSD |
| Btrfs | `agent/btrfs/*.go` | Linux sysfs `/sys/fs/btrfs/<uuid>/...` plus `BTRFS_IOC_FS_INFO` / `BTRFS_IOC_DEV_INFO` ioctls and `statfs` | Linux |
| Docker/Podman | `agent/docker*.go` | Direct HTTP over Unix socket (`/var/run/docker.sock`, rootless Podman socket) or `DOCKER_HOST`: `/version`, `/info`, `/containers/json`, `/containers/{id}/json`, `/containers/{id}/stats?stream=0&one-shot=1`, `/containers/{id}/logs?...`; Podman detection; image update registry checks | Linux/macOS/Windows |
| Proxmox | `agent/proxmox.go`, `agent/pve/*.go` | HTTPS JSON API `https://localhost:8006/api2/json`: `/cluster/status`, `/cluster/resources`, `/nodes/{node}/{qemu,lxc}/{vmid}/status/current`, `/config`; API token auth | All (where PVE runs) |
| systemd | `agent/systemd.go` | D-Bus `org.freedesktop.systemd1` via `coreos/go-systemd/dbus`: Manager `ListUnitsByPatterns`, properties on Unit/Service/Timer; `journalctl` subprocess for logs; availability probed with Manager `Version` | Linux only |
| Battery | `agent/battery/*.go` | Linux `/sys/class/power_supply/*` (`type=Battery`, `capacity`, `status`, `model_name`, `charge_full`/`energy_full`, `scope`); macOS `ioreg -n AppleSmartBattery -r -a` XML plist; Windows SetupAPI + `IOCTL_BATTERY_QUERY_INFORMATION/STATUS` via `x/sys/windows`; stub elsewhere | Linux/macOS/Windows only |
| Wi-Fi | `agent/wifi/*.go` | Linux `mdlayher/wifi` (nl80211 generic netlink) + targeted `NL80211_CMD_GET_STATION` + OpenWrt `iwinfo` AP collection; Windows WLAN API (`wlanapi.dll`/`iphlpapi.dll`); macOS `osascript -l JavaScript` CoreWLAN JXA | Linux/Windows/macOS |
| Host fingerprint | `agent/fingerprint.go` | `gopsutil/host.HostID` (Linux `/sys/class/dmi/id/product_uuid`; macOS IOKit; Windows registry MachineGuid), fallback hostname+cpu model SHA-256 | All |

---

## 2. Base system metrics: gopsutil equivalents

### 2.1 `sysinfo 0.40.5` — current capabilities and limits

Primary sources:
- crates.io metadata: <https://crates.io/api/v1/crates/sysinfo> (`max_stable_version 0.40.5`, updated 2026-11-30, MIT, MSRV 1.95)
- README: <https://github.com/GuillaumeGomez/sysinfo/blob/v0.40.5/README.md>
- docs: <https://docs.rs/sysinfo/0.40.5/sysinfo/>
- source tree: <https://github.com/GuillaumeGomez/sysinfo/tree/v0.40.5/src>

What it provides (`0.40.5`, verified against docs/source):
- Supported OSes per README: Android, FreeBSD, NetBSD, iOS, Linux, macOS, Raspberry Pi, Windows. **No OpenBSD.** Source tree has `src/unix/linux`, `src/unix/apple`, `src/unix/bsd/freebsd`, `src/unix/bsd/netbsd`, `src/windows`, `src/unknown` — no OpenBSD module. On unsupported targets the crate compiles to no-ops (README).
- Features: default `["component", "disk", "gpu", "network", "system", "user"]`, plus `linux-netdevs`, `linux-tmpfs`, `serde`, `multithread`, `apple-sandbox`, `c-app-store` variants. Disable default features to trim unused process/user code.
- `System`: CPU list/usage/frequency, memory total/used/free/available, swap total/free/used, load average, uptime, host name, OS/kernel versions, `physical_core_count`, `cgroup_limits()` (Linux only).
- `Disks`: mount list, name, file system, total/available space, `usage()` with `read_bytes`/`written_bytes` deltas and totals, kind, removable/read-only flags, `id()` (added 0.40.0).
- `Networks`: per-interface received/transmitted bytes, packets, errors (rx/tx), MAC, addresses, MTU, link speeds (`transmit_link_speed`/`receive_link_speed` added 0.40.0); interface names are `OsString` (changed 0.40.0).
- `Components`: temperatures (Linux hwmon/thermal, FreeBSD sysctl CPU temps, macOS SMC x86 / HID arm64, Windows WMI `MSAcpi_ThermalZoneTemperature`); docs state **not implemented in NetBSD**.
- `Gpus`: PCI, vendor, model, usage, used/total memory. Docs/source state **Linux, Windows and macOS only**.
- `System::load_average()` returns `Err(Unsupported)` on Windows (CHANGELOG 0.40.1).

Where `sysinfo` **cannot** replace the Go agent as-is (these are parity-critical):

1. **Stateful single refresh interval.** `System`, `Disks`, `Networks`, etc. compute deltas against their own previous refresh. Beszel serves cached data under multiple `cacheTimeMs` keys concurrently (default 60,000 plus realtime intervals requested by the hub), stores raw cumulative counters per interval, computes rates itself, handles resets/wraps, and seeds baselines from a 60s instance. A single `sysinfo` object cannot produce independent deltas for several intervals; cloning/duplicating structures would multiply reads and drift. Keep raw counter readers and `deltatracker`/baseline logic.
2. **CPU breakdown missing.** `sysinfo` exposes per-CPU and global usage percentages only; it does not expose `user/system/iowait/steal/idle/irq/softirq/nice` counters or guest adjustment. `agent/cpu.go` sends an 8-value `CpuBreakdown`, excludes `Guest`/`GuestNice` from Linux total, clamps 0–100, and rounds per-core percentages to `u8`. It also has special LXC/cgroup accounting that bypasses `/proc/stat` entirely. Keep Linux `/proc/stat` parsing and platform equivalents.
3. **Memory detail missing.** `agent/memory.go` sends `MemBytes = [total, used, buffCache, zfsArc]` and uses `gopsutil` fields `Cached` (includes `SReclaimable`), `Buffers`, `Shared`, `Free`, `Available`, plus `memCalc=htop` behavior. `sysinfo::System` exposes only total/used/free/available/swap; internal Linux source reads `Buffers`, `Cached`, `Shmem`, `SReclaimable` but does not expose them. Its `used_memory()` is `total - available` (Linux `system.rs`), which is not the same as gopsutil's `Used` or the htop calculation. Read `/proc/meminfo` directly (or `procfs::Meminfo`) and preserve the saturating arithmetic.
4. **Disk usage lacks inodes.** `Disk` has total/available bytes but no inode totals/used. `agent/disk.go` sends `InodesTotal/InodesUsed` from `statfs`/`statvfs` (Unix) and computes `InodesPct`. Use `statfs`/`getfsstat` via `libc`/`nix`/`rustix` directly. Also preserve APFS `diskutil info -plist` mapping and ZFS dataset overrides.
5. **Disk I/O detail missing.** `Disk::usage()` provides read/written byte counters only. The agent's `DiskIoStats` also needs read/write time (ms), I/O time (ms), weighted I/O time, read/write operation counts, and computes `%util`, `r_await`, `w_await`, queue depth (`agent/disk.go` `updateDiskIo`). Linux must parse `/proc/diskstats` (`procfs::DiskStat` has fields `reads`, `sectors_read`, `time_reading`, `writes`, `sectors_written`, `time_writing`, `in_progress`, `time_in_progress`, `weighted_time_in_progress` and optional discard/flush fields; docs: <https://docs.rs/procfs/0.18.0/procfs/struct.DiskStat.html>). macOS uses IOKit block-storage statistics, Windows `IOCTL_DISK_PERFORMANCE`, FreeBSD `kern.devstat.all`/GEOM, OpenBSD `hw.diskstats`. No single cross-platform crate covers these.
6. **Network errors/drops incomplete.** The agent sends per-NIC RX/TX error and drop *deltas* (`{Errout, Errin, Dropout, Dropin}`), and filters by prefix/exact/wildcard rules (`NICS`). `sysinfo` exposes error counts (rx/tx) but not the four separate gopsutil fields (notably no dropped counters). Linux needs `/proc/net/dev` parsing to preserve gopsutil semantics; macOS gopsutil actually parses `netstat -ib`; FreeBSD parses `net.route` sysctl; Windows uses `GetIfTable2`. Also keep the Linux Nvidia `nvethernet` ethtool counter override.
7. **Host identity/details.** `sysinfo` gives name/kernel/OS/hostname/cpu arch, but `agent/system.go` builds `OsName` with custom rules (Docker `/info` first on Linux, `/etc/os-release` `PRETTY_NAME`, `macOS <version>`, `Microsoft <...>`, OpenBSD `uname -v`, FreeBSD `/etc/os-release`), CPU model/socket counting (Linux `PhysicalID`, Windows per-package, MIPS `/proc/cpuinfo` fallback `cpu model`/`system type`), and `fingerprint.go` uses machine UUID/registry/IOKit host IDs. `sysinfo` has no host-ID API and its version strings differ from gopsutil's. Port those rules directly.
8. **Temperatures/components differ in sensor keys and capabilities** (see §3).
9. **OpenBSD.** No `sysinfo` support; the port still needs `kern.cp_time`, `vm.uvmexp`, `hw.diskstats`, `net.route`/stub, `hw.ncpu`, etc., via `libc`.
10. **Windows load average.** `gopsutil/load/load_windows.go` synthesizes a rolling average from `Processor Queue Length` every 5 seconds; `sysinfo` returns `Unsupported`. If parity matters, port the synthetic collector or keep it zero as original does before samples.

**Recommendation:** treat `sysinfo 0.40.5` as an optional convenience layer, not the core. For byte-compatible numbers, implement a `sysmetrics` module using:
- Linux: direct `/proc`/`sysfs` parsing (optionally `procfs 0.18.0` for `CpuTime`, `Meminfo`, `DiskStat`, `diskstats()`, loadavg); `nix`/`rustix`/`libc` for `statvfs`/`statfs`, `getloadavg`, syscalls and ioctls.
- macOS: `mach2 0.8.1` for `host_statistics*`/`host_processor_info`, `libc`/`sysctl` for `vm.swapusage`/`getloadavg`/boot time/uptime, `getfsstat`/`statfs`; `objc2-core-foundation` + `objc2-io-kit` where IOKit data is required. `sysinfo` can provide host/disk basics only after parity tests.
- Windows: `windows 0.101.0`/`windows-sys 0.101.0` for `GetSystemTimes`, `GlobalMemoryStatusEx`, `GetPerformanceInfo`, `GetIfTable2`, `GetDiskFreeSpaceExW`, `DeviceIoControl` disk performance, registry OS info, `GetTickCount64`.
- FreeBSD: direct `libc`/`sysctl` (or `sysctl 0.7.1`, supported on FreeBSD) for `kern.cp_time`/`kern.cp_times`, `vm.stats`, `kern.devstat.all`, `net.route`/`ifmib`, `getloadavg`; `sysinfo` supports FreeBSD but hides the breakdown.
- OpenBSD: direct `libc` only. Note the `sysctl` crate README lists **FreeBSD, Linux, macOS, iOS, tvOS, visionOS**, not OpenBSD. OpenBSD has no `sysctlbyname` for all MIBs; use `libc::sysctl` with numeric MIBs like gopsutil does (`agent` currently gets this through `x/sys/unix`).

### 2.2 `procfs 0.18.0`

- crates.io: <https://crates.io/api/v1/crates/procfs> (`0.18.0`, updated 2025-08-30, MIT OR Apache-2.0, MSRV 1.70). Docs: <https://docs.rs/procfs/0.18.0/procfs/>.
- Linux-only, read-only procfs interface; supports kernels 2.6+; types include `CpuTime` (`user`, `nice`, `system`, `idle`, optional `iowait`, `irq`, `softirq`, `steal`, `guest`, `guest_nice`; ticks with convenience duration methods, docs note generally 100 ticks/sec), `Meminfo` (`mem_total`, `mem_free`, `mem_available`, `buffers`, `cached`, `s_reclaimable`, `shmem`, `swap_total`, `swap_free`, etc.), and `DiskStat`. `procfs::diskstats()` reads `/proc/diskstats`, but it does not zero columns for old kernels and has no `/proc/net/dev`-specific helper (Linux network stats still need direct parsing or `sysinfo`/netlink).
- Good fit for Linux `/proc/stat`, `/proc/meminfo`, `/proc/diskstats` parsing, **provided** the port keeps the agent's extra rules: `Guest`/`GuestNice` subtraction, multiple per-`cacheTimeMs` baselines, 32-bit wrap handling in `ioTimeDelta`, LXC detection (`/proc/self/mountinfo` `fuse.lxcfs` on `/proc/stat`, `container=lxc`, `/run/systemd/container`), cgroup parsing, `HOST_PROC`/`HOST_SYS` env overrides used by gopsutil, and saturating arithmetic. If procfs's parsing nuances differ (e.g., old kernel fields), direct parsing is small and lower risk. Recommendation: acceptable, not mandatory; direct `std::fs` parsing is also fine and gives full control.

### 2.3 Unmaintained alternatives

- `psutil 5.4.1` (crates.io updated 2026-12-26) — its own README says **"This project is no longer maintained"** and platform support is only Linux and macOS (<https://github.com/borntyping/rust-psutil>). Exclude.
- `heim` — last release 2020 (`0.0.11`, rc `0.1.0-rc.1`); unmaintained. Exclude.

### 2.4 Semantic traps (base metrics)

- **Time units.** Linux `/proc/stat` is in USER_HZ ticks (usually 100); gopsutil converts to seconds. `/proc/meminfo` values are KiB even though labeled kB; multiply by 1024. `/proc/diskstats` sectors are 512 bytes (except some drivers/kernels; gopsutil assumes 512). `/proc/uptime` is seconds with decimals; original parses first field to `u64`.
- **Per-interval baselines.** Agent keeps maps keyed by `cacheTimeMs` for CPU times, per-core times, disk I/O, network counters, swap, GPU, and even Docker container stats. Never replace with a single global previous sample.
- **Counter resets/wraps.** CPU: if total delta ≤ 0 return zero but still store new baseline. Disk times: Linux 32-bit unsigned counters wrap (explicit `ioTimeDelta` comment in `agent/disk.go`); other platforms are 64-bit, so a lower value is a reset. Network: per-NIC trackers treat lower value as reset to current value; anomalies > 5 GB/s reset baselines. Swap: lower value returns delta 0 with `ok=false` (fields omitted when kernel doesn't expose). Preserve "missing vs zero" with `Option`/`omitempty` equivalents; hub uses absence to distinguish "not reported".
- **Clamp/rounding.** CPU percentages clamped 0–100 and two decimals; per-core `u8` uses `math.Round`; disk/network rates use integer math (`* 1000 / msElapsed`) and `BytesToMegabytes`/`BytesToGigabytes` conversion helpers; GPU percent/deltas averaged over samples. Match exact rounding if replay tests compare payloads.
- **Memory semantics.** `gopsutil` on Linux adds `SReclaimable` to `Cached`; agent subtracts `Shared` from cache/buff; `htop` mode computes used as total - free - buffCache; Linux cgroup memory subtracts `file`/`total_cache` capped by `shmem` so tmpfs stays used; ZFS ARC subtracted only when ZFS detected and not in LXC (`canSubtractZfsArc`). `sysinfo`'s `used_memory` is `total - available`, which will not match.
- **Platform gaps.** CPU breakdown exists Linux/macOS/Windows/FreeBSD/OpenBSD via gopsutil (Windows only user/system/idle; FreeBSD/OpenBSD different stat names; macOS `host_statistics`). `SwapMemory` on Linux is in VirtualMemory; other OS need separate call (agent's `hostSwap`). FreeBSD/OpenBSD disk I/O availability differs (OpenBSD parses `hw.diskstats`; FreeBSD devstat; gopsutil partial fields). Load average on Windows is synthetic. `host.Uptime` uses `sysinfo(2)` on Linux but agent overrides with `/proc/uptime` for LXC. OpenBSD has no `sysinfo` crate support.
- **cgroup/LXC.** Do not let a crate decide `/proc/stat` is authoritative inside LXC; keep the LXC/cgroup path and `BESZEL_AGENT_USE_CGROUP` behavior.

---

## 3. Temperatures and fans

### 3.1 What the Go agent does

- `agent/sensors.go`: config `SENSORS`, `PRIMARY_SENSOR`, `SYS_SENSORS`, `SENSORS_TIMEOUT`, `SKIP_GPU`; uses `gopsutil/sensors.TemperaturesWithContext` wrapped with panic recovery and a goroutine timeout (`defaultSensorsTimeout = 2s`; first run 10s on Windows for LHM startup). It filters sensor keys with exact/wildcard whitelist or `-` blacklist, dedupes duplicate keys by appending `_<index>` **after claiming the base name before filtering**, scales fractional values (<1) to 100/1000 based on 15–95 range, drops temps `<=0` or `>=200`, and picks dashboard max or `PRIMARY_SENSOR`.
- Linux `SKIP_GPU`: because gopsutil reads every `temp*_input` before filtering (could wake idle GPUs), the agent builds a shadow `/sys` tree of symlinks excluding GPU hwmon chips (name matching `isGpuChipName`) and GPU thermal zones, and points gopsutil at it.
- Sensors keys:
  - Linux (gopsutil `sensors_linux.go`): walks `/sys/class/hwmon/hwmon*/temp*_input` (fallback `hwmon*/device/temp*_input`), then `/sys/class/thermal/thermal_zone*/`; key = hwmon `name` plus lowercased `temp*_label` with spaces→underscores, or thermal zone `type`; temperature millidegrees→Celsius (gopsutil bug/panic issue #1832 referenced in agent).
  - FreeBSD (`agent/sensors_freebsd_common.go`): custom sysctl read of `hw.ncpu` × `dev.cpu.N.temperature` → key `cpu.N`, plus only 16 fixed `hw.acpi.thermal.tzN.temperature` → key `acpi.thermal.tzN`; deci-Kelvin (`2731` zero offset, 0.1 K) to Celsius; rejects <=0 or >=200.
  - macOS: gopsutil x86 SMC keys (`TA0P`, `TC0D`, ...; converts `sp78` fixed point) or arm64 IOHIDEventSystemClient HID temperature services keyed by `Product` (`sensors_darwin_arm64.go`); agent drops invalid UTF-8 keys on darwin.
  - Windows: if `LHM=true`, embedded LibreHardwareMonitor .NET 4.8 helper process (embedded `lhm/bin/Release/net48` files) emits temperatures and fan lines; otherwise falls back to gopsutil WMI (`root/wmi` `MSAcpi_ThermalZoneTemperature`, deci-Kelvin) and may return `errNoSensors` (agent doc says try admin + LHM).
  - OpenBSD: gopsutil returns empty list (`sensors_openbsd.go` is a stub).
- Fans (`agent/fans.go`, `fans_linux.go`): Linux walks `/sys/class/hwmon` for `fan*_input`; if none, checks `hwmon/device` parent (applesmc legacy); key uses chip name + fan label/index; retains 0 RPM, ignores negative/malformed; gated by `FAN_SENSORS` and timeout; no fans on macOS/FreeBSD/OpenBSD; Windows reads fans from same LHM helper (`platformFans`).

### 3.2 `sysinfo::Components` vs dedicated crates

- `sysinfo 0.40.5` components: Linux hwmon/thermal temperatures (f32 Celsius); FreeBSD sysctl `dev.cpu.N.temperature` (no ACPI zones per source `src/unix/bsd/freebsd/component.rs`); macOS x86 IOKit SMC (limited fixed keys) / arm64 IOHIDEventSystemClient; Windows WMI `MSAcpi_ThermalZoneTemperature` via `root\WMI` (`src/windows/component.rs`). **No fans API, no sensor filtering, no shadow sysfs, labels/IDs differ** (Linux labels like `name tempN`/`hwmon0_1`, FreeBSD `cpu_1`, macOS `TX...`, Windows `Computer`). Switching to it would change sensor keys and break `SENSORS`/`PRIMARY_SENSOR` configs, alerts, and chart continuity. It also has no timeout/read-isolation control beyond what the port adds.
- `lm-sensors 0.7.0` (2026-12-06, MIT, Linux-only): docs say it **links to libsensors** (through `sensors-sys`) and requires libsensors installed; empty crate on non-Linux. Avoid: brings a native shared-library dependency, violates self-contained binary preference, and still needs the agent's key/filter/timeout behavior. <https://docs.rs/lm-sensors/latest/lm_sensors/>
- `libmedium 0.13.4` (2025-08-15, MIT, Linux hwmon sysfs): pure-Rust hwmon abstraction (fans, temps, PWM, etc.) parsing `/sys/class/hwmon/`; optional candidate to reduce sysfs boilerplate, but the agent needs exact gopsutil naming, chip filtering, applesmc device-parent fallback, and shadow-tree behavior; direct `std::fs` reading is small and more faithful. If used, verify it exposes labels/device dirs and does not read all inputs before filtering.
- `smc 0.2.4` (2023-01-20, WTFPL): stale, Apple SMC only; avoid as a primary dependency. Use `objc2-io-kit 0.3.2` (Zlib/Apache/MIT; IOKit user-space bindings) and `objc2-core-foundation` for SMC/IOHIDEventSystemClient, or port the small FFI code from gopsutil/sysinfo.
- Fan crates: no maintained cross-platform fan crate. `libmedium` (above) covers Linux hwmon; otherwise direct sysfs. Windows must keep the existing LHM helper (and `.NET 4.8` process protocol: temperature/fan line parsing, single in-flight read, first-run timeout); `wmi 0.18.4` (MIT/Apache, WMI crate <https://github.com/ohadravid/wmi-rs>) or `windows` can replace the WMI fallback.
- FreeBSD/OpenBSD sysctl: `sysctl 0.7.1` (MIT, supports FreeBSD/Linux/macOS/iOS/tvOS/visionOS, not OpenBSD) or direct `libc::sysctl`/`sysctlbyname`. FreeBSD custom keys `cpu.N` / `acpi.thermal.tzN` must be preserved (they differ from gopsutil's default keys and from agent tests).

**Recommendation:** no drop-in temperature/fan crate. Port `agent/sensors.go` and `fans.go` directly:
- Linux: direct sysfs parser mirroring gopsutil key derivation and `SKIP_GPU` shadow; this also preserves "don't read GPU inputs before filtering".
- macOS: `objc2-io-kit` + `objc2-core-foundation` for x86 SMC / arm64 HID (or keep gopsutil-equivalent code translated); no external process for temps.
- FreeBSD: `libc`/`sysctl` reading exact `dev.cpu.N.temperature` and `hw.acpi.thermal.tzN.temperature`, deci-Kelvin conversion with zero check.
- Windows: keep LHM helper and port WMI fallback using `wmi`/`windows`; keep 10s first-run timeout.
- OpenBSD: empty/unsupported, matching original.

**Traps:** units (millidegrees Celsius on Linux vs deci-Kelvin on FreeBSD/Windows WMI vs SMC `sp78`), zero/negative sentinel handling, key collision/dedupe ordering, filter semantics (whitelist/blacklist/wildcards, `-` prefix, empty string disables), first-run vs steady timeouts, in-flight guard (`errSensorReadInFlight`) when sysfs read hangs, sensor scaling heuristic, don't wake sleeping GPUs (shadow sysfs), invalid UTF-8 on macOS, and `FanSpeed` alert uses highest RPM while UI uses map. Missing sensors must produce no map/empty map, not 0°C.

---

## 4. GPU metrics

### 4.1 Go implementation and platforms

`agent/gpu.go` supports `GPU_COLLECTOR` priority among: `nvtop`, `nvml`, `nvidia-smi`, `intel_gpu_top`, `intel_sysfs`, `amd_sysfs`, `rocm-smi`, `macmon`, `powermetrics`. Each collector runs continuously with retry/backoff (5s initial, doubling to 5m, max 5 failures), stores `GpuDataMap` and last averages, and normalizes samples over an interval (`calculateGPUAverage`). Fields include name, usage %, memory used/total, temperature, power, power package, engine utilization map, frequency/clocks. GPU temperatures are injected into `Stats.Temperatures` and dashboard logic; GPU data is keyed/stable across samples.

- **NVML collector** (`gpu_nvml.go`, `gpu_nvml_linux.go`, `gpu_nvml_windows.go`): build-tagged `amd64 && (windows || (linux && glibc))`. Uses `purego.Dlopen("libnvidia-ml.so.1")` with `RTLD_NOW|RTLD_GLOBAL` or `LoadLibrary("nvml.dll")`, `Dlsym`/`GetProcAddress` symbol checks, calls raw NVML C ABI: `nvmlInit/Shutdown`, `DeviceGetCount`, `DeviceGetHandleByIndex`, `DeviceGetName`, `DeviceGetMemoryInfo` (prefers `_v2`, falls back to v1 if symbol missing), `DeviceGetUtilizationRates`, `DeviceGetTemperature(0=GPU)`, `DeviceGetPowerUsage`, `DeviceGetPciInfo`, optional `DeviceGetSamples` (power samples fallback), `ErrorString`. Before querying memory/utilization it checks `/sys/bus/pci/devices/<BDF>/power/runtime_status` and `drm/card*/device/power_state` to avoid waking suspended/D3cold GPUs; if suspended, zeros temp/memory. Names strip `"NVIDIA "` prefix and `" Laptop GPU"` suffix. `isGPUActive` is always true on Windows.
- **Sysfs**: AMD (`gpu_amd_linux.go`) scans `/sys/class/drm/card*/device/vendor` (0x1002), reads `gpu_busy_percent`, `mem_info_vram_total/used`, `mem_info_gtt_total/used`, `mem_info_vis_vram_*`, hwmon temp/power/fan, `pp_dpm_*` clocks, handles unified-memory APUs, and resolves names from `/usr/share/libdrm/amdgpu.ids` by device/revision ID. Intel (`gpu_intel_sysfs_linux.go`, `gpu_intel.go`) reads i915/Xe sysfs (`gt_*`, `gpu_busy_percent`, energy counters converted by deltas, frequencies, power fields) and/or parses `intel_gpu_top -J` stream.
- **External tools**: `nvidia-smi` CSV, `rocm-smi --json`, `tegrastats` (Jetson), `nvtop` pipe mode (handles Xe names), macOS `macmon pipe -i ...` (Apple Silicon) and `powermetrics --samplers gpu_power -i ...` (requires sudo; parses stdout).
- Windows non-NVML AMD/Intel relies on tools/`nvtop`/`nvidia-smi`; no direct Windows GPU sysfs.

### 4.2 `nvml-wrapper 0.13.0`

Primary sources:
- crates.io: <https://crates.io/api/v1/crates/nvml-wrapper> (`0.13.0`, updated 2026-08-31, MIT OR Apache-2.0, MSRV 1.60); repo <https://github.com/Cldfire/nvml-wrapper>
- README: <https://github.com/Cldfire/nvml-wrapper/blob/v0.13.0/README.md>
- Source inspected: `src/device.rs`, `src/lib.rs`, `src/enum_wrappers/device.rs`.

Capabilities relevant to Beszel:
- Loads NVML dynamically with `libloading` (dependency `libloading 0.8.1`) at `Nvml::init()`; default paths `libnvidia-ml.so.1` (Linux) / `nvml.dll` (Windows); custom `lib_path` supported. Safe error if absent; wrapper tracks symbols. Built against NVML 12; default features empty, optional `legacy-functions`, `serde`. Supports Linux and Windows; on other platforms `Nvml::init` isn't applicable.
- Methods verified in source: `Nvml::device_count`, `device_by_index`, `Device::name`, `pci_info`, `utilization_rates`, `temperature(TemperatureSensor)` (enum instead of raw 0), `power_usage`, `memory_info`, `samples(Sampling, Option<timestamp>)` with `Sampling::Power` etc. `Sample` / `SampleValueType` handle typed sample values and timestamps.
- **Important difference:** `Device::memory_info()` unconditionally calls `nvmlDeviceGetMemoryInfo_v2` (source `src/device.rs:2691-2709`) and returns a `MemoryInfo` with `reserved`/`version`; unlike the Go collector it has **no v1 fallback** if `_v2` symbol is missing. If older drivers must remain supported, either (a) verify minimum driver supports v2 (v2 appeared in NVML 11.x), (b) use `nvml-wrapper-sys` raw bindings/`libloading` fallback for v1, or (c) keep a tiny raw FFI path for this case. `legacy-functions` feature does not add a v1 memory fallback.
- The wrapper does not know about the agent's suspended-GPU gating (`is_GPUActive` via sysfs) or sample-baseline normalization; those stay in the port. Nor does it handle nvidia-smi/other collectors.
- `nvml-wrapper-sys 0.10.0` (MIT/Apache) provides generated bindings if needed.
- `nvml-wrapper` runs on any supported Rust target, whereas the Go code restricts NVML to `amd64 && (linux && glibc || windows)`. Enabling it on arm64 Linux/Windows or musl is additive; decide whether parity requires keeping the old build-tag gating.

### 4.3 Other GPU crates/tools

- `macmon 0.13.0` (2026-12-25, MIT, <https://github.com/vladkens/macmon>): crate and CLI for Apple Silicon CPU/GPU power, frequency, temperature, memory without sudo. Default feature `app` pulls CLI deps (`chrono`, `clap`, `ratatui`, ...); use `default-features = false` for the `Sampler` library API (`Sampler::new()`, `get_metrics(interval)`, `get_metrics_now()`). `sysinfo::Gpus` macOS uses IOKit `IOAccelerator` `PerformanceStatistics` for usage/memory (no power/clock/engine detail); it cannot replace agent's rich GPU data. Keep `powermetrics` subprocess for Intel/Apple parity or use `macmon` library to avoid PATH/binary dependency; note `macmon` is arm64-only while `powermetrics` works both architectures. Agent currently invokes external `macmon pipe`, parses JSON, and retries.
- AMD/Intel: no maintained crate exposes the exact sysfs surface; direct `std::fs` paths and parsing. Numbers are strings in some files (agent has `readSysfsFloat`/bounded reads and backoff for failing sysfs reads).
- `sysinfo 0.40.5::Gpus`: Linux/Windows/macOS only; basic PCI/vendor/model/usage/memory. It cannot surface WMI/IOKIT engine utilization, power, clocks, per-engine stats, or suspended-state gating; FreeBSD absent. Not a replacement.

**Recommendation:** `nvml-wrapper 0.13.0` for NVML (replace purego); `nvml-wrapper-sys`/libloading fallback only if v1 driver support is required; direct sysfs for AMD/Intel; keep external tool collectors and their parsers (`nvidia-smi`, `rocm-smi`, `tegrastats`, `intel_gpu_top`, `nvtop`, `macmon`, `powermetrics`); optionally use `macmon` as a library for Apple Silicon if parity tests pass.

**Traps:** units (NVML memory bytes; nvidia-smi MiB with `1.024` factor to MB in agent; hwmon power microwatts vs milliwatts; macmon watts vs powermetrics mW; tegrastats mW; `Average Graphics Package Power` W), delta/averaging math (GPU counters are incremental/normalized per `cacheTimeMs`; keep last snapshots per interval; fallback to last averages when no new samples), `GpuPct` resets per stats call, suspended GPU skip (sysfs reads only on Linux), device name normalization (NVML prefix/suffix stripping; engine key mapping), optional symbols/errors, Apple GPU temperature vs sensors merging, and preserving missing vs zero (`Temperature`/`MemoryUsed` zeroed when suspended). `macmon` default features bloat the binary; use library only with `default-features = false`.

---

## 5. SMART, eMMC and mdraid

### 5.1 How the agent calls smartctl

`agent/smart.go`:
- Finds `smartctl`: Windows amd64 uses an **embedded** `smartctl.exe` extracted to `os.TempDir()/beszel/smartmontools/smartctl.exe` (build tag `windows`, generated by `go:generate fetchsmartctl`); Linux/macOS/other search PATH, macOS Homebrew fallback, `C:\Program Files\smartmontools\bin\smartctl.exe` on Windows; can be overridden by tests. A missing binary logs and disables SMART collection (does not fail agent).
- Caches `smartctl --scan -j` for 30 minutes; rejects an empty scan if previously non-empty to avoid hub pruning all disks; merges `SMART_DEVICES` (explicit dtype overrides) and Linux sysfs eMMC/mdraid pseudo-devices.
- Queries each device with `smartctl [-d TYPE] -a --json=c [-l devstat] [-n standby] PATH`; retry attempts: explicit dtype used as-is; for `scsi`, tries auto-detect then `sat`; for `ata`, auto-detect; NVMe controller paths (`/dev/nvmeX`) fallback to `nN` namespace path; `-l devstat` for ATA/sat; first query may use wake/stance logic: attempts without `-n standby`, then if standby detected (`exitCode & 2` and output contains "DEVICE IS IN ... MODE"), queries with `-n standby`, tracks woken devices once to avoid repeated wake attempts; exit status bitmask is not fatal if JSON output exists; timeouts per command (scan 10s, query partition etc.).
- Parses JSON into protocol-specific structures (`ata`, `scsi`, `nvme`): `smart_parse.go` maps smartctl JSON fields (`ata_smart_attributes`, `ata_device_statistics`, `scsi_error_counter_log`, `nvme_smart_health_information_log`, `temperature`, etc.) into `internal/entities/smart.SmartData`; rejects output with no health data so fallback attempts run; serial number is map key (fallback sysfs/serial or device path); Darwin NVMe capacity fallback via `system_profiler SPNVMeDataType -json` (`_items[].device_serial` → `size_in_bytes`, cached with `sync.Once`, 10s timeout).
- eMMC (`agent/emmc_linux.go`): scans `/sys/class/block/*` for `device/pre_eol_info`, `life_time`; reads model/name/serial/revision/capacity from sysfs; key serial or `/dev/name`.
- mdraid (`agent/mdraid_linux.go`): scans `/sys/block/md*` (via `/sys/block/<name>/md/array_state`, `level`, `sync_action`, `sync_completed`, `sync_speed`, `mismatch_cnt`, `component_size`, per-member `/sys/block/md*/md/dev-*/...`, `error_stats`, `slot`, `state`); derives health/status/capacity and exposes as SMART-like devices.

### 5.2 Crates

- `smartctl-rs 0.2.0` (2026-01-10, MIT, 716 downloads): README describes it as "a simple library that makes a call to smartctl and then outputs the result in a struct"; API docs show only `SmartCtlRunner`/`Real` and device/error/scan modules; no evidence of protocol-specific SMART attribute mapping, standby/attempt logic, or non-zero exit handling. Low adoption. <https://docs.rs/smartctl-rs/latest/smartctl_rs/> <https://github.com/einstein8612/smartctl-rs>
- `smartmon 0.1.0` (2026-09-23, **GPL-2.0-or-later**, 660 downloads, FrameworkComputer/smartmon-rs): Rust bindings to `libsmartmon` (smartmontools compiled as a library); docs say it currently exposes `scan_disks()` and disk identify info (model/serial/firmware) for ATA/NVMe/SCSI, not SMART health attributes; GPL-2.0-or-later conflicts with Beszel's MIT project licensing unless deliberately accepted; builds C library via `cc`.
- No crate covers the full smartctl JSON schema/attempt logic or eMMC/mdraid sysfs; `std::process::Command` + `serde_json` is the faithful choice.

**Recommendation:** keep `smartctl` CLI invocation and port `smart_parse.go`/attempt/standby/cache logic using `std::process::Command`, `serde_json` (and `serde` derive). For Windows, embed/extract the same `smartctl-nc.exe` artifact with build-time checksum verification (existing `fetchsmartctl` tooling); verify extraction permissions/path. Keep Linux sysfs eMMC and mdraid readers directly (`std::fs`).

**Traps:** non-zero smartctl exit codes still carry valid JSON; standby detection needs both exit code bit 1 and message; `--json=c` vs `-j`; scale units (temperature Celsius, capacity bytes, NVMe data units vs bytes); serial dedupe keys and duplicate disks; skipping sleeping disks must not accidentally wake them; `SMART_DEVICES` explicit type override semantics; missing on non-Linux eMMC/mdraid; don't store zeroed data when protocol section absent; pruning only when collection complete.

---

## 6. ZFS

`agent/zfs`:
- Detection: Linux `checkZfsDevice` stats `/dev/zfs` (containers without it return `ErrNoZfs` early instead of waiting for CLI timeout); other platforms skip device check and rely on utilities.
- `PoolStats()`: `zpool list -Hp -o name,size,alloc,free,health` (`-H` scripted, `-p` exact numbers) with `LC_ALL=C LANG=C`, 10s timeout; treats "no pools available" as empty nil, not error; then `applyRootDatasetCapacity` reads each pool's root dataset via `zfs list -Hp -o name,used,avail,mountpoint` (or similar) and overrides capacity where possible.
- `Datasets()`: `zfs list -Hp -o name,used,avail,mountpoint -t filesystem` style output; used by disk surfaces/ZFS dataset usage.
- `PoolStatuses()`: parses human-readable `zpool status` (pool state, status text, scan/scrub/resilver with progress/errors, config vdev rows, states, error counts); regex helpers for scanning/progress; stable across OpenZFS releases.
- Frequent `PoolKernelStats()` (Linux only): reads `/proc/spl/kstat/zfs` (or QNAP `/proc/lpl/kstat/zfs`) per pool `state`, `io`, `iostats`/`objset-*` files for health and cumulative read/write bytes without spawning `zpool iostat`; falls back to old counters when `iostats` lacks pool I/O counters (`errNoPoolIOStats`); used for rates while detailed status is cached.
- `ARCSize()`: Linux reads `arcstats` `size` field; FreeBSD uses `unix.SysctlUint64("kstat.zfs.misc.arcstats.size")` (`zfs_freebsd.go`). Used for memory subtraction/`MemZfsArc`. `PoolKernelStats` on FreeBSD returns unsupported (`zfs_freebsd.go`), details still via cached utilities.
- `storage_pool.go` drives pool refresh cadence, dedupes/matches Btrfs entries (Btrfs `MountID`), marks duplicate charts, and feeds `system.Stats`.

Crates: `zfs 0.1.0` (2016, MIT) unrelated/abandoned; `zfskit 0.3.1` (2026-12-07, MIT/Apache, ~1.1k downloads) is an async OpenZFS toolkit (datasets/snapshots/send/recv/holds/ZFS ioctls) not aligned with `zpool` text/kstat parsing and would not reduce port complexity; `zfsctl` 0.2.0 is a tiny TUI/daemon. No mature crate matches the exact CLI parsers and `/proc`/sysctl kstats.

**Recommendation:** no ZFS crate; port command invocations/parsers and kstat/sysctl readers directly. Use `libc`/`sysctl` for FreeBSD ARC sysctl (`kstat.zfs.misc.arcstats.size`); parse text with locale `C` env and fixed-timeout subprocesses (same 10s). Reuse agent's tests/fixtures (`agent/zfs/*_test.go`).

**Traps:** `-Hp` numeric output and exact column sets; `LC_ALL=C`; empty pools vs error; `/dev/zfs` absence in containers; QNAP kstat root fallback; OpenZFS `iostats` version differences (counters may be TRIM-only, fallback); 32/64-bit parse/check; FreeBSD ARC sysctl availability; ZFS dataset usage overrides statfs for dataset mountpoints; datasource labels (`Raw` physical vs usable space); stale cached CLI data vs kernel stats.

---

## 7. Btrfs, eMMC, mdraid storage

`agent/btrfs/btrfs_linux.go`:
- Filesystems from `/sys/fs/btrfs/<uuid>/` (skip `features` dir): label, allocation `data/metadata/system/disk_used` sums, `devices/<name>` symlinks (count/attached and real device path; missing devices = degraded), `devinfo/<devid>/` (missing, error_stats, replace_target), per-device `size`/`stat` for I/O counters (512-byte sectors fields 2 and 6), capacity via sysfs or ioctls.
- ioctls used: `BTRFS_IOC_FS_INFO` (request `_IOWR(0x94, 31, 4096)` = `0x8400941f` via `FS_IOC_GETFLAGS` encoding) and `BTRFS_IOC_DEV_INFO` (`0xd000941e`, 4096-byte `btrfs_ioctl_dev_info_args`); used to determine member devices/capacity/health when sysfs devinfo is incomplete/absent, to match mountpoints and get filesystem UUID (`MountID`), and to read recorded device size; `statfs` magic check `BTRFS_SUPER_MAGIC`; `statfs` for usage; fallback behavior when ioctl returns `ENODEV`/permission errors; mount tables `/proc/self/mounts`/`mountinfo`.
- `eMMC`/`mdraid` `statfs`/sysfs only; `btrfs` crate is stale 2017 and `libbtrfs 0.0.40`/`rust-fs-btrfs` are userspace library/FS driver projects, not a replacement for the sysfs/ioctl monitor.
- `agent/btrfs/btrfs_linux.go` also reads scrub progress from btrfs-progs' `/var/lib/btrfs/scrub.status.<UUID>` record (header `scrub status:1`, per-device records, `data_bytes_scrubbed`/`tree_bytes_scrubbed`; treats an unfinished record older than `scrubStaleAfter=1m` as interrupted/scanning state).

**Recommendation:** no Btrfs crate. Keep direct sysfs and ioctl code; use `nix 0.32.0` ioctl macros or `libc::ioctl` with explicit `#[repr(C)]` structs matching the kernel ABI (4096-byte args), `libc::statfs`/`statvfs` for magic/usage, and `std::fs` for sysfs. Keep Linux-only `cfg`.

**Traps:** Linux-only; struct sizes/ABI versions (don't use smaller struct than kernel expects), ioctl request numbers/encoding, sysfs `stat` sector→byte factor (agent uses *512), duplicate/missing device accounting, `replace_target==1` excluded from capacity, mount matching by device/mountinfo, Btrfs UUID vs mount ID, `statfs` type filtering, permission failures must degrade gracefully rather than hide filesystem, and Btrfs pool entries must not collide with ZFS in `storage_pool`.

---

## 8. Docker / Podman containers

`agent/docker.go` (and `docker_registry.go`, `docker_image_updates.go`, `docker_names.go`):
- **Transport (original):** custom `net/http` client over Unix socket via `unix://` (`/var/run/docker.sock` or rootless Podman `/run/user/<uid>/podman/podman.sock`; `DOCKER_HOST` override, empty value disables Docker collection) or `tcp://`/`http://`/`https://`; any other `DOCKER_HOST` scheme (including `npipe://`) logs "Invalid DOCKER_HOST" and exits. Windows named pipes are **not** in the original transport switch. Timeout `DOCKER_TIMEOUT` (default 2100 ms); custom User-Agent `Docker-Client/` (Docker Desktop for Mac workaround); compression disabled; request concurrency semaphore 5.
- Endpoints used: HTTP `http://localhost/...` unversioned paths (no `/vX.Y`): `/version` (engine + Podman detection via `Server` header and `Components[].Name`), `/info` (host OS/kernel/CPU/memory totals for Linux node info; skipped on darwin/windows because Docker reports its VM), `/containers/json` (list, labels/names/health/status/ports; Docker API ≥1.52 health in list, Podman missing health issue #27786 fallback `/containers/{id}/json`), `/containers/{id}/json` (inspect, strips `Config.Env`), `/containers/{id}/stats?stream=0&one-shot=1` (Docker <25 has one-shot bug, so agent adapts concurrency/behavior), `/containers/{id}/logs?timestamps=1&stdout=1&stderr=1&tail=200` (detects Docker multiplexed stream framing by Content-Type or sniffing header; strips ANSI escapes; caps frame 1MB/total 5MB).
- Container stats computation is done in agent per `cacheTimeMs`: CPU percent from container/system CPU deltas (Linux) or Windows container/system times; memory usage calculation incl. Windows; block I/O rates from `blkio_stats` deltas; network rates from per-interface `networks` cumulative counters via delta tracker; health/status mapping; Podman/Windows quirks; image update checks against registries (separate HTTP client).
- Podman detection: `Server` header contains "podman" or `/version` Components includes "Podman Engine"; `usingPodman` affects stats/health paths.
- `getDockerHost` tries `/var/run/docker.sock`, then `/run/user/<uid>/podman/podman.sock`, else falls back to the Docker socket path. Windows collection therefore relies on `DOCKER_HOST` (tcp/http/https) in the original; bollard's `pipe` feature can additionally support named pipes, an additive behavior change to decide explicitly.

Crates:
- **`bollard 0.22.0`** (2026-11-30, Apache-2.0, <https://docs.rs/bollard/0.22.0/bollard/>): async Docker/Podman API client; docs say both Docker and Podman are first-class, with automatic rootless Podman socket discovery. Features: default `["http", "pipe"]` (`pipe` = Unix sockets + Windows named pipes via `hyperlocal`/`hyper-named-pipe`; `http` = Hyper/TCP); optional TLS (`ssl` with rustls/aws-lc-rs/ring variants), `ssh`, `websocket`, `buildkit`. Methods verified in source: `Docker::connect_with_defaults` (resolves env/context; `*_defaults` constructors send **unversioned** requests — docs explicitly note these preserve daemon default API version), `connect_with_unix_defaults`, `connect_with_podman_defaults`, `connect_with_named_pipe_defaults`, `Docker::version()`, `info()`, `list_containers()`, `inspect_container()`, `logs()` stream, `stats()` stream with options. Requires Tokio runtime (hyper/hyper-util). `bollard` does not automatically pin API version with `*_defaults`; this matches Go's unversioned `http://localhost/...` paths.
- Alternative: direct HTTP using `reqwest` (unix socket support on Unix) + Windows `tokio::net::windows::named_pipe` or `hyperlocal 0.9.1` (MIT, last updated 2024-07-22, Unix only) + own Docker multiplexed frame decoder. More code but fewer heavy async deps; original already has stream/JSON handling.
- Crate is Apache-2.0 (compatible with MIT project; preserve NOTICE/license attribution).

**Recommendation:** `bollard 0.22.0` with `default-features = false, features = ["http", "pipe"]` (plus TLS feature only if `https://` DOCKER_HOST is required), using `connect_with_defaults` or explicit Unix/Podman discovery to preserve socket selection and unversioned paths. If agent is not on Tokio, either adopt Tokio (also needed by wl-nl80211 default) or port the small HTTP client directly with `ureq`/`reqwest` blocking + `hyperlocal`; don't half-bridge async. Keep all stats/delta/Podman/health/log-parsing logic in the port—bollard only replaces transport/types.

**Traps:** API versioning (do not pin `/vX.Y`; older Docker and Podman differ; original relies on daemon default), `DOCKER_HOST` empty disables, User-Agent `Docker-Client/`, Podman missing `Health` in list and other response differences, `one-shot` stats availability only on newer engines, stats fields differ Windows/Linux, cumulative counters/deltas per cache interval, counter resets/underflow handling, max frame/total log limits, multiplexed framing when Content-Type missing (Podman), ANSI stripping, container ID regex validation, env stripping on inspect, stopped containers filter, label name templates, image registry auth/rate limits separate from metrics.

---

## 9. Proxmox VE

`agent/pve`:
- Minimal HTTPS JSON client (`net/http`, TLS config with `InsecureTLS` option); base URL default `https://localhost:8006`, normalized to end with `/api2/json`; token `USER@REALM!TOKENID=SECRET` validated by regex and sent as `Authorization: PVEAPIToken=...`; 5s per-request timeout (headroom for PVE's ~3s 401 delay), max 32MB response, JSON envelope `{"data": ...}`, API error parses `errors`/`message` from up to 4KB body; `ErrNoLocalNode` if `/cluster/status` has no local node.
- Endpoints: `GET /cluster/status` (`LocalNode`), `GET /cluster/resources` (resources list), `GET /nodes/{node}/{qemu|lxc}/{vmid}/status/current`, `GET /nodes/{node}/{qemu|lxc}/{vmid}/config` (VM disk sizes computed by `pve/disks.go` from config entries; `proxmox.go` caches resources 5s, retries 30s, rate-hold 20s, disk config TTL 10m/budget 2s, 8s details timeout; node override `PROXMOX_NODE`; detects local PVE only when available).
- No dedicated stable Proxmox client crate is warranted; HTTP client needed anyway for hub.

**Recommendation:** `reqwest 0.13.5` (MIT/Apache-2.0) with `rustls-tls` and `danger_accept_invalid_certs` for `InsecureTLS`, or `ureq 3.6.1` (MIT/Apache-2.0, sync) if avoiding Tokio in the agent; implement the small client directly with `serde`/`serde_json`. Use per-request timeout, response size cap (`bytes()`/reader take), token header format, URL normalization, and JSON envelope handling exactly.

**Traps:** PVE API delays 401 ~3s; don't set client timeout too low; `InsecureTLS` only when configured; token format regex; `/api2/json` suffix may or may not be present in configured URL; error body format; caching/timeout policies in `proxmox.go` are observable behavior; parse numeric fields that may be strings in PVE JSON; `status/current` vs `config` separate calls; cleanup of stale guests.

---

## 10. systemd

`agent/systemd.go` (`!linux` stub in `systemd_nonlinux.go`):
- Availability: checks `/run/dbus/system_bus_socket` or `/var/run/dbus/system_bus_socket`, connects to system bus (`dbus.NewSystemConnectionContext`), verifies `Manager.Version` (so D-Bus without systemd, e.g. runit/OpenRC, is rejected), logs;
- Reads: `Manager.ListUnitsByPatternsContext(["loaded"], patterns)` where patterns from `SERVICE_PATTERNS` (default `*.service`; bare names get `.service`, timers accepted); for each unit gets Unit property `ActiveEnterTimestamp`; gets Service properties `MemoryPeak`, `MemoryCurrent`, `CPUUsageNSec`; skips timers specially; filters by keepUnit logic; optional service details: Unit props + Service props list (`MainPID`, `ExecMainPID`, `TasksCurrent`, `TasksMax`, `MemoryCurrent`, `MemoryPeak`, `MemoryLimit`, `CPUUsageNSec`, `NRestarts`, `ExecMainStartTimestampRealtime`, `Result`), timer props (`Timer` Unit/Timer properties, uses `CLOCK_MONOTONIC` to compute schedule/last/next), converts `MaxUint64`/unlimited to null; `journalctl` logs with `--quiet --no-pager --output=short-iso --unit UNIT --lines 200`, 2.1s timeout, 5MB cap, no `--system` (so non-system User= service uid.journal entries work), availability probes `journalctl --system --quiet --no-pager --lines 1` with 2.1s timeout; logs disabled by `SKIP_SYSTEMD_LOGS=true`; service name validation/unescape (`\x2d` C escapes), monitored-unit check.
- Only read operations; no start/stop/restart methods observed in agent.

Crates:
- **`zbus 6.9.0`** (2026-12-26, MIT, MSRV 1.89, <https://docs.rs/zbus/>): pure Rust D-Bus; supports blocking/async/tokio; low-level proxies with `get_property`/`get_all`, or `zbus::proxy` macro. Replace `go-systemd/dbus` directly. `zbus_systemd 0.26201.0` (2026-10-21, MIT/Apache, MSRV 1.89) provides generated typed proxies including `systemd1` (`Manager`, `Unit`, `Service`, `Timer`); optional feature selection (`systemd1`, `zbus-async-tokio`); either use it or define a tiny `#[zbus::proxy]` interface for the exact methods/properties to keep types/semantics clear. Both are pure Rust.
- `systemd 0.11.1` (2026-10-28, LGPL-2.1-or-later WITH GCC-exception-2.0, <https://github.com/codyps/rust-systemd>): FFI to `libsystemd`/`libelogind`; build links/probes native library, needs systemd headers/libs, adds LGPL dependency and dynamic lib dependency — conflicts with ADR-006 self-contained binary and pure-port preference. Reject as primary.
- Journal: keep `journalctl` subprocess with exact args/timeouts/caps to preserve output formatting (`short-iso`), SplitMode/uid nuances, and permission behavior (`canReadSystemJournal`). Using `sd-journal` via `systemd` crate would change formatting/availability and add native deps; no need. `systemd` crate does expose journal APIs but reject for same reason; `journalctl` is already external in Go.

**Recommendation:** `zbus 6.9.0` with hand-written proxies (or `zbus_systemd` with `systemd1` + `zbus-async-tokio`). Keep journalctl subprocess via `std::process::Command`. Port property conversion (D-Bus types → CBOR/JSON values, MaxUint64→null), timer calculations, and timeouts.

**Traps:** D-Bus variant types (uint64/string/bool/int/bool) and `u64::MAX` special-casing; unit name normalization (`.service` suffix vs `.timer`, C-style unescape); property presence/errors ignored for optional props; `CLOCK_MONOTONIC` for timers; `ListUnitsByPatterns` states filter; journalctl 200-line tail and 5MB cap; check Manager.Version not just socket; skip on non-Linux; concurrent D-Bus connection handling; zbus async runtime feature consistency.

---

## 11. Battery

`agent/battery`:
- Types/states: `stateUnknown=0, Empty=1, Full=2, Charging=3, Discharging=4, Idle=5`; `Battery{Name, Percent uint8, State uint8, FullChargeCapacity uint64, HasFullChargeCapacity bool, System bool}`.
- Linux (`battery_linux.go`): scans `/sys/class/power_supply/*`, only `type == "Battery"`, reads `capacity` integer (parse failure skips), clamps 0–100, state from `status`: Empty/Full/Charging/Discharging/"Not charging"→Idle, else Unknown; name `model_name` → `model` → directory name; `System = scope != "Device"`; full capacity from first of `charge_full`/`energy_full` (value >0 sets HasFullChargeCapacity); no batteries → `errNoBatteries`.
- macOS (`battery_darwin.go`): runs `ioreg -n AppleSmartBattery -r -a`, sanitizes non-printable/runes before plist XML parsing (issue #3016), decodes `howett.net/plist` fields `CurrentCapacity`, `MaxCapacity`, `FullyCharged`, `IsCharging`, `ExternalConnected`; skips `MaxCapacity<=0`; computes percent `CurrentCapacity/MaxCapacity*100` clamped; state ordering: `!ExternalConnected`→Discharging; `IsCharging`→Charging; `CurrentCapacity==0`→Empty; `!FullyCharged`→Idle; else Full; name `"Primary"`, System true, full capacity MaxCapacity. Note macOS arm64 `MaxCapacity` may be percentage rather than mAh (starship-battery comment mentions using `AppleRaw*Capacity` for actual mAh; the Go agent uses `MaxCapacity` directly for percent; preserve Go semantics).
- Windows (`battery_windows.go`): SetupAPI enumeration of GUID_DEVINTERFACE_BATTERY, `SetupDiGetDeviceInterfaceDetailW`, opens device, `IOCTL_BATTERY_QUERY_TAG`, `IOCTL_BATTERY_QUERY_INFORMATION` (BatteryInformation level 0, BatteryDeviceName level 4), `IOCTL_BATTERY_QUERY_STATUS`; rejects invalid capacity sentinels (`0xffffffff`, full-charged capacity 0 or `0xffffffff`); percent `Capacity/FullChargedCapacity*100` capped; state from PowerState bits: `0x4`→Charging, `0x8`→Empty, `0x2`→Discharging, `0x1`→Full, else Unknown; name device name or fallback; System true; FullChargeCapacity=fFullChargedCapacity.
- `normalizeBatteries`: sanitizes invalid UTF-8 to valid, trims; empty names become `Battery N`; duplicate names get ` (N)` suffix; `Primary` sorts by HasFullChargeCapacity desc, FullChargeCapacity desc, System desc, Name asc.
- FreeBSD/OpenBSD/other: build tag `!darwin && !linux && !windows` returns no batteries (`errors.ErrUnsupported`); `HasReadableBattery=false`.

Crates:
- `battery 0.7.8` (2020-11-01, MIT/Apache-2.0): original svartalf crate, **stale**; do not choose.
- `starship-battery 0.12.0` (2026-12-19, ISC, MSRV 1.89, 3.0M downloads, <https://github.com/starship/rust-battery>): maintained fork (renamed crate, library name `starship_battery` / docs module `battery` history). README supported platforms: Linux 2.6.39+, macOS 10.10+, iOS, Windows 7+, FreeBSD, DragonFlyBSD, NetBSD (no OpenBSD). API returns typed `uom` units: `state_of_charge() -> Ratio` (0..1), `energy()`, `energy_full()`, `energy_full_design()`, `energy_rate()`, `cycle_count()`, `state() -> State` (`Unknown, Charging, Discharging, Empty, Full, Paused`), vendor/model/serial; platform implementations: Linux sysfs (reads `capacity`, ratio = percent/100), macOS IOKit `IOPMPowerSource` via `objc2-core-foundation` + `objc2-io-kit` (uses `AppleRawMaxCapacity`/`AppleRawCurrentCapacity`/`AppleRawMaxCapacity`-related raw keys and `CurrentCapacity/MaxCapacity`; state mapping includes Paused), Windows SetupAPI + `windows-sys 0.61.2` (similar battery IOCTLs), FreeBSD/NetBSD ACPI/sysmon. Dependencies include `uom`, `num-traits`, `cfg-if`, `lazycell`, `mach2`, `objc2-*`, `windows-sys`, `nix`/`libc` on BSD; adds meaningful dependency weight.
- `plist 1.11.0` (2026-12-20, MIT, MSRV 1.88, <https://docs.rs/plist/>): direct replacement for `howett.net/plist`, supports XML/binary plists, `serde` (default) and `Value`; suitable for `ioreg -r -a` XML and `diskutil info -plist` in `agent/disk_darwin.go`. Note Go uses `plist.Unmarshal` with struct tags; Rust use `serde::Deserialize` (`#[serde(rename = "...")]`) or `plist::Value`.
- Windows APIs: `windows-sys 0.101.0` or `windows 0.101.0` with the same Win32 features starship-battery uses (`Win32_Devices_DeviceAndDriverInstallation`, `Win32_Storage_FileSystem`, `Win32_System_IO`, `Win32_System_Memory`, `Win32_System_Power`, etc.; see `starship-battery/Cargo.toml`); verify feature names when compiling. Direct FFI with `windows`/`windows-sys` is straightforward and avoids a heavy async stack.
- `starship-battery` parity concerns: `State::Paused` vs original `Idle` (agent maps `"Not charging"` to Idle, and macOS `!FullyCharged && ExternalConnected && !IsCharging` to Idle); macOS raw-capacity differences vs `MaxCapacity` can change percent; battery naming/ordering/Primary sort requires custom metadata (`System`/`FullChargeCapacity`) not all exposed directly; Linux `state_of_charge` uses `capacity` like agent, but model fallback differs (`model_name`→`model`→dir vs crate's `model()` sources); Windows battery name/tag handling may differ. If using it, write parity adapter + tests against fixtures before accepting numeric differences.

**Recommendation:** keep direct platform readers for exact parity: Linux sysfs via `std::fs`, macOS `ioreg` plist parsed with `plist 1.11.0` (or direct IOKit only if needed; plist crate is the direct `howett.net/plist` equivalent), Windows SetupAPI/battery IOCTLs via `windows`/`windows-sys`. Keep stub on FreeBSD/OpenBSD to match original (or gate `starship-battery` as an explicit enhancement/decision, not silent behavior change). If the team prefers not maintaining Windows FFI, `starship-battery 0.12.0` is the only maintained generic option — but wrap it in a parity layer and document state/naming/percent differences.

**Traps:** percent rounding/truncation (`uint8(percent)` truncates in Go; clamp 0–100), state mappings/priority order, capacity sentinel values, multi-battery naming/dedupe/Primary selection, invalid UTF-8 sanitization, macOS plist control characters sanitized before parse, `ioreg` may output empty/array XML, Linux capacity absent/malformed skips battery, scope Device vs System, battery map keyed by Name in `systemStats.Batteries`, primary `[percent, state]`, `starship-battery` adds FreeBSD/NetBSD support absent from original.

---

## 12. Wi-Fi

`agent/wifi`:
- Common (`wifi.go`): `SKIP_WIFI=true` disables; single 2s timeout context per `Collect()`; `validSSID` drops non-UTF-8 (CBOR text); `Signals` maps interface id → rounded RSSI clamped to i8 (only entries with signal).
- Linux (`wifi_linux.go`): uses `mdlayher/wifi` (nl80211 generic netlink via `mdlayher/genetlink`/`netlink`) plus a custom `nl80211Client` for targeted `NL80211_CMD_GET_STATION` when dump returns empty (some drivers); gates nl80211 on `/sys/class/ieee80211` having entries (avoids modprobe on non-wireless hosts); enumerates interfaces, only `InterfaceTypeStation` and BSS `Status == Associated`, reads BSS SSID and station signal (RSSI) if permitted (station stats may fail in unprivileged containers; association kept without signal). AP collection on OpenWrt: spawns `iwinfo` (cached LookPath), inspects AP interfaces (`Mode: Master`), parses SSID and average RSSI of associated clients; `iwinfo` invoked for each AP (`info`, `assoclist`); errors produce partial/empty.
- Windows (`wifi_windows.go`): raw FFI to `wlanapi.dll` (`WlanOpenHandle`, `WlanCloseHandle`, `WlanEnumInterfaces`, `WlanQueryInterface`, `WlanFreeMemory`) and `iphlpapi.dll` (`ConvertInterfaceGuidToLuid`, `ConvertInterfaceLuidToAlias`); only connected interfaces (`State == 1`); queries opcode `7` (`wlan_intf_opcode_current_connection`) into a partial `wlanConnection` struct (State/Mode/Profile/SSIDLength/SSID), profile name only when different from SSID; RSSI opcode `0x10000102` native LONG (-150..-1) not quality percent; interface alias as map key; malformed SSID sanitized.
- macOS (`wifi_darwin.go`): runs `/usr/bin/osascript -l JavaScript -e <CoreWLAN script>` with `LC_ALL=C LANG=C`, WaitDelay 100ms; JXA iterates `CWWiFiClient.sharedWiFiClient.interfaces`, filters `powerOn` and `interfaceMode == 1` (station), reads `interfaceName`, `ssid`, `rssiValue` (-150..-1); SSID redaction allowed by macOS privacy -> omitted; JSON parse failure returns nil.

Crates:
- Linux: **`wl-nl80211 0.9.0`** (2026-12-18, MIT, MSRV 1.85, 215k downloads, <https://github.com/rust-netlink/wl-nl80211>): async nl80211 generic-netlink library from the rust-netlink project; features default `tokio_socket`, optional `smol_socket`; wraps interface/wiphy/scan/station/survey/key/connect/etc., re-exports `netlink_packet_nl80211`, `genetlink`, `netlink_packet_core`, `netlink_packet_generic`. API handles: `Nl80211InterfaceHandle`, `Nl80211StationHandle::dump(if_index)` → `Nl80211StationGetRequest` (source constructs `GetStation` with `NLM_F_REQUEST | NLM_F_DUMP`, sets optional MAC attribute; **verify** whether this suffices for the agent's targeted non-dump `GET_STATION` workaround; if not, build the request with `neli` + `netlink-packet-nl80211` directly), scan handle can get cached scan results and BSS; asynchronous runtime required. Upstream main README advertises 1.0.0-rc2 with `async_io`; stable crates.io 0.9.0 only has `tokio_socket`/`smol_socket` (verified from crate metadata). `netlink-packet-nl80211` is published only as pre-release (`max_stable_version` null as of 2026-12-20) but used transitively.
- Lower-level alternative: `neli 0.7.5` (BSD-3-Clause) + `netlink-packet-generic 0.5.0` + `netlink-packet-core 1.0.0` + custom nl80211 attribute constants; mirrors Go's `mdlayher/netlink`+`genetlink`+`wifi` usage and gives exact control over `GET_SCAN`/`GET_STATION` flags. `nl80211` 0.0.2 (2019)/`nl80211rs` (2015) are dead; `nl80211-rs 0.1.1` (2025-10-28, MIT) is small/low adoption; `wifi-rs` is not nl80211. `rtnetlink 0.24.0` is for route/link management, not wifi station info (though `rtnetlink` link dump could enumerate interfaces, not needed).
- OpenWrt `iwinfo`: no mature Rust crate; keep subprocess + regex parser (or port parsing with `regex` crate; note no `iwinfo` CLI on normal distros; PATH lookup cached once).
- Windows: **`windows 0.101.0`** (or `windows-sys 0.101.0`) with feature `Win32_NetworkManagement_WiFi` (verified feature exists; includes `WlanOpenHandle`, `WlanEnumInterfaces`, `WlanQueryInterface`, etc.) and `Win32_NetworkManagement_IpHelper` for GUID/LUID alias conversion; raw bindings can mirror current FFI exactly. No maintained `windows-wlan` crate (crates.io 404); `iwconf-win` is a CLI not a library; `anywifi` 0.1.0 is brand-new/unproven.
- macOS: `osascript` approach needs no crate and preserves CoreWLAN privacy behavior; alternative **`objc2-core-wlan 0.3.2`** (part of objc2 project, Zlib/Apache/MIT, MSRV 1.71, features `CWWiFiClient`, `CWInterface`, `CWNetwork`, etc.) avoids spawning osascript and JS; `corewlan 0.3.3` (doom-fish, MIT/Apache, tiny adoption) **requires Swift toolchain/SwiftPM at build time and embeds Swift runtime via rpath** (docs.rs README explicitly describes `build.rs` running `swift build` and macOS deployment target caveat) — avoid for portable cross-builds. If using objc2 to simplify, translate the JXA logic but preserve redaction behavior (SSID can be nil) and `interfaceMode == 1`/powerOn filter.

**Recommendation:** Linux: `wl-nl80211 0.9.0` (or `neli` + nl80211 packets for exact targeted station request); Windows: `windows 0.101.0` `Win32_NetworkManagement_WiFi` (or `windows-sys` raw FFI); macOS: keep `osascript` JXA initially (zero deps, exact parity), consider `objc2-core-wlan 0.3.2` later; keep `iwinfo` subprocess for OpenWrt; keep 60s cache-only refresh and `SKIP_WIFI`.

**Traps:** interface filtering (`InterfaceTypeStation` only; AP mode separate via iwinfo), association must be confirmed by BSS status; RSSI valid range -150..-1; Signal is optional/pointer so missing RSSI does not drop association; UTF-8 SSID validation; nl80211 GET_SCAN reads kernel cache without triggering scan (do not trigger scans); permission failures are non-fatal and should not cache connected state; avoid modprobe by checking `/sys/class/ieee80211` first; Windows profile name only if differs from SSID and RSSI is native dBm not quality; Windows `WlanQueryInterface` opcode/struct sizes; macOS SSID redaction; timeout/cancellation semantics; `iwinfo` AP RSSI averages rounded; do not collect on unsupported platforms (FreeBSD/OpenBSD empty).

---

## 13. Netlink, genetlink and ethtool

- Go usage: `mdlayher/wifi` for Wi-Fi nl80211; direct `mdlayher/genetlink` + `mdlayher/netlink` in `nl80211Client` for `GET_STATION`; `safchain/ethtool` only for `ETHTOOL_GSTATS` on Linux `nvethernet` NICs (`agent/network_counters_linux.go`); network counters themselves come from `gopsutil/net` (`/proc/net/dev`, `netstat -ib`, sysctl, `GetIfTable2`), not netlink.
- Rust crates:
  - **`neli 0.7.5`** (2026-10-20, BSD-3-Clause, <https://github.com/jbaublitz/neli>): type-safe netlink (sync default, optional async); direct generic netlink via `genetlink 0.3.1` (MIT) or use `wl-nl80211`. `netlink-packet-generic 0.5.0` (MIT; 1.0.0-rc3 in prerelease) and `netlink-packet-core 1.0.0` (MIT) carry packet definitions.
  - **`rtnetlink 0.24.0`** (2026-12-18, MIT; 1.0.0-rc2 prerelease): network link/address/route netlink; could replace `/proc/net/dev`/ioctl(s) but overkill for counters; note it is async (tokio default, smol optional). Not required if parsing `/proc/net/dev` or using `sysinfo` counters.
  - **`ethtool 0.4.0`** (2026-12-23, MIT, rust-netlink project, <https://docs.rs/ethtool/0.4.0/ethtool/>): netlink ethtool library covering `ETHTOOL_MSG_*` requests for channels, coalesce, features, FEC, link modes, module EEPROM, pause, rings, timestamping — source tree/docs list **no general driver stats (`ETHTOOL_MSG_STATS_GET`/`ETHTOOL_GSTATS`) API**, so it cannot replace `safchain/ethtool.Stats` for Nvidia MAC octet counters. Even if it did, modern ethtool netlink requires kernel support; old kernels/NIC drivers need `ETHTOOL_GSTATS` ioctl fallback. Implement `SIOCETHTOOL` (`0x8946`) ioctl with `ETHTOOL_GDRVINFO`, `ETHTOOL_GSTRINGS(ETH_SS_STATS)`, `ETHTOOL_GSTATS` using `libc`/`nix`; preserve the `MAX_GSTRINGS` 32768 limit, 32-byte string names, u64 stats array layout, split MMC counter add (`high<<32 + low` with overflow check) and driver check via `/sys/class/net/<if>/device/driver` symlink == `nvethernet`.
  - `genetlink 0.3.1`/`wl-nl80211`: see §12; avoid deprecated `nl80211` 0.0.2, `nl80211rs`, `wifi` 0.1.0 (2017).

**Recommendation:** use `neli 0.7.5` (+ `genetlink`/`netlink-packet-*`) only if not using `wl-nl80211` for Wi-Fi; `ethtool 0.4.0` is not a replacement for the GSTATS ioctl — write the ioctl directly with `nix`/`libc`. `rtnetlink 0.24.0` optional.

**Traps:** netlink sequence/ACK/dump semantics, NLM_F_DUMP vs targeted request flags, async runtime/socket choice (`tokio_socket` vs blocking/smol), generic-netlink family resolution may trigger module load (gate Wi-Fi on ieee80211 entry), netlink errors as errno, endian/alignment of ethtool ioctl structs (`ifreq` union >= 16 bytes, 32-byte `ETH_GSTRING_LEN`, `MAX_GSTRINGS`), ethtool stats names are driver-specific; exact matching of `mmc_tx_octetcount_gb`/`_h` etc.; overflow math `high<<32 + low`, and preserve Linux-only `cfg`.

---

## 14. `purego` / dynamic FFI

- Go `purego v0.11.3` is used only in `agent/gpu_nvml.go`/`gpu_nvml_linux.go`/`gpu_nvml_windows.go`: `purego.Dlopen` (`RTLD_NOW|RTLD_GLOBAL`), `Dlsym`/`RegisterLibFunc`, `windows.LoadLibrary`/`GetProcAddress`; no Go callbacks are registered as C function pointers. All other platform calls use `golang.org/x/sys/unix`/`windows` syscalls.
- Rust has native FFI; dynamic loading crate **`libloading 0.9.1`** (2026-11-13, ISC, MSRV 1.88, <https://github.com/nagisa/rust_library_loading> / docs.rs) wraps `dlopen`/`dlsym` and `LoadLibrary`/`GetProcAddress` on Unix/Windows. `nvml-wrapper 0.13.0` already depends on `libloading 0.8.1`; no direct `libloading` is needed unless implementing raw NVML fallback or other optional libraries.
- macOS frameworks: use **`objc2 0.6.5`**, `objc2-core-foundation 0.3.2`, `objc2-io-kit 0.3.2`, `objc2-core-wlan 0.3.2` (MIT / Zlib/Apache/MIT), or `mach2 0.8.1` for Mach APIs; avoid `dlopen` hacks. `IOKit 0.7.0`/`iokit` (doom-fish) are tiny-adoption wrappers that use a Swift bridge per docs; prefer objc2 crates (used by sysinfo/starship-battery) or direct objc2.
- Linux/Unix syscalls/ioctls: `libc 0.2.192` and optionally `nix 0.32.0` (ioctl macros) or `rustix 1.1.7`; `windows`/`windows-sys 0.101.0` for Win32 APIs. No cgo needed; binaries remain static/self-contained except optional external commands already in original (smartctl, zpool, nvidia-smi, journalctl, iwinfo, ioreg/osascript, macmon/powermetrics, diskutil).
- Platform/architecture trap: Go NVML is gated on `amd64 && (linux && glibc || windows)`, while `nvml-wrapper` compiles more broadly. Decide whether broadened NVML loading (e.g., arm64/musl) is acceptable or gate by OS/arch/glibc to match original. `libloading` on Linux needs `dlopen` (libc provides it); Windows needs kernel32; no extra link flags on modern Rust. Never unload NVML library per sample (gopsutil issue #1832 notes Go crash from closing IOKit handles; similar lifetime issue — keep `Nvml` alive, `nvmlShutdown` on drop only once).

---

## 15. Cross-cutting semantic traps checklist

1. **Units.** `/proc/meminfo` KiB → ×1024; `/proc/stat` ticks → /clk_tck (100); disk sectors ×512; NVML bytes, nvidia-smi MiB ×1.024 to MB; hwmon power µW vs mW/W; temperatures millidegree C / deci-Kelvin / SMC sp78 / WMI decikelvin; network bytes vs bits and per-second rates; disk rates bytes/s converted via `BytesToMegabytes` (binary `/1048576`, two decimals) and memory via `BytesToGigabytes` (binary `/1073741824`, two decimals, despite the "GB"/"MB" names); battery capacities `charge_full` (µAh) vs `energy_full` (µWh) only used for sort/`FullChargeCapacity`, percentage via `capacity`/`MaxCapacity`.
2. **Cumulative counters vs deltas.** Preserve per-`cacheTimeMs` baselines; do not mix counters across intervals; handle decreases as resets except Linux disk-time fields: `/proc/diskstats` times are 32-bit and `ioTimeDelta` adds `2^32 - previous` when current < previous and previous ≤ `u32::MAX` (other platforms return 0 on decrease); avoid negative/zero elapsed division; first sample rules (disk I/O requires elapsed ≥ half interval for first sample; CPU baseline seeded at init 60s; network start zero; GPU fallback to last average; swap omitted when kernel lacks counters).
3. **Rounding/format.** Two-decimal formatting via `utils.TwoDecimals` (`math.Round(v*100)/100`); integer rate math (`*1000/ms`), clamp percentages 0–100 where original does, u8 truncation for battery/per-core; map key ordering doesn't matter in CBOR but duplicate handling/dedupe does; emit only finite numbers (guard NaN/Inf before CBOR/JSON encoding; non-finite values can break hub/UI).
4. **Missing vs zero.** Original uses pointer/slice/`omitempty`/nil maps so absent metrics are omitted; do not emit default zeros for unsupported platforms or unreadable sensors. Unsupported platforms return errors/empty as original (e.g., OpenBSD sensors empty, FreeBSD battery unsupported, non-Linux systemd stub). Hub compatibility depends on old/new agents mixing; keep field presence/omission semantics.
5. **Platform gaps to preserve.** OpenBSD is the biggest: `sysinfo` has zero support; FreeBSD `sysinfo` lacks CPU breakdown/network drops/component ACPI zones; macOS `power`/NVML; Windows synthetic load average; Linux-only: cgroup CPU/memory, swap I/O, TCP counts, Btrfs, mdraid/eMMC sysfs, `nvethernet` ethtool fix, NVIDIA sysfs suspend checks, LXC detection, `HOST_PROC`/`HOST_SYS` env overrides, `SKIP_GPU` sysfs shadow. Don't accidentally enable NVML on unsupported builds unless desired.
6. **Rates & time.** Agent uses `time.Now()` elapsed milliseconds per call, not wall-clock aligned; some trackers are cache-key-specific maps; realtime sampling staleness resets error counters when interval >5× cacheTime; Docker logs tail cap/timeout; sensor timeout goroutine/inflight; systemd 2.1s timeout; Proxmox 5s request timeout/3s 401 delay; smartctl per-command timeout/scan TTL; ZFS 10s command timeout; GPU retry backoff; Wi-Fi 2s ctx.
7. **Environment/config.** `SENSORS`, `PRIMARY_SENSOR`, `SYS_SENSORS`, `SENSORS_TIMEOUT`, `SKIP_GPU`, `FAN_SENSORS`, `SKIP_WIFI`, `NICS`, `HOST_PROC`, `HOST_SYS`, `DOCKER_HOST` (empty disables), `DOCKER_TIMEOUT`, `EXCLUDE_CONTAINERS`, `CONTAINER_NAME_LABEL`, `DOCKER_STOPPED_CONTAINERS`, `DOCKER_IMAGE_CHECK`, `EXCLUDE_SMART`, `SMART_DEVICES`, `SKIP_SYSTEMD_LOGS`, `SERVICE_PATTERNS`, `LHM`, `BESZEL_AGENT_USE_CGROUP`/force cgroup (verify every env var in the port's agent config and tests). Preserve “explicit empty value disables” semantics where original uses `utils.GetEnv` existence checks.
8. **External commands.** Keep locale `LC_ALL=C LANG=C` for zpool/zfs; `smartctl --json=c`; smartctl nonzero status/bitmask; `ioreg`/`diskutil` XML plist sanitization; Windows embedded smartctl extraction; external GPU tools long-running stream lifecycle/restart/backoff; journalctl args; iwinfo; osascript JS; no shell interpolation of untrusted names (Rust `Command` args avoids shell).
9. **Structured data.** Use `serde`/`serde_json` for smartctl/PVE/Docker/macmon/iwinfo JSON, `plist` for Apple plists, `ciborium`/`serde` (owner may choose) for CBOR—but crate choice for CBOR is out of scope here. Preserve struct field names/aliases/types; test with existing Go fixtures in `agent/test-data` and `agent/*_test.go`.

---

## 16. Sources consulted

Agent Go code (local):
- `agent/cpu.go`, `agent/cpu_linux.go`, `agent/memory.go`, `agent/memory_linux.go`, `agent/system.go`, `agent/fingerprint.go`
- `agent/disk.go`, `agent/disk_darwin.go`, `agent/network.go`, `agent/network_counters_linux.go`, `agent/tcp_linux.go`, `agent/swap_io_linux.go`, `agent/uptime_linux.go`, `agent/utils/`
- `agent/sensors.go`, `agent/sensors_windows.go`, `agent/sensors_freebsd_common.go`, `agent/sensors_default.go`, `agent/fans*.go`, `agent/lhm/`
- `agent/gpu*.go`, `agent/smart*.go`, `agent/emmc_linux.go`, `agent/mdraid_linux.go`
- `agent/zfs/*.go`, `agent/btrfs/*.go`, `agent/storage_pool.go`
- `agent/docker*.go`, `agent/pve/*.go`, `agent/proxmox.go`, `agent/systemd.go`, `agent/battery/*.go`, `agent/wifi/*.go`
- `go.mod` dependency pins

Primary crate/upstream sources (all fetched 2026-12-27):
- crates.io API metadata (`https://crates.io/api/v1/crates/<name>`) for versions, licenses, update dates, MSRV, feature maps, downloads
- sysinfo v0.40.5: `https://github.com/GuillaumeGomez/sysinfo` (README, CHANGELOG, `src/unix/linux/system.rs`, `src/unix/bsd/freebsd/*.rs`, `src/unix/apple/*.rs`, `src/common/*.rs`, `src/windows/component.rs`), docs `https://docs.rs/sysinfo/0.40.5/sysinfo/`
- procfs 0.18.0 docs: `https://docs.rs/procfs/0.18.0/procfs/` (`CpuTime`, `Meminfo`, `DiskStat`, `diskstats`)
- gopsutil v4.26.11 source in Go module cache (`cpu`, `mem`, `disk`, `net`, `host`, `load`, `sensors` platform files)
- starship-battery 0.12.0 source (crate tarball) and README: `https://github.com/starship/rust-battery`
- plist 1.11.0 metadata/docs: `https://docs.rs/plist/`
- nvml-wrapper 0.13.0 source/README: `https://github.com/Cldfire/nvml-wrapper` (`src/device.rs`, `src/lib.rs`, `src/enum_wrappers/device.rs`)
- macmon 0.13.0 docs/metadata: `https://docs.rs/macmon/`, `https://github.com/vladkens/macmon`
- bollard 0.22.0 docs/metadata/source: `https://docs.rs/bollard/0.22.0/bollard/`, `https://github.com/fussybeaver/bollard` (crate tarball inspected for features/connect APIs)
- zbus 6.9.0 / zbus_systemd 0.26201.0 metadata & docs: `https://docs.rs/zbus/`, `https://docs.rs/zbus_systemd/`; rust-systemd `https://github.com/codyps/rust-systemd`
- wl-nl80211 0.9.0 README/source, neli, netlink-packet-generic/core, rtnetlink, ethtool 0.4.0 source/docs
- libmedium 0.13.4 docs, lm-sensors 0.7.0 docs; `smc` metadata
- wmi 0.18.4 metadata; `windows`/`windows-sys` 0.101.0 metadata and feature lists; objc2 crates metadata/docs (`objc2-io-kit`, `objc2-core-wlan`, `corewlan`)
- smartctl-rs 0.2.0 docs/README; smartmon 0.1.0 docs/README; btrfs crate metadata; psutil README (`https://github.com/borntyping/rust-psutil`); sysctl crate README (`https://github.com/johalun/sysctl-rs`); rustix README (`https://github.com/bytecodealliance/rustix`); mach2/libloading/libc/nix metadata.
