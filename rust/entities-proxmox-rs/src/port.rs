//! The Rust port of `internal/entities/proxmox/`.
//!
//! The Go package's only top-level function `RunningStats` takes `[]*Guest`,
//! which the rust-anything Go bridge keeps in Go, and the remaining exports are
//! types, constants and `(*Guest).Running`. They are ported here directly.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Guest types reported by Proxmox VE (`TypeQemu` in Go).
pub const TYPE_QEMU: &str = "qemu";

/// Guest types reported by Proxmox VE (`TypeLxc` in Go).
pub const TYPE_LXC: &str = "lxc";

/// The Proxmox VE status of a running guest (`StatusRunning` in Go). Other
/// values include "stopped", "paused", "suspended", and "unknown".
pub const STATUS_RUNNING: &str = "running";

/// A Proxmox VE virtual machine or LXC container on the agent's node, as sent
/// from the agent to the hub.
///
/// Go serializes this struct with `cbor:"N,keyasint"` tags and no JSON tags.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Guest {
    #[serde(rename = "VMID")]
    pub vmid: u32,
    #[serde(rename = "Name")]
    pub name: String,
    /// `"qemu"` or `"lxc"`
    #[serde(rename = "Type")]
    pub r#type: String,
    /// `"running"`, `"stopped"`, ...
    #[serde(rename = "Status")]
    pub status: String,
    /// percent of host CPU
    #[serde(rename = "Cpu")]
    pub cpu: f64,
    /// vCPUs (can be fractional for LXC cpulimit)
    #[serde(rename = "MaxCpu")]
    pub max_cpu: f64,
    /// bytes
    #[serde(rename = "Mem")]
    pub mem: u64,
    /// bytes
    #[serde(rename = "MaxMem")]
    pub max_mem: u64,
    /// bytes used (always 0 for qemu)
    #[serde(rename = "Disk")]
    pub disk: u64,
    /// bytes (qemu: all disks; lxc: root disk)
    #[serde(rename = "MaxDisk")]
    pub max_disk: u64,
    /// `[sent, recv]` bytes per second
    #[serde(rename = "NetIO")]
    pub net_io: [u64; 2],
    /// `[read, write]` bytes per second
    #[serde(rename = "DiskIO")]
    pub disk_io: [u64; 2],
    /// seconds
    #[serde(rename = "Uptime")]
    pub uptime: u64,
    /// semicolon separated
    #[serde(rename = "Tags")]
    pub tags: String,
    /// HA manager state, if managed
    #[serde(rename = "HAState")]
    pub ha_state: String,
}

impl Guest {
    /// Port of `(*Guest).Running` (`internal/entities/proxmox/proxmox.go:39`).
    pub fn running(&self) -> bool {
        self.status == STATUS_RUNNING
    }
}

/// The compact per-guest sample stored in `pve_stats` records and sent in
/// realtime updates for charts.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuestStats {
    #[serde(rename = "i")]
    pub vmid: u32,
    #[serde(rename = "n")]
    pub name: String,
    #[serde(rename = "c")]
    pub cpu: f64,
    /// MB
    #[serde(rename = "m")]
    pub mem: f64,
    /// `[sent, recv]` bytes per second
    #[serde(rename = "b", skip_serializing_if = "is_zero_bytes")]
    pub net_io: [u64; 2],
    /// `[read, write]` bytes per second
    #[serde(rename = "d", skip_serializing_if = "is_zero_bytes")]
    pub disk_io: [u64; 2],
}

fn is_zero_bytes(value: &[u64; 2]) -> bool {
    value[0] == 0 && value[1] == 0
}

/// Port of `RunningStats` (`internal/entities/proxmox/proxmox.go:56`).
///
/// Returns chart samples for the running guests in `guests`, skipping nil
/// entries. The returned vector is empty rather than optional, matching Go's
/// non-nil `make` result.
pub fn running_stats(guests: Vec<Option<Guest>>) -> Vec<GuestStats> {
    let mut stats = Vec::with_capacity(guests.len());
    for guest in guests.into_iter().flatten() {
        if !guest.running() {
            continue;
        }
        stats.push(GuestStats {
            vmid: guest.vmid,
            name: guest.name,
            cpu: guest.cpu,
            mem: bytes_to_megabytes(guest.mem),
            net_io: guest.net_io,
            disk_io: guest.disk_io,
        });
    }
    stats
}

/// Port of `bytesToMegabytes` (`internal/entities/proxmox/proxmox.go:74`).
fn bytes_to_megabytes(b: u64) -> f64 {
    ((b as f64) / 1_048_576.0 * 100.0).round() / 100.0
}

/// Holds the Proxmox VE API responses for one guest.
///
/// Go serializes this struct with both JSON tags and `cbor:"N,keyasint"` tags.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuestDetails {
    #[serde(rename = "type")]
    pub r#type: String,
    /// `/nodes/{node}/{type}/{vmid}/status/current`
    #[serde(rename = "status")]
    pub status: Value,
    /// `/nodes/{node}/{type}/{vmid}/config`, redacted by the agent
    #[serde(rename = "config")]
    pub config: Value,
    /// Why `config` is missing, if the token isn't allowed to read it.
    #[serde(rename = "configError", skip_serializing_if = "String::is_empty")]
    pub config_error: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn guest(vmid: u32, name: &str, status: &str, mem: u64) -> Guest {
        Guest {
            vmid,
            name: name.to_string(),
            r#type: TYPE_QEMU.to_string(),
            status: status.to_string(),
            cpu: 12.5,
            mem,
            net_io: [1000, 2000],
            disk_io: [3000, 4000],
            ..Guest::default()
        }
    }

    #[test]
    fn running_matches_exact_status() {
        assert!(guest(100, "web", "running", 0).running());
        for status in [
            "Running",
            "RUNNING",
            "running ",
            " running",
            "stopped",
            "paused",
            "suspended",
            "unknown",
            "",
        ] {
            assert!(!guest(100, "web", status, 0).running(), "status {status:?}");
        }
        assert!(!Guest::default().running());
    }

    #[test]
    fn running_stats_filters_nil_and_non_running_in_order() {
        let guests = vec![
            Some(guest(100, "web", "running", 2 << 20)),
            None,
            Some(guest(101, "db", "stopped", 1 << 20)),
            Some(guest(102, "cache", "running", 1 << 20)),
            Some(guest(103, "suspended", "suspended", 3 << 20)),
        ];
        let stats = running_stats(guests);
        assert_eq!(stats.len(), 2);
        assert_eq!(
            (stats[0].vmid, stats[0].name.as_str(), stats[0].mem),
            (100, "web", 2.0)
        );
        assert_eq!(
            (stats[1].vmid, stats[1].name.as_str(), stats[1].mem),
            (102, "cache", 1.0)
        );
        assert_eq!(stats[0].cpu, 12.5);
        assert_eq!(stats[0].net_io, [1000, 2000]);
        assert_eq!(stats[0].disk_io, [3000, 4000]);
        // The Go make() result is non-nil, so JSON sees an empty list, not null.
        assert_eq!(
            serde_json::to_value(running_stats(vec![])).unwrap(),
            json!([])
        );
        let stopped = running_stats(vec![None, Some(guest(1, "x", "stopped", 0))]);
        assert_eq!(serde_json::to_value(stopped).unwrap(), json!([]));
    }

    #[test]
    fn bytes_to_megabytes_rounds_like_go() {
        for (bytes, expected) in [
            (0u64, 0.0f64),
            (1, 0.0),
            (5242, 0.0),
            (5243, 0.01),
            (1_048_576, 1.0),
            (1_572_864, 1.5),
            (2 << 20, 2.0),
            (1 << 30, 1024.0),
        ] {
            assert_eq!(bytes_to_megabytes(bytes), expected, "bytes={bytes}");
        }
        assert!(bytes_to_megabytes(u64::MAX).is_finite());
    }

    #[test]
    fn json_shapes_match_go_tags() {
        let g = guest(100, "web", "running", 2 << 20);
        assert_eq!(
            serde_json::to_value(&g).unwrap(),
            json!({"VMID": 100, "Name": "web", "Type": "qemu", "Status": "running",
                "Cpu": 12.5, "MaxCpu": 0.0, "Mem": 2 << 20, "MaxMem": 0, "Disk": 0,
                "MaxDisk": 0, "NetIO": [1000, 2000], "DiskIO": [3000, 4000],
                "Uptime": 0, "Tags": "", "HAState": ""})
        );
        let full = GuestStats {
            vmid: 100,
            name: "web".to_string(),
            cpu: 12.5,
            mem: 2.0,
            net_io: [1, 2],
            disk_io: [3, 4],
        };
        assert_eq!(
            serde_json::to_value(&full).unwrap(),
            json!({"i": 100, "n": "web", "c": 12.5, "m": 2.0, "b": [1, 2], "d": [3, 4]})
        );
        let zero = GuestStats {
            vmid: 100,
            name: "web".to_string(),
            ..GuestStats::default()
        };
        assert_eq!(
            serde_json::to_value(&zero).unwrap(),
            json!({"i": 100, "n": "web", "c": 0.0, "m": 0.0})
        );
        let details = GuestDetails::default();
        assert_eq!(
            serde_json::to_value(&details).unwrap(),
            json!({"type": "", "status": null, "config": null})
        );
        let details = GuestDetails {
            r#type: "qemu".to_string(),
            status: json!({"status": "running"}),
            config: json!({"cores": 4}),
            config_error: "forbidden".to_string(),
        };
        assert_eq!(
            serde_json::to_value(&details).unwrap(),
            json!({"type": "qemu", "status": {"status": "running"},
                "config": {"cores": 4}, "configError": "forbidden"})
        );
    }
}
