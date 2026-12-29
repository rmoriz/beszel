//! Stats record JSON types.
//!
//! These mirror the JSON shapes from `internal/entities/{system,container,proxmox,monitor}`
//! that are stored in the `*_stats.stats` columns. Field names are Rust snake_case while
//! the serde renames preserve the original JSON keys.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};

/// System stats record (`system_stats.stats`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemStats {
    #[serde(rename = "cpu", default, deserialize_with = "de_null_default")]
    pub cpu: f64,
    #[serde(
        rename = "cpum",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub max_cpu: f64,
    #[serde(rename = "m", default, deserialize_with = "de_null_default")]
    pub mem: f64,
    #[serde(
        rename = "mm",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub max_mem: f64,
    #[serde(rename = "mu", default, deserialize_with = "de_null_default")]
    pub mem_used: f64,
    #[serde(rename = "mp", default, deserialize_with = "de_null_default")]
    pub mem_pct: f64,
    #[serde(rename = "mb", default, deserialize_with = "de_null_default")]
    pub mem_buff_cache: f64,
    #[serde(
        rename = "mz",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub mem_zfs_arc: f64,
    #[serde(
        rename = "s",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub swap: f64,
    #[serde(
        rename = "su",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub swap_used: f64,
    #[serde(rename = "d", default, deserialize_with = "de_null_default")]
    pub disk_total: f64,
    #[serde(rename = "du", default, deserialize_with = "de_null_default")]
    pub disk_used: f64,
    #[serde(rename = "dp", default, deserialize_with = "de_null_default")]
    pub disk_pct: f64,
    #[serde(
        rename = "dr",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub disk_read_ps: f64,
    #[serde(
        rename = "dw",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub disk_write_ps: f64,
    #[serde(
        rename = "ns",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub network_sent: f64,
    #[serde(
        rename = "nr",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub network_recv: f64,
    #[serde(
        rename = "nsm",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub max_network_sent: f64,
    #[serde(
        rename = "nrm",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub max_network_recv: f64,
    #[serde(rename = "t", skip_serializing_if = "opt_map_is_empty")]
    pub temperatures: Option<BTreeMap<String, f64>>,
    #[serde(rename = "efs", skip_serializing_if = "opt_map_is_empty")]
    pub extra_fs: Option<BTreeMap<String, Option<FsStats>>>,
    #[serde(rename = "g", skip_serializing_if = "opt_map_is_empty")]
    pub gpu_data: Option<BTreeMap<String, GpuData>>,
    #[serde(
        rename = "b",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "array_is_zero"
    )]
    pub bandwidth: [u64; 2],
    #[serde(
        rename = "bm",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "array_is_zero"
    )]
    pub max_bandwidth: [u64; 2],
    // Go tag is `omitempty` on a fixed-length array, which encoding/json always emits.
    #[serde(rename = "la", default, deserialize_with = "de_null_default")]
    pub load_avg: [f64; 3],
    #[serde(
        rename = "bat",
        default,
        deserialize_with = "de_battery",
        skip_serializing_if = "array_is_zero"
    )]
    pub battery: Battery,
    #[serde(rename = "ni", skip_serializing_if = "opt_map_is_empty")]
    pub network_interfaces: Option<BTreeMap<String, [u64; 4]>>,
    #[serde(
        rename = "dio",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "array_is_zero"
    )]
    pub disk_io: [u64; 2],
    #[serde(
        rename = "diom",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "array_is_zero"
    )]
    pub max_disk_io: [u64; 2],
    #[serde(rename = "cpub", skip_serializing_if = "opt_vec_is_empty")]
    pub cpu_breakdown: Option<Vec<f64>>,
    #[serde(rename = "cpus", skip_serializing_if = "opt_vec_is_empty")]
    pub cpu_cores_usage: Option<Uint8Slice>,
    #[serde(
        rename = "dios",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "array_is_zero"
    )]
    pub disk_io_stats: [f64; 6],
    #[serde(
        rename = "diosm",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "array_is_zero"
    )]
    pub max_disk_io_stats: [f64; 6],
    #[serde(rename = "f", skip_serializing_if = "opt_map_is_empty")]
    pub fans: Option<BTreeMap<String, u16>>,
    #[serde(rename = "bats", skip_serializing_if = "opt_map_is_empty")]
    pub batteries: Option<BTreeMap<String, u8>>,
    #[serde(rename = "z", skip_serializing_if = "opt_map_is_empty")]
    pub zfs_pools: Option<BTreeMap<String, Option<ZfsPool>>>,
    #[serde(
        rename = "diot",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "array_is_zero"
    )]
    pub disk_io_total: [u64; 2],
    #[serde(rename = "wf", skip_serializing_if = "opt_map_is_empty")]
    pub wifi: Option<BTreeMap<String, i8>>,
    #[serde(
        rename = "mem",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "array_is_zero"
    )]
    pub mem_bytes: [u64; 4],
    #[serde(
        rename = "memm",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_u64"
    )]
    pub max_mem_bytes: u64,
    #[serde(
        rename = "swap",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "array_is_zero"
    )]
    pub swap_bytes: [u64; 2],
    #[serde(
        rename = "tcp",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "array_is_zero"
    )]
    pub tcp_connections: [u32; 3],
    #[serde(rename = "nie", skip_serializing_if = "opt_map_is_empty")]
    pub network_interface_errors: Option<BTreeMap<String, [u64; 4]>>,
    #[serde(
        rename = "it",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub inodes_total: f64,
    #[serde(
        rename = "iu",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub inodes_used: f64,
    #[serde(rename = "swio", skip_serializing_if = "Option::is_none")]
    pub swap_io: Option<[u64; 2]>,
}

/// Extra filesystem stats (`system.Stats.ExtraFs` values).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FsStats {
    #[serde(skip)]
    pub root: bool,
    #[serde(skip)]
    pub mountpoint: String,
    #[serde(skip)]
    pub name: String,
    #[serde(rename = "d", default, deserialize_with = "de_null_default")]
    pub disk_total: f64,
    #[serde(rename = "du", default, deserialize_with = "de_null_default")]
    pub disk_used: f64,
    #[serde(
        rename = "tr",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_u64"
    )]
    pub total_read: u64,
    #[serde(
        rename = "tw",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_u64"
    )]
    pub total_write: u64,
    #[serde(
        rename = "r",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub disk_read_ps: f64,
    #[serde(
        rename = "w",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub disk_write_ps: f64,
    #[serde(rename = "rb", default, deserialize_with = "de_null_default")]
    pub disk_read_bytes: u64,
    #[serde(rename = "wb", default, deserialize_with = "de_null_default")]
    pub disk_write_bytes: u64,
    #[serde(
        rename = "rbm",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_u64"
    )]
    pub max_disk_read_bytes: u64,
    #[serde(
        rename = "wbm",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_u64"
    )]
    pub max_disk_write_bytes: u64,
    #[serde(
        rename = "dios",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "array_is_zero"
    )]
    pub disk_io_stats: [f64; 6],
    #[serde(
        rename = "diosm",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "array_is_zero"
    )]
    pub max_disk_io_stats: [f64; 6],
    #[serde(
        rename = "it",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub inodes_total: f64,
    #[serde(
        rename = "iu",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub inodes_used: f64,
}

/// ZFS pool stats (`system.Stats.ZfsPools` values).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ZfsPool {
    #[serde(
        rename = "n",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub display_name: String,
    #[serde(
        rename = "hu",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_false"
    )]
    pub hide_usage: bool,
    #[serde(
        rename = "hi",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_false"
    )]
    pub hide_io: bool,
    #[serde(
        rename = "raw",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_false"
    )]
    pub raw: bool,
    #[serde(rename = "d", default, deserialize_with = "de_null_default")]
    pub total: f64,
    #[serde(rename = "du", default, deserialize_with = "de_null_default")]
    pub used: f64,
    #[serde(
        rename = "rb",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_u64"
    )]
    pub read_bytes: u64,
    #[serde(
        rename = "wb",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_u64"
    )]
    pub write_bytes: u64,
    #[serde(
        rename = "h",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub health: String,
}

/// GPU stats (`system.Stats.GPUData` values).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GpuData {
    #[serde(rename = "n", default, deserialize_with = "de_null_default")]
    pub name: String,
    #[serde(skip)]
    pub temperature: f64,
    #[serde(
        rename = "mu",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub memory_used: f64,
    #[serde(
        rename = "mt",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub memory_total: f64,
    #[serde(rename = "u", default, deserialize_with = "de_null_default")]
    pub usage: f64,
    #[serde(
        rename = "p",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub power: f64,
    #[serde(skip)]
    pub count: f64,
    #[serde(rename = "e", skip_serializing_if = "opt_map_is_empty")]
    pub engines: Option<BTreeMap<String, f64>>,
    #[serde(
        rename = "pp",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub power_pkg: f64,
}

/// Container stats entry (`container_stats.stats` array element).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ContainerStats {
    #[serde(rename = "n", default, deserialize_with = "de_null_default")]
    pub name: String,
    #[serde(rename = "c", default, deserialize_with = "de_null_default")]
    pub cpu: f64,
    #[serde(rename = "m", default, deserialize_with = "de_null_default")]
    pub mem: f64,
    #[serde(
        rename = "ns",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub network_sent: f64,
    #[serde(
        rename = "nr",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_zero_f64"
    )]
    pub network_recv: f64,
    #[serde(
        rename = "b",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "array_is_zero"
    )]
    pub bandwidth: [u64; 2],
    #[serde(rename = "d", skip_serializing_if = "Option::is_none")]
    pub disk_io: Option<[u64; 2]>,
    #[serde(skip)]
    pub health: u8,
    #[serde(skip)]
    pub status: String,
    #[serde(skip)]
    pub id: String,
    #[serde(skip)]
    pub image: String,
    #[serde(skip)]
    pub ports: String,
    #[serde(
        rename = "u",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "is_false"
    )]
    pub update_available: bool,
    #[serde(skip)]
    pub stack: String,
    #[serde(skip)]
    pub cpu_system: u64,
    #[serde(skip)]
    pub cpu_container: u64,
}

/// Proxmox guest stats (`pve_stats.stats` array element).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuestStats {
    #[serde(rename = "i", default, deserialize_with = "de_null_default")]
    pub vmid: u32,
    #[serde(rename = "n", default, deserialize_with = "de_null_default")]
    pub name: String,
    #[serde(rename = "c", default, deserialize_with = "de_null_default")]
    pub cpu: f64,
    #[serde(rename = "m", default, deserialize_with = "de_null_default")]
    pub mem: f64,
    #[serde(
        rename = "b",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "array_is_zero"
    )]
    pub net_io: [u64; 2],
    #[serde(
        rename = "d",
        default,
        deserialize_with = "de_null_default",
        skip_serializing_if = "array_is_zero"
    )]
    pub disk_io: [u64; 2],
}

/// Aggregate monitor stats returned by `AverageMonitorStats`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MonitorStats {
    #[serde(rename = "res_avg", default, deserialize_with = "de_null_default")]
    pub res_avg: f64,
    #[serde(rename = "res_min", default, deserialize_with = "de_null_default")]
    pub res_min: f64,
    #[serde(rename = "res_max", default, deserialize_with = "de_null_default")]
    pub res_max: f64,
    #[serde(rename = "loss", default, deserialize_with = "de_null_default")]
    pub loss: f64,
    #[serde(skip)]
    pub total_count: i64,
    #[serde(skip)]
    pub success_count: i64,
    #[serde(skip)]
    pub response_sum: i64,
}

/// Raw stats JSON blob read from a stats table row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatsRecord {
    pub stats: Vec<u8>,
}

impl From<Vec<u8>> for StatsRecord {
    fn from(stats: Vec<u8>) -> Self {
        Self { stats }
    }
}

impl From<&str> for StatsRecord {
    fn from(stats: &str) -> Self {
        Self {
            stats: stats.as_bytes().to_vec(),
        }
    }
}

pub type Uint8Slice = Vec<u8>;
pub type Battery = [u8; 2];

fn de_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn de_battery<'de, D>(deserializer: D) -> Result<Battery, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<Battery>::deserialize(deserializer)?.unwrap_or([0, 0]))
}

fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

pub(crate) fn array_is_zero<T: PartialEq + Default, const N: usize>(array: &[T; N]) -> bool {
    let zero = T::default();
    array.iter().all(|v| *v == zero)
}

fn opt_map_is_empty<K: Ord, V>(map: &Option<BTreeMap<K, V>>) -> bool {
    map.as_ref().is_none_or(BTreeMap::is_empty)
}

fn opt_vec_is_empty<T>(vec: &Option<Vec<T>>) -> bool {
    vec.as_ref().is_none_or(Vec::is_empty)
}
