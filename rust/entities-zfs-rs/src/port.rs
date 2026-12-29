//! The Rust port of `internal/entities/zfs/`.
//!
//! The Go package exports no top-level functions, only types and the method
//! `(*ZfsData).CanRefreshPool`, so the rust-anything Go bridge cannot record it.
//! The types and method are ported here directly.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

fn is_empty_vec<T>(value: &[T]) -> bool {
    value.is_empty()
}

/// `ZfsData` is the detail payload returned by the agent for the GetZfsData action.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ZfsData {
    #[serde(skip_serializing_if = "is_empty_vec")]
    pub pools: Vec<Option<PoolDetail>>,
    #[serde(skip_serializing_if = "is_false")]
    pub complete: bool,
    /// Backends whose inventories are complete, even when another backend failed.
    #[serde(skip_serializing_if = "is_empty_vec")]
    pub complete_backends: Vec<String>,
}

impl ZfsData {
    /// CanRefreshPool also governs deletion: missing pools may only be removed
    /// after a successful inventory of their backend. Complete supports old agents.
    ///
    /// Port of `(*ZfsData).CanRefreshPool` (`internal/entities/zfs/zfs.go:16`).
    pub fn can_refresh_pool(&self, name: &str) -> bool {
        can_refresh_pool_ref(self, name)
    }
}

/// Port of `(*ZfsData).CanRefreshPool` (`internal/entities/zfs/zfs.go:16`) as a
/// free function for the bridge-style JSON API.
pub fn can_refresh_pool(data: ZfsData, name: String) -> bool {
    can_refresh_pool_ref(&data, &name)
}

fn can_refresh_pool_ref(data: &ZfsData, name: &str) -> bool {
    if data.complete {
        return true;
    }
    let backend = if name.starts_with("b:") {
        "btrfs"
    } else {
        "zfs"
    };
    data.complete_backends
        .iter()
        .any(|complete| complete == backend)
}

/// `PoolDetail` holds the verbose state of a single pool: capacity, health,
/// scrub, vdev, and dataset information.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PoolDetail {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    #[serde(skip_serializing_if = "is_false")]
    pub raw: bool,
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub health: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub status: String,
    /// bytes
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub size: u64,
    /// bytes
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub alloc: u64,
    /// bytes
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub free: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scrub: Option<Scrub>,
    #[serde(skip_serializing_if = "is_empty_vec")]
    pub vdevs: Vec<Option<Vdev>>,
    #[serde(skip_serializing_if = "is_empty_vec")]
    pub datasets: Vec<Option<Dataset>>,
}

/// `Scrub` holds the scrub (or resilver) status of a pool.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Scrub {
    /// NONE, SCANNING, FINISHED, CANCELED
    #[serde(skip_serializing_if = "String::is_empty")]
    pub state: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub progress: String,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub errors: u64,
}

/// `Vdev` is a single vdev (mirror, raidz, or leaf disk) with error counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Vdev {
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub state: String,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub read_errs: u64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub write_errs: u64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub checksum_errs: u64,
}

/// `Dataset` is a single ZFS dataset with usage information.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Dataset {
    pub name: String,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub used: u64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub avail: u64,
    #[serde(rename = "mount", default, skip_serializing_if = "String::is_empty")]
    pub mountpoint: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(complete: bool, backends: &[&str]) -> ZfsData {
        ZfsData {
            complete,
            complete_backends: backends.iter().map(|s| (*s).to_string()).collect(),
            ..ZfsData::default()
        }
    }

    #[test]
    fn complete_allows_every_pool() {
        let data = data(true, &[]);
        for name in ["", "tank", "b:pool", "b:", "b", "ö:池"] {
            assert!(data.can_refresh_pool(name));
        }
    }

    #[test]
    fn incomplete_requires_matching_backend() {
        let zfs = data(false, &["zfs"]);
        assert!(zfs.can_refresh_pool("tank"));
        assert!(zfs.can_refresh_pool(""));
        assert!(!zfs.can_refresh_pool("b:tank"));
        assert!(zfs.can_refresh_pool("B:tank"));
        assert!(zfs.can_refresh_pool(" b:tank"));
        assert!(!zfs.can_refresh_pool("b:"));

        let btrfs = data(false, &["btrfs"]);
        assert!(btrfs.can_refresh_pool("b:tank"));
        assert!(btrfs.can_refresh_pool("b:"));
        assert!(!btrfs.can_refresh_pool("tank"));
        assert!(!btrfs.can_refresh_pool("B:tank"));
        assert!(!btrfs.can_refresh_pool(" b:tank"));
    }

    #[test]
    fn backend_names_are_exact_and_case_sensitive() {
        let data = data(false, &["ZFS", "Btrfs", "zfs ", " btrfs"]);
        assert!(!data.can_refresh_pool("tank"));
        assert!(!data.can_refresh_pool("b:tank"));

        let both = data_with(&["btrfs", "zfs"]);
        assert!(both.can_refresh_pool("tank"));
        assert!(both.can_refresh_pool("b:tank"));
    }

    fn data_with(backends: &[&str]) -> ZfsData {
        data(false, backends)
    }

    #[test]
    fn empty_backends_never_refresh() {
        let data = data(false, &[]);
        assert!(!data.can_refresh_pool("tank"));
        assert!(!data.can_refresh_pool("b:tank"));
    }

    #[test]
    fn free_function_matches_method() {
        let data = data(false, &["btrfs"]);
        assert!(can_refresh_pool(data.clone(), "b:tank".into()));
        assert_eq!(
            can_refresh_pool(data.clone(), "tank".into()),
            data.can_refresh_pool("tank")
        );
        assert!(!can_refresh_pool(data, "tank".into()));
    }

    #[test]
    fn json_tags_and_omissions_match_go() {
        let empty = ZfsData::default();
        assert_eq!(serde_json::to_string(&empty).unwrap(), "{}");

        let detail = PoolDetail::default();
        assert_eq!(serde_json::to_string(&detail).unwrap(), r#"{"name":""}"#);

        let data: ZfsData = serde_json::from_str(
            r#"{
                "pools": [{
                    "displayName": "Tank",
                    "raw": true,
                    "name": "tank",
                    "health": "ONLINE",
                    "size": 100,
                    "scrub": {"state": "FINISHED", "errors": 0},
                    "vdevs": [{"name": "mirror-0", "readErrs": 3}],
                    "datasets": [{"name": "tank/data", "used": 5, "mount": "/data"}]
                }],
                "completeBackends": ["zfs"]
            }"#,
        )
        .unwrap();
        assert!(data.can_refresh_pool("other"));
        assert!(!data.can_refresh_pool("b:other"));
        let pool = data.pools[0].as_ref().unwrap();
        assert_eq!(pool.display_name, "Tank");
        assert_eq!(pool.size, 100);
        assert_eq!(pool.scrub.as_ref().unwrap().state, "FINISHED");
        assert_eq!(pool.vdevs[0].as_ref().unwrap().read_errs, 3);
        assert_eq!(pool.datasets[0].as_ref().unwrap().mountpoint, "/data");

        let dataset = pool.datasets[0].as_ref().unwrap();
        let json = serde_json::to_value(dataset).unwrap();
        assert_eq!(json["mount"], "/data");
        assert!(json.get("mountpoint").is_none());
    }
}
