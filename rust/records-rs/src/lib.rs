//! Rust port of `internal/records/`.
//!
//! Handles averaging and rolling up stats records and deleting old records directly
//! against the PocketBase SQLite schema.

#![forbid(unsafe_code)]

mod average;
mod deletion;
mod rollup;
mod types;
mod util;

pub use average::{
    average_container_stats, average_container_stats_slice, average_monitor_stats,
    average_proxmox_stats, average_proxmox_stats_slice, average_system_stats,
    average_system_stats_slice,
};
pub use deletion::{
    delete_old_alerts_history, delete_old_container_records, delete_old_proxmox_guest_records,
    delete_old_quiet_hours, delete_old_records, delete_old_system_stats,
    delete_old_systemd_service_records,
};
pub use rollup::create_longer_records;
pub use types::{
    Battery, ContainerStats, FsStats, GpuData, GuestStats, MonitorStats, StatsRecord, SystemStats,
    Uint8Slice, ZfsPool,
};
pub use util::format_pb_date;
