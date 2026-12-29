//! The Rust port of `internal/entities/monitor/`.
//!
//! Replace each `unimplemented!` with the port of the source function. Return `Err` where
//! the source throws or raises: the caller gets an error there too. After changing a
//! signature, run `rust-anything refresh` to regenerate the bindings. `rust-anything diff` checks
//! behavior against what the source recorded.

#![forbid(unsafe_code)]

const IP_VERSION_AUTO: i64 = 0;
const IP_VERSION_4: i64 = 4;
const IP_VERSION_6: i64 = 6;

/// Port of `ValidIPVersion` (`internal/entities/monitor/monitor.go:53`).
pub fn valid_ip_version(v: i64) -> Result<bool, String> {
    Ok(v == IP_VERSION_AUTO || v == IP_VERSION_4 || v == IP_VERSION_6)
}

/// Port of `Network` (`internal/entities/monitor/monitor.go:59`).
pub fn network(base: String, ip_version: i64) -> Result<String, String> {
    match ip_version {
        IP_VERSION_4 => Ok(format!("{base}4")),
        IP_VERSION_6 => Ok(format!("{base}6")),
        _ => Ok(base),
    }
}
