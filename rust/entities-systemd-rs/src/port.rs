//! The Rust port of `internal/entities/systemd/`.
//!
//! Replace each `unimplemented!` with the port of the source function. Return `Err` where
//! the source throws or raises: the caller gets an error there too. After changing a
//! signature, run `rust-anything refresh` to regenerate the bindings. `rust-anything diff` checks
//! behavior against what the source recorded.

#![forbid(unsafe_code)]

/// `ServiceState` values from `internal/entities/systemd/systemd.go`.
const STATUS_ACTIVE: i64 = 0;
const STATUS_INACTIVE: i64 = 1;
const STATUS_FAILED: i64 = 2;
const STATUS_ACTIVATING: i64 = 3;
const STATUS_DEACTIVATING: i64 = 4;
const STATUS_RELOADING: i64 = 5;

/// `ServiceSubState` values from `internal/entities/systemd/systemd.go`.
const SUB_STATE_DEAD: i64 = 0;
const SUB_STATE_RUNNING: i64 = 1;
const SUB_STATE_EXITED: i64 = 2;
const SUB_STATE_FAILED: i64 = 3;
const SUB_STATE_UNKNOWN: i64 = 4;
const SUB_STATE_WAITING: i64 = 5;
const SUB_STATE_ELAPSED: i64 = 6;

/// Port of `ParseServiceStatus` (`internal/entities/systemd/systemd.go:35`).
pub fn parse_service_status(status: String) -> Result<i64, String> {
    Ok(match status.as_str() {
        "active" => STATUS_ACTIVE,
        "inactive" => STATUS_INACTIVE,
        "failed" => STATUS_FAILED,
        "activating" => STATUS_ACTIVATING,
        "deactivating" => STATUS_DEACTIVATING,
        "reloading" => STATUS_RELOADING,
        _ => STATUS_INACTIVE,
    })
}

/// Port of `ParseServiceSubState` (`internal/entities/systemd/systemd.go:55`).
pub fn parse_service_sub_state(sub_state: String) -> Result<i64, String> {
    Ok(match sub_state.as_str() {
        "dead" => SUB_STATE_DEAD,
        "running" => SUB_STATE_RUNNING,
        "exited" => SUB_STATE_EXITED,
        "failed" => SUB_STATE_FAILED,
        "waiting" => SUB_STATE_WAITING,
        "elapsed" => SUB_STATE_ELAPSED,
        _ => SUB_STATE_UNKNOWN,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_service_status_matches_go_enum() {
        let cases = [
            ("active", STATUS_ACTIVE),
            ("inactive", STATUS_INACTIVE),
            ("failed", STATUS_FAILED),
            ("activating", STATUS_ACTIVATING),
            ("deactivating", STATUS_DEACTIVATING),
            ("reloading", STATUS_RELOADING),
            ("unknown", STATUS_INACTIVE),
            ("", STATUS_INACTIVE),
            ("Active", STATUS_INACTIVE),
            ("active ", STATUS_INACTIVE),
        ];
        for (input, expected) in cases {
            assert_eq!(parse_service_status(input.to_string()), Ok(expected));
        }
    }

    #[test]
    fn parse_service_sub_state_matches_go_enum() {
        let cases = [
            ("dead", SUB_STATE_DEAD),
            ("running", SUB_STATE_RUNNING),
            ("exited", SUB_STATE_EXITED),
            ("failed", SUB_STATE_FAILED),
            ("waiting", SUB_STATE_WAITING),
            ("elapsed", SUB_STATE_ELAPSED),
            ("unknown", SUB_STATE_UNKNOWN),
            ("other", SUB_STATE_UNKNOWN),
            ("", SUB_STATE_UNKNOWN),
            ("Running", SUB_STATE_UNKNOWN),
        ];
        for (input, expected) in cases {
            assert_eq!(parse_service_sub_state(input.to_string()), Ok(expected));
        }
    }
}
