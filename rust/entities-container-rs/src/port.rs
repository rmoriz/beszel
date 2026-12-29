//! The Rust port of `internal/entities/container/`.
//!
//! Replace each `unimplemented!` with the port of the source function. Return `Err` where
//! the source throws or raises: the caller gets an error there too. After changing a
//! signature, run `rust-anything refresh` to regenerate the bindings. `rust-anything diff` checks
//! behavior against what the source recorded.

#![forbid(unsafe_code)]

/// Port of `IsStoppedStatus` (`internal/entities/container/container.go:225`).
pub fn is_stopped_status(status: String) -> Result<bool, String> {
    if status.is_empty() {
        return Ok(false);
    }
    Ok(!status.starts_with("Up") || status.ends_with("(Paused)"))
}

/// Port of `IsCrashedStatus` (`internal/entities/container/container.go:236`).
pub fn is_crashed_status(status: String) -> Result<bool, String> {
    if status.starts_with("Restarting") || status.starts_with("Dead") {
        return Ok(true);
    }
    if let Some((code, _)) = status
        .strip_prefix("Exited (")
        .and_then(|rest| rest.split_once(')'))
    {
        return Ok(code != "0" && code != "143");
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stopped_status() {
        assert!(!is_stopped_status(String::new()).unwrap());
        assert!(!is_stopped_status("Up 2 hours".into()).unwrap());
        assert!(is_stopped_status("Up 2 hours (Paused)".into()).unwrap());
        assert!(is_stopped_status("Exited (0) 2 hours ago".into()).unwrap());
        assert!(is_stopped_status("Created".into()).unwrap());
        assert!(is_stopped_status("Restarting (1) 5 seconds ago".into()).unwrap());
        assert!(is_stopped_status("up 2 hours".into()).unwrap());
        assert!(!is_stopped_status("Up".into()).unwrap());
    }

    #[test]
    fn crashed_status() {
        assert!(is_crashed_status("Restarting (1) 5 seconds ago".into()).unwrap());
        assert!(is_crashed_status("Dead".into()).unwrap());
        assert!(is_crashed_status("Exited (137) 2 minutes ago".into()).unwrap());
        assert!(is_crashed_status("Exited (1) 2 minutes ago".into()).unwrap());
        assert!(!is_crashed_status("Exited (0) 2 minutes ago".into()).unwrap());
        assert!(!is_crashed_status("Exited (143) 2 minutes ago".into()).unwrap());
        assert!(!is_crashed_status("Exited (".into()).unwrap());
        assert!(is_crashed_status("Exited ()".into()).unwrap());
        assert!(!is_crashed_status("Up 2 hours".into()).unwrap());
        assert!(!is_crashed_status(String::new()).unwrap());
        assert!(!is_crashed_status("Exited (0) trailing )".into()).unwrap());
        assert!(is_crashed_status("Exited (1))".into()).unwrap());
        assert!(!is_crashed_status("Exited (0) and more".into()).unwrap());
        assert!(!is_crashed_status("restarting".into()).unwrap());
        assert!(!is_crashed_status("Up 2 hours".into()).unwrap());
        assert!(is_crashed_status("Deadbeef".into()).unwrap());
    }
}
