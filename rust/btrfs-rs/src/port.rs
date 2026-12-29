//! The Rust port of `agent/btrfs/`.
//!
//! On non-Linux targets `agent/btrfs/btrfs_unsupported.go` stubs out the package:
//! `Filesystems` returns `errors.ErrUnsupported` and `MountID` returns `""`. The Linux-only
//! implementation (`agent/btrfs/btrfs_linux.go`, sysfs and `BTRFS_IOC_*` ioctls) still has to be
//! ported and integrated for Linux targets with its own platform validation.
//!
//! Replace each `unimplemented!` with the port of the source function. Return `Err` where
//! the source throws or raises: the caller gets an error there too. After changing a
//! signature, run `rust-anything refresh` to regenerate the bindings. `rust-anything diff` checks
//! behavior against what the source recorded.

#![forbid(unsafe_code)]

/// Port of `Filesystems` (`agent/btrfs/btrfs_unsupported.go:7`).
///
/// This is the non-Linux stub: it returns `nil, errors.ErrUnsupported`, whose text is
/// `"unsupported operation"`. Linux's real sysfs/ioctl implementation is not ported yet.
pub fn filesystems() -> Result<Vec<serde_json::Value>, String> {
    Err("unsupported operation".into())
}

/// Port of `MountID` (`agent/btrfs/btrfs_unsupported.go:11`).
///
/// This is the non-Linux stub, which ignores its argument and returns `""`.
pub fn mount_id(arg0: String) -> Result<String, String> {
    let _ = arg0;
    Ok(String::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filesystems_is_unsupported_on_non_linux() {
        assert_eq!(
            filesystems().expect_err("stub must fail"),
            "unsupported operation"
        );
    }

    #[test]
    fn mount_id_is_empty_on_non_linux() {
        assert_eq!(mount_id(String::new()).expect("stub"), "");
        assert_eq!(mount_id("/mnt/storage".into()).expect("stub"), "");
    }
}
