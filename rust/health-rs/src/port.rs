//! The Rust port of `agent/health/`.
//!
//! Tracks the agent's last connection attempt with a health file and treats a timestamp older
//! than 90 seconds as unhealthy.

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime};

const FILENAME: &str = "beszel_health";
const SHM_DIR: &str = "/dev/shm";
const TIMEOUT: Duration = Duration::from_secs(91);

struct State {
    files: Option<Vec<String>>,
    written: Vec<String>,
}

static STATE: Mutex<State> = Mutex::new(State {
    files: None,
    written: Vec::new(),
});
static DEFAULT_FILES: OnceLock<Vec<String>> = OnceLock::new();

fn state() -> std::sync::MutexGuard<'static, State> {
    STATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn go_err(err: &std::io::Error) -> String {
    let text = match err.raw_os_error() {
        Some(1) => "operation not permitted",
        Some(2) => "no such file or directory",
        Some(9) => "bad file descriptor",
        Some(13) => "permission denied",
        Some(16) => "resource busy",
        Some(17) => "file exists",
        Some(18) => "cross-device link",
        Some(20) => "not a directory",
        Some(21) => "is a directory",
        Some(22) => "invalid argument",
        Some(24) => "too many open files",
        Some(28) => "no space left on device",
        Some(30) => "read-only file system",
        _ => {
            return match err.kind() {
                ErrorKind::NotFound => "no such file or directory".into(),
                ErrorKind::PermissionDenied => "permission denied".into(),
                ErrorKind::DirectoryNotEmpty => "directory not empty".into(),
                _ => err.to_string(),
            };
        }
    };
    text.into()
}

fn join(base: &str) -> String {
    Path::new(base)
        .join(FILENAME)
        .to_string_lossy()
        .into_owned()
}

/// Port of `getHealthFilePaths`. Must not write: package init runs in `agent health` too.
pub fn get_health_file_paths(shm_dir: String) -> Vec<String> {
    let tmp = join(&std::env::temp_dir().to_string_lossy());
    if cfg!(target_os = "linux") {
        vec![join(&shm_dir), tmp]
    } else {
        vec![tmp]
    }
}

/// Port of `updateHealthFile`.
pub fn update_health_file(path: String) -> Result<(), String> {
    File::create(&path)
        .map(|_| ())
        .map_err(|e| format!("open {path}: {}", go_err(&e)))
}

fn files() -> Vec<String> {
    let state = state();
    state.files.clone().unwrap_or_else(|| {
        DEFAULT_FILES
            .get_or_init(|| get_health_file_paths(SHM_DIR.into()))
            .clone()
    })
}

/// Port of `Check`. Read-only: touching the file would refresh the timestamp it checks.
pub fn check() -> Result<(), String> {
    let mut newest: Option<SystemTime> = None;
    let mut last_err = None;
    for path in files() {
        match fs::metadata(&path) {
            Ok(meta) => {
                if let Ok(mtime) = meta.modified()
                    && mtime != SystemTime::UNIX_EPOCH
                    && newest.is_none_or(|current| mtime > current)
                {
                    newest = Some(mtime);
                }
            }
            Err(err) => last_err = Some(format!("stat {path}: {}", go_err(&err))),
        }
    }
    let Some(newest) = newest else {
        return last_err.map_or(Ok(()), Err);
    };
    if SystemTime::now()
        .duration_since(newest)
        .is_ok_and(|elapsed| elapsed > TIMEOUT)
    {
        eprintln!("over 90 seconds since last connection");
        return Err("unhealthy".into());
    }
    Ok(())
}

/// Port of `Update`. Writes the first candidate that is writable.
pub fn update() -> Result<(), String> {
    let mut last_err = None;
    for path in files() {
        match update_health_file(path.clone()) {
            Ok(()) => {
                let mut state = state();
                if !state.written.contains(&path) {
                    state.written.push(path);
                }
                return Ok(());
            }
            Err(err) => last_err = Some(err),
        }
    }
    last_err.map_or(Ok(()), Err)
}

/// Port of `CleanUp`. Removes only candidates this process wrote; a missing file is not an error.
pub fn clean_up() -> Result<(), String> {
    let mut state = state();
    while !state.written.is_empty() {
        let path = state.written[0].clone();
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(format!("remove {path}: {}", go_err(&err))),
        }
        state.written.remove(0);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static LOCK: Mutex<()> = Mutex::new(());
    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    struct Override {
        _lock: std::sync::MutexGuard<'static, ()>,
        files: Option<Vec<String>>,
        written: Vec<String>,
    }

    impl Drop for Override {
        fn drop(&mut self) {
            let mut state = state();
            state.files = self.files.take();
            state.written = std::mem::take(&mut self.written);
        }
    }

    fn use_files(paths: &[String]) -> Override {
        let lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = state();
        let guard = Override {
            _lock: lock,
            files: state.files.take(),
            written: std::mem::take(&mut state.written),
        };
        state.files = Some(paths.to_vec());
        guard
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "beszel_health_test_{}_{}_{name}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn s(path: &Path) -> String {
        path.to_string_lossy().into_owned()
    }

    fn set_mtime(path: &Path, time: SystemTime) {
        File::options()
            .write(true)
            .open(path)
            .expect("open")
            .set_times(fs::FileTimes::new().set_modified(time))
            .expect("set mtime");
    }

    #[test]
    fn update_check_cleanup_roundtrip() {
        let dir = temp_dir("roundtrip");
        let file = dir.join("beszel_health");
        let _guard = use_files(&[s(&file)]);
        update().expect("Update");
        check().expect("Check");
        clean_up().expect("CleanUp");
        assert!(!file.exists());
        clean_up().expect("second CleanUp");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_fails_without_file_and_when_stale() {
        let dir = temp_dir("stale");
        let file = dir.join("beszel_health");
        let _guard = use_files(&[s(&file)]);
        let err = check().expect_err("missing file");
        assert!(err.contains("no such file or directory"), "{err}");
        update().expect("Update");
        let stale = SystemTime::now() - Duration::from_secs(120);
        set_mtime(&file, stale);
        assert_eq!(check().expect_err("stale"), "unhealthy");
        assert_eq!(
            fs::metadata(&file)
                .expect("stat")
                .modified()
                .expect("mtime"),
            stale
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fallback_and_newest_candidate() {
        let dir = temp_dir("fallback");
        let missing = dir.join("missing-dir").join("beszel_health");
        let fresh = dir.join("beszel_health");
        let stale = dir.join("stale");
        fs::write(&stale, b"").expect("write stale");
        set_mtime(&stale, SystemTime::now() - Duration::from_secs(3600));
        let _guard = use_files(&[s(&missing), s(&fresh), s(&stale)]);
        update().expect("Update");
        assert!(!missing.exists() && fresh.exists());
        check().expect("Check uses newest file");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleanup_skips_unwritten_and_other_files() {
        let dir = temp_dir("cleanup");
        let ours = dir.join("shm_beszel_health");
        let other = dir.join("tmp_beszel_health");
        let unwritten = dir.join("unwritable");
        fs::create_dir_all(unwritten.join("child")).expect("dir");
        fs::write(&other, b"").expect("other");
        let _guard = use_files(&[s(&ours), s(&other), s(&unwritten)]);
        update().expect("Update");
        clean_up().expect("CleanUp");
        assert!(!ours.exists() && other.exists() && unwritten.is_dir());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleanup_removes_every_file_it_wrote() {
        let dir = temp_dir("every");
        let preferred_dir = dir.join("shm");
        let preferred = preferred_dir.join("beszel_health");
        let fallback = dir.join("beszel_health");
        let _guard = use_files(&[s(&preferred), s(&fallback)]);
        update().expect("Update");
        assert!(fallback.exists());
        fs::create_dir(&preferred_dir).expect("dir");
        update().expect("second Update");
        assert!(preferred.exists());
        clean_up().expect("CleanUp");
        assert!(!preferred.exists() && !fallback.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn get_health_file_paths_does_not_write() {
        let dir = temp_dir("paths");
        let paths = get_health_file_paths(s(&dir));
        if cfg!(target_os = "linux") {
            assert_eq!(paths[0], s(&dir.join("beszel_health")));
        }
        assert!(!dir.join("beszel_health").exists());
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn zero_mtime_is_treated_as_unset_like_go_zero_time() {
        let dir = temp_dir("zero-mtime");
        let file = dir.join("beszel_health");
        fs::write(&file, b"").expect("write");
        set_mtime(&file, SystemTime::UNIX_EPOCH);
        let _guard = use_files(&[s(&file)]);
        // Go's Check leaves `newest` as the zero Time when the only file has
        // the zero mtime, so it returns the (nil) stat error => healthy.
        check().expect("zero mtime is treated as unset");
        let _ = fs::remove_dir_all(&dir);
    }
}
