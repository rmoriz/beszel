//! Agent self-update helpers.

use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

const VERSION: &str = crate::VERSION;

const COLOR_YELLOW: &str = "\x1b[33m";
const COLOR_GREEN: &str = "\x1b[32m";
const COLOR_CYAN: &str = "\x1b[36m";
const COLOR_GRAY: &str = "\x1b[90m";
const COLOR_RESET: &str = "\x1b[0m";

fn color_print(color: &str, text: &str) {
    println!("{color}{text}{COLOR_RESET}");
}

fn color_printf(color: &str, text: &str) {
    println!("{color}{text}{COLOR_RESET}");
}

fn parse_version(v: &str) -> Vec<i64> {
    v.trim_start_matches('v')
        .split(['.', '-', '+'])
        .map(|p| {
            p.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse::<i64>()
                .unwrap_or(0)
        })
        .collect()
}

fn version_gt(a: &str, b: &str) -> bool {
    let pa = parse_version(a);
    let pb = parse_version(b);
    for i in 0..pa.len().max(pb.len()) {
        let x = pa.get(i).copied().unwrap_or(0);
        let y = pb.get(i).copied().unwrap_or(0);
        if x != y {
            return x > y;
        }
    }
    false
}

fn archive_suffix(binary: &str, os: &str, arch: &str) -> String {
    let arch = match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    if os == "windows" {
        return format!("{binary}_{os}_{arch}.zip");
    }
    if binary == "beszel-agent" && os == "linux" && arch == "amd64" {
        for path in [
            "/lib64/ld-linux-x86-64.so.2",
            "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
            "/lib/ld-linux-x86-64.so.2",
        ] {
            if Path::new(path).exists() {
                return format!("{binary}_{os}_{arch}_glibc.tar.gz");
            }
        }
    }
    format!("{binary}_{os}_{arch}.tar.gz")
}

fn goos() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

fn safe_join(dest: &Path, name: &str) -> Result<PathBuf, String> {
    let path = Path::new(name);
    if path.is_absolute()
        || path.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(format!("invalid file path: {name:?}"));
    }
    Ok(dest.join(path))
}

fn extract_tar_gz(src: &Path, dest: &Path) -> Result<(), String> {
    let file = std::fs::File::open(src).map_err(|e| e.to_string())?;
    let gz = flate2::read::GzDecoder::new(file);
    let mut archive = tar::Archive::new(gz);
    for entry in archive.entries().map_err(|e| e.to_string())? {
        let mut entry = entry.map_err(|e| e.to_string())?;
        let name = entry
            .path()
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .to_string();
        let path = safe_join(dest, &name)?;
        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            std::fs::create_dir_all(&path).map_err(|e| e.to_string())?;
            continue;
        }
        if !entry_type.is_file() {
            continue;
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut out = std::fs::File::create(&path).map_err(|e| e.to_string())?;
        std::io::copy(&mut entry, &mut out).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn extract_zip(src: &Path, dest: &Path) -> Result<(), String> {
    let file = std::fs::File::open(src).map_err(|e| e.to_string())?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| e.to_string())?;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| e.to_string())?;
        let name = entry.name().map_err(|e| e.to_string())?.to_string();
        let path = safe_join(dest, &name)?;
        if entry.is_dir() {
            std::fs::create_dir_all(&path).map_err(|e| e.to_string())?;
            continue;
        }
        if entry
            .unix_mode()
            .is_some_and(|m| (m & 0o170000) != 0 && (m & 0o170000) != 0o100000)
        {
            continue;
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut out = std::fs::File::create(&path).map_err(|e| e.to_string())?;
        std::io::copy(&mut entry, &mut out).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn extract(src: &Path, dest: &Path) -> Result<(), String> {
    if src.to_string_lossy().ends_with(".tar.gz") {
        extract_tar_gz(src, dest)
    } else {
        extract_zip(src, dest)
    }
}

fn verify_sha256(path: &Path, digest: &str) -> Result<(), String> {
    let Some((algorithm, expected)) = digest.split_once(':') else {
        return Err(format!("invalid release digest {digest:?}"));
    };
    if !algorithm.eq_ignore_ascii_case("sha256") || expected.is_empty() {
        return Err(format!(
            "unsupported release digest algorithm {algorithm:?}"
        ));
    }
    use sha2::{Digest, Sha256};
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    hasher.update(&data);
    let actual: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(format!(
            "release checksum mismatch: expected {expected}, got {actual}"
        ));
    }
    Ok(())
}

pub async fn run_update(use_mirror: bool) -> Result<(), String> {
    color_print(COLOR_YELLOW, "Fetching release information...");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .user_agent(format!("beszel/{VERSION}"))
        .build()
        .map_err(|e| e.to_string())?;
    let api_url = if use_mirror {
        "https://gh.beszel.dev/repos/henrygd/beszel/releases/latest?api=true".to_string()
    } else {
        "https://api.github.com/repos/henrygd/beszel/releases/latest".to_string()
    };
    if use_mirror {
        color_print(COLOR_YELLOW, "Using mirror for update.");
    }
    let resp = client
        .get(&api_url)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let text = resp.text().await.map_err(|e| e.to_string())?;
    if status >= 400 {
        return Err(format!(
            "({status}) failed to fetch latest releases:\n{text}"
        ));
    }
    let release: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let tag = release
        .get("tag_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if !version_gt(&tag, VERSION) {
        color_printf(
            COLOR_GREEN,
            &format!("You already have the latest version {VERSION}."),
        );
        return Ok(());
    }
    let suffix = archive_suffix("beszel-agent", goos(), std::env::consts::ARCH);
    let assets = release
        .get("assets")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let asset = assets
        .iter()
        .find(|a| {
            a.get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| n.ends_with(&suffix))
        })
        .ok_or_else(|| format!("missing asset containing {suffix}"))?;
    let asset_name = asset
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let download_url = asset
        .get("browser_download_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let digest = asset
        .get("digest")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let data_dir = crate::find_data_dir()
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    std::fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;
    let unique = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let release_dir = data_dir.join(format!(".beszel_update-{unique}"));
    std::fs::create_dir_all(&release_dir).map_err(|e| e.to_string())?;
    let cleanup_dir = release_dir.clone();
    let result = async {
        color_printf(COLOR_YELLOW, &format!("Downloading {asset_name}..."));
        let download_url = if use_mirror {
            download_url.replacen("github.com", "gh.beszel.dev", 1)
        } else {
            download_url
        };
        let bytes = client
            .get(&download_url)
            .send()
            .await
            .map_err(|e| e.to_string())?
            .error_for_status()
            .map_err(|e| e.to_string())?
            .bytes()
            .await
            .map_err(|e| e.to_string())?;
        let asset_path = safe_join(&release_dir, &asset_name)?;
        if let Some(parent) = asset_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(&asset_path, &bytes).map_err(|e| e.to_string())?;
        color_print(COLOR_YELLOW, "Verifying checksum...");
        verify_sha256(&asset_path, &digest)?;
        color_printf(COLOR_YELLOW, &format!("Extracting {asset_name}..."));
        let extract_dir = release_dir.join("extracted");
        extract(&asset_path, &extract_dir)?;
        color_print(COLOR_YELLOW, "Replacing the executable...");
        let old_exec = std::env::current_exe().map_err(|e| e.to_string())?;
        let renamed_old = PathBuf::from(format!("{}.old", old_exec.display()));
        let mut new_exec = extract_dir.join("beszel-agent");
        if !new_exec.exists() {
            new_exec = extract_dir.join("beszel-agent.exe");
        }
        if !new_exec.exists() {
            return Err(
                "the executable in the extracted path is missing or it is inaccessible".to_string(),
            );
        }
        std::fs::rename(&old_exec, &renamed_old)
            .map_err(|e| format!("failed to rename the current executable: {e}"))?;
        if let Err(err) = std::fs::rename(&new_exec, &old_exec) {
            if err.raw_os_error() == Some(18) {
                // EXDEV: cross-device link
                if let Err(copy_err) = std::fs::copy(&new_exec, &old_exec) {
                    let _ = std::fs::rename(&renamed_old, &old_exec);
                    return Err(format!("failed replacing the executable: {copy_err}"));
                }
            } else {
                let _ = std::fs::rename(&renamed_old, &old_exec);
                return Err(format!("failed replacing the executable: {err}"));
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&old_exec, std::fs::Permissions::from_mode(0o755));
        }
        let _ = std::fs::remove_file(&renamed_old);
        color_print(COLOR_GRAY, "---");
        color_print(COLOR_GREEN, "Update completed successfully!");
        if let Some(body) = release.get("body").and_then(Value::as_str) {
            let notes = body
                .replace(
                    "> _To update the prebuilt executable you can run `./beszel update`._",
                    "",
                )
                .trim()
                .to_string();
            if !notes.is_empty() {
                println!();
                color_print(COLOR_CYAN, &notes);
                println!();
            }
        }
        handle_selinux_context(&old_exec.to_string_lossy());
        if let Err(err) = restart_service(&old_exec) {
            eprintln!("Warning: failed to restart service: {err}");
            eprintln!("Please restart the service manually.");
        }
        Ok::<(), String>(())
    }
    .await;
    let _ = std::fs::remove_dir_all(&cleanup_dir);
    let _ = std::io::stdout().flush();
    result
}

fn restart_service(_exe: &Path) -> Result<(), String> {
    if Path::new("/run/systemd/system").exists() {
        // SPAWNS: agent updater checks/restarts the systemd service like Go
        let status = duct::cmd("systemctl", ["is-active", "beszel-agent.service"])
            .stdout_null()
            .stderr_null()
            .run();
        if status.is_ok() {
            println!("\x1b[33mRestarting beszel-agent.service via systemd…\x1b[0m");
            // SPAWNS: agent updater restarts the systemd service like Go
            duct::cmd("systemctl", ["restart", "beszel-agent.service"])
                .run()
                .map_err(|e| e.to_string())?;
            println!("\x1b[32mService restarted successfully\x1b[0m");
            return Ok(());
        }
    }
    println!(
        "\x1b[33mNo supported init system detected; please restart manually if needed.\x1b[0m"
    );
    Ok(())
}

fn handle_selinux_context(path: &str) {
    if !cfg!(target_os = "linux") {
        return;
    }
    // SPAWNS: original ghupdate runs getenforce
    let Ok(state) = duct::cmd("getenforce", &[] as &[&str]).stderr_null().read() else {
        return;
    };
    if state.trim() == "Disabled" {
        return;
    }
    println!("\x1b[33mSELinux is enabled; applying context…\x1b[0m");
    // SPAWNS: original ghupdate applies SELinux fcontext via semanage
    let ok = duct::cmd("semanage", ["fcontext", "-a", "-t", "bin_t", path])
        .stderr_null()
        .run()
        .is_ok()
        || duct::cmd("semanage", ["fcontext", "-m", "-t", "bin_t", path])
            .stderr_null()
            .run()
            .is_ok();
    // SPAWNS: original ghupdate restores SELinux context
    if ok
        && duct::cmd("restorecon", ["-v", path])
            .stderr_null()
            .run()
            .is_ok()
    {
        return;
    }
    // SPAWNS: original ghupdate falls back to chcon for SELinux context
    if let Err(err) = duct::cmd("chcon", ["-t", "bin_t", path])
        .stderr_null()
        .run()
    {
        eprintln!("Warning: SELinux context handling: {err}");
    }
}
