//! Download smartctl.exe for embedding in Windows agent builds
//! (`agent/tools/fetchsmartctl/main.go`).

use sha1::Sha1;
use sha2::{Digest, Sha256};

fn normalize_sha(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn hash_bytes(algo: &str, data: &[u8]) -> String {
    match algo {
        "sha1" => {
            let mut hasher = Sha1::new();
            hasher.update(data);
            hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        }
        _ => {
            let mut hasher = Sha256::new();
            hasher.update(data);
            hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        }
    }
}

fn validate_checksum(data: &[u8], expected: &str) -> Result<(), String> {
    let clean = normalize_sha(expected);
    if clean.is_empty() {
        return Ok(());
    }
    let algo = match clean.len() {
        40 => "sha1",
        64 => "sha256",
        n => {
            return Err(format!(
                "unsupported hash length: {n} (expected 40 for SHA1 or 64 for SHA256)"
            ));
        }
    };
    let actual = hash_bytes(algo, data);
    if actual != clean {
        return Err(format!("hash mismatch: got {actual} want {clean}"));
    }
    Ok(())
}

fn flag(args: &[String], name: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == name {
            return args.get(i + 1).cloned();
        }
        if let Some(rest) = arg.strip_prefix(&format!("{name}=")) {
            return Some(rest.to_string());
        }
        i += 1;
    }
    None
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let Some(url) = flag(&args, "-url").or_else(|| flag(&args, "--url")) else {
        eprintln!("-url and -out are required");
        std::process::exit(1);
    };
    let Some(out) = flag(&args, "-out").or_else(|| flag(&args, "--out")) else {
        eprintln!("-url and -out are required");
        std::process::exit(1);
    };
    if url.is_empty() || out.is_empty() {
        eprintln!("-url and -out are required");
        std::process::exit(1);
    }
    let force = has_flag(&args, "-force") || has_flag(&args, "--force");
    if !force
        && let Ok(meta) = std::fs::metadata(&out)
        && meta.len() > 0
    {
        println!("smartctl.exe already present, skipping download");
        return;
    }
    let sha = flag(&args, "-sha")
        .or_else(|| flag(&args, "--sha"))
        .unwrap_or_default();
    if let Err(err) = download(&url, &out, &sha).await {
        eprintln!("download failed: {err}");
        std::process::exit(1);
    }
}

async fn download(url: &str, dest: &str, sha: &str) -> Result<(), String> {
    if let Some(parent) = std::path::Path::new(dest).parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("create dir: {e}"))?;
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .user_agent("beszel-fetchsmartctl/1.0")
        .build()
        .map_err(|e| e.to_string())?;
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("http get: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("unexpected HTTP status: {}", response.status()));
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|e| format!("read body: {e}"))?;
    validate_checksum(&bytes, sha)?;
    let tmp = format!("{dest}.tmp");
    let write_result = (|| -> Result<(), String> {
        std::fs::write(&tmp, &bytes).map_err(|e| format!("write tmp: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("chmod: {e}"))?;
        }
        std::fs::rename(&tmp, dest).map_err(|e| format!("rename: {e}"))
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_result?;
    println!("smartctl.exe downloaded to {dest}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_sha1_and_sha256() {
        let data = b"smartctl";
        let sha1 = "a1b2c3";
        assert!(validate_checksum(data, sha1).is_err());
        let actual_sha1 = hash_bytes("sha1", data);
        assert_eq!(actual_sha1.len(), 40);
        validate_checksum(data, &actual_sha1.to_uppercase()).unwrap();
        let actual_sha256 = hash_bytes("sha256", data);
        assert_eq!(actual_sha256.len(), 64);
        validate_checksum(data, &actual_sha256).unwrap();
        assert!(validate_checksum(data, &actual_sha256[..60]).is_err());
        assert!(validate_checksum(data, "").is_ok());
    }
}
