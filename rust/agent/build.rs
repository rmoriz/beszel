use std::path::{Path, PathBuf};

fn collect_files(dir: &Path, base: &Path, out: &mut Vec<(String, PathBuf)>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, base, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(base)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
    Ok(())
}

fn main() {
    println!("cargo:rerun-if-changed=../../agent/lhm/beszel_lhm.csproj");
    println!("cargo:rerun-if-changed=build.rs");
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let dest = out_dir.join("lhm_assets.rs");
    let mut source = String::from("pub static LHM_ASSETS: &[(&str, &[u8])] = &[\n");
    let helper_dir = PathBuf::from("../../agent/lhm/bin/Release/net48");
    if target_os == "windows" {
        println!("cargo:rerun-if-changed={}", helper_dir.display());
        if helper_dir.is_dir() {
            let mut files = Vec::new();
            if collect_files(&helper_dir, &helper_dir, &mut files).is_ok() {
                files.sort_by(|a, b| a.0.cmp(&b.0));
                for (name, path) in files {
                    println!("cargo:rerun-if-changed={}", path.display());
                    source.push_str(&format!(
                        "    ({name:?}, include_bytes!({path:?})),\n",
                        name = name,
                        path = path.canonicalize().unwrap_or(path),
                    ));
                }
            }
        } else {
            println!(
                "cargo:warning=Windows LHM helper not built; run `dotnet build -c Release agent/lhm/beszel_lhm.csproj` before building for embedded sensors"
            );
        }
    }
    source.push_str("];\n");
    std::fs::write(dest, source).expect("write lhm_assets.rs");
}
