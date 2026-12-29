//! Beszel monitoring agent (native Rust port).

mod bsd;
mod btrfs;
mod cbor;
mod collector;
mod disk;
mod docker;
mod gpu;
mod linux_stats;
mod monitor;
mod package_updates;
mod proxmox;
mod runtime;
mod sensors;
mod smart;
mod storage_pools;
mod systemd;
mod update;
mod wifi;

use std::path::Path;

const APP_NAME: &str = "beszel";
const VERSION: &str = "0.21.2";

fn get_env(key: &str) -> Option<String> {
    let prefixed = format!("BESZEL_AGENT_{key}");
    std::env::var(prefixed)
        .ok()
        .or_else(|| std::env::var(key).ok())
}

fn looks_like_inline_key(value: &str) -> bool {
    value.contains("ssh-") || value.contains("ecdsa-") || value.contains("sk-")
}

fn parse_flag_args(args: &[String]) -> Vec<String> {
    // Backwards compatibility: single-dash long flags become double-dash.
    let mut out = Vec::with_capacity(args.len());
    for (idx, arg) in args.iter().enumerate() {
        if idx == 0 {
            out.push(arg.clone());
            continue;
        }
        let mut converted = arg.clone();
        for flag in ["key", "listen", "url", "token"] {
            let single = format!("-{flag}");
            let double = format!("--{flag}");
            if arg == &single {
                converted = double.clone();
                break;
            }
            if let Some(rest) = arg.strip_prefix(&format!("{single}=")) {
                converted = format!("{double}={rest}");
                break;
            }
        }
        out.push(converted);
    }
    out
}

fn flag_value(args: &[String], long: &str, short: Option<&str>) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == long || short.is_some_and(|s| arg == s) {
            return args.get(i + 1).cloned();
        }
        if let Some(rest) = arg.strip_prefix(&format!("{long}=")) {
            return Some(rest.to_string());
        }
        if let Some(s) = short
            && let Some(rest) = arg.strip_prefix(&format!("{s}="))
        {
            return Some(rest.to_string());
        }
        i += 1;
    }
    None
}

fn has_flag(args: &[String], long: &str, short: Option<&str>) -> bool {
    args.iter()
        .any(|a| a == long || short.is_some_and(|s| a == s))
}

fn usage() {
    println!(
        "Usage: {} [command] [flags]",
        std::env::args().next().unwrap_or_else(|| APP_NAME.into())
    );
    println!();
    println!("Commands:");
    println!("  fingerprint  View or reset the agent fingerprint");
    println!("  health       Check if the agent is running");
    println!("  update       Update to the latest version");
    println!();
    println!("Flags:");
    println!(
        "  -k, --key string       Public key(s) for SSH authentication: inline key material or path to a key file"
    );
    println!("  -l, --listen string    Address or port to listen on");
    println!("  -u, --url string       URL of the Beszel hub");
    println!("  -t, --token string     Token to use for authentication");
    println!("  -c, --china-mirrors    Use mirror for update (gh.beszel.dev) instead of GitHub");
    println!("  -v, --version          Show version information");
    println!("  -h, --help             Show this help message");
}

fn fingerprint_usage() {
    println!(
        "Usage: {} fingerprint [view|reset]\n\nCommands:\n  view   Print fingerprint (default)\n  reset  Reset saved fingerprint",
        std::env::args().next().unwrap_or_else(|| APP_NAME.into())
    );
}

pub(crate) fn find_data_dir() -> Result<String, String> {
    fn directory_exists(path: &str) -> bool {
        std::fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false)
    }
    fn is_writable(path: &str) -> bool {
        let test = Path::new(path).join(".write-test");
        match std::fs::File::create(&test) {
            Ok(_) => {
                let _ = std::fs::remove_file(&test);
                true
            }
            Err(_) => false,
        }
    }
    let mut dirs: Vec<String> = Vec::new();
    if let Some(dir) = get_env("DATA_DIR")
        && !dir.is_empty()
    {
        dirs.push(dir);
    }
    if cfg!(windows) {
        if let Some(appdata) = std::env::var("APPDATA").ok().filter(|s| !s.is_empty()) {
            dirs.push(
                Path::new(&appdata)
                    .join("beszel-agent")
                    .to_string_lossy()
                    .to_string(),
            );
        }
        if let Some(local) = std::env::var("LOCALAPPDATA").ok().filter(|s| !s.is_empty()) {
            dirs.push(
                Path::new(&local)
                    .join("beszel-agent")
                    .to_string_lossy()
                    .to_string(),
            );
        }
    } else {
        dirs.push("/var/lib/beszel-agent".to_string());
        if let Some(home) = std::env::var("HOME").ok().filter(|s| !s.is_empty()) {
            dirs.push(
                Path::new(&home)
                    .join(".config")
                    .join("beszel")
                    .to_string_lossy()
                    .to_string(),
            );
        }
    }
    for dir in &dirs {
        if directory_exists(dir) && is_writable(dir) {
            return Ok(dir.clone());
        }
    }
    for dir in &dirs {
        if !directory_exists(dir) && std::fs::create_dir_all(dir).is_ok() && is_writable(dir) {
            return Ok(dir.clone());
        }
    }
    Err("data directory not found".to_string())
}

fn handle_fingerprint(args: &[String]) -> i32 {
    let sub = args.get(2).map(String::as_str).unwrap_or("");
    match sub {
        "" | "view" => {
            let data_dir = find_data_dir().unwrap_or_default();
            let fingerprint =
                agent_core_rs::port::get_fingerprint(data_dir, String::new(), String::new())
                    .unwrap_or_default();
            println!("{fingerprint}");
            0
        }
        "help" | "-h" | "--help" => {
            fingerprint_usage();
            0
        }
        "reset" => {
            let data_dir = match find_data_dir() {
                Ok(d) => d,
                Err(err) => {
                    eprintln!("{err}");
                    return 1;
                }
            };
            if let Err(err) = agent_core_rs::port::delete_fingerprint(data_dir) {
                eprintln!("{err}");
                return 1;
            }
            println!("Fingerprint reset. A new one will be generated on next start.");
            0
        }
        other => {
            eprintln!("Unknown command: \"{other}\"\n");
            fingerprint_usage();
            1
        }
    }
}

#[tokio::main]
async fn main() {
    let args = parse_flag_args(&std::env::args().collect::<Vec<_>>());
    let subcommand = args.get(1).map(String::as_str).unwrap_or("");
    match subcommand {
        "health" => {
            if let Err(err) = health_rs::port::check() {
                eprintln!("{err}");
                std::process::exit(1);
            }
            print!("ok");
            return;
        }
        "fingerprint" => {
            let code = handle_fingerprint(&args);
            if code != 0 {
                std::process::exit(code);
            }
            return;
        }
        _ => {}
    }
    if has_flag(&args, "--version", Some("-v")) {
        println!("{APP_NAME}-agent {VERSION}");
        return;
    }
    if has_flag(&args, "--help", Some("-h")) || subcommand == "help" {
        usage();
        return;
    }
    if subcommand == "update" {
        let mirror = has_flag(&args, "--china-mirrors", Some("-c"));
        if let Err(err) = update::run_update(mirror).await {
            eprintln!("{err}");
            std::process::exit(1);
        }
        return;
    }
    let key = flag_value(&args, "--key", Some("-k"));
    let listen = flag_value(&args, "--listen", Some("-l"));
    let hub_url = flag_value(&args, "--url", Some("-u"));
    let token = flag_value(&args, "--token", Some("-t"));
    if let Some(url) = &hub_url {
        unsafe { std::env::set_var("HUB_URL", url) };
    }
    if let Some(token) = &token {
        unsafe { std::env::set_var("TOKEN", token) };
    }
    let listen_value = listen.unwrap_or_default();
    let addr = agent_core_rs::port::get_address(listen_value.clone()).unwrap_or_default();
    let network = agent_core_rs::port::get_network(addr.clone()).unwrap_or_default();
    let key_value = key.or_else(|| get_env("KEY"));
    let key_file = get_env("KEY_FILE");
    if key_value
        .as_deref()
        .map(|v| !looks_like_inline_key(v))
        .unwrap_or(true)
        && key_value.is_none()
        && key_file.is_none()
    {
        eprintln!(
            "no key provided: must set -key flag, KEY env var, or KEY_FILE env var. Use 'beszel-agent help' for usage"
        );
        std::process::exit(1);
    }
    let _ = (addr, network, key_file);
    if let Err(err) = runtime::run(key_value, listen_value, hub_url_opt(&args)).await {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

fn hub_url_opt(args: &[String]) -> Option<String> {
    flag_value(args, "--url", Some("-u"))
}
