//! OpenBSD/BSD fallback parsers for hosts where sysinfo has no native backend.
#![allow(dead_code)]

#[cfg(target_os = "openbsd")]
use std::time::Duration;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct OpenBsdMetrics {
    pub cpu_pct: f64,
    pub memory_total: u64,
    pub memory_used: u64,
    pub memory_free: u64,
    pub load: [f64; 3],
}

/// Parse OpenBSD `top -b -n 1` output. CPU states use decimal percentages and
/// memory may be reported in K/M/G units.
pub fn parse_openbsd_top(text: &str) -> OpenBsdMetrics {
    let mut metrics = OpenBsdMetrics::default();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("CPU states:") {
            let mut busy = 0.0;
            for part in line.trim_start_matches("CPU states:").split(',') {
                let part = part.trim();
                let Some(value) = part.split('%').next() else {
                    continue;
                };
                let Ok(pct) = value.trim().parse::<f64>() else {
                    continue;
                };
                if !part.ends_with("idle") {
                    busy += pct;
                }
            }
            metrics.cpu_pct = busy.clamp(0.0, 100.0);
        } else if line.starts_with("Memory:") {
            // Example: "Memory: Real: 123M/456M act ..." (first Wired: ... on some versions)
            let rest = line.trim_start_matches("Memory:").trim();
            if let Some(real) = rest.split_whitespace().find(|w| w.contains('/'))
                && let Some((used, total)) = real.split_once('/')
            {
                metrics.memory_used = parse_openbsd_size(used).unwrap_or(0);
                metrics.memory_total = parse_openbsd_size(total).unwrap_or(0);
                metrics.memory_free = metrics.memory_total.saturating_sub(metrics.memory_used);
            }
        } else if line.starts_with("load averages:") {
            let rest = line.trim_start_matches("load averages:").trim();
            let values: Vec<f64> = rest
                .split_whitespace()
                .filter_map(|v| v.parse::<f64>().ok())
                .take(3)
                .collect();
            if values.len() == 3 {
                metrics.load = [values[0], values[1], values[2]];
            }
        }
    }
    metrics
}

pub fn parse_openbsd_size(raw: &str) -> Option<u64> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let (num, mult) = match raw.chars().last()? {
        'K' | 'k' => (&raw[..raw.len() - 1], 1024u64),
        'M' | 'm' => (&raw[..raw.len() - 1], 1024u64 * 1024),
        'G' | 'g' => (&raw[..raw.len() - 1], 1024u64 * 1024 * 1024),
        _ => (raw, 1),
    };
    num.trim()
        .parse::<f64>()
        .ok()
        .map(|v| (v * mult as f64) as u64)
}

#[cfg(target_os = "openbsd")]
pub fn collect_default() -> Option<OpenBsdMetrics> {
    // SPAWNS: OpenBSD top snapshot for CPU/memory/load fallback
    let handle = duct::cmd("top", ["-b", "-n", "1"])
        .stdout_capture()
        .stderr_null()
        .unchecked()
        .start()
        .ok()?;
    let output = match handle.wait_timeout(Duration::from_secs(4)) {
        Ok(Some(output)) => output.clone(),
        _ => {
            let _ = handle.kill();
            handle.wait().ok()?.clone()
        }
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let metrics = parse_openbsd_top(&text);
    if metrics.memory_total > 0 || metrics.cpu_pct > 0.0 {
        Some(metrics)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_openbsd_top_and_sizes() {
        let text = "load averages: 0.42 0.30 0.25\nCPU states: 12.5% user, 0.0% nice, 3.5% system, 1.0% interrupt, 83.0% idle\nMemory: Real: 4096M/16384M act 1024M inact 512M wired 2048M free\n";
        let m = parse_openbsd_top(text);
        assert!((m.cpu_pct - 17.0).abs() < 0.01);
        assert_eq!(m.memory_used, 4096 * 1024 * 1024);
        assert_eq!(m.memory_total, 16384 * 1024 * 1024);
        assert_eq!(m.memory_free, 12288 * 1024 * 1024);
        assert_eq!(m.load, [0.42, 0.30, 0.25]);
        assert_eq!(parse_openbsd_size("512K"), Some(512 * 1024));
        assert_eq!(parse_openbsd_size("1.5G"), Some(1610612736));
        assert_eq!(parse_openbsd_size("bad"), None);
    }
}
