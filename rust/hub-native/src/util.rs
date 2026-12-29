use std::collections::HashSet;

use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use rand::Rng;

pub const HUB_VERSION: &str = "0.21.2";
pub const ID_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

/// Look up an environment variable with the `BESZEL_HUB_` prefix first, then
/// the unprefixed name (PocketBase's `utils.GetEnv` behavior).
pub fn get_env(key: &str) -> Option<String> {
    let prefixed = format!("BESZEL_HUB_{key}");
    if let Ok(v) = std::env::var(&prefixed) {
        return Some(v);
    }
    std::env::var(key).ok()
}

/// Format a time as PocketBase's `DefaultDateLayout`.
pub fn format_pb_date(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%d %H:%M:%S%.3fZ").to_string()
}

pub fn now_pb_date() -> String {
    format_pb_date(Utc::now())
}

/// Parse a date supplied through the API into PocketBase's stored layout.
/// Returns an empty string when the input is empty or unparseable (PB stores
/// the zero date as `""`).
pub fn normalize_pb_date(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return String::new();
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S%.fZ") {
        return format_pb_date(Utc.from_utc_datetime(&dt));
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return format_pb_date(dt.with_timezone(&Utc));
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S") {
        return format_pb_date(Utc.from_utc_datetime(&dt));
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S") {
        return format_pb_date(Utc.from_utc_datetime(&dt));
    }
    String::new()
}

/// Random lowercase-alphanumeric PocketBase record ID.
pub fn random_id(len: usize) -> String {
    let mut rng = rand::rng();
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let idx = rng.random_range(0..ID_ALPHABET.len());
        out.push(ID_ALPHABET[idx] as char);
    }
    out
}

/// Random string from an arbitrary alphabet (used for token keys/secrets).
pub fn random_string(len: usize, alphabet: &[u8]) -> String {
    let mut rng = rand::rng();
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let idx = rng.random_range(0..alphabet.len());
        out.push(alphabet[idx] as char);
    }
    out
}

/// FNV-1a 32-bit hash formatted as lowercase hex, matching
/// `systems.MakeStableHashId`.
pub fn stable_hash_id(parts: &[&str]) -> String {
    let mut hash: u32 = 0x811c9dc5;
    for part in parts {
        for b in part.as_bytes() {
            hash ^= *b as u32;
            hash = hash.wrapping_mul(0x01000193);
        }
    }
    format!("{hash:x}")
}

/// Generate the deterministic network monitor ID, matching
/// `generateMonitorID` in `internal/hub/network_monitors.go`.
pub fn monitor_id(
    system_id: &str,
    target: &str,
    protocol: &str,
    port: i64,
    server: &str,
    ip_version: i64,
) -> String {
    let mut args: Vec<String> = vec![
        system_id.to_string(),
        target.to_string(),
        protocol.to_string(),
    ];
    if protocol == "tcp" {
        args.push(port.to_string());
    }
    if protocol == "dns" {
        args.push(server.to_string());
    }
    if ip_version != 0 {
        args.push(ip_version.to_string());
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let hash = stable_hash_id(&refs);
    if hash.len() < 6 {
        format!("{:0>6}", hash)
    } else {
        hash
    }
}

/// Go's `systems.NormalizeTags`: trim/collapse whitespace, drop empty tags and
/// case-insensitive duplicates (keep first spelling), reject >32 runes, commas
/// and more than 20 tags.
pub fn normalize_tags(tags: Vec<String>) -> Result<Vec<String>, (&'static str, &'static str)> {
    let mut normalized = Vec::with_capacity(tags.len());
    let mut seen: HashSet<String> = HashSet::new();
    for raw in tags {
        let tag = raw.split_whitespace().collect::<Vec<_>>().join(" ");
        if tag.is_empty() {
            continue;
        }
        if tag.chars().count() > 32 {
            return Err((
                "validation_tag_too_long",
                "Tags can have at most 32 characters.",
            ));
        }
        if tag.contains(',') {
            return Err(("validation_tag_comma", "Tags can't contain commas."));
        }
        let key = tag.to_lowercase();
        if seen.insert(key) {
            normalized.push(tag);
        }
    }
    if normalized.len() > 20 {
        return Err((
            "validation_too_many_tags",
            "Systems can have at most 20 tags.",
        ));
    }
    Ok(normalized)
}

/// A minimal JSON-string escaping helper used for HTML info injection.
pub fn json_quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv_hash_matches_go() {
        assert_eq!(
            monitor_id("testsystem00001", "10.0.0.1", "tcp", 443, "", 0),
            "be83a937"
        );
        assert_eq!(stable_hash_id(&["hello"]), "4f9f2cab");
    }

    #[test]
    fn pb_date_roundtrip() {
        assert_eq!(
            normalize_pb_date("2026-02-01 10:00:00.000Z"),
            "2026-02-01 10:00:00.000Z"
        );
        assert_eq!(
            normalize_pb_date("2026-02-01T10:00:00Z"),
            "2026-02-01 10:00:00.000Z"
        );
        assert_eq!(normalize_pb_date(""), "");
    }

    #[test]
    fn tags_normalized() {
        let tags = vec!["  web ".into(), "Web".into(), "eu   west".into(), "".into()];
        assert_eq!(
            normalize_tags(tags).unwrap(),
            vec!["web".to_string(), "eu west".to_string()]
        );
        assert!(normalize_tags(vec!["a,b".into()]).is_err());
        assert!(normalize_tags(vec!["a".repeat(33)]).is_err());
    }

    #[test]
    fn ids_have_requested_length() {
        assert_eq!(random_id(15).len(), 15);
        assert!(
            random_id(10)
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        );
    }
}
