//! Shared date, id and cutoff helpers.

use chrono::{DateTime, Utc};
use rand::Rng;

const ID_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

/// Format a time as PocketBase's `DefaultDateLayout` (`2006-01-02 15:04:05.000Z`).
pub fn format_pb_date(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%d %H:%M:%S%.3fZ").to_string()
}

/// Generate a 15-character lowercase alphanumeric PocketBase record ID.
pub(crate) fn generate_id() -> String {
    let mut rng = rand::rng();
    let mut out = String::with_capacity(15);
    for _ in 0..15 {
        let idx = rng.random_range(0..ID_ALPHABET.len());
        out.push(char::from(ID_ALPHABET[idx]));
    }
    out
}

/// Value bound for a `created` comparison, which depends on the table's storage format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CreatedTimeField {
    Text(String),
    Integer(i64),
}

/// The value to bind for a `created` comparison. `network_monitor_stats` stores
/// created as a Unix timestamp in milliseconds, other stats tables as PocketBase dates.
pub(crate) fn get_created_time_field(
    collection_name: &str,
    period: DateTime<Utc>,
) -> CreatedTimeField {
    if collection_name == "network_monitor_stats" {
        CreatedTimeField::Integer(period.timestamp_millis())
    } else {
        CreatedTimeField::Text(format_pb_date(period))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn pb_date_layout_matches_go() {
        let dt = Utc.with_ymd_and_hms(2026, 2, 1, 10, 0, 0).unwrap();
        assert_eq!(format_pb_date(dt), "2026-02-01 10:00:00.000Z");
        let dt = dt + chrono::Duration::milliseconds(123);
        assert_eq!(format_pb_date(dt), "2026-02-01 10:00:00.123Z");
    }

    #[test]
    fn created_time_field_uses_millis_for_monitor_stats() {
        let dt = Utc.with_ymd_and_hms(2026, 2, 1, 10, 0, 0).unwrap();
        assert_eq!(
            get_created_time_field("network_monitor_stats", dt),
            CreatedTimeField::Integer(dt.timestamp_millis())
        );
        assert_eq!(
            get_created_time_field("system_stats", dt),
            CreatedTimeField::Text("2026-02-01 10:00:00.000Z".to_string())
        );
        assert_eq!(
            get_created_time_field("container_stats", dt),
            CreatedTimeField::Text("2026-02-01 10:00:00.000Z".to_string())
        );
        assert_eq!(
            get_created_time_field("pve_stats", dt),
            CreatedTimeField::Text("2026-02-01 10:00:00.000Z".to_string())
        );
    }

    #[test]
    fn generated_ids_are_15_lowercase_alphanumeric() {
        let id = generate_id();
        assert_eq!(id.len(), 15);
        assert!(
            id.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        );
    }
}
