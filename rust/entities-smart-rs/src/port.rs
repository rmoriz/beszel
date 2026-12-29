//! The Rust port of `internal/entities/smart/`.
//!
//! Ported from `internal/entities/smart/smart.go`.

#![forbid(unsafe_code)]

use serde_json::{Value, json};

/// Port of `ParseSmartRawValueString` (`internal/entities/smart/smart.go:242`).
///
/// Attempts to extract a numeric value from the raw value strings emitted by
/// smartctl, which sometimes include human-friendly annotations like
/// `"7344 (253d 8h)"` or `"0h+0m+0.000s"`.
pub fn parse_smart_raw_value_string(value: String) -> Result<Value, String> {
    // Go strings.TrimSpace trims the same Unicode White_Space set as str::trim.
    let value = value.trim();
    if value.is_empty() {
        return Ok(json!([0u64, false]));
    }

    if let Some(parsed) = parse_uint_base0(value) {
        return Ok(json!([parsed, true]));
    }

    if let Some(idx) = value.find('h')
        && idx > 0
    {
        let hours_part = value[..idx].trim();
        if !hours_part.is_empty()
            && let Some(parsed) = parse_float64(hours_part)
        {
            // Architecture pin: Go's float64->uint64 conversion is
            // implementation-dependent for negative, NaN, Inf and out-of-range values.
            // The recorded cases pin the host arm64 Go runtime semantics, where the
            // conversion saturates: negative/NaN -> 0; +Inf and values >= 2^64 -> MaxUint64.
            // (An amd64 Go build can convert out-of-range floats differently.)
            return Ok(json!([parsed as u64, true]));
        }
    }

    let bytes = value.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] < b'0' || bytes[i] > b'9' {
            i += 1;
            continue;
        }
        let mut end = i + 1;
        while end < bytes.len() && bytes[end] >= b'0' && bytes[end] <= b'9' {
            end += 1;
        }
        // ASCII digits always lie on UTF-8 character boundaries.
        if let Ok(parsed) = value[i..end].parse::<u64>() {
            return Ok(json!([parsed, true]));
        }
        // Mirrors Go's `i = end` inside the for loop followed by i++.
        i = end + 1;
    }

    Ok(json!([0u64, false]))
}

/// Go `strconv.ParseUint(s, 0, 64)`, returning `None` on any error.
fn parse_uint_base0(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    let mut base: u64 = 10;
    let mut body = s;
    if bytes[0] == b'0' {
        let second = bytes.get(1).map(|&b| b | 0x20);
        if bytes.len() >= 3 && second == Some(b'b') {
            base = 2;
            body = &s[2..];
        } else if bytes.len() >= 3 && second == Some(b'o') {
            base = 8;
            body = &s[2..];
        } else if bytes.len() >= 3 && second == Some(b'x') {
            base = 16;
            body = &s[2..];
        } else {
            base = 8;
            body = &s[1..];
        }
    }

    let max_val = u64::MAX;
    let cutoff = max_val / base + 1;
    let mut underscores = false;
    let mut n: u64 = 0;

    for &c in body.as_bytes() {
        if c == b'_' {
            underscores = true;
            continue;
        }
        let d: u64 = if c.is_ascii_digit() {
            (c - b'0') as u64
        } else {
            let lower = c | 0x20;
            if lower.is_ascii_lowercase() {
                (lower - b'a') as u64 + 10
            } else {
                return None;
            }
        };
        if d >= base {
            return None;
        }
        if n >= cutoff {
            return None;
        }
        n *= base;
        let n1 = n.wrapping_add(d);
        if n1 < n || n1 > max_val {
            return None;
        }
        n = n1;
    }

    if underscores && !underscore_ok(s) {
        return None;
    }
    Some(n)
}

/// Go `strconv.underscoreOK` from `internal/strconv/atoi.go`.
fn underscore_ok(s: &str) -> bool {
    let mut bytes = s.as_bytes();
    // Optional sign.
    if !bytes.is_empty() && (bytes[0] == b'-' || bytes[0] == b'+') {
        bytes = &bytes[1..];
    }

    // Optional base prefix.
    let mut hex = false;
    let mut i = 0usize;
    let mut saw = b'^';
    if bytes.len() >= 2 && bytes[0] == b'0' && {
        let l = bytes[1] | 0x20;
        l == b'b' || l == b'o' || l == b'x'
    } {
        i = 2;
        saw = b'0';
        hex = (bytes[1] | 0x20) == b'x';
    }

    while i < bytes.len() {
        let c = bytes[i];
        let is_digit = c.is_ascii_digit()
            || (hex && {
                let l = c | 0x20;
                l.is_ascii_lowercase() && l <= b'f'
            });
        if is_digit {
            saw = b'0';
        } else if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
        } else {
            if saw == b'_' {
                return false;
            }
            saw = b'!';
        }
        i += 1;
    }
    saw != b'_'
}

/// Go `strconv.ParseFloat(s, 64)` returning `Some` only when the error is nil.
fn parse_float64(s: &str) -> Option<f64> {
    if let Some(special) = parse_float_special(s) {
        return Some(special);
    }

    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut neg = false;
    if i >= bytes.len() {
        return None;
    }
    match bytes[i] {
        b'+' => i += 1,
        b'-' => {
            i += 1;
            neg = true;
        }
        _ => {}
    }

    let mut hex = false;
    if i + 2 < bytes.len() && bytes[i] == b'0' && (bytes[i + 1] | 0x20) == b'x' {
        hex = true;
        i += 2;
    }

    let mantissa_start = i;
    let mut sawdot = false;
    let mut sawdigits = false;
    let mut after_dot = false;
    let mut underscores = false;
    let mut frac_hex_digits: usize = 0;

    while i < bytes.len() {
        let c = bytes[i];
        if c == b'_' {
            underscores = true;
            i += 1;
            continue;
        }
        if c == b'.' {
            if sawdot {
                break;
            }
            sawdot = true;
            after_dot = true;
            i += 1;
            continue;
        }
        let is_digit = if c.is_ascii_digit() {
            true
        } else if hex {
            let l = c | 0x20;
            l.is_ascii_lowercase() && l <= b'f'
        } else {
            false
        };
        if is_digit {
            sawdigits = true;
            if hex && after_dot {
                frac_hex_digits += 1;
            }
            i += 1;
            continue;
        }
        break;
    }
    if !sawdigits {
        return None;
    }
    let mantissa_end = i;

    let exp_char = if hex { b'p' } else { b'e' };
    let mut exp_value: i64 = 0;
    if i < bytes.len() && (bytes[i] | 0x20) == exp_char {
        i += 1;
        if i >= bytes.len() {
            return None;
        }
        let mut esign: i64 = 1;
        match bytes[i] {
            b'+' => i += 1,
            b'-' => {
                i += 1;
                esign = -1;
            }
            _ => {}
        }
        if i >= bytes.len() || !bytes[i].is_ascii_digit() {
            return None;
        }
        let mut e: i64 = 0;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
            let c = bytes[i];
            if c == b'_' {
                underscores = true;
            } else if e < 10000 {
                e = e * 10 + (c - b'0') as i64;
            }
            i += 1;
        }
        exp_value = e * esign;
    } else if hex {
        return None;
    }

    if i != bytes.len() {
        return None;
    }
    if underscores && !underscore_ok(s) {
        return None;
    }

    if hex {
        parse_hex_float(
            s,
            mantissa_start,
            mantissa_end,
            frac_hex_digits,
            exp_value,
            neg,
        )
    } else {
        let cleaned: String = s.chars().filter(|&c| c != '_').collect();
        let parsed = cleaned.parse::<f64>().ok()?;
        // Go returns ErrRange on overflow to infinity for a finite literal.
        if parsed.is_infinite() {
            return None;
        }
        Some(parsed)
    }
}

fn parse_float_special(s: &str) -> Option<f64> {
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    let (has_sign, neg, rest) = match bytes[0] {
        b'+' => (true, false, &s[1..]),
        b'-' => (true, true, &s[1..]),
        _ => (false, false, s),
    };
    if has_sign {
        // Go's special() only recognizes infinities after a sign, not NaN.
        if rest.eq_ignore_ascii_case("inf") || rest.eq_ignore_ascii_case("infinity") {
            return Some(if neg {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            });
        }
        return None;
    }
    if rest.eq_ignore_ascii_case("inf") || rest.eq_ignore_ascii_case("infinity") {
        return Some(f64::INFINITY);
    }
    if rest.eq_ignore_ascii_case("nan") {
        return Some(f64::NAN);
    }
    None
}

fn hex_value(c: u8) -> Option<u8> {
    if c.is_ascii_digit() {
        Some(c - b'0')
    } else {
        let l = c | 0x20;
        if l.is_ascii_lowercase() && l <= b'f' {
            Some(l - b'a' + 10)
        } else {
            None
        }
    }
}

fn parse_hex_float(
    s: &str,
    mantissa_start: usize,
    mantissa_end: usize,
    frac_hex_digits: usize,
    exp_value: i64,
    neg: bool,
) -> Option<f64> {
    let bytes = s.as_bytes();
    let mut mant: u128 = 0;
    let mut bits_len: u32 = 0;
    let mut total_bits: u128 = 0;
    let mut started = false;
    let mut dropped_sticky = false;

    for &c in &bytes[mantissa_start..mantissa_end] {
        if c == b'.' || c == b'_' {
            continue;
        }
        let nibble = hex_value(c)?;
        if !started {
            if nibble == 0 {
                continue;
            }
            started = true;
            mant = nibble as u128;
            bits_len = 32 - (nibble as u32).leading_zeros();
            total_bits = bits_len as u128;
        } else {
            total_bits += 4;
            if bits_len <= 124 {
                mant = (mant << 4) | nibble as u128;
                bits_len += 4;
            } else if nibble != 0 {
                dropped_sticky = true;
            }
        }
    }

    if !started {
        let bits = if neg { 1u64 << 63 } else { 0 };
        return Some(f64::from_bits(bits));
    }

    let exp_unbiased: i128 =
        exp_value as i128 - 4 * frac_hex_digits as i128 + total_bits as i128 - 1;

    if exp_unbiased > 1023 {
        return None;
    }

    if exp_unbiased >= -1022 {
        let mut exp = exp_unbiased;
        let mut sig = if bits_len > 53 {
            round_shift_right_even(mant, bits_len - 53, dropped_sticky)
        } else {
            mant << (53 - bits_len)
        };
        if sig == (1u128 << 53) {
            sig >>= 1;
            exp += 1;
        }
        if exp > 1023 {
            return None;
        }
        let mut bits = (((exp + 1023) as u64) << 52) | ((sig as u64) & ((1u64 << 52) - 1));
        if neg {
            bits |= 1u64 << 63;
        }
        Some(f64::from_bits(bits))
    } else {
        let q_shift: i128 = (bits_len as i128 - 1) - (exp_unbiased + 1074);
        let q: u128 = if q_shift > 0 {
            let shift = u32::try_from(q_shift).unwrap_or(u32::MAX);
            round_shift_right_even(mant, shift, dropped_sticky)
        } else {
            let lshift = u32::try_from(-q_shift).unwrap_or(u32::MAX);
            if lshift >= 128 { 0 } else { mant << lshift }
        };
        let mut bits = u64::try_from(q).unwrap_or(u64::MAX);
        if neg {
            bits |= 1u64 << 63;
        }
        Some(f64::from_bits(bits))
    }
}

fn round_shift_right_even(value: u128, shift: u32, sticky_in: bool) -> u128 {
    if shift == 0 {
        return value;
    }
    if shift > 128 {
        return 0;
    }
    if shift == 128 {
        let round_bit = (value >> 127) & 1;
        let sticky = (value & ((1u128 << 127) - 1)) != 0 || sticky_in;
        return u128::from(round_bit == 1 && sticky);
    }
    let q = value >> shift;
    let rem = value & ((1u128 << shift) - 1);
    let round_bit = (rem >> (shift - 1)) & 1;
    let sticky = (rem & ((1u128 << (shift - 1)) - 1)) != 0 || sticky_in;
    if round_bit == 1 && (sticky || (q & 1) == 1) {
        q + 1
    } else {
        q
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> (u64, bool) {
        let out = parse_smart_raw_value_string(s.to_string()).unwrap();
        let arr = out.as_array().unwrap();
        (arr[0].as_u64().unwrap(), arr[1].as_bool().unwrap())
    }

    #[test]
    fn raw_value_strings() {
        assert_eq!(parse("62312h+33m+50.907s"), (62312, true));
        assert_eq!(parse("7344"), (7344, true));
        assert_eq!(parse("39925 (212 206 0)"), (39925, true));
        assert_eq!(parse("2748h+31m+49.560s"), (2748, true));
        assert_eq!(parse("7344 (253d 8h)"), (7344, true));
        assert_eq!(parse("0h+0m+0.000s"), (0, true));
    }

    #[test]
    fn go_integer_parsing_quirks() {
        assert_eq!(parse("0"), (0, true));
        assert_eq!(parse("00"), (0, true));
        assert_eq!(parse("010"), (8, true));
        assert_eq!(parse("08"), (8, true));
        assert_eq!(parse("09"), (9, true));
        assert_eq!(parse("0b101"), (5, true));
        assert_eq!(parse("0B101"), (5, true));
        assert_eq!(parse("0o17"), (15, true));
        assert_eq!(parse("0O17"), (15, true));
        assert_eq!(parse("0x1f"), (31, true));
        assert_eq!(parse("0X1F"), (31, true));
        assert_eq!(parse("0x"), (0, true));
        assert_eq!(parse("0b"), (0, true));
        assert_eq!(parse("1_000"), (1000, true));
        assert_eq!(parse("0_1"), (1, true));
        assert_eq!(parse("0x_1"), (1, true));
        assert_eq!(parse("0x1_2"), (18, true));
        assert_eq!(parse("0x1__2"), (0, true));
        assert_eq!(parse("18446744073709551615"), (u64::MAX, true));
        assert_eq!(parse("18446744073709551616"), (0, false));
        assert_eq!(parse("18446744073709551616 5"), (5, true));
        assert_eq!(parse("999999999999999999999 42"), (42, true));
    }

    #[test]
    fn digit_scan_and_trim() {
        assert_eq!(parse(""), (0, false));
        assert_eq!(parse("  \t\n"), (0, false));
        assert_eq!(parse("\u{a0}\u{3000}42\u{a0}"), (42, true));
        assert_eq!(parse("line1\nline2"), (1, true));
        assert_eq!(parse("key_name-1"), (1, true));
        assert_eq!(parse("abc3x45"), (3, true));
        assert_eq!(parse("4\u{a0}2"), (4, true));
        assert_eq!(parse("日本語 42 7"), (42, true));
        assert_eq!(parse("😀7"), (7, true));
        assert_eq!(parse("日本語のテキスト"), (0, false));
        assert_eq!(parse("😀"), (0, false));
    }

    #[test]
    fn hours_and_float_conversion() {
        assert_eq!(parse("1.5h"), (1, true));
        assert_eq!(parse("1.9h"), (1, true));
        assert_eq!(parse(" 7 h"), (7, true));
        assert_eq!(parse("0x1p4h"), (16, true));
        assert_eq!(parse("1_0h"), (10, true));
        assert_eq!(parse("-5h"), (0, true));
        assert_eq!(parse("NaNh"), (0, true));
        assert_eq!(parse("-NaNh"), (0, false));
        assert_eq!(parse("+Infh"), (u64::MAX, true));
        assert_eq!(parse("1e999h"), (1, true));
        assert_eq!(parse("1xh"), (1, true));
        assert_eq!(parse("hel1o"), (1, true));
    }

    #[test]
    fn parse_float_semantics() {
        assert_eq!(parse_float64("1e-400"), Some(0.0));
        assert_eq!(parse_float64("1e400"), None);
        assert_eq!(parse_float64("-NaN"), None);
        assert_eq!(parse_float64("NaN").map(|f| f.is_nan()), Some(true));
        assert_eq!(parse_float64("1_000"), Some(1000.0));
        assert_eq!(parse_float64("1__0"), None);
        assert_eq!(parse_float64("1e2_3"), Some(1e23));
        assert_eq!(parse_float64("1.e2"), Some(100.0));
        assert_eq!(parse_float64("0x1"), None);
        assert_eq!(parse_float64("0x1p4"), Some(16.0));
        assert_eq!(parse_float64("0x1.8p1"), Some(3.0));
        assert_eq!(parse_float64("0x1_0.8p0"), Some(16.5));
        assert_eq!(parse_float64("0x1p-1074").map(f64::to_bits), Some(1u64));
        assert_eq!(parse_float64("0x1p-1075").map(f64::to_bits), Some(0u64));
        assert_eq!(
            parse_float64("0x1.0000000000001p-1075").map(f64::to_bits),
            Some(1u64)
        );
        assert_eq!(parse_float64("0x1p1024"), None);
        assert_eq!(
            parse_float64("0x1.fffffffffffffp1023").map(f64::to_bits),
            Some(0x7fefffffffffffffu64)
        );
        assert_eq!(parse_float64("0x1.fffffffffffff8p1023"), None);
        assert_eq!(parse_float64("0x0p999999"), Some(0.0));
        assert_eq!(
            parse_float64("-0x0p999999").map(f64::to_bits),
            Some(1u64 << 63)
        );
    }
}
