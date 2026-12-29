//! The Rust port of `agent/pve/`.
//!
//! Replace each `unimplemented!` with the port of the source function. Return `Err` where
//! the source throws or raises: the caller gets an error there too. After changing a
//! signature, run `rust-anything refresh` to regenerate the bindings. `rust-anything diff` checks
//! behavior against what the source recorded.

#![forbid(unsafe_code)]

use unicode_general_category::{GeneralCategory, get_general_category};

const DEFAULT_URL: &[u8] = b"https://localhost:8006";
const API_PATH: &[u8] = b"/api2/json";

/// Port of `NormalizeURL` (`agent/pve/client.go:81`).
pub fn normalize_url(raw: String) -> Result<String, String> {
    let trimmed = trim_go_space(raw.as_bytes());
    let mut input = if trimmed.is_empty() {
        DEFAULT_URL.to_vec()
    } else {
        trimmed.to_vec()
    };
    if !contains_bytes(&input, b"://") {
        let mut prefixed = b"https://".to_vec();
        prefixed.extend_from_slice(&input);
        input = prefixed;
    }

    let mut u = parse_url(&input).map_err(|e| format!("invalid Proxmox URL: {e}"))?;
    if u.scheme != b"https" && u.scheme != b"http" {
        return Err(format!(
            "invalid Proxmox URL scheme {}",
            go_quote(&u.scheme)
        ));
    }
    if u.host.is_empty() {
        return Err("invalid Proxmox URL: missing host".to_string());
    }

    let mut end = u.path.len();
    while end > 0 && u.path[end - 1] == b'/' {
        end -= 1;
    }
    u.path.truncate(end);
    if u.path.ends_with(API_PATH) {
        let new_len = u.path.len() - API_PATH.len();
        u.path.truncate(new_len);
    }
    u.path.extend_from_slice(API_PATH);

    Ok(u.to_string_go())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Path,
    Host,
    Zone,
    UserPassword,
    Fragment,
}

struct Userinfo {
    username: Vec<u8>,
    password: Vec<u8>,
    password_set: bool,
}

#[derive(Default)]
struct Url {
    scheme: Vec<u8>,
    opaque: Vec<u8>,
    user: Option<Userinfo>,
    host: Vec<u8>,
    path: Vec<u8>,
    force_query: bool,
    omit_host: bool,
}

fn parse_url(raw_full: &[u8]) -> Result<Url, String> {
    let (u_part, frag) = match raw_full.iter().position(|&b| b == b'#') {
        Some(i) => (&raw_full[..i], Some(&raw_full[i + 1..])),
        None => (raw_full, None),
    };
    let url = parse_inner(u_part).map_err(|e| format!("parse {}: {}", go_quote(u_part), e))?;
    if let Some(frag) = frag.filter(|f| !f.is_empty())
        && let Err(e) = unescape(frag, Mode::Fragment)
    {
        return Err(format!("parse {}: {}", go_quote(raw_full), e));
    }
    Ok(url)
}

fn parse_inner(raw: &[u8]) -> Result<Url, String> {
    if raw.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err("net/url: invalid control character in URL".to_string());
    }
    let mut url = Url::default();
    if raw == b"*" {
        url.path = raw.to_vec();
        return Ok(url);
    }

    let (scheme, mut rest) = get_scheme(raw)?;
    url.scheme = scheme;
    for b in &mut url.scheme {
        *b = b.to_ascii_lowercase();
    }

    let question_marks = rest.iter().filter(|&&b| b == b'?').count();
    if rest.last() == Some(&b'?') && question_marks == 1 {
        url.force_query = true;
        rest = &rest[..rest.len() - 1];
    } else if let Some(i) = rest.iter().position(|&b| b == b'?') {
        rest = &rest[..i];
    }

    if !rest.starts_with(b"/") {
        if !url.scheme.is_empty() {
            url.opaque = rest.to_vec();
            return Ok(url);
        }
        let seg_end = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
        if rest[..seg_end].contains(&b':') {
            return Err("first path segment in URL cannot contain colon".to_string());
        }
    }

    let starts_double_slash = rest.starts_with(b"//");
    if (!url.scheme.is_empty() || !rest.starts_with(b"///")) && starts_double_slash {
        let after = &rest[2..];
        let (authority, new_rest) = match after.iter().position(|&b| b == b'/') {
            Some(i) => (&after[..i], &after[i..]),
            None => (after, &b""[..]),
        };
        rest = new_rest;
        let (user, host) = parse_authority(&url.scheme, authority)?;
        url.user = user;
        url.host = host;
    } else if !url.scheme.is_empty() && rest.starts_with(b"/") {
        url.omit_host = true;
    }

    url.path = unescape(rest, Mode::Path)?;
    Ok(url)
}

fn get_scheme(raw: &[u8]) -> Result<(Vec<u8>, &[u8]), String> {
    for (i, &c) in raw.iter().enumerate() {
        if c.is_ascii_alphabetic() {
            continue;
        }
        if c.is_ascii_digit() || c == b'+' || c == b'-' || c == b'.' {
            if i == 0 {
                return Ok((Vec::new(), raw));
            }
            continue;
        }
        if c == b':' {
            if i == 0 {
                return Err("missing protocol scheme".to_string());
            }
            return Ok((raw[..i].to_vec(), &raw[i + 1..]));
        }
        return Ok((Vec::new(), raw));
    }
    Ok((Vec::new(), raw))
}

fn parse_authority(scheme: &[u8], authority: &[u8]) -> Result<(Option<Userinfo>, Vec<u8>), String> {
    let at = authority.iter().rposition(|&b| b == b'@');
    let Some(i) = at else {
        let host = parse_host(scheme, authority)?;
        return Ok((None, host));
    };
    let host = parse_host(scheme, &authority[i + 1..])?;
    let userinfo = &authority[..i];
    if !valid_userinfo(userinfo) {
        return Err("net/url: invalid userinfo".to_string());
    }
    let user = if !userinfo.contains(&b':') {
        let username = unescape(userinfo, Mode::UserPassword)?;
        Userinfo {
            username,
            password: Vec::new(),
            password_set: false,
        }
    } else {
        let colon = userinfo
            .iter()
            .position(|&b| b == b':')
            .unwrap_or(userinfo.len());
        let username = unescape(&userinfo[..colon], Mode::UserPassword)?;
        let password = unescape(&userinfo[colon + 1..], Mode::UserPassword)?;
        Userinfo {
            username,
            password,
            password_set: true,
        }
    };
    Ok((Some(user), host))
}

fn valid_userinfo(s: &[u8]) -> bool {
    let mut i = 0;
    while i < s.len() {
        let (r, w) = decode_utf8(s, i);
        let ok = matches!(
            r,
            0x41..=0x5A
                | 0x61..=0x7A
                | 0x30..=0x39
                | 0x2D
                | 0x2E
                | 0x5F
                | 0x3A
                | 0x7E
                | 0x21
                | 0x24
                | 0x26
                | 0x27
                | 0x28
                | 0x29
                | 0x2A
                | 0x2B
                | 0x2C
                | 0x3B
                | 0x3D
                | 0x25
                | 0x40
        );
        if !ok {
            return false;
        }
        i += w;
    }
    true
}

fn parse_host(scheme: &[u8], host: &[u8]) -> Result<Vec<u8>, String> {
    if let Some(open) = host.iter().rposition(|&b| b == b'[') {
        if open > 0 {
            return Err("invalid IP-literal".to_string());
        }
        let Some(close) = host.iter().rposition(|&b| b == b']') else {
            return Err("missing ']' in host".to_string());
        };
        let colon_port = &host[close + 1..];
        if !valid_optional_port(colon_port) {
            return Err(format!("invalid port {} after host", go_quote(colon_port)));
        }
        let unescaped_colon_port = unescape(colon_port, Mode::Host)?;
        let hostname = &host[1..close];
        let unescaped_hostname = if let Some(zone_idx) = find_bytes(hostname, b"%25") {
            let mut combined = unescape(&hostname[..zone_idx], Mode::Host)?;
            let zone_part = unescape(&hostname[zone_idx..], Mode::Zone)?;
            combined.extend_from_slice(&zone_part);
            combined
        } else {
            unescape(hostname, Mode::Host)?
        };
        let is_v4 = parse_ip_addr(&unescaped_hostname).map_err(|e| format!("invalid host: {e}"))?;
        if is_v4 {
            return Err("invalid IP-literal".to_string());
        }
        let mut out = Vec::with_capacity(unescaped_hostname.len() + unescaped_colon_port.len() + 2);
        out.push(b'[');
        out.extend_from_slice(&unescaped_hostname);
        out.push(b']');
        out.extend_from_slice(&unescaped_colon_port);
        return Ok(out);
    }

    if let Some(first_colon) = host.iter().position(|&b| b == b':') {
        let last_colon = host.iter().rposition(|&b| b == b':').unwrap_or(first_colon);
        let mut i = first_colon;
        if last_colon != first_colon && scheme != b"http" && scheme != b"https" {
            i = last_colon;
        }
        let colon_port = &host[i..];
        if !valid_optional_port(colon_port) {
            return Err(format!("invalid port {} after host", go_quote(colon_port)));
        }
    }
    unescape(host, Mode::Host)
}

fn valid_optional_port(port: &[u8]) -> bool {
    if port.is_empty() {
        return true;
    }
    if port[0] != b':' {
        return false;
    }
    port[1..].iter().all(|b| b.is_ascii_digit())
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    (0..=haystack.len() - needle.len()).find(|&i| &haystack[i..i + needle.len()] == needle)
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    find_bytes(haystack, needle).is_some()
}

fn is_hex(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

fn unhex(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}

fn should_escape(c: u8, mode: Mode) -> bool {
    if c.is_ascii_alphanumeric() {
        return false;
    }
    if matches!(mode, Mode::Host | Mode::Zone) {
        match c {
            b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':'
            | b'[' | b']' | b'<' | b'>' | b'"' => return false,
            _ => {}
        }
    }
    match c {
        b'-' | b'_' | b'.' | b'~' => return false,
        b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'?' | b'@' => {
            return match mode {
                Mode::Path => c == b'?',
                Mode::UserPassword => c == b'@' || c == b'/' || c == b'?' || c == b':',
                Mode::Fragment => false,
                Mode::Host | Mode::Zone => true,
            };
        }
        _ => {}
    }
    !(mode == Mode::Fragment && matches!(c, b'!' | b'(' | b')' | b'*'))
}

fn escape(s: &[u8], mode: Mode) -> Vec<u8> {
    const UPPERHEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Vec::with_capacity(s.len());
    for &c in s {
        if should_escape(c, mode) {
            out.push(b'%');
            out.push(UPPERHEX[(c >> 4) as usize]);
            out.push(UPPERHEX[(c & 15) as usize]);
        } else {
            out.push(c);
        }
    }
    out
}

fn unescape(s: &[u8], mode: Mode) -> Result<Vec<u8>, String> {
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'%' => {
                if i + 2 >= s.len() || !is_hex(s[i + 1]) || !is_hex(s[i + 2]) {
                    let end = (i + 3).min(s.len());
                    return Err(format!("invalid URL escape {}", go_quote(&s[i..end])));
                }
                if mode == Mode::Host && unhex(s[i + 1]) < 8 && &s[i..i + 3] != b"%25" {
                    return Err(format!("invalid URL escape {}", go_quote(&s[i..i + 3])));
                }
                if mode == Mode::Zone {
                    let v = (unhex(s[i + 1]) << 4) | unhex(s[i + 2]);
                    if &s[i..i + 3] != b"%25" && v != b' ' && should_escape(v, Mode::Host) {
                        return Err(format!("invalid URL escape {}", go_quote(&s[i..i + 3])));
                    }
                }
                i += 3;
            }
            b'+' => {
                i += 1;
            }
            c => {
                if (mode == Mode::Host || mode == Mode::Zone) && c < 0x80 && should_escape(c, mode)
                {
                    return Err(format!(
                        "invalid character {} in host name",
                        go_quote(&s[i..i + 1])
                    ));
                }
                i += 1;
            }
        }
    }

    let mut out = Vec::with_capacity(s.len());
    let mut j = 0;
    while j < s.len() {
        if s[j] == b'%' {
            out.push((unhex(s[j + 1]) << 4) | unhex(s[j + 2]));
            j += 3;
        } else {
            out.push(s[j]);
            j += 1;
        }
    }
    Ok(out)
}

fn decode_utf8(b: &[u8], i: usize) -> (u32, usize) {
    const RUNE_ERROR: u32 = 0xFFFD;
    fn cont(x: u8) -> bool {
        (0x80..=0xBF).contains(&x)
    }
    let b0 = b[i];
    if b0 < 0x80 {
        return (b0 as u32, 1);
    }
    if (0xC2..=0xDF).contains(&b0) {
        if i + 1 < b.len() && cont(b[i + 1]) {
            let r = (((b0 & 0x1F) as u32) << 6) | ((b[i + 1] & 0x3F) as u32);
            return (r, 2);
        }
        return (RUNE_ERROR, 1);
    }
    if (0xE0..=0xEF).contains(&b0) {
        if i + 2 >= b.len() {
            return (RUNE_ERROR, 1);
        }
        let b1 = b[i + 1];
        let b2 = b[i + 2];
        let ok1 = match b0 {
            0xE0 => (0xA0..=0xBF).contains(&b1),
            0xED => (0x80..=0x9F).contains(&b1),
            _ => cont(b1),
        };
        if ok1 && cont(b2) {
            let r =
                (((b0 & 0x0F) as u32) << 12) | (((b1 & 0x3F) as u32) << 6) | ((b2 & 0x3F) as u32);
            return (r, 3);
        }
        return (RUNE_ERROR, 1);
    }
    if (0xF0..=0xF4).contains(&b0) {
        if i + 3 >= b.len() {
            return (RUNE_ERROR, 1);
        }
        let b1 = b[i + 1];
        let b2 = b[i + 2];
        let b3 = b[i + 3];
        let ok1 = match b0 {
            0xF0 => (0x90..=0xBF).contains(&b1),
            0xF4 => (0x80..=0x8F).contains(&b1),
            _ => cont(b1),
        };
        if ok1 && cont(b2) && cont(b3) {
            let r = (((b0 & 0x07) as u32) << 18)
                | (((b1 & 0x3F) as u32) << 12)
                | (((b2 & 0x3F) as u32) << 6)
                | ((b3 & 0x3F) as u32);
            return (r, 4);
        }
        return (RUNE_ERROR, 1);
    }
    (RUNE_ERROR, 1)
}

fn go_quote(s: &[u8]) -> String {
    const LOWERHEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::new();
    out.push('"');
    let mut i = 0;
    while i < s.len() {
        let byte = s[i];
        let (r, w) = decode_utf8(s, i);
        if w == 1 && r == 0xFFFD {
            out.push_str("\\x");
            out.push(LOWERHEX[(byte >> 4) as usize] as char);
            out.push(LOWERHEX[(byte & 15) as usize] as char);
            i += 1;
            continue;
        }
        if r == b'"' as u32 {
            out.push_str("\\\"");
        } else if r == b'\\' as u32 {
            out.push_str("\\\\");
        } else if is_go_print(r) {
            out.push(char::from_u32(r).unwrap_or('\u{FFFD}'));
        } else {
            match r {
                0x07 => out.push_str("\\a"),
                0x08 => out.push_str("\\b"),
                0x0C => out.push_str("\\f"),
                0x0A => out.push_str("\\n"),
                0x0D => out.push_str("\\r"),
                0x09 => out.push_str("\\t"),
                0x0B => out.push_str("\\v"),
                _ => {
                    if r < 0x20 || r == 0x7f {
                        out.push_str("\\x");
                        let n = r as u8;
                        out.push(LOWERHEX[(n >> 4) as usize] as char);
                        out.push(LOWERHEX[(n & 15) as usize] as char);
                    } else if r < 0x10000 {
                        out.push_str("\\u");
                        for shift in (0..4).rev() {
                            let nib = ((r >> (shift * 4)) & 0xF) as usize;
                            out.push(LOWERHEX[nib] as char);
                        }
                    } else {
                        out.push_str("\\U");
                        for shift in (0..8).rev() {
                            let nib = ((r >> (shift * 4)) & 0xF) as usize;
                            out.push(LOWERHEX[nib] as char);
                        }
                    }
                }
            }
        }
        i += w;
    }
    out.push('"');
    out
}

fn is_go_space_u32(r: u32) -> bool {
    matches!(
        r,
        0x09 | 0x0A | 0x0B | 0x0C | 0x0D | 0x20 | 0x85 | 0xA0 | 0x1680 | 0x2000
            ..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000
    )
}

fn is_go_space_char(c: char) -> bool {
    is_go_space_u32(c as u32)
}

fn is_go_print(r: u32) -> bool {
    if r == 0x20 {
        return true;
    }
    let Some(ch) = char::from_u32(r) else {
        return false;
    };
    matches!(
        get_general_category(ch),
        GeneralCategory::UppercaseLetter
            | GeneralCategory::LowercaseLetter
            | GeneralCategory::TitlecaseLetter
            | GeneralCategory::ModifierLetter
            | GeneralCategory::OtherLetter
            | GeneralCategory::NonspacingMark
            | GeneralCategory::SpacingMark
            | GeneralCategory::EnclosingMark
            | GeneralCategory::DecimalNumber
            | GeneralCategory::LetterNumber
            | GeneralCategory::OtherNumber
            | GeneralCategory::ConnectorPunctuation
            | GeneralCategory::DashPunctuation
            | GeneralCategory::OpenPunctuation
            | GeneralCategory::ClosePunctuation
            | GeneralCategory::InitialPunctuation
            | GeneralCategory::FinalPunctuation
            | GeneralCategory::OtherPunctuation
            | GeneralCategory::MathSymbol
            | GeneralCategory::CurrencySymbol
            | GeneralCategory::ModifierSymbol
            | GeneralCategory::OtherSymbol
    )
}

fn trim_go_space(s: &[u8]) -> &[u8] {
    let mut first: Option<usize> = None;
    let mut last = 0usize;
    let mut i = 0;
    while i < s.len() {
        let (r, w) = decode_utf8(s, i);
        let is_space = char::from_u32(r).map(is_go_space_char).unwrap_or(false);
        if !is_space {
            if first.is_none() {
                first = Some(i);
            }
            last = i + w;
        }
        i += w;
    }
    match first {
        Some(start) => &s[start..last],
        None => &s[0..0],
    }
}

fn parse_addr_error(in_: &[u8], msg: &str, at: Option<&[u8]>) -> String {
    if let Some(at) = at
        && !at.is_empty()
    {
        return format!(
            "ParseAddr({}): {} (at {})",
            go_quote(in_),
            msg,
            go_quote(at)
        );
    }
    format!("ParseAddr({}): {}", go_quote(in_), msg)
}

fn parse_ip_addr(s: &[u8]) -> Result<bool, String> {
    for &b in s {
        match b {
            b'.' => {
                parse_ipv4_fields(s, 0, s.len())?;
                return Ok(true);
            }
            b':' => {
                parse_ipv6(s)?;
                return Ok(false);
            }
            b'%' => return Err(parse_addr_error(s, "missing IPv6 address", None)),
            _ => {}
        }
    }
    Err(parse_addr_error(s, "unable to parse IP", None))
}

fn parse_ipv4_fields(in_: &[u8], off: usize, end: usize) -> Result<(), String> {
    let s = &in_[off..end];
    let mut val: u32 = 0;
    let mut pos = 0usize;
    let mut dig_len = 0usize;
    for i in 0..s.len() {
        let c = s[i];
        if c.is_ascii_digit() {
            if dig_len == 1 && val == 0 {
                return Err(parse_addr_error(
                    in_,
                    "IPv4 field has octet with leading zero",
                    None,
                ));
            }
            val = val * 10 + (c - b'0') as u32;
            dig_len += 1;
            if val > 255 {
                return Err(parse_addr_error(in_, "IPv4 field has value >255", None));
            }
        } else if c == b'.' {
            if i == 0 || i == s.len() - 1 || s[i - 1] == b'.' {
                return Err(parse_addr_error(
                    in_,
                    "IPv4 field must have at least one digit",
                    Some(&s[i..]),
                ));
            }
            if pos == 3 {
                return Err(parse_addr_error(in_, "IPv4 address too long", None));
            }
            pos += 1;
            val = 0;
            dig_len = 0;
        } else {
            return Err(parse_addr_error(in_, "unexpected character", Some(&s[i..])));
        }
    }
    if pos < 3 {
        return Err(parse_addr_error(in_, "IPv4 address too short", None));
    }
    Ok(())
}

fn parse_ipv6(in_: &[u8]) -> Result<(), String> {
    let mut s: &[u8] = in_;
    let mut zone: &[u8] = b"";
    if let Some(pi) = s.iter().position(|&b| b == b'%') {
        zone = &s[pi + 1..];
        if zone.is_empty() {
            return Err(parse_addr_error(
                in_,
                "zone must be a non-empty string",
                None,
            ));
        }
        s = &s[..pi];
    }

    let mut ellipsis: i32 = -1;
    if s.len() >= 2 && s[0] == b':' && s[1] == b':' {
        ellipsis = 0;
        s = &s[2..];
        if s.is_empty() {
            return Ok(());
        }
    }

    let mut i = 0usize;
    while i < 16 {
        let mut off = 0usize;
        let mut acc: u32 = 0;
        while off < s.len() {
            let c = s[off];
            if c.is_ascii_digit() {
                acc = (acc << 4) + (c - b'0') as u32;
            } else if (b'a'..=b'f').contains(&c) {
                acc = (acc << 4) + (c - b'a' + 10) as u32;
            } else if (b'A'..=b'F').contains(&c) {
                acc = (acc << 4) + (c - b'A' + 10) as u32;
            } else {
                break;
            }
            if off > 3 {
                return Err(parse_addr_error(
                    in_,
                    "each group must have 4 or less digits",
                    Some(s),
                ));
            }
            if acc > 0xFFFF {
                return Err(parse_addr_error(
                    in_,
                    "IPv6 field has value >=2^16",
                    Some(s),
                ));
            }
            off += 1;
        }
        if off == 0 {
            return Err(parse_addr_error(
                in_,
                "each colon-separated field must have at least one digit",
                Some(s),
            ));
        }

        if off < s.len() && s[off] == b'.' {
            if ellipsis < 0 && i != 12 {
                return Err(parse_addr_error(
                    in_,
                    "embedded IPv4 address must replace the final 2 fields of the address",
                    Some(s),
                ));
            }
            if i + 4 > 16 {
                return Err(parse_addr_error(
                    in_,
                    "too many hex fields to fit an embedded IPv4 at the end of the address",
                    Some(s),
                ));
            }
            let mut end = in_.len();
            if !zone.is_empty() {
                end -= zone.len() + 1;
            }
            parse_ipv4_fields(in_, end - s.len(), end)?;
            s = b"";
            i += 4;
            break;
        }

        i += 2;
        s = &s[off..];
        if s.is_empty() {
            break;
        }
        if s[0] != b':' {
            return Err(parse_addr_error(
                in_,
                "unexpected character, want colon",
                Some(s),
            ));
        } else if s.len() == 1 {
            return Err(parse_addr_error(
                in_,
                "colon must be followed by more characters",
                Some(s),
            ));
        }
        s = &s[1..];
        if s[0] == b':' {
            if ellipsis >= 0 {
                return Err(parse_addr_error(in_, "multiple :: in address", Some(s)));
            }
            ellipsis = i as i32;
            s = &s[1..];
            if s.is_empty() {
                break;
            }
        }
    }

    if !s.is_empty() {
        return Err(parse_addr_error(
            in_,
            "trailing garbage after address",
            Some(s),
        ));
    }
    if i < 16 {
        if ellipsis < 0 {
            return Err(parse_addr_error(in_, "address string too short", None));
        }
    } else if ellipsis >= 0 {
        return Err(parse_addr_error(
            in_,
            "the :: must expand to at least one field of zeros",
            None,
        ));
    }
    Ok(())
}

impl Url {
    fn to_string_go(&self) -> String {
        let mut buf: Vec<u8> = Vec::new();
        if !self.scheme.is_empty() {
            buf.extend_from_slice(&self.scheme);
            buf.push(b':');
        }
        if !self.opaque.is_empty() {
            buf.extend_from_slice(&self.opaque);
        } else {
            if (!self.scheme.is_empty() || !self.host.is_empty() || self.user.is_some())
                && !(self.omit_host && self.host.is_empty() && self.user.is_none())
            {
                if !self.host.is_empty() || !self.path.is_empty() || self.user.is_some() {
                    buf.extend_from_slice(b"//");
                }
                if let Some(ui) = &self.user {
                    buf.extend_from_slice(&escape(&ui.username, Mode::UserPassword));
                    if ui.password_set {
                        buf.push(b':');
                        buf.extend_from_slice(&escape(&ui.password, Mode::UserPassword));
                    }
                    buf.push(b'@');
                }
                if !self.host.is_empty() {
                    buf.extend_from_slice(&escape(&self.host, Mode::Host));
                }
            }
            let mut path = if self.path == b"*" {
                b"*".to_vec()
            } else {
                escape(&self.path, Mode::Path)
            };
            if self.omit_host
                && self.host.is_empty()
                && self.user.is_none()
                && path.starts_with(b"//")
            {
                buf.extend_from_slice(b"%2F");
                path.remove(0);
            }
            if !path.is_empty() && path[0] != b'/' && !self.host.is_empty() {
                buf.push(b'/');
            }
            if buf.is_empty() {
                let seg_end = path.iter().position(|&b| b == b'/').unwrap_or(path.len());
                if path[..seg_end].contains(&b':') {
                    buf.extend_from_slice(b"./");
                }
            }
            buf.extend_from_slice(&path);
        }
        if self.force_query {
            buf.push(b'?');
        }
        String::from_utf8_lossy(&buf).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_url_table() {
        let cases: &[(&str, Result<&str, &str>)] = &[
            ("", Ok("https://localhost:8006/api2/json")),
            (
                "https://10.0.0.2:8006",
                Ok("https://10.0.0.2:8006/api2/json"),
            ),
            (
                "https://10.0.0.2:8006/",
                Ok("https://10.0.0.2:8006/api2/json"),
            ),
            (
                "https://10.0.0.2:8006/api2/json",
                Ok("https://10.0.0.2:8006/api2/json"),
            ),
            (
                "https://10.0.0.2:8006/api2/json/",
                Ok("https://10.0.0.2:8006/api2/json"),
            ),
            ("pve.lan:8006", Ok("https://pve.lan:8006/api2/json")),
            (
                "https://proxy.lan/pve",
                Ok("https://proxy.lan/pve/api2/json"),
            ),
            ("  http://pve:8006  ", Ok("http://pve:8006/api2/json")),
            ("ftp://pve:8006", Err("invalid Proxmox URL scheme \"ftp\"")),
            ("https://", Err("invalid Proxmox URL: missing host")),
        ];
        for (input, want) in cases {
            let got = normalize_url((*input).to_string());
            let got = got.as_deref().map_err(String::as_str);
            match want {
                Ok(s) => assert_eq!(got, Ok(*s), "input {input:?}"),
                Err(s) => assert_eq!(got, Err(*s), "input {input:?}"),
            }
        }
    }

    #[test]
    fn test_normalize_url_edges() {
        let ok_cases: &[(&str, &str)] = &[
            (
                "https://[fe80::1%25en0]:8006",
                "https://[fe80::1%25en0]:8006/api2/json",
            ),
            ("https://host?", "https://host/api2/json?"),
            ("https://host/a%2F", "https://host/a/api2/json"),
            ("https://host/é", "https://host/%C3%A9/api2/json"),
            ("https://p%CE%B1", "https://p%CE%B1/api2/json"),
            ("https://host/#a\u{1}b", "https://host/api2/json"),
            ("HTTPS://PVE.LAN:8006/", "https://PVE.LAN:8006/api2/json"),
            ("https://a@b@host", "https://a%40b@host/api2/json"),
        ];
        for (input, want) in ok_cases {
            assert_eq!(
                normalize_url((*input).to_string())
                    .as_deref()
                    .map_err(String::as_str),
                Ok(*want),
                "input {input:?}"
            );
        }

        let err_cases: &[(&str, &str)] = &[
            (
                "https://[::1",
                "invalid Proxmox URL: parse \"https://[::1\": missing ']' in host",
            ),
            (
                "https://[127.0.0.1]",
                "invalid Proxmox URL: parse \"https://[127.0.0.1]\": invalid IP-literal",
            ),
            (
                "https://host/%zz",
                "invalid Proxmox URL: parse \"https://host/%zz\": invalid URL escape \"%zz\"",
            ),
            (
                "https://host/%€",
                "invalid Proxmox URL: parse \"https://host/%€\": invalid URL escape \"%\\xe2\\x82\"",
            ),
            (
                "https://host/a\u{1}b",
                "invalid Proxmox URL: parse \"https://host/a\\x01b\": net/url: invalid control character in URL",
            ),
            (
                "https://pve lan",
                "invalid Proxmox URL: parse \"https://pve lan\": invalid character \" \" in host name",
            ),
            (
                "https://ho\u{0378}st x",
                "invalid Proxmox URL: parse \"https://ho\\u0378st x\": invalid character \" \" in host name",
            ),
            (
                "://host",
                "invalid Proxmox URL: parse \"://host\": missing protocol scheme",
            ),
        ];
        for (input, want) in err_cases {
            assert_eq!(
                normalize_url((*input).to_string())
                    .as_deref()
                    .map_err(String::as_str),
                Err(*want),
                "input {input:?}"
            );
        }
    }

    #[test]
    fn test_go_quote() {
        assert_eq!(go_quote("é".as_bytes()), "\"é\"");
        assert_eq!(
            go_quote(&[0x00, 0x7f, 0x22, 0x5c]),
            "\"\\x00\\x7f\\\"\\\\\""
        );
        assert_eq!(go_quote(&[0xE2, 0x82]), "\"\\xe2\\x82\"");
        assert_eq!(go_quote("\u{85}".as_bytes()), "\"\\u0085\"");
        assert_eq!(go_quote("\u{200b}".as_bytes()), "\"\\u200b\"");
        assert_eq!(go_quote("\u{0378}".as_bytes()), "\"\\u0378\"");
        assert_eq!(go_quote("\u{1f600}".as_bytes()), "\"😀\"");
    }
}
