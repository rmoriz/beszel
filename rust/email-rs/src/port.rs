//! Rust port of `internal/email/`.
//!
//! Renders `layout.html` with the `content` and `footer` blocks of
//! `alert.html` and Go `html/template` contextual escaping.

#![forbid(unsafe_code)]

use serde_json::Value;

const PRE_TITLE: &str = "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"color-scheme\" content=\"light dark\">\n<meta name=\"supported-color-schemes\" content=\"light dark\">\n<title>";
const POST_TITLE_TO_H1: &str = "</title>\n<style>\n:root { color-scheme: light dark; supported-color-schemes: light dark; }\n.content p { margin: 0 0 16px; font-size: 15px; line-height: 1.6; color: #3f3f46; }\n.content a { color: #18181b; }\n.content a.btn { display: inline-block; padding: 10px 18px; font-size: 14px; font-weight: 600; color: #ffffff !important; background-color: #18181b !important; text-decoration: none !important; border-radius: 6px; }\n.content .hidden { display: none !important; }\n@media (prefers-color-scheme: dark) {\n  .bg { background-color: #09090b !important; }\n  .brand, .title { color: #fafafa !important; }\n  .card { background-color: #18181b !important; border-color: #27272a !important; }\n  .text, .content p { color: #d4d4d8 !important; }\n  .content a { color: #fafafa !important; }\n  .code { background-color: #09090b !important; border-color: #27272a !important; color: #e4e4e7 !important; }\n  .btn { background-color: #fafafa !important; }\n  .btn a, .content a.btn { color: #18181b !important; }\n  .content a.btn { background-color: #fafafa !important; }\n  .footer, .footer a { color: #a1a1aa !important; }\n}\n</style>\n</head>\n<body class=\"bg\" style=\"margin:0;padding:0;background-color:#f4f4f5;\">\n<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" class=\"bg\" style=\"background-color:#f4f4f5;\">\n<tr>\n<td align=\"center\" style=\"padding:32px 16px;\">\n<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"max-width:560px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;\">\n<tr>\n<td class=\"brand\" style=\"padding:0 4px 16px;font-size:18px;font-weight:700;letter-spacing:-0.01em;color:#18181b;\">Beszel</td>\n</tr>\n<tr>\n<td class=\"card content\" style=\"background-color:#ffffff;border:1px solid #e4e4e7;border-radius:10px;padding:28px 28px 32px;\">\n<h1 class=\"title\" style=\"margin:0 0 16px;font-size:20px;line-height:1.35;font-weight:600;color:#18181b;\">";
const PRE_TAG: &str = "<pre class=\"code\" style=\"margin:0 0 16px;padding:12px 14px;background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:6px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;line-height:1.5;color:#27272a;white-space:pre-wrap;word-break:break-word;\">";
const P_TAG: &str =
    "<p class=\"text\" style=\"margin:0 0 16px;font-size:15px;line-height:1.6;color:#3f3f46;\">";
const LINK_OPEN: &str = "<table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"margin-top:8px;\">\n<tr>\n<td class=\"btn\" style=\"border-radius:6px;background-color:#18181b;\">\n<a href=\"";
const LINK_MID: &str = "\" style=\"display:inline-block;padding:10px 18px;font-size:14px;font-weight:600;color:#ffffff;text-decoration:none;border-radius:6px;\">";
const LINK_CLOSE: &str = "</a>\n</td>\n</tr>\n</table>";
const AFTER_CONTENT: &str = "</td>\n</tr>";
const FOOTER_START: &str = "<tr>\n<td class=\"footer\" style=\"padding:16px 4px 0;font-size:12px;line-height:1.5;color:#71717a;\">\nYou're receiving this because email notifications are enabled in Beszel.";
const SETTINGS_LINK_OPEN: &str = " <a href=\"";
const SETTINGS_LINK_MID: &str =
    "\" style=\"color:#71717a;text-decoration:underline;\">Manage notifications</a>";
const FOOTER_END_AND_LAYOUT: &str =
    "\n</td>\n</tr>\n\n</table>\n</td>\n</tr>\n</table>\n</body>\n</html>\n";

#[derive(Debug, Clone, PartialEq, Eq)]
struct Block {
    code: bool,
    lines: Vec<String>,
}

fn field(value: &Value, name: &str) -> String {
    value
        .get(name)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\0' => out.push('\u{FFFD}'),
            '"' => out.push_str("&#34;"),
            '&' => out.push_str("&amp;"),
            '\'' => out.push_str("&#39;"),
            '+' => out.push_str("&#43;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
    out
}

fn normalize_url(s: &str) -> String {
    let b = s.as_bytes();
    let hex = b"0123456789abcdef";
    let mut out = Vec::with_capacity(b.len());
    let mut written = 0;
    for i in 0..b.len() {
        let c = b[i];
        let safe = matches!(
            c,
            b'!' | b'#' | b'$' | b'&' | b'*' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'?'
                | b'@' | b'[' | b']' | b'-' | b'.' | b'_' | b'~' | b'a'..=b'z' | b'A'..=b'Z'
                | b'0'..=b'9'
        ) || (c == b'%'
            && i + 2 < b.len()
            && b[i + 1].is_ascii_hexdigit()
            && b[i + 2].is_ascii_hexdigit());
        if safe {
            continue;
        }
        out.extend_from_slice(&b[written..i]);
        out.push(b'%');
        out.push(hex[usize::from(c >> 4)]);
        out.push(hex[usize::from(c & 15)]);
        written = i + 1;
    }
    if written == 0 {
        return s.to_string();
    }
    out.extend_from_slice(&b[written..]);
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

fn equal_fold_ascii(a: &str, b: &str) -> bool {
    let mut chars = a.chars();
    for target in b.chars() {
        match chars.next() {
            Some('\u{017F}') if target == 's' => {}
            Some(c) if c.to_ascii_lowercase() == target => {}
            _ => return false,
        }
    }
    chars.next().is_none()
}

fn is_safe_url(s: &str) -> bool {
    match s.find(':') {
        Some(i) => {
            let protocol = &s[..i];
            protocol.contains('/')
                || equal_fold_ascii(protocol, "http")
                || equal_fold_ascii(protocol, "https")
                || equal_fold_ascii(protocol, "mailto")
        }
        None => true,
    }
}

fn url_attr(s: &str) -> String {
    if is_safe_url(s) {
        escape_html(&normalize_url(s))
    } else {
        "#ZgotmplZ".to_string()
    }
}

fn message_blocks(message: &str) -> Vec<Block> {
    let normalized = message.replace("\r\n", "\n");
    let (mut blocks, mut lines, mut in_code) = (Vec::new(), Vec::new(), false);
    let flush = |blocks: &mut Vec<Block>, lines: &mut Vec<String>, code: bool| {
        if !lines.is_empty() {
            blocks.push(Block {
                code,
                lines: std::mem::take(lines),
            });
        }
    };
    for line in normalized.split('\n') {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            flush(&mut blocks, &mut lines, in_code);
            in_code = !in_code;
        } else if !in_code && trimmed.is_empty() {
            flush(&mut blocks, &mut lines, in_code);
        } else {
            lines.push(line.to_string());
        }
    }
    flush(&mut blocks, &mut lines, in_code);
    blocks
}

fn render_lines(lines: &[String], sep: &str, out: &mut String) {
    for (i, line) in lines.iter().enumerate() {
        if i > 0 {
            out.push_str(sep);
        }
        out.push_str(&escape_html(line));
    }
}

/// Port of `RenderAlert` (`internal/email/email.go:41`).
pub fn render_alert(a: Value) -> Result<String, String> {
    let title = escape_html(&field(&a, "Title"));
    let message = field(&a, "Message");
    let link = field(&a, "Link");
    let mut link_text = field(&a, "LinkText");
    let settings_link = field(&a, "SettingsLink");
    if link_text.is_empty() {
        link_text = "Open Beszel".to_string();
    }
    let mut out = String::with_capacity(PRE_TITLE.len() + POST_TITLE_TO_H1.len() + 1024);
    out.push_str(PRE_TITLE);
    out.push_str(&title);
    out.push_str(POST_TITLE_TO_H1);
    out.push_str(&title);
    out.push_str("</h1>\n");
    for block in message_blocks(&message) {
        out.push('\n');
        if block.code {
            out.push_str(PRE_TAG);
            render_lines(&block.lines, "\n", &mut out);
            out.push_str("</pre>");
        } else {
            out.push_str(P_TAG);
            render_lines(&block.lines, "<br>", &mut out);
            out.push_str("</p>");
        }
    }
    if !link.is_empty() {
        out.push('\n');
        out.push_str(LINK_OPEN);
        out.push_str(&url_attr(&link));
        out.push_str(LINK_MID);
        out.push_str(&escape_html(&link_text));
        out.push_str(LINK_CLOSE);
    }
    out.push_str("\n\n");
    out.push_str(AFTER_CONTENT);
    out.push('\n');
    out.push_str(FOOTER_START);
    if !settings_link.is_empty() {
        out.push_str(SETTINGS_LINK_OPEN);
        out.push_str(&url_attr(&settings_link));
        out.push_str(SETTINGS_LINK_MID);
    }
    out.push_str(FOOTER_END_AND_LAYOUT);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn render(a: Value) -> String {
        render_alert(a).unwrap()
    }

    #[test]
    fn renders_plain_alert() {
        let html = render(json!({
            "Title": "CPU above threshold on web-1",
            "Message": "CPU averaged 91.00% for the previous 10 minutes.",
            "Link": "https://beszel.example.com/system/abc",
            "LinkText": "View web-1",
            "SettingsLink": "https://beszel.example.com/settings/notifications",
        }));
        assert!(html.contains("<title>CPU above threshold on web-1</title>"));
        assert!(html.contains("CPU averaged 91.00% for the previous 10 minutes."));
        assert!(html.contains(r#"href="https://beszel.example.com/system/abc""#));
        assert!(html.contains(">View web-1</a>"));
        assert!(html.contains(r#"href="https://beszel.example.com/settings/notifications""#));
        assert!(html.ends_with("</html>\n"));
    }

    #[test]
    fn escapes_like_go_html_template() {
        let html = render(json!({
            "Title": "<b>title</b>",
            "Message": "```\n<script>alert(1)</script>\n```",
            "Link": "javascript:alert(1)",
            "LinkText": "",
            "SettingsLink": "",
        }));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<b>title</b>"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains(r#"href="javascript:"#));
        assert!(html.contains(">Open Beszel</a>"));
        assert!(!html.contains("Manage notifications"));
        assert!(html.contains("<a href=\"#ZgotmplZ\""));
    }

    #[test]
    fn escapes_text_specials_and_urls() {
        assert_eq!(
            escape_html("A & B <tag> \"double\" 'single' + plus\0"),
            "A &amp; B &lt;tag&gt; &#34;double&#34; &#39;single&#39; &#43; plus\u{FFFD}"
        );
        assert_eq!(url_attr("https://x/a?b=1&c=2"), "https://x/a?b=1&amp;c=2");
        assert_eq!(url_attr("https://x/a b"), "https://x/a%20b");
        assert_eq!(
            url_attr("mailto:a@b.c?subject=x&body=y"),
            "mailto:a@b.c?subject=x&amp;body=y"
        );
        assert_eq!(url_attr("https://x/%20%zz%2"), "https://x/%20%25zz%252");
        assert_eq!(url_attr("JaVaScRiPt:alert(1)"), "#ZgotmplZ");
        assert_eq!(url_attr("relative:colon"), "#ZgotmplZ");
        assert_eq!(url_attr("a/b:c"), "a/b:c");
        assert_eq!(url_attr("https://x/ü"), "https://x/%c3%bc");
        assert_eq!(url_attr("httpſ://example.com"), "http%c5%bf://example.com");
        assert_eq!(url_attr("https://x/a+b"), "https://x/a&#43;b");
    }

    #[test]
    fn splits_message_blocks() {
        let blocks = message_blocks(
            "first line\nsecond line\n\nnext paragraph\n\nlogs:\n```\nline 1\n\nline 3\n```\n\n(+1 more)",
        );
        assert_eq!(
            blocks,
            vec![
                Block {
                    code: false,
                    lines: vec!["first line".into(), "second line".into()]
                },
                Block {
                    code: false,
                    lines: vec!["next paragraph".into()]
                },
                Block {
                    code: false,
                    lines: vec!["logs:".into()]
                },
                Block {
                    code: true,
                    lines: vec!["line 1".into(), "".into(), "line 3".into()]
                },
                Block {
                    code: false,
                    lines: vec!["(+1 more)".into()]
                },
            ]
        );
        assert!(message_blocks("").is_empty());
        assert_eq!(
            message_blocks("```\nx"),
            vec![Block {
                code: true,
                lines: vec!["x".into()]
            }]
        );
        assert_eq!(
            message_blocks("a\r\nb"),
            vec![Block {
                code: false,
                lines: vec!["a".into(), "b".into()]
            }]
        );
    }

    #[test]
    fn renders_code_blocks_and_paragraphs() {
        let html = render(json!({
            "Title": "t",
            "Message": "a\nb\n\n```\nc\nd\n```",
            "Link": "",
            "LinkText": "",
            "SettingsLink": "",
        }));
        assert!(html.contains(">a<br>b</p>"));
        assert!(html.contains("word-break:break-word;\">c\nd</pre>"));
    }

    #[test]
    fn accepts_missing_and_non_object_inputs() {
        let expected = render(json!({}));
        assert_eq!(render(json!(null)), expected);
        assert_eq!(render(json!({"a": {"b": "c"}})), expected);
        assert_eq!(render(json!({"Title": null})), expected);
    }
}
