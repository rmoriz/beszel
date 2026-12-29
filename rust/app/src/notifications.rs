//! Notification delivery: Shoutrrr-compatible provider subset, SSRF policy and SMTP email.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use lettre::address::Envelope;
use lettre::message::{
    Mailbox, MultiPart,
    header::{ContentType, HeaderName, HeaderValue},
};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{Client, Url};
use serde_json::{Value, json};
use sqlx::SqlitePool;

use crate::shoutrrr;

pub const ERR_INTERNAL: &str = "Only admins can send to internal destinations";
pub const ERR_UNRESTRICTED: &str = "Only admins can use this notification service";

#[derive(Debug)]
pub enum NotificationError {
    Forbidden(String),
}

const SUPPORTS_TITLE: &[&str] = &[
    "bark",
    "discord",
    "gotify",
    "ifttt",
    "join",
    "lark",
    "ntfy",
    "opsgenie",
    "pushbullet",
    "pushover",
    "slack",
    "teams",
    "telegram",
    "zulip",
];

fn ipv4_internal(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || (o[0] == 0)
}

fn ipv6_internal(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    if (seg[0] & 0xfe00) == 0xfc00 {
        return true; // fc00::/7 unique local
    }
    if (seg[0] & 0xffc0) == 0xfe80 {
        return true; // fe80::/10 link local
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return ipv4_internal(v4);
    }
    if let Some(v4) = ip.to_ipv4() {
        return ipv4_internal(v4);
    }
    false
}

pub fn is_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => ipv4_internal(v4),
        IpAddr::V6(v6) => ipv6_internal(v6),
    }
}

fn is_internal_host_literal(host: &str) -> bool {
    if host.contains('%') {
        return true;
    }
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().map(is_internal_ip).unwrap_or(false)
}

/// Port of `checkNotificationAddress`: only literal socket addresses.
pub fn check_notification_address(address: &str) -> Result<(), String> {
    let addr: SocketAddr = address.parse().map_err(|_| ERR_INTERNAL.to_string())?;
    if is_internal_ip(addr.ip()) {
        return Err(ERR_INTERNAL.into());
    }
    Ok(())
}

#[derive(Debug)]
struct BlockedResolver;

impl std::fmt::Display for BlockedResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(ERR_INTERNAL)
    }
}
impl std::error::Error for BlockedResolver {}

struct PublicResolver;

impl Resolve for PublicResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            if host.contains('%') {
                return Err(Box::new(BlockedResolver) as Box<dyn std::error::Error + Send + Sync>);
            }
            if let Ok(ip) = host.parse::<IpAddr>() {
                if is_internal_ip(ip) {
                    return Err(
                        Box::new(BlockedResolver) as Box<dyn std::error::Error + Send + Sync>
                    );
                }
                let addrs: Vec<SocketAddr> = vec![SocketAddr::new(ip, 0)];
                return Ok(Box::new(addrs.into_iter()) as Addrs);
            }
            let addrs = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            let mut out = Vec::new();
            for addr in addrs {
                if is_internal_ip(addr.ip()) {
                    return Err(
                        Box::new(BlockedResolver) as Box<dyn std::error::Error + Send + Sync>
                    );
                }
                out.push(addr);
            }
            if out.is_empty() {
                return Err(Box::new(BlockedResolver) as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(out.into_iter()) as Addrs)
        })
    }
}

fn public_client() -> &'static Client {
    static CLIENT: OnceLock<Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        Client::builder()
            .timeout(Duration::from_secs(15))
            .no_proxy()
            .dns_resolver(Arc::new(PublicResolver))
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                if attempt.previous().len() >= 10 {
                    return attempt.error("too many redirects");
                }
                if let Some(host) = attempt.url().host_str()
                    && is_internal_host_literal(host)
                {
                    return attempt.error(ERR_INTERNAL);
                }
                attempt.follow()
            }))
            .build()
            .unwrap_or_else(|_| Client::new())
    })
}

fn admin_client() -> &'static Client {
    static CLIENT: OnceLock<Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap_or_else(|_| Client::new())
    })
}

async fn validate_public_url(url: &Url) -> Result<(), String> {
    let host = url.host_str().ok_or_else(|| ERR_INTERNAL.to_string())?;
    if host.contains('%') || host.eq_ignore_ascii_case("localhost") {
        return Err(ERR_INTERNAL.into());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        let port = url.port_or_known_default().unwrap_or(80);
        check_notification_address(&SocketAddr::new(ip, port).to_string())?;
        return Ok(());
    }
    let port = url.port_or_known_default().unwrap_or(80);
    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("resolve notification host: {e}"))?;
    let mut found = false;
    for addr in addrs {
        found = true;
        if is_internal_ip(addr.ip()) {
            return Err(ERR_INTERNAL.into());
        }
    }
    if !found {
        return Err(ERR_INTERNAL.into());
    }
    Ok(())
}

/// Applies the same title/link URL rewrites as `sendShoutrrrAlert`.
pub fn prepare_shoutrrr_url(
    raw_url: &str,
    title: &str,
    message: &str,
    link: &str,
    link_text: &str,
) -> Result<(String, String), String> {
    let mut url = Url::parse(raw_url).map_err(|e| format!("error parsing URL: {e}"))?;
    let scheme = url.scheme().to_string();
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let mut msg = message.to_string();
    if SUPPORTS_TITLE.contains(&scheme.as_str()) {
        pairs.push(("title".into(), title.into()));
    } else if scheme == "mattermost" {
        msg = format!("##### {title}\n\n{msg}");
    } else if scheme == "generic" && pairs.iter().any(|(k, _)| k == "template") {
        let title_key = pairs
            .iter()
            .find(|(k, _)| k == "titlekey")
            .map(|(_, v)| v.clone())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "title".into());
        pairs.push((format!("${title_key}"), title.into()));
    } else {
        msg = format!("{title}\n\n{msg}");
    }
    match scheme.as_str() {
        "ntfy" => pairs.push(("Actions".into(), format!("view, {link_text}, {link}"))),
        "lark" => pairs.push(("link".into(), link.into())),
        "bark" => pairs.push(("url".into(), link.into())),
        _ => msg.push_str(&format!("\n\n{link}")),
    }
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    url.set_query(None);
    if !pairs.is_empty() {
        let mut q = url.query_pairs_mut();
        for (k, v) in pairs {
            q.append_pair(&k, &v);
        }
    }
    Ok((url.to_string(), msg))
}

pub async fn send_public_notification(raw_url: &str, message: &str) -> Result<(), String> {
    if shoutrrr::is_matrix_url(raw_url) {
        let url = Url::parse(raw_url)
            .map_err(|_| "locating service: unknown service: \"matrix\"".to_string())?;
        validate_public_url(&url).await?;
        return shoutrrr::send_matrix(public_client(), &url, message).await;
    }
    if shoutrrr::is_smtp_url(raw_url) {
        let url = validate_public_smtp_url(raw_url).await?;
        return send_shoutrrr_smtp_url(&url, message).await;
    }
    if shoutrrr::is_mqtt_url(raw_url) {
        let url = Url::parse(raw_url)
            .map_err(|_| "locating service: unknown service: \"mqtt\"".to_string())?;
        let host = url.host_str().unwrap_or("localhost");
        let port = url
            .port()
            .unwrap_or(if url.scheme() == "mqtts" { 8883 } else { 1883 });
        validate_public_host_port(host, port).await?;
        return shoutrrr::send_mqtt(raw_url, message).await;
    }
    if shoutrrr::is_xmpp_url(raw_url) {
        let url = Url::parse(raw_url)
            .map_err(|_| "locating service: unknown service: \"xmpp\"".to_string())?;
        let host = url.host_str().ok_or_else(|| ERR_INTERNAL.to_string())?;
        let port = url
            .port()
            .unwrap_or(if url.scheme() == "xmpps" { 5223 } else { 5222 });
        validate_public_host_port(host, port).await?;
        return shoutrrr::send_xmpp(raw_url, message).await;
    }
    let requests = shoutrrr::build_requests(raw_url, message)?;
    for request in &requests {
        validate_public_url(&request.url).await?;
    }
    shoutrrr::send_requests(public_client(), requests).await
}

pub async fn send_shoutrrr(
    raw_url: &str,
    message: &str,
    allow_internal: bool,
) -> Result<(), String> {
    if !allow_internal {
        return send_public_notification(raw_url, message).await;
    }
    if shoutrrr::is_matrix_url(raw_url) {
        let url = Url::parse(raw_url)
            .map_err(|_| "locating service: unknown service: \"matrix\"".to_string())?;
        return shoutrrr::send_matrix(admin_client(), &url, message).await;
    }
    if shoutrrr::is_smtp_url(raw_url) {
        let url = parse_smtp_url(raw_url)?;
        return send_shoutrrr_smtp_url(&url, message).await;
    }
    if shoutrrr::is_mqtt_url(raw_url) {
        return shoutrrr::send_mqtt(raw_url, message).await;
    }
    if shoutrrr::is_xmpp_url(raw_url) {
        return shoutrrr::send_xmpp(raw_url, message).await;
    }
    let requests = shoutrrr::build_requests(raw_url, message)?;
    shoutrrr::send_requests(admin_client(), requests).await
}

async fn validate_public_host_port(host: &str, port: u16) -> Result<(), String> {
    if host.contains('%') || host.eq_ignore_ascii_case("localhost") {
        return Err(ERR_INTERNAL.into());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        check_notification_address(&SocketAddr::new(ip, port).to_string())?;
        return Ok(());
    }
    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("resolve notification host: {e}"))?;
    let mut found = false;
    for addr in addrs {
        found = true;
        if is_internal_ip(addr.ip()) {
            return Err(ERR_INTERNAL.into());
        }
    }
    if !found {
        return Err(ERR_INTERNAL.into());
    }
    Ok(())
}

async fn validate_public_smtp_url(raw_url: &str) -> Result<Url, String> {
    let url = parse_smtp_url(raw_url)?;
    let host = url.host_str().ok_or_else(|| ERR_INTERNAL.to_string())?;
    validate_public_host_port(host, url.port().unwrap_or(25)).await?;
    Ok(url)
}

fn parse_smtp_url(raw_url: &str) -> Result<Url, String> {
    Url::parse(raw_url).map_err(|_| "locating service: unknown service: \"smtp\"".to_string())
}

async fn send_shoutrrr_smtp_url(url: &Url, message: &str) -> Result<(), String> {
    let host = url
        .host_str()
        .ok_or_else(|| "smtp: host is required".to_string())?
        .to_string();
    let q = |key: &str| {
        url.query_pairs()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.into_owned())
    };
    let from_address = q("fromAddress")
        .or_else(|| q("from"))
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "smtp: fromAddress is required".to_string())?;
    let from_name = q("fromName").unwrap_or_default();
    let recipients = q("toAddresses")
        .or_else(|| q("to"))
        .map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if recipients.is_empty() {
        return Err("smtp: toAddresses is required".into());
    }
    let subject = q("subject").unwrap_or_default();
    let use_html = q("useHTML")
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "yes" | "true" | "1" | "on"))
        .unwrap_or(false);
    let mut from: Mailbox = from_address
        .parse()
        .map_err(|e| format!("invalid sender address: {e}"))?;
    if !from_name.is_empty() {
        from.name = Some(from_name);
    }
    let recipient_mailboxes: Vec<Mailbox> = recipients
        .iter()
        .map(|recipient| {
            recipient
                .parse()
                .map_err(|e| format!("invalid recipient {recipient}: {e}"))
        })
        .collect::<Result<_, _>>()?;
    // Go's Shoutrrr SMTP service formats mailboxes via net/mail.Address.String
    // (quoted display name) and always wraps the bare address in angle brackets.
    fn smtp_header_mailbox(mailbox: &Mailbox) -> String {
        let email = mailbox.email.to_string();
        match mailbox
            .name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            Some(name) => {
                let mut quoted = String::from("\"");
                for ch in name.chars() {
                    if ch == '"' || ch == '\\' {
                        quoted.push('\\');
                    }
                    quoted.push(ch);
                }
                quoted.push('"');
                format!("{quoted} <{email}>")
            }
            None => format!("<{email}>"),
        }
    }
    let build_message = |recipient: &Mailbox| -> Result<Message, String> {
        let from_header = smtp_header_mailbox(&from);
        let to_header = smtp_header_mailbox(recipient);
        let envelope = Envelope::new(Some(from.email.clone()), vec![recipient.email.clone()])
            .map_err(|e| e.to_string())?;
        let builder = Message::builder()
            .envelope(envelope)
            .raw_header(HeaderValue::dangerous_new_pre_encoded(
                HeaderName::new_from_ascii_str("From"),
                from_header.clone(),
                from_header,
            ))
            .raw_header(HeaderValue::dangerous_new_pre_encoded(
                HeaderName::new_from_ascii_str("To"),
                to_header.clone(),
                to_header,
            ))
            .subject(subject.clone());
        if use_html {
            builder
                .header(ContentType::TEXT_HTML)
                .body(message.to_string())
                .map_err(|e| e.to_string())
        } else {
            builder
                .header(ContentType::TEXT_PLAIN)
                .body(message.to_string())
                .map_err(|e| e.to_string())
        }
    };
    let messages: Vec<Message> = recipient_mailboxes
        .iter()
        .map(build_message)
        .collect::<Result<_, _>>()?;
    let port: u16 = url.port().unwrap_or(25);
    let encryption = q("encryption")
        .unwrap_or_else(|| "auto".into())
        .to_ascii_lowercase()
        .replace(['_', ' '], "");
    let use_starttls = q("useStartTLS")
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "yes" | "true" | "1" | "on"))
        .unwrap_or(true);
    let require_starttls = matches!(
        q("requirestarttls")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str(),
        "yes" | "true" | "1" | "on"
    );
    let skip_tls_verify = matches!(
        q("skiptlsverify")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str(),
        "yes" | "true" | "1" | "on"
    );
    let tls_parameters = || -> Result<TlsParameters, String> {
        let mut builder = TlsParameters::builder(host.clone());
        if skip_tls_verify {
            builder = builder.dangerous_accept_invalid_certs(true);
        }
        builder.build().map_err(|e| e.to_string())
    };
    let transport_builder = if encryption == "implicit"
        || encryption == "implicittls"
        || encryption == "ssl"
        || encryption == "tls"
        || (encryption == "auto" && port == 465)
    {
        AsyncSmtpTransport::<Tokio1Executor>::relay(&host).map_err(|e| e.to_string())?
    } else {
        let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host.clone());
        let tls = if encryption == "none" {
            Tls::None
        } else if encryption == "explicittls"
            || encryption == "starttls"
            || encryption == "auto"
            || use_starttls
        {
            if require_starttls {
                Tls::Required(tls_parameters()?)
            } else {
                Tls::Opportunistic(tls_parameters()?)
            }
        } else {
            Tls::None
        };
        builder = builder.tls(tls);
        builder
    };
    let mut transport_builder = transport_builder.port(port);
    let username = url.username().to_string();
    if !username.is_empty() {
        transport_builder = transport_builder.credentials(Credentials::new(
            username,
            url.password().unwrap_or("").to_string(),
        ));
    }
    let mailer = transport_builder.build();
    for message in messages {
        mailer.send(message).await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub async fn send_shoutrrr_alert(
    raw_url: &str,
    title: &str,
    message: &str,
    link: &str,
    link_text: &str,
    allow_internal: bool,
) -> Result<(), String> {
    let (url, body) = prepare_shoutrrr_url(raw_url, title, message, link, link_text)?;
    send_shoutrrr(&url, &body, allow_internal).await
}

#[derive(Debug, Default)]
struct SmtpConfig {
    enabled: bool,
    host: String,
    port: u16,
    username: String,
    password: String,
    tls: bool,
    sender_address: String,
    sender_name: String,
}

async fn load_smtp_config(pool: &SqlitePool) -> Result<SmtpConfig, String> {
    let raw: Option<String> =
        sqlx::query_scalar("SELECT CAST(value AS TEXT) FROM _params WHERE id = 'settings'")
            .fetch_optional(pool)
            .await
            .map_err(|e| e.to_string())?;
    let Some(raw) = raw else {
        return Ok(SmtpConfig::default());
    };
    let value: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
    let smtp = &value["smtp"];
    let meta = &value["meta"];
    Ok(SmtpConfig {
        enabled: smtp["enabled"].as_bool().unwrap_or(false),
        host: smtp["host"].as_str().unwrap_or("").to_string(),
        port: smtp["port"].as_u64().unwrap_or(587) as u16,
        username: smtp["username"].as_str().unwrap_or("").to_string(),
        password: smtp["password"].as_str().unwrap_or("").to_string(),
        tls: smtp["tls"].as_bool().unwrap_or(false),
        sender_address: meta["senderAddress"]
            .as_str()
            .unwrap_or("support@example.com")
            .to_string(),
        sender_name: meta["senderName"].as_str().unwrap_or("Support").to_string(),
    })
}

pub async fn send_email(
    pool: &SqlitePool,
    recipients: &[String],
    subject: &str,
    text: &str,
    html: Option<&str>,
) -> Result<(), String> {
    if recipients.is_empty() {
        return Ok(());
    }
    let config = load_smtp_config(pool).await?;
    if !config.enabled || config.host.trim().is_empty() {
        return Err("SMTP is not configured".into());
    }
    let from: Mailbox = format!("{} <{}>", config.sender_name, config.sender_address)
        .parse()
        .map_err(|e| format!("invalid sender address: {e}"))?;
    let mut builder = Message::builder().from(from).subject(subject);
    for recipient in recipients {
        let mailbox: Mailbox = recipient
            .parse()
            .map_err(|e| format!("invalid recipient {recipient}: {e}"))?;
        builder = builder.to(mailbox);
    }
    let message = if let Some(html) = html {
        builder
            .multipart(MultiPart::alternative_plain_html(
                text.to_string(),
                html.to_string(),
            ))
            .map_err(|e| e.to_string())?
    } else {
        builder
            .header(ContentType::TEXT_PLAIN)
            .body(text.to_string())
            .map_err(|e| e.to_string())?
    };

    let mut transport_builder = if config.tls {
        AsyncSmtpTransport::<Tokio1Executor>::relay(&config.host).map_err(|e| e.to_string())?
    } else {
        // PocketBase's mailyak client starts plain and upgrades when the
        // server supports STARTTLS (opportunistic), falling back to plain.
        let tls_parameters = TlsParameters::new(config.host.clone()).map_err(|e| e.to_string())?;
        AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(config.host.clone())
            .tls(Tls::Opportunistic(tls_parameters))
    };
    transport_builder = transport_builder.port(config.port);
    if !config.username.is_empty() {
        transport_builder = transport_builder.credentials(Credentials::new(
            config.username.clone(),
            config.password.clone(),
        ));
    }
    let mailer = transport_builder.build();
    mailer.send(message).await.map_err(|e| e.to_string())?;
    Ok(())
}

/// Render the Beszel alert email HTML using the ported email crate.
pub fn render_alert_html(
    title: &str,
    message: &str,
    link: &str,
    link_text: &str,
    settings_link: &str,
) -> Option<String> {
    email_rs::port::render_alert(json!({
        "Title": title,
        "Message": message,
        "Link": link,
        "LinkText": link_text,
        "SettingsLink": settings_link,
    }))
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_internal_addresses_and_allows_public() {
        for host in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.169.254",
            "100.64.0.0",
            "100.127.255.255",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            let addr = if host.contains(':') {
                format!("[{host}]:80")
            } else {
                format!("{host}:80")
            };
            assert_eq!(
                check_notification_address(&addr),
                Err(ERR_INTERNAL.to_string()),
                "host {host}"
            );
        }
        for host in ["8.8.8.8", "100.63.255.255", "100.128.0.0"] {
            assert_eq!(check_notification_address(&format!("{host}:443")), Ok(()));
        }
    }

    #[test]
    fn rewrites_title_and_link_urls() {
        let (url, msg) = prepare_shoutrrr_url(
            "ntfy://example.com/topic",
            "Title",
            "Message",
            "https://beszel.dev/system/1",
            "View system",
        )
        .unwrap();
        assert!(url.contains("title=Title"));
        assert!(
            url.contains("Actions=view%2C+View+system%2C+https%3A%2F%2Fbeszel.dev%2Fsystem%2F1")
        );
        assert_eq!(msg, "Message");

        let (url, msg) =
            prepare_shoutrrr_url("generic+https://example.com/hook", "T", "M", "L", "LT").unwrap();
        assert_eq!(url, "generic+https://example.com/hook");
        assert_eq!(msg, "T\n\nM\n\nL");

        let (_url, msg) =
            prepare_shoutrrr_url("mattermost://example.com/token", "T", "M", "L", "LT").unwrap();
        assert_eq!(msg, "##### T\n\nM\n\nL");

        let (url, _) = prepare_shoutrrr_url(
            "generic://example.com?template=json&titlekey=heading",
            "T",
            "M",
            "L",
            "LT",
        )
        .unwrap();
        assert!(url.contains("%24heading=T"));
    }

    #[tokio::test]
    async fn public_notifications_block_internal_destinations_without_hitting_them() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        for raw in [
            format!("generic+http://{addr}"),
            format!("generic+https://{addr}"),
            format!("generic+http://localhost:{}", addr.port()),
            format!("ntfy://{addr}/topic"),
            format!("matrix://user:password@{addr}/room?disabletls=yes"),
        ] {
            let err = send_public_notification(&raw, "test").await.unwrap_err();
            assert_eq!(err, ERR_INTERNAL, "url {raw}");
        }
    }

    #[tokio::test]
    async fn generic_webhook_delivers_message() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                let n = socket.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let req = String::from_utf8_lossy(&buf).to_string();
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                .await;
            req
        });
        send_shoutrrr(&format!("generic+http://{addr}/hook"), "hello", true)
            .await
            .unwrap();
        let req = server.await.unwrap();
        assert!(req.starts_with("POST /hook HTTP/1.1"));
        assert!(req.contains("hello"));
    }

    #[tokio::test]
    async fn unknown_service_error_matches_go() {
        let err = send_public_notification("unknown://example.com", "test")
            .await
            .unwrap_err();
        assert_eq!(err, "locating service: unknown service: \"unknown\"");
        let err = send_shoutrrr("not-a-url", "test", true).await.unwrap_err();
        assert_eq!(err, "locating service: unknown service: \"\"");
    }

    #[test]
    fn renders_alert_html() {
        let html =
            render_alert_html("Title", "Body", "https://x", "Open", "https://y").expect("html");
        assert!(html.contains("Title"));
        assert!(html.contains("Body"));
    }
    #[tokio::test]
    async fn smtp_opportunistic_starttls_falls_back_to_plain_when_server_lacks_starttls() {
        use sqlx::sqlite::SqlitePoolOptions;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = socket.into_split();
            writer.write_all(b"220 localhost ESMTP\r\n").await.unwrap();
            let mut reader = BufReader::new(reader);
            let mut line = String::new();
            let mut saw_mail_from = false;
            loop {
                line.clear();
                let n = reader.read_line(&mut line).await.unwrap();
                if n == 0 {
                    break;
                }
                let upper = line.trim().to_ascii_uppercase();
                if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                    // Deliberately no STARTTLS capability.
                    writer
                        .write_all(b"250-localhost\r\n250 SIZE 10240000\r\n")
                        .await
                        .unwrap();
                } else if upper.starts_with("MAIL FROM") {
                    saw_mail_from = true;
                    writer.write_all(b"250 OK\r\n").await.unwrap();
                } else if upper.starts_with("RCPT TO") {
                    writer.write_all(b"250 OK\r\n").await.unwrap();
                } else if upper == "DATA" {
                    writer
                        .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                        .await
                        .unwrap();
                    loop {
                        line.clear();
                        let n = reader.read_line(&mut line).await.unwrap();
                        if n == 0 || line == ".\r\n" || line == ".\n" {
                            break;
                        }
                    }
                    writer.write_all(b"250 OK\r\n").await.unwrap();
                } else if upper.starts_with("QUIT") {
                    writer.write_all(b"221 Bye\r\n").await.unwrap();
                    break;
                } else {
                    writer.write_all(b"250 OK\r\n").await.unwrap();
                }
            }
            saw_mail_from
        });
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query("CREATE TABLE _params (id TEXT PRIMARY KEY, value TEXT)")
            .execute(&pool)
            .await
            .unwrap();
        let settings = json!({
            "meta": {"senderAddress": "alerts@example.com", "senderName": "Beszel"},
            "smtp": {
                "enabled": true,
                "host": "127.0.0.1",
                "port": addr.port(),
                "username": "",
                "password": "",
                "tls": false
            }
        });
        sqlx::query("INSERT INTO _params VALUES ('settings', ?)")
            .bind(settings.to_string())
            .execute(&pool)
            .await
            .unwrap();
        send_email(
            &pool,
            &["recipient@example.com".to_string()],
            "Subject",
            "Body",
            None,
        )
        .await
        .unwrap();
        assert!(
            server.await.unwrap(),
            "SMTP conversation should reach MAIL FROM"
        );
    }

    #[tokio::test]
    async fn shoutrrr_smtp_url_sends_subject_and_body() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = socket.into_split();
            writer.write_all(b"220 localhost ESMTP\r\n").await.unwrap();
            let mut reader = BufReader::new(reader);
            let mut line = String::new();
            let mut data = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
                let upper = line.trim().to_ascii_uppercase();
                if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                    writer
                        .write_all(b"250-localhost\r\n250-AUTH PLAIN\r\n250 SIZE 10240000\r\n")
                        .await
                        .unwrap();
                } else if upper.starts_with("AUTH") {
                    writer
                        .write_all(b"235 2.7.0 Authentication successful\r\n")
                        .await
                        .unwrap();
                } else if upper.starts_with("MAIL FROM") || upper.starts_with("RCPT TO") {
                    writer.write_all(b"250 OK\r\n").await.unwrap();
                } else if upper == "DATA" {
                    writer
                        .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                        .await
                        .unwrap();
                    loop {
                        line.clear();
                        if reader.read_line(&mut line).await.unwrap() == 0 || line.trim_end() == "."
                        {
                            break;
                        }
                        data.push_str(&line);
                    }
                    writer.write_all(b"250 OK\r\n").await.unwrap();
                } else if upper.starts_with("QUIT") {
                    writer.write_all(b"221 Bye\r\n").await.unwrap();
                    break;
                } else {
                    writer.write_all(b"250 OK\r\n").await.unwrap();
                }
            }
            data
        });
        let url = Url::parse(&format!(
            "smtp://user:pass@127.0.0.1:{}/?fromAddress=sender@example.com&fromName=Beszel&toAddresses=recipient@example.com&subject=Alert&encryption=none",
            addr.port()
        ))
        .unwrap();
        send_shoutrrr_smtp_url(&url, "Disk usage alert body")
            .await
            .unwrap();
        let data = server.await.unwrap();
        assert!(data.contains("Subject: Alert"), "captured mail: {data}");
        assert!(
            data.contains("From: \"Beszel\" <sender@example.com>"),
            "captured mail: {data}"
        );
        assert!(
            data.contains("To: <recipient@example.com>"),
            "captured mail: {data}"
        );
        assert!(
            data.contains("Disk usage alert body"),
            "captured mail: {data}"
        );
    }
}
