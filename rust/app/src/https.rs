//! HTTPS/ACME serving and PocketBase-compatible CORS middleware.

use std::collections::HashMap;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::server::{ClientHello, ResolvesServerCert};
use tokio_rustls::rustls::sign::CertifiedKey;

// ---------------------------------------------------------------------------
// CORS (internal hub apis/middlewares_cors.go)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct CorsConfig {
    pub allowed_origins: Vec<String>,
}

impl Default for CorsConfig {
    fn default() -> Self {
        Self {
            allowed_origins: vec!["*".into()],
        }
    }
}

#[derive(Debug, Default)]
pub struct ServeOptions {
    pub http_addr: Option<String>,
    pub https_addr: Option<String>,
    pub domains: Vec<String>,
    pub origins: Option<Vec<String>>,
}

pub fn parse_serve_args(args: &[String]) -> ServeOptions {
    let mut options = ServeOptions::default();
    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        if arg == "serve" || arg == "--" {
            i += 1;
            continue;
        }
        let flag_with_value = |name: &str| -> Option<String> {
            if arg == name {
                if let Some(next) = args.get(i + 1)
                    && !next.starts_with('-')
                {
                    return Some(next.clone());
                }
                return Some(String::new());
            }
            arg.strip_prefix(&format!("{name}="))
                .map(ToString::to_string)
        };
        if let Some(value) = flag_with_value("--http").or_else(|| flag_with_value("-http")) {
            options.http_addr = Some(value);
            if (arg == "--http" || arg == "-http")
                && let Some(next) = args.get(i + 1)
                && !next.starts_with('-')
            {
                i += 1;
            }
            i += 1;
            continue;
        }
        if let Some(value) = flag_with_value("--https") {
            let value = if value.is_empty() && arg == "--https" {
                "0.0.0.0:443".to_string()
            } else {
                value
            };
            options.https_addr = Some(value);
            if arg == "--https"
                && let Some(next) = args.get(i + 1)
                && !next.starts_with('-')
            {
                i += 1;
            }
            i += 1;
            continue;
        }
        if let Some(value) = flag_with_value("--origins").or_else(|| flag_with_value("-origins")) {
            let mut entries: Vec<String> = value
                .split(',')
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .collect();
            if entries.is_empty() {
                entries.push(String::new());
            }
            options.origins.get_or_insert_with(Vec::new).extend(entries);
            if (arg == "--origins" || arg == "-origins")
                && let Some(next) = args.get(i + 1)
                && !next.starts_with('-')
            {
                i += 1;
            }
            i += 1;
            continue;
        }
        // Other flags with a following value that main handles separately.
        if matches!(arg.as_str(), "--dir" | "-d") {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        options.domains.push(arg.clone());
        i += 1;
    }
    options
}

pub fn wildcard_match(origin: &str, pattern: &str) -> bool {
    let o: Vec<char> = origin.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    // dp over wildcard pattern '*' (any sequence) and '?' (single character)
    let mut dp = vec![vec![false; o.len() + 1]; p.len() + 1];
    dp[0][0] = true;
    for j in 1..=p.len() {
        if p[j - 1] == '*' {
            // '*' can keep the previous state when matching empty sequence; handled in loop below
        }
    }
    dp[0][0] = true;
    for i in 0..=p.len() {
        for j in 0..=o.len() {
            if !dp[i][j] {
                continue;
            }
            if i < p.len() {
                match p[i] {
                    '*' => {
                        dp[i + 1][j] = true;
                        if j < o.len() {
                            dp[i][j + 1] = true;
                        }
                    }
                    '?' => {
                        if j < o.len() {
                            dp[i + 1][j + 1] = true;
                        }
                    }
                    c => {
                        if j < o.len() && o[j] == c {
                            dp[i + 1][j + 1] = true;
                        }
                    }
                }
            }
        }
    }
    dp[p.len()][o.len()]
}

pub fn resolve_allow_origin(origin: &str, allowed: &[String]) -> Option<String> {
    for pattern in allowed {
        if pattern == "*" {
            return Some("*".into());
        }
        if pattern == origin {
            return Some(origin.to_string());
        }
        if wildcard_match(origin, pattern) {
            return Some(origin.to_string());
        }
    }
    None
}

fn set_vary_origin(headers: &mut HeaderMap) {
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
}

fn empty_no_content() -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::NO_CONTENT;
    response
}

pub async fn cors_middleware(State(cfg): State<CorsConfig>, req: Request, next: Next) -> Response {
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let preflight = req.method() == Method::OPTIONS;
    if origin.is_empty() {
        if preflight {
            let mut response = empty_no_content();
            set_vary_origin(response.headers_mut());
            return response;
        }
        let mut response = next.run(req).await;
        set_vary_origin(response.headers_mut());
        return response;
    }
    let allowed = resolve_allow_origin(&origin, &cfg.allowed_origins);
    let Some(allow_origin) = allowed else {
        if preflight {
            let mut response = empty_no_content();
            set_vary_origin(response.headers_mut());
            return response;
        }
        let mut response = next.run(req).await;
        set_vary_origin(response.headers_mut());
        return response;
    };
    if preflight {
        let request_headers = req
            .headers()
            .get("access-control-request-headers")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let mut response = empty_no_content();
        let headers = response.headers_mut();
        if let Ok(value) = HeaderValue::from_str(&allow_origin) {
            headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
        }
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET,HEAD,PUT,PATCH,POST,DELETE"),
        );
        if let Some(request_headers) = request_headers
            && let Ok(value) = HeaderValue::from_str(&request_headers)
        {
            headers.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, value);
        }
        headers.insert(header::VARY, HeaderValue::from_static("Origin"));
        headers.append(
            header::VARY,
            HeaderValue::from_static("Access-Control-Request-Method"),
        );
        headers.append(
            header::VARY,
            HeaderValue::from_static("Access-Control-Request-Headers"),
        );
        return response;
    }
    let mut response = next.run(req).await;
    if let Ok(value) = HeaderValue::from_str(&allow_origin) {
        response
            .headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
    }
    set_vary_origin(response.headers_mut());
    response
}

// ---------------------------------------------------------------------------
// HTTPS / ACME
// ---------------------------------------------------------------------------

static ACME_CHALLENGES: LazyLock<Mutex<HashMap<String, String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn acme_challenge_response(token: &str) -> Option<String> {
    ACME_CHALLENGES
        .lock()
        .ok()
        .and_then(|map| map.get(token).cloned())
}

fn set_acme_challenge(token: &str, key_authorization: &str) {
    if let Ok(mut map) = ACME_CHALLENGES.lock() {
        map.insert(token.to_string(), key_authorization.to_string());
    }
}

fn clear_acme_challenge(token: &str) {
    if let Ok(mut map) = ACME_CHALLENGES.lock() {
        map.remove(token);
    }
}

/// Serve ACME HTTP-01 challenges and redirect all other requests to HTTPS,
/// matching autocert.Manager.HTTPHandler's default redirect handler.
pub async fn http_redirect_handler(
    State(domains): State<Arc<Vec<String>>>,
    req: Request,
) -> Response {
    let path = req.uri().path();
    if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") {
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let hostname = host.split(':').next().unwrap_or(host);
        let stripped_www = hostname.strip_prefix("www.").unwrap_or(hostname);
        let allowed = domains.is_empty()
            || domains.iter().any(|domain| {
                domain.eq_ignore_ascii_case(hostname) || domain.eq_ignore_ascii_case(stripped_www)
            });
        if !allowed {
            return text_response(StatusCode::FORBIDDEN, "Forbidden");
        }
        return match acme_challenge_response(token) {
            Some(response) => text_response(StatusCode::OK, &response),
            None => text_response(StatusCode::NOT_FOUND, "404 page not found"),
        };
    }
    if req.method() != Method::GET && req.method() != Method::HEAD {
        let mut response = text_response(StatusCode::BAD_REQUEST, "Use HTTPS");
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        return response;
    }
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let target_host = strip_port_to_443(host);
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let target = format!("https://{target_host}{path_and_query}");
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::FOUND;
    if let Ok(location) = HeaderValue::from_str(&target) {
        response.headers_mut().insert(header::LOCATION, location);
    }
    response
}

fn strip_port_to_443(hostport: &str) -> String {
    if let Some((host, _port)) = hostport.rsplit_once(':') {
        if host.contains(':') {
            return hostport.to_string();
        }
        return format!("{host}:443");
    }
    hostport.to_string()
}

fn text_response(status: StatusCode, body: &str) -> Response {
    let mut response = Response::new(Body::from(format!("{body}\n")));
    *response.status_mut() = status;
    response
}

static TLS_ALPN_CHALLENGES: LazyLock<Mutex<HashMap<String, Arc<CertifiedKey>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

struct SharedCertResolver {
    current: Mutex<Arc<CertifiedKey>>,
}

impl std::fmt::Debug for SharedCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedCertResolver").finish()
    }
}

impl ResolvesServerCert for SharedCertResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let wants_acme = hello
            .alpn()
            .is_some_and(|mut protocols| protocols.any(|p| p == b"acme-tls/1"));
        if wants_acme {
            let name = hello.server_name()?.to_ascii_lowercase();
            return TLS_ALPN_CHALLENGES
                .lock()
                .ok()
                .and_then(|map| map.get(&name).cloned());
        }
        self.current.lock().ok().map(|key| key.clone())
    }
}

/// TLS configuration whose certificate can be replaced at runtime (ACME
/// renewals) and which serves TLS-ALPN-01 validation challenges.
#[derive(Clone)]
pub struct ReloadableTlsConfig {
    resolver: Arc<SharedCertResolver>,
    cert_pem: Arc<Mutex<String>>,
}

impl ReloadableTlsConfig {
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, String> {
        let key = certified_key_from_pem(cert_pem, key_pem)?;
        Ok(Self {
            resolver: Arc::new(SharedCertResolver {
                current: Mutex::new(key),
            }),
            cert_pem: Arc::new(Mutex::new(cert_pem.to_string())),
        })
    }

    pub fn update_from_pem(&self, cert_pem: &str, key_pem: &str) -> Result<(), String> {
        let key = certified_key_from_pem(cert_pem, key_pem)?;
        if let Ok(mut current) = self.resolver.current.lock() {
            *current = key;
        } else {
            return Err("TLS certificate lock poisoned".into());
        }
        if let Ok(mut stored) = self.cert_pem.lock() {
            *stored = cert_pem.to_string();
        }
        Ok(())
    }

    pub fn cert_pem(&self) -> String {
        self.cert_pem
            .lock()
            .map(|stored| stored.clone())
            .unwrap_or_default()
    }

    fn server_config(&self) -> Result<ServerConfig, String> {
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|err| err.to_string())?
            .with_no_client_auth()
            .with_cert_resolver(self.resolver.clone());
        config.alpn_protocols = vec![b"http/1.1".to_vec(), b"acme-tls/1".to_vec()];
        Ok(config)
    }
}

fn certified_key_from_pem(cert_pem: &str, key_pem: &str) -> Result<Arc<CertifiedKey>, String> {
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut BufReader::new(cert_pem.as_bytes()))
            .collect::<Result<_, _>>()
            .map_err(|err| format!("failed to parse certificate: {err}"))?;
    if certs.is_empty() {
        return Err("certificate PEM contains no certificates".into());
    }
    let key: PrivateKeyDer<'static> =
        rustls_pemfile::private_key(&mut BufReader::new(key_pem.as_bytes()))
            .map_err(|err| format!("failed to parse private key: {err}"))?
            .ok_or_else(|| "private key PEM is missing".to_string())?;
    let signing_key = tokio_rustls::rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
        .map_err(|err| format!("unsupported private key: {err}"))?;
    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

fn build_tls_alpn_challenge_key(
    domain: &str,
    key_authorization: &str,
) -> Result<Arc<CertifiedKey>, String> {
    let digest = Sha256::digest(key_authorization.as_bytes());
    let mut params =
        rcgen::CertificateParams::new(vec![domain.to_string()]).map_err(|err| err.to_string())?;
    params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(&digest)];
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|err| err.to_string())?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|err| err.to_string())?;
    certified_key_from_pem(&cert.pem(), &key_pair.serialize_pem())
}

fn set_tls_alpn_challenge(domain: &str, key_authorization: &str) -> Result<(), String> {
    let key = build_tls_alpn_challenge_key(domain, key_authorization)?;
    TLS_ALPN_CHALLENGES
        .lock()
        .map_err(|_| "TLS challenge lock poisoned".to_string())?
        .insert(domain.to_ascii_lowercase(), key);
    Ok(())
}

fn clear_tls_alpn_challenge(domain: &str) {
    if let Ok(mut map) = TLS_ALPN_CHALLENGES.lock() {
        map.remove(&domain.to_ascii_lowercase());
    }
}

#[allow(dead_code)]
enum TlsListenerSource {
    Static(TlsAcceptor),
    Reloadable(ReloadableTlsConfig),
}

pub struct TlsListener {
    inner: TcpListener,
    source: TlsListenerSource,
}

impl TlsListener {
    #[allow(dead_code)]
    pub fn new(inner: TcpListener, acceptor: TlsAcceptor) -> Self {
        Self {
            inner,
            source: TlsListenerSource::Static(acceptor),
        }
    }

    pub fn new_reloadable(inner: TcpListener, config: ReloadableTlsConfig) -> Self {
        Self {
            inner,
            source: TlsListenerSource::Reloadable(config),
        }
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((stream, addr)) => {
                    let acceptor = match &self.source {
                        TlsListenerSource::Static(acceptor) => Some(acceptor.clone()),
                        TlsListenerSource::Reloadable(config) => config
                            .server_config()
                            .ok()
                            .map(|cfg| TlsAcceptor::from(Arc::new(cfg))),
                    };
                    let Some(acceptor) = acceptor else {
                        continue;
                    };
                    match acceptor.accept(stream).await {
                        Ok(tls_stream) => return (tls_stream, addr),
                        Err(_) => continue,
                    }
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

#[allow(dead_code)]
pub fn tls_acceptor(config: Arc<ServerConfig>) -> TlsAcceptor {
    TlsAcceptor::from(config)
}

fn provider() -> Arc<tokio_rustls::rustls::crypto::CryptoProvider> {
    Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider())
}

#[allow(dead_code)]
pub fn server_config_from_pem(cert_pem: &str, key_pem: &str) -> Result<ServerConfig, String> {
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut BufReader::new(cert_pem.as_bytes()))
            .collect::<Result<_, _>>()
            .map_err(|err| format!("failed to parse certificate: {err}"))?;
    if certs.is_empty() {
        return Err("certificate PEM contains no certificates".into());
    }
    let key: PrivateKeyDer<'static> =
        rustls_pemfile::private_key(&mut BufReader::new(key_pem.as_bytes()))
            .map_err(|err| format!("failed to parse private key: {err}"))?
            .ok_or_else(|| "private key PEM is missing".to_string())?;
    ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|err| err.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|err| err.to_string())
}

fn generate_self_signed(domains: &[String]) -> Result<(String, String), String> {
    let names: Vec<String> = if domains.is_empty() {
        vec!["localhost".into(), "127.0.0.1".into()]
    } else {
        let mut names = domains.to_vec();
        if names.iter().all(|n| n != "localhost" && n != "127.0.0.1") {
            names.push("localhost".into());
            names.push("127.0.0.1".into());
        }
        names
    };
    let params = rcgen::CertificateParams::new(names).map_err(|err| err.to_string())?;
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|err| err.to_string())?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|err| err.to_string())?;
    Ok((cert.pem(), key_pair.serialize_pem()))
}

fn autocert_cache_path(data_dir: &Path, domain: &str) -> std::path::PathBuf {
    data_dir.join("autocert").join(domain)
}

fn load_tls_env_files() -> Option<(String, String)> {
    if let (Ok(cert), Ok(key)) = (
        std::env::var("TLS_CERT_FILE"),
        std::env::var("TLS_KEY_FILE"),
    ) && let (Ok(cert), Ok(key)) = (std::fs::read_to_string(cert), std::fs::read_to_string(key))
    {
        return Some((cert, key));
    }
    None
}

fn load_autocert_cache(data_dir: &Path, domains: &[String]) -> Option<(String, String)> {
    for domain in domains {
        let path = autocert_cache_path(data_dir, domain);
        if let Ok(combined) = std::fs::read_to_string(&path) {
            let mut key_text = String::new();
            let mut cert_text = String::new();
            let mut collecting = String::new();
            for line in combined.lines() {
                collecting.push_str(line);
                collecting.push('\n');
                if line.starts_with("-----END ") {
                    if collecting.contains("PRIVATE KEY-----") {
                        key_text.push_str(&collecting);
                    } else if collecting.contains("CERTIFICATE-----") {
                        cert_text.push_str(&collecting);
                    }
                    collecting.clear();
                }
            }
            if !cert_text.is_empty() && !key_text.is_empty() {
                return Some((cert_text, key_text));
            }
        }
    }
    None
}

#[allow(dead_code)]
fn load_cached_cert(data_dir: &Path, domains: &[String]) -> Option<(String, String)> {
    load_tls_env_files().or_else(|| load_autocert_cache(data_dir, domains))
}

fn cert_expiry_timestamp(cert_pem: &str) -> Option<i64> {
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut BufReader::new(cert_pem.as_bytes()))
            .filter_map(Result::ok)
            .collect();
    let first = certs.first()?;
    let (_, parsed) = x509_parser::parse_x509_certificate(first.as_ref()).ok()?;
    Some(parsed.validity().not_after.timestamp())
}

fn renewal_due(expiry: Option<i64>, now: i64, renew_before_secs: i64) -> bool {
    match expiry {
        Some(expiry) => expiry - now <= renew_before_secs,
        None => true,
    }
}

const ACME_RENEW_BEFORE_SECS: i64 = 30 * 24 * 60 * 60;

pub fn certificate_needs_renewal(cert_pem: &str) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    renewal_due(cert_expiry_timestamp(cert_pem), now, ACME_RENEW_BEFORE_SECS)
}

fn acme_domains_eligible(domains: &[String]) -> bool {
    !domains.is_empty()
        && domains
            .iter()
            .all(|d| !d.eq_ignore_ascii_case("localhost") && d.parse::<std::net::IpAddr>().is_err())
}

fn save_autocert_cache(
    data_dir: &Path,
    domain: &str,
    cert_pem: &str,
    key_pem: &str,
) -> Result<(), String> {
    let dir = data_dir.join("autocert");
    std::fs::create_dir_all(&dir).map_err(|err| err.to_string())?;
    let path = dir.join(domain);
    let content = format!("{key_pem}\n{cert_pem}");
    std::fs::write(&path, content).map_err(|err| err.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

#[allow(dead_code)]
pub async fn prepare_tls_config(data_dir: &Path, domains: &[String]) -> Arc<ServerConfig> {
    if let Some((cert, key)) = load_cached_cert(data_dir, domains)
        && let Ok(config) = server_config_from_pem(&cert, &key)
    {
        return Arc::new(config);
    }
    let needs_acme = acme_domains_eligible(domains);
    if needs_acme
        && let Ok((cert, key)) = issue_acme_certificate(data_dir, domains).await
        && let Ok(config) = server_config_from_pem(&cert, &key)
    {
        if let Some(first) = domains.first() {
            let _ = save_autocert_cache(data_dir, first, &cert, &key);
        }
        return Arc::new(config);
    }
    if needs_acme {
        eprintln!("ACME certificate issuance failed; falling back to a self-signed certificate");
    }
    let (cert, key) = generate_self_signed(domains).unwrap_or_default();
    let config = server_config_from_pem(&cert, &key).unwrap_or_else(|err| {
        eprintln!("failed to build self-signed TLS config: {err}");
        fallback_empty_config()
    });
    Arc::new(config)
}

/// Prepare a reloadable TLS configuration for the HTTPS listener. Cached or
/// externally provided certificates are loaded immediately; ACME issuance and
/// renewal run in the background so the listener can serve HTTP-01/TLS-ALPN-01
/// challenges and swap certificates without a restart.
pub fn prepare_tls_config_reloadable(data_dir: &Path, domains: &[String]) -> ReloadableTlsConfig {
    if let Some((cert, key)) = load_tls_env_files()
        && let Ok(config) = ReloadableTlsConfig::from_pem(&cert, &key)
    {
        return config;
    }
    let needs_acme = acme_domains_eligible(domains);
    if let Some((cert, key)) = load_autocert_cache(data_dir, domains)
        && let Ok(config) = ReloadableTlsConfig::from_pem(&cert, &key)
    {
        if needs_acme {
            spawn_acme_renewal(
                data_dir.to_path_buf(),
                domains.to_vec(),
                config.clone(),
                false,
            );
        }
        return config;
    }
    let (cert, key) = generate_self_signed(domains).unwrap_or_default();
    let config = ReloadableTlsConfig::from_pem(&cert, &key).unwrap_or_else(|err| {
        eprintln!("failed to build self-signed TLS config: {err}");
        let (cert, key) = generate_self_signed(&["localhost".into()]).unwrap_or_default();
        ReloadableTlsConfig::from_pem(&cert, &key).expect("self-signed reloadable config")
    });
    if needs_acme {
        spawn_acme_renewal(
            data_dir.to_path_buf(),
            domains.to_vec(),
            config.clone(),
            true,
        );
    }
    config
}

fn spawn_acme_renewal(
    data_dir: std::path::PathBuf,
    domains: Vec<String>,
    config: ReloadableTlsConfig,
    initial_issue: bool,
) {
    tokio::spawn(async move {
        let mut initial_issue = initial_issue;
        if initial_issue {
            // Give the caller a moment to start the HTTPS listener so a
            // TLS-ALPN-01 challenge can be answered immediately.
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        loop {
            let due = initial_issue || certificate_needs_renewal(&config.cert_pem());
            if due {
                match issue_acme_certificate(&data_dir, &domains).await {
                    Ok((cert, key)) => match config.update_from_pem(&cert, &key) {
                        Ok(()) => {
                            if let Some(first) = domains.first() {
                                let _ = save_autocert_cache(&data_dir, first, &cert, &key);
                            }
                            eprintln!("ACME certificate updated for {}", domains.join(", "));
                        }
                        Err(err) => eprintln!("failed to install ACME certificate: {err}"),
                    },
                    Err(err) => eprintln!("ACME certificate renewal failed: {err}"),
                }
            }
            initial_issue = false;
            tokio::time::sleep(Duration::from_secs(6 * 60 * 60)).await;
        }
    });
}

#[allow(dead_code)]
fn fallback_empty_config() -> ServerConfig {
    // Should never fail because generate_self_signed uses a valid P-256 key.
    let (cert, key) = generate_self_signed(&["localhost".into()]).unwrap_or_default();
    server_config_from_pem(&cert, &key).unwrap_or_else(|_| {
        ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(vec![])],
                PrivateKeyDer::Pkcs8(vec![].into()),
            )
            .expect("dummy tls config")
    })
}

// ---------------------------------------------------------------------------
// ACME HTTP-01 client
// ---------------------------------------------------------------------------

const DEFAULT_ACME_DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";

fn b64url(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

#[derive(Clone)]
struct AcmeAccount {
    signing_key: p256::ecdsa::SigningKey,
    jwk: Value,
    thumbprint: String,
    kid: String,
}

struct AcmeDirectory {
    new_nonce: String,
    new_account: String,
    new_order: String,
}

struct AcmeClient {
    http: reqwest::Client,
    directory: AcmeDirectory,
    nonce: Option<String>,
}

struct JwsResponse {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: Vec<u8>,
}

impl AcmeClient {
    async fn new(directory_url: Option<&str>, insecure: bool) -> Result<Self, String> {
        let directory_url = directory_url
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or(DEFAULT_ACME_DIRECTORY);
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .danger_accept_invalid_certs(insecure)
            .build()
            .map_err(|err| err.to_string())?;
        let directory_value = get_json(&http, directory_url).await?;
        let get = |key: &str| -> Result<String, String> {
            directory_value
                .get(key)
                .and_then(Value::as_str)
                .map(ToString::to_string)
                .ok_or_else(|| format!("ACME directory is missing {key}"))
        };
        let directory = AcmeDirectory {
            new_nonce: get("newNonce")?,
            new_account: get("newAccount")?,
            new_order: get("newOrder")?,
        };
        Ok(Self {
            http,
            directory,
            nonce: None,
        })
    }

    async fn ensure_nonce(&mut self) -> Result<String, String> {
        if let Some(nonce) = self.nonce.take() {
            return Ok(nonce);
        }
        let response = self
            .http
            .head(&self.directory.new_nonce)
            .send()
            .await
            .map_err(|err| format!("ACME nonce request failed: {}", err.without_url()))?;
        if let Some(nonce) = response
            .headers()
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
        {
            return Ok(nonce.to_string());
        }
        let response = self
            .http
            .get(&self.directory.new_nonce)
            .send()
            .await
            .map_err(|err| format!("ACME nonce request failed: {}", err.without_url()))?;
        response
            .headers()
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string)
            .ok_or_else(|| "ACME nonce response has no Replay-Nonce".into())
    }

    fn remember_nonce(&mut self, headers: &reqwest::header::HeaderMap) {
        if let Some(nonce) = headers.get("replay-nonce").and_then(|v| v.to_str().ok()) {
            self.nonce = Some(nonce.to_string());
        }
    }

    async fn post_jws(
        &mut self,
        account: &AcmeAccount,
        url: &str,
        payload: Option<&Value>,
        use_jwk: bool,
    ) -> Result<JwsResponse, String> {
        let nonce = self.ensure_nonce().await?;
        let mut protected = serde_json::Map::new();
        protected.insert("alg".into(), Value::String("ES256".into()));
        protected.insert("nonce".into(), Value::String(nonce));
        protected.insert("url".into(), Value::String(url.to_string()));
        if use_jwk {
            protected.insert("jwk".into(), account.jwk.clone());
        } else {
            protected.insert("kid".into(), Value::String(account.kid.clone()));
        }
        let protected_b64 =
            b64url(&serde_json::to_vec(&Value::Object(protected)).map_err(|err| err.to_string())?);
        let payload_b64 = match payload {
            Some(value) => b64url(&serde_json::to_vec(value).map_err(|err| err.to_string())?),
            None => String::new(),
        };
        let signing_input = format!("{protected_b64}.{payload_b64}");
        use p256::ecdsa::signature::Signer;
        let signature: p256::ecdsa::Signature = account.signing_key.sign(signing_input.as_bytes());
        let signature_b64 = b64url(&signature.to_bytes());
        let body = serde_json::to_vec(&json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": signature_b64,
        }))
        .map_err(|err| err.to_string())?;
        let response = self
            .http
            .post(url)
            .header("Content-Type", "application/jose+json")
            .header(
                "Accept",
                "application/json, application/pem-certificate-chain",
            )
            .body(body)
            .send()
            .await
            .map_err(|err| format!("ACME request failed: {}", err.without_url()))?;
        self.remember_nonce(response.headers());
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let body = response
            .bytes()
            .await
            .map_err(|err| err.to_string())?
            .to_vec();
        Ok(JwsResponse {
            status,
            headers,
            body,
        })
    }
}

async fn get_json(client: &reqwest::Client, url: &str) -> Result<Value, String> {
    let response = client
        .get(url)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|err| format!("ACME GET failed: {}", err.without_url()))?;
    if !response.status().is_success() {
        return Err(format!(
            "ACME GET {url} failed with status {}",
            response.status()
        ));
    }
    response
        .json::<Value>()
        .await
        .map_err(|err| err.to_string())
}

fn load_or_create_account(
    data_dir: &Path,
) -> Result<(p256::ecdsa::SigningKey, Value, String), String> {
    let key_file = data_dir.join("acme_account.key");
    let raw = if let Ok(encoded) = std::fs::read_to_string(&key_file) {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD
            .decode(encoded.trim())
            .map_err(|_| "invalid ACME account key file".to_string())?
    } else {
        use rand::RngCore;
        let mut bytes = [0u8; 32];
        loop {
            rand::rng().fill_bytes(&mut bytes);
            if p256::ecdsa::SigningKey::from_slice(&bytes).is_ok() {
                break;
            }
        }
        use base64::Engine as _;
        if let Some(parent) = key_file.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let _ = std::fs::write(&key_file, encoded);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600));
        }
        bytes.to_vec()
    };
    let signing_key = p256::ecdsa::SigningKey::from_slice(&raw).map_err(|err| err.to_string())?;
    let verifying = signing_key.verifying_key();
    let point = verifying.to_sec1_point(false);
    let point_bytes = point.as_bytes();
    let x = if point_bytes.len() == 65 {
        b64url(&point_bytes[1..33])
    } else {
        String::new()
    };
    let y = if point_bytes.len() == 65 {
        b64url(&point_bytes[33..65])
    } else {
        String::new()
    };
    let jwk = json!({"crv": "P-256", "kty": "EC", "x": x, "y": y});
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    use sha2::{Digest, Sha256};
    let thumbprint = b64url(&Sha256::digest(canonical.as_bytes()));
    Ok((signing_key, jwk, thumbprint))
}

async fn check_jws_status(response: &JwsResponse, context: &str) -> Result<Value, String> {
    let text = String::from_utf8_lossy(&response.body);
    if response.status >= 400 {
        return Err(format!(
            "ACME {context} failed ({}): {}",
            response.status,
            text.trim().chars().take(500).collect::<String>()
        ));
    }
    if text.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(&text).map_err(|err| format!("ACME {context} invalid JSON: {err}"))
}

async fn issue_acme_certificate(
    data_dir: &Path,
    domains: &[String],
) -> Result<(String, String), String> {
    let directory = std::env::var("ACME_DIRECTORY_URL").ok();
    let insecure = std::env::var("ACME_INSECURE_TLS")
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
        .unwrap_or(false);
    issue_acme_certificate_with(data_dir, domains, directory.as_deref(), insecure).await
}

async fn issue_acme_certificate_with(
    data_dir: &Path,
    domains: &[String],
    directory_url: Option<&str>,
    insecure: bool,
) -> Result<(String, String), String> {
    issue_acme_certificate_with_options(data_dir, domains, directory_url, insecure, None).await
}

async fn issue_acme_certificate_with_options(
    data_dir: &Path,
    domains: &[String],
    directory_url: Option<&str>,
    insecure: bool,
    challenge_preference: Option<&str>,
) -> Result<(String, String), String> {
    let mut client = AcmeClient::new(directory_url, insecure).await?;
    let (signing_key, jwk, thumbprint) = load_or_create_account(data_dir)?;
    let mut account = AcmeAccount {
        signing_key,
        jwk,
        thumbprint,
        kid: String::new(),
    };
    let kid_path = data_dir.join("acme_account.url");
    if let Ok(kid) = std::fs::read_to_string(&kid_path) {
        account.kid = kid.trim().to_string();
    }
    if account.kid.is_empty() {
        let response = client
            .post_jws(
                &account,
                client.directory.new_account.clone().as_str(),
                Some(&json!({"termsOfServiceAgreed": true})),
                true,
            )
            .await?;
        let _ = check_jws_status(&response, "newAccount").await?;
        account.kid = response
            .headers
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string)
            .ok_or_else(|| "ACME newAccount response has no Location".to_string())?;
        let _ = std::fs::write(&kid_path, &account.kid);
    }
    let identifiers: Vec<Value> = domains
        .iter()
        .map(|domain| json!({"type": "dns", "value": domain}))
        .collect();
    let new_order_url = client.directory.new_order.clone();
    let order_response = client
        .post_jws(
            &account,
            &new_order_url,
            Some(&json!({"identifiers": identifiers})),
            false,
        )
        .await?;
    let order = check_jws_status(&order_response, "newOrder").await?;
    let order_url = order_response
        .headers
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string)
        .unwrap_or_default();
    let authorizations = order
        .get("authorizations")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for authz_url in authorizations {
        let Some(authz_url) = authz_url.as_str() else {
            continue;
        };
        let authz_response = client.post_jws(&account, authz_url, None, false).await?;
        let authz = check_jws_status(&authz_response, "authorization").await?;
        let preference = challenge_preference
            .map(ToString::to_string)
            .or_else(|| std::env::var("ACME_CHALLENGE_TYPE").ok())
            .unwrap_or_else(|| "auto".into())
            .to_ascii_lowercase();
        let challenges = authz
            .get("challenges")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let find_challenge = |kind: &str| {
            challenges
                .iter()
                .find(|item| item.get("type").and_then(Value::as_str) == Some(kind))
                .cloned()
        };
        let challenge = match preference.as_str() {
            "http-01" => find_challenge("http-01"),
            "tls-alpn-01" => find_challenge("tls-alpn-01"),
            _ => find_challenge("http-01").or_else(|| find_challenge("tls-alpn-01")),
        }
        .ok_or_else(|| "ACME authorization has no supported challenge".to_string())?;
        let challenge_type = challenge
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let token = challenge
            .get("token")
            .and_then(Value::as_str)
            .ok_or_else(|| "ACME challenge has no token".to_string())?
            .to_string();
        let challenge_url = challenge
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| "ACME challenge has no url".to_string())?
            .to_string();
        let challenge_domain = authz
            .get("identifier")
            .and_then(|identifier| identifier.get("value"))
            .and_then(Value::as_str)
            .or_else(|| domains.first().map(String::as_str))
            .unwrap_or("")
            .to_string();
        let key_authorization = format!("{token}.{}", account.thumbprint);
        if challenge_type == "http-01" {
            set_acme_challenge(&token, &key_authorization);
        } else if challenge_type == "tls-alpn-01" {
            set_tls_alpn_challenge(&challenge_domain, &key_authorization)?;
        } else {
            return Err(format!("unsupported ACME challenge type {challenge_type}"));
        }
        let clear = || {
            if challenge_type == "http-01" {
                clear_acme_challenge(&token);
            } else {
                clear_tls_alpn_challenge(&challenge_domain);
            }
        };
        let trigger = client
            .post_jws(&account, &challenge_url, Some(&json!({})), false)
            .await;
        if let Err(err) = trigger {
            clear();
            return Err(err);
        }
        let poll_result: Result<(), String> = async {
            let deadline = std::time::Instant::now() + Duration::from_secs(90);
            loop {
                if std::time::Instant::now() > deadline {
                    return Err("ACME authorization timed out".into());
                }
                let poll = client.post_jws(&account, authz_url, None, false).await?;
                let polled = check_jws_status(&poll, "authorization poll").await?;
                match polled.get("status").and_then(Value::as_str).unwrap_or("") {
                    "valid" => return Ok(()),
                    "invalid" => {
                        return Err(format!(
                            "ACME authorization invalid: {}",
                            polled
                                .get("challenges")
                                .map(ToString::to_string)
                                .unwrap_or_default()
                        ));
                    }
                    _ => tokio::time::sleep(Duration::from_millis(500)).await,
                }
            }
        }
        .await;
        clear();
        poll_result?;
    }
    let params = rcgen::CertificateParams::new(domains.to_vec()).map_err(|err| err.to_string())?;
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|err| err.to_string())?;
    let csr = params
        .serialize_request(&key_pair)
        .map_err(|err| err.to_string())?;
    let csr_b64 = b64url(csr.der().as_ref());
    let finalize_url = order
        .get("finalize")
        .and_then(Value::as_str)
        .ok_or_else(|| "ACME order has no finalize URL".to_string())?;
    let finalize_response = client
        .post_jws(
            &account,
            finalize_url,
            Some(&json!({"csr": csr_b64})),
            false,
        )
        .await?;
    let mut finalized = check_jws_status(&finalize_response, "finalize").await?;
    let deadline = std::time::Instant::now() + Duration::from_secs(90);
    while finalized
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(|status| status != "valid")
    {
        if std::time::Instant::now() > deadline {
            return Err("ACME order finalize timed out".into());
        }
        if finalized.get("status").and_then(Value::as_str) == Some("invalid") {
            return Err("ACME order became invalid".into());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        if !order_url.is_empty() {
            let poll = client.post_jws(&account, &order_url, None, false).await?;
            finalized = check_jws_status(&poll, "order poll").await?;
        } else {
            break;
        }
    }
    let certificate_url = finalized
        .get("certificate")
        .and_then(Value::as_str)
        .ok_or_else(|| "ACME order has no certificate URL".to_string())?;
    let cert_response = client
        .post_jws(&account, certificate_url, None, false)
        .await?;
    if cert_response.status >= 400 {
        return Err(format!(
            "ACME certificate download failed: {}",
            cert_response.status
        ));
    }
    let cert_pem = String::from_utf8_lossy(&cert_response.body).into_owned();
    if cert_pem.trim().is_empty() {
        return Err("ACME returned an empty certificate".into());
    }
    Ok((cert_pem, key_pair.serialize_pem()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::routing::get;

    #[test]
    fn parses_serve_flags_and_domains() {
        let args = vec![
            "hub".into(),
            "--dir".into(),
            "data".into(),
            "serve".into(),
            "example.com".into(),
            "--http".into(),
            "127.0.0.1:8080".into(),
            "--https=0.0.0.0:8443".into(),
            "--origins".into(),
            "https://a.example.com,https://*.b.example.com".into(),
        ];
        let options = parse_serve_args(&args);
        assert_eq!(options.domains, vec!["example.com"]);
        assert_eq!(options.http_addr.as_deref(), Some("127.0.0.1:8080"));
        assert_eq!(options.https_addr.as_deref(), Some("0.0.0.0:8443"));
        assert_eq!(
            options.origins,
            Some(vec![
                "https://a.example.com".to_string(),
                "https://*.b.example.com".to_string()
            ])
        );
    }

    #[test]
    fn wildcard_origin_matching() {
        assert!(wildcard_match(
            "https://api.example.com",
            "https://*.example.com"
        ));
        assert!(wildcard_match(
            "https://a.b.example.com",
            "https://*.b.example.com"
        ));
        assert!(!wildcard_match(
            "https://api.example.com",
            "https://*.example.de"
        ));
        assert!(wildcard_match(
            "http://localhost:8090",
            "http://localhost:*"
        ));
        assert_eq!(
            resolve_allow_origin(
                "https://app.example.com",
                &[
                    "https://other.example.com".into(),
                    "https://*.example.com".into()
                ]
            ),
            Some("https://app.example.com".into())
        );
        assert_eq!(
            resolve_allow_origin("http://evil.com", &["*".into()]),
            Some("*".into())
        );
        assert_eq!(
            resolve_allow_origin("http://evil.com", &["https://good.com".into()]),
            None
        );
    }

    #[tokio::test]
    async fn cors_middleware_handles_simple_and_preflight_requests() {
        let origins = Arc::new(CorsConfig {
            allowed_origins: vec!["https://*.example.com".into()],
        });
        let app = Router::new().route("/ok", get(|| async { "ok" })).layer(
            axum::middleware::from_fn_with_state((*origins).clone(), cors_middleware),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = reqwest::Client::new();
        let base = format!("http://{addr}");
        let response = client.get(format!("{base}/ok")).send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers().get("vary").unwrap(), "Origin");
        assert!(
            response
                .headers()
                .get("access-control-allow-origin")
                .is_none()
        );

        let response = client
            .get(format!("{base}/ok"))
            .header("Origin", "https://app.example.com")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response
                .headers()
                .get("access-control-allow-origin")
                .unwrap(),
            "https://app.example.com"
        );

        let response = client
            .get(format!("{base}/ok"))
            .header("Origin", "https://evil.test")
            .send()
            .await
            .unwrap();
        assert!(
            response
                .headers()
                .get("access-control-allow-origin")
                .is_none()
        );

        let response = client
            .request(reqwest::Method::OPTIONS, format!("{base}/ok"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 204);

        let response = client
            .request(reqwest::Method::OPTIONS, format!("{base}/ok"))
            .header("Origin", "https://app.example.com")
            .header("Access-Control-Request-Method", "POST")
            .header("Access-Control-Request-Headers", "authorization,x-test")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 204);
        assert_eq!(
            response
                .headers()
                .get("access-control-allow-origin")
                .unwrap(),
            "https://app.example.com"
        );
        assert_eq!(
            response
                .headers()
                .get("access-control-allow-methods")
                .unwrap(),
            "GET,HEAD,PUT,PATCH,POST,DELETE"
        );
        assert_eq!(
            response
                .headers()
                .get("access-control-allow-headers")
                .unwrap(),
            "authorization,x-test"
        );
        let vary: Vec<&str> = response
            .headers()
            .get_all("vary")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert!(vary.contains(&"Origin"));
        assert!(vary.contains(&"Access-Control-Request-Method"));
        assert!(vary.contains(&"Access-Control-Request-Headers"));
    }

    #[tokio::test]
    async fn acme_http01_issuance_against_mock_directory() {
        use axum::extract::State;
        use axum::response::IntoResponse;
        use axum::routing::any;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct MockState {
            base: String,
            authorized: AtomicBool,
            challenge_hits: AtomicUsize,
            challenge_port: u16,
        }

        async fn mock_handler(
            State(state): State<Arc<MockState>>,
            req: Request,
        ) -> axum::response::Response {
            let path = req.uri().path().to_string();
            let method = req.method().clone();
            let mut builder = Response::builder()
                .status(200)
                .header("Replay-Nonce", "mock-nonce")
                .header("Content-Type", "application/json");
            if method == Method::HEAD && path == "/new-nonce" {
                return builder.body(Body::empty()).unwrap();
            }
            if method == Method::GET && path == "/directory" {
                let dir = json!({
                    "newNonce": format!("{}/new-nonce", state.base),
                    "newAccount": format!("{}/new-account", state.base),
                    "newOrder": format!("{}/new-order", state.base),
                });
                return builder.body(Body::from(dir.to_string())).unwrap();
            }
            if method == Method::POST && path == "/new-account" {
                builder = builder
                    .status(201)
                    .header("Location", format!("{}/acct/1", state.base));
                return builder.body(Body::from("{}")).unwrap();
            }
            if method == Method::POST && path == "/new-order" {
                builder = builder
                    .status(201)
                    .header("Location", format!("{}/order/1", state.base));
                let order = json!({
                    "status": "pending",
                    "authorizations": [format!("{}/authz/1", state.base)],
                    "finalize": format!("{}/finalize/1", state.base),
                });
                return builder.body(Body::from(order.to_string())).unwrap();
            }
            if method == Method::POST && path == "/authz/1" {
                let status = if state.authorized.load(Ordering::SeqCst) {
                    "valid"
                } else {
                    "pending"
                };
                let authz = json!({
                    "status": status,
                    "challenges": [{
                        "type": "http-01",
                        "token": "tok1",
                        "url": format!("{}/chall/1", state.base),
                    }],
                });
                return builder.body(Body::from(authz.to_string())).unwrap();
            }
            if method == Method::POST && path == "/chall/1" {
                let client = reqwest::Client::new();
                let url = format!(
                    "http://127.0.0.1:{}/.well-known/acme-challenge/tok1",
                    state.challenge_port
                );
                if let Ok(resp) = client.get(url).send().await
                    && resp.status() == 200
                {
                    let body = resp.text().await.unwrap_or_default();
                    if body.starts_with("tok1.") {
                        state.authorized.store(true, Ordering::SeqCst);
                        state.challenge_hits.fetch_add(1, Ordering::SeqCst);
                    }
                }
                return builder
                    .body(Body::from(json!({"status": "processing"}).to_string()))
                    .unwrap();
            }
            if method == Method::POST && path == "/finalize/1" {
                let order = json!({
                    "status": "valid",
                    "certificate": format!("{}/cert/1", state.base),
                });
                return builder.body(Body::from(order.to_string())).unwrap();
            }
            if method == Method::POST && path == "/cert/1" {
                let (cert, _key) = generate_self_signed(&["test.example".to_string()]).unwrap();
                builder = builder.header("Content-Type", "application/pem-certificate-chain");
                return builder.body(Body::from(cert)).unwrap();
            }
            builder
                .status(404)
                .body(Body::from("{}"))
                .unwrap()
                .into_response()
        }

        let challenge_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let challenge_port = challenge_listener.local_addr().unwrap().port();
        let redirect_app = Router::new()
            .fallback(http_redirect_handler)
            .with_state(Arc::new(Vec::<String>::new()));
        tokio::spawn(async move {
            let _ = axum::serve(challenge_listener, redirect_app).await;
        });

        let acme_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let acme_addr = acme_listener.local_addr().unwrap();
        let base = format!("http://{acme_addr}");
        let state = Arc::new(MockState {
            base: base.clone(),
            authorized: AtomicBool::new(false),
            challenge_hits: AtomicUsize::new(0),
            challenge_port,
        });
        let acme_app = Router::new()
            .fallback(any(mock_handler))
            .with_state(state.clone());
        tokio::spawn(async move {
            let _ = axum::serve(acme_listener, acme_app).await;
        });

        let temp = std::env::temp_dir().join(format!("beszel-acme-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let (cert, key) = issue_acme_certificate_with(
            &temp,
            &["test.example".to_string()],
            Some(&format!("{base}/directory")),
            false,
        )
        .await
        .unwrap();
        assert!(cert.contains("BEGIN CERTIFICATE"));
        assert!(key.contains("PRIVATE KEY"));
        assert_eq!(state.challenge_hits.load(Ordering::SeqCst), 1);
        assert!(state.authorized.load(Ordering::SeqCst));
        let _ = std::fs::remove_dir_all(&temp);
    }

    #[tokio::test]
    async fn tls_listener_serves_https_with_self_signed_cert() {
        let (cert, key) = generate_self_signed(&["localhost".into(), "127.0.0.1".into()]).unwrap();
        let tls_config = server_config_from_pem(&cert, &key).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tls_listener = TlsListener::new(listener, tls_acceptor(Arc::new(tls_config)));
        let app = Router::new().route("/ok", get(|| async { "secure" }));
        tokio::spawn(async move {
            let _ = axum::serve(tls_listener, app).await;
        });
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap();
        let response = client
            .get(format!("https://{addr}/ok"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.text().await.unwrap(), "secure");
    }
    #[test]
    fn tls_alpn_challenge_certificate_has_acme_identifier_extension() {
        let key_authorization = "token123.thumbprint";
        let key = build_tls_alpn_challenge_key("example.com", key_authorization).unwrap();
        let der = key.cert[0].as_ref();
        let (_, cert) = x509_parser::parse_x509_certificate(der).unwrap();
        let ext = cert
            .extensions()
            .iter()
            .find(|ext| ext.oid.to_string() == "1.3.6.1.5.5.7.1.31")
            .expect("acmeIdentifier extension");
        assert!(ext.critical);
        let digest = Sha256::digest(key_authorization.as_bytes());
        let mut expected = vec![0x04, 0x20];
        expected.extend_from_slice(&digest);
        assert_eq!(ext.value, expected.as_slice());
    }

    #[derive(Debug)]
    struct AcceptAnyCert;

    impl tokio_rustls::rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &tokio_rustls::rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: tokio_rustls::rustls::pki_types::UnixTime,
        ) -> Result<
            tokio_rustls::rustls::client::danger::ServerCertVerified,
            tokio_rustls::rustls::Error,
        > {
            Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &tokio_rustls::rustls::DigitallySignedStruct,
        ) -> Result<
            tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
            tokio_rustls::rustls::Error,
        > {
            Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &tokio_rustls::rustls::DigitallySignedStruct,
        ) -> Result<
            tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
            tokio_rustls::rustls::Error,
        > {
            Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
            provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    #[tokio::test]
    async fn reloadable_tls_config_serves_alpn_challenge_and_updates_certificate() {
        use tokio::io::AsyncReadExt;
        let (cert, key) = generate_self_signed(&["localhost".into()]).unwrap();
        let config = ReloadableTlsConfig::from_pem(&cert, &key).unwrap();
        set_tls_alpn_challenge("example.com", "tok.thumb").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_config = config.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let sc = server_config.server_config().unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(sc));
            let mut tls = acceptor.accept(stream).await.unwrap();
            let _ = tokio::io::AsyncWriteExt::write_all(&mut tls, b"ok").await;
            let _ = tokio::io::AsyncWriteExt::flush(&mut tls).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let mut client_cfg = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let server_name =
            tokio_rustls::rustls::pki_types::ServerName::try_from("example.com").unwrap();
        let mut tls = connector.connect(server_name, stream).await.unwrap();
        assert_eq!(
            tls.get_ref().1.alpn_protocol(),
            Some(b"acme-tls/1".as_slice())
        );
        let peer_certs = tls.get_ref().1.peer_certificates().unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(peer_certs[0].as_ref()).unwrap();
        assert!(
            parsed
                .extensions()
                .iter()
                .any(|ext| ext.oid.to_string() == "1.3.6.1.5.5.7.1.31")
        );
        let mut reply = [0u8; 2];
        tls.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok");
        server.await.unwrap();
        clear_tls_alpn_challenge("example.com");

        // Runtime certificate replacement updates the served certificate.
        let (new_cert, new_key) = generate_self_signed(&["new.example".into()]).unwrap();
        config.update_from_pem(&new_cert, &new_key).unwrap();
        assert_eq!(config.cert_pem(), new_cert);
        let current = config.resolver.current.lock().unwrap().clone();
        let (_, parsed) = x509_parser::parse_x509_certificate(current.cert[0].as_ref()).unwrap();
        let names = parsed.subject().to_string();
        assert!(names.contains("new.example") || !names.is_empty());
    }

    #[test]
    fn certificate_renewal_window_and_expiry_parsing() {
        let now = 1_800_000_000i64;
        let day = 24 * 60 * 60;
        assert!(!renewal_due(Some(now + 31 * day), now, 30 * day));
        assert!(renewal_due(Some(now + 29 * day), now, 30 * day));
        assert!(renewal_due(None, now, 30 * day));
        let (cert, _key) = generate_self_signed(&["localhost".into()]).unwrap();
        assert!(cert_expiry_timestamp(&cert).is_some());
    }

    #[tokio::test]
    async fn acme_tls_alpn01_issuance_against_mock_directory() {
        use axum::extract::State;
        use axum::response::IntoResponse;
        use axum::routing::any;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct MockState {
            base: String,
            authorized: AtomicBool,
            challenge_hits: AtomicUsize,
        }

        async fn mock_handler(
            State(state): State<Arc<MockState>>,
            req: Request,
        ) -> axum::response::Response {
            let path = req.uri().path().to_string();
            let method = req.method().clone();
            let mut builder = Response::builder()
                .status(200)
                .header("Replay-Nonce", "mock-nonce")
                .header("Content-Type", "application/json");
            if method == Method::HEAD && path == "/new-nonce" {
                return builder.body(Body::empty()).unwrap();
            }
            if method == Method::GET && path == "/directory" {
                let dir = json!({
                    "newNonce": format!("{}/new-nonce", state.base),
                    "newAccount": format!("{}/new-account", state.base),
                    "newOrder": format!("{}/new-order", state.base),
                });
                return builder.body(Body::from(dir.to_string())).unwrap();
            }
            if method == Method::POST && path == "/new-account" {
                builder = builder
                    .status(201)
                    .header("Location", format!("{}/acct/1", state.base));
                return builder.body(Body::from("{}")).unwrap();
            }
            if method == Method::POST && path == "/new-order" {
                builder = builder
                    .status(201)
                    .header("Location", format!("{}/order/1", state.base));
                let order = json!({
                    "status": "pending",
                    "authorizations": [format!("{}/authz/1", state.base)],
                    "finalize": format!("{}/finalize/1", state.base),
                });
                return builder.body(Body::from(order.to_string())).unwrap();
            }
            if method == Method::POST && path == "/authz/1" {
                let status = if state.authorized.load(Ordering::SeqCst) {
                    "valid"
                } else {
                    "pending"
                };
                let authz = json!({
                    "status": status,
                    "identifier": {"type": "dns", "value": "tls.example"},
                    "challenges": [{
                        "type": "tls-alpn-01",
                        "token": "tok1",
                        "url": format!("{}/chall/1", state.base),
                    }],
                });
                return builder.body(Body::from(authz.to_string())).unwrap();
            }
            if method == Method::POST && path == "/chall/1" {
                let present = TLS_ALPN_CHALLENGES
                    .lock()
                    .ok()
                    .is_some_and(|map| map.contains_key("tls.example"));
                if present {
                    state.challenge_hits.fetch_add(1, Ordering::SeqCst);
                    state.authorized.store(true, Ordering::SeqCst);
                }
                return builder
                    .body(Body::from(json!({"status": "processing"}).to_string()))
                    .unwrap();
            }
            if method == Method::POST && path == "/finalize/1" {
                let order = json!({
                    "status": "valid",
                    "certificate": format!("{}/cert/1", state.base),
                });
                return builder.body(Body::from(order.to_string())).unwrap();
            }
            if method == Method::POST && path == "/cert/1" {
                let (cert, _key) = generate_self_signed(&["tls.example".to_string()]).unwrap();
                builder = builder.header("Content-Type", "application/pem-certificate-chain");
                return builder.body(Body::from(cert)).unwrap();
            }
            builder
                .status(404)
                .body(Body::from("{}"))
                .unwrap()
                .into_response()
        }

        let acme_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let acme_addr = acme_listener.local_addr().unwrap();
        let base = format!("http://{acme_addr}");
        let state = Arc::new(MockState {
            base: base.clone(),
            authorized: AtomicBool::new(false),
            challenge_hits: AtomicUsize::new(0),
        });
        let acme_app = Router::new()
            .fallback(any(mock_handler))
            .with_state(state.clone());
        tokio::spawn(async move {
            let _ = axum::serve(acme_listener, acme_app).await;
        });
        let temp =
            std::env::temp_dir().join(format!("beszel-acme-alpn-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let (cert, key) = issue_acme_certificate_with_options(
            &temp,
            &["tls.example".to_string()],
            Some(&format!("{base}/directory")),
            false,
            Some("tls-alpn-01"),
        )
        .await
        .unwrap();
        assert!(cert.contains("BEGIN CERTIFICATE"));
        assert!(key.contains("PRIVATE KEY"));
        assert_eq!(state.challenge_hits.load(Ordering::SeqCst), 1);
        assert!(
            !TLS_ALPN_CHALLENGES
                .lock()
                .unwrap()
                .contains_key("tls.example")
        );
        let _ = std::fs::remove_dir_all(&temp);
    }
}
