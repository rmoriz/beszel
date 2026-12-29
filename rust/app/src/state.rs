use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex},
    time::Instant,
};

use rust_embed::RustEmbed;
use serde_json::Value;
use sqlx::{Row, SqlitePool};

use crate::alerts::AlertManager;
use crate::db::Collection;
use crate::heartbeat::Heartbeat;
use crate::realtime::RealtimeHub;
use crate::util::{HUB_VERSION, get_env, json_quote};

#[derive(RustEmbed)]
#[folder = "dist/"]
pub struct Assets;

#[derive(Debug, Clone)]
pub struct EphemeralToken {
    pub user_id: String,
    pub expires_at: Instant,
}

#[derive(Debug, Clone, Default)]
pub struct RateLimitRuleConfig {
    pub label: String,
    pub audience: String,
    pub duration: u64,
    pub max_requests: u32,
}

#[derive(Debug, Clone, Default)]
pub struct RateLimitConfig {
    pub enabled: bool,
    pub rules: Vec<RateLimitRuleConfig>,
    pub excluded_ips: Vec<String>,
}

pub async fn load_rate_limit_config(pool: &SqlitePool) -> RateLimitConfig {
    let mut cfg = RateLimitConfig {
        enabled: true,
        rules: Vec::new(),
        excluded_ips: Vec::new(),
    };
    let raw: Option<String> =
        sqlx::query_scalar("SELECT CAST(value AS TEXT) FROM _params WHERE id = 'settings'")
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    let Some(raw) = raw else {
        return cfg;
    };
    let Ok(Value::Object(settings)) = serde_json::from_str::<Value>(&raw) else {
        return cfg;
    };
    let Some(rate) = settings.get("rateLimits").and_then(Value::as_object) else {
        return cfg;
    };
    cfg.enabled = rate.get("enabled").and_then(Value::as_bool).unwrap_or(true);
    cfg.excluded_ips = rate
        .get("excludedIPs")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();
    if let Some(rules) = rate.get("rules").and_then(Value::as_array) {
        for rule in rules {
            let Some(label) = rule.get("label").and_then(Value::as_str) else {
                continue;
            };
            cfg.rules.push(RateLimitRuleConfig {
                label: label.to_string(),
                audience: rule
                    .get("audience")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                duration: rule
                    .get("duration")
                    .and_then(Value::as_u64)
                    .unwrap_or(60)
                    .max(1),
                max_requests: rule
                    .get("maxRequests")
                    .and_then(Value::as_u64)
                    .unwrap_or(10)
                    .clamp(0, u32::MAX as u64) as u32,
            });
        }
    }
    cfg
}

impl RateLimitConfig {
    pub fn is_excluded(&self, ip: &str) -> bool {
        crate::util::ip_in_list(ip, &self.excluded_ips)
    }

    pub fn find_rule(&self, labels: &[String], auth: bool) -> Option<RateLimitRuleConfig> {
        for (i, label) in labels.iter().enumerate() {
            for rule in &self.rules {
                let audience_ok = match rule.audience.as_str() {
                    "" => true,
                    "auth" => auth,
                    "guest" => !auth,
                    _ => true,
                };
                if !audience_ok {
                    continue;
                }
                if rule.label == *label {
                    return Some(rule.clone());
                }
                if i == 0
                    && rule.label.ends_with('/')
                    && (label.to_string() + "/").starts_with(&rule.label)
                {
                    return Some(rule.clone());
                }
            }
        }
        None
    }
}

pub struct AppState {
    pub db: SqlitePool,
    pub collections: Vec<Arc<Collection>>,
    pub ephemeral_tokens: Mutex<HashMap<String, EphemeralToken>>,
    pub pubkey: String,
    pub index_html: String,
    pub base_path: String,
    pub data_dir: std::path::PathBuf,
    pub create_user_enabled: bool,
    pub heartbeat: Option<Arc<Heartbeat>>,
    pub realtime: Arc<RealtimeHub>,
    pub alerts: Arc<AlertManager>,
    pub resend_limits: Mutex<HashMap<String, Instant>>,
    pub rate_limits: Mutex<HashMap<String, (Instant, u32)>>,
    pub rate_limit_config: RateLimitConfig,
}

impl AppState {
    /// Simple fixed-window rate limiter used for OTP/confirm protection.
    /// Returns `true` when the request is allowed.
    pub fn check_auth_rate_limit(&self, key: &str, max_requests: u32, window_secs: u64) -> bool {
        let Ok(mut map) = self.rate_limits.lock() else {
            return true;
        };
        let now = Instant::now();
        let window = std::time::Duration::from_secs(window_secs);
        let entry = map.entry(key.to_string()).or_insert((now, 0));
        if now.duration_since(entry.0) >= window {
            *entry = (now, 0);
        }
        if entry.1 >= max_requests {
            return false;
        }
        entry.1 += 1;
        true
    }

    pub fn enforce_rate_limit(
        &self,
        labels: &[String],
        auth: &Option<crate::auth::AuthUser>,
        ip: &str,
    ) -> bool {
        let cfg = &self.rate_limit_config;
        if !cfg.enabled {
            return true;
        }
        if auth
            .as_ref()
            .is_some_and(crate::auth::AuthUser::is_superuser)
        {
            return true;
        }
        if ip.is_empty() || cfg.is_excluded(ip) {
            return true;
        }
        let Some(rule) = cfg.find_rule(labels, auth.is_some()) else {
            return true;
        };
        let bucket = format!(
            "{}|{}|{}|{}",
            labels.join(","),
            rule.label,
            rule.audience,
            ip
        );
        self.check_auth_rate_limit(&bucket, rule.max_requests, rule.duration)
    }

    pub fn find_collection(&self, name_or_id: &str) -> Option<Arc<Collection>> {
        self.collections
            .iter()
            .find(|c| c.id == name_or_id || c.name.eq_ignore_ascii_case(name_or_id))
            .cloned()
    }

    pub fn find_collection_by_id(&self, id: &str) -> Option<Arc<Collection>> {
        self.collections.iter().find(|c| c.id == id).cloned()
    }
}

pub async fn load_collections(pool: &SqlitePool) -> Result<Vec<Arc<Collection>>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, name, type, fields, listRule, viewRule, createRule, updateRule, deleteRule, options FROM _collections",
    )
    .fetch_all(pool)
    .await?;
    let mut out = Vec::new();
    for row in rows {
        let id: String = row.try_get("id")?;
        let name: String = row.try_get("name")?;
        let kind: String = row.try_get("type")?;
        let fields_json: String = row.try_get("fields").unwrap_or_else(|_| "[]".into());
        let fields = serde_json::from_str(&fields_json).unwrap_or_default();
        let options_text: String = row.try_get("options").unwrap_or_else(|_| "{}".into());
        let options: Value = serde_json::from_str(&options_text).unwrap_or(Value::Null);
        let auth_rule = options
            .get("authRule")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        // An empty rule string is meaningful ("public"), while NULL means
        // superuser-only; preserve the distinction.
        let get_rule = |name: &str| -> Option<String> {
            row.try_get::<Option<String>, _>(name).ok().flatten()
        };
        out.push(Arc::new(Collection {
            id,
            name,
            kind,
            fields,
            list_rule: get_rule("listRule"),
            view_rule: get_rule("viewRule"),
            create_rule: get_rule("createRule"),
            update_rule: get_rule("updateRule"),
            delete_rule: get_rule("deleteRule"),
            auth_rule,
            options,
        }));
    }
    Ok(out)
}

/// Apply PocketBase's environment-controlled auth collection settings at startup.
pub async fn apply_auth_env_settings(
    pool: &SqlitePool,
    collections: &mut [Arc<Collection>],
) -> Result<(), sqlx::Error> {
    let disable_password = get_env("DISABLE_PASSWORD_AUTH").as_deref() == Some("true");
    let user_creation = get_env("USER_CREATION").as_deref() == Some("true");
    let mfa_otp = get_env("MFA_OTP").unwrap_or_default();
    let users_enabled = mfa_otp == "true";
    let superusers_enabled = mfa_otp == "true" || mfa_otp == "superusers";

    for collection in collections.iter_mut() {
        let mut changed = false;
        match collection.name.as_str() {
            "users" => {
                let col = Arc::make_mut(collection);
                if !col.options.is_object() {
                    col.options = serde_json::json!({});
                }
                let obj = col.options.as_object_mut().expect("options object");
                let password = obj
                    .entry("passwordAuth")
                    .or_insert_with(|| serde_json::json!({}));
                if let Some(password) = password.as_object_mut() {
                    let desired = !disable_password;
                    if password.get("enabled").and_then(Value::as_bool) != Some(desired) {
                        password.insert("enabled".into(), Value::Bool(desired));
                        changed = true;
                    }
                }
                let desired_rule = if user_creation {
                    Some("@request.context = 'oauth2'".to_string())
                } else {
                    None
                };
                if col.create_rule != desired_rule {
                    col.create_rule = desired_rule;
                    changed = true;
                }
                let otp = obj.entry("otp").or_insert_with(|| serde_json::json!({}));
                if let Some(otp) = otp.as_object_mut() {
                    if otp.get("enabled").and_then(Value::as_bool) != Some(users_enabled) {
                        otp.insert("enabled".into(), Value::Bool(users_enabled));
                        changed = true;
                    }
                    if otp.get("length").and_then(Value::as_u64) != Some(6) {
                        otp.insert("length".into(), serde_json::json!(6));
                        changed = true;
                    }
                }
                let mfa = obj.entry("mfa").or_insert_with(|| serde_json::json!({}));
                if let Some(mfa) = mfa.as_object_mut()
                    && mfa.get("enabled").and_then(Value::as_bool) != Some(users_enabled)
                {
                    mfa.insert("enabled".into(), Value::Bool(users_enabled));
                    changed = true;
                }
            }
            "_superusers" => {
                let col = Arc::make_mut(collection);
                if !col.options.is_object() {
                    col.options = serde_json::json!({});
                }
                let obj = col.options.as_object_mut().expect("options object");
                let otp = obj.entry("otp").or_insert_with(|| serde_json::json!({}));
                if let Some(otp) = otp.as_object_mut() {
                    if otp.get("enabled").and_then(Value::as_bool) != Some(superusers_enabled) {
                        otp.insert("enabled".into(), Value::Bool(superusers_enabled));
                        changed = true;
                    }
                    if otp.get("length").and_then(Value::as_u64) != Some(6) {
                        otp.insert("length".into(), serde_json::json!(6));
                        changed = true;
                    }
                }
                let mfa = obj.entry("mfa").or_insert_with(|| serde_json::json!({}));
                if let Some(mfa) = mfa.as_object_mut()
                    && mfa.get("enabled").and_then(Value::as_bool) != Some(superusers_enabled)
                {
                    mfa.insert("enabled".into(), Value::Bool(superusers_enabled));
                    changed = true;
                }
            }
            _ => {}
        }
        if changed {
            sqlx::query(
                "UPDATE _collections SET options = ?, createRule = ?, updated = ? WHERE id = ?",
            )
            .bind(collection.options.to_string())
            .bind(collection.create_rule.clone())
            .bind(crate::util::now_pb_date())
            .bind(&collection.id)
            .execute(pool)
            .await?;
        }
    }

    // Apply Beszel's collection access rules (mirrors internal/hub/collections.go).
    let share_all = get_env("SHARE_ALL_SYSTEMS").as_deref() == Some("true");
    let authenticated = "@request.auth.id != \"\"";
    let systems_member = format!("{authenticated} && users.id ?= @request.auth.id");
    let system_member = format!("{authenticated} && system.users.id ?= @request.auth.id");
    let systems_read = if share_all {
        authenticated.to_string()
    } else {
        systems_member.clone()
    };
    let system_scoped_read = if share_all {
        authenticated.to_string()
    } else {
        system_member.clone()
    };
    let systems_write = format!("{systems_read} && @request.auth.role != \"readonly\"");
    let system_scoped_write = format!("{system_scoped_read} && @request.auth.role != \"readonly\"");
    let systems_update = format!(
        "{systems_write} && (@request.body.users:changed = false || @request.auth.role = \"admin\")"
    );
    let systems_create = format!(
        "{systems_write} && (@request.auth.role = \"admin\" || (users.id ?= @request.auth.id && @request.body.users:length = 1))"
    );
    let fingerprints_update =
        format!("{system_scoped_write} && @request.body.system:changed = false");
    let alerts_owner = format!("{authenticated} && user = @request.auth.id");
    let alerts_create = if share_all {
        alerts_owner.clone()
    } else {
        format!("{alerts_owner} && system.users.id ?= @request.auth.id")
    };
    let alerts_update = if share_all {
        format!(
            "{alerts_owner} && @request.body.user:changed = false && @request.body.system:changed = false"
        )
    } else {
        format!(
            "{alerts_owner} && @request.body.user:changed = false && @request.body.system:changed = false && system.users.id ?= @request.auth.id"
        )
    };
    let user_owned = format!("{authenticated} && user = @request.auth.id");
    let user_owned_update = format!("{user_owned} && @request.body.user:changed = false");

    for collection in collections.iter_mut() {
        let Some((list, view, create, update, delete)) = (match collection.name.as_str() {
            "systems" => Some((
                Some(systems_read.clone()),
                Some(systems_read.clone()),
                Some(systems_create.clone()),
                Some(systems_update.clone()),
                Some(systems_write.clone()),
            )),
            "containers"
            | "container_stats"
            | "system_stats"
            | "systemd_services"
            | "network_monitor_stats"
            | "pve_stats"
            | "pve_guests" => Some((Some(system_scoped_read.clone()), None, None, None, None)),
            "smart_devices" => Some((
                Some(system_scoped_read.clone()),
                Some(system_scoped_read.clone()),
                None,
                None,
                Some(system_scoped_write.clone()),
            )),
            "zfs_pools" => Some((
                Some(system_scoped_read.clone()),
                Some(system_scoped_read.clone()),
                None,
                None,
                None,
            )),
            "fingerprints" => Some((
                Some(system_scoped_write.clone()),
                Some(system_scoped_write.clone()),
                Some(system_scoped_write.clone()),
                Some(fingerprints_update.clone()),
                Some(system_scoped_write.clone()),
            )),
            "network_monitors" => Some((
                Some(system_scoped_read.clone()),
                Some(system_scoped_read.clone()),
                Some(system_scoped_write.clone()),
                Some(system_scoped_write.clone()),
                Some(system_scoped_write.clone()),
            )),
            "alerts" => Some((
                Some(alerts_owner.clone()),
                None,
                Some(alerts_create.clone()),
                Some(alerts_update.clone()),
                Some(alerts_owner.clone()),
            )),
            "system_details" => Some((
                Some(system_scoped_read.clone()),
                Some(system_scoped_read.clone()),
                None,
                None,
                None,
            )),
            "user_settings" => Some((
                Some(user_owned.clone()),
                None,
                Some(user_owned.clone()),
                Some(user_owned_update.clone()),
                None,
            )),
            "quiet_hours" => Some((
                Some(user_owned.clone()),
                Some(user_owned.clone()),
                Some(user_owned.clone()),
                Some(user_owned_update.clone()),
                Some(user_owned.clone()),
            )),
            _ => None,
        }) else {
            continue;
        };
        let changed = collection.list_rule != list
            || collection.view_rule != view
            || collection.create_rule != create
            || collection.update_rule != update
            || collection.delete_rule != delete;
        if !changed {
            continue;
        }
        let col = Arc::make_mut(collection);
        col.list_rule = list;
        col.view_rule = view;
        col.create_rule = create;
        col.update_rule = update;
        col.delete_rule = delete;
        sqlx::query(
            "UPDATE _collections SET listRule = ?, viewRule = ?, createRule = ?, updateRule = ?, deleteRule = ?, updated = ? WHERE id = ?",
        )
        .bind(&col.list_rule)
        .bind(&col.view_rule)
        .bind(&col.create_rule)
        .bind(&col.update_rule)
        .bind(&col.delete_rule)
        .bind(crate::util::now_pb_date())
        .bind(&col.id)
        .execute(pool)
        .await?;
    }
    Ok(())
}

/// Load the hub SSH public key from `<data_dir>/id_ed25519`, generating a new
/// Ed25519 key when the file does not exist.
pub fn load_or_create_pubkey(data_dir: &Path) -> String {
    let path = data_dir.join("id_ed25519");
    if let Ok(bytes) = std::fs::read(&path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        if let Ok(private) = ssh_key::PrivateKey::from_openssh(&bytes)
            && let Ok(openssh) = private.public_key().to_openssh()
        {
            return openssh.trim().to_string();
        }
        return String::new();
    }
    if let Err(err) = std::fs::create_dir_all(data_dir) {
        eprintln!("failed to create data dir: {err}");
        return String::new();
    }
    use ssh_key::{Algorithm, LineEnding, PrivateKey, getrandom::SysRng, rand_core::UnwrapErr};
    let mut rng = UnwrapErr(SysRng);
    match PrivateKey::random(&mut rng, Algorithm::Ed25519) {
        Ok(private) => {
            if let Ok(pem) = private.to_openssh(LineEnding::LF) {
                let _ = std::fs::write(&path, pem.as_bytes());
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
                }
            }
            private
                .public_key()
                .to_openssh()
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        }
        Err(err) => {
            eprintln!("failed to generate ssh key: {err}");
            String::new()
        }
    }
}

pub fn public_base_path(app_url: &str) -> String {
    // Parse the URL path the same way Go's net/url does for the fields used
    // here: scheme + authority followed by an optional path.
    let mut rest = app_url;
    if let Some(idx) = rest.find("://") {
        rest = &rest[idx + 3..];
        match rest.find('/') {
            Some(slash) => rest = &rest[slash..],
            None => rest = "",
        }
    }
    let path = rest
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_end_matches('/');
    format!("{path}/")
}

pub fn build_index_html() -> (String, String) {
    let app_url = get_env("APP_URL").unwrap_or_default();
    let base_path = public_base_path(&app_url);
    let oauth_disable_popup = get_env("OAUTH_DISABLE_POPUP").as_deref() == Some("true");
    let auto_login = get_env("AUTO_LOGIN")
        .map(|v| !v.is_empty())
        .unwrap_or(false)
        || get_env("TRUSTED_AUTH_HEADER")
            .map(|v| !v.is_empty())
            .unwrap_or(false);
    let mut info = format!(
        "{{\"BASE_PATH\":{},\"HUB_VERSION\":{},\"HUB_URL\":{}",
        json_quote(&base_path),
        json_quote(HUB_VERSION),
        json_quote(&app_url)
    );
    if oauth_disable_popup {
        info.push_str(",\"OAUTH_DISABLE_POPUP\":true");
    }
    if auto_login {
        info.push_str(",\"AUTO_LOGIN\":true");
    }
    info.push('}');

    let raw = Assets::get("index.html")
        .map(|f| String::from_utf8_lossy(&f.data).into_owned())
        .unwrap_or_default();
    let replaced = raw.replace("./", &base_path);
    let html = replaced.replacen("\"{info}\"", &info, 1);
    (html, base_path)
}

pub fn is_app_route(url_path: &str, base_path: &str) -> bool {
    let lower = url_path.to_lowercase();
    let mut path = lower.as_str();
    let base = base_path.trim_end_matches('/').to_lowercase();
    if !base.is_empty()
        && let Some(rest) = path.strip_prefix(&base)
        && (rest.is_empty() || rest.starts_with('/'))
    {
        path = rest;
    }
    let path = path.trim_end_matches('/');
    if matches!(
        path,
        "" | "/containers"
            | "/smart"
            | "/monitors"
            | "/settings"
            | "/proxmox"
            | "/forgot-password"
            | "/request-otp"
    ) {
        return true;
    }
    for prefix in ["/system/", "/settings/"] {
        if let Some(param) = path.strip_prefix(prefix) {
            return !param.is_empty() && !param.contains('/');
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_routes() {
        assert!(is_app_route("/", "/"));
        assert!(is_app_route("/settings", "/"));
        assert!(is_app_route("/system/abc123", "/"));
        assert!(!is_app_route("/nope", "/"));
        assert!(!is_app_route("/system/a/b", "/"));
    }

    #[test]
    fn base_path_parsing() {
        assert_eq!(public_base_path(""), "/");
        assert_eq!(public_base_path("https://example.com"), "/");
        assert_eq!(public_base_path("https://example.com/beszel/"), "/beszel/");
    }
}
