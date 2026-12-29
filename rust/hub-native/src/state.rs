use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex},
    time::Instant,
};

use rust_embed::RustEmbed;
use serde_json::Value;
use sqlx::{Row, SqlitePool};

use crate::db::Collection;
use crate::util::{HUB_VERSION, get_env, json_quote};

#[derive(RustEmbed)]
#[folder = "dist/"]
pub struct Assets;

#[derive(Debug, Clone)]
pub struct EphemeralToken {
    pub user_id: String,
    pub expires_at: Instant,
}

pub struct AppState {
    pub db: SqlitePool,
    pub collections: Vec<Arc<Collection>>,
    pub ephemeral_tokens: Mutex<HashMap<String, EphemeralToken>>,
    pub pubkey: String,
    pub index_html: String,
    pub base_path: String,
    pub create_user_enabled: bool,
}

impl AppState {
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

/// Load the hub SSH public key from `<data_dir>/id_ed25519`, generating a new
/// Ed25519 key when the file does not exist.
pub fn load_or_create_pubkey(data_dir: &Path) -> String {
    let path = data_dir.join("id_ed25519");
    if let Ok(bytes) = std::fs::read(&path) {
        if let Ok(private) = ssh_key::PrivateKey::from_openssh(&bytes) {
            if let Ok(openssh) = private.public_key().to_openssh() {
                return openssh.trim().to_string();
            }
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
    if !base.is_empty() {
        if let Some(rest) = path.strip_prefix(&base) {
            if rest.is_empty() || rest.starts_with('/') {
                path = rest;
            }
        }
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
