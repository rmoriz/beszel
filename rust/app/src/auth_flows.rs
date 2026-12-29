//! PocketBase-compatible auth flows: password reset, verification, email
//! change, OTP and MFA.

use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::Response;
use chrono::Utc;
use serde_json::{Map, Value, json};
use sqlx::{Row, SqlitePool};

use crate::auth::{
    AuthUser, RecordActionClaims, create_action_token, create_auth_token, verify_action_token,
};
use crate::db::{
    Collection, Record, apply_update_hooks, public_record_value, set_field, update_record,
    value_as_i64,
};
use crate::http::{ApiError, empty_response, json_ok, json_response, validation_data};
use crate::state::AppState;
use crate::util::{now_pb_date, random_id, random_string};

type ApiResult = Result<Response<Body>, ApiError>;

const RESEND_WINDOW: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Default)]
pub struct AuthRequestMeta {
    pub ip: String,
    pub user_agent: String,
}

pub fn request_meta_from_headers(
    headers: &axum::http::HeaderMap,
    remote_ip: &str,
) -> AuthRequestMeta {
    let user_agent = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let user_agent = if user_agent.len() > 200 {
        let mut truncated = String::new();
        for ch in user_agent.chars().take(200) {
            truncated.push(ch);
        }
        truncated.push_str("...");
        truncated
    } else {
        user_agent
    };
    let mut ip = remote_ip.to_string();
    if ip.is_empty() {
        // Fallback for direct handler tests and unusual servers.
        if let Some(v) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
        {
            ip = v.trim().to_string();
        } else if let Some(v) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            ip = v.trim().to_string();
        }
    }
    AuthRequestMeta { ip, user_agent }
}

fn load_body_map(body: &[u8]) -> Result<Map<String, Value>, ApiError> {
    if body.is_empty() {
        return Ok(Map::new());
    }
    let value: Value = serde_json::from_slice(body).map_err(|_| {
        ApiError::bad_request("An error occurred while loading the submitted data.")
    })?;
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(ApiError::bad_request(
            "An error occurred while loading the submitted data.",
        )),
    }
}

fn get_string(obj: &Map<String, Value>, key: &str) -> Result<String, ApiError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(_) => Err(ApiError::bad_request(
            "An error occurred while loading the submitted data.",
        )),
    }
}

fn looks_like_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !s.chars().any(char::is_whitespace)
}

fn validate_email(errors: &mut Vec<(String, String, String)>, email: &str) {
    if email.is_empty() {
        errors.push((
            "email".into(),
            "validation_required".into(),
            "Cannot be blank".into(),
        ));
    } else if email.chars().count() > 255 {
        errors.push((
            "email".into(),
            "validation_length_out_of_range".into(),
            "Must be between 1 and 255 characters".into(),
        ));
    } else if !looks_like_email(email) {
        errors.push((
            "email".into(),
            "validation_is_email".into(),
            "Must be a valid email address".into(),
        ));
    }
}

fn password_min(collection: &Collection) -> usize {
    collection
        .field("password")
        .and_then(|f| value_as_i64(&f.min))
        .filter(|v| *v > 0)
        .map(|v| v as usize)
        .unwrap_or(1)
}

fn validate_password_change(
    collection: &Collection,
    errors: &mut Vec<(String, String, String)>,
    password: &str,
    password_confirm: &str,
) {
    if password.is_empty() {
        errors.push((
            "password".into(),
            "validation_required".into(),
            "Cannot be blank".into(),
        ));
    } else {
        let min = password_min(collection);
        let len = password.chars().count();
        if len < min || len > 255 {
            errors.push((
                "password".into(),
                "validation_length_out_of_range".into(),
                format!("Must be between {min} and 255 characters"),
            ));
        }
    }
    if password_confirm.is_empty() {
        errors.push((
            "passwordConfirm".into(),
            "validation_required".into(),
            "Cannot be blank".into(),
        ));
    } else if !password.is_empty() && password_confirm != password {
        errors.push((
            "passwordConfirm".into(),
            "validation_values_mismatch".into(),
            "Values don't match".into(),
        ));
    }
}

fn token_error(errors: &mut Vec<(String, String, String)>, token: &str) {
    errors.push((
        "token".into(),
        "validation_required".into(),
        "Cannot be blank".into(),
    ));
    let _ = token;
}

async fn find_record_by_email(
    pool: &SqlitePool,
    collection: &Collection,
    email: &str,
) -> Result<Option<Record>, String> {
    if !collection.is_auth() || !collection.field("email").is_some() {
        return Ok(None);
    }
    let sql = format!(
        "SELECT id FROM {} WHERE email = ? LIMIT 1",
        crate::db::quote_ident(&collection.name)
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(email)
        .fetch_optional(pool)
        .await
        .map_err(|e| e.to_string())?;
    let Some(row) = row else { return Ok(None) };
    let id: String = row.try_get(0).unwrap_or_default();
    load_record_by_id_for(pool, collection, &id).await
}

async fn load_record_by_id_for(
    pool: &SqlitePool,
    collection: &Collection,
    id: &str,
) -> Result<Option<Record>, String> {
    // load_record_by_id requires Arc<Collection>; construct a temporary Arc view
    // via the caller's collection is not possible without owning it, so query
    // through the shared collection reference by cloning its data.
    let arc = std::sync::Arc::new(collection.clone());
    crate::db::load_record_by_id(pool, &arc, id)
        .await
        .map_err(|e| e.to_string())
}

async fn find_record_by_id_owned(
    pool: &SqlitePool,
    collection: &std::sync::Arc<Collection>,
    id: &str,
) -> Result<Option<Record>, String> {
    crate::db::load_record_by_id(pool, collection, id)
        .await
        .map_err(|e| e.to_string())
}

fn resend_pending(state: &AppState, key: &str) -> bool {
    let Ok(mut map) = state.resend_limits.lock() else {
        return false;
    };
    let now = Instant::now();
    map.retain(|_, instant| now.duration_since(*instant) < RESEND_WINDOW);
    map.contains_key(key)
}

fn mark_resend(state: &AppState, key: &str) {
    if let Ok(mut map) = state.resend_limits.lock() {
        map.insert(key.to_string(), Instant::now());
    }
}

fn clear_resend(state: &AppState, key: &str) {
    if let Ok(mut map) = state.resend_limits.lock() {
        map.remove(key);
    }
}

async fn settings_meta(pool: &SqlitePool) -> (String, String) {
    let raw: Option<String> =
        sqlx::query_scalar("SELECT CAST(value AS TEXT) FROM _params WHERE id = 'settings'")
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    let value: Value = raw
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(Value::Null);
    let meta = value.get("meta").cloned().unwrap_or(Value::Null);
    let app_name = meta
        .get("appName")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let app_url = meta
        .get("appURL")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    (app_name, app_url)
}

fn render_template(
    template: &str,
    app_name: &str,
    app_url: &str,
    token: &str,
    otp: &str,
    otp_id: &str,
    record: &Record,
) -> String {
    let mut out = template
        .replace("{APP_NAME}", app_name)
        .replace("{APP_URL}", app_url)
        .replace("{TOKEN}", token)
        .replace("{OTP}", otp)
        .replace("{OTP_ID}", otp_id);
    for field in &record.collection.fields {
        if field.hidden {
            continue;
        }
        let placeholder = format!("{{RECORD:{}}}", field.name);
        if out.contains(&placeholder) {
            out = out.replace(&placeholder, &record.get_str(&field.name));
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn send_template_email(
    state: &AppState,
    collection: &Collection,
    template_key: &str,
    recipient: &str,
    token: &str,
    otp: &str,
    otp_id: &str,
    record: &Record,
) -> bool {
    let (subject, body) = if template_key == "otp" {
        collection.otp_template()
    } else {
        collection.template(template_key)
    };
    let (app_name, app_url) = settings_meta(&state.db).await;
    let subject = render_template(&subject, &app_name, &app_url, token, otp, otp_id, record);
    let html = render_template(&body, &app_name, &app_url, token, otp, otp_id, record);
    if let Err(err) = crate::notifications::send_email(
        &state.db,
        &[recipient.to_string()],
        &subject,
        &html,
        Some(&html),
    )
    .await
    {
        eprintln!("failed to send auth email to {recipient}: {err}");
        false
    } else {
        true
    }
}

async fn delete_external_auths(pool: &SqlitePool, collection_id: &str, record_id: &str) {
    let _ = sqlx::query("DELETE FROM _externalAuths WHERE collectionRef = ? AND recordRef = ?")
        .bind(collection_id)
        .bind(record_id)
        .execute(pool)
        .await;
}

fn refresh_token_key(record: &mut Record) {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_";
    set_field(
        record,
        "tokenKey",
        Value::String(random_string(50, alphabet)),
    );
}

fn set_password_hash(record: &mut Record, password: &str) {
    let cost = record
        .collection
        .field("password")
        .and_then(|f| f.cost)
        .unwrap_or(10)
        .clamp(4, 31);
    let hash = bcrypt::hash(password.as_bytes(), cost).unwrap_or_default();
    set_field(record, "password", Value::String(hash));
}

async fn save_auth_record(pool: &SqlitePool, record: &mut Record) -> Result<(), ApiError> {
    apply_update_hooks(record);
    update_record(pool, record)
        .await
        .map_err(|_| ApiError::bad_request("Failed to save auth record."))
}

fn validation_response(errors: Vec<(String, String, String)>) -> ApiError {
    ApiError::with_validation(
        "An error occurred while validating the submitted data.",
        validation_data(&errors),
    )
}

pub async fn request_password_reset(state: &AppState, col: &Collection, body: &[u8]) -> ApiResult {
    if !col.password_auth_enabled() {
        return Err(ApiError::bad_request(
            "The collection is not configured to allow password authentication.",
        ));
    }
    let obj = load_body_map(body)?;
    let email = get_string(&obj, "email")?;
    let mut errors = Vec::new();
    validate_email(&mut errors, &email);
    if !errors.is_empty() {
        return Err(validation_response(errors));
    }
    let Some(record) = find_record_by_email(&state.db, col, &email)
        .await
        .map_err(|_| ApiError::internal(""))?
    else {
        return Ok(empty_response(204));
    };
    let resend_key = format!("@limitPasswordResetEmail_{}{}", col.id, record.id);
    if resend_pending(state, &resend_key) {
        return Ok(empty_response(204));
    }
    let token = create_action_token(
        &record,
        "passwordReset",
        Some(&record.get_str("email")),
        None,
    )
    .map_err(|_| ApiError::internal("Failed to create password reset token."))?;
    if send_template_email(
        state,
        col,
        "resetPasswordTemplate",
        &record.get_str("email"),
        &token,
        "",
        "",
        &record,
    )
    .await
    {
        mark_resend(state, &resend_key);
    }
    Ok(empty_response(204))
}

pub async fn confirm_password_reset(state: &AppState, col: &Collection, body: &[u8]) -> ApiResult {
    let obj = load_body_map(body)?;
    let token = get_string(&obj, "token")?;
    let password = get_string(&obj, "password")?;
    let password_confirm = get_string(&obj, "passwordConfirm")?;
    let mut errors = Vec::new();
    let mut ticket: Option<(Record, RecordActionClaims)> = None;
    if token.is_empty() {
        token_error(&mut errors, &token);
    } else {
        match verify_action_token(&state.db, state, &token, &["passwordReset"]).await {
            Ok((record, claims)) => {
                if record.collection.id != col.id {
                    errors.push((
                        "token".into(),
                        "validation_token_collection_mismatch".into(),
                        "The provided token is for different auth collection".into(),
                    ));
                } else {
                    ticket = Some((record, claims));
                }
            }
            Err(_) => errors.push((
                "token".into(),
                "validation_invalid_token".into(),
                "Invalid or expired token".into(),
            )),
        }
    }
    validate_password_change(col, &mut errors, &password, &password_confirm);
    if !errors.is_empty() {
        return Err(validation_response(errors));
    }
    let (mut record, claims) = ticket.ok_or_else(|| {
        validation_response(vec![(
            "token".into(),
            "validation_invalid_token".into(),
            "Invalid or expired token".into(),
        )])
    })?;
    set_password_hash(&mut record, &password);
    refresh_token_key(&mut record);
    let was_verified = record.get_bool("verified");
    if !was_verified
        && claims
            .email
            .as_deref()
            .is_some_and(|email| email == record.get_str("email"))
    {
        set_field(&mut record, "verified", Value::Bool(true));
    }
    save_auth_record(&state.db, &mut record).await?;
    clear_resend(
        state,
        &format!("@limitPasswordResetEmail_{}{}", col.id, record.id),
    );
    Ok(empty_response(204))
}

pub async fn request_verification(state: &AppState, col: &Collection, body: &[u8]) -> ApiResult {
    if col.name == "_superusers" {
        return Err(ApiError::bad_request(
            "All superusers are verified by default.",
        ));
    }
    let obj = load_body_map(body)?;
    let email = get_string(&obj, "email")?;
    let mut errors = Vec::new();
    validate_email(&mut errors, &email);
    if !errors.is_empty() {
        return Err(validation_response(errors));
    }
    let Some(record) = find_record_by_email(&state.db, col, &email)
        .await
        .map_err(|_| ApiError::internal(""))?
    else {
        return Ok(empty_response(204));
    };
    if record.get_bool("verified") {
        return Ok(empty_response(204));
    }
    let resend_key = format!("@limitVerificationEmail_{}{}", col.id, record.id);
    if resend_pending(state, &resend_key) {
        return Ok(empty_response(204));
    }
    let token = create_action_token(
        &record,
        "verification",
        Some(&record.get_str("email")),
        None,
    )
    .map_err(|_| ApiError::internal("Failed to create verification token."))?;
    if send_template_email(
        state,
        col,
        "verificationTemplate",
        &record.get_str("email"),
        &token,
        "",
        "",
        &record,
    )
    .await
    {
        mark_resend(state, &resend_key);
    }
    Ok(empty_response(204))
}

pub async fn confirm_verification(state: &AppState, col: &Collection, body: &[u8]) -> ApiResult {
    if col.name == "_superusers" {
        return Err(ApiError::bad_request(
            "All superusers are verified by default.",
        ));
    }
    let obj = load_body_map(body)?;
    let token = get_string(&obj, "token")?;
    let mut errors = Vec::new();
    let mut ticket: Option<(Record, RecordActionClaims)> = None;
    if token.is_empty() {
        token_error(&mut errors, &token);
    } else {
        let raw = jsonwebtoken::dangerous::insecure_decode_claims::<Value>(&token).ok();
        let claim_email = raw
            .as_ref()
            .and_then(|v| v.get("email"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if claim_email.is_empty() {
            errors.push((
                "token".into(),
                "validation_invalid_token_claims".into(),
                "Missing email token claim".into(),
            ));
        } else {
            match verify_action_token(&state.db, state, &token, &["verification"]).await {
                Ok((record, claims)) => {
                    if record.collection.id != col.id {
                        errors.push((
                            "token".into(),
                            "validation_token_collection_mismatch".into(),
                            "The provided token is for different auth collection".into(),
                        ));
                    } else if record.get_str("email") != claim_email {
                        errors.push((
                            "token".into(),
                            "validation_token_email_mismatch".into(),
                            "The record email doesn't match with the requested token claims".into(),
                        ));
                    } else {
                        ticket = Some((record, claims));
                    }
                }
                Err(_) => errors.push((
                    "token".into(),
                    "validation_invalid_token".into(),
                    "Invalid or expired token".into(),
                )),
            }
        }
    }
    if !errors.is_empty() {
        return Err(validation_response(errors));
    }
    let (mut record, _claims) = ticket.ok_or_else(|| {
        validation_response(vec![(
            "token".into(),
            "validation_invalid_token".into(),
            "Invalid or expired token".into(),
        )])
    })?;
    if !record.get_bool("verified") {
        set_field(&mut record, "verified", Value::Bool(true));
        if !col.password_auth_enabled() {
            let random = random_string(
                30,
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            );
            set_password_hash(&mut record, &random);
            refresh_token_key(&mut record);
        }
        save_auth_record(&state.db, &mut record).await?;
    }
    clear_resend(
        state,
        &format!("@limitVerificationEmail_{}{}", col.id, record.id),
    );
    Ok(empty_response(204))
}

pub async fn request_email_change(
    state: &AppState,
    col: &Collection,
    auth: &Option<AuthUser>,
    body: &[u8],
) -> ApiResult {
    let Some(user) = auth else {
        return Err(ApiError::unauthorized());
    };
    if user.collection.id != col.id {
        return Err(ApiError::forbidden(&format!(
            "The request requires auth record from {} collection.",
            user.collection.name
        )));
    }
    if col.name == "_superusers" {
        return Err(ApiError::bad_request(
            "All superusers can change their emails directly.",
        ));
    }
    let obj = load_body_map(body)?;
    let new_email = get_string(&obj, "newEmail")?;
    let mut errors = Vec::new();
    if new_email.is_empty() {
        errors.push((
            "newEmail".into(),
            "validation_required".into(),
            "Cannot be blank".into(),
        ));
    } else if new_email.chars().count() > 255 {
        errors.push((
            "newEmail".into(),
            "validation_length_out_of_range".into(),
            "Must be between 1 and 255 characters".into(),
        ));
    } else if !looks_like_email(&new_email) {
        errors.push((
            "newEmail".into(),
            "validation_is_email".into(),
            "Must be a valid email address".into(),
        ));
    } else if new_email.eq_ignore_ascii_case(&user.record.get_str("email")) {
        errors.push((
            "newEmail".into(),
            "validation_invalid_new_email".into(),
            "Invalid new email address".into(),
        ));
    } else if let Some(existing) = find_record_by_email(&state.db, col, &new_email)
        .await
        .map_err(|_| ApiError::internal(""))?
        && existing.id != user.record.id
    {
        errors.push((
            "newEmail".into(),
            "validation_invalid_new_email".into(),
            "Invalid new email address".into(),
        ));
    }
    if !errors.is_empty() {
        return Err(validation_response(errors));
    }
    let record = load_record_by_id_for(&state.db, col, &user.record.id)
        .await
        .map_err(|_| ApiError::internal(""))?
        .ok_or_else(ApiError::unauthorized)?;
    let token = create_action_token(
        &record,
        "emailChange",
        Some(&record.get_str("email")),
        Some(&new_email),
    )
    .map_err(|_| ApiError::internal("Failed to create email change token."))?;
    if !send_template_email(
        state,
        col,
        "confirmEmailChangeTemplate",
        &new_email,
        &token,
        "",
        "",
        &record,
    )
    .await
    {
        return Err(ApiError::bad_request("Failed to request email change."));
    }
    Ok(empty_response(204))
}

pub async fn confirm_email_change(state: &AppState, col: &Collection, body: &[u8]) -> ApiResult {
    if col.name == "_superusers" {
        return Err(ApiError::bad_request(
            "All superusers can change their emails directly.",
        ));
    }
    let obj = load_body_map(body)?;
    let token = get_string(&obj, "token")?;
    let password = get_string(&obj, "password")?;
    let mut errors = Vec::new();
    let mut ticket: Option<(Record, String)> = None;
    if token.is_empty() {
        token_error(&mut errors, &token);
    } else {
        let raw = jsonwebtoken::dangerous::insecure_decode_claims::<Value>(&token).ok();
        let new_email = raw
            .as_ref()
            .and_then(|v| v.get("newEmail"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if new_email.is_empty() {
            errors.push((
                "token".into(),
                "validation_invalid_token_payload".into(),
                "Invalid token payload - newEmail must be set".into(),
            ));
        } else {
            match verify_action_token(&state.db, state, &token, &["emailChange"]).await {
                Ok((record, _claims)) => {
                    if record.collection.id != col.id {
                        errors.push((
                            "token".into(),
                            "validation_token_collection_mismatch".into(),
                            "The provided token is for different auth collection".into(),
                        ));
                    } else if find_record_by_email(&state.db, col, &new_email)
                        .await
                        .map_err(|_| ApiError::internal(""))?
                        .is_some()
                    {
                        errors.push((
                            "token".into(),
                            "validation_invalid_token_email".into(),
                            "The new email address is invalid".into(),
                        ));
                    } else {
                        ticket = Some((record, new_email));
                    }
                }
                Err(_) => errors.push((
                    "token".into(),
                    "validation_invalid_token".into(),
                    "Invalid or expired token".into(),
                )),
            }
        }
    }
    if password.is_empty() {
        errors.push((
            "password".into(),
            "validation_required".into(),
            "Cannot be blank".into(),
        ));
    } else if password.chars().count() > 100 {
        errors.push((
            "password".into(),
            "validation_length_out_of_range".into(),
            "Must be between 1 and 100 characters".into(),
        ));
    } else if let Some((record, _)) = &ticket {
        let ok = bcrypt::verify(password.as_bytes(), &record.get_str("password")).unwrap_or(false);
        if !ok {
            errors.push((
                "password".into(),
                "validation_invalid_password".into(),
                "Missing or invalid auth record password".into(),
            ));
        }
    }
    if !errors.is_empty() {
        return Err(validation_response(errors));
    }
    let (mut record, new_email) = ticket.ok_or_else(|| {
        validation_response(vec![(
            "token".into(),
            "validation_invalid_token".into(),
            "Invalid or expired token".into(),
        )])
    })?;
    set_field(&mut record, "email", Value::String(new_email));
    set_field(&mut record, "verified", Value::Bool(true));
    refresh_token_key(&mut record);
    save_auth_record(&state.db, &mut record).await?;
    Ok(empty_response(204))
}

pub async fn request_otp(state: &AppState, col: &Collection, body: &[u8]) -> ApiResult {
    if !col.otp_enabled() {
        return Err(ApiError::forbidden(
            "The collection is not configured to allow OTP authentication.",
        ));
    }
    let obj = load_body_map(body)?;
    let email = get_string(&obj, "email")?;
    let mut errors = Vec::new();
    validate_email(&mut errors, &email);
    if !errors.is_empty() {
        return Err(validation_response(errors));
    }
    let Some(record) = find_record_by_email(&state.db, col, &email)
        .await
        .map_err(|_| ApiError::internal(""))?
    else {
        return Ok(json_ok(json!({"otpId": random_id(15)})));
    };
    let duration = col.otp_duration().max(1);
    let cutoff = Utc::now() - chrono::Duration::seconds(duration);
    let rows = sqlx::query(
        "SELECT id, created FROM _otps WHERE collectionRef = ? AND recordRef = ? ORDER BY created DESC",
    )
    .bind(&col.id)
    .bind(&record.id)
    .fetch_all(&state.db)
    .await
    .map_err(|_| ApiError::internal("Failed to fetch previous record OTPs."))?;
    let mut recent = 0usize;
    let mut last_id = None;
    for row in &rows {
        let created: String = row.try_get("created").unwrap_or_default();
        if let Some(created) = crate::alerts::parse_pb_date(&created)
            && created >= cutoff
        {
            recent += 1;
            if last_id.is_none() {
                last_id = Some(row.try_get::<String, _>("id").unwrap_or_default());
            }
        }
    }
    if recent >= 10
        && let Some(id) = last_id
    {
        return Ok(json_ok(json!({"otpId": id})));
    }
    let otp_id = random_id(15);
    let alphabet = b"1234567890";
    let code = random_string(col.otp_length(), alphabet);
    let hash = bcrypt::hash(code.as_bytes(), 8).unwrap_or_default();
    let now = now_pb_date();
    sqlx::query(
        "INSERT INTO _otps (id, collectionRef, recordRef, password, sentTo, created, updated) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&otp_id)
    .bind(&col.id)
    .bind(&record.id)
    .bind(hash)
    .bind(record.get_str("email"))
    .bind(&now)
    .bind(&now)
    .execute(&state.db)
    .await
    .map_err(|_| ApiError::internal("Failed to save OTP."))?;
    if !send_template_email(
        state,
        col,
        "otp",
        &record.get_str("email"),
        "",
        &code,
        &otp_id,
        &record,
    )
    .await
    {
        let _ = sqlx::query("DELETE FROM _otps WHERE id = ?")
            .bind(&otp_id)
            .execute(&state.db)
            .await;
    }
    Ok(json_ok(json!({"otpId": otp_id})))
}

pub async fn auth_with_otp(
    state: &AppState,
    col: &Collection,
    query_mfa_id: &str,
    request_meta: &AuthRequestMeta,
    body: &[u8],
) -> ApiResult {
    if !col.otp_enabled() {
        return Err(ApiError::forbidden(
            "The collection is not configured to allow OTP authentication.",
        ));
    }
    let obj = load_body_map(body)?;
    let otp_id = get_string(&obj, "otpId")?;
    let password = get_string(&obj, "password")?;
    let mut mfa_id = query_mfa_id.to_string();
    if mfa_id.is_empty() {
        mfa_id = get_string(&obj, "mfaId")?;
    }
    let otp_id_len = otp_id.chars().count();
    let password_len = password.chars().count();
    let mut errors = Vec::new();
    if otp_id.is_empty() {
        errors.push((
            "otpId".into(),
            "validation_required".into(),
            "Cannot be blank".into(),
        ));
    } else if otp_id_len > 255 {
        errors.push((
            "otpId".into(),
            "validation_length_out_of_range".into(),
            "Must be between 1 and 255 characters".into(),
        ));
    }
    if password.is_empty() {
        errors.push((
            "password".into(),
            "validation_required".into(),
            "Cannot be blank".into(),
        ));
    } else if password_len > 71 {
        errors.push((
            "password".into(),
            "validation_length_out_of_range".into(),
            "Must be between 1 and 71 characters".into(),
        ));
    }
    if !errors.is_empty() {
        return Err(validation_response(errors));
    }
    let row = sqlx::query(
        "SELECT collectionRef, recordRef, password, sentTo, created FROM _otps WHERE id = ? LIMIT 1",
    )
    .bind(&otp_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::internal(""))?;
    let Some(row) = row else {
        return Err(ApiError::bad_request("Invalid or expired OTP"));
    };
    let otp_collection: String = row.try_get("collectionRef").unwrap_or_default();
    let otp_record: String = row.try_get("recordRef").unwrap_or_default();
    let otp_hash: String = row.try_get("password").unwrap_or_default();
    let sent_to: String = row.try_get("sentTo").unwrap_or_default();
    let created: String = row.try_get("created").unwrap_or_default();
    if otp_collection != col.id {
        return Err(ApiError::bad_request("Invalid or expired OTP"));
    }
    if let Some(created) = crate::alerts::parse_pb_date(&created) {
        let duration = col.otp_duration();
        if Utc::now() > created + chrono::Duration::seconds(duration) {
            return Err(ApiError::bad_request("Invalid or expired OTP"));
        }
    }
    let collection_arc = std::sync::Arc::new(col.clone());
    let Some(mut record) = find_record_by_id_owned(&state.db, &collection_arc, &otp_record)
        .await
        .map_err(|_| ApiError::internal(""))?
    else {
        return Err(ApiError::bad_request("Invalid or expired OTP"));
    };
    if !state.check_auth_rate_limit(&format!("@pb_otp_{}", record.id), 5, 180) {
        return Err(ApiError::new(
            429,
            "Too many attempts, please try again later with a new OTP.",
            json!({}),
        ));
    }
    let ok = bcrypt::verify(password.as_bytes(), &otp_hash).unwrap_or(false);
    if !ok {
        return Err(ApiError::bad_request("Invalid or expired OTP"));
    }
    let _ = sqlx::query("DELETE FROM _otps WHERE id = ?")
        .bind(&otp_id)
        .execute(&state.db)
        .await;
    if !record.get_bool("verified") && !sent_to.is_empty() && sent_to == record.get_str("email") {
        set_field(&mut record, "verified", Value::Bool(true));
        if !col.mfa_enabled() {
            let random = random_string(
                30,
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            );
            set_password_hash(&mut record, &random);
            refresh_token_key(&mut record);
        }
        save_auth_record(&state.db, &mut record).await?;
    }
    finish_auth(&state.db, col, record, "otp", &mfa_id, request_meta).await
}

async fn auth_rule_allows(pool: &SqlitePool, collection: &Collection, record: &Record) -> bool {
    let Some(rule) = &collection.auth_rule else {
        return true;
    };
    let rule = rule.trim();
    if rule.is_empty() {
        return true;
    }
    let Ok(expr) = crate::filters::compile_filter(rule, collection) else {
        return false;
    };
    let collections = vec![std::sync::Arc::new(collection.clone())];
    let ctx = crate::filters::FilterCtx {
        collection,
        auth: None,
        context: "default",
        method: "POST",
        query: None,
        headers: None,
        body: None,
        existing: None,
    };
    crate::filters::eval_filter_with_ctx(&expr, record, &ctx, pool, &collections).await
}

async fn register_auth_origin(
    pool: &SqlitePool,
    collection: &Collection,
    record: &Record,
    request_meta: &AuthRequestMeta,
) {
    let alert_cfg = collection.options.get("authAlert");
    let alert_enabled = alert_cfg
        .and_then(|v| v.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !alert_enabled {
        return;
    }
    use md5::{Digest, Md5};
    let mut hasher = Md5::new();
    hasher.update(request_meta.ip.as_bytes());
    hasher.update(request_meta.user_agent.as_bytes());
    let fingerprint: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let now = now_pb_date();
    let rows = sqlx::query(
        "SELECT id, fingerprint FROM _authOrigins WHERE collectionRef = ? AND recordRef = ? ORDER BY created ASC",
    )
    .bind(&collection.id)
    .bind(&record.id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let existing_id = rows.iter().find_map(|row| {
        let fp: String = row.try_get("fingerprint").unwrap_or_default();
        if fp == fingerprint {
            row.try_get::<String, _>("id").ok()
        } else {
            None
        }
    });
    if let Some(id) = existing_id {
        let _ = sqlx::query("UPDATE _authOrigins SET updated = ? WHERE id = ?")
            .bind(&now)
            .bind(id)
            .execute(pool)
            .await;
        return;
    }
    let is_first_login = rows.is_empty();
    if !is_first_login && !record.get_str("email").is_empty() {
        let alert_info = format!("{} - {} {}", now, request_meta.ip, request_meta.user_agent);
        let template = alert_cfg
            .and_then(|v| v.get("emailTemplate"))
            .cloned()
            .unwrap_or(Value::Null);
        let subject = template
            .get("subject")
            .and_then(Value::as_str)
            .unwrap_or("")
            .replace("{ALERT_INFO}", &alert_info);
        let body = template
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("")
            .replace("{ALERT_INFO}", &alert_info);
        let (app_name, app_url) = settings_meta(pool).await;
        let subject = render_template(&subject, &app_name, &app_url, "", "", "", record);
        let html = render_template(&body, &app_name, &app_url, "", "", "", record);
        if let Err(err) = crate::notifications::send_email(
            pool,
            &[record.get_str("email")],
            &subject,
            &html,
            Some(&html),
        )
        .await
        {
            eprintln!("failed to send auth alert email: {err}");
        }
    }
    if rows.len() >= 5 {
        let to_delete = rows.len() - 4;
        for row in rows.iter().take(to_delete) {
            if let Ok(id) = row.try_get::<String, _>("id") {
                let _ = sqlx::query("DELETE FROM _authOrigins WHERE id = ?")
                    .bind(id)
                    .execute(pool)
                    .await;
            }
        }
    }
    let _ = sqlx::query(
        "INSERT INTO _authOrigins (id, collectionRef, recordRef, fingerprint, created, updated) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(random_id(15))
    .bind(&collection.id)
    .bind(&record.id)
    .bind(&fingerprint)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await;
}

pub async fn finish_auth(
    pool: &SqlitePool,
    collection: &Collection,
    record: Record,
    auth_method: &str,
    mfa_id: &str,
    request_meta: &AuthRequestMeta,
) -> ApiResult {
    finish_auth_with_meta(
        pool,
        collection,
        record,
        auth_method,
        mfa_id,
        None,
        request_meta,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn finish_auth_with_meta(
    pool: &SqlitePool,
    collection: &Collection,
    record: Record,
    auth_method: &str,
    mfa_id: &str,
    meta: Option<Value>,
    request_meta: &AuthRequestMeta,
) -> ApiResult {
    finish_auth_inner(
        pool,
        collection,
        record,
        None,
        auth_method,
        mfa_id,
        meta,
        request_meta,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finish_auth_inner(
    pool: &SqlitePool,
    collection: &Collection,
    record: Record,
    token_override: Option<String>,
    auth_method: &str,
    mfa_id: &str,
    meta: Option<Value>,
    request_meta: &AuthRequestMeta,
) -> ApiResult {
    let _ = collection.mfa_rule();
    if !auth_rule_allows(pool, collection, &record).await {
        return Err(ApiError::forbidden(
            "The request doesn't satisfy the collection requirements to authenticate.",
        ));
    }
    let wants_mfa = if collection.mfa_enabled() {
        let rule = collection.mfa_rule();
        if rule.trim().is_empty() {
            true
        } else {
            match crate::filters::compile_filter(&rule, collection) {
                Ok(expr) => {
                    let collections = vec![std::sync::Arc::new(collection.clone())];
                    let ctx = crate::filters::FilterCtx {
                        collection,
                        auth: None,
                        context: "default",
                        method: "POST",
                        query: None,
                        headers: None,
                        body: None,
                        existing: None,
                    };
                    crate::filters::eval_filter_with_ctx(&expr, &record, &ctx, pool, &collections)
                        .await
                }
                Err(_) => {
                    return Err(ApiError::bad_request("Failed to authenticate."));
                }
            }
        }
    } else {
        false
    };
    if wants_mfa && !auth_method.is_empty() {
        if mfa_id.is_empty() {
            let id = random_id(15);
            let now = now_pb_date();
            sqlx::query(
                "INSERT INTO _mfas (id, collectionRef, recordRef, method, created, updated) VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(&id)
            .bind(&collection.id)
            .bind(&record.id)
            .bind(auth_method)
            .bind(&now)
            .bind(&now)
            .execute(pool)
            .await
            .map_err(|_| ApiError::internal("Failed to create MFA record."))?;
            return Ok(json_response(401, &json!({"mfaId": id})));
        }
        let row = sqlx::query(
            "SELECT collectionRef, recordRef, method, created FROM _mfas WHERE id = ? LIMIT 1",
        )
        .bind(mfa_id)
        .fetch_optional(pool)
        .await
        .map_err(|_| ApiError::internal(""))?;
        let Some(row) = row else {
            return Err(ApiError::bad_request("Invalid or expired MFA session."));
        };
        let collection_ref: String = row.try_get("collectionRef").unwrap_or_default();
        let record_ref: String = row.try_get("recordRef").unwrap_or_default();
        let method: String = row.try_get("method").unwrap_or_default();
        let created: String = row.try_get("created").unwrap_or_default();
        let expired = crate::alerts::parse_pb_date(&created).is_some_and(|created| {
            Utc::now() > created + chrono::Duration::seconds(collection.mfa_duration())
        });
        if expired {
            let _ = sqlx::query("DELETE FROM _mfas WHERE id = ?")
                .bind(mfa_id)
                .execute(pool)
                .await;
            return Err(ApiError::bad_request("Invalid or expired MFA session."));
        }
        if collection_ref != collection.id || record_ref != record.id {
            return Err(ApiError::bad_request("Invalid MFA session."));
        }
        if method == auth_method {
            return Err(ApiError::bad_request(
                "A different authentication method is required.",
            ));
        }
        let _ = sqlx::query("DELETE FROM _mfas WHERE id = ?")
            .bind(mfa_id)
            .execute(pool)
            .await;
    }
    if !auth_method.is_empty() {
        register_auth_origin(pool, collection, &record, request_meta).await;
    }
    let token = match token_override {
        Some(token) => token,
        None => create_auth_token(&record)
            .map_err(|_| ApiError::internal("Failed to create auth token."))?,
    };
    let mut value = Map::new();
    value.insert("record".into(), public_record_value(&record, true));
    value.insert("token".into(), Value::String(token));
    if let Some(meta) = meta {
        value.insert("meta".into(), meta);
    }
    Ok(json_ok(Value::Object(value)))
}

pub async fn impersonate(
    state: &AppState,
    col: &Collection,
    _auth: &Option<AuthUser>,
    target_id: &str,
    body: &[u8],
) -> ApiResult {
    let obj = load_body_map(body)?;
    let duration = match obj.get("duration") {
        None | Some(Value::Null) => 0i64,
        Some(Value::Number(n)) => n.as_i64().unwrap_or(-1),
        Some(_) => {
            return Err(ApiError::bad_request(
                "An error occurred while loading the submitted data.",
            ));
        }
    };
    if duration < 0 {
        return Err(ApiError::with_validation(
            "An error occurred while validating the submitted data.",
            validation_data(&[(
                "duration".into(),
                "validation_min_gte".into(),
                "Must be no less than 0".into(),
            )]),
        ));
    }
    let collection_arc = std::sync::Arc::new(col.clone());
    let record = find_record_by_id_owned(&state.db, &collection_arc, target_id)
        .await
        .map_err(|_| ApiError::internal(""))?
        .ok_or_else(|| ApiError::not_found_message(""))?;
    let token = crate::auth::create_static_token(&record, duration)
        .map_err(|_| ApiError::internal("Failed to generate static auth token"))?;
    finish_auth_inner(
        &state.db,
        col,
        record,
        Some(token),
        "",
        "",
        None,
        &AuthRequestMeta::default(),
    )
    .await
}

struct OAuthProviderConfig {
    name: String,
    client_id: String,
    client_secret: String,
    auth_url: String,
    token_url: String,
    user_info_url: String,
    display_name: String,
    scopes: Vec<String>,
    pkce: bool,
    #[allow(dead_code)]
    extra: Map<String, Value>,
}

type ProviderDefaults = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static [&'static str],
    bool,
);

fn provider_defaults(name: &str) -> Option<ProviderDefaults> {
    match name {
        "google" => Some((
            "Google",
            "https://accounts.google.com/o/oauth2/v2/auth",
            "https://oauth2.googleapis.com/token",
            "https://www.googleapis.com/oauth2/v3/userinfo",
            &[
                "https://www.googleapis.com/auth/userinfo.profile",
                "https://www.googleapis.com/auth/userinfo.email",
            ],
            true,
        )),
        "github" => Some((
            "GitHub",
            "https://github.com/login/oauth/authorize",
            "https://github.com/login/oauth/access_token",
            "https://api.github.com/user",
            &["read:user", "user:email"],
            true,
        )),
        "discord" => Some((
            "Discord",
            "https://discord.com/api/oauth2/authorize",
            "https://discord.com/api/oauth2/token",
            "https://discord.com/api/users/@me",
            &["identify", "email"],
            true,
        )),
        "microsoft" => Some((
            "Microsoft",
            "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            "https://graph.microsoft.com/v1.0/me",
            &["User.Read"],
            true,
        )),
        "gitlab" => Some((
            "GitLab",
            "https://gitlab.com/oauth/authorize",
            "https://gitlab.com/oauth/token",
            "https://gitlab.com/api/v4/user",
            &["read_user"],
            true,
        )),
        "facebook" => Some((
            "Facebook",
            "https://www.facebook.com/v19.0/dialog/oauth",
            "https://graph.facebook.com/v19.0/oauth/access_token",
            "https://graph.facebook.com/me?fields=name,email,picture.type(large)",
            &["email"],
            true,
        )),
        "apple" => Some((
            "Apple",
            "https://appleid.apple.com/auth/authorize",
            "https://appleid.apple.com/auth/token",
            "",
            &["name", "email"],
            true,
        )),
        "oidc" | "oidc2" | "oidc3" => {
            Some(("OIDC", "", "", "", &["openid", "email", "profile"], true))
        }
        "bitbucket" | "box" | "gitea" | "gitee" | "instagram" | "kakao" | "lark" | "linear"
        | "livechat" | "mailcow" | "monday" | "notion" | "patreon" | "planningcenter"
        | "spotify" | "strava" | "trakt" | "twitch" | "twitter" | "vk" | "wakatime" | "yandex" => {
            Some(("", "", "", "", &[], true))
        }
        _ => None,
    }
}

fn parse_provider_config(value: &Value) -> Option<OAuthProviderConfig> {
    let name = value.get("name")?.as_str()?.trim().to_string();
    if name.is_empty() {
        return None;
    }
    let (display, auth, token, userinfo, scopes, pkce_default) = provider_defaults(&name)?;
    let field = |key: &str| {
        value
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let auth_url = {
        let v = field("authURL");
        if v.is_empty() { auth.to_string() } else { v }
    };
    let token_url = {
        let v = field("tokenURL");
        if v.is_empty() { token.to_string() } else { v }
    };
    let user_info_url = {
        let v = field("userInfoURL");
        if v.is_empty() {
            userinfo.to_string()
        } else {
            v
        }
    };
    let display_name = {
        let v = field("displayName");
        if v.is_empty() { display.to_string() } else { v }
    };
    let pkce = value
        .get("pkce")
        .and_then(Value::as_bool)
        .unwrap_or(pkce_default);
    let extra = value
        .get("extra")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    Some(OAuthProviderConfig {
        name,
        client_id: field("clientId"),
        client_secret: field("clientSecret"),
        auth_url,
        token_url,
        user_info_url,
        display_name,
        scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
        pkce,
        extra,
    })
}

fn oauth_provider_configs(col: &Collection) -> Vec<OAuthProviderConfig> {
    col.options
        .get("oauth2")
        .and_then(|v| v.get("providers"))
        .and_then(Value::as_array)
        .map(|providers| providers.iter().filter_map(parse_provider_config).collect())
        .unwrap_or_default()
}

fn base64_url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
    }
    out
}

fn base64_url_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let value = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'-' | b'+' => Some(62),
            b'_' | b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let a = value(bytes[i]).ok_or("bad base64url")?;
        let b = bytes.get(i + 1).and_then(|&b| value(b)).unwrap_or(0);
        out.push((a << 2) | (b >> 4));
        if let Some(&cbyte) = bytes.get(i + 2) {
            let c = value(cbyte).ok_or("bad base64url")?;
            out.push((b << 4) | (c >> 2));
            if let Some(&dbyte) = bytes.get(i + 3) {
                let d = value(dbyte).ok_or("bad base64url")?;
                out.push((c << 6) | d);
            }
        }
        i += 4;
    }
    Ok(out)
}

fn oauth2_option(col: &Collection, key: &str) -> Value {
    col.options
        .get("oauth2")
        .and_then(|v| v.get(key))
        .cloned()
        .unwrap_or(Value::Null)
}

/// Build the provider list returned by `auth-methods`.
pub fn oauth_provider_infos(col: &Collection) -> Vec<Value> {
    let mut infos = Vec::new();
    for provider in oauth_provider_configs(col) {
        let state = random_string(
            30,
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        );
        let mut auth_url = provider.auth_url.clone();
        if !auth_url.is_empty() {
            let mut query: Vec<(String, String)> = vec![
                ("client_id".into(), provider.client_id.clone()),
                ("response_type".into(), "code".into()),
                ("redirect_uri".into(), String::new()),
                ("scope".into(), provider.scopes.join(" ")),
                ("state".into(), state.clone()),
            ];
            let (code_verifier, code_challenge, challenge_method) = if provider.pkce {
                let verifier = random_string(
                    43,
                    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~",
                );
                use sha2::{Digest, Sha256};
                let challenge = base64_url_encode(&Sha256::digest(verifier.as_bytes()));
                query.push(("code_challenge".into(), challenge.clone()));
                query.push(("code_challenge_method".into(), "S256".into()));
                (verifier, challenge, "S256")
            } else {
                (String::new(), String::new(), "")
            };
            if provider.name == "apple" {
                query.push(("response_mode".into(), "form_post".into()));
            }
            let qs = query
                .iter()
                .map(|(k, v)| {
                    format!(
                        "{}={}",
                        crate::shoutrrr::encode_form(k),
                        crate::shoutrrr::encode_form(v)
                    )
                })
                .collect::<Vec<_>>()
                .join("&");
            if auth_url.contains('?') {
                auth_url.push('&');
            } else {
                auth_url.push('?');
            }
            auth_url.push_str(&qs);
            auth_url = format!("{auth_url}&redirect_uri=");
            infos.push(json!({
                "name": provider.name,
                "displayName": if provider.display_name.is_empty() { provider.name.clone() } else { provider.display_name.clone() },
                "logo": "",
                "state": state,
                "authURL": auth_url,
                "authUrl": auth_url,
                "codeVerifier": code_verifier,
                "codeChallenge": code_challenge,
                "codeChallengeMethod": challenge_method,
            }));
        }
    }
    infos
}

async fn fetch_oauth_user(
    client: &reqwest::Client,
    provider: &OAuthProviderConfig,
    access_token: &str,
    refresh_token: &str,
    id_token: &str,
) -> Result<Value, String> {
    let jwks_url = provider
        .extra
        .get("jwksURL")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|url| !url.is_empty());
    let verified_claims = if let Some(jwks_url) = jwks_url {
        if id_token.is_empty() {
            return Err(
                "Failed to fetch OAuth2 user: missing id_token for JWKS verification".into(),
            );
        }
        Some(
            crate::oidc::verify_id_token(jwks_url, &provider.client_id, id_token)
                .await
                .map_err(|e| format!("Failed to fetch OAuth2 user: {e}"))?,
        )
    } else {
        None
    };
    let raw: Value = if !provider.user_info_url.is_empty() {
        let response = client
            .get(&provider.user_info_url)
            .header("Authorization", format!("Bearer {access_token}"))
            .header("User-Agent", "Beszel")
            .send()
            .await
            .map_err(|e| format!("Failed to fetch OAuth2 user: {}", e.without_url()))?;
        if response.status().as_u16() >= 400 {
            return Err(format!(
                "Failed to fetch OAuth2 user: status {}",
                response.status().as_u16()
            ));
        }
        response
            .json::<Value>()
            .await
            .map_err(|e| format!("Failed to fetch OAuth2 user: {e}"))?
    } else if let Some(claims) = verified_claims {
        claims
    } else if !id_token.is_empty() {
        let parts: Vec<&str> = id_token.split('.').collect();
        if parts.len() < 2 {
            return Err("Failed to fetch OAuth2 user: invalid id_token".into());
        }
        let payload = base64_url_decode(parts[1])?;
        serde_json::from_slice::<Value>(&payload)
            .map_err(|e| format!("Failed to fetch OAuth2 user: {e}"))?
    } else {
        return Err("Failed to fetch OAuth2 user: missing userInfoURL and id_token".into());
    };
    let mut raw = if raw.is_object() { raw } else { json!({}) };
    if provider.name == "github" && raw.get("id").is_some() {
        // GitHub exposes the verified primary email via a separate endpoint.
        let base = provider.user_info_url.trim_end_matches('/').to_string();
        let emails_url = format!("{base}/emails");
        if let Ok(resp) = client
            .get(&emails_url)
            .header("Authorization", format!("Bearer {access_token}"))
            .header("User-Agent", "Beszel")
            .send()
            .await
            && resp.status().is_success()
            && let Ok(items) = resp.json::<Value>().await
            && let Some(items) = items.as_array()
        {
            let mut verified_email = String::new();
            for item in items {
                if item.get("primary").and_then(Value::as_bool) == Some(true)
                    && item.get("verified").and_then(Value::as_bool) == Some(true)
                    && let Some(email) = item.get("email").and_then(Value::as_str)
                {
                    verified_email = email.to_string();
                    break;
                }
            }
            raw["__verified_primary_email"] = json!(verified_email);
        } else {
            raw["__verified_primary_email"] = json!("");
        }
    }
    Ok(build_auth_user(provider, &raw, access_token, refresh_token))
}

fn build_auth_user(
    provider: &OAuthProviderConfig,
    raw: &Value,
    access_token: &str,
    refresh_token: &str,
) -> Value {
    let str_field = |keys: &[&str]| -> String {
        for key in keys {
            if let Some(s) = raw.get(*key).and_then(Value::as_str)
                && !s.is_empty()
            {
                return s.to_string();
            }
        }
        String::new()
    };
    let id = raw
        .get("sub")
        .or_else(|| raw.get("id"))
        .map(|v| match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .unwrap_or_default();
    let mut name = str_field(&["name", "displayName", "global_name"]);
    if name.is_empty() {
        name = str_field(&["login", "username", "preferred_username"]);
    }
    let username = str_field(&["preferred_username", "login", "username"]);
    let mut avatar = str_field(&["picture", "avatar_url"]);
    if provider.name == "facebook" {
        avatar = raw
            .pointer("/picture/data/url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
    }
    if provider.name == "discord" {
        let avatar_hash = str_field(&["avatar"]);
        if !avatar_hash.is_empty() {
            avatar = format!("https://cdn.discordapp.com/avatars/{id}/{avatar_hash}.png");
        }
        if name.is_empty() {
            name = str_field(&["username"]);
            let discriminator = str_field(&["discriminator"]);
            if !discriminator.is_empty() && discriminator != "0" {
                name = format!("{name}#{discriminator}");
            }
        }
    }
    let mut email = str_field(&["email", "mail", "userPrincipalName"]);
    let truthy = |value: Option<&Value>| -> bool {
        match value {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => s.eq_ignore_ascii_case("true"),
            Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
            _ => false,
        }
    };
    match provider.name.as_str() {
        "github" => {
            email = raw
                .get("__verified_primary_email")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
        }
        "google" | "discord" => {
            if !truthy(raw.get("email_verified")) && !truthy(raw.get("verified")) {
                email.clear();
            }
        }
        "gitlab" => {
            let confirmed = str_field(&["confirmed_at"]);
            if confirmed.is_empty() || chrono::DateTime::parse_from_rfc3339(&confirmed).is_err() {
                email.clear();
            }
        }
        "apple" => {
            if !truthy(raw.get("email_verified")) {
                email.clear();
            }
        }
        name if name.starts_with("oidc") => {
            if !truthy(raw.get("email_verified")) {
                email.clear();
            }
        }
        _ => {
            if raw.get("email_verified").is_some() && !truthy(raw.get("email_verified")) {
                email.clear();
            }
            if raw.get("verified").is_some() && !truthy(raw.get("verified")) {
                email.clear();
            }
        }
    }
    json!({
        "id": id,
        "name": name,
        "username": username,
        "avatarURL": avatar,
        "avatarUrl": avatar,
        "email": email,
        "accessToken": access_token,
        "refreshToken": refresh_token,
        "rawUser": raw,
    })
}

fn oauth_default_role() -> String {
    match crate::util::get_env("OAUTH_DEFAULT_USER_ROLE").as_deref() {
        Some("readonly") => "readonly".to_string(),
        _ => "user".to_string(),
    }
}

fn validate_oauth_create_payload(
    col: &Collection,
    oauth_email: &str,
    payload: &mut Map<String, Value>,
) -> Vec<(String, String, String)> {
    let mut errors = Vec::new();
    if payload
        .get("verified")
        .map(|v| match v {
            Value::Bool(b) => *b,
            Value::String(s) => s == "true" || s == "1",
            Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
            _ => false,
        })
        .unwrap_or(false)
    {
        errors.push((
            "verified".into(),
            "validation_values_mismatch".into(),
            "Values don't match".into(),
        ));
    }
    // Auth hidden system fields can't be set through OAuth createData (except password).
    let hidden_fields: Vec<String> = col
        .fields
        .iter()
        .filter(|f| f.hidden && f.name != "password")
        .map(|f| f.name.clone())
        .collect();
    for name in hidden_fields {
        payload.remove(&name);
    }
    let email = payload
        .get("email")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if email.is_empty() {
        payload.insert("email".into(), Value::String(oauth_email.to_string()));
    }
    let has_password = payload.contains_key("password");
    if has_password {
        let password = payload
            .get("password")
            .map(|v| match v {
                Value::String(s) => s.clone(),
                Value::Null => String::new(),
                other => other.to_string(),
            })
            .unwrap_or_default();
        let confirm = payload
            .get("passwordConfirm")
            .map(|v| match v {
                Value::String(s) => s.clone(),
                Value::Null => String::new(),
                other => other.to_string(),
            })
            .unwrap_or_default();
        if password.is_empty() {
            errors.push((
                "password".into(),
                "validation_required".into(),
                "Cannot be blank".into(),
            ));
        } else {
            let min = col
                .field("password")
                .and_then(|f| value_as_i64(&f.min))
                .filter(|v| *v > 0)
                .unwrap_or(1) as usize;
            let len = password.chars().count();
            if len < min || len > 255 {
                errors.push((
                    "password".into(),
                    "validation_length_out_of_range".into(),
                    format!("Must be between {min} and 255 characters"),
                ));
            }
        }
        if confirm.is_empty() {
            errors.push((
                "passwordConfirm".into(),
                "validation_required".into(),
                "Cannot be blank".into(),
            ));
        } else if confirm != password {
            errors.push((
                "passwordConfirm".into(),
                "validation_values_mismatch".into(),
                "Values don't match".into(),
            ));
        }
    }
    errors
}

pub async fn auth_with_oauth2(
    state: &AppState,
    col: &Collection,
    auth_user: &Option<AuthUser>,
    query_mfa_id: &str,
    request_meta: &AuthRequestMeta,
    body: &[u8],
) -> ApiResult {
    if !col.oauth2_enabled() {
        return Err(ApiError::forbidden(
            "The collection is not configured to allow OAuth2 authentication.",
        ));
    }
    let obj = load_body_map(body)?;
    let provider_name = get_string(&obj, "provider")?;
    let code = get_string(&obj, "code")?;
    let mut mfa_id = query_mfa_id.to_string();
    if mfa_id.is_empty() {
        mfa_id = get_string(&obj, "mfaId")?;
    }
    let code_verifier = get_string(&obj, "codeVerifier")?;
    let mut redirect_url = get_string(&obj, "redirectURL")?;
    if redirect_url.is_empty() {
        redirect_url = get_string(&obj, "redirectUrl")?;
    }
    let create_data = obj
        .get("createData")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut errors = Vec::new();
    if provider_name.is_empty() {
        errors.push((
            "provider".into(),
            "validation_required".into(),
            "Cannot be blank".into(),
        ));
    } else if provider_name.chars().count() > 100 {
        errors.push((
            "provider".into(),
            "validation_length_out_of_range".into(),
            "Must be between 0 and 100 characters".into(),
        ));
    } else if !oauth_provider_configs(col)
        .iter()
        .any(|p| p.name == provider_name)
    {
        errors.push((
            "provider".into(),
            "validation_invalid_provider".into(),
            format!(
                "Provider with name {} is missing or is not enabled",
                provider_name
            ),
        ));
    }
    if code.is_empty() {
        errors.push((
            "code".into(),
            "validation_required".into(),
            "Cannot be blank".into(),
        ));
    }
    if !errors.is_empty() {
        return Err(validation_response(errors));
    }
    let provider = oauth_provider_configs(col)
        .into_iter()
        .find(|p| p.name == provider_name)
        .ok_or_else(|| ApiError::internal("Missing or invalid provider config."))?;
    if provider.token_url.is_empty() || provider.auth_url.is_empty() {
        let message = format!("Failed to init provider {}", provider.name);
        return Err(ApiError::internal(&message));
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|_| ApiError::bad_request("Failed to fetch OAuth2 token."))?;
    let mut form = vec![
        ("grant_type".to_string(), "authorization_code".to_string()),
        ("code".to_string(), code.clone()),
        ("redirect_uri".to_string(), redirect_url.clone()),
        ("client_id".to_string(), provider.client_id.clone()),
        ("client_secret".to_string(), provider.client_secret.clone()),
    ];
    if provider.pkce && !code_verifier.is_empty() {
        form.push(("code_verifier".to_string(), code_verifier));
    }
    use base64::Engine as _;
    let basic_credentials = base64::engine::general_purpose::STANDARD
        .encode(format!("{}:{}", provider.client_id, provider.client_secret));
    let token_resp = client
        .post(&provider.token_url)
        .header("Authorization", format!("Basic {basic_credentials}"))
        .header("Accept", "application/json")
        .form(&form)
        .send()
        .await
        .map_err(|e| {
            eprintln!("Failed to fetch OAuth2 token: {}", e.without_url());
            ApiError::bad_request("Failed to fetch OAuth2 token.")
        })?;
    if token_resp.status().as_u16() >= 400 {
        eprintln!(
            "Failed to fetch OAuth2 token: status {}",
            token_resp.status().as_u16()
        );
        return Err(ApiError::bad_request("Failed to fetch OAuth2 token."));
    }
    let token_body: Value = token_resp
        .json()
        .await
        .map_err(|_| ApiError::bad_request("Failed to fetch OAuth2 token."))?;
    let access_token = token_body
        .get("access_token")
        .and_then(Value::as_str)
        .unwrap_or("");
    if access_token.is_empty() {
        return Err(ApiError::bad_request("Failed to fetch OAuth2 token."));
    }
    let refresh_token = token_body
        .get("refresh_token")
        .and_then(Value::as_str)
        .unwrap_or("");
    let id_token = token_body
        .get("id_token")
        .and_then(Value::as_str)
        .unwrap_or("");
    let oauth_user = fetch_oauth_user(&client, &provider, access_token, refresh_token, id_token)
        .await
        .map_err(|e| {
            eprintln!("Failed to fetch OAuth2 user: {e}");
            ApiError::bad_request("Failed to fetch OAuth2 user.")
        })?;
    let provider_user_id = oauth_user
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let oauth_email = oauth_user
        .get("email")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let oauth_name = oauth_user
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let oauth_username = oauth_user
        .get("username")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let oauth_avatar = oauth_user
        .get("avatarURL")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let existing_rel = sqlx::query(
        "SELECT id, recordRef FROM _externalAuths WHERE collectionRef = ? AND provider = ? AND providerId = ? LIMIT 1",
    )
    .bind(&col.id)
    .bind(&provider.name)
    .bind(&provider_user_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::internal("Failed OAuth2 relation check."))?;

    let collection_arc = std::sync::Arc::new(col.clone());
    let mut record: Option<Record> = None;
    if let Some(rel) = &existing_rel {
        let record_ref: String = rel.try_get("recordRef").unwrap_or_default();
        record = find_record_by_id_owned(&state.db, &collection_arc, &record_ref)
            .await
            .map_err(|_| ApiError::internal(""))?;
    }
    let mut fallback_record = None;
    if record.is_none()
        && let Some(auth_user) = auth_user_ctx(auth_user)
        && auth_user.collection.id == col.id
    {
        fallback_record = find_record_by_id_owned(&state.db, &collection_arc, auth_user.id())
            .await
            .map_err(|_| ApiError::internal(""))?;
    }
    if let Some(rec) = fallback_record {
        record = Some(rec);
    }
    if record.is_none() && !oauth_email.is_empty() {
        record = find_record_by_email(&state.db, col, &oauth_email)
            .await
            .map_err(|_| ApiError::internal("Failed OAuth2 auth record check."))?;
    }
    let is_new = record.is_none();
    if is_new {
        if col.name == "_superusers" {
            return Err(ApiError::bad_request("Failed to authenticate."));
        }
        let create_rule = col.create_rule.as_deref();
        if create_rule.is_none()
            || (create_rule
                .is_some_and(|r| !r.trim().is_empty() && r.trim() != "@request.context = 'oauth2'"))
        {
            return Err(ApiError::bad_request("Failed to authenticate."));
        }
        let mut payload = create_data.clone();
        let mapped = oauth2_option(col, "mappedFields");
        let mapped_field = |key: &str| {
            mapped
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        if !mapped_field("id").is_empty() && !payload.contains_key(&mapped_field("id")) {
            payload.insert(mapped_field("id"), Value::String(provider_user_id.clone()));
        }
        if !mapped_field("name").is_empty() && !payload.contains_key(&mapped_field("name")) {
            payload.insert(mapped_field("name"), Value::String(oauth_name.clone()));
        }
        if !mapped_field("username").is_empty() && !payload.contains_key(&mapped_field("username"))
        {
            payload.insert(
                mapped_field("username"),
                Value::String(oauth_username.clone()),
            );
        }
        if !mapped_field("avatarURL").is_empty()
            && !payload.contains_key(&mapped_field("avatarURL"))
            && !oauth_avatar.is_empty()
        {
            payload.insert(
                mapped_field("avatarURL"),
                Value::String(oauth_avatar.clone()),
            );
        }
        let payload_errors = validate_oauth_create_payload(col, &oauth_email, &mut payload);
        if !payload_errors.is_empty() {
            return Err(ApiError::with_validation(
                "Failed to authenticate.",
                validation_data(&payload_errors),
            ));
        }
        let provided_password = payload.contains_key("password");
        let mut rec = crate::db::new_record(collection_arc.clone());
        rec.id = col.generate_id();
        crate::db::apply_input(&mut rec, &payload);
        crate::db::apply_create_hooks(&mut rec);
        if rec.collection.field("role").is_some() {
            set_field(&mut rec, "role", Value::String(oauth_default_role()));
        }
        if !provided_password {
            let random = random_string(
                30,
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            );
            set_password_hash(&mut rec, &random);
        }
        if rec.get_str("tokenKey").is_empty() {
            refresh_token_key(&mut rec);
        }
        if rec.get_str("email") == oauth_email {
            set_field(&mut rec, "verified", Value::Bool(true));
        }
        let mut validation_errors =
            crate::db::validate_record_fields(&state.db, &state.collections, &rec)
                .await
                .map_err(|_| ApiError::internal(""))?;
        validation_errors.extend(
            crate::db::validate_unique(&state.db, &rec, "")
                .await
                .map_err(|_| ApiError::internal(""))?,
        );
        if !validation_errors.is_empty() {
            return Err(ApiError::with_validation(
                "Failed to authenticate.",
                validation_data(&validation_errors),
            ));
        }
        crate::db::insert_record(&state.db, &rec)
            .await
            .map_err(|_| ApiError::bad_request("Failed to authenticate."))?;
        record = Some(rec);
    } else if let Some(mut rec) = record {
        let is_logged =
            auth_user_ctx(auth_user).is_some_and(|u| u.id() == rec.id && u.collection.id == col.id);
        let mut need_update = false;
        if !is_logged && !rec.get_bool("verified") {
            need_update = true;
            let random = random_string(
                30,
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            );
            set_password_hash(&mut rec, &random);
            refresh_token_key(&mut rec);
        }
        if !rec.get_bool("verified") {
            delete_external_auths(&state.db, &col.id, &rec.id).await;
        }
        if rec.get_str("email").is_empty() && !oauth_email.is_empty() {
            need_update = true;
            set_field(&mut rec, "email", Value::String(oauth_email.clone()));
        }
        if !rec.get_bool("verified")
            && (rec.get_str("email").is_empty() || rec.get_str("email") == oauth_email)
        {
            need_update = true;
            set_field(&mut rec, "verified", Value::Bool(true));
        }
        if need_update {
            save_auth_record(&state.db, &mut rec).await?;
        }
        record = Some(rec);
    }

    let rec = record.ok_or_else(|| ApiError::bad_request("Failed to authenticate."))?;
    let rel_exists: Option<String> = if existing_rel.is_some() {
        // If the unverified cleanup deleted the old relation, recreate it.
        sqlx::query_scalar(
            "SELECT id FROM _externalAuths WHERE collectionRef = ? AND provider = ? AND providerId = ? LIMIT 1",
        )
        .bind(&col.id)
        .bind(&provider.name)
        .bind(&provider_user_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
    } else {
        None
    };
    if rel_exists.is_none() {
        let now = now_pb_date();
        sqlx::query(
            "INSERT INTO _externalAuths (id, collectionRef, recordRef, provider, providerId, created, updated) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(random_id(15))
        .bind(&col.id)
        .bind(&rec.id)
        .bind(&provider.name)
        .bind(&provider_user_id)
        .bind(&now)
        .bind(&now)
        .execute(&state.db)
        .await
        .map_err(|_| ApiError::bad_request("Failed to authenticate."))?;
    }
    let mut meta = oauth_user.clone();
    if let Some(obj) = meta.as_object_mut() {
        obj.insert("isNew".into(), Value::Bool(is_new));
    }
    finish_auth_with_meta(
        &state.db,
        col,
        rec,
        "oauth2",
        &mfa_id,
        Some(meta),
        request_meta,
    )
    .await
}

// Avoid a name clash with the parameter in auth_with_oauth2.
fn auth_user_ctx(auth: &Option<AuthUser>) -> Option<&AuthUser> {
    auth.as_ref()
}

fn parse_form_or_query(body: &[u8], query: &str) -> Map<String, Value> {
    let raw = if !body.is_empty() {
        String::from_utf8_lossy(body).to_string()
    } else {
        query.to_string()
    };
    let mut out = Map::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.insert(
            crate::http::percent_decode(k),
            Value::String(crate::http::percent_decode(v)),
        );
    }
    out
}

fn html_page(title: &str, message: &str) -> Vec<u8> {
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>{title}</title></head><body><h1>{title}</h1><p>{message}</p></body></html>"
    )
    .into_bytes()
}

fn oauth2_failure_page() -> Response<Body> {
    crate::http::raw_response(
        400,
        Some("text/html; charset=utf-8"),
        html_page("Authentication failed", "Authentication failed."),
    )
}

fn oauth2_success_page() -> Response<Body> {
    crate::http::raw_response(
        200,
        Some("text/html; charset=utf-8"),
        html_page("Authentication completed", "Authentication completed."),
    )
}

pub async fn oauth2_redirect(
    state: &AppState,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
) -> ApiResult {
    if path.ends_with("/confirm") {
        if method != "POST" {
            return Ok(oauth2_failure_page());
        }
        let data = parse_form_or_query(body, query);
        let state_id = data
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let key = data
            .get("key")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let error = if key.is_empty() {
            "Cancelled authentication."
        } else {
            "Missing or invalid OAuth2 client data."
        };
        let payload = json!({"state": state_id, "code": "", "error": error});
        let _ = state.realtime.send_oauth2(&state_id, &payload);
        return Ok(oauth2_failure_page());
    }
    let data = parse_form_or_query(body, query);
    let state_id = data
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let code = data
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let error = data
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if state_id.is_empty() {
        return Ok(oauth2_failure_page());
    }
    let mut payload = json!({"state": state_id, "code": code});
    if !error.is_empty() {
        payload["error"] = Value::String(error);
    }
    let sent = state.realtime.send_oauth2(&state_id, &payload);
    if sent && !code.is_empty() && payload.get("error").is_none() {
        Ok(oauth2_success_page())
    } else {
        Ok(oauth2_failure_page())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{insert_record, new_record};
    use crate::state::{AppState, load_collections};
    use crate::util::now_pb_date;
    use axum::body::Body;
    use axum::http::{HeaderMap, StatusCode};
    use sqlx::sqlite::{
        SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous,
    };
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    async fn test_app() -> Arc<AppState> {
        test_app_with_create_user(false).await
    }

    async fn test_app_with_create_user(create_user_enabled: bool) -> Arc<AppState> {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("beszel-auth-test-{}-{n}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, include_bytes!("../assets/initial_data.db")).unwrap();
        let options = SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(false)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(std::time::Duration::from_secs(5));
        let db = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap();
        let collections = load_collections(&db).await.unwrap();
        Arc::new(AppState {
            db,
            collections,
            ephemeral_tokens: Mutex::new(std::collections::HashMap::new()),
            pubkey: String::new(),
            index_html: String::new(),
            base_path: "/".into(),
            data_dir: std::env::temp_dir(),
            create_user_enabled,
            heartbeat: None,
            realtime: Arc::new(crate::realtime::RealtimeHub::new()),
            alerts: Arc::new(crate::alerts::AlertManager::new()),
            resend_limits: Mutex::new(std::collections::HashMap::new()),
            rate_limits: Mutex::new(std::collections::HashMap::new()),
            rate_limit_config: crate::state::RateLimitConfig {
                enabled: true,
                rules: Vec::new(),
                excluded_ips: Vec::new(),
            },
        })
    }

    fn users_collection(state: &AppState) -> Arc<Collection> {
        state.find_collection("users").unwrap()
    }

    async fn add_user(
        state: &AppState,
        id: &str,
        email: &str,
        password: &str,
        verified: bool,
    ) -> Record {
        let col = users_collection(state);
        let mut rec = new_record(col.clone());
        rec.id = id.into();
        set_field(&mut rec, "email", Value::String(email.into()));
        let hash = bcrypt::hash(password.as_bytes(), 4).unwrap();
        set_field(&mut rec, "password", Value::String(hash));
        set_field(&mut rec, "verified", Value::Bool(verified));
        set_field(&mut rec, "tokenKey", Value::String(format!("{id:0>50}")));
        set_field(&mut rec, "role", Value::String("user".into()));
        set_field(&mut rec, "name", Value::String("Test".into()));
        set_field(&mut rec, "username", Value::String(id.into()));
        insert_record(&state.db, &rec).await.unwrap();
        rec
    }

    async fn response_json(resp: Response<Body>) -> (StatusCode, Value) {
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    async fn call(
        state: &Arc<AppState>,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "application/json".parse().unwrap());
        if let Some(token) = token {
            headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
        }
        let body = if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&body).unwrap()
        };
        let (path, query) = match path.split_once('?') {
            Some((p, q)) => (p.to_string(), q.to_string()),
            None => (path.to_string(), String::new()),
        };
        let resp = match crate::handlers::dispatch(
            state.clone(),
            method.to_string(),
            path,
            query,
            headers,
            body,
            "",
        )
        .await
        {
            Ok(resp) => resp,
            Err(err) => err.into_response(),
        };
        response_json(resp).await
    }

    #[tokio::test]
    async fn password_reset_confirm_rotates_password_token_key_and_verifies() {
        let state = test_app().await;
        let user = add_user(&state, "user0000000001", "a@example.com", "oldpass1", false).await;
        let token =
            create_action_token(&user, "passwordReset", Some("a@example.com"), None).unwrap();
        assert!(
            verify_action_token(&state.db, &state, &token, &["verification"])
                .await
                .is_err()
        );
        let (_, verified) = verify_action_token(&state.db, &state, &token, &["passwordReset"])
            .await
            .unwrap();
        assert_eq!(verified.email.as_deref(), Some("a@example.com"));

        let (status, data) = call(
            &state,
            "POST",
            "/api/collections/users/confirm-password-reset",
            None,
            json!({ "token": token, "password": "newpass1", "passwordConfirm": "newpass1" }),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{data}");
        let col = users_collection(&state);
        let record = find_record_by_id_owned(&state.db, &col, &user.id)
            .await
            .unwrap()
            .unwrap();
        assert!(bcrypt::verify(b"newpass1", &record.get_str("password")).unwrap());
        assert!(record.get_bool("verified"));
        assert_ne!(record.get_str("tokenKey"), "a".repeat(50));
        // The previously minted reset token is invalidated by the token key rotation.
        assert!(
            verify_action_token(&state.db, &state, &token, &["passwordReset"])
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn verification_and_email_change_flows() {
        let state = test_app().await;
        let user = add_user(&state, "user0000000002", "b@example.com", "pass1234", false).await;
        let vtoken =
            create_action_token(&user, "verification", Some("b@example.com"), None).unwrap();
        let (status, data) = call(
            &state,
            "POST",
            "/api/collections/users/confirm-verification",
            None,
            json!({ "token": vtoken }),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{data}");
        let col = users_collection(&state);
        let record = find_record_by_id_owned(&state.db, &col, &user.id)
            .await
            .unwrap()
            .unwrap();
        assert!(record.get_bool("verified"));
        let old_key = record.get_str("tokenKey");

        let etoken = create_action_token(
            &record,
            "emailChange",
            Some("b@example.com"),
            Some("c@example.com"),
        )
        .unwrap();
        let (status, data) = call(
            &state,
            "POST",
            "/api/collections/users/confirm-email-change",
            None,
            json!({ "token": etoken, "password": "wrongpass" }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{data}");
        let (status, data) = call(
            &state,
            "POST",
            "/api/collections/users/confirm-email-change",
            None,
            json!({ "token": etoken, "password": "pass1234" }),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{data}");
        let record = find_record_by_id_owned(&state.db, &col, &user.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record.get_str("email"), "c@example.com");
        assert!(record.get_bool("verified"));
        assert_ne!(record.get_str("tokenKey"), old_key);
    }

    #[tokio::test]
    async fn otp_auth_verifies_and_consumes_otp() {
        let state = test_app().await;
        let base = users_collection(&state);
        let mut col = (*base).clone();
        if let Some(otp) = col.options.get_mut("otp").and_then(Value::as_object_mut) {
            otp.insert("enabled".into(), Value::Bool(true));
        }
        let user = add_user(&state, "user0000000003", "d@example.com", "x", false).await;
        let otp_id = "otp000000000001";
        let code = "123456";
        let hash = bcrypt::hash(code.as_bytes(), 4).unwrap();
        let now = now_pb_date();
        sqlx::query(
            "INSERT INTO _otps (id, collectionRef, recordRef, password, sentTo, created, updated) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(otp_id)
        .bind(&col.id)
        .bind(&user.id)
        .bind(hash)
        .bind("d@example.com")
        .bind(&now)
        .bind(&now)
        .execute(&state.db)
        .await
        .unwrap();
        let (status, data) = call(
            &state,
            "POST",
            "/api/collections/users/auth-with-otp",
            None,
            json!({ "otpId": otp_id, "password": code }),
        )
        .await;
        // State collections still have OTP disabled by default; call flow directly.
        assert_eq!(status, StatusCode::FORBIDDEN, "{data}");
        let resp = auth_with_otp(
            &state,
            &col,
            "",
            &AuthRequestMeta::default(),
            &serde_json::to_vec(&json!({ "otpId": otp_id, "password": code })).unwrap(),
        )
        .await
        .unwrap();
        let (status, data) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{data}");
        assert!(data.get("token").and_then(Value::as_str).is_some());
        let record = find_record_by_id_owned(&state.db, &base, &user.id)
            .await
            .unwrap()
            .unwrap();
        assert!(record.get_bool("verified"));
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _otps WHERE id = ?")
            .bind(otp_id)
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn mfa_requires_second_method() {
        let state = test_app().await;
        let base = users_collection(&state);
        let mut col = (*base).clone();
        if let Some(mfa) = col.options.get_mut("mfa").and_then(Value::as_object_mut) {
            mfa.insert("enabled".into(), Value::Bool(true));
        }
        let user = add_user(&state, "user0000000004", "e@example.com", "pass1234", true).await;
        let request_meta = AuthRequestMeta::default();
        let resp = finish_auth(&state.db, &col, user.clone(), "password", "", &request_meta)
            .await
            .unwrap();
        let (status, data) = response_json(resp).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{data}");
        let mfa_id = data
            .get("mfaId")
            .and_then(Value::as_str)
            .unwrap()
            .to_string();
        let err = match finish_auth(
            &state.db,
            &col,
            user.clone(),
            "password",
            &mfa_id,
            &request_meta,
        )
        .await
        {
            Ok(_) => panic!("same MFA method must be rejected"),
            Err(err) => err,
        };
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            err.message,
            "A different authentication method is required."
        );
        let resp = finish_auth(&state.db, &col, user.clone(), "otp", &mfa_id, &request_meta)
            .await
            .unwrap();
        let (status, data) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{data}");
        assert!(data.get("token").and_then(Value::as_str).is_some());
    }

    #[tokio::test]
    async fn auth_refresh_preserves_static_token() {
        let state = test_app().await;
        let user = add_user(&state, "user0000000005", "f@example.com", "pass1234", true).await;
        let token = crate::auth::create_static_token(&user, 3600).unwrap();
        let (status, data) = call(
            &state,
            "POST",
            "/api/collections/users/auth-refresh",
            Some(&token),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{data}");
        assert_eq!(
            data.get("token").and_then(Value::as_str),
            Some(token.as_str())
        );

        let refreshable = crate::auth::create_auth_token(&user).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let (status, data) = call(
            &state,
            "POST",
            "/api/collections/users/auth-refresh",
            Some(&refreshable),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{data}");
        let new_token = data.get("token").and_then(Value::as_str).unwrap();
        assert_ne!(new_token, refreshable);
        let claims = crate::auth::verify_token_for_record(&user, new_token).unwrap();
        assert!(claims.refreshable);
    }

    #[tokio::test]
    async fn auth_methods_returns_oauth_providers_when_enabled() {
        let state = test_app().await;
        let base = users_collection(&state);
        let mut col = (*base).clone();
        if let Some(oauth) = col.options.get_mut("oauth2").and_then(Value::as_object_mut) {
            oauth.insert("enabled".into(), Value::Bool(true));
            oauth.insert(
                "providers".into(),
                json!([{ "name": "google", "clientId": "cid", "clientSecret": "sec" }]),
            );
        }
        let infos = oauth_provider_infos(&col);
        assert_eq!(infos.len(), 1);
        let info = &infos[0];
        assert_eq!(info.get("name").and_then(Value::as_str), Some("google"));
        assert!(
            info.get("authURL")
                .and_then(Value::as_str)
                .unwrap()
                .starts_with("https://accounts.google.com/o/oauth2/v2/auth?")
        );
        assert!(info.get("state").and_then(Value::as_str).unwrap().len() == 30);
        assert!(
            info.get("codeVerifier")
                .and_then(Value::as_str)
                .unwrap()
                .len()
                == 43
        );
        assert_eq!(
            info.get("codeChallengeMethod").and_then(Value::as_str),
            Some("S256")
        );
        let _ = state;
    }

    #[tokio::test]
    async fn env_settings_apply_without_breaking_defaults() {
        let state = test_app().await;
        let mut cols: Vec<Arc<Collection>> = state.collections.clone();
        crate::state::apply_auth_env_settings(&state.db, &mut cols)
            .await
            .unwrap();
        let users = cols.iter().find(|c| c.name == "users").unwrap();
        assert!(users.password_auth_enabled());
        assert!(!users.otp_enabled());
        assert!(!users.mfa_enabled());
        assert_eq!(users.create_rule, None);
    }

    #[tokio::test]
    async fn auth_validation_errors_match_pb_codes() {
        let state = test_app().await;
        let (status, data) = call(
            &state,
            "POST",
            "/api/collections/users/request-password-reset",
            None,
            json!({ "email": "not-an-email" }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{data}");
        assert_eq!(
            data.pointer("/data/email/code").and_then(Value::as_str),
            Some("validation_is_email")
        );
        let (status, data) = call(
            &state,
            "POST",
            "/api/collections/users/confirm-password-reset",
            None,
            json!({ "token": "bad", "password": "", "passwordConfirm": "" }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{data}");
        assert_eq!(
            data.pointer("/data/token/code").and_then(Value::as_str),
            Some("validation_invalid_token")
        );
        assert_eq!(
            data.pointer("/data/password/code").and_then(Value::as_str),
            Some("validation_required")
        );
    }

    #[tokio::test]
    async fn oauth2_creates_user_and_external_auth() {
        use axum::Json;
        use axum::routing::{get, post};

        let token_app = axum::Router::new().route(
            "/token",
            post(|| async {
                Json(json!({
                    "access_token": "tok",
                    "refresh_token": "rtok",
                    "token_type": "Bearer"
                }))
            }),
        );
        let user_app = axum::Router::new().route(
            "/userinfo",
            get(|headers: HeaderMap| async move {
                if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some("Bearer tok")
                {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({"error": "bad token"})),
                    );
                }
                (
                    StatusCode::OK,
                    Json(json!({
                        "sub": "oauth1",
                        "email": "o@example.com",
                        "email_verified": true,
                        "name": "OAuth User",
                        "preferred_username": "oauthuser"
                    })),
                )
            }),
        );
        let token_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let token_addr = token_listener.local_addr().unwrap();
        let token_handle =
            tokio::spawn(async move { axum::serve(token_listener, token_app).await.unwrap() });
        let user_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let user_addr = user_listener.local_addr().unwrap();
        let user_handle =
            tokio::spawn(async move { axum::serve(user_listener, user_app).await.unwrap() });

        let state = test_app().await;
        let mut col = (*users_collection(&state)).clone();
        col.create_rule = Some("@request.context = 'oauth2'".into());
        if let Some(oauth) = col.options.get_mut("oauth2").and_then(Value::as_object_mut) {
            oauth.insert("enabled".into(), Value::Bool(true));
            oauth.insert(
                "providers".into(),
                json!([{
                    "name": "oidc",
                    "clientId": "cid",
                    "clientSecret": "sec",
                    "authURL": format!("http://{}/auth", token_addr),
                    "tokenURL": format!("http://{}/token", token_addr),
                    "userInfoURL": format!("http://{}/userinfo", user_addr)
                }]),
            );
        }
        let body = json!({
            "provider": "oidc",
            "code": "code123",
            "redirectURL": "http://localhost/callback"
        });
        let resp = auth_with_oauth2(
            &state,
            &col,
            &None,
            "",
            &AuthRequestMeta::default(),
            &serde_json::to_vec(&body).unwrap(),
        )
        .await
        .unwrap();
        let (status, data) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{data}");
        assert!(data.get("token").and_then(Value::as_str).is_some());
        assert_eq!(
            data.pointer("/record/email").and_then(Value::as_str),
            Some("o@example.com")
        );
        assert_eq!(
            data.pointer("/record/verified").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            data.pointer("/record/role").and_then(Value::as_str),
            Some("user")
        );
        assert_eq!(
            data.pointer("/meta/isNew").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            data.pointer("/meta/email").and_then(Value::as_str),
            Some("o@example.com")
        );
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM _externalAuths WHERE provider = 'oidc' AND providerId = 'oauth1'",
        )
        .fetch_one(&state.db)
        .await
        .unwrap();
        assert_eq!(count, 1);
        token_handle.abort();
        user_handle.abort();
    }

    #[tokio::test]
    async fn oidc_callback_verifies_id_token_against_mock_jwks() {
        use axum::Json;
        use axum::routing::{get, post};
        use std::sync::atomic::{AtomicUsize, Ordering};

        fn b64url(bytes: &[u8]) -> String {
            use base64::Engine as _;
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
        }
        fn encoding_key(seed: [u8; 32]) -> jsonwebtoken::EncodingKey {
            let mut der = vec![
                0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
                0x04, 0x20,
            ];
            der.extend_from_slice(&seed);
            jsonwebtoken::EncodingKey::from_ed_der(&der)
        }
        fn sign(seed: [u8; 32], kid: &str, claims: &Value) -> String {
            let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
            header.kid = Some(kid.to_string());
            jsonwebtoken::encode(&header, claims, &encoding_key(seed)).unwrap()
        }

        let seed = [21u8; 32];
        let public = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        let x = b64url(&public);
        let jwks_hits = std::sync::Arc::new(AtomicUsize::new(0));
        let jwks_app = axum::Router::new().route(
            "/jwks",
            get({
                let jwks_hits = jwks_hits.clone();
                let x = x.clone();
                move || {
                    let jwks_hits = jwks_hits.clone();
                    let x = x.clone();
                    async move {
                        jwks_hits.fetch_add(1, Ordering::SeqCst);
                        Json(json!({
                            "keys": [{
                                "kty": "OKP",
                                "crv": "Ed25519",
                                "kid": "k1",
                                "alg": "EdDSA",
                                "use": "sig",
                                "x": x,
                            }]
                        }))
                    }
                }
            }),
        );
        let jwks_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let jwks_addr = jwks_listener.local_addr().unwrap();
        let jwks_handle =
            tokio::spawn(async move { axum::serve(jwks_listener, jwks_app).await.unwrap() });

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let claims = json!({
            "sub": "oidc-jwks-user",
            "email": "jwks@example.com",
            "email_verified": true,
            "name": "JWKS User",
            "aud": "cid",
            "exp": now + 3600,
        });
        let good_token = sign(seed, "k1", &claims);
        let bad_token = sign([22u8; 32], "k1", &claims);
        let good_app = axum::Router::new().route(
            "/token-good",
            post({
                let token = good_token.clone();
                move || {
                    let token = token.clone();
                    async move {
                        Json(json!({
                            "access_token": "tok",
                            "token_type": "Bearer",
                            "id_token": token,
                        }))
                    }
                }
            }),
        );
        let bad_app = axum::Router::new().route(
            "/token-bad",
            post({
                let token = bad_token.clone();
                move || {
                    let token = token.clone();
                    async move {
                        Json(json!({
                            "access_token": "tok",
                            "token_type": "Bearer",
                            "id_token": token,
                        }))
                    }
                }
            }),
        );
        let good_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = good_listener.local_addr().unwrap();
        let good_handle =
            tokio::spawn(async move { axum::serve(good_listener, good_app).await.unwrap() });
        let bad_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_addr = bad_listener.local_addr().unwrap();
        let bad_handle =
            tokio::spawn(async move { axum::serve(bad_listener, bad_app).await.unwrap() });

        let state = test_app().await;
        let mut col = (*users_collection(&state)).clone();
        col.create_rule = Some("@request.context = 'oauth2'".into());
        let provider = |token_url: String| {
            json!({
                "name": "oidc",
                "clientId": "cid",
                "clientSecret": "sec",
                "authURL": "http://127.0.0.1:1/auth",
                "tokenURL": token_url,
                "userInfoURL": "",
                "extra": { "jwksURL": format!("http://{jwks_addr}/jwks") }
            })
        };
        if let Some(oauth) = col.options.get_mut("oauth2").and_then(Value::as_object_mut) {
            oauth.insert("enabled".into(), Value::Bool(true));
            oauth.insert(
                "providers".into(),
                json!([provider(format!("http://{good_addr}/token-good"))]),
            );
        }
        let body = json!({
            "provider": "oidc",
            "code": "code123",
            "redirectURL": "http://localhost/callback"
        });
        let resp = auth_with_oauth2(
            &state,
            &col,
            &None,
            "",
            &AuthRequestMeta::default(),
            &serde_json::to_vec(&body).unwrap(),
        )
        .await
        .unwrap();
        let (status, data) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{data}");
        assert_eq!(
            data.pointer("/record/email").and_then(Value::as_str),
            Some("jwks@example.com")
        );
        assert_eq!(jwks_hits.load(Ordering::SeqCst), 1);

        // A token with an invalid signature must be rejected even with a valid kid.
        if let Some(oauth) = col.options.get_mut("oauth2").and_then(Value::as_object_mut) {
            oauth.insert(
                "providers".into(),
                json!([provider(format!("http://{bad_addr}/token-bad"))]),
            );
        }
        let bad_resp = auth_with_oauth2(
            &state,
            &col,
            &None,
            "",
            &AuthRequestMeta::default(),
            &serde_json::to_vec(&body).unwrap(),
        )
        .await;
        assert!(bad_resp.is_err());
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = 'jwks@example.com'")
                .fetch_one(&state.db)
                .await
                .unwrap();
        assert_eq!(count, 1);
        // The second attempt reused the cached JWKS (no additional fetch).
        assert_eq!(jwks_hits.load(Ordering::SeqCst), 1);

        jwks_handle.abort();
        good_handle.abort();
        bad_handle.abort();
    }

    #[tokio::test]
    async fn first_user_bootstrap_creates_superuser_and_removes_installer() {
        let state = test_app_with_create_user(true).await;
        let (status, data) = call(
            &state,
            "POST",
            "/api/beszel/create-user",
            None,
            json!({"email": "admin@example.com", "password": "super-secret"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{data}");
        assert_eq!(
            data.get("msg").and_then(Value::as_str),
            Some("User created")
        );
        let users: Vec<(String, String)> = sqlx::query_as("SELECT email, role FROM users")
            .fetch_all(&state.db)
            .await
            .unwrap();
        assert_eq!(users, vec![("admin@example.com".into(), "admin".into())]);
        let superusers: Vec<(String, bool)> =
            sqlx::query_as("SELECT email, verified FROM _superusers")
                .fetch_all(&state.db)
                .await
                .unwrap();
        assert_eq!(superusers, vec![("admin@example.com".into(), true)]);
        // Second bootstrap attempt is forbidden.
        let (status, _) = call(
            &state,
            "POST",
            "/api/beszel/create-user",
            None,
            json!({"email": "other@example.com", "password": "super-secret"}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn login_alert_records_and_caps_auth_origins() {
        let state = test_app().await;
        let user = add_user(&state, "user0000000006", "g@example.com", "pass1234", true).await;
        let col = user.collection.clone();
        let meta1 = AuthRequestMeta {
            ip: "127.0.0.1".into(),
            user_agent: "TestAgent/1".into(),
        };
        register_auth_origin(&state.db, &col, &user, &meta1).await;
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM _authOrigins WHERE collectionRef = ? AND recordRef = ?",
        )
        .bind(&col.id)
        .bind(&user.id)
        .fetch_one(&state.db)
        .await
        .unwrap();
        assert_eq!(count, 1);
        for i in 0..6 {
            let meta = AuthRequestMeta {
                ip: format!("10.0.0.{i}"),
                user_agent: "TestAgent/1".into(),
            };
            register_auth_origin(&state.db, &col, &user, &meta).await;
        }
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM _authOrigins WHERE collectionRef = ? AND recordRef = ?",
        )
        .bind(&col.id)
        .bind(&user.id)
        .fetch_one(&state.db)
        .await
        .unwrap();
        assert!(count <= 5, "expected at most 5 auth origins, got {count}");
        assert!(count >= 4);
    }

    async fn add_system(state: &AppState, id: &str, users: Vec<String>) -> Record {
        let col = state.find_collection("systems").unwrap();
        let mut rec = new_record(col.clone());
        rec.id = id.into();
        set_field(&mut rec, "id", Value::String(id.into()));
        set_field(&mut rec, "name", Value::String(format!("System {id}")));
        set_field(&mut rec, "host", Value::String("127.0.0.1".into()));
        set_field(
            &mut rec,
            "users",
            Value::Array(users.into_iter().map(Value::String).collect()),
        );
        insert_record(&state.db, &rec).await.unwrap();
        rec
    }

    #[tokio::test]
    async fn collection_rules_and_expand_use_request_context() {
        let state = test_app().await;
        let user1 = add_user(&state, "user0000000011", "u1@example.com", "pass1234", true).await;
        let user2 = add_user(&state, "user0000000012", "u2@example.com", "pass1234", true).await;
        let system = add_system(&state, "system000000001", vec![user1.id.clone()]).await;
        let token1 = crate::auth::create_auth_token(&user1).unwrap();
        let token2 = crate::auth::create_auth_token(&user2).unwrap();
        let (status, data) = call(
            &state,
            "GET",
            "/api/collections/systems/records",
            Some(&token1),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{data}");
        assert_eq!(data.pointer("/totalItems").and_then(Value::as_i64), Some(1));
        let (status, data) = call(
            &state,
            "GET",
            "/api/collections/systems/records",
            Some(&token2),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{data}");
        assert_eq!(data.pointer("/totalItems").and_then(Value::as_i64), Some(0));
        // view rule blocks non-members
        let (status, _) = call(
            &state,
            "GET",
            &format!("/api/collections/systems/records/{}", system.id),
            Some(&token2),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // expand relation
        let (status, data) = call(
            &state,
            "GET",
            &format!(
                "/api/collections/systems/records/{}?expand=users",
                system.id
            ),
            Some(&token1),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{data}");
        assert_eq!(
            data.pointer("/expand/users/0/id").and_then(Value::as_str),
            Some(user1.id.as_str())
        );
        // update rule: :changed blocks non-admin changing users
        let (status, _) = call(
            &state,
            "PATCH",
            &format!("/api/collections/systems/records/{}", system.id),
            Some(&token1),
            json!({"users": []}),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, data) = call(
            &state,
            "PATCH",
            &format!("/api/collections/systems/records/{}", system.id),
            Some(&token1),
            json!({"name": "Renamed"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{data}");
        assert_eq!(data.get("name").and_then(Value::as_str), Some("Renamed"));
    }

    #[tokio::test]
    async fn batch_api_is_transactional_and_returns_results() {
        let state = test_app().await;
        let sup_col = state.find_collection("_superusers").unwrap();
        let mut superuser = crate::db::load_all_records(&state.db, &sup_col)
            .await
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let hash = bcrypt::hash(b"adminpass", 4).unwrap();
        set_field(&mut superuser, "password", Value::String(hash));
        crate::db::update_record(&state.db, &mut superuser)
            .await
            .unwrap();
        let token = crate::auth::create_auth_token(&superuser).unwrap();
        let make_headers = |token: &str| {
            let mut h = HeaderMap::new();
            h.insert("content-type", "application/json".parse().unwrap());
            h.insert("authorization", format!("Bearer {token}").parse().unwrap());
            h
        };
        // Failing batch rolls back the first create.
        let body = serde_json::to_vec(&json!({
            "requests": [
                {"method": "POST", "url": "/api/collections/users/records", "body": {"email": "b1@example.com", "password": "password123"}},
                {"method": "POST", "url": "/api/collections/users/records", "body": {"email": "b2@example.com"}}
            ]
        }))
        .unwrap();
        let resp = crate::handlers::dispatch(
            state.clone(),
            "POST".into(),
            "/api/batch".into(),
            String::new(),
            make_headers(&token),
            body,
            "",
        )
        .await;
        let err = match resp {
            Ok(_) => panic!("expected batch failure"),
            Err(err) => err,
        };
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(count, 0);
        // Successful batch commits and returns results in order.
        let body = serde_json::to_vec(&json!({
            "requests": [
                {"method": "POST", "url": "/api/collections/users/records", "body": {"email": "b1@example.com", "password": "password123"}},
                {"method": "POST", "url": "/api/collections/users/records", "body": {"email": "b2@example.com", "password": "password123"}}
            ]
        }))
        .unwrap();
        let resp = crate::handlers::dispatch(
            state.clone(),
            "POST".into(),
            "/api/batch".into(),
            String::new(),
            make_headers(&token),
            body,
            "",
        )
        .await
        .unwrap();
        let (status, data) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{data}");
        assert_eq!(data.as_array().map(|a| a.len()), Some(2));
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(count, 2);
    }

    #[tokio::test]
    async fn mcp_initialize_and_list_tools() {
        let state = test_app().await;
        let user = add_user(
            &state,
            "user0000000020",
            "mcp@example.com",
            "pass1234",
            true,
        )
        .await;
        let auth_user = AuthUser {
            collection: user.collection.clone(),
            record: user.clone(),
        };
        let headers = HeaderMap::new();
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26"}
        });
        let resp = crate::mcp::handle_http(
            &state,
            "POST",
            &headers,
            &Some(auth_user.clone()),
            &serde_json::to_vec(&body).unwrap(),
        )
        .await
        .unwrap();
        let (status, data) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{data}");
        assert_eq!(
            data.pointer("/result/serverInfo/name")
                .and_then(Value::as_str),
            Some("beszel")
        );
        let tools_body = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        });
        let resp = crate::mcp::handle_http(
            &state,
            "POST",
            &headers,
            &Some(auth_user.clone()),
            &serde_json::to_vec(&tools_body).unwrap(),
        )
        .await
        .unwrap();
        let (status, data) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{data}");
        let tools = data
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .unwrap();
        assert!(tools.len() >= 10);
        let names: Vec<&str> = tools
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .collect();
        assert!(names.contains(&"list_systems"));
        let call_body = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "list_systems", "arguments": {}}
        });
        let resp = crate::mcp::handle_http(
            &state,
            "POST",
            &headers,
            &Some(auth_user),
            &serde_json::to_vec(&call_body).unwrap(),
        )
        .await
        .unwrap();
        let (status, data) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{data}");
        assert_eq!(
            data.pointer("/result/isError").and_then(Value::as_bool),
            Some(false)
        );
    }
}
