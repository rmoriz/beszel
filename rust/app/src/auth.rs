use std::sync::Arc;

use axum::http::{HeaderMap, header::AUTHORIZATION};
use chrono::Utc;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::SqlitePool;

use crate::db::{Collection, Record, load_record_by_id};
use crate::http::ApiError;
use crate::state::AppState;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub exp: i64,
    pub id: String,
    #[serde(rename = "collectionId")]
    pub collection_id: String,
    #[serde(rename = "type")]
    pub typ: String,
    #[serde(default)]
    pub refreshable: bool,
}

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub collection: Arc<Collection>,
    pub record: Record,
}

impl AuthUser {
    pub fn id(&self) -> &str {
        &self.record.id
    }

    pub fn role(&self) -> String {
        self.record.get_str("role")
    }

    pub fn is_admin(&self) -> bool {
        self.role() == "admin"
    }

    pub fn is_readonly(&self) -> bool {
        self.role() == "readonly"
    }

    pub fn is_superuser(&self) -> bool {
        self.collection.name == "_superusers"
    }
}

/// Extract the token from the Authorization header. PocketBase accepts both a
/// raw token and the `Bearer <token>` form (case-insensitive prefix).
pub fn token_from_headers(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?.trim();
    if value.is_empty() {
        return None;
    }
    let bearer = value
        .get(..7)
        .map(|p| p.eq_ignore_ascii_case("Bearer "))
        .unwrap_or(false);
    if value.len() > 7 && bearer {
        value.get(7..).map(ToString::to_string)
    } else {
        Some(value.to_string())
    }
}

pub fn sign_claims(key: &str, claims: &Claims) -> Result<String, jsonwebtoken::errors::Error> {
    let header = Header::new(Algorithm::HS256);
    let encoding_key = EncodingKey::from_secret(key.as_bytes())?;
    encode(&header, claims, &encoding_key)
}

pub fn verify_claims(key: &str, token: &str) -> Result<Claims, jsonwebtoken::errors::Error> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.leeway = 0;
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.validate_aud = false;
    let decoding_key = DecodingKey::from_secret(key.as_bytes())?;
    let data = decode::<Claims>(token, &decoding_key, &validation)?;
    Ok(data.claims)
}

pub fn new_claims(record: &Record, refreshable: bool, duration_secs: i64) -> Claims {
    Claims {
        exp: Utc::now().timestamp() + duration_secs,
        id: record.id.clone(),
        collection_id: record.collection.id.clone(),
        typ: "auth".into(),
        refreshable,
    }
}

fn signing_key(record: &Record) -> String {
    format!(
        "{}{}",
        record.get_str("tokenKey"),
        record.collection.auth_token_secret()
    )
}

pub fn create_auth_token(record: &Record) -> Result<String, ()> {
    let key = signing_key(record);
    if key.is_empty() {
        return Err(());
    }
    let claims = new_claims(record, true, record.collection.auth_token_duration());
    sign_claims(&key, &claims).map_err(|_| ())
}

pub fn create_static_token(record: &Record, duration_secs: i64) -> Result<String, ()> {
    let key = signing_key(record);
    if key.is_empty() {
        return Err(());
    }
    let duration = if duration_secs > 0 {
        duration_secs
    } else {
        record.collection.auth_token_duration()
    };
    let claims = new_claims(record, false, duration);
    sign_claims(&key, &claims).map_err(|_| ())
}

pub fn verify_token_for_record(record: &Record, token: &str) -> Result<Claims, ()> {
    let key = signing_key(record);
    if key.is_empty() {
        return Err(());
    }
    let claims = verify_claims(&key, token).map_err(|_| ())?;
    if claims.id != record.id
        || claims.collection_id != record.collection.id
        || claims.typ != "auth"
    {
        return Err(());
    }
    Ok(claims)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordActionClaims {
    pub exp: i64,
    pub id: String,
    #[serde(rename = "collectionId")]
    pub collection_id: String,
    #[serde(rename = "type")]
    pub typ: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, rename = "newEmail", skip_serializing_if = "Option::is_none")]
    pub new_email: Option<String>,
}

fn action_option_key(kind: &str) -> Option<&'static str> {
    match kind {
        "auth" => Some("authToken"),
        "passwordReset" => Some("passwordResetToken"),
        "verification" => Some("verificationToken"),
        "emailChange" => Some("emailChangeToken"),
        "file" => Some("fileToken"),
        _ => None,
    }
}

fn action_fallback_duration(kind: &str) -> i64 {
    match kind {
        "auth" => 432000,
        "passwordReset" | "emailChange" => 1800,
        "verification" => 86400,
        "file" => 180,
        _ => 0,
    }
}

pub fn create_action_token(
    record: &Record,
    kind: &str,
    email: Option<&str>,
    new_email: Option<&str>,
) -> Result<String, ()> {
    let option_key = action_option_key(kind).ok_or(())?;
    let secret = record.collection.token_secret(option_key);
    let key = format!("{}{}", record.get_str("tokenKey"), secret);
    if key.is_empty() {
        return Err(());
    }
    let duration = if kind == "auth" {
        record.collection.auth_token_duration()
    } else {
        record
            .collection
            .token_duration(option_key, action_fallback_duration(kind))
    };
    let claims = RecordActionClaims {
        exp: Utc::now().timestamp() + duration,
        id: record.id.clone(),
        collection_id: record.collection.id.clone(),
        typ: kind.to_string(),
        email: email.map(ToString::to_string),
        new_email: new_email.map(ToString::to_string),
    };
    let header = Header::new(Algorithm::HS256);
    let encoding_key = EncodingKey::from_secret(key.as_bytes()).map_err(|_| ())?;
    encode(&header, &claims, &encoding_key).map_err(|_| ())
}

/// Verify a signed record action token (password reset, verification, email
/// change, etc.) and return the associated record and claims.
pub async fn verify_action_token(
    pool: &SqlitePool,
    state: &AppState,
    token: &str,
    expected_types: &[&str],
) -> Result<(Record, RecordActionClaims), String> {
    if token.is_empty() {
        return Err("missing token".into());
    }
    let raw: Value = jsonwebtoken::dangerous::insecure_decode_claims(token)
        .map_err(|e| format!("invalid token: {e}"))?;
    let id = raw.get("id").and_then(Value::as_str).unwrap_or("");
    let collection_id = raw
        .get("collectionId")
        .and_then(Value::as_str)
        .unwrap_or("");
    let kind = raw.get("type").and_then(Value::as_str).unwrap_or("");
    if id.is_empty() || collection_id.is_empty() || kind.is_empty() {
        return Err("missing or invalid token claims".into());
    }
    if !expected_types.is_empty() && !expected_types.contains(&kind) {
        return Err(format!("invalid token type {kind}"));
    }
    let option_key = action_option_key(kind).ok_or_else(|| "unknown token type".to_string())?;
    let collection = state
        .find_collection_by_id(collection_id)
        .or_else(|| state.find_collection(collection_id))
        .ok_or_else(|| "missing token collection".to_string())?;
    if !collection.is_auth() {
        return Err("the token is not associated to an auth collection record".into());
    }
    let record = load_record_by_id(pool, &collection, id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "missing token record".to_string())?;
    let secret = record.collection.token_secret(option_key);
    let key = format!("{}{}", record.get_str("tokenKey"), secret);
    if key.is_empty() {
        return Err("missing signing key".into());
    }
    let mut validation = Validation::new(Algorithm::HS256);
    validation.leeway = 0;
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.validate_aud = false;
    let decoding_key = DecodingKey::from_secret(key.as_bytes()).map_err(|e| e.to_string())?;
    let data = decode::<RecordActionClaims>(token, &decoding_key, &validation)
        .map_err(|e| e.to_string())?;
    let claims = data.claims;
    if claims.id != record.id || claims.collection_id != record.collection.id || claims.typ != kind
    {
        return Err("token claims mismatch".into());
    }
    Ok((record, claims))
}

/// Load the auth context for a request. Returns `Ok(None)` when no
/// Authorization header was supplied and `Err` for an invalid/expired token.
pub async fn authenticate(
    pool: &SqlitePool,
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<AuthUser>, ApiError> {
    let Some(token) = token_from_headers(headers) else {
        return Ok(None);
    };
    match authenticate_token(pool, state, &token).await {
        Ok(user) => Ok(Some(user)),
        Err(_) => Err(ApiError::new(401, "", serde_json::json!({}))),
    }
}

async fn authenticate_token(
    pool: &SqlitePool,
    state: &AppState,
    token: &str,
) -> Result<AuthUser, ()> {
    let raw: Value = jsonwebtoken::dangerous::insecure_decode_claims(token).map_err(|_| ())?;
    let id = raw.get("id").and_then(Value::as_str).unwrap_or("");
    let collection_id = raw
        .get("collectionId")
        .and_then(Value::as_str)
        .unwrap_or("");
    let typ = raw.get("type").and_then(Value::as_str).unwrap_or("");
    if id.is_empty() || collection_id.is_empty() || typ.is_empty() || typ != "auth" {
        return Err(());
    }
    let collection = state
        .find_collection_by_id(collection_id)
        .or_else(|| state.find_collection(collection_id))
        .ok_or(())?;
    if !collection.is_auth() {
        return Err(());
    }
    let record = load_record_by_id(pool, &collection, id)
        .await
        .map_err(|_| ())?
        .ok_or(())?;
    let _claims = verify_token_for_record(&record, token)?;
    Ok(AuthUser { collection, record })
}

pub fn require_auth(auth: &Option<AuthUser>) -> Result<&AuthUser, ApiError> {
    auth.as_ref().ok_or_else(ApiError::unauthorized)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(exp_offset: i64) -> Claims {
        Claims {
            exp: Utc::now().timestamp() + exp_offset,
            id: "user1".into(),
            collection_id: "_pb_users_auth_".into(),
            typ: "auth".into(),
            refreshable: true,
        }
    }

    #[test]
    fn jwt_roundtrip_and_leeway_zero() {
        let token = sign_claims("secret-key", &claims(60)).unwrap();
        let decoded = verify_claims("secret-key", &token).unwrap();
        assert_eq!(decoded.id, "user1");
        assert!(decoded.refreshable);
        // Wrong secret is rejected.
        assert!(verify_claims("other-key", &token).is_err());
        // Expired by one second is rejected with leeway 0.
        let expired = sign_claims("secret-key", &claims(-1)).unwrap();
        assert!(verify_claims("secret-key", &expired).is_err());
    }
}
