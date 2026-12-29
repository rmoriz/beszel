//! OIDC `id_token` signature verification against a provider's `extra.jwksURL`
//! with an in-memory JWKS cache (refresh on expiry or unknown key id).

use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, KeyAlgorithm};
use jsonwebtoken::{Algorithm, AlgorithmFamily, DecodingKey, Validation, decode, decode_header};
use serde_json::Value;

const JWKS_CACHE_TTL: Duration = Duration::from_secs(3600);
const JWKS_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const JWKS_MAX_BYTES: usize = 1024 * 1024;

#[derive(Clone)]
struct CachedKey {
    kid: Option<String>,
    alg: Option<Algorithm>,
    key: DecodingKey,
}

#[derive(Clone)]
struct CachedJwks {
    fetched_at: Instant,
    keys: Vec<CachedKey>,
}

static JWKS_CACHE: LazyLock<Mutex<HashMap<String, CachedJwks>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn key_algorithm_from_jwk(jwk: &Jwk) -> Option<Algorithm> {
    match jwk.common.key_algorithm? {
        KeyAlgorithm::HS256 => Some(Algorithm::HS256),
        KeyAlgorithm::HS384 => Some(Algorithm::HS384),
        KeyAlgorithm::HS512 => Some(Algorithm::HS512),
        KeyAlgorithm::ES256 => Some(Algorithm::ES256),
        KeyAlgorithm::ES384 => Some(Algorithm::ES384),
        KeyAlgorithm::RS256 => Some(Algorithm::RS256),
        KeyAlgorithm::RS384 => Some(Algorithm::RS384),
        KeyAlgorithm::RS512 => Some(Algorithm::RS512),
        KeyAlgorithm::PS256 => Some(Algorithm::PS256),
        KeyAlgorithm::PS384 => Some(Algorithm::PS384),
        KeyAlgorithm::PS512 => Some(Algorithm::PS512),
        KeyAlgorithm::EdDSA => Some(Algorithm::EdDSA),
        _ => None,
    }
}

fn parse_jwks_value(value: &Value) -> Result<Vec<CachedKey>, String> {
    let keys = value
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| "JWKS response is missing keys".to_string())?;
    let mut out = Vec::new();
    for raw in keys {
        let Ok(jwk) = serde_json::from_value::<Jwk>(raw.clone()) else {
            continue;
        };
        if matches!(jwk.algorithm, AlgorithmParameters::OctetKey(_)) {
            // Symmetric JWK keys are never valid for OIDC id_token signatures.
            continue;
        }
        let alg = key_algorithm_from_jwk(&jwk);
        if let Some(alg) = alg
            && matches!(alg, Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512)
        {
            continue;
        }
        let Ok(key) = DecodingKey::from_jwk(&jwk) else {
            continue;
        };
        let kid = jwk.common.key_id.clone();
        out.push(CachedKey { kid, alg, key });
    }
    if out.is_empty() {
        return Err("JWKS response contains no usable keys".into());
    }
    Ok(out)
}

async fn fetch_jwks(url: &str) -> Result<Vec<CachedKey>, String> {
    let client = reqwest::Client::builder()
        .timeout(JWKS_HTTP_TIMEOUT)
        .build()
        .map_err(|err| format!("JWKS client error: {err}"))?;
    let response = client
        .get(url)
        .header("Accept", "application/json")
        .header("User-Agent", "Beszel")
        .send()
        .await
        .map_err(|err| format!("failed to fetch JWKS: {}", err.without_url()))?;
    if !response.status().is_success() {
        return Err(format!(
            "failed to fetch JWKS: status {}",
            response.status().as_u16()
        ));
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|err| format!("failed to read JWKS: {err}"))?;
    if bytes.len() > JWKS_MAX_BYTES {
        return Err("JWKS response is too large".into());
    }
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|err| format!("invalid JWKS JSON: {err}"))?;
    parse_jwks_value(&value)
}

async fn get_keys(url: &str, force_refresh: bool) -> Result<Vec<CachedKey>, String> {
    if !force_refresh {
        let cached = JWKS_CACHE
            .lock()
            .ok()
            .and_then(|cache| cache.get(url).cloned());
        if let Some(cached) = cached
            && cached.fetched_at.elapsed() < JWKS_CACHE_TTL
        {
            return Ok(cached.keys);
        }
    }
    let keys = fetch_jwks(url).await?;
    if let Ok(mut cache) = JWKS_CACHE.lock() {
        cache.insert(
            url.to_string(),
            CachedJwks {
                fetched_at: Instant::now(),
                keys: keys.clone(),
            },
        );
    }
    Ok(keys)
}

fn key_candidates(keys: &[CachedKey], kid: Option<&str>, alg: Algorithm) -> Vec<CachedKey> {
    keys.iter()
        .filter(|key| match kid {
            Some(kid) => key.kid.as_deref() == Some(kid),
            None => true,
        })
        .filter(|key| key.alg.is_none_or(|key_alg| key_alg == alg))
        .cloned()
        .collect()
}

/// Verify an OIDC `id_token` signature against the provider's JWKS endpoint and
/// return its claims. The JWKS is cached per URL and refreshed when expired or
/// when the token references an unknown `kid`.
pub async fn verify_id_token(
    jwks_url: &str,
    client_id: &str,
    id_token: &str,
) -> Result<Value, String> {
    let jwks_url = jwks_url.trim();
    if jwks_url.is_empty() {
        return Err("missing JWKS URL".into());
    }
    let header =
        decode_header(id_token).map_err(|err| format!("invalid id_token header: {err}"))?;
    if matches!(
        header.alg,
        Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512
    ) || AlgorithmFamily::Hmac.algorithms().contains(&header.alg)
    {
        return Err("id_token algorithm is not asymmetric".into());
    }
    let kid = header.kid.as_deref();
    let mut keys = get_keys(jwks_url, false).await?;
    let mut candidates = key_candidates(&keys, kid, header.alg);
    if candidates.is_empty() {
        // Key rotation: refresh the JWKS once for an unknown key id.
        keys = get_keys(jwks_url, true).await?;
        candidates = key_candidates(&keys, kid, header.alg);
    }
    if candidates.is_empty() {
        return Err("no matching JWK found for id_token".into());
    }
    let mut validation = Validation::new(header.alg);
    validation.algorithms = vec![header.alg];
    validation.required_spec_claims = HashSet::new();
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.validate_aud = false;
    validation.leeway = 60;
    let mut last_error = String::new();
    for candidate in candidates {
        match decode::<Value>(id_token, &candidate.key, &validation) {
            Ok(data) => {
                if !client_id.is_empty()
                    && let Some(aud) = data.claims.get("aud")
                {
                    let accepted = match aud {
                        Value::String(value) => value == client_id,
                        Value::Array(items) => {
                            items.iter().any(|item| item.as_str() == Some(client_id))
                        }
                        _ => false,
                    };
                    if !accepted {
                        return Err("invalid id_token audience".into());
                    }
                }
                return Ok(data.claims);
            }
            Err(err) => {
                last_error = format!("invalid id_token signature: {err}");
            }
        }
    }
    Err(last_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, routing::get};
    use ed25519_dalek::SigningKey;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn b64url(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    fn encoding_key(seed: [u8; 32]) -> EncodingKey {
        let mut der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend_from_slice(&seed);
        EncodingKey::from_ed_der(&der)
    }

    fn jwk_json(kid: &str, x: &str) -> Value {
        serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": kid,
            "alg": "EdDSA",
            "use": "sig",
            "x": x,
        })
    }

    fn sign_token(seed: [u8; 32], kid: &str, claims: &Value) -> String {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(kid.to_string());
        encode(&header, claims, &encoding_key(seed)).unwrap()
    }

    async fn spawn_jwks_server(keys: Arc<Mutex<Vec<Value>>>, hits: Arc<AtomicUsize>) -> String {
        let app = Router::new().route(
            "/jwks",
            get(move || {
                let keys = keys.clone();
                let hits = hits.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let keys = keys.lock().unwrap().clone();
                    Json(serde_json::json!({ "keys": keys }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}/jwks")
    }

    #[tokio::test]
    async fn verifies_eddsa_id_token_and_caches_jwks() {
        let seed = [7u8; 32];
        let signing = SigningKey::from_bytes(&seed);
        let x = b64url(&signing.verifying_key().to_bytes());
        let keys = Arc::new(Mutex::new(vec![jwk_json("k1", &x)]));
        let hits = Arc::new(AtomicUsize::new(0));
        let url = spawn_jwks_server(keys, hits.clone()).await;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let claims = serde_json::json!({
            "sub": "user-1",
            "email": "oidc@example.com",
            "email_verified": true,
            "aud": "cid",
            "exp": now + 3600,
        });
        let token = sign_token(seed, "k1", &claims);
        let verified = verify_id_token(&url, "cid", &token).await.unwrap();
        assert_eq!(verified["sub"], "user-1");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        // Second call uses the cached JWKS (no additional request).
        verify_id_token(&url, "cid", &token).await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Tampered signature and wrong audience are rejected.
        let mut tampered = token.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(verify_id_token(&url, "cid", &tampered).await.is_err());
        assert!(verify_id_token(&url, "other-client", &token).await.is_err());

        // Token signed by another key with the same kid is rejected.
        let forged = sign_token([8u8; 32], "k1", &claims);
        assert!(verify_id_token(&url, "cid", &forged).await.is_err());
    }

    #[tokio::test]
    async fn refreshes_jwks_for_unknown_kid() {
        let seed1 = [11u8; 32];
        let seed2 = [12u8; 32];
        let x1 = b64url(&SigningKey::from_bytes(&seed1).verifying_key().to_bytes());
        let x2 = b64url(&SigningKey::from_bytes(&seed2).verifying_key().to_bytes());
        let keys = Arc::new(Mutex::new(vec![jwk_json("k1", &x1)]));
        let hits = Arc::new(AtomicUsize::new(0));
        let url = spawn_jwks_server(keys.clone(), hits.clone()).await;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let claims = serde_json::json!({ "sub": "u", "exp": now + 3600, "aud": "cid" });
        let token1 = sign_token(seed1, "k1", &claims);
        verify_id_token(&url, "cid", &token1).await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        // Rotate the key on the JWKS endpoint.
        *keys.lock().unwrap() = vec![jwk_json("k2", &x2)];
        let token2 = sign_token(seed2, "k2", &claims);
        verify_id_token(&url, "cid", &token2).await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }
}
