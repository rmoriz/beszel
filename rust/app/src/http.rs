use axum::{
    body::Body,
    http::{HeaderValue, Response, StatusCode, header},
};
use serde_json::{Map, Value, json};

/// PocketBase's `router.ApiError`: `{data, message, status}`.
#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
    pub data: Value,
}

/// Port of `inflector.Sentenize`: trim, uppercase first char, ensure trailing
/// punctuation.
pub fn sentenize(input: &str) -> String {
    let s = input.trim();
    if s.is_empty() {
        return String::new();
    }
    let mut chars = s.chars();
    let first = chars.next().unwrap();
    let mut out = first.to_uppercase().collect::<String>();
    out.push_str(chars.as_str());
    if !out.ends_with('.') && !out.ends_with('?') && !out.ends_with('!') {
        out.push('.');
    }
    out
}

impl ApiError {
    pub fn new(status: u16, message: &str, data: Value) -> Self {
        let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let raw = if message.trim().is_empty() {
            status.canonical_reason().unwrap_or("Something went wrong")
        } else {
            message
        };
        Self {
            status,
            message: sentenize(raw),
            data,
        }
    }

    pub fn not_found() -> Self {
        Self::new(404, "The requested resource wasn't found.", json!({}))
    }

    pub fn not_found_message(message: &str) -> Self {
        Self::new(404, message, json!({}))
    }

    pub fn bad_request(message: &str) -> Self {
        Self::new(400, message, json!({}))
    }

    pub fn bad_request_bare() -> Self {
        Self::new(
            400,
            "Something went wrong while processing your request.",
            json!({}),
        )
    }

    pub fn forbidden(message: &str) -> Self {
        Self::new(403, message, json!({}))
    }

    pub fn forbidden_default() -> Self {
        Self::new(
            403,
            "The authorized record is not allowed to perform this action.",
            json!({}),
        )
    }

    pub fn unauthorized() -> Self {
        Self::new(
            401,
            "The request requires valid record authorization token.",
            json!({}),
        )
    }

    pub fn only_superuser() -> Self {
        Self::new(403, "Only superusers can perform this action.", json!({}))
    }

    pub fn internal(message: &str) -> Self {
        Self::new(
            500,
            if message.is_empty() {
                "Something went wrong while processing your request."
            } else {
                message
            },
            json!({}),
        )
    }

    pub fn with_validation(message: &str, data: Value) -> Self {
        Self::new(400, message, data)
    }

    pub fn into_response(self) -> Response<Body> {
        let body = json!({
            "data": self.data,
            "message": self.message,
            "status": self.status.as_u16(),
        });
        let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
        let mut resp = Response::new(Body::from(bytes));
        *resp.status_mut() = self.status;
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        resp
    }
}

pub fn json_response(status: u16, value: &Value) -> Response<Body> {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"null".to_vec());
    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

pub fn json_ok(value: Value) -> Response<Body> {
    json_response(200, &value)
}

pub fn empty_response(status: u16) -> Response<Body> {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    resp
}

pub fn raw_response(status: u16, content_type: Option<&str>, body: Vec<u8>) -> Response<Body> {
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    if let Some(ct) = content_type
        && let Ok(v) = HeaderValue::from_str(ct)
    {
        resp.headers_mut().insert(header::CONTENT_TYPE, v);
    }
    resp
}

/// Build the `data` object for a PocketBase validation error map.
pub fn validation_data(fields: &[(String, String, String)]) -> Value {
    let mut data = Map::new();
    for (field, code, message) in fields {
        let msg = sentenize(message);
        let mut entry = Map::new();
        entry.insert("code".into(), Value::String(code.clone()));
        entry.insert("message".into(), Value::String(msg));
        if code == "validation_invalid_value"
            && let Some(value) = message.strip_prefix("Invalid value ")
        {
            let mut params = Map::new();
            params.insert("value".into(), Value::String(value.to_string()));
            entry.insert("params".into(), Value::Object(params));
        }
        data.insert(field.clone(), Value::Object(entry));
    }
    Value::Object(data)
}

/// Minimal percent-decoding for query strings (`+` -> space, `%XX` -> byte).
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(hi), Some(lo)) = (hi, lo) {
                    out.push(((hi << 4) | lo) as u8);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse a URL query string into a map (last value wins, like Go's Query().Get).
pub fn parse_query(query: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

/// Parse a `sort` query expression into (field, descending) terms.
pub fn parse_sort(sort: &str) -> Option<Vec<(String, bool)>> {
    let mut terms = Vec::new();
    for raw in sort.split(',') {
        let tok = raw.trim();
        if tok.is_empty() {
            return None;
        }
        let (desc, field) = if let Some(rest) = tok.strip_prefix('-') {
            (true, rest)
        } else if let Some(rest) = tok.strip_prefix('+') {
            (false, rest)
        } else {
            (false, tok)
        };
        if field.is_empty() || !field.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return None;
        }
        terms.push((field.to_string(), desc));
    }
    if terms.is_empty() { None } else { Some(terms) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentenize_matches_pb() {
        assert_eq!(
            sentenize("api keys can't be used"),
            "Api keys can't be used."
        );
        assert_eq!(sentenize("Value must be unique."), "Value must be unique.");
        assert_eq!(sentenize("URL is required"), "URL is required.");
    }

    #[test]
    fn query_decoding() {
        let q = parse_query("filter=%28name%3D%27Test%20Server%27%29&page=1");
        assert_eq!(q.get("filter").unwrap(), "(name='Test Server')");
        assert_eq!(q.get("page").unwrap(), "1");
    }

    #[test]
    fn sort_parsing() {
        assert_eq!(parse_sort("name"), Some(vec![("name".to_string(), false)]));
        assert_eq!(
            parse_sort("-created,+name"),
            Some(vec![
                ("created".to_string(), true),
                ("name".to_string(), false)
            ])
        );
        assert_eq!(parse_sort(""), None);
    }
}
