use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::{Row, SqlitePool};

use crate::util::{normalize_pb_date, normalize_tags, now_pb_date, random_id};

#[derive(Debug, Clone, Default, Deserialize)]
pub struct FieldDef {
    pub name: String,
    #[serde(rename = "type", default)]
    pub ty: String,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub required: bool,
    #[serde(rename = "primaryKey", default)]
    pub primary_key: bool,
    #[serde(rename = "autogeneratePattern", default)]
    pub autogenerate_pattern: String,
    #[serde(default)]
    pub pattern: String,
    #[serde(default)]
    pub min: Value,
    #[serde(default)]
    pub max: Value,
    #[serde(rename = "onlyInt", default)]
    pub only_int: bool,
    #[serde(default)]
    pub values: Option<Vec<String>>,
    #[serde(rename = "maxSelect", default)]
    pub max_select: Option<i64>,
    #[serde(rename = "minSelect", default)]
    pub min_select: Option<i64>,
    #[serde(rename = "onCreate", default)]
    pub on_create: bool,
    #[serde(rename = "onUpdate", default)]
    pub on_update: bool,
    #[serde(default)]
    pub cost: Option<u32>,
    #[serde(rename = "collectionId", default)]
    pub collection_id: Option<String>,
    #[serde(default)]
    pub protected: bool,
    #[serde(rename = "maxSize", default)]
    pub max_size: Option<i64>,
    #[serde(rename = "mimeTypes", default)]
    pub mime_types: Vec<String>,
    #[allow(dead_code)]
    #[serde(default)]
    pub thumbs: Vec<String>,
}

impl FieldDef {
    pub fn is_multiple(&self) -> bool {
        matches!(self.ty.as_str(), "relation" | "select" | "file")
            && self.max_select.unwrap_or(0) > 1
    }
}

#[derive(Debug, Clone)]
pub struct Collection {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub fields: Vec<FieldDef>,
    pub list_rule: Option<String>,
    pub view_rule: Option<String>,
    pub create_rule: Option<String>,
    pub update_rule: Option<String>,
    pub delete_rule: Option<String>,
    pub auth_rule: Option<String>,
    pub options: Value,
}

impl Collection {
    pub fn is_auth(&self) -> bool {
        self.kind == "auth"
    }

    pub fn field(&self, name: &str) -> Option<&FieldDef> {
        self.fields.iter().find(|f| f.name == name)
    }

    pub fn id_field(&self) -> Option<&FieldDef> {
        self.fields.iter().find(|f| f.primary_key)
    }

    pub fn auth_token_secret(&self) -> String {
        self.options
            .get("authToken")
            .and_then(|v| v.get("secret"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    }

    pub fn auth_token_duration(&self) -> i64 {
        self.options
            .get("authToken")
            .and_then(|v| v.get("duration"))
            .and_then(Value::as_i64)
            .unwrap_or(432000)
    }

    pub fn password_auth_enabled(&self) -> bool {
        self.options
            .get("passwordAuth")
            .and_then(|v| v.get("enabled"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    pub fn password_identity_fields(&self) -> Vec<String> {
        self.options
            .get("passwordAuth")
            .and_then(|v| v.get("identityFields"))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn otp_enabled(&self) -> bool {
        self.options
            .get("otp")
            .and_then(|v| v.get("enabled"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    pub fn otp_duration(&self) -> i64 {
        self.options
            .get("otp")
            .and_then(|v| v.get("duration"))
            .and_then(Value::as_i64)
            .unwrap_or(0)
    }

    pub fn mfa_enabled(&self) -> bool {
        self.options
            .get("mfa")
            .and_then(|v| v.get("enabled"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    pub fn mfa_duration(&self) -> i64 {
        self.options
            .get("mfa")
            .and_then(|v| v.get("duration"))
            .and_then(Value::as_i64)
            .unwrap_or(0)
    }

    pub fn oauth2_enabled(&self) -> bool {
        self.options
            .get("oauth2")
            .and_then(|v| v.get("enabled"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    pub fn token_secret(&self, option_key: &str) -> String {
        self.options
            .get(option_key)
            .and_then(|v| v.get("secret"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    }

    pub fn token_duration(&self, option_key: &str, fallback: i64) -> i64 {
        let value = self
            .options
            .get(option_key)
            .and_then(|v| v.get("duration"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        if value > 0 { value } else { fallback }
    }

    pub fn otp_length(&self) -> usize {
        self.options
            .get("otp")
            .and_then(|v| v.get("length"))
            .and_then(Value::as_u64)
            .map(|v| v.clamp(1, 32) as usize)
            .unwrap_or(8)
    }

    pub fn mfa_rule(&self) -> String {
        self.options
            .get("mfa")
            .and_then(|v| v.get("rule"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    }

    pub fn template(&self, option_key: &str) -> (String, String) {
        let value = self.options.get(option_key).cloned().unwrap_or(Value::Null);
        let subject = value
            .get("subject")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let body = value
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        (subject, body)
    }

    pub fn otp_template(&self) -> (String, String) {
        let value = self
            .options
            .get("otp")
            .and_then(|v| v.get("emailTemplate"))
            .cloned()
            .unwrap_or(Value::Null);
        let subject = value
            .get("subject")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let body = value
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        (subject, body)
    }

    pub fn generate_id(&self) -> String {
        if let Some(f) = self.id_field() {
            let pat = &f.autogenerate_pattern;
            if let Some(open) = pat.find('{')
                && let Some(close) = pat[open + 1..].find('}')
            {
                let len: usize = pat[open + 1..open + 1 + close].parse().unwrap_or(15);
                // All Beszel collection IDs use the [a-z0-9] alphabet.
                if len > 0 && len <= 64 {
                    return random_id(len);
                }
            }
            let min_len = value_as_i64(&f.min).unwrap_or(0);
            if min_len > 0 {
                let len = min_len as usize;
                if len <= 64 {
                    return random_id(len);
                }
            }
        }
        random_id(15)
    }
}

#[derive(Debug, Clone)]
pub struct Record {
    pub collection: Arc<Collection>,
    pub id: String,
    pub fields: Map<String, Value>,
}

impl Record {
    pub fn get_str(&self, key: &str) -> String {
        match self.fields.get(key) {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::Bool(b)) => b.to_string(),
            Some(Value::Null) | None => String::new(),
            Some(other) => other.to_string(),
        }
    }

    pub fn get_f64(&self, key: &str) -> f64 {
        value_f64(self.fields.get(key).unwrap_or(&Value::Null))
    }

    pub fn get_i64(&self, key: &str) -> i64 {
        self.get_f64(key).round() as i64
    }

    pub fn get_bool(&self, key: &str) -> bool {
        value_bool(self.fields.get(key).unwrap_or(&Value::Null))
    }

    pub fn get_string_slice(&self, key: &str) -> Vec<String> {
        match self.fields.get(key) {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(|v| match v {
                    Value::String(s) if !s.is_empty() => Some(s.clone()),
                    _ => None,
                })
                .collect(),
            Some(Value::String(s)) if !s.is_empty() => vec![s.clone()],
            _ => Vec::new(),
        }
    }

    pub fn get_json(&self, key: &str) -> Value {
        self.fields.get(key).cloned().unwrap_or(Value::Null)
    }
}

pub fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Match Go encoding/json's formatting of float64 values in JSON fields:
/// integral values serialize without a trailing `.0`.
pub fn normalize_json_numbers(value: Value) -> Value {
    match value {
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                Value::Number(n)
            } else if let Some(f) = n.as_f64() {
                json_num(f)
            } else {
                Value::Number(n)
            }
        }
        Value::Array(items) => {
            Value::Array(items.into_iter().map(normalize_json_numbers).collect())
        }
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, normalize_json_numbers(v)))
                .collect(),
        ),
        other => other,
    }
}

pub fn json_num(n: f64) -> Value {
    if !n.is_finite() {
        return Value::Null;
    }
    if n.fract() == 0.0 && n >= (i64::MIN as f64) && n <= (i64::MAX as f64) {
        Value::Number(serde_json::Number::from(n as i64))
    } else {
        serde_json::Number::from_f64(n)
            .map(Value::Number)
            .unwrap_or(Value::Null)
    }
}

pub fn value_f64(v: &Value) -> f64 {
    match v {
        Value::Number(n) => n.as_f64().unwrap_or(0.0),
        Value::String(s) => s.trim().parse::<f64>().unwrap_or(0.0),
        Value::Bool(b) if *b => 1.0,
        _ => 0.0,
    }
}

pub fn value_bool(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().unwrap_or(0.0) != 0.0,
        Value::String(s) => matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "1" | "t" | "true" | "yes" | "y" | "on"
        ),
        _ => false,
    }
}

pub fn cast_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => {
            if *b {
                "true".into()
            } else {
                "false".into()
            }
        }
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

pub fn value_as_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s.parse::<i64>().ok(),
        _ => None,
    }
}

pub fn value_as_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.parse::<f64>().ok(),
        _ => None,
    }
}

pub fn default_for_field(field: &FieldDef) -> Value {
    match field.ty.as_str() {
        "bool" => json!(false),
        "number" => json!(0),
        "json" => Value::Null,
        "relation" | "select" | "file" if field.is_multiple() => json!([]),
        _ => json!(""),
    }
}

pub fn new_record(collection: Arc<Collection>) -> Record {
    let mut fields = Map::new();
    for f in &collection.fields {
        fields.insert(f.name.clone(), default_for_field(f));
    }
    Record {
        collection,
        id: String::new(),
        fields,
    }
}

/// Read a record's columns from a SQLite row using the collection schema.
fn record_from_row(collection: &Arc<Collection>, row: &sqlx::sqlite::SqliteRow) -> Record {
    let mut fields = Map::new();
    let mut id = String::new();
    for (idx, field) in collection.fields.iter().enumerate() {
        let val = match field.ty.as_str() {
            "bool" => {
                let b = row
                    .try_get::<Option<bool>, _>(idx)
                    .ok()
                    .flatten()
                    .or_else(|| {
                        row.try_get::<Option<i64>, _>(idx)
                            .ok()
                            .flatten()
                            .map(|i| i != 0)
                    })
                    .unwrap_or(false);
                Value::Bool(b)
            }
            "number" => {
                let n = row
                    .try_get::<Option<f64>, _>(idx)
                    .ok()
                    .flatten()
                    .or_else(|| {
                        row.try_get::<Option<i64>, _>(idx)
                            .ok()
                            .flatten()
                            .map(|i| i as f64)
                    })
                    .or_else(|| {
                        row.try_get::<Option<String>, _>(idx)
                            .ok()
                            .flatten()
                            .and_then(|s| s.parse::<f64>().ok())
                    })
                    .unwrap_or(0.0);
                json_num(n)
            }
            "json" => {
                let raw = row_opt_string(row, idx);
                match raw {
                    Some(s) if !s.trim().is_empty() => {
                        serde_json::from_str(&s).unwrap_or(Value::Null)
                    }
                    _ => Value::Null,
                }
            }
            "relation" | "select" | "file" if field.is_multiple() => {
                let raw = row_opt_string(row, idx);
                match raw {
                    Some(s) if !s.trim().is_empty() => match serde_json::from_str(&s) {
                        Ok(Value::Array(items)) => Value::Array(
                            items
                                .into_iter()
                                .filter_map(|v| match v {
                                    Value::String(s) if !s.is_empty() => Some(Value::String(s)),
                                    Value::Number(n) => Some(Value::String(n.to_string())),
                                    _ => None,
                                })
                                .collect(),
                        ),
                        Ok(Value::String(s)) if !s.is_empty() => json!([s]),
                        _ => json!([]),
                    },
                    _ => json!([]),
                }
            }
            _ => Value::String(row_opt_string(row, idx).unwrap_or_default()),
        };
        if field.name == "id"
            && let Value::String(s) = &val
        {
            id = s.clone();
        }
        fields.insert(field.name.clone(), val);
    }
    Record {
        collection: collection.clone(),
        id,
        fields,
    }
}

fn row_opt_string(row: &sqlx::sqlite::SqliteRow, idx: usize) -> Option<String> {
    row.try_get::<Option<String>, _>(idx)
        .ok()
        .flatten()
        .or_else(|| {
            row.try_get::<Option<i64>, _>(idx)
                .ok()
                .flatten()
                .map(|i| i.to_string())
        })
        .or_else(|| {
            row.try_get::<Option<f64>, _>(idx)
                .ok()
                .flatten()
                .map(|f| f.to_string())
        })
}

fn select_columns(collection: &Collection) -> String {
    collection
        .fields
        .iter()
        .map(|f| quote_ident(&f.name))
        .collect::<Vec<_>>()
        .join(", ")
}

pub async fn load_record_by_id(
    pool: &SqlitePool,
    collection: &Arc<Collection>,
    id: &str,
) -> Result<Option<Record>, sqlx::Error> {
    let sql = format!(
        "SELECT {} FROM {} WHERE \"id\" = ? LIMIT 1",
        select_columns(collection),
        quote_ident(&collection.name)
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|r| record_from_row(collection, &r)))
}

pub async fn load_all_records(
    pool: &SqlitePool,
    collection: &Arc<Collection>,
) -> Result<Vec<Record>, sqlx::Error> {
    let sql = format!(
        "SELECT {} FROM {} ORDER BY rowid ASC",
        select_columns(collection),
        quote_ident(&collection.name)
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .fetch_all(pool)
        .await?;
    Ok(rows
        .iter()
        .map(|r| record_from_row(collection, r))
        .collect())
}

enum DbArg {
    Text(String),
    Bool(bool),
    Int(i64),
    Float(f64),
    Null,
}

fn field_db_arg(field: &FieldDef, value: &Value) -> DbArg {
    match field.ty.as_str() {
        "number" => {
            let n = value_f64(value);
            if field.only_int {
                DbArg::Int(n.round() as i64)
            } else if n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 {
                DbArg::Int(n as i64)
            } else {
                DbArg::Float(n)
            }
        }
        "bool" => DbArg::Bool(value_bool(value)),
        "json" => {
            if value.is_null() {
                DbArg::Null
            } else {
                DbArg::Text(value.to_string())
            }
        }
        "relation" | "select" | "file" if field.is_multiple() => {
            let arr = match value {
                Value::Array(_) => value.clone(),
                Value::String(s) if !s.is_empty() => json!([s]),
                _ => json!([]),
            };
            DbArg::Text(arr.to_string())
        }
        _ => DbArg::Text(cast_string(value)),
    }
}

pub async fn insert_record<'e, E>(executor: E, record: &Record) -> Result<(), sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let cols = record
        .collection
        .fields
        .iter()
        .map(|f| quote_ident(&f.name))
        .collect::<Vec<_>>()
        .join(", ");
    let placeholders = vec!["?"; record.collection.fields.len()].join(", ");
    let sql = format!(
        "INSERT INTO {} ({}) VALUES ({})",
        quote_ident(&record.collection.name),
        cols,
        placeholders
    );
    let mut q = sqlx::query(sqlx::AssertSqlSafe(sql));
    for field in &record.collection.fields {
        let value = if field.name == "id" {
            Value::String(record.id.clone())
        } else {
            record
                .fields
                .get(&field.name)
                .cloned()
                .unwrap_or_else(|| default_for_field(field))
        };
        let arg = field_db_arg(field, &value);
        q = match arg {
            DbArg::Text(s) => q.bind(s),
            DbArg::Bool(b) => q.bind(b),
            DbArg::Int(i) => q.bind(i),
            DbArg::Float(f) => q.bind(f),
            DbArg::Null => q.bind(Option::<String>::None),
        };
    }
    q.execute(executor).await?;
    Ok(())
}

pub async fn update_record(pool: &SqlitePool, record: &mut Record) -> Result<(), sqlx::Error> {
    let mut token_key_changed = false;
    let mut password_changed = false;
    if record.collection.is_auth() {
        let sql = format!(
            "SELECT \"password\", \"email\", \"tokenKey\", \"verified\" FROM {} WHERE \"id\" = ? LIMIT 1",
            quote_ident(&record.collection.name)
        );
        if let Some(row) = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(&record.id)
            .fetch_optional(pool)
            .await?
        {
            let old_password: String = row.try_get("password").unwrap_or_default();
            let old_email: String = row.try_get("email").unwrap_or_default();
            let old_token_key: String = row.try_get("tokenKey").unwrap_or_default();
            let old_verified: bool = row.try_get("verified").unwrap_or(false);
            let new_password = record.get_str("password");
            let new_email = record.get_str("email");
            let new_token_key = record.get_str("tokenKey");
            let new_verified = record.get_bool("verified");
            password_changed = old_password != new_password;
            let verified_upgraded = !old_verified && new_verified;
            let mut delete_external_auths = false;
            if verified_upgraded {
                let count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM _externalAuths WHERE collectionRef = ? AND recordRef = ?",
                )
                .bind(&record.collection.id)
                .bind(&record.id)
                .fetch_one(pool)
                .await
                .unwrap_or(0);
                delete_external_auths = count > 0;
            }
            if old_token_key == new_token_key
                && (password_changed || old_email != new_email || delete_external_auths)
            {
                let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_";
                let fresh = crate::util::random_string(50, alphabet);
                set_field(record, "tokenKey", Value::String(fresh.clone()));
                if old_token_key != fresh {
                    token_key_changed = true;
                }
            } else if old_token_key != new_token_key {
                token_key_changed = true;
            }
            if delete_external_auths {
                let _ = sqlx::query(
                    "DELETE FROM _externalAuths WHERE collectionRef = ? AND recordRef = ?",
                )
                .bind(&record.collection.id)
                .bind(&record.id)
                .execute(pool)
                .await;
            }
        }
    }
    let assignments = record
        .collection
        .fields
        .iter()
        .filter(|f| !f.primary_key)
        .map(|f| format!("{} = ?", quote_ident(&f.name)))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "UPDATE {} SET {} WHERE \"id\" = ?",
        quote_ident(&record.collection.name),
        assignments
    );
    let mut q = sqlx::query(sqlx::AssertSqlSafe(sql));
    for field in record.collection.fields.iter().filter(|f| !f.primary_key) {
        let value = record
            .fields
            .get(&field.name)
            .cloned()
            .unwrap_or_else(|| default_for_field(field));
        let arg = field_db_arg(field, &value);
        q = match arg {
            DbArg::Text(s) => q.bind(s),
            DbArg::Bool(b) => q.bind(b),
            DbArg::Int(i) => q.bind(i),
            DbArg::Float(f) => q.bind(f),
            DbArg::Null => q.bind(Option::<String>::None),
        };
    }
    q = q.bind(record.id.clone());
    q.execute(pool).await?;
    if token_key_changed {
        let _ = sqlx::query("DELETE FROM _otps WHERE collectionRef = ? AND recordRef = ?")
            .bind(&record.collection.id)
            .bind(&record.id)
            .execute(pool)
            .await;
    }
    if password_changed {
        let _ = sqlx::query("DELETE FROM _mfas WHERE collectionRef = ? AND recordRef = ?")
            .bind(&record.collection.id)
            .bind(&record.id)
            .execute(pool)
            .await;
    }
    Ok(())
}

pub async fn delete_record(
    pool: &SqlitePool,
    collection: &Collection,
    id: &str,
) -> Result<(), sqlx::Error> {
    let sql = format!(
        "DELETE FROM {} WHERE \"id\" = ?",
        quote_ident(&collection.name)
    );
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Serialize a record through the same visibility rules as PocketBase's
/// `Record.PublicExport()`.
pub fn public_record_value(record: &Record, ignore_email_visibility: bool) -> Value {
    let mut out = Map::new();
    let collection = &record.collection;
    let email_visible = record.get_bool("emailVisibility");
    for field in &collection.fields {
        if field.hidden {
            continue;
        }
        if collection.is_auth()
            && field.name == "email"
            && !ignore_email_visibility
            && !email_visible
        {
            continue;
        }
        let value = if field.name == "id" {
            Value::String(record.id.clone())
        } else {
            record
                .fields
                .get(&field.name)
                .cloned()
                .unwrap_or_else(|| default_for_field(field))
        };
        out.insert(field.name.clone(), normalize_out_value(field, value));
    }
    if collection.is_auth() {
        out.remove("password");
        out.remove("tokenKey");
    }
    out.insert("collectionId".into(), Value::String(collection.id.clone()));
    out.insert(
        "collectionName".into(),
        Value::String(collection.name.clone()),
    );
    Value::Object(out)
}

fn normalize_out_value(field: &FieldDef, value: Value) -> Value {
    match field.ty.as_str() {
        "number" => json_num(value_f64(&value)),
        "bool" => Value::Bool(value_bool(&value)),
        "json" => value,
        "relation" | "select" | "file" if field.is_multiple() => match value {
            Value::Array(_) => value,
            Value::String(s) if !s.is_empty() => json!([s]),
            _ => json!([]),
        },
        "date" | "autodate" => Value::String(cast_string(&value)),
        _ => Value::String(cast_string(&value)),
    }
}

/// Apply raw request JSON data to a record, normalizing by field type.
pub fn apply_input(record: &mut Record, data: &Map<String, Value>) {
    let mut keys: Vec<&String> = data.keys().collect();
    keys.sort_by_key(|k| k.len());
    for key in keys {
        let raw = &data[key];
        if key == "expand" {
            continue;
        }
        if let Some(field) = record.collection.field(key).cloned() {
            apply_field_input(record, &field, raw);
            continue;
        }
        // File field modifiers: "+field" (prepend), "field+" (append), "field-" (subtract).
        if key.len() <= 1 {
            continue;
        }
        let (name, modifier) = if let Some(rest) = key.strip_prefix('+') {
            (rest, 0u8)
        } else if let Some(rest) = key.strip_suffix('+') {
            (rest, 1u8)
        } else if let Some(rest) = key.strip_suffix('-') {
            (rest, 2u8)
        } else {
            continue;
        };
        let Some(field) = record.collection.field(name).cloned() else {
            continue;
        };
        if field.ty != "file" {
            continue;
        }
        if field.hidden && !(record.collection.is_auth() && field.name == "password") {
            continue;
        }
        let existing = record.get_string_slice(&field.name);
        let incoming = crate::files::file_value_names(raw);
        let mut names: Vec<String> = match modifier {
            0 => {
                let mut v = incoming;
                v.extend(existing);
                v
            }
            1 => {
                let mut v = existing;
                v.extend(incoming);
                v
            }
            _ => existing
                .into_iter()
                .filter(|name| !incoming.contains(name))
                .collect(),
        };
        let mut unique: Vec<String> = Vec::new();
        for name in names.drain(..) {
            if !name.is_empty() && !unique.contains(&name) {
                unique.push(name);
            }
        }
        let value = if field.is_multiple() {
            Value::Array(unique.into_iter().map(Value::String).collect())
        } else {
            Value::String(unique.pop().unwrap_or_default())
        };
        record.fields.insert(field.name, value);
    }
}

fn apply_field_input(record: &mut Record, field: &FieldDef, raw: &Value) {
    if field.ty == "autodate" {
        // PB's autodate setter is a no-op.
        return;
    }
    if field.hidden && !(record.collection.is_auth() && field.name == "password") {
        // recordDataFromRequest strips hidden fields for non-superusers.
        return;
    }
    if field.ty == "file" {
        let mut unique: Vec<String> = Vec::new();
        for name in crate::files::file_value_names(raw) {
            if !unique.contains(&name) {
                unique.push(name);
            }
        }
        let value = if field.is_multiple() {
            Value::Array(unique.into_iter().map(Value::String).collect())
        } else {
            Value::String(unique.pop().unwrap_or_default())
        };
        record.fields.insert(field.name.clone(), value);
        return;
    }
    let value = match field.ty.as_str() {
        "text" | "email" | "select" | "file" | "relation" if !field.is_multiple() => {
            let s = cast_string(raw);
            if field.ty == "relation" {
                // relation single normalizes array input to its last id
                if let Value::Array(items) = raw {
                    let last = items.last().map(cast_string).unwrap_or_default();
                    Value::String(last)
                } else {
                    Value::String(s)
                }
            } else if field.ty == "select" {
                if let Value::Array(items) = raw {
                    Value::String(items.last().map(cast_string).unwrap_or_default())
                } else {
                    Value::String(s)
                }
            } else {
                Value::String(s)
            }
        }
        "relation" | "select" => {
            let mut out: Vec<String> = Vec::new();
            let push = |out: &mut Vec<String>, s: String| {
                if !s.is_empty() && !out.contains(&s) {
                    out.push(s);
                }
            };
            match raw {
                Value::Array(items) => {
                    for item in items {
                        push(&mut out, cast_string(item));
                    }
                }
                other => push(&mut out, cast_string(other)),
            }
            Value::Array(out.into_iter().map(Value::String).collect())
        }
        "number" => json_num(value_f64(raw)),
        "bool" => Value::Bool(value_bool(raw)),
        "date" | "autodate" => Value::String(normalize_pb_date(&cast_string(raw))),
        "json" => {
            if let Value::String(s) = raw {
                // PB normalizes stringified JSON values for form compatibility.
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    Value::String(String::new())
                } else if trimmed == "true" || trimmed == "false" || trimmed == "null" {
                    serde_json::from_str(trimmed)
                        .map(normalize_json_numbers)
                        .unwrap_or_else(|_| Value::String(s.clone()))
                } else if trimmed.starts_with('{')
                    || trimmed.starts_with('[')
                    || trimmed.starts_with('"')
                    || trimmed.parse::<f64>().is_ok()
                {
                    serde_json::from_str(trimmed)
                        .map(normalize_json_numbers)
                        .unwrap_or_else(|_| Value::String(s.clone()))
                } else {
                    Value::String(s.clone())
                }
            } else {
                normalize_json_numbers(raw.clone())
            }
        }
        "password" => {
            let plain = cast_string(raw);
            if plain.is_empty() {
                Value::String(String::new())
            } else {
                let cost = field.cost.unwrap_or(10).clamp(4, 31);
                match bcrypt::hash(plain.as_bytes(), cost) {
                    Ok(hash) => Value::String(hash),
                    Err(_) => Value::String(String::new()),
                }
            }
        }
        _ => raw.clone(),
    };
    if field.name == "id"
        && let Value::String(s) = &value
        && !s.is_empty()
    {
        record.id = s.clone();
    }
    record.fields.insert(field.name.clone(), value);
}

pub fn set_field(record: &mut Record, name: &str, value: Value) {
    if name == "id"
        && let Value::String(s) = &value
    {
        record.id = s.clone();
    }
    record.fields.insert(name.to_string(), value);
}

/// Validate schema field values. Returns `(field, code, message)` entries.
pub async fn validate_record_fields(
    pool: &SqlitePool,
    collections: &[Arc<Collection>],
    record: &Record,
) -> Result<Vec<(String, String, String)>, sqlx::Error> {
    let mut errors: Vec<(String, String, String)> = Vec::new();
    let required = |field: &FieldDef, errors: &mut Vec<(String, String, String)>| {
        errors.push((
            field.name.clone(),
            "validation_required".into(),
            "Cannot be blank".into(),
        ));
    };
    for field in &record.collection.fields {
        let value = if field.name == "id" {
            Value::String(record.id.clone())
        } else {
            record
                .fields
                .get(&field.name)
                .cloned()
                .unwrap_or_else(|| default_for_field(field))
        };
        match field.ty.as_str() {
            "text" => {
                let s = cast_string(&value);
                if (field.required || field.primary_key) && s.is_empty() {
                    required(field, &mut errors);
                    continue;
                }
                if !s.is_empty() {
                    let len = s.chars().count() as i64;
                    if let Some(min) = value_as_i64(&field.min)
                        && min > 0
                        && len < min
                    {
                        errors.push((
                            field.name.clone(),
                            "validation_min_text_constraint".into(),
                            format!("Must be at least {min} character(s)"),
                        ));
                    }
                    let max_raw = value_as_i64(&field.max).unwrap_or(0);
                    let max = if max_raw == 0 { 5000 } else { max_raw };
                    if max > 0 && len > max {
                        errors.push((
                            field.name.clone(),
                            "validation_max_text_constraint".into(),
                            format!("Must be no more than {max} character(s)"),
                        ));
                    }
                    if !field.pattern.is_empty()
                        && field.pattern == "^[a-z0-9]+$"
                        && !s
                            .chars()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                    {
                        errors.push((
                            field.name.clone(),
                            "validation_invalid_format".into(),
                            "Invalid value format".into(),
                        ));
                    }
                }
            }
            "email" => {
                let s = cast_string(&value);
                if field.required && s.is_empty() {
                    required(field, &mut errors);
                } else if !s.is_empty() && !looks_like_email(&s) {
                    errors.push((
                        field.name.clone(),
                        "validation_invalid_email".into(),
                        "Invalid email format".into(),
                    ));
                }
            }
            "password" => {
                let s = cast_string(&value);
                if field.required && s.is_empty() {
                    required(field, &mut errors);
                }
            }
            "select" => {
                let vals = if field.is_multiple() {
                    match &value {
                        Value::Array(a) => a.iter().map(cast_string).collect::<Vec<_>>(),
                        other => {
                            let s = cast_string(other);
                            if s.is_empty() { vec![] } else { vec![s] }
                        }
                    }
                } else {
                    let s = cast_string(&value);
                    if s.is_empty() { vec![] } else { vec![s] }
                };
                if field.required && vals.is_empty() {
                    required(field, &mut errors);
                    continue;
                }
                let max_select = field.max_select.unwrap_or(1).max(1) as usize;
                if vals.len() > max_select {
                    errors.push((
                        field.name.clone(),
                        "validation_too_many_values".into(),
                        format!("Select no more than {max_select}"),
                    ));
                }
                if let Some(allowed) = &field.values {
                    for v in &vals {
                        if !allowed.contains(v) {
                            errors.push((
                                field.name.clone(),
                                "validation_invalid_value".into(),
                                format!("Invalid value {v}"),
                            ));
                            break;
                        }
                    }
                }
            }
            "number" => {
                let n = value_f64(&value);
                if field.required && n == 0.0 {
                    required(field, &mut errors);
                    continue;
                }
                if field.only_int && n.fract() != 0.0 {
                    errors.push((
                        field.name.clone(),
                        "validation_only_int_constraint".into(),
                        "Decimal numbers are not allowed".into(),
                    ));
                }
                if let Some(min) = value_as_f64(&field.min)
                    && n < min
                {
                    let m = if min.fract() == 0.0 {
                        format!("{}", min as i64)
                    } else {
                        min.to_string()
                    };
                    errors.push((
                        field.name.clone(),
                        "validation_min_number_constraint".into(),
                        format!("Must be greater or equal than {m}"),
                    ));
                }
                if let Some(max) = value_as_f64(&field.max)
                    && n > max
                {
                    let m = if max.fract() == 0.0 {
                        format!("{}", max as i64)
                    } else {
                        max.to_string()
                    };
                    errors.push((
                        field.name.clone(),
                        "validation_max_number_constraint".into(),
                        format!("Must be less or equal than {m}"),
                    ));
                }
            }
            "bool" => {
                if field.required && !value_bool(&value) {
                    required(field, &mut errors);
                }
            }
            "date" => {
                let s = cast_string(&value);
                if field.required && s.is_empty() {
                    required(field, &mut errors);
                }
            }
            "json" => {
                if field.required {
                    let empty = match &value {
                        Value::Null => true,
                        Value::String(s) => s.is_empty(),
                        Value::Array(a) => a.is_empty(),
                        Value::Object(o) => o.is_empty(),
                        _ => false,
                    };
                    if empty {
                        required(field, &mut errors);
                    }
                }
            }
            "relation" => {
                let ids: Vec<String> = if field.is_multiple() {
                    record.get_string_slice(&field.name)
                } else {
                    let s = cast_string(&value);
                    if s.is_empty() { vec![] } else { vec![s] }
                };
                if field.required && ids.is_empty() {
                    required(field, &mut errors);
                    continue;
                }
                if let Some(min_select) = field.min_select
                    && min_select > 0
                    && (ids.len() as i64) < min_select
                {
                    errors.push((
                        field.name.clone(),
                        "validation_not_enough_values".into(),
                        format!("Select at least {min_select}"),
                    ));
                }
                let max_select = field.max_select.unwrap_or(1).max(1);
                if (ids.len() as i64) > max_select {
                    errors.push((
                        field.name.clone(),
                        "validation_too_many_values".into(),
                        format!("Select no more than {max_select}"),
                    ));
                }
                if !ids.is_empty()
                    && let Some(cid) = &field.collection_id
                    && let Some(rel) = collections
                        .iter()
                        .find(|c| c.id == *cid || c.name.eq_ignore_ascii_case(cid))
                {
                    let placeholders = vec!["?"; ids.len()].join(", ");
                    let sql = format!(
                        "SELECT COUNT(*) FROM {} WHERE \"id\" IN ({})",
                        quote_ident(&rel.name),
                        placeholders
                    );
                    let mut q = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql));
                    for id in &ids {
                        q = q.bind(id.as_str());
                    }
                    let total = q.fetch_one(pool).await.unwrap_or(0) as usize;
                    if total != ids.len() {
                        errors.push((
                            field.name.clone(),
                            "validation_missing_rel_records".into(),
                            "Failed to find all relation records with the provided ids".into(),
                        ));
                    }
                }
            }
            "file" => {
                let files = record.get_string_slice(&field.name);
                if field.required && files.is_empty() {
                    required(field, &mut errors);
                    continue;
                }
                if !files.is_empty() {
                    let max_select = field.max_select.unwrap_or(1).max(1) as usize;
                    if files.len() > max_select {
                        errors.push((
                            field.name.clone(),
                            "validation_too_many_files".into(),
                            format!("The maximum allowed files is {max_select}"),
                        ));
                    }
                }
            }
            "autodate" => {}
            _ => {}
        }
    }
    Ok(errors)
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

/// Unique-index validation, mirroring PocketBase's normalization of SQLite
/// unique constraint errors into `validation_not_unique` field errors.
pub async fn validate_unique(
    pool: &SqlitePool,
    record: &Record,
    exclude_id: &str,
) -> Result<Vec<(String, String, String)>, sqlx::Error> {
    let mut errors = Vec::new();
    let unique = |field: &str| {
        (
            field.to_string(),
            "validation_not_unique".to_string(),
            "Value must be unique".to_string(),
        )
    };
    let count = |sql: &'static str, args: Vec<String>| async move {
        let mut q = sqlx::query_scalar::<_, i64>(sql);
        for a in args {
            q = q.bind(a);
        }
        q.fetch_one(pool).await.unwrap_or(0)
    };
    match record.collection.name.as_str() {
        "users" => {
            let email = record.get_str("email");
            if !email.is_empty()
                && count(
                    "SELECT COUNT(*) FROM users WHERE email = ? AND id <> ?",
                    vec![email, exclude_id.to_string()],
                )
                .await
                    > 0
            {
                errors.push(unique("email"));
            }
            let username = record.get_str("username");
            if !username.is_empty()
                && count(
                    "SELECT COUNT(*) FROM users WHERE username = ? COLLATE NOCASE AND id <> ?",
                    vec![username, exclude_id.to_string()],
                )
                .await
                    > 0
            {
                errors.push(unique("username"));
            }
            let token_key = record.get_str("tokenKey");
            if !token_key.is_empty()
                && count(
                    "SELECT COUNT(*) FROM users WHERE tokenKey = ? AND id <> ?",
                    vec![token_key, exclude_id.to_string()],
                )
                .await
                    > 0
            {
                errors.push(unique("tokenKey"));
            }
        }
        "fingerprints" => {
            let system = record.get_str("system");
            if count(
                "SELECT COUNT(*) FROM fingerprints WHERE system = ? AND id <> ?",
                vec![system, exclude_id.to_string()],
            )
            .await
                > 0
            {
                errors.push(unique("system"));
            }
        }
        "alerts" => {
            let found = count(
                "SELECT COUNT(*) FROM alerts WHERE user = ? AND system = ? AND name = ? AND id <> ?",
                vec![
                    record.get_str("user"),
                    record.get_str("system"),
                    record.get_str("name"),
                    exclude_id.to_string(),
                ],
            )
            .await
                > 0;
            if found {
                errors.push(unique("user"));
                errors.push(unique("system"));
                errors.push(unique("name"));
            }
        }
        "network_monitors" => {
            let name = record.get_str("name");
            if !name.is_empty() {
                let found = count(
                    "SELECT COUNT(*) FROM network_monitors WHERE system = ? AND name = ? AND id <> ?",
                    vec![
                        record.get_str("system"),
                        name,
                        exclude_id.to_string(),
                    ],
                )
                .await
                    > 0;
                if found {
                    errors.push(unique("system"));
                    errors.push(unique("name"));
                }
            }
        }
        "user_settings" => {
            let found = count(
                "SELECT COUNT(*) FROM user_settings WHERE user = ? AND id <> ?",
                vec![record.get_str("user"), exclude_id.to_string()],
            )
            .await
                > 0;
            if found {
                errors.push(unique("user"));
            }
        }
        "universal_tokens" => {
            let found = count(
                "SELECT COUNT(*) FROM universal_tokens WHERE user = ? AND id <> ?",
                vec![record.get_str("user"), exclude_id.to_string()],
            )
            .await
                > 0;
            if found {
                errors.push(unique("user"));
            }
        }
        _ => {}
    }
    Ok(errors)
}

/// Apply the create hooks and autodate defaults for a new record.
pub fn apply_create_hooks(record: &mut Record) {
    let name = record.collection.name.clone();
    match name.as_str() {
        "systems" => {
            let tags_value = record.get_json("tags");
            let tags: Vec<String> = match tags_value {
                Value::Array(items) => items
                    .iter()
                    .map(|v| match v {
                        Value::String(s) => s.clone(),
                        _ => String::new(),
                    })
                    .collect(),
                Value::Null => Vec::new(),
                _ => Vec::new(),
            };
            if let Ok(normalized) = normalize_tags(tags) {
                set_field(
                    record,
                    "tags",
                    Value::Array(normalized.into_iter().map(Value::String).collect()),
                );
            }
            set_field(
                record,
                "info",
                json!({"u":0,"cpu":0,"mp":0,"dp":0,"v":"","bb":0,"la":[0,0,0],"bs":0,"br":0}),
            );
            set_field(record, "status", Value::String("pending".into()));
        }
        "network_monitors" => {
            let id = crate::util::monitor_id(
                &record.get_str("system"),
                &record.get_str("target"),
                &record.get_str("protocol"),
                record.get_i64("port"),
                &record.get_str("server"),
                record.get_i64("ipVersion"),
            );
            record.id = id.clone();
            record.fields.insert("id".into(), Value::String(id));
        }
        "users" => {
            if record.get_str("role").is_empty() {
                set_field(record, "role", Value::String("user".into()));
            }
            let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_";
            if record.get_str("tokenKey").is_empty() {
                set_field(
                    record,
                    "tokenKey",
                    Value::String(crate::util::random_string(50, alphabet)),
                );
            }
            let username = record.get_str("username");
            if username.is_empty()
                && let Some(field) = record.collection.field("username")
                && !field.autogenerate_pattern.is_empty()
            {
                let digits: String = (0..6).map(|_| char::from(b'0' + rand_digit())).collect();
                set_field(record, "username", Value::String(format!("users{digits}")));
            }
        }
        _ => {}
    }
    if record.collection.is_auth() {
        if record.collection.name == "_superusers" {
            set_field(record, "verified", Value::Bool(true));
        }
        if record.collection.field("tokenKey").is_some() && record.get_str("tokenKey").is_empty() {
            let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_";
            set_field(
                record,
                "tokenKey",
                Value::String(crate::util::random_string(50, alphabet)),
            );
        }
    }
    let now = now_pb_date();
    let fields = record.collection.fields.clone();
    for field in fields {
        if field.ty == "autodate" && field.on_create {
            set_field(record, &field.name, Value::String(now.clone()));
        }
    }
}

fn rand_digit() -> u8 {
    use rand::Rng;
    rand::rng().random_range(0u8..10)
}

/// Apply update hooks and autodate fields to an existing record.
pub fn apply_update_hooks(record: &mut Record) {
    let name = record.collection.name.clone();
    if name == "_superusers" {
        set_field(record, "verified", Value::Bool(true));
    }
    if name == "systems" && record.get_str("status") == "paused" {
        let prev = record.get_json("info");
        let mut info = Map::new();
        info.insert("u".into(), json!(0));
        info.insert("cpu".into(), json!(0));
        info.insert("mp".into(), json!(0));
        info.insert("dp".into(), json!(0));
        info.insert(
            "v".into(),
            Value::String(
                prev.get("v")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            ),
        );
        info.insert("bb".into(), json!(0));
        info.insert("la".into(), json!([0, 0, 0]));
        info.insert("bs".into(), json!(0));
        info.insert("br".into(), json!(0));
        if let Some(ls) = prev.get("ls").and_then(Value::as_i64)
            && ls != 0
        {
            info.insert("ls".into(), json!(ls));
        }
        if let Some(pu) = prev.get("pu")
            && !pu.is_null()
        {
            info.insert("pu".into(), pu.clone());
        }
        set_field(record, "info", Value::Object(info));
    }
    let now = now_pb_date();
    let fields = record.collection.fields.clone();
    for field in fields {
        if field.ty == "autodate" && field.on_update {
            set_field(record, &field.name, Value::String(now.clone()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_collection() -> Arc<Collection> {
        Arc::new(Collection {
            id: "test".into(),
            name: "test".into(),
            kind: "base".into(),
            fields: vec![
                FieldDef {
                    name: "id".into(),
                    ty: "text".into(),
                    primary_key: true,
                    required: true,
                    ..Default::default()
                },
                FieldDef {
                    name: "name".into(),
                    ty: "text".into(),
                    required: true,
                    min: json!(2),
                    max: json!(10),
                    ..Default::default()
                },
                FieldDef {
                    name: "count".into(),
                    ty: "number".into(),
                    only_int: true,
                    max: json!(60),
                    ..Default::default()
                },
                FieldDef {
                    name: "secret".into(),
                    ty: "text".into(),
                    hidden: true,
                    ..Default::default()
                },
            ],
            list_rule: Some("".into()),
            view_rule: Some("".into()),
            create_rule: Some("".into()),
            update_rule: Some("".into()),
            delete_rule: Some("".into()),
            auth_rule: None,
            options: json!({}),
        })
    }

    #[tokio::test]
    async fn field_validation_reports_pb_codes() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        let mut rec = new_record(test_collection());
        rec.id = "abc".into();
        set_field(&mut rec, "name", json!("x"));
        set_field(&mut rec, "count", json!(61.5));
        let errors = validate_record_fields(&pool, &[], &rec).await.unwrap();
        let codes: Vec<(String, String)> = errors.into_iter().map(|(f, c, _)| (f, c)).collect();
        assert!(codes.contains(&("name".into(), "validation_min_text_constraint".into())));
        assert!(codes.contains(&("count".into(), "validation_only_int_constraint".into())));
        assert!(codes.contains(&("count".into(), "validation_max_number_constraint".into())));
    }

    #[test]
    fn public_export_hides_hidden_fields_and_adds_collection_refs() {
        let mut rec = new_record(test_collection());
        rec.id = "abc".into();
        set_field(&mut rec, "name", json!("hello"));
        set_field(&mut rec, "secret", json!("shh"));
        let out = public_record_value(&rec, false);
        let obj = out.as_object().unwrap();
        assert_eq!(obj.get("id").unwrap(), "abc");
        assert_eq!(obj.get("name").unwrap(), "hello");
        assert!(!obj.contains_key("secret"));
        assert_eq!(obj.get("collectionName").unwrap(), "test");
    }
}
