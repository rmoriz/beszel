use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::http::HeaderMap;
use serde_json::{Map, Value, json};
use sqlx::SqlitePool;

use crate::auth::AuthUser;
use crate::db::{Collection, Record, cast_string, load_record_by_id, value_bool, value_f64};

#[derive(Debug, Clone, PartialEq)]
enum Token {
    LParen,
    RParen,
    And,
    Or,
    Eq,
    Neq,
    Gt,
    Gte,
    Lt,
    Lte,
    Like,
    NotLike,
    AnyEq,
    AnyNeq,
    Ident(String),
    Str(String),
    Num(f64),
    Bool(bool),
    Null,
    End,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CmpOp {
    Eq,
    Neq,
    Gt,
    Gte,
    Lt,
    Lte,
    Like,
    NotLike,
    AnyEq,
    AnyNeq,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Modifier {
    Each,
    IsSet,
    Length,
    Lower,
    Changed,
}

#[derive(Debug, Clone)]
pub enum Operand {
    Field {
        path: Vec<String>,
        modifier: Option<Modifier>,
    },
    Request {
        path: Vec<String>,
        modifier: Option<Modifier>,
    },
    Lit(Value),
}

#[derive(Debug, Clone)]
pub enum Expr {
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Cmp(Operand, CmpOp, Operand),
}

/// Request information available to rule/filter evaluation.
pub struct FilterCtx<'a> {
    pub collection: &'a Collection,
    pub auth: Option<&'a AuthUser>,
    pub context: &'a str,
    pub method: &'a str,
    pub query: Option<&'a HashMap<String, String>>,
    pub headers: Option<&'a HeaderMap>,
    pub body: Option<&'a Map<String, Value>>,
    pub existing: Option<&'a Record>,
}

fn tokenize(input: &str) -> Result<Vec<Token>, ()> {
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    while i < chars.len() {
        let c = chars[i];
        match c {
            c if c.is_whitespace() => i += 1,
            '(' => {
                out.push(Token::LParen);
                i += 1;
            }
            ')' => {
                out.push(Token::RParen);
                i += 1;
            }
            '&' => {
                if chars.get(i + 1) == Some(&'&') {
                    out.push(Token::And);
                    i += 2;
                } else {
                    return Err(());
                }
            }
            '|' => {
                if chars.get(i + 1) == Some(&'|') {
                    out.push(Token::Or);
                    i += 2;
                } else {
                    return Err(());
                }
            }
            '=' => {
                out.push(Token::Eq);
                i += 1;
            }
            '!' => match (chars.get(i + 1), chars.get(i + 2)) {
                (Some('='), _) => {
                    out.push(Token::Neq);
                    i += 2;
                }
                (Some('~'), _) => {
                    out.push(Token::NotLike);
                    i += 2;
                }
                (Some('?'), Some('=')) => {
                    out.push(Token::AnyNeq);
                    i += 3;
                }
                _ => return Err(()),
            },
            '?' => {
                if chars.get(i + 1) == Some(&'=') {
                    out.push(Token::AnyEq);
                    i += 2;
                } else {
                    return Err(());
                }
            }
            '>' => {
                if chars.get(i + 1) == Some(&'=') {
                    out.push(Token::Gte);
                    i += 2;
                } else {
                    out.push(Token::Gt);
                    i += 1;
                }
            }
            '<' => {
                if chars.get(i + 1) == Some(&'=') {
                    out.push(Token::Lte);
                    i += 2;
                } else {
                    out.push(Token::Lt);
                    i += 1;
                }
            }
            '~' => {
                out.push(Token::Like);
                i += 1;
            }
            '\'' | '"' => {
                let quote = c;
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < chars.len() {
                    let ch = chars[i];
                    if ch == '\\' && i + 1 < chars.len() {
                        s.push(chars[i + 1]);
                        i += 2;
                        continue;
                    }
                    if ch == quote {
                        if chars.get(i + 1) == Some(&quote) {
                            s.push(quote);
                            i += 2;
                            continue;
                        }
                        i += 1;
                        closed = true;
                        break;
                    }
                    s.push(ch);
                    i += 1;
                }
                if !closed {
                    return Err(());
                }
                out.push(Token::Str(s));
            }
            c if c.is_ascii_digit()
                || (c == '-'
                    && chars
                        .get(i + 1)
                        .map(|n| n.is_ascii_digit())
                        .unwrap_or(false)) =>
            {
                let start = i;
                i += 1;
                while i < chars.len()
                    && (chars[i].is_ascii_digit()
                        || chars[i] == '.'
                        || chars[i] == 'e'
                        || chars[i] == 'E'
                        || ((chars[i] == '+' || chars[i] == '-')
                            && i > start
                            && (chars[i - 1] == 'e' || chars[i - 1] == 'E')))
                {
                    i += 1;
                }
                let text: String = chars[start..i].iter().collect();
                let n: f64 = text.parse().map_err(|_| ())?;
                out.push(Token::Num(n));
            }
            c if c.is_alphabetic() || c == '_' || c == '@' || c == '$' => {
                let start = i;
                i += 1;
                while i < chars.len()
                    && (chars[i].is_alphanumeric()
                        || chars[i] == '_'
                        || chars[i] == ':'
                        || chars[i] == '.')
                {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                match word.to_ascii_lowercase().as_str() {
                    "true" => out.push(Token::Bool(true)),
                    "false" => out.push(Token::Bool(false)),
                    "null" => out.push(Token::Null),
                    "and" => out.push(Token::And),
                    "or" => out.push(Token::Or),
                    _ => out.push(Token::Ident(word)),
                }
            }
            _ => return Err(()),
        }
    }
    out.push(Token::End);
    Ok(out)
}

fn split_modifier(name: &str) -> Result<(String, Option<Modifier>), ()> {
    let Some((base, suffix)) = name.rsplit_once(':') else {
        return Ok((name.to_string(), None));
    };
    let modifier = match suffix {
        "each" => Modifier::Each,
        "isset" => Modifier::IsSet,
        "length" => Modifier::Length,
        "lower" => Modifier::Lower,
        "changed" => Modifier::Changed,
        _ => return Err(()),
    };
    if base.contains(':') {
        return Err(());
    }
    Ok((base.to_string(), Some(modifier)))
}

struct Parser<'a> {
    tokens: Vec<Token>,
    pos: usize,
    collection: &'a Collection,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> &Token {
        &self.tokens[self.pos]
    }

    fn next(&mut self) -> Token {
        let t = self.tokens[self.pos].clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        t
    }

    fn parse_or(&mut self) -> Result<Expr, ()> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), Token::Or) {
            self.next();
            let right = self.parse_and()?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, ()> {
        let mut left = self.parse_cmp()?;
        while matches!(self.peek(), Token::And) {
            self.next();
            let right = self.parse_cmp()?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_cmp(&mut self) -> Result<Expr, ()> {
        if matches!(self.peek(), Token::LParen) {
            self.next();
            let inner = self.parse_or()?;
            if !matches!(self.next(), Token::RParen) {
                return Err(());
            }
            return Ok(inner);
        }
        let left = self.parse_operand()?;
        let op = match self.peek() {
            Token::Eq => CmpOp::Eq,
            Token::Neq => CmpOp::Neq,
            Token::Gt => CmpOp::Gt,
            Token::Gte => CmpOp::Gte,
            Token::Lt => CmpOp::Lt,
            Token::Lte => CmpOp::Lte,
            Token::Like => CmpOp::Like,
            Token::NotLike => CmpOp::NotLike,
            Token::AnyEq => CmpOp::AnyEq,
            Token::AnyNeq => CmpOp::AnyNeq,
            _ => return Err(()),
        };
        self.next();
        let right = self.parse_operand()?;
        Ok(Expr::Cmp(left, op, right))
    }

    fn parse_operand(&mut self) -> Result<Operand, ()> {
        match self.next() {
            Token::Str(s) => Ok(Operand::Lit(Value::String(s))),
            Token::Num(n) => Ok(Operand::Lit(json!(n))),
            Token::Bool(b) => Ok(Operand::Lit(Value::Bool(b))),
            Token::Null => Ok(Operand::Lit(Value::Null)),
            Token::Ident(name) => {
                let (base, modifier) = split_modifier(&name)?;
                if let Some(request_path) = base.strip_prefix("@request.") {
                    let path: Vec<String> =
                        request_path.split('.').map(ToString::to_string).collect();
                    if path.iter().any(|p| p.is_empty()) {
                        return Err(());
                    }
                    match path[0].as_str() {
                        "context" | "method" => {
                            if path.len() != 1 {
                                return Err(());
                            }
                        }
                        "auth" | "body" | "query" | "headers" => {
                            if path.len() < 2 {
                                return Err(());
                            }
                        }
                        _ => return Err(()),
                    }
                    return Ok(Operand::Request { path, modifier });
                }
                if base.starts_with('@') {
                    return Err(());
                }
                let path: Vec<String> = base.split('.').map(ToString::to_string).collect();
                if path.is_empty() || path.iter().any(|p| p.is_empty()) {
                    return Err(());
                }
                let root = path[0].as_str();
                let field = self
                    .collection
                    .fields
                    .iter()
                    .find(|f| f.name == root)
                    .ok_or(())?;
                if field.hidden {
                    return Err(());
                }
                if modifier == Some(Modifier::Changed) {
                    return Err(());
                }
                Ok(Operand::Field { path, modifier })
            }
            _ => Err(()),
        }
    }
}

/// Compile a PocketBase-style filter for a collection. Returns `Err(())` on
/// syntax errors or unknown fields (the API maps this to a generic 400).
pub fn compile_filter(filter: &str, collection: &Collection) -> Result<Expr, ()> {
    let tokens = tokenize(filter)?;
    let mut parser = Parser {
        tokens,
        pos: 0,
        collection,
    };
    let expr = parser.parse_or()?;
    if !matches!(parser.peek(), Token::End) {
        return Err(());
    }
    Ok(expr)
}

fn values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Number(_), Value::Number(_))
        | (Value::Number(_), Value::String(_))
        | (Value::String(_), Value::Number(_)) => value_f64(a) == value_f64(b),
        (Value::Bool(_), Value::Number(_)) | (Value::Number(_), Value::Bool(_)) => {
            value_bool(a) == value_bool(b)
        }
        (Value::Bool(_), Value::String(_)) | (Value::String(_), Value::Bool(_)) => {
            let sa = cast_string(a);
            let sb = cast_string(b);
            sa.eq_ignore_ascii_case(&sb)
        }
        _ => a == b,
    }
}

fn compare_order(a: &Value, b: &Value) -> std::cmp::Ordering {
    match (a, b) {
        (Value::Number(_), Value::Number(_))
        | (Value::Number(_), Value::String(_))
        | (Value::String(_), Value::Number(_)) => value_f64(a)
            .partial_cmp(&value_f64(b))
            .unwrap_or(std::cmp::Ordering::Equal),
        (Value::Bool(x), Value::Bool(y)) => x.cmp(y),
        _ => cast_string(a).cmp(&cast_string(b)),
    }
}

fn has_unescaped_percent(pattern: &str) -> bool {
    let mut escaped = false;
    for ch in pattern.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '%' {
            return true;
        }
    }
    false
}

fn like_pattern_matches(value: &str, pattern: &str) -> bool {
    let value: Vec<char> = value.to_lowercase().chars().collect();
    let pattern: Vec<char> = pattern.to_lowercase().chars().collect();
    let (mut vi, mut pi) = (0usize, 0usize);
    let (mut star_pi, mut star_vi) = (None::<usize>, 0usize);
    while vi < value.len() {
        if pi < pattern.len() {
            match pattern[pi] {
                '%' => {
                    star_pi = Some(pi);
                    star_vi = vi;
                    pi += 1;
                    continue;
                }
                '_' => {
                    pi += 1;
                    vi += 1;
                    continue;
                }
                '\\' if pi + 1 < pattern.len() => {
                    if value[vi] == pattern[pi + 1] {
                        pi += 2;
                        vi += 1;
                        continue;
                    }
                }
                ch if value[vi] == ch => {
                    pi += 1;
                    vi += 1;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(sp) = star_pi {
            star_vi += 1;
            vi = star_vi;
            pi = sp + 1;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == '%' {
        pi += 1;
    }
    pi == pattern.len()
}

fn like_match(left: &Value, right: &Value) -> bool {
    if matches!(left, Value::Null) || matches!(right, Value::Null) {
        return false;
    }
    let value = cast_string(left);
    let raw = cast_string(right);
    if has_unescaped_percent(&raw) {
        like_pattern_matches(&value, &raw)
    } else {
        let mut escaped = String::new();
        for ch in raw.chars() {
            if matches!(ch, '%' | '_') {
                escaped.push('\\');
            }
            escaped.push(ch);
        }
        let pattern = format!("%{escaped}%");
        like_pattern_matches(&value, &pattern)
    }
}

fn apply_modifier(value: Value, modifier: Option<Modifier>) -> Value {
    match modifier {
        None | Some(Modifier::Each) => value,
        Some(Modifier::Lower) => Value::String(cast_string(&value).to_lowercase()),
        Some(Modifier::IsSet) => Value::Bool(!matches!(value, Value::Null)),
        Some(Modifier::Length) => {
            let len = match value {
                Value::Array(items) => items.len(),
                Value::Object(map) => map.len(),
                Value::String(s) => s.chars().count(),
                Value::Null => 0,
                _ => 0,
            };
            json!(len)
        }
        Some(Modifier::Changed) => value,
    }
}

fn compare_values(left: &Value, op: CmpOp, right: &Value) -> bool {
    if matches!(left, Value::Null) || matches!(right, Value::Null) {
        return false;
    }
    match op {
        CmpOp::Eq => values_equal(left, right),
        CmpOp::Neq => !values_equal(left, right),
        CmpOp::Gt => compare_order(left, right) == std::cmp::Ordering::Greater,
        CmpOp::Gte => compare_order(left, right) != std::cmp::Ordering::Less,
        CmpOp::Lt => compare_order(left, right) == std::cmp::Ordering::Less,
        CmpOp::Lte => compare_order(left, right) != std::cmp::Ordering::Greater,
        CmpOp::Like => like_match(left, right),
        CmpOp::NotLike => !like_match(left, right),
        CmpOp::AnyEq => match left {
            Value::Array(items) => items.iter().any(|item| values_equal(item, right)),
            _ => values_equal(left, right),
        },
        CmpOp::AnyNeq => match left {
            Value::Array(items) => !items.iter().any(|item| values_equal(item, right)),
            _ => !values_equal(left, right),
        },
    }
}

fn resolve_sync_field_path(record: &Record, path: &[String]) -> Value {
    if path.is_empty() {
        return Value::Null;
    }
    if path[0] == "id" {
        if path.len() == 1 {
            return record
                .fields
                .get("id")
                .cloned()
                .unwrap_or_else(|| Value::String(record.id.clone()));
        }
        return Value::Null;
    }
    if path.len() == 1 {
        return record.fields.get(&path[0]).cloned().unwrap_or(Value::Null);
    }
    // Synchronous evaluation has no database access; resolve nested JSON if present.
    let mut current = record.fields.get(&path[0]).cloned().unwrap_or(Value::Null);
    for seg in &path[1..] {
        match current {
            Value::Object(map) => current = map.get(seg).cloned().unwrap_or(Value::Null),
            _ => return Value::Null,
        }
    }
    current
}

fn eval_sync(expr: &Expr, record: &Record) -> bool {
    match expr {
        Expr::And(a, b) => eval_sync(a, record) && eval_sync(b, record),
        Expr::Or(a, b) => eval_sync(a, record) || eval_sync(b, record),
        Expr::Cmp(left, op, right) => {
            let l = match left {
                Operand::Lit(v) => v.clone(),
                Operand::Field { path, modifier } => {
                    apply_modifier(resolve_sync_field_path(record, path), *modifier)
                }
                Operand::Request { .. } => Value::Null,
            };
            let r = match right {
                Operand::Lit(v) => v.clone(),
                Operand::Field { path, modifier } => {
                    apply_modifier(resolve_sync_field_path(record, path), *modifier)
                }
                Operand::Request { .. } => Value::Null,
            };
            compare_values(&l, *op, &r)
        }
    }
}

/// Synchronous filter evaluation for plain record fields (no relation joins or
/// request context). Kept for lightweight checks such as MFA rules.
pub fn eval_filter(expr: &Expr, record: &Record) -> bool {
    eval_sync(expr, record)
}

struct AsyncEval<'a> {
    ctx: &'a FilterCtx<'a>,
    pool: &'a SqlitePool,
    collections: &'a [Arc<Collection>],
}

fn find_collection(collections: &[Arc<Collection>], name_or_id: &str) -> Option<Arc<Collection>> {
    collections
        .iter()
        .find(|c| c.name == name_or_id || c.id == name_or_id)
        .cloned()
}

async fn resolve_relation_path<'a>(
    eval: &AsyncEval<'a>,
    record: &Record,
    path: &[String],
) -> Value {
    if path.is_empty() {
        return Value::Null;
    }
    let mut nodes: Vec<(Arc<Collection>, Record)> =
        vec![(record.collection.clone(), record.clone())];
    for (idx, segment) in path.iter().enumerate() {
        let last = idx + 1 == path.len();
        if last {
            let mut values = Vec::new();
            let mut multi_node = nodes.len() > 1;
            for (col, rec) in &nodes {
                let val = if segment == "id" {
                    rec.fields
                        .get("id")
                        .cloned()
                        .unwrap_or_else(|| Value::String(rec.id.clone()))
                } else {
                    let Some(field) = col.field(segment) else {
                        continue;
                    };
                    if field.hidden {
                        continue;
                    }
                    rec.fields.get(segment).cloned().unwrap_or(Value::Null)
                };
                if matches!(val, Value::Array(_)) {
                    multi_node = true;
                }
                values.push(val);
            }
            if values.is_empty() {
                return Value::Null;
            }
            if values.len() == 1 && !multi_node {
                return values.into_iter().next().unwrap_or(Value::Null);
            }
            let mut flat = Vec::new();
            for val in values {
                match val {
                    Value::Array(items) => flat.extend(items),
                    other => flat.push(other),
                }
            }
            return Value::Array(flat);
        }
        let mut next_nodes = Vec::new();
        for (col, rec) in &nodes {
            let Some(field) = col.field(segment) else {
                continue;
            };
            if field.hidden {
                continue;
            }
            let val = if segment == "id" {
                rec.fields
                    .get("id")
                    .cloned()
                    .unwrap_or_else(|| Value::String(rec.id.clone()))
            } else {
                rec.fields.get(segment).cloned().unwrap_or(Value::Null)
            };
            let ids: Vec<String> = match &val {
                Value::Array(items) => items
                    .iter()
                    .filter_map(|v| match v {
                        Value::String(s) if !s.is_empty() => Some(s.clone()),
                        Value::Number(n) => Some(n.to_string()),
                        _ => None,
                    })
                    .collect(),
                Value::String(s) if !s.is_empty() => vec![s.clone()],
                _ => Vec::new(),
            };
            let target = field
                .collection_id
                .as_deref()
                .and_then(|id| find_collection(eval.collections, id));
            let Some(target) = target else {
                continue;
            };
            for id in ids {
                if let Ok(Some(rel)) = load_record_by_id(eval.pool, &target, &id).await {
                    next_nodes.push((target.clone(), rel));
                }
            }
        }
        nodes = next_nodes;
        if nodes.is_empty() {
            return Value::Null;
        }
    }
    Value::Null
}

async fn resolve_request_operand<'a>(
    eval: &AsyncEval<'a>,
    path: &[String],
    modifier: Option<Modifier>,
) -> Value {
    let ctx = eval.ctx;
    match path[0].as_str() {
        "context" => apply_modifier(Value::String(ctx.context.to_string()), modifier),
        "method" => apply_modifier(Value::String(ctx.method.to_string()), modifier),
        "query" => {
            let key = path[1..].join(".");
            let val = ctx
                .query
                .and_then(|q| q.get(&key))
                .cloned()
                .map(Value::String)
                .unwrap_or(Value::Null);
            apply_modifier(val, modifier)
        }
        "headers" => {
            let key = path[1..].join("-").to_lowercase();
            let val = ctx
                .headers
                .and_then(|h| h.get(&key))
                .and_then(|v| v.to_str().ok())
                .map(|s| Value::String(s.to_string()))
                .unwrap_or(Value::Null);
            apply_modifier(val, modifier)
        }
        "auth" => {
            let Some(auth) = ctx.auth else {
                return apply_modifier(Value::Null, modifier);
            };
            if path.len() == 2 {
                match path[1].as_str() {
                    "collectionId" => {
                        return apply_modifier(Value::String(auth.collection.id.clone()), modifier);
                    }
                    "collectionName" => {
                        return apply_modifier(
                            Value::String(auth.collection.name.clone()),
                            modifier,
                        );
                    }
                    _ => {}
                }
            }
            let value = resolve_relation_path(eval, &auth.record, &path[1..]).await;
            apply_modifier(value, modifier)
        }
        "body" => {
            let field_name = &path[1];
            let body_map = ctx.body;
            let raw = body_map
                .and_then(|b| b.get(field_name))
                .cloned()
                .unwrap_or(Value::Null);
            let isset = body_map.is_some_and(|b| b.contains_key(field_name));
            match modifier {
                Some(Modifier::Changed) => {
                    if !isset {
                        return Value::Bool(false);
                    }
                    let Some(existing) = ctx.existing else {
                        return Value::Bool(false);
                    };
                    let old = existing
                        .fields
                        .get(field_name)
                        .cloned()
                        .unwrap_or(Value::Null);
                    Value::Bool(!values_equal(&raw, &old))
                }
                Some(Modifier::IsSet) => Value::Bool(isset && !matches!(raw, Value::Null)),
                Some(Modifier::Length) => {
                    let len = match &raw {
                        Value::Array(items) => items.len(),
                        Value::Object(map) => map.len(),
                        Value::String(s) => s.chars().count(),
                        Value::Null => 0,
                        _ => 1,
                    };
                    json!(len)
                }
                Some(Modifier::Lower) => Value::String(cast_string(&raw).to_lowercase()),
                Some(Modifier::Each) | None => {
                    if path.len() > 2 {
                        // Relation traversal through body relation field.
                        let Some(field) = ctx.collection.field(field_name) else {
                            return Value::Null;
                        };
                        let Some(target) = field
                            .collection_id
                            .as_deref()
                            .and_then(|id| find_collection(eval.collections, id))
                        else {
                            return Value::Null;
                        };
                        let ids: Vec<String> = match &raw {
                            Value::Array(items) => items
                                .iter()
                                .filter_map(|v| match v {
                                    Value::String(s) if !s.is_empty() => Some(s.clone()),
                                    Value::Number(n) => Some(n.to_string()),
                                    _ => None,
                                })
                                .collect(),
                            Value::String(s) if !s.is_empty() => vec![s.clone()],
                            _ => Vec::new(),
                        };
                        let mut values = Vec::new();
                        for id in ids {
                            if let Ok(Some(rel)) = load_record_by_id(eval.pool, &target, &id).await
                            {
                                let rest = resolve_relation_path(eval, &rel, &path[2..]).await;
                                values.push(rest);
                            }
                        }
                        if values.len() == 1 {
                            values.into_iter().next().unwrap_or(Value::Null)
                        } else {
                            Value::Array(values)
                        }
                    } else {
                        raw
                    }
                }
            }
        }
        _ => Value::Null,
    }
}

async fn resolve_operand_async<'a>(
    eval: &AsyncEval<'a>,
    op: &'a Operand,
    record: &Record,
) -> Value {
    match op {
        Operand::Lit(v) => v.clone(),
        Operand::Request { path, modifier } => resolve_request_operand(eval, path, *modifier).await,
        Operand::Field { path, modifier } => {
            let value = if path.len() == 1 {
                if path[0] == "id" {
                    record
                        .fields
                        .get("id")
                        .cloned()
                        .unwrap_or_else(|| Value::String(record.id.clone()))
                } else {
                    record.fields.get(&path[0]).cloned().unwrap_or(Value::Null)
                }
            } else {
                resolve_relation_path(eval, record, path).await
            };
            apply_modifier(value, *modifier)
        }
    }
}

fn eval_async<'a>(
    expr: &'a Expr,
    record: &'a Record,
    eval: &'a AsyncEval<'a>,
) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
    Box::pin(async move {
        match expr {
            Expr::And(a, b) => {
                if !eval_async(a, record, eval).await {
                    return false;
                }
                eval_async(b, record, eval).await
            }
            Expr::Or(a, b) => {
                if eval_async(a, record, eval).await {
                    return true;
                }
                eval_async(b, record, eval).await
            }
            Expr::Cmp(left, op, right) => {
                let l = resolve_operand_async(eval, left, record).await;
                let r = resolve_operand_async(eval, right, record).await;
                compare_values(&l, *op, &r)
            }
        }
    })
}

/// Evaluate a filter/rule with request context and relation traversal.
pub async fn eval_filter_with_ctx(
    expr: &Expr,
    record: &Record,
    ctx: &FilterCtx<'_>,
    pool: &SqlitePool,
    collections: &[Arc<Collection>],
) -> bool {
    let eval = AsyncEval {
        ctx,
        pool,
        collections,
    };
    eval_async(expr, record, &eval).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{new_record, set_field};
    use std::sync::Arc;

    fn collection() -> Collection {
        Collection {
            id: "systems".into(),
            name: "systems".into(),
            kind: "base".into(),
            fields: vec![
                crate::db::FieldDef {
                    name: "id".into(),
                    ty: "text".into(),
                    primary_key: true,
                    ..Default::default()
                },
                crate::db::FieldDef {
                    name: "name".into(),
                    ty: "text".into(),
                    ..Default::default()
                },
                crate::db::FieldDef {
                    name: "port".into(),
                    ty: "text".into(),
                    ..Default::default()
                },
            ],
            list_rule: None,
            view_rule: None,
            create_rule: None,
            update_rule: None,
            delete_rule: None,
            auth_rule: None,
            options: json!({}),
        }
    }

    #[test]
    fn filter_equality_and_logic() {
        let col = collection();
        let mut rec = new_record(Arc::new(col));
        set_field(&mut rec, "name", json!("Test Server"));
        set_field(&mut rec, "port", json!("45876"));
        let expr = compile_filter("(name='Test Server')", &rec.collection).unwrap();
        assert!(eval_filter(&expr, &rec));
        let expr = compile_filter("name='Test Server' && port='45876'", &rec.collection).unwrap();
        assert!(eval_filter(&expr, &rec));
        let expr = compile_filter("name='Other' || port~'587'", &rec.collection).unwrap();
        assert!(eval_filter(&expr, &rec));
        let expr = compile_filter("name ~ 'Test%'", &rec.collection).unwrap();
        assert!(eval_filter(&expr, &rec));
        let expr = compile_filter("name ~ 'test_server'", &rec.collection).unwrap();
        assert!(!eval_filter(&expr, &rec));
        assert!(compile_filter("nope='x'", &rec.collection).is_err());
        assert!(compile_filter("name='", &rec.collection).is_err());
    }

    #[test]
    fn null_comparisons_are_falsey() {
        let mut col = collection();
        col.fields.push(crate::db::FieldDef {
            name: "system".into(),
            ty: "text".into(),
            ..Default::default()
        });
        let mut rec = new_record(Arc::new(col));
        set_field(&mut rec, "system", Value::Null);
        let expr = compile_filter("system != ''", &rec.collection).unwrap();
        assert!(!eval_filter(&expr, &rec));
        let expr = compile_filter("system = ''", &rec.collection).unwrap();
        assert!(!eval_filter(&expr, &rec));
    }
}
