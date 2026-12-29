use serde_json::{Value, json};

use crate::db::{Collection, Record, cast_string, value_bool, value_f64};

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

#[derive(Debug, Clone)]
pub enum Operand {
    Field(String),
    Lit(Value),
}

#[derive(Debug, Clone)]
pub enum Expr {
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Cmp(Operand, CmpOp, Operand),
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
                if name.starts_with('@') || name.contains(':') || name.contains('.') {
                    return Err(());
                }
                let field = self
                    .collection
                    .fields
                    .iter()
                    .find(|f| f.name == name)
                    .ok_or(())?;
                if field.hidden {
                    return Err(());
                }
                Ok(Operand::Field(name))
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

fn operand_value(op: &Operand, record: &Record) -> Value {
    match op {
        Operand::Field(name) => record.fields.get(name).cloned().unwrap_or(Value::Null),
        Operand::Lit(v) => v.clone(),
    }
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

pub fn eval_filter(expr: &Expr, record: &Record) -> bool {
    match expr {
        Expr::And(a, b) => eval_filter(a, record) && eval_filter(b, record),
        Expr::Or(a, b) => eval_filter(a, record) || eval_filter(b, record),
        Expr::Cmp(left, op, right) => {
            let l = operand_value(left, record);
            let r = operand_value(right, record);
            match op {
                CmpOp::Eq => values_equal(&l, &r),
                CmpOp::Neq => !values_equal(&l, &r),
                CmpOp::Gt => compare_order(&l, &r) == std::cmp::Ordering::Greater,
                CmpOp::Gte => compare_order(&l, &r) != std::cmp::Ordering::Less,
                CmpOp::Lt => compare_order(&l, &r) == std::cmp::Ordering::Less,
                CmpOp::Lte => compare_order(&l, &r) != std::cmp::Ordering::Greater,
                CmpOp::Like => cast_string(&l)
                    .to_lowercase()
                    .contains(&cast_string(&r).to_lowercase()),
                CmpOp::NotLike => !cast_string(&l)
                    .to_lowercase()
                    .contains(&cast_string(&r).to_lowercase()),
                CmpOp::AnyEq => match &l {
                    Value::Array(items) => items.iter().any(|item| values_equal(item, &r)),
                    _ => values_equal(&l, &r),
                },
                CmpOp::AnyNeq => match &l {
                    Value::Array(items) => !items.iter().any(|item| values_equal(item, &r)),
                    _ => !values_equal(&l, &r),
                },
            }
        }
    }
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
        assert!(compile_filter("nope='x'", &rec.collection).is_err());
        assert!(compile_filter("name='", &rec.collection).is_err());
    }
}
