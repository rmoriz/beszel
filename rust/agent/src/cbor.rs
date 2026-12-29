use minicbor::data::Type;
use minicbor::{Decoder, Encoder};

#[derive(Debug, Clone, PartialEq)]
pub enum Cbor {
    Uint(u64),
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
    Null,
    Float(f64),
}

impl Cbor {
    pub fn key(&self) -> Option<i64> {
        match self {
            Cbor::Uint(v) => i64::try_from(*v).ok(),
            Cbor::Int(v) => Some(*v),
            Cbor::Text(s) => s.parse().ok(),
            _ => None,
        }
    }
    pub fn get(&self, key: i64) -> Option<&Cbor> {
        let Cbor::Map(entries) = self else {
            return None;
        };
        entries
            .iter()
            .find(|(k, _)| k.key() == Some(key))
            .map(|(_, v)| v)
    }
    #[allow(dead_code)]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Cbor::Text(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Cbor::Bytes(b) => Some(b),
            _ => None,
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Cbor::Uint(v) => Some(*v),
            Cbor::Int(v) if *v >= 0 => Some(*v as u64),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Cbor::Bool(b) => Some(*b),
            _ => None,
        }
    }
    #[allow(dead_code)]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Cbor::Float(f) => Some(*f),
            Cbor::Uint(v) => Some(*v as f64),
            Cbor::Int(v) => Some(*v as f64),
            _ => None,
        }
    }
    pub fn map(entries: Vec<(i64, Cbor)>) -> Cbor {
        Cbor::Map(
            entries
                .into_iter()
                .map(|(k, v)| {
                    (
                        if k >= 0 {
                            Cbor::Uint(k as u64)
                        } else {
                            Cbor::Int(k)
                        },
                        v,
                    )
                })
                .collect(),
        )
    }
}

fn decode_value(d: &mut Decoder<'_>, depth: usize) -> Result<Cbor, String> {
    if depth > 64 {
        return Err("cbor nesting too deep".into());
    }
    let ty = d.datatype().map_err(|e| e.to_string())?;
    match ty {
        Type::Bool => Ok(Cbor::Bool(d.bool().map_err(|e| e.to_string())?)),
        Type::Null | Type::Undefined => {
            d.null().map_err(|e| e.to_string())?;
            Ok(Cbor::Null)
        }
        Type::U8 | Type::U16 | Type::U32 | Type::U64 | Type::Int => {
            if matches!(ty, Type::Int) {
                Ok(Cbor::Int(d.i64().map_err(|e| e.to_string())?))
            } else {
                Ok(Cbor::Uint(d.u64().map_err(|e| e.to_string())?))
            }
        }
        Type::I8 | Type::I16 | Type::I32 | Type::I64 => {
            Ok(Cbor::Int(d.i64().map_err(|e| e.to_string())?))
        }
        Type::F16 | Type::F32 | Type::F64 => Ok(Cbor::Float(d.f64().map_err(|e| e.to_string())?)),
        Type::Bytes | Type::BytesIndef => {
            if matches!(ty, Type::Bytes) {
                Ok(Cbor::Bytes(d.bytes().map_err(|e| e.to_string())?.to_vec()))
            } else {
                let mut out = Vec::new();
                for chunk in d.bytes_iter().map_err(|e| e.to_string())? {
                    out.extend_from_slice(chunk.map_err(|e| e.to_string())?);
                }
                Ok(Cbor::Bytes(out))
            }
        }
        Type::String | Type::StringIndef => {
            if matches!(ty, Type::String) {
                Ok(Cbor::Text(d.str().map_err(|e| e.to_string())?.to_string()))
            } else {
                let mut out = String::new();
                for chunk in d.str_iter().map_err(|e| e.to_string())? {
                    out.push_str(chunk.map_err(|e| e.to_string())?);
                }
                Ok(Cbor::Text(out))
            }
        }
        Type::Array | Type::ArrayIndef => {
            let len = d.array().map_err(|e| e.to_string())?;
            let mut items = Vec::new();
            match len {
                Some(n) => {
                    for _ in 0..n {
                        items.push(decode_value(d, depth + 1)?);
                    }
                }
                None => {
                    while d.datatype().map_err(|e| e.to_string())? != Type::Break {
                        items.push(decode_value(d, depth + 1)?);
                    }
                    d.skip().map_err(|e| e.to_string())?;
                }
            }
            Ok(Cbor::Array(items))
        }
        Type::Map | Type::MapIndef => {
            let len = d.map().map_err(|e| e.to_string())?;
            let mut entries = Vec::new();
            match len {
                Some(n) => {
                    for _ in 0..n {
                        let k = decode_value(d, depth + 1)?;
                        let v = decode_value(d, depth + 1)?;
                        entries.push((k, v));
                    }
                }
                None => {
                    while d.datatype().map_err(|e| e.to_string())? != Type::Break {
                        let k = decode_value(d, depth + 1)?;
                        let v = decode_value(d, depth + 1)?;
                        entries.push((k, v));
                    }
                    d.skip().map_err(|e| e.to_string())?;
                }
            }
            Ok(Cbor::Map(entries))
        }
        other => Err(format!("unsupported cbor type {other}")),
    }
}

pub fn decode(bytes: &[u8]) -> Result<Cbor, String> {
    let mut d = Decoder::new(bytes);
    decode_value(&mut d, 0)
}

fn encode_value(e: &mut Encoder<Vec<u8>>, v: &Cbor) -> Result<(), String> {
    match v {
        Cbor::Uint(n) => {
            e.u64(*n).map_err(|e| e.to_string())?;
        }
        Cbor::Int(n) => {
            if *n >= 0 {
                e.u64(*n as u64).map_err(|e| e.to_string())?;
            } else {
                e.i64(*n).map_err(|e| e.to_string())?;
            }
        }
        Cbor::Bytes(b) => {
            e.bytes(b).map_err(|e| e.to_string())?;
        }
        Cbor::Text(s) => {
            e.str(s).map_err(|e| e.to_string())?;
        }
        Cbor::Array(items) => {
            e.array(items.len() as u64).map_err(|e| e.to_string())?;
            for item in items {
                encode_value(e, item)?;
            }
        }
        Cbor::Map(entries) => {
            e.map(entries.len() as u64).map_err(|e| e.to_string())?;
            for (k, v) in entries {
                encode_value(e, k)?;
                encode_value(e, v)?;
            }
        }
        Cbor::Bool(b) => {
            e.bool(*b).map_err(|e| e.to_string())?;
        }
        Cbor::Null => {
            e.null().map_err(|e| e.to_string())?;
        }
        Cbor::Float(f) => {
            e.f64(*f).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

pub fn encode(v: &Cbor) -> Result<Vec<u8>, String> {
    let mut e = Encoder::new(Vec::new());
    encode_value(&mut e, v)?;
    Ok(e.into_writer())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_nested_cbor_maps() {
        let value = Cbor::map(vec![
            (0, Cbor::Uint(1)),
            (1, Cbor::Text("hello".into())),
            (
                2,
                Cbor::Array(vec![Cbor::Float(1.5), Cbor::Bool(true), Cbor::Null]),
            ),
            (
                3,
                Cbor::Map(vec![(Cbor::Text("k".into()), Cbor::Bytes(vec![1, 2, 3]))]),
            ),
        ]);
        let bytes = encode(&value).unwrap();
        let decoded = decode(&bytes).unwrap();
        assert_eq!(decoded.get(0).and_then(Cbor::as_u64), Some(1));
        assert_eq!(decoded.get(1).and_then(Cbor::as_str), Some("hello"));
        assert_eq!(
            decoded.get(2).and_then(|v| match v {
                Cbor::Array(items) => Some(items.len()),
                _ => None,
            }),
            Some(3)
        );
    }
}
