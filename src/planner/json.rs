use crate::{Fault, Result};
use serde::de::{Error, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Number;
use std::{collections::HashSet, fmt, io::Write};

/// An ordered JSON value. Duplicates are refused even in otherwise unused objects.
#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    pub fn object<const N: usize>(entries: [(&str, Self); N]) -> Self {
        Self::Object(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    pub fn fields(&self) -> Option<&[(String, Self)]> {
        match self {
            Self::Object(fields) => Some(fields),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Self> {
        self.fields()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    pub(super) fn take(&mut self, key: &str) -> Option<Self> {
        let Self::Object(fields) = self else {
            return None;
        };
        let index = fields.iter().position(|(k, _)| k == key)?;
        Some(fields.remove(index).1)
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    pub fn string(&self, key: &str) -> Option<&str> {
        self.get(key)?.text()
    }

    pub fn array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(values) => Some(values),
            _ => None,
        }
    }

    pub fn i64(&self) -> Option<i64> {
        match self {
            Self::Number(n) => n.as_i64(),
            _ => None,
        }
    }

    pub fn u64(&self) -> Option<u64> {
        match self {
            Self::Number(n) => n.as_u64(),
            _ => None,
        }
    }

    pub fn number(&self) -> Option<f64> {
        match self {
            Self::Number(n) => n.as_f64(),
            _ => None,
        }
    }
}

impl From<&str> for Json {
    fn from(value: &str) -> Self {
        Self::String(value.into())
    }
}
impl From<String> for Json {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}
impl From<bool> for Json {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}
impl From<usize> for Json {
    fn from(value: usize) -> Self {
        Self::Number(value.into())
    }
}
impl From<i64> for Json {
    fn from(value: i64) -> Self {
        Self::Number(value.into())
    }
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Ordered;
        impl<'de> Visitor<'de> for Ordered {
            type Value = Json;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("finite JSON with unique keys")
            }
            fn visit_unit<E: Error>(self) -> std::result::Result<Json, E> {
                Ok(Json::Null)
            }
            fn visit_bool<E: Error>(self, v: bool) -> std::result::Result<Json, E> {
                Ok(v.into())
            }
            fn visit_i64<E: Error>(self, v: i64) -> std::result::Result<Json, E> {
                Ok(v.into())
            }
            fn visit_u64<E: Error>(self, v: u64) -> std::result::Result<Json, E> {
                Ok(Json::Number(v.into()))
            }
            fn visit_f64<E: Error>(self, v: f64) -> std::result::Result<Json, E> {
                Number::from_f64(v)
                    .map(Json::Number)
                    .ok_or_else(|| E::custom("nonfinite JSON number"))
            }
            fn visit_str<E: Error>(self, v: &str) -> std::result::Result<Json, E> {
                Ok(v.into())
            }
            fn visit_string<E: Error>(self, v: String) -> std::result::Result<Json, E> {
                Ok(v.into())
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> std::result::Result<Json, A::Error> {
                let mut values = Vec::new();
                while let Some(value) = a.next_element()? {
                    values.push(value);
                }
                Ok(Json::Array(values))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> std::result::Result<Json, A::Error> {
                let mut seen = HashSet::new();
                let mut fields = Vec::new();
                while let Some(key) = a.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(A::Error::custom("duplicate JSON field"));
                    }
                    fields.push((key, a.next_value()?));
                }
                Ok(Json::Object(fields))
            }
        }
        d.deserialize_any(Ordered)
    }
}

impl Serialize for Json {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Null => s.serialize_unit(),
            Self::Bool(v) => s.serialize_bool(*v),
            Self::Number(v) => v.serialize(s),
            Self::String(v) => s.serialize_str(v),
            Self::Array(values) => {
                let mut seq = s.serialize_seq(Some(values.len()))?;
                for value in values {
                    seq.serialize_element(value)?;
                }
                seq.end()
            }
            Self::Object(fields) => {
                let mut map = s.serialize_map(Some(fields.len()))?;
                for (key, value) in fields {
                    map.serialize_entry(key, value)?;
                }
                map.end()
            }
        }
    }
}

pub fn parse_json(bytes: &[u8]) -> Result<Json> {
    std::str::from_utf8(bytes).map_err(|_| Fault::refuse("invalid_utf8"))?;
    serde_json::from_slice(bytes).map_err(|_| Fault::refuse("invalid_json"))
}

pub(super) fn dump(
    value: &Json,
    output: &mut impl Write,
    compact: bool,
    ascii: bool,
) -> std::io::Result<()> {
    match value {
        Json::Null => output.write_all(b"null"),
        Json::Bool(v) => output.write_all(if *v { b"true" } else { b"false" }),
        Json::Number(v) if v.is_f64() => {
            let text = format!("{:?}", v.as_f64().expect("finite JSON float"));
            if let Some((mantissa, exponent)) = text.split_once('e') {
                write!(
                    output,
                    "{mantissa}e{:+03}",
                    exponent.parse::<i32>().expect("float exponent")
                )
            } else {
                output.write_all(text.as_bytes())
            }
        }
        Json::Number(v) => write!(output, "{v}"),
        Json::String(v) => quoted(v, output, ascii),
        Json::Array(values) => {
            output.write_all(b"[")?;
            for (i, v) in values.iter().enumerate() {
                if i > 0 {
                    output.write_all(if compact { b"," } else { b", " })?;
                }
                dump(v, output, compact, ascii)?;
            }
            output.write_all(b"]")
        }
        Json::Object(fields) => {
            output.write_all(b"{")?;
            for (i, (k, v)) in fields.iter().enumerate() {
                if i > 0 {
                    output.write_all(if compact { b"," } else { b", " })?;
                }
                quoted(k, output, ascii)?;
                output.write_all(if compact { b":" } else { b": " })?;
                dump(v, output, compact, ascii)?;
            }
            output.write_all(b"}")
        }
    }
}

fn quoted(value: &str, output: &mut impl Write, ascii: bool) -> std::io::Result<()> {
    if !ascii {
        return serde_json::to_writer(output, value).map_err(std::io::Error::other);
    }
    output.write_all(b"\"")?;
    let mut start = 0;
    for (index, c) in value
        .char_indices()
        .filter(|(_, c)| !matches!(c, ' '..='!' | '#'..='[' | ']'..='~'))
    {
        output.write_all(&value.as_bytes()[start..index])?;
        match c {
            '"' => output.write_all(b"\\\"")?,
            '\\' => output.write_all(b"\\\\")?,
            '\x08' => output.write_all(b"\\b")?,
            '\x0c' => output.write_all(b"\\f")?,
            '\n' => output.write_all(b"\\n")?,
            '\r' => output.write_all(b"\\r")?,
            '\t' => output.write_all(b"\\t")?,
            _ => {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    write!(output, "\\u{unit:04x}")?;
                }
            }
        }
        start = index + c.len_utf8();
    }
    output.write_all(&value.as_bytes()[start..])?;
    output.write_all(b"\"")
}
