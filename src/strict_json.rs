use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use crate::error::{DdpError, Result};

pub const MAX_BODY_JSON_BYTES: usize = 1024 * 1024; // 1 MiB
pub const MAX_JSON_DEPTH: usize = 32;

/// Strictly parse UTF-8 JSON per Spec 02 §2:
/// - length <= 1 MiB
/// - valid UTF-8
/// - nesting depth <= 32
/// - rejects duplicate object keys at every level
/// - rejects NaN/Infinity and lone UTF-16 surrogates (enforced by serde_json)
/// - rejects trailing non-whitespace tokens
pub fn parse_strict_json_object(bytes: &[u8]) -> Result<Value> {
    if bytes.len() > MAX_BODY_JSON_BYTES {
        return Err(DdpError::Layer2(format!(
            "body JSON length {} exceeds 1 MiB limit",
            bytes.len()
        )));
    }
    let s = std::str::from_utf8(bytes)
        .map_err(|e| DdpError::Layer2(format!("body is not valid UTF-8: {e}")))?;

    let mut de = serde_json::Deserializer::from_str(s);
    // Disable serde_json's default 128 recursion limit in favor of our exact 32-depth guard.
    let val = StrictValueSeed { depth: 0 }
        .deserialize(&mut de)
        .map_err(|e| DdpError::Layer2(format!("strict JSON parse failed: {e}")))?;
    de.end()
        .map_err(|e| DdpError::Layer2(format!("trailing characters in JSON: {e}")))?;

    if !val.is_object() {
        return Err(DdpError::Layer2("body JSON root must be an object".into()));
    }
    Ok(val)
}

struct StrictValueSeed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for StrictValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictValueVisitor { depth: self.depth })
    }
}

struct StrictValueVisitor {
    depth: usize,
}

impl<'de> Visitor<'de> for StrictValueVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a strict JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> std::result::Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> std::result::Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> std::result::Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> std::result::Result<Value, E>
    where
        E: de::Error,
    {
        if !v.is_finite() {
            return Err(E::custom("non-finite float rejected"));
        }
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite float rejected"))
    }

    fn visit_str<E>(self, v: &str) -> std::result::Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> std::result::Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let next_depth = self.depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            return Err(de::Error::custom(format!(
                "JSON nesting depth exceeds {MAX_JSON_DEPTH}"
            )));
        }
        let mut vec = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictValueSeed { depth: next_depth })? {
            vec.push(elem);
        }
        Ok(Value::Array(vec))
    }

    fn visit_map<A>(self, mut map: A) -> std::result::Result<Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let next_depth = self.depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            return Err(de::Error::custom(format!(
                "JSON nesting depth exceeds {MAX_JSON_DEPTH}"
            )));
        }
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            match out.entry(k) {
                serde_json::map::Entry::Occupied(occ) => {
                    return Err(de::Error::custom(format!(
                        "duplicate JSON key: {}",
                        occ.key()
                    )));
                }
                serde_json::map::Entry::Vacant(vac) => {
                    let v = map.next_value_seed(StrictValueSeed { depth: next_depth })?;
                    vac.insert(v);
                }
            }
        }
        Ok(Value::Object(out))
    }
}

