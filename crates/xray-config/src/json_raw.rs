//! JSON decoding that keeps the exact raw text of `h2Params` and XDrive templates.
//!
//! Go's `SplitHTTPConfig.H2Params` is a `json.RawMessage`: the outer config
//! decode keeps its complete bytes, including duplicate object keys, and only
//! the later `parseH2Params` interprets them. `serde_json::Value` collapses
//! duplicate keys, so the outer parser captures `h2Params` as a raw JSON
//! string (including its quotes for string values) instead.

use std::fmt;

use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;
use serde_json::{Map, Number, Value};

struct Preserved(Value);

struct PreservedVisitor {
    xdrive: bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for PreservedVisitor {
    type Value = Preserved;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Preserved, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for PreservedVisitor {
    type Value = Preserved;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(Preserved(Value::Bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(Preserved(Value::Number(Number::from(value))))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(Preserved(Value::Number(Number::from(value))))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E> {
        Ok(Preserved(
            Number::from_f64(value)
                .map(Value::Number)
                .unwrap_or(Value::Null),
        ))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Preserved(Value::String(value.to_owned())))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(Preserved(Value::String(value)))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Preserved(Value::Null))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Preserved(Value::Null))
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(element) = sequence.next_element::<Preserved>()? {
            values.push(element.0);
        }
        Ok(Preserved(Value::Array(values)))
    }

    fn visit_map<A>(self, mut object: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut map = Map::new();
        while let Some(key) = object.next_key::<String>()? {
            if key == "h2Params" || (self.xdrive && key == "template") {
                let raw: Box<RawValue> = object.next_value()?;
                map.insert(key, Value::String(raw.get().to_owned()));
            } else {
                let value = object.next_value_seed(PreservedVisitor {
                    xdrive: key == "xdriveSettings",
                })?;
                map.insert(key, value.0);
            }
        }
        Ok(Preserved(Value::Object(map)))
    }
}

impl<'de> Deserialize<'de> for Preserved {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(PreservedVisitor { xdrive: false })
    }
}

/// Decode a JSON document with each h2Params value and XDrive template stored as its raw text.
pub fn parse_json(raw: &str) -> Result<Value, serde_json::Error> {
    serde_json::from_str::<Preserved>(raw).map(|preserved| preserved.0)
}
