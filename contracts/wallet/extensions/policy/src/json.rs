//! Strict decoding of function call arguments for policies.

use core::fmt;

use rhai::{Array, Dynamic, INT, Map};
use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};

/// Decodes function call arguments into the `args` constant of a policy.
///
/// Returns an object map only if `args` is a JSON object that every JSON
/// parser reads the same way, i.e. it has no duplicate keys, no floats and
/// no integers outside `i64`. Anything else becomes unit, so that a
/// policy inspecting such arguments fails instead of validating a value
/// that the target contract might read differently.
pub fn parse_args(args: &[u8]) -> Dynamic {
    serde_json::from_slice(args)
        .ok()
        .map(|Value(value)| value)
        .filter(Dynamic::is_map)
        .unwrap_or(Dynamic::UNIT)
}

struct Value(Dynamic);

impl<'de> Deserialize<'de> for Value {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(ValueVisitor)
    }
}

struct ValueVisitor;

impl<'de> Visitor<'de> for ValueVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value without floats, large integers or duplicate keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value(Dynamic::from_bool(v)))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Value(Dynamic::from_int(v)))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
    where
        E: Error,
    {
        INT::try_from(v)
            .map(|v| Value(Dynamic::from_int(v)))
            .map_err(E::custom)
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Value(v.into()))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value(Dynamic::UNIT))
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut array = Array::new();
        while let Some(Value(value)) = seq.next_element()? {
            array.push(value);
        }
        Ok(Value(Dynamic::from_array(array)))
    }

    fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut map = Map::new();
        while let Some((key, Value(value))) = access.next_entry::<String, Value>()? {
            if map.insert(key.into(), value).is_some() {
                return Err(A::Error::custom("duplicate key"));
            }
        }
        Ok(Value(Dynamic::from_map(map)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object() {
        let args = parse_args(
            br#"{"receiver_id":"bob.near","amount":"100","n":-7,"ok":true,"memo":null,"list":[1,{"a":"b"}]}"#,
        );
        let map = args.as_map_ref().unwrap();

        assert_eq!(
            map["receiver_id"].clone().into_string().unwrap(),
            "bob.near"
        );
        assert_eq!(map["amount"].clone().into_string().unwrap(), "100");
        assert_eq!(map["n"].as_int().unwrap(), -7);
        assert!(map["ok"].as_bool().unwrap());
        assert!(map["memo"].is_unit());

        let list = map["list"].as_array_ref().unwrap();
        assert_eq!(list[0].as_int().unwrap(), 1);
        assert_eq!(
            list[1].as_map_ref().unwrap()["a"]
                .clone()
                .into_string()
                .unwrap(),
            "b"
        );
    }

    #[test]
    fn not_a_strict_json_object() {
        for args in [
            // empty and non-JSON arguments, e.g. borsh
            &b""[..],
            &[0x00, 0x01, 0x02],
            // top-level value is not an object
            br"[1,2]",
            br#""text""#,
            b"1",
            b"null",
            // trailing data
            br#"{"a":1} {"a":2}"#,
            br#"{"a":1}x"#,
            // duplicate keys, also when escaped and when nested
            br#"{"amount":"1","amount":"1000"}"#,
            br#"{"amount":"1","\u0061mount":"1000"}"#,
            br#"{"a":{"b":1,"b":2}}"#,
            // floats and integers outside of `i64`
            br#"{"a":1.5}"#,
            br#"{"a":1e3}"#,
            br#"{"a":9223372036854775808}"#,
            br#"{"a":[1,2.0]}"#,
            // not JSON, though some lenient parsers accept it
            br"{'a':1}",
            br#"{"a":1,}"#,
            br#"{"a":1 /* comment */}"#,
        ] {
            assert!(
                parse_args(args).is_unit(),
                "{}",
                String::from_utf8_lossy(args)
            );
        }
    }

    #[test]
    fn integer_bounds() {
        let args = parse_args(br#"{"max":9223372036854775807,"min":-9223372036854775808}"#);
        let map = args.as_map_ref().unwrap();

        assert_eq!(map["max"].as_int().unwrap(), INT::MAX);
        assert_eq!(map["min"].as_int().unwrap(), INT::MIN);
    }
}
