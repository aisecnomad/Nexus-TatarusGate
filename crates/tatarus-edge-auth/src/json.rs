//! Reading JSON strictly: one object, each named member once, and typed
//! members that refuse every other type (`null` is not a string).

use std::fmt;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::value::MapAccessDeserializer;
use serde::de::{DeserializeOwned, Deserializer, Error as _, MapAccess, Visitor};

/// Reads `bytes` as one JSON object into `T`, refusing every other shape and
/// any text after the object. A derived `Deserialize` refuses a named member
/// given twice; a derived struct alone would also accept a JSON array and
/// fill its fields by position, which asking for a map prevents.
pub(crate) fn parse_object<T: DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    let mut parser = serde_json::Deserializer::from_slice(bytes);
    let value = object(&mut parser).ok()?;
    parser.end().ok()?;
    Some(value)
}

/// Reads a JSON object, and nothing else, into `T`.
pub(crate) fn object<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    struct ObjectOnly<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectOnly<T> {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(ObjectOnly(PhantomData))
}

/// A member that must be a string when present.
pub(crate) fn string_member<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

/// The largest magnitude of a NumericDate read, in seconds: 2^53, the
/// largest integer every JSON reader holds exactly. Its milliseconds fit an
/// `i64`.
const MAX_NUMERIC_DATE: i64 = 1 << 53;

/// A member that must be an RFC 7519 NumericDate when present: a JSON number
/// of seconds since the epoch, which may have a fraction. The fraction is
/// dropped toward the past, so a fractional `exp` ends no later than it
/// says. Magnitudes over 2^53 are refused.
pub(crate) fn numeric_date_member<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<i64>, D::Error> {
    struct NumericDate;

    impl Visitor<'_> for NumericDate {
        type Value = i64;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a NumericDate")
        }

        fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<i64, E> {
            if (-MAX_NUMERIC_DATE..=MAX_NUMERIC_DATE).contains(&value) {
                Ok(value)
            } else {
                Err(E::custom("NumericDate out of range"))
            }
        }

        fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<i64, E> {
            i64::try_from(value)
                .map_err(|_| E::custom("NumericDate out of range"))
                .and_then(|value| self.visit_i64(value))
        }

        fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<i64, E> {
            // 2^53: below it every whole double is an integer that prints
            // exactly, so the text of its floor parses back unchanged.
            const LIMIT: f64 = 9_007_199_254_740_992.0;
            if !value.is_finite() || value.abs() >= LIMIT {
                return Err(E::custom("NumericDate out of range"));
            }
            format!("{:.0}", value.floor())
                .parse::<i64>()
                .map_err(|_| E::custom("NumericDate out of range"))
        }
    }

    deserializer.deserialize_any(NumericDate).map(Some)
}

/// A JSON string or an array of strings, as RFC 7519 allows for `aud`.
pub(crate) fn audience_member<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error> {
    struct Audience;

    impl<'de> Visitor<'de> for Audience {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string or an array of strings")
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Vec<String>, E> {
            Ok(vec![value.to_owned()])
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Vec<String>, A::Error> {
            let mut values = Vec::new();
            while let Some(value) = seq.next_element::<String>()? {
                if values.len() >= MAX_AUDIENCES {
                    return Err(A::Error::custom("too many audiences"));
                }
                values.push(value);
            }
            Ok(values)
        }
    }

    deserializer.deserialize_any(Audience).map(Some)
}

/// The most `aud` values read. One is accepted; the bound keeps a token
/// from making the reader collect an unbounded list first.
const MAX_AUDIENCES: usize = 16;

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    struct Dates {
        #[serde(default, deserialize_with = "numeric_date_member")]
        at: Option<i64>,
        #[serde(default, deserialize_with = "audience_member")]
        aud: Option<Vec<String>>,
    }

    fn at(json: &str) -> Option<Option<i64>> {
        parse_object::<Dates>(json.as_bytes()).map(|dates| dates.at)
    }

    fn aud(json: &str) -> Option<Option<Vec<String>>> {
        parse_object::<Dates>(json.as_bytes()).map(|dates| dates.aud)
    }

    #[test]
    fn numeric_dates_are_whole_seconds_toward_the_past() {
        assert_eq!(at(r#"{"at":1800000000}"#), Some(Some(1_800_000_000)));
        assert_eq!(at(r#"{"at":1800000000.9}"#), Some(Some(1_800_000_000)));
        assert_eq!(at(r#"{"at":-1.5}"#), Some(Some(-2)));
        assert_eq!(at(r#"{"at":9007199254740992}"#), Some(Some(1 << 53)));
        assert_eq!(at(r#"{"at":9007199254740993}"#), None);
        assert_eq!(at(r#"{"at":-9007199254740993}"#), None);
        assert_eq!(at(r#"{"at":1e300}"#), None);
        // Finite doubles at or past 2^53 are refused, though an i64 holds
        // them.
        assert_eq!(at(r#"{"at":1e16}"#), None);
        assert_eq!(at(r#"{"at":-1e16}"#), None);
        assert_eq!(at(r#"{"at":9007199254740992.0}"#), None);
        assert_eq!(
            at(r#"{"at":9007199254740991.0}"#),
            Some(Some(9_007_199_254_740_991))
        );
        assert_eq!(at(r#"{"at":18446744073709551615}"#), None);
        assert_eq!(at(r#"{"at":"1800000000"}"#), None);
        assert_eq!(at(r#"{"at":null}"#), None);
        assert_eq!(at(r#"{"at":1,"at":2}"#), None);
        assert_eq!(at("{}"), Some(None));
        assert_eq!(at("[1]"), None);
        assert_eq!(at("{} {}"), None);
    }

    #[test]
    fn an_audience_is_a_string_or_a_bounded_array_of_strings() {
        assert_eq!(aud(r#"{"aud":"a"}"#), Some(Some(vec!["a".to_owned()])));
        assert_eq!(
            aud(r#"{"aud":["a","b"]}"#),
            Some(Some(vec!["a".to_owned(), "b".to_owned()]))
        );
        assert_eq!(aud(r#"{"aud":[]}"#), Some(Some(Vec::new())));
        assert_eq!(aud(r#"{"aud":[1]}"#), None);
        assert_eq!(aud(r#"{"aud":null}"#), None);
        assert_eq!(aud(r#"{"aud":{"a":1}}"#), None);
        let many = format!(r#"{{"aud":[{}]}}"#, vec![r#""a""#; 17].join(","));
        assert_eq!(aud(&many), None);
        let sixteen = format!(r#"{{"aud":[{}]}}"#, vec![r#""a""#; 16].join(","));
        assert_eq!(aud(&sixteen).flatten().map(|values| values.len()), Some(16));
    }
}
