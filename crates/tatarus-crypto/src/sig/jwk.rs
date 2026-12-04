//! JWK encoding of public keys (RFC 7517, RFC 7518 section 6.2, RFC 8037).

use std::fmt;

use serde::de::value::MapAccessDeserializer;
use serde::de::{Deserializer, Error as _, IgnoredAny, MapAccess, Visitor};
use serde::ser::{SerializeStruct, Serializer};
use serde::{Deserialize, Serialize};

use super::{JwkError, KeyError, PublicKey, SignatureAlgorithm};
use crate::b64::b64url_decode_strict;

/// The longest JWK text [`PublicKey::from_jwk`] will parse. A bare public key
/// is under 200 bytes; the room is for members such as a certificate chain
/// that some issuers attach and this crate ignores.
const MAX_JWK_LEN: usize = 16 * 1024;

/// Characters in the unpadded base64url encoding of 32 bytes.
const COORDINATE_TEXT_LEN: usize = 43;

/// A JWK as it arrives, before any of it is believed.
///
/// Only the members this crate acts on are named. Other members (`kid`,
/// `key_ops`, `x5c` and so on) are ignored, as RFC 7517 section 4 requires.
/// A named member that appears twice is refused by the derived parser, so
/// two readers cannot disagree about which value counts.
#[derive(Deserialize)]
struct RawJwk {
    #[serde(default, deserialize_with = "string_member")]
    kty: Option<String>,
    #[serde(default, deserialize_with = "string_member")]
    crv: Option<String>,
    #[serde(default, deserialize_with = "string_member")]
    x: Option<String>,
    #[serde(default, deserialize_with = "string_member")]
    y: Option<String>,
    #[serde(default, deserialize_with = "string_member")]
    alg: Option<String>,
    #[serde(default, rename = "use", deserialize_with = "string_member")]
    public_key_use: Option<String>,
    // The private-key members of every key type RFC 7518 defines. Their
    // values are skipped without being stored.
    #[serde(default, deserialize_with = "present")]
    d: bool,
    #[serde(default, deserialize_with = "present")]
    p: bool,
    #[serde(default, deserialize_with = "present")]
    q: bool,
    #[serde(default, deserialize_with = "present")]
    dp: bool,
    #[serde(default, deserialize_with = "present")]
    dq: bool,
    #[serde(default, deserialize_with = "present")]
    qi: bool,
    #[serde(default, deserialize_with = "present")]
    oth: bool,
    #[serde(default, deserialize_with = "present")]
    k: bool,
}

/// A member that must be a string when present. `null` is not a string.
fn string_member<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

/// Records that a member is present, whatever its value, and drops the value.
fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    IgnoredAny::deserialize(deserializer).map(|_| true)
}

impl RawJwk {
    /// Reads the members from a JSON object and from nothing else.
    ///
    /// A derived `Deserialize` for a struct also accepts a JSON array and
    /// fills the members by position, so `["EC","P-256",x,y]` would be read
    /// as a key. A JWK is an object (RFC 7517 section 4); asking for a map
    /// makes every other shape a syntax error.
    fn from_object<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor;

        impl<'de> Visitor<'de> for ObjectVisitor {
            type Value = RawJwk;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JWK object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<RawJwk, A::Error> {
                RawJwk::deserialize(MapAccessDeserializer::new(map))
            }
        }

        deserializer.deserialize_map(ObjectVisitor)
    }

    fn into_public_key(self) -> Result<PublicKey, KeyError> {
        // Checked before anything else, so a private key is reported as one
        // even when the rest of the JWK is unusable.
        let private = [
            self.d, self.p, self.q, self.dp, self.dq, self.qi, self.oth, self.k,
        ];
        if private.contains(&true) {
            return Err(JwkError::PrivateKey.into());
        }
        if let Some(public_key_use) = &self.public_key_use
            && public_key_use != "sig"
        {
            return Err(JwkError::UseMismatch.into());
        }
        let kty = self.kty.ok_or(JwkError::MissingMember("kty"))?;
        match kty.as_str() {
            "EC" => {
                let crv = self.crv.ok_or(JwkError::MissingMember("crv"))?;
                if crv != "P-256" {
                    return Err(JwkError::UnsupportedCurve.into());
                }
                if let Some(alg) = &self.alg
                    && alg != "ES256"
                {
                    return Err(JwkError::AlgorithmMismatch.into());
                }
                let x = coordinate(self.x.ok_or(JwkError::MissingMember("x"))?.as_str())?;
                let y = coordinate(self.y.ok_or(JwkError::MissingMember("y"))?.as_str())?;
                let mut sec1 = Vec::with_capacity(65);
                sec1.push(0x04);
                sec1.extend_from_slice(&x);
                sec1.extend_from_slice(&y);
                PublicKey::from_bytes(SignatureAlgorithm::Es256, &sec1)
            }
            "OKP" => {
                let crv = self.crv.ok_or(JwkError::MissingMember("crv"))?;
                if crv != "Ed25519" {
                    return Err(JwkError::UnsupportedCurve.into());
                }
                // RFC 8037 names the algorithm "EdDSA"; the fully-specified
                // name "Ed25519" was registered later. Both mean this key.
                if let Some(alg) = &self.alg
                    && alg != "EdDSA"
                    && alg != "Ed25519"
                {
                    return Err(JwkError::AlgorithmMismatch.into());
                }
                if self.y.is_some() {
                    return Err(JwkError::UnexpectedMember("y").into());
                }
                let x = coordinate(self.x.ok_or(JwkError::MissingMember("x"))?.as_str())?;
                PublicKey::from_bytes(SignatureAlgorithm::Ed25519, &x)
            }
            _ => Err(JwkError::UnsupportedKeyType.into()),
        }
    }
}

/// Decodes a coordinate: exactly 32 bytes as 43 characters of unpadded,
/// canonical base64url. The length is checked first so that an oversized
/// member is refused before it is decoded.
fn coordinate(text: &str) -> Result<Vec<u8>, JwkError> {
    if text.len() != COORDINATE_TEXT_LEN {
        return Err(JwkError::InvalidCoordinate);
    }
    let bytes = b64url_decode_strict(text).map_err(|_| JwkError::InvalidCoordinate)?;
    if bytes.len() != 32 {
        return Err(JwkError::InvalidCoordinate);
    }
    Ok(bytes)
}

impl PublicKey {
    /// Parses a public key from the JSON text of a JWK.
    ///
    /// Accepted are `{"kty":"EC","crv":"P-256","x":..,"y":..}` and
    /// `{"kty":"OKP","crv":"Ed25519","x":..}`, with the coordinates as 32
    /// bytes of unpadded canonical base64url. The same checks as
    /// [`PublicKey::from_bytes`] then apply.
    ///
    /// Refused are: a JWK with the private member `d` (or any other private
    /// member), any other `kty` or `crv`, an `alg` that names another
    /// algorithm, a `use` other than `sig`, a `y` on an Ed25519 key, a named
    /// member given twice or with a non-string value, and text over 16 KiB.
    /// Members this crate does not know are ignored; `key_ops` is not
    /// interpreted.
    ///
    /// Give this function the bytes as they arrived. Parsing into a generic
    /// JSON value first and serialising that again silently keeps only the
    /// last of two duplicate members, which hides the duplicate from the
    /// check here.
    ///
    /// # Errors
    /// Returns [`KeyError::Jwk`] for a JWK that is refused, and the other
    /// [`KeyError`] values for a key that is not valid.
    pub fn from_jwk(json: &[u8]) -> Result<Self, KeyError> {
        if json.len() > MAX_JWK_LEN {
            return Err(JwkError::Syntax.into());
        }
        let mut parser = serde_json::Deserializer::from_slice(json);
        let raw = RawJwk::from_object(&mut parser).map_err(|_| JwkError::Syntax)?;
        // Text after the object is a syntax error, as for `from_slice`.
        parser.end().map_err(|_| JwkError::Syntax)?;
        raw.into_public_key()
    }
}

impl Serialize for PublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let (crv, kty, x, y) = self.jwk_members();
        let len = if y.is_some() { 4 } else { 3 };
        let mut jwk = serializer.serialize_struct("Jwk", len)?;
        jwk.serialize_field("crv", crv)?;
        jwk.serialize_field("kty", kty)?;
        jwk.serialize_field("x", &x)?;
        if let Some(y) = &y {
            jwk.serialize_field("y", y)?;
        }
        jwk.end()
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    /// Reads a JWK object with the same checks as [`PublicKey::from_jwk`],
    /// except the size limit, which belongs to whoever reads the enclosing
    /// document.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        RawJwk::from_object(deserializer)?
            .into_public_key()
            .map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::super::SigningKey;
    use super::super::testkeys::*;
    use super::*;

    fn jwk_error(json: &str) -> JwkError {
        let error = PublicKey::from_jwk(json.as_bytes()).unwrap_err();
        let KeyError::Jwk(jwk_error) = error else {
            panic!("expected a JWK error, got {error:?}");
        };
        jwk_error
    }

    #[test]
    fn parses_the_canonical_form_of_both_key_types() {
        let p256 = PublicKey::from_jwk(P256_JWK.as_bytes()).unwrap();
        assert_eq!(p256.algorithm(), SignatureAlgorithm::Es256);
        assert_eq!(hex::encode(p256.as_bytes()), P256_POINT);
        assert_eq!(p256.key_id().as_str(), P256_THUMBPRINT);

        let ed = PublicKey::from_jwk(ED_JWK.as_bytes()).unwrap();
        assert_eq!(ed.algorithm(), SignatureAlgorithm::Ed25519);
        assert_eq!(hex::encode(ed.as_bytes()), ED_PUBLIC);
        assert_eq!(ed.key_id().as_str(), ED_THUMBPRINT);
    }

    #[test]
    fn member_order_whitespace_and_unknown_members_do_not_matter() {
        let json = format!(
            r#" {{ "y":"{P256_Y}", "kid":"anything", "x":"{P256_X}", "key_ops":["verify"],
                "x5c":["AAAA"], "kty":"EC", "use":"sig", "alg":"ES256", "crv":"P-256" }} "#
        );
        let key = PublicKey::from_jwk(json.as_bytes()).unwrap();
        assert_eq!(key.to_jwk(), P256_JWK);
    }

    #[test]
    fn serde_form_is_the_jwk_object() {
        for jwk in [P256_JWK, ED_JWK] {
            let key = PublicKey::from_jwk(jwk.as_bytes()).unwrap();
            assert_eq!(serde_json::to_string(&key).unwrap(), jwk);
            assert_eq!(serde_json::from_str::<PublicKey>(jwk).unwrap(), key);
            let value = serde_json::to_value(&key).unwrap();
            assert_eq!(serde_json::from_value::<PublicKey>(value).unwrap(), key);
        }
    }

    #[test]
    fn a_private_key_is_refused() {
        // RFC 7515 appendix A.3 private JWK: a real "d" for a real key.
        let rfc7515 = r#"{"kty":"EC","crv":"P-256",
            "x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
            "d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}"#;
        assert_eq!(jwk_error(rfc7515), JwkError::PrivateKey);
        // RFC 8037 appendix A.1 private JWK.
        let rfc8037 = r#"{"kty":"OKP","crv":"Ed25519",
            "d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
            "x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#;
        assert_eq!(jwk_error(rfc8037), JwkError::PrivateKey);
    }

    #[test]
    fn a_private_member_of_any_value_or_kind_is_refused() {
        for member in [
            r#""d":"""#,
            r#""d":null"#,
            r#""d":0"#,
            r#""d":{"nested":[1,2]}"#,
            r#""p":"AQAB""#,
            r#""q":"AQAB""#,
            r#""dp":"AQAB""#,
            r#""dq":"AQAB""#,
            r#""qi":"AQAB""#,
            r#""oth":[]"#,
            r#""k":"c2VjcmV0""#,
        ] {
            let json =
                format!(r#"{{"crv":"P-256","kty":"EC","x":"{P256_X}","y":"{P256_Y}",{member}}}"#);
            assert_eq!(jwk_error(&json), JwkError::PrivateKey, "{member}");
        }
        // Also when nothing else in the JWK is usable.
        assert_eq!(
            jwk_error(r#"{"kty":"oct","k":"c2VjcmV0"}"#),
            JwkError::PrivateKey
        );
        assert_eq!(jwk_error(r#"{"d":"AA"}"#), JwkError::PrivateKey);
    }

    #[test]
    fn unknown_key_types_are_refused() {
        for kty in ["RSA", "oct", "ec", "okp", "EC ", "", "AKP"] {
            let json = format!(r#"{{"crv":"P-256","kty":"{kty}","x":"{P256_X}","y":"{P256_Y}"}}"#);
            assert_eq!(jwk_error(&json), JwkError::UnsupportedKeyType, "{kty:?}");
        }
        assert_eq!(
            jwk_error(r#"{"kty":"RSA","n":"AQAB","e":"AQAB"}"#),
            JwkError::UnsupportedKeyType
        );
    }

    #[test]
    fn unknown_curves_are_refused() {
        for crv in [
            "P-384",
            "P-521",
            "secp256k1",
            "p-256",
            "Ed25519",
            "X25519",
            "",
        ] {
            let json = format!(r#"{{"crv":"{crv}","kty":"EC","x":"{P256_X}","y":"{P256_Y}"}}"#);
            assert_eq!(jwk_error(&json), JwkError::UnsupportedCurve, "{crv:?}");
        }
        for crv in ["Ed448", "X25519", "X448", "P-256", "ed25519", ""] {
            let json = format!(
                r#"{{"crv":"{crv}","kty":"OKP","x":"gJeYQg12fEeeH73LksXorVlpKsZ5Z8aGwHWpmO02BNE"}}"#
            );
            assert_eq!(jwk_error(&json), JwkError::UnsupportedCurve, "{crv:?}");
        }
    }

    #[test]
    fn missing_members_are_named() {
        assert_eq!(jwk_error("{}"), JwkError::MissingMember("kty"));
        assert_eq!(jwk_error(r#"{"kty":"EC"}"#), JwkError::MissingMember("crv"));
        assert_eq!(
            jwk_error(r#"{"kty":"OKP"}"#),
            JwkError::MissingMember("crv")
        );
        assert_eq!(
            jwk_error(r#"{"kty":"EC","crv":"P-256"}"#),
            JwkError::MissingMember("x")
        );
        assert_eq!(
            jwk_error(&format!(r#"{{"kty":"EC","crv":"P-256","x":"{P256_X}"}}"#)),
            JwkError::MissingMember("y")
        );
        assert_eq!(
            jwk_error(r#"{"kty":"OKP","crv":"Ed25519"}"#),
            JwkError::MissingMember("x")
        );
    }

    #[test]
    fn an_off_curve_p256_point_is_refused() {
        // The x of the test key with the y of the RFC 7515 key.
        let json = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{P256_X}","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}}"#
        );
        assert_eq!(
            PublicKey::from_jwk(json.as_bytes()).unwrap_err(),
            KeyError::NotOnCurve
        );
        let zero = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let json = format!(r#"{{"crv":"P-256","kty":"EC","x":"{zero}","y":"{zero}"}}"#);
        assert_eq!(
            PublicKey::from_jwk(json.as_bytes()).unwrap_err(),
            KeyError::NotOnCurve
        );
    }

    #[test]
    fn a_small_order_ed25519_key_is_refused() {
        let json =
            r#"{"crv":"Ed25519","kty":"OKP","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#;
        assert_eq!(
            PublicKey::from_jwk(json.as_bytes()).unwrap_err(),
            KeyError::WeakKey
        );
    }

    #[test]
    fn coordinates_must_be_32_bytes_of_canonical_unpadded_base64url() {
        let good_y = P256_Y;
        for x in [
            "",
            "AA",
            // 31 and 33 bytes.
            "OdIH9je1ytXD63DkIcWlQfQJISHsMUXj3SAnopZT5g",
            "OdIH9je1ytXD63DkIcWlQfQJISHsMUXj3SAnopZT5tAA",
            // Padded.
            "OdIH9je1ytXD63DkIcWlQfQJISHsMUXj3SAnopZT5tA=",
            // Standard alphabet ('+' for '-'); 43 characters.
            "OdIH9je1ytXD63DkIcWlQfQJISHsMUXj3SAnopZT5t+",
            // Non-zero trailing bits; 43 characters.
            "OdIH9je1ytXD63DkIcWlQfQJISHsMUXj3SAnopZT5tB",
            // Whitespace inside; 43 characters.
            "OdIH9je1ytXD63DkIcWlQfQJISHsMUXj3SAnopZT5 A",
        ] {
            let json = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{good_y}"}}"#);
            assert_eq!(jwk_error(&json), JwkError::InvalidCoordinate, "{x:?}");
            let json = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
            assert_eq!(jwk_error(&json), JwkError::InvalidCoordinate, "{x:?}");
        }
    }

    #[test]
    fn alg_and_use_must_agree_with_the_key() {
        let ec = |extra: &str| {
            format!(r#"{{"crv":"P-256","kty":"EC","x":"{P256_X}","y":"{P256_Y}",{extra}}}"#)
        };
        let okp = |extra: &str| {
            format!(
                r#"{{"crv":"Ed25519","kty":"OKP","x":"gJeYQg12fEeeH73LksXorVlpKsZ5Z8aGwHWpmO02BNE",{extra}}}"#
            )
        };
        PublicKey::from_jwk(ec(r#""alg":"ES256""#).as_bytes()).unwrap();
        PublicKey::from_jwk(okp(r#""alg":"EdDSA""#).as_bytes()).unwrap();
        PublicKey::from_jwk(okp(r#""alg":"Ed25519""#).as_bytes()).unwrap();
        PublicKey::from_jwk(ec(r#""use":"sig""#).as_bytes()).unwrap();
        for alg in ["ES384", "EdDSA", "HS256", "none", "ECDH-ES", "es256", ""] {
            assert_eq!(
                jwk_error(&ec(&format!(r#""alg":"{alg}""#))),
                JwkError::AlgorithmMismatch,
                "{alg:?}"
            );
        }
        for alg in ["ES256", "Ed448", "HS256", "none", "eddsa", ""] {
            assert_eq!(
                jwk_error(&okp(&format!(r#""alg":"{alg}""#))),
                JwkError::AlgorithmMismatch,
                "{alg:?}"
            );
        }
        assert_eq!(jwk_error(&ec(r#""use":"enc""#)), JwkError::UseMismatch);
        assert_eq!(jwk_error(&okp(r#""use":"enc""#)), JwkError::UseMismatch);
        assert_eq!(jwk_error(&ec(r#""use":"""#)), JwkError::UseMismatch);
    }

    #[test]
    fn an_okp_key_with_a_y_member_is_refused() {
        let json = format!(
            r#"{{"crv":"Ed25519","kty":"OKP","x":"gJeYQg12fEeeH73LksXorVlpKsZ5Z8aGwHWpmO02BNE","y":"{P256_Y}"}}"#
        );
        assert_eq!(jwk_error(&json), JwkError::UnexpectedMember("y"));
    }

    #[test]
    fn malformed_json_and_wrong_member_types_are_syntax_errors() {
        for json in [
            "",
            "null",
            "[]",
            // Positional members must not be read as a key.
            r#"["EC","P-256","OdIH9je1ytXD63DkIcWlQfQJISHsMUXj3SAnopZT5tA","XKk1nudb6C8hOPs1GA9CzlRM-YB9HoBBMz-OvIKeXUg"]"#,
            "\"EC\"",
            "{",
            r#"{"kty":"EC""#,
            r#"{"kty":null}"#,
            r#"{"kty":1}"#,
            r#"{"kty":["EC"]}"#,
            r#"{"kty":"EC","crv":"P-256","x":null,"y":null}"#,
            r#"{"kty":"EC","crv":"P-256","x":1,"y":2}"#,
            r#"{"kty":"EC","use":null}"#,
        ] {
            assert_eq!(jwk_error(json), JwkError::Syntax, "{json:?}");
        }
        assert_eq!(jwk_error(&format!("{P256_JWK} trailing")), JwkError::Syntax);
        assert_eq!(
            PublicKey::from_jwk(&[0xff, 0xfe]).unwrap_err(),
            KeyError::Jwk(JwkError::Syntax)
        );
    }

    #[test]
    fn a_duplicate_member_is_refused() {
        let json =
            format!(r#"{{"crv":"P-256","kty":"EC","kty":"EC","x":"{P256_X}","y":"{P256_Y}"}}"#);
        assert_eq!(jwk_error(&json), JwkError::Syntax);
        let json =
            format!(r#"{{"crv":"P-256","kty":"EC","x":"{P256_X}","x":"{P256_X}","y":"{P256_Y}"}}"#);
        assert_eq!(jwk_error(&json), JwkError::Syntax);
        let json =
            format!(r#"{{"crv":"P-256","kty":"EC","x":"{P256_X}","y":"{P256_Y}","d":1,"d":2}}"#);
        assert_eq!(jwk_error(&json), JwkError::Syntax);
    }

    #[test]
    fn oversize_text_is_refused_before_parsing() {
        let padding = " ".repeat(MAX_JWK_LEN);
        let json = format!("{padding}{P256_JWK}");
        assert_eq!(jwk_error(&json), JwkError::Syntax);
    }

    #[test]
    fn deserialize_reports_the_reason_without_echoing_input() {
        let json = r#"{"crv":"P-256","kty":"EC","x":"attacker-text","y":"attacker-text"}"#;
        let message = serde_json::from_str::<PublicKey>(json)
            .unwrap_err()
            .to_string();
        assert!(message.contains("coordinate"), "{message}");
        assert!(!message.contains("attacker-text"), "{message}");
        let json = r#"{"kty":"EC","d":"private-material"}"#;
        let message = serde_json::from_str::<PublicKey>(json)
            .unwrap_err()
            .to_string();
        assert!(message.contains("private key material"), "{message}");
        assert!(!message.contains("private-material"), "{message}");
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(24))]
        #[test]
        fn generated_keys_round_trip_through_every_encoding(ed25519 in any::<bool>()) {
            let algorithm = if ed25519 {
                SignatureAlgorithm::Ed25519
            } else {
                SignatureAlgorithm::Es256
            };
            let key = SigningKey::generate(algorithm).unwrap().public_key();
            let from_jwk = PublicKey::from_jwk(key.to_jwk().as_bytes()).unwrap();
            prop_assert_eq!(&from_jwk, &key);
            let from_serde: PublicKey =
                serde_json::from_str(&serde_json::to_string(&key).unwrap()).unwrap();
            prop_assert_eq!(&from_serde, &key);
            let from_spki = PublicKey::from_spki_der(&key.to_spki_der()).unwrap();
            prop_assert_eq!(&from_spki, &key);
            let from_raw = PublicKey::from_bytes(algorithm, key.as_bytes()).unwrap();
            prop_assert_eq!(from_raw.key_id(), key.key_id());
        }
    }
}
