//! RSA public keys, for the RS256 tokens that identity providers sign.
//!
//! Identity providers sign with RSA far more often than with anything else:
//! Microsoft Entra ID signs its tokens with RS256 only, and Okta and Keycloak
//! sign with it by default. ADR 0004 therefore admits RSA for one job, and
//! this module does that job and no other: it checks an RS256 signature that
//! an identity provider made, under a key that configuration pins. It has no
//! RSA private key, no signing, no encryption and no PSS. The product's own
//! keys stay ES256 and Ed25519 ([`crate::sig`]).
//!
//! # What a key must be
//!
//! [`RsaPublicKey`] checks the key when it is built, so a bad key in
//! configuration fails when the configuration is loaded, not at the first
//! token. It refuses:
//!
//! * a modulus shorter than 2048 bits, as ADR 0004 requires, or longer than
//!   4096 bits. No identity provider this product names uses a longer key,
//!   and the bound caps the work one verification costs;
//! * a modulus written with a leading zero byte. RFC 7518 section 6.3.1.1
//!   requires the shortest encoding, so one key has one spelling and one
//!   RFC 7638 thumbprint;
//! * an even modulus, which is not the product of two odd primes;
//! * any public exponent but 65537. Every identity provider this product
//!   names publishes 65537 (`AQAB` in a JWK). A small exponent is where
//!   forgeries against a lax PKCS #1 v1.5 check start, and refusing every
//!   other value costs nothing.
//!
//! # The scheme
//!
//! RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017 section 8.2), which JOSE calls
//! `RS256` (RFC 7518 section 3.3). The check itself is AWS-LC's. This module
//! adds the key checks above and requires a signature exactly as long as the
//! modulus, so a signature with a byte added or removed is refused before the
//! library sees it.
//!
//! Unlike ECDSA, PKCS #1 v1.5 signatures are deterministic: one key and one
//! message give one signature. That does not make the signature an
//! identifier. Identify a signed object by a digest of the bytes signed, as
//! for every other algorithm here.

use std::fmt;
use std::hash::{Hash, Hasher};

use aws_lc_rs::signature as lc;
use serde::Deserialize;
use serde::de::value::MapAccessDeserializer;
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
use tatarus_core::KeyId;

use crate::b64::{b64url_decode_strict, b64url_encode};
use crate::digest::sha256;
use crate::sig::{JwkError, KeyError, SignatureError};

/// The shortest modulus accepted, in bits (ADR 0004).
pub const MIN_MODULUS_BITS: usize = 2048;

/// The longest modulus accepted, in bits.
pub const MAX_MODULUS_BITS: usize = 4096;

/// The one public exponent accepted: 65537, big-endian, without leading
/// zeros.
const EXPONENT_65537: [u8; 3] = [0x01, 0x00, 0x01];

/// The longest JWK text [`RsaPublicKey::from_jwk`] will parse. A 4096-bit
/// key's JWK is under 800 bytes; the room is for members such as a
/// certificate chain that some identity providers attach and this module
/// ignores. The same limit as for the other key types.
const MAX_JWK_LEN: usize = 16 * 1024;

/// The longest base64url text of a modulus: 4096 bits are 512 bytes, which
/// are 683 characters unpadded.
const MAX_MODULUS_TEXT_LEN: usize = 683;

/// The longest base64url text of an exponent this module could accept, with
/// room for a few leading zero bytes so that such a value is reported as an
/// encoding error rather than a syntax error.
const MAX_EXPONENT_TEXT_LEN: usize = 16;

/// An RSA public key for checking RS256 signatures.
///
/// A value of this type is a well-formed key that passed the checks in the
/// [module documentation](self). Whether it is *trusted* is a question only
/// the caller can answer, by where the key came from: for an identity
/// provider, the configuration that pins it.
///
/// `Debug` prints the size and the thumbprint. Equality and hashing are by
/// the modulus, because the exponent is always 65537.
#[derive(Clone)]
pub struct RsaPublicKey {
    /// Big-endian, without leading zeros.
    modulus: Box<[u8]>,
    /// The key in the form AWS-LC verifies with, parsed once.
    parsed: lc::ParsedPublicKey,
    /// The RFC 7638 thumbprint, computed when the key is built so that
    /// reading it cannot fail.
    key_id: KeyId,
}

impl RsaPublicKey {
    /// Builds a key from its modulus and public exponent, each big-endian
    /// without leading zero bytes, as a JWK carries them in `n` and `e`.
    ///
    /// # Errors
    /// Returns [`KeyError::InvalidLength`] for a modulus outside 2048 to 4096
    /// bits, [`KeyError::InvalidEncoding`] for a value with a leading zero
    /// byte, an even modulus or an exponent other than 65537, and
    /// [`KeyError::Internal`] if the library refuses a key these checks
    /// accepted.
    pub fn from_components(modulus: &[u8], exponent: &[u8]) -> Result<Self, KeyError> {
        let (first, _) = modulus.split_first().ok_or(KeyError::InvalidLength)?;
        if *first == 0 {
            return Err(KeyError::InvalidEncoding);
        }
        let bits = significant_bits(modulus);
        if !(MIN_MODULUS_BITS..=MAX_MODULUS_BITS).contains(&bits) {
            return Err(KeyError::InvalidLength);
        }
        if modulus.last().is_none_or(|last| last & 1 == 0) {
            return Err(KeyError::InvalidEncoding);
        }
        if exponent != EXPONENT_65537 {
            return Err(KeyError::InvalidEncoding);
        }
        let parsed = lc::RsaPublicKeyComponents {
            n: modulus,
            e: exponent,
        }
        .to_parsed_public_key(&lc::RSA_PKCS1_2048_8192_SHA256)
        .map_err(|_| KeyError::Internal)?;
        let key_id = thumbprint(modulus)?;
        Ok(Self {
            modulus: modulus.into(),
            parsed,
            key_id,
        })
    }

    /// Parses a key from the JSON text of a JWK (RFC 7517, RFC 7518 section
    /// 6.3): `{"kty":"RSA","n":..,"e":..}`.
    ///
    /// Refused are: a JWK with any private member (`d`, `p`, `q`, `dp`, `dq`,
    /// `qi`, `oth`, or `k`), a `kty` other than `RSA`, an `alg` other than
    /// `RS256`, a `use` other than `sig`, the members of an elliptic-curve
    /// key (`crv`, `x`, `y`), a named member given twice or with a value that
    /// is not a string, `n` or `e` that is not canonical unpadded base64url,
    /// and text over 16 KiB. The checks of
    /// [`RsaPublicKey::from_components`] then apply. Members this module
    /// does not know (`kid`, `x5c`, `key_ops` and so on) are ignored, as
    /// RFC 7517 section 4 requires; `kid` in particular is not this key's
    /// identifier, which is its thumbprint.
    ///
    /// Give this function the bytes as they arrived: parsing into a generic
    /// JSON value and serialising it again keeps only the last of two
    /// duplicate members, which hides the duplicate from the check here.
    ///
    /// # Errors
    /// Returns [`KeyError::Jwk`] for a JWK that is refused, and the errors of
    /// [`RsaPublicKey::from_components`] for a key that is not acceptable.
    pub fn from_jwk(json: &[u8]) -> Result<Self, KeyError> {
        if json.len() > MAX_JWK_LEN {
            return Err(JwkError::Syntax.into());
        }
        let mut parser = serde_json::Deserializer::from_slice(json);
        let raw = RawRsaJwk::from_object(&mut parser).map_err(|_| JwkError::Syntax)?;
        parser.end().map_err(|_| JwkError::Syntax)?;
        raw.into_key()
    }

    /// The size of the modulus in bits.
    #[must_use]
    pub fn modulus_bits(&self) -> usize {
        significant_bits(&self.modulus)
    }

    /// The modulus, big-endian, without leading zeros.
    #[must_use]
    pub fn modulus(&self) -> &[u8] {
        &self.modulus
    }

    /// The identifier of this key: its RFC 7638 JWK thumbprint with SHA-256,
    /// as unpadded base64url (43 characters). It identifies the key and says
    /// nothing about whether the key is trusted.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.key_id.clone()
    }

    /// The key as a JWK in the canonical form of RFC 7638: `e`, `kty` and
    /// `n`, in that order, with no whitespace. The SHA-256 digest of this
    /// text is the thumbprint.
    #[must_use]
    pub fn to_jwk(&self) -> String {
        canonical_jwk(&self.modulus)
    }

    /// Checks that `signature` is an RS256 signature of `message` under this
    /// key.
    ///
    /// # Errors
    /// Returns [`SignatureError::InvalidLength`] for a signature that is not
    /// exactly as long as the modulus, and [`SignatureError::Invalid`] when it
    /// does not verify.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SignatureError> {
        if signature.len() != self.modulus.len() {
            return Err(SignatureError::InvalidLength);
        }
        self.parsed
            .verify_sig(message, signature)
            .map_err(|_| SignatureError::Invalid)
    }
}

impl PartialEq for RsaPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.modulus == other.modulus
    }
}

impl Eq for RsaPublicKey {}

impl Hash for RsaPublicKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.modulus.hash(state);
    }
}

impl fmt::Debug for RsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RsaPublicKey")
            .field("algorithm", &"RS256")
            .field("modulus_bits", &self.modulus_bits())
            .field("key_id", &self.key_id.as_str())
            .finish()
    }
}

/// The number of bits from the most significant set bit of a big-endian
/// number to its end. The caller has refused a leading zero byte.
fn significant_bits(be: &[u8]) -> usize {
    let Some(first) = be.first() else {
        return 0;
    };
    let leading = usize::try_from(first.leading_zeros()).unwrap_or(8);
    be.len().saturating_mul(8).saturating_sub(leading)
}

/// The canonical JWK text of RFC 7638 section 3.2 for an RSA key whose
/// exponent is 65537. The members are fixed names and base64url text, none of
/// which needs escaping, so the text is assembled directly.
fn canonical_jwk(modulus: &[u8]) -> String {
    format!(
        r#"{{"e":"AQAB","kty":"RSA","n":"{}"}}"#,
        b64url_encode(modulus)
    )
}

fn thumbprint(modulus: &[u8]) -> Result<KeyId, KeyError> {
    let digest = sha256(canonical_jwk(modulus).as_bytes());
    // 43 characters of base64url are always a valid key identifier, so this
    // does not fail; the error is mapped instead of unwrapped.
    KeyId::parse(&b64url_encode(digest.as_bytes())).map_err(|_| KeyError::Internal)
}

/// An RSA JWK as it arrives, before any of it is believed.
///
/// Only the members this module acts on are named. A named member that
/// appears twice is refused by the derived parser, so two readers cannot
/// disagree about which value counts.
#[derive(Deserialize)]
struct RawRsaJwk {
    #[serde(default, deserialize_with = "string_member")]
    kty: Option<String>,
    #[serde(default, deserialize_with = "string_member")]
    n: Option<String>,
    #[serde(default, deserialize_with = "string_member")]
    e: Option<String>,
    #[serde(default, deserialize_with = "string_member")]
    alg: Option<String>,
    #[serde(default, rename = "use", deserialize_with = "string_member")]
    public_key_use: Option<String>,
    // Members of an elliptic-curve key, which have no place here.
    #[serde(default, deserialize_with = "present")]
    crv: bool,
    #[serde(default, deserialize_with = "present")]
    x: bool,
    #[serde(default, deserialize_with = "present")]
    y: bool,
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

impl RawRsaJwk {
    /// Reads the members from a JSON object and from nothing else. A derived
    /// `Deserialize` for a struct also accepts a JSON array and fills the
    /// members by position; asking for a map makes every other shape a
    /// syntax error.
    fn from_object<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor;

        impl<'de> Visitor<'de> for ObjectVisitor {
            type Value = RawRsaJwk;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an RSA JWK object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<RawRsaJwk, A::Error> {
                RawRsaJwk::deserialize(MapAccessDeserializer::new(map))
            }
        }

        deserializer.deserialize_map(ObjectVisitor)
    }

    fn into_key(self) -> Result<RsaPublicKey, KeyError> {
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
        if kty != "RSA" {
            return Err(JwkError::UnsupportedKeyType.into());
        }
        if let Some(alg) = &self.alg
            && alg != "RS256"
        {
            return Err(JwkError::AlgorithmMismatch.into());
        }
        for (member, present) in [("crv", self.crv), ("x", self.x), ("y", self.y)] {
            if present {
                return Err(JwkError::UnexpectedMember(member).into());
            }
        }
        let n = self.n.ok_or(JwkError::MissingMember("n"))?;
        let e = self.e.ok_or(JwkError::MissingMember("e"))?;
        let modulus = unsigned_integer(&n, MAX_MODULUS_TEXT_LEN)?;
        let exponent = unsigned_integer(&e, MAX_EXPONENT_TEXT_LEN)?;
        RsaPublicKey::from_components(&modulus, &exponent)
    }
}

/// Decodes a Base64urlUInt (RFC 7518 section 2): canonical unpadded
/// base64url. The length of the text is checked first, so an oversized
/// member is refused before it is decoded. A value too long to be a key this
/// module accepts is reported as a length error.
fn unsigned_integer(text: &str, max_text_len: usize) -> Result<Vec<u8>, KeyError> {
    if text.len() > max_text_len {
        return Err(KeyError::InvalidLength);
    }
    b64url_decode_strict(text).map_err(|_| KeyError::InvalidEncoding)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7638 section 3.1: an RSA JWK and its SHA-256 thumbprint. The
    // modulus is the RFC's text; the thumbprint below is the one the RFC
    // prints, and a test checks that this module computes the same value.
    const RFC7638_N: &str = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
    const RFC7638_THUMBPRINT: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

    fn rfc7638_jwk(extra: &str) -> String {
        format!(r#"{{"kty":"RSA","n":"{RFC7638_N}","e":"AQAB"{extra}}}"#)
    }

    #[test]
    fn computes_the_rfc_7638_thumbprint() {
        let key =
            RsaPublicKey::from_jwk(rfc7638_jwk(r#","alg":"RS256","kid":"2011-04-29""#).as_bytes())
                .unwrap();
        assert_eq!(key.key_id().as_str(), RFC7638_THUMBPRINT);
        assert_eq!(key.modulus_bits(), 2048);
        assert_eq!(
            key.to_jwk(),
            format!(r#"{{"e":"AQAB","kty":"RSA","n":"{RFC7638_N}"}}"#)
        );
        // The canonical form reads back as the same key.
        assert_eq!(
            RsaPublicKey::from_jwk(key.to_jwk().as_bytes()).unwrap(),
            key
        );
    }

    #[test]
    fn significant_bits_counts_from_the_top_set_bit() {
        assert_eq!(significant_bits(&[]), 0);
        assert_eq!(significant_bits(&[0x01]), 1);
        assert_eq!(significant_bits(&[0x80]), 8);
        assert_eq!(significant_bits(&[0x7f, 0x00]), 15);
        assert_eq!(significant_bits(&[0x80, 0x00]), 16);
    }

    #[test]
    fn debug_shows_size_and_thumbprint_only() {
        let key = RsaPublicKey::from_jwk(rfc7638_jwk("").as_bytes()).unwrap();
        let text = format!("{key:?}");
        assert!(text.contains("RS256"), "{text}");
        assert!(text.contains("2048"), "{text}");
        assert!(text.contains(RFC7638_THUMBPRINT), "{text}");
        assert!(!text.contains(&RFC7638_N[..20]), "{text}");
    }
}
