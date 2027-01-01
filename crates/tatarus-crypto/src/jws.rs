//! JWS compact serialisation (RFC 7515 section 7.1).
//!
//! This module moves bytes: it joins and splits the three segments, checks
//! their encoding and checks the signature. It reads the payload never, and
//! the header only in [`verify_compact_pinned`], and then only the `alg` and
//! `crit` members. Which key, which issuer, what expiry: those are decisions
//! for the caller, made on values this module has verified.
//!
//! # Why the algorithm cannot be confused
//!
//! The classic JWS attacks let the token choose how it is checked: an `alg`
//! of `none`, or `HS256` with the public key as the MAC key. Here the header
//! never chooses. [`verify_compact_pinned`] takes a [`PublicKey`], the key's own
//! algorithm is the only one tried, and the module has no MAC and no
//! unsigned mode. Once the signature has verified, the function also requires
//! the authenticated header to name the key's algorithm. A token whose header
//! lies about its algorithm is therefore refused here, as it is by a verifier
//! that honours the header, and the two cannot disagree about it. The check
//! that stops at the signature and does not read the header is private to
//! this crate, so no caller outside it can accept a token without the header
//! rule.
//!
//! A token an identity provider signed with RSA is checked by
//! [`verify_compact_rs256_pinned`] under an [`RsaPublicKey`], with the same
//! header policy. That is the only RSA path, and it has no unpinned form.
//!
//! # One spelling, and where it ends
//!
//! [`split_compact`] accepts a token only in its canonical spelling: three
//! non-empty segments of unpadded base64url with no stray bits and no
//! whitespace. A header and a payload therefore have one spelling each, and
//! the signed bytes (the first two segments and the dot between them) are the
//! same in every copy of a token.
//!
//! The signature has no such guarantee. An ES256 signature `(r, s)` verifies
//! together with `(r, n - s)`, where `n` is the order of the curve, so anyone
//! who has seen a token can write a second string that verifies for the same
//! header and payload, and [`verify_compact_pinned`] accepts both.
//! **The text of a token is not an identifier.** Do not key a replay cache, a
//! one-use check or a revocation list on the token, on its signature, or on a
//! hash of either: the second spelling is a token that the list has not seen.
//! Key it on [`VerifiedCompact::token_digest`], which covers the signed bytes
//! and the key that verified them, and so is the same for both spellings, or
//! on a claim that the issuer put in the payload, such as `jti`, held next to
//! the issuer. An RS256 or Ed25519 signature has one spelling, which the
//! backend enforces and a test here pins for Ed25519; the rule is the same for
//! every algorithm, so that a list does not depend on which one a token uses.

use std::collections::HashSet;
use std::fmt;

use serde::Deserialize;
use serde::de::{Deserializer, Error as _, MapAccess, Visitor};
use serde_json::Value;
use tatarus_core::{KeyId, Sha256Digest};
use zeroize::Zeroize;

pub use crate::b64::{
    Base64Error, b64_decode_strict, b64_encode, b64url_decode_strict, b64url_encode,
};
use crate::digest::sha256;
use crate::framing::frame_fields;
use crate::rsa::RsaPublicKey;
use crate::sig::{PublicKey, SignError, SignatureAlgorithm, SignatureError, Signer};

const MAX_HEADER_PARAMS: usize = 32;

/// Why a compact JWS could not be made, was malformed or did not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JwsError {
    /// The token is longer than the limit the caller set.
    #[error("the token is longer than the limit")]
    TooLong,
    /// The token does not have exactly three segments.
    #[error("the token does not have exactly three segments")]
    SegmentCount,
    /// A segment is empty. Unsigned tokens and detached payloads are not
    /// supported.
    #[error("a segment of the token is empty")]
    EmptySegment,
    /// A segment is not canonical unpadded base64url: it has padding,
    /// whitespace, a character of another alphabet or stray trailing bits.
    #[error("a segment of the token is not canonical unpadded base64url")]
    Encoding,
    /// The signature does not verify under the key.
    #[error("the token signature was not accepted: {0}")]
    Signature(#[from] SignatureError),
    /// The header is not one JSON object, or it repeats a member this module
    /// reads. Two parsers that disagree about a repeated `alg` would check
    /// two different algorithms.
    #[error("the token header is not a JSON object with each checked member once")]
    Header,
    /// The header has no `alg`, it is not a string, or it does not name the
    /// algorithm of the key the signature was checked with.
    #[error("the token header does not name the algorithm of the key")]
    AlgMismatch,
    /// The header has a `crit` member. This module understands no header
    /// extension, and RFC 7515 section 4.1.11 says to refuse a token whose
    /// critical extensions the verifier does not understand.
    #[error("the token header lists critical extensions this verifier does not understand")]
    Critical,
    /// The signer failed.
    #[error("signing failed: {0}")]
    Sign(#[from] SignError),
}

/// Signs a header and a payload and returns the compact serialisation
/// `base64url(header) "." base64url(payload) "." base64url(signature)`.
///
/// `header_json` is used as given. This function does not parse it, so the
/// caller must make its `alg` member name the signer's algorithm (`ES256`, or
/// for Ed25519 the name the consumer of the token expects).
///
/// An ES256 token leaves this function in the low-S spelling, whichever
/// [`Signer`] made the signature. ECDSA lets a signer return either of
/// `(r, s)` and `(r, n - s)`, and a key manager or a hardware module returns
/// whichever it computed, so the rule is applied here, where every token the
/// product mints passes, and not in one signer. [`verify_compact_pinned_low_s`]
/// refuses the other spelling, and can only do so because of this.
///
/// # Errors
/// Returns [`JwsError::EmptySegment`] when the header or the payload is
/// empty, and [`JwsError::Sign`] when the signer fails or returns a signature
/// that is not the 64 bytes its algorithm defines.
pub fn sign_compact(
    header_json: &[u8],
    payload: &[u8],
    signer: &dyn Signer,
) -> Result<String, JwsError> {
    if header_json.is_empty() || payload.is_empty() {
        return Err(JwsError::EmptySegment);
    }
    let mut token = b64url_encode(header_json);
    token.push('.');
    token.push_str(&b64url_encode(payload));
    let mut signature = signer.sign(token.as_bytes())?;
    // Both algorithms sign to 64 bytes (`Signer::sign`). Anything else, a DER
    // signature from a key manager for one, is a token no verifier accepts:
    // refuse it here, as the signer's failure, and not at its first use.
    let Ok(fixed) = <&mut [u8; 64]>::try_from(signature.as_mut_slice()) else {
        return Err(JwsError::Sign(SignError::Failed));
    };
    if signer.algorithm() == SignatureAlgorithm::Es256 {
        crate::sig::low_s::normalize_s_low_p256(fixed);
    }
    token.push('.');
    token.push_str(&b64url_encode(&signature));
    Ok(token)
}

/// The decoded parts of a compact JWS whose signature has **not** been
/// checked.
///
/// The accessors say `unverified` because that is what the bytes are: use
/// them to choose the key (for example by a `kid` in the header) and for
/// nothing else, then call [`verify_compact_pinned`] and read the header and the
/// payload from the [`VerifiedCompact`] it returns.
///
/// A token is a credential. `Debug` prints lengths only, and the bytes are
/// erased when the value is dropped.
pub struct CompactParts {
    header: Vec<u8>,
    payload: Vec<u8>,
    signature: Vec<u8>,
    signing_input: Vec<u8>,
}

impl CompactParts {
    /// The decoded header, not yet authenticated.
    #[must_use]
    pub fn unverified_header(&self) -> &[u8] {
        &self.header
    }

    /// The decoded payload, not yet authenticated.
    #[must_use]
    pub fn unverified_payload(&self) -> &[u8] {
        &self.payload
    }

    /// The decoded signature. Signature bytes are not an identifier: see the
    /// note on malleability in [`crate::sig`].
    #[must_use]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// The bytes the signature covers: the first two segments and the dot
    /// between them, exactly as they appeared in the token.
    #[must_use]
    pub fn signing_input(&self) -> &[u8] {
        &self.signing_input
    }
}

impl Drop for CompactParts {
    fn drop(&mut self) {
        self.header.zeroize();
        self.payload.zeroize();
        self.signature.zeroize();
        self.signing_input.zeroize();
    }
}

impl fmt::Debug for CompactParts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompactParts")
            .field("header_len", &self.header.len())
            .field("payload_len", &self.payload.len())
            .field("signature_len", &self.signature.len())
            .finish_non_exhaustive()
    }
}

/// Splits a compact JWS into its parts and decodes them.
///
/// The token must be at most `max_len` bytes and consist of exactly three
/// non-empty segments separated by `.`, each canonical unpadded base64url.
/// The length is checked before anything else, so an oversized token costs
/// nothing to refuse.
///
/// Nothing is authenticated by this function.
///
/// # Errors
/// Returns [`JwsError::TooLong`], [`JwsError::SegmentCount`],
/// [`JwsError::EmptySegment`] or [`JwsError::Encoding`]. Whitespace anywhere,
/// including a trailing newline, is an encoding error.
pub fn split_compact(token: &str, max_len: usize) -> Result<CompactParts, JwsError> {
    if token.len() > max_len {
        return Err(JwsError::TooLong);
    }
    // Splitting from the right gives the signing input as one piece of the
    // original text, with no need to join it again.
    let (signing_input, signature) = token.rsplit_once('.').ok_or(JwsError::SegmentCount)?;
    let (header, payload) = signing_input
        .split_once('.')
        .ok_or(JwsError::SegmentCount)?;
    if payload.contains('.') {
        return Err(JwsError::SegmentCount);
    }
    if header.is_empty() || payload.is_empty() || signature.is_empty() {
        return Err(JwsError::EmptySegment);
    }
    let decode = |segment: &str| b64url_decode_strict(segment).map_err(|_| JwsError::Encoding);
    Ok(CompactParts {
        header: decode(header)?,
        payload: decode(payload)?,
        signature: decode(signature)?,
        signing_input: signing_input.as_bytes().to_vec(),
    })
}

/// The header and payload of a compact JWS whose signature has been checked.
///
/// A value of this type exists only as the result of [`verify_compact_pinned`]
/// or [`verify_compact_rs256_pinned`]. The bytes are authentic for the key that
/// was used; what they *say* is still for the caller to parse and judge.
#[derive(Clone)]
pub struct VerifiedCompact<'a> {
    parts: &'a CompactParts,
    key: KeyId,
}

/// Domain of [`VerifiedCompact::token_digest`], so that the digest is not the
/// digest of anything else this workspace hashes.
const TOKEN_DIGEST_DOMAIN: &[u8] = b"tatarusgate/jws/token-digest/v1";

impl<'a> VerifiedCompact<'a> {
    /// The header bytes, authenticated.
    #[must_use]
    pub fn header(&self) -> &'a [u8] {
        &self.parts.header
    }

    /// The payload bytes, authenticated.
    #[must_use]
    pub fn payload(&self) -> &'a [u8] {
        &self.parts.payload
    }

    /// The identifier of the key the signature verified under: its RFC 7638
    /// thumbprint. It says which key, and nothing about whose key it is.
    #[must_use]
    pub fn key_id(&self) -> &KeyId {
        &self.key
    }

    /// The SHA-256 digest of the bytes the signature covers: the header
    /// segment, the dot and the payload segment, as they were in the token.
    ///
    /// The signature is not part of what is hashed, so the two spellings of
    /// an ES256 token (see the module documentation) give one digest, and a
    /// token whose header or payload differs by one byte gives another.
    ///
    /// The digest does not name the key, and anyone can compute it for a
    /// string nobody verified ([`CompactParts::signing_input`]). Two keys
    /// that sign the same bytes give the same digest. To identify a token in
    /// a list, use [`token_digest`](Self::token_digest).
    #[must_use]
    pub fn signed_digest(&self) -> Sha256Digest {
        sha256(&self.parts.signing_input)
    }

    /// The identity of this token: a SHA-256 digest over the identifier of
    /// the key that verified it and the bytes that key signed, each framed by
    /// its length, under a domain of its own.
    ///
    /// This is what to hold in a replay cache, a one-use check or a
    /// revocation list. The two spellings of an ES256 token give one digest,
    /// and so does a token signed twice over the same bytes. A token whose
    /// header or payload differs by one byte gives another, and so do the
    /// same bytes verified under another key: a party that holds another
    /// accepted key cannot sign the bytes of a token it has seen and so use up
    /// that token's entry in a list that several issuers share.
    ///
    /// The digest is this workspace's own and no other verifier computes it.
    /// Where a standard defines the hash, as RFC 9449 does for `ath`, use
    /// what the standard defines.
    #[must_use]
    pub fn token_digest(&self) -> Sha256Digest {
        sha256(&frame_fields(&[
            TOKEN_DIGEST_DOMAIN,
            self.key.as_str().as_bytes(),
            &self.parts.signing_input,
        ]))
    }
}

impl fmt::Debug for VerifiedCompact<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedCompact")
            .field("header_len", &self.parts.header.len())
            .field("payload_len", &self.parts.payload.len())
            .finish_non_exhaustive()
    }
}

/// Checks the signature of a split token under `key`.
///
/// The algorithm is the key's and nothing else: the header is not read. A
/// token signed with another algorithm, with a MAC, or not at all, does not
/// verify, whatever its header claims.
///
/// # Errors
/// Returns [`JwsError::Signature`] when the signature has the wrong length
/// for the key's algorithm or does not verify.
pub(crate) fn verify_compact<'a>(
    parts: &'a CompactParts,
    key: &PublicKey,
) -> Result<VerifiedCompact<'a>, JwsError> {
    key.verify(&parts.signing_input, &parts.signature)?;
    Ok(VerifiedCompact {
        parts,
        key: key.key_id(),
    })
}

/// Checks the signature under `key`, and then that the authenticated header
/// names that key's algorithm.
///
/// This is the function to call unless the caller applies its own header
/// policy. `verify_compact` does not read the header, so a token whose
/// header says `none`, `HS256` or another key's algorithm still verifies
/// under it; other verifiers of the same token then disagree with this one.
///
/// After the signature checks out, the header must be a JSON object in which
/// `alg` appears once, as a string, spelled exactly as the key's algorithm
/// is spelled in JOSE (`ES256`; `EdDSA` or `Ed25519`), and which has no
/// `crit` member. The header is read only after it is authenticated, and it
/// never chooses the algorithm.
///
/// # Errors
/// [`JwsError::Signature`] first. Then [`JwsError::Header`] for a header that
/// is not an object, repeats a parameter or has more than 32 of them,
/// [`JwsError::AlgMismatch`] for an `alg` that is missing, not a string or
/// not this key's, and [`JwsError::Critical`] for a `crit` member.
pub fn verify_compact_pinned<'a>(
    parts: &'a CompactParts,
    key: &PublicKey,
) -> Result<VerifiedCompact<'a>, JwsError> {
    let verified = verify_compact(parts, key)?;
    let names: &[&str] = match key.algorithm() {
        SignatureAlgorithm::Es256 => &["ES256"],
        // RFC 8037 registered "EdDSA"; the fully-specified "Ed25519" came
        // later. The JWK reader accepts both, so this does too.
        SignatureAlgorithm::Ed25519 => &["EdDSA", "Ed25519"],
    };
    require_pinned_header(verified, names)
}

/// Like [`verify_compact_pinned`], but rejects ES256 signatures whose S
/// component exceeds half the curve order.
///
/// [`sign_compact`] writes every ES256 token in the low-S spelling, whatever
/// signer it is given, so a high-S signature on a token this product issued
/// is a second spelling that an observer computed. Use this for tokens this
/// product issued; use [`verify_compact_pinned`] for tokens that another
/// party signed, which may carry either spelling.
///
/// # Errors
/// The same as [`verify_compact_pinned`], plus [`JwsError::Signature`] with
/// [`SignatureError::HighS`] when the S
/// component is too large.
pub fn verify_compact_pinned_low_s<'a>(
    parts: &'a CompactParts,
    key: &PublicKey,
) -> Result<VerifiedCompact<'a>, JwsError> {
    key.verify_low_s(&parts.signing_input, &parts.signature)?;
    let verified = VerifiedCompact {
        parts,
        key: key.key_id(),
    };
    let names: &[&str] = match key.algorithm() {
        SignatureAlgorithm::Es256 => &["ES256"],
        SignatureAlgorithm::Ed25519 => &["EdDSA", "Ed25519"],
    };
    require_pinned_header(verified, names)
}

/// Checks an RS256 signature under an identity provider's RSA key, and then
/// that the authenticated header names `RS256`.
///
/// This is [`verify_compact_pinned`] for the one RSA scheme ADR 0004 admits:
/// a token an identity provider signed, under a key configuration pins (see
/// [`crate::rsa`]). There is deliberately no unpinned form. The header must
/// be a JSON object in which `alg` appears once, as the string `RS256`, and
/// which has no `crit` member; it is read only after the signature checks
/// out, and it never chooses the algorithm.
///
/// # Errors
/// [`JwsError::Signature`] first, for a signature that is not as long as the
/// modulus or does not verify. Then [`JwsError::Header`],
/// [`JwsError::AlgMismatch`] and [`JwsError::Critical`] as for
/// [`verify_compact_pinned`].
pub fn verify_compact_rs256_pinned<'a>(
    parts: &'a CompactParts,
    key: &RsaPublicKey,
) -> Result<VerifiedCompact<'a>, JwsError> {
    key.verify(&parts.signing_input, &parts.signature)?;
    let verified = VerifiedCompact {
        parts,
        key: key.key_id(),
    };
    require_pinned_header(verified, &["RS256"])
}

/// The header policy of the pinned verifiers, applied to a token whose
/// signature has been checked: the header is one valid-UTF-8 JSON object with
/// no duplicate keys, it names one of `names` as its `alg` exactly once, and
/// it has no `crit` member or RFC 7797 `b64: false`.
fn require_pinned_header<'a>(
    verified: VerifiedCompact<'a>,
    names: &[&str],
) -> Result<VerifiedCompact<'a>, JwsError> {
    let header_str = std::str::from_utf8(verified.header()).map_err(|_| JwsError::Header)?;
    let facts: HeaderFacts = serde_json::from_str(header_str).map_err(|_| JwsError::Header)?;
    if facts.critical {
        return Err(JwsError::Critical);
    }
    match facts.alg {
        Some(Alg::Text(name)) if names.contains(&name.as_str()) => Ok(verified),
        _ => Err(JwsError::AlgMismatch),
    }
}

/// What this module reads from a header: the `alg`, whether `crit` is present,
/// and whether RFC 7797 `b64: false` (unencoded payload) is requested. Any
/// repeated member name (including JSON-escaped aliases, because keys are
/// unescaped before checking) is refused, and all member values are strictly
/// decoded as JSON values rather than skipped with `IgnoredAny`.
struct HeaderFacts {
    alg: Option<Alg>,
    critical: bool,
}

enum Alg {
    Text(String),
    NotText,
}

impl<'de> Deserialize<'de> for HeaderFacts {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Facts;

        impl<'de> Visitor<'de> for Facts {
            type Value = HeaderFacts;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<HeaderFacts, A::Error> {
                let mut seen: HashSet<String> = HashSet::new();
                let mut alg = None;
                let mut critical = false;
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(A::Error::custom("duplicate header parameter"));
                    }
                    if seen.len() > MAX_HEADER_PARAMS {
                        return Err(A::Error::custom("too many header parameters"));
                    }
                    let val: Value = map.next_value()?;
                    match key.as_str() {
                        "alg" => {
                            alg = Some(match val {
                                Value::String(text) => Alg::Text(text),
                                Value::Null
                                | Value::Bool(_)
                                | Value::Number(_)
                                | Value::Array(_)
                                | Value::Object(_) => Alg::NotText,
                            });
                        }
                        "crit" => {
                            critical = true;
                        }
                        "b64" => match val {
                            Value::Bool(true) => {}
                            Value::Bool(false) => {
                                // RFC 7797 unencoded payloads are unsupported
                                // even when the sender omitted `crit: ["b64"]`.
                                critical = true;
                            }
                            Value::Null
                            | Value::Number(_)
                            | Value::String(_)
                            | Value::Array(_)
                            | Value::Object(_) => {
                                return Err(A::Error::custom("non-boolean b64 header parameter"));
                            }
                        },
                        _ => {}
                    }
                }
                Ok(HeaderFacts { alg, critical })
            }
        }

        deserializer.deserialize_map(Facts)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::mac::{HmacKey, hmac_sha256};
    use crate::sig::SigningKey;

    const MAX: usize = 4096;
    const ES256_HEADER: &[u8] = br#"{"alg":"ES256","typ":"JWT"}"#;
    const EDDSA_HEADER: &[u8] = br#"{"alg":"EdDSA"}"#;

    // RFC 7515 appendix A.3: an ES256 JWS and the key that verifies it.
    const RFC7515_JWK: &str = r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#;
    const RFC7515_TOKEN: &str = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";
    // RFC 8037 appendix A.4: an Ed25519 JWS and its key.
    const RFC8037_JWK: &str =
        r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#;
    const RFC8037_TOKEN: &str = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg";

    // The signature segment of the RFC 7515 token is the high-S one of the two
    // that verify. This is the other one, `r || (n - s)` with `n` the order of
    // P-256. Python 3 integer arithmetic wrote it, not this crate.
    const RFC7515_SIGNATURE_TWIN: &str =
        "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmU69fgrc8OPGycO0lD3tat_FoFp57SETepkeks4eL_QfA";
    // Python 3 `hashlib.sha256` of the first two segments of each example
    // token and the dot between them, written out from the token text.
    const RFC7515_SIGNED_BYTES_SHA256: &str =
        "21c67368f436577f447f805162ca13b80d046a3fe467247e65ea477aa750fa2e";
    const RFC8037_SIGNED_BYTES_SHA256: &str =
        "78ce38070190e3d682ce8573db6dcde304b6108a5a4e7ccf122e2d27d2cec7a0";

    /// The RFC 7515 token with its second spelling: the same header and
    /// payload, the other valid signature.
    fn rfc7515_twin() -> String {
        let (signed, _) = RFC7515_TOKEN.rsplit_once('.').unwrap();
        format!("{signed}.{RFC7515_SIGNATURE_TWIN}")
    }

    fn es256() -> SigningKey {
        SigningKey::generate(SignatureAlgorithm::Es256).unwrap()
    }

    fn ed25519() -> SigningKey {
        SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap()
    }

    #[test]
    fn verifies_the_rfc_7515_es256_example() {
        let key = PublicKey::from_jwk(RFC7515_JWK.as_bytes()).unwrap();
        let parts = split_compact(RFC7515_TOKEN, MAX).unwrap();
        assert_eq!(parts.unverified_header(), br#"{"alg":"ES256"}"#);
        assert_eq!(parts.signature().len(), 64);
        let verified = verify_compact(&parts, &key).unwrap();
        assert_eq!(verified.header(), br#"{"alg":"ES256"}"#);
        assert!(verified.payload().starts_with(br#"{"iss":"joe","#));
    }

    #[test]
    fn verifies_the_rfc_8037_ed25519_example() {
        let key = PublicKey::from_jwk(RFC8037_JWK.as_bytes()).unwrap();
        let parts = split_compact(RFC8037_TOKEN, MAX).unwrap();
        let verified = verify_compact(&parts, &key).unwrap();
        assert_eq!(verified.header(), br#"{"alg":"EdDSA"}"#);
        assert_eq!(verified.payload(), b"Example of Ed25519 signing");
    }

    #[test]
    fn an_es256_token_has_a_second_spelling_that_also_verifies() {
        // The premise of the guidance in the module documentation: two
        // different strings, one signed header and payload, both accepted by
        // the pinned verifier. A cache or a revocation list keyed on the text
        // would not know the second string.
        let key = PublicKey::from_jwk(RFC7515_JWK.as_bytes()).unwrap();
        let twin = rfc7515_twin();
        assert_ne!(twin, RFC7515_TOKEN);
        for token in [RFC7515_TOKEN, twin.as_str()] {
            let parts = split_compact(token, MAX).unwrap();
            verify_compact_pinned(&parts, &key).unwrap();
        }
        // It is the signature segment and nothing else that differs.
        let (signed, signature) = RFC7515_TOKEN.rsplit_once('.').unwrap();
        assert!(twin.starts_with(signed));
        assert_ne!(twin.rsplit_once('.').unwrap().1, signature);
    }

    #[test]
    fn both_spellings_of_an_es256_token_have_the_digest_of_the_signed_bytes() {
        let key = PublicKey::from_jwk(RFC7515_JWK.as_bytes()).unwrap();
        let expected = Sha256Digest::from_hex(RFC7515_SIGNED_BYTES_SHA256).unwrap();
        let twin = rfc7515_twin();
        let mut identities = Vec::new();
        for token in [RFC7515_TOKEN, twin.as_str()] {
            let parts = split_compact(token, MAX).unwrap();
            let verified = verify_compact_pinned(&parts, &key).unwrap();
            assert_eq!(verified.signed_digest(), expected, "{token}");
            assert_eq!(verified.signed_digest(), sha256(parts.signing_input()));
            identities.push(verified.token_digest());
        }
        // The identity of the token is one for both spellings too.
        assert_eq!(identities[0], identities[1]);
    }

    /// The token digest is written out here from its definition, so that a
    /// change to the framing or to the domain is a change to this test: the
    /// domain, the key's RFC 7638 thumbprint and the signed bytes, each after
    /// its length as eight big-endian bytes.
    #[test]
    fn the_token_digest_is_the_framed_key_and_signed_bytes_under_its_own_domain() {
        let key = PublicKey::from_jwk(RFC7515_JWK.as_bytes()).unwrap();
        let parts = split_compact(RFC7515_TOKEN, MAX).unwrap();
        let verified = verify_compact_pinned(&parts, &key).unwrap();
        assert_eq!(verified.key_id(), &key.key_id());

        let (signed, _) = RFC7515_TOKEN.rsplit_once('.').unwrap();
        let mut framed = Vec::new();
        for field in [
            b"tatarusgate/jws/token-digest/v1".as_slice(),
            key.key_id().as_str().as_bytes(),
            signed.as_bytes(),
        ] {
            framed.extend_from_slice(&u64::try_from(field.len()).unwrap().to_be_bytes());
            framed.extend_from_slice(field);
        }
        assert_eq!(verified.token_digest(), sha256(&framed));
        // It is not the digest of the signed bytes alone.
        assert_ne!(verified.token_digest(), verified.signed_digest());
    }

    /// Two keys that sign the same bytes make two tokens. A list that several
    /// issuers share and that is keyed on the signed bytes alone would let the
    /// holder of one accepted key use up the entry of another issuer's token.
    #[test]
    fn the_same_bytes_under_another_key_are_another_token() {
        let (first, second) = (es256(), es256());
        let payload = br#"{"jti":"a"}"#;
        let identity = |key: &SigningKey| {
            let token = sign_compact(ES256_HEADER, payload, key).unwrap();
            let parts = split_compact(&token, MAX).unwrap();
            let verified = verify_compact_pinned(&parts, &key.public_key()).unwrap();
            (verified.signed_digest(), verified.token_digest())
        };
        let (signed_first, token_first) = identity(&first);
        let (signed_second, token_second) = identity(&second);
        assert_eq!(signed_first, signed_second);
        assert_ne!(token_first, token_second);
    }

    #[test]
    fn the_digest_of_an_ed25519_token_is_the_digest_of_its_signed_bytes() {
        let key = PublicKey::from_jwk(RFC8037_JWK.as_bytes()).unwrap();
        let parts = split_compact(RFC8037_TOKEN, MAX).unwrap();
        let verified = verify_compact_pinned(&parts, &key).unwrap();
        assert_eq!(
            verified.signed_digest(),
            Sha256Digest::from_hex(RFC8037_SIGNED_BYTES_SHA256).unwrap()
        );
    }

    #[test]
    fn the_digest_follows_the_signed_bytes_and_only_them() {
        let key = es256();
        let other_header = br#"{"alg":"ES256","kid":"k2"}"#;
        let tokens = [
            sign_compact(ES256_HEADER, br#"{"jti":"a"}"#, &key).unwrap(),
            sign_compact(ES256_HEADER, br#"{"jti":"b"}"#, &key).unwrap(),
            sign_compact(other_header, br#"{"jti":"a"}"#, &key).unwrap(),
        ];
        let digests: Vec<Sha256Digest> = tokens
            .iter()
            .map(|token| {
                let parts = split_compact(token, MAX).unwrap();
                verify_compact_pinned(&parts, &key.public_key())
                    .unwrap()
                    .token_digest()
            })
            .collect();
        // One byte of the payload, or of the header, makes another token.
        assert_ne!(digests[0], digests[1]);
        assert_ne!(digests[0], digests[2]);
        assert_ne!(digests[1], digests[2]);
        // Signing the same bytes again, which gives another signature for
        // ECDSA, gives the same digest.
        let again = sign_compact(ES256_HEADER, br#"{"jti":"a"}"#, &key).unwrap();
        assert_ne!(again, tokens[0]);
        let parts = split_compact(&again, MAX).unwrap();
        let verified = verify_compact_pinned(&parts, &key.public_key()).unwrap();
        assert_eq!(verified.token_digest(), digests[0]);
    }

    #[test]
    fn sign_split_verify_round_trip() {
        for (key, header) in [(es256(), ES256_HEADER), (ed25519(), EDDSA_HEADER)] {
            let token = sign_compact(header, br#"{"sub":"agent"}"#, &key).unwrap();
            assert_eq!(token.matches('.').count(), 2);
            assert!(!token.contains('='));
            let parts = split_compact(&token, MAX).unwrap();
            assert_eq!(parts.unverified_header(), header);
            assert_eq!(parts.unverified_payload(), br#"{"sub":"agent"}"#);
            let (input, _) = token.rsplit_once('.').unwrap();
            assert_eq!(parts.signing_input(), input.as_bytes());
            let verified = verify_compact(&parts, &key.public_key()).unwrap();
            assert_eq!(verified.header(), header);
            assert_eq!(verified.payload(), br#"{"sub":"agent"}"#);
        }
    }

    // A token that is genuinely signed, with a header that is the only thing
    // wrong with it. The signature check cannot be what refuses these.
    fn signed_with_header(key: &SigningKey, header: &[u8]) -> String {
        sign_compact(header, br#"{"sub":"agent"}"#, key).unwrap()
    }

    fn pinned(token: &str, key: &SigningKey) -> Result<(), JwsError> {
        let parts = split_compact(token, MAX).unwrap();
        verify_compact_pinned(&parts, &key.public_key()).map(|_| ())
    }

    #[test]
    fn the_pinned_verifier_accepts_the_rfc_examples_and_both_ed25519_names() {
        for (jwk, token) in [(RFC7515_JWK, RFC7515_TOKEN), (RFC8037_JWK, RFC8037_TOKEN)] {
            let key = PublicKey::from_jwk(jwk.as_bytes()).unwrap();
            let parts = split_compact(token, MAX).unwrap();
            verify_compact_pinned(&parts, &key).unwrap();
        }
        let key = ed25519();
        for header in [
            br#"{"alg":"EdDSA"}"#.as_slice(),
            br#"{"alg":"Ed25519","typ":"JWT"}"#,
        ] {
            pinned(&signed_with_header(&key, header), &key).unwrap();
        }
        let key = es256();
        pinned(&signed_with_header(&key, ES256_HEADER), &key).unwrap();
    }

    #[test]
    fn the_unpinned_verifier_accepts_a_header_that_lies_and_the_pinned_one_does_not() {
        // This is the gap the pinned verifier closes: the signature is real,
        // and the header says the token is something else.
        let key = es256();
        let token = signed_with_header(&key, br#"{"alg":"none"}"#);
        let parts = split_compact(&token, MAX).unwrap();
        verify_compact(&parts, &key.public_key()).unwrap();
        assert_eq!(
            verify_compact_pinned(&parts, &key.public_key()).unwrap_err(),
            JwsError::AlgMismatch
        );
    }

    #[test]
    fn a_header_that_does_not_name_the_algorithm_of_the_key_is_refused() {
        let es = es256();
        let ed = ed25519();
        let cases: [(&SigningKey, &[u8]); 15] = [
            (&es, br#"{"alg":"none"}"#),
            (&es, br#"{"alg":"HS256"}"#),
            (&es, br#"{"alg":"RS256"}"#),
            (&es, br#"{"alg":"ES384"}"#),
            (&es, br#"{"alg":"es256"}"#),
            (&es, br#"{"alg":"ES256 "}"#),
            (&es, br#"{"alg":"EdDSA"}"#),
            (&ed, br#"{"alg":"ES256"}"#),
            (&ed, br#"{"alg":"eddsa"}"#),
            (&es, br#"{"typ":"JWT"}"#),
            (&es, br#"{"alg":null}"#),
            (&es, br#"{"alg":256}"#),
            (&es, br#"{"alg":["ES256"]}"#),
            (&es, br#"{"alg":{"ES256":true}}"#),
            (&es, br#"{"alg":""}"#),
        ];
        for (key, header) in cases {
            assert_eq!(
                pinned(&signed_with_header(key, header), key).unwrap_err(),
                JwsError::AlgMismatch,
                "{}",
                String::from_utf8_lossy(header)
            );
        }
    }

    // The second `alg` is written as a JSON escape: the backslash is `\x5c`
    // so that this file holds the six characters of the escape and not the
    // letter they stand for. A test that sent plain `alg` twice would pass
    // for the wrong reason, so the guard test below checks for the backslash.
    const ESCAPED_ALG_SECOND: &[u8] = b"{\"alg\":\"ES256\",\"\x5cu0061lg\":\"none\"}";
    const ESCAPED_ALG_FIRST: &[u8] = b"{\"\x5cu0061lg\":\"none\",\"alg\":\"ES256\"}";

    #[test]
    fn the_escaped_cases_really_contain_an_escape() {
        for header in [ESCAPED_ALG_FIRST, ESCAPED_ALG_SECOND] {
            assert!(
                header.contains(&b'\\'),
                "{}",
                String::from_utf8_lossy(header)
            );
        }
    }

    #[test]
    fn a_repeated_alg_is_refused_whichever_comes_first_and_however_it_is_spelled() {
        // A verifier that keeps the first member and one that keeps the last
        // would check different algorithms, so neither order is accepted.
        let key = es256();
        for header in [
            br#"{"alg":"ES256","alg":"none"}"#.as_slice(),
            br#"{"alg":"none","alg":"ES256"}"#,
            br#"{"alg":"ES256","alg":"ES256"}"#,
            ESCAPED_ALG_SECOND,
            ESCAPED_ALG_FIRST,
        ] {
            assert_eq!(
                pinned(&signed_with_header(&key, header), &key).unwrap_err(),
                JwsError::Header,
                "{}",
                String::from_utf8_lossy(header)
            );
        }
    }

    #[test]
    fn a_header_that_is_not_one_json_object_is_refused() {
        let key = es256();
        for header in [
            br#"["ES256"]"#.as_slice(),
            br#""ES256""#,
            b"ES256",
            b"null",
            b"42",
            br#"{"alg":"ES256"} {"alg":"ES256"}"#,
            br#"{"alg":"ES256"}x"#,
            br#"{"alg":"ES256""#,
            b"{ }x",
        ] {
            assert_eq!(
                pinned(&signed_with_header(&key, header), &key).unwrap_err(),
                JwsError::Header,
                "{}",
                String::from_utf8_lossy(header)
            );
        }
    }

    #[test]
    fn a_critical_extension_list_is_refused_even_when_it_is_empty_or_null() {
        let key = es256();
        for header in [
            br#"{"alg":"ES256","crit":["exp"],"exp":1}"#.as_slice(),
            br#"{"alg":"ES256","crit":[]}"#,
            br#"{"alg":"ES256","crit":null}"#,
            br#"{"crit":["b64"],"alg":"ES256","b64":false}"#,
        ] {
            assert_eq!(
                pinned(&signed_with_header(&key, header), &key).unwrap_err(),
                JwsError::Critical,
                "{}",
                String::from_utf8_lossy(header)
            );
        }
        assert_eq!(
            pinned(
                &signed_with_header(&key, br#"{"alg":"ES256","crit":[],"crit":[]}"#),
                &key
            )
            .unwrap_err(),
            JwsError::Header
        );
    }

    /// `B8-001`: headers carry a handful of members; the cap of `MAX_HEADER_PARAMS`
    /// refuses one that packs unique keys to burn memory and CPU before any is read.
    #[test]
    fn a_header_with_too_many_parameters_is_refused() {
        let key = es256();
        let mut params: Vec<String> = Vec::new();
        params.push(r#""alg":"ES256""#.to_string());
        for i in 0..MAX_HEADER_PARAMS {
            params.push(format!(r#""x{i}":"v""#));
        }
        let header = format!("{{{}}}", params.join(","));
        assert_eq!(
            pinned(&signed_with_header(&key, header.as_bytes()), &key).unwrap_err(),
            JwsError::Header
        );
    }

    #[test]
    fn unencoded_payload_and_duplicate_or_malformed_headers_are_refused() {
        let key = es256();
        // RFC 7797 b64:false is refused even when crit is omitted.
        assert_eq!(
            pinned(
                &signed_with_header(&key, br#"{"alg":"ES256","b64":false}"#),
                &key
            )
            .unwrap_err(),
            JwsError::Critical
        );
        // Valid b64:true is accepted.
        pinned(
            &signed_with_header(&key, br#"{"alg":"ES256","b64":true}"#),
            &key,
        )
        .unwrap();
        // Non-boolean b64, duplicate non-alg keys, invalid UTF-8, and lone
        // surrogates inside ignored fields are all refused as Header errors.
        for header in [
            br#"{"alg":"ES256","b64":"false"}"#.as_slice(),
            br#"{"alg":"ES256","kid":"a","kid":"b"}"#,
            br#"{"alg":"ES256","typ":"JWT","typ":"at+jwt"}"#,
            b"{\"alg\":\"ES256\",\"x\":\"\x5cuD800\"}",
            b"{\"alg\":\"ES256\",\"x\":\"\xff\"}",
        ] {
            assert_eq!(
                pinned(&signed_with_header(&key, header), &key).unwrap_err(),
                JwsError::Header,
                "{}",
                String::from_utf8_lossy(header)
            );
        }
    }

    #[test]
    fn the_pinned_verifier_checks_the_signature_before_it_reads_the_header() {
        // A forged header changes the signing input, so the signature is what
        // fails, and an unauthenticated header is never parsed for an answer.
        let key = es256();
        let token = signed_with_header(&key, ES256_HEADER);
        let (_, rest) = token.split_once('.').unwrap();
        let forged = format!("{}.{rest}", b64url_encode(br#"{"alg":"none"}"#));
        assert_eq!(
            pinned(&forged, &key).unwrap_err(),
            JwsError::Signature(SignatureError::Invalid)
        );
        assert_eq!(
            pinned(&token, &es256()).unwrap_err(),
            JwsError::Signature(SignatureError::Invalid)
        );
    }

    #[test]
    fn a_token_does_not_verify_under_another_key() {
        let token = sign_compact(ES256_HEADER, b"payload", &es256()).unwrap();
        let parts = split_compact(&token, MAX).unwrap();
        assert_eq!(
            verify_compact(&parts, &es256().public_key()).unwrap_err(),
            JwsError::Signature(SignatureError::Invalid)
        );
    }

    #[test]
    fn a_changed_header_or_payload_does_not_verify() {
        let key = es256();
        let token = sign_compact(ES256_HEADER, br#"{"admin":false}"#, &key).unwrap();
        let mut segments = token.split('.');
        let (header, payload, signature) = (
            segments.next().unwrap(),
            segments.next().unwrap(),
            segments.next().unwrap(),
        );
        let forged_payload = b64url_encode(br#"{"admin":true}"#);
        let forged_header = b64url_encode(br#"{"alg":"ES256","typ":"at+jwt"}"#);
        for forged in [
            format!("{header}.{forged_payload}.{signature}"),
            format!("{forged_header}.{payload}.{signature}"),
        ] {
            let parts = split_compact(&forged, MAX).unwrap();
            assert_eq!(
                verify_compact(&parts, &key.public_key()).unwrap_err(),
                JwsError::Signature(SignatureError::Invalid)
            );
        }
    }

    #[test]
    fn four_segments_and_fewer_than_three_are_refused() {
        for token in [
            "",
            "abcd",
            "abcd.abcd",
            "abcd.abcd.abcd.abcd",
            "abcd.abcd.abcd.abcd.abcd",
            "abcd.abcd.abcd.",
            ".abcd.abcd.abcd",
        ] {
            assert_eq!(
                split_compact(token, MAX).unwrap_err(),
                JwsError::SegmentCount,
                "{token:?}"
            );
        }
        let jwe_shaped = format!("{RFC7515_TOKEN}.abcd.abcd");
        assert_eq!(
            split_compact(&jwe_shaped, MAX).unwrap_err(),
            JwsError::SegmentCount
        );
    }

    #[test]
    fn empty_segments_are_refused() {
        for token in [
            "..",
            "abcd..abcd",
            ".abcd.abcd",
            "abcd.abcd.",
            "abcd..",
            "..abcd",
        ] {
            assert_eq!(
                split_compact(token, MAX).unwrap_err(),
                JwsError::EmptySegment,
                "{token:?}"
            );
        }
    }

    #[test]
    fn an_unsigned_token_is_refused_whatever_its_header_says() {
        let header = b64url_encode(br#"{"alg":"none"}"#);
        let payload = b64url_encode(br#"{"admin":true}"#);
        assert_eq!(
            split_compact(&format!("{header}.{payload}."), MAX).unwrap_err(),
            JwsError::EmptySegment
        );
        assert_eq!(
            split_compact(&format!("{header}.{payload}"), MAX).unwrap_err(),
            JwsError::SegmentCount
        );
    }

    #[test]
    fn padding_is_refused_in_every_segment() {
        // "YQ" is "a"; "YQ==" is the padded spelling.
        for token in [
            "YQ==.YWJj.YWJj",
            "YWJj.YQ==.YWJj",
            "YWJj.YWJj.YQ==",
            "YWJj.YWJj.YWI=",
        ] {
            assert_eq!(
                split_compact(token, MAX).unwrap_err(),
                JwsError::Encoding,
                "{token:?}"
            );
        }
        split_compact("YQ.YWJj.YWI", MAX).unwrap();
    }

    #[test]
    fn non_canonical_trailing_bits_are_refused_in_every_segment() {
        // "YQ" and "YR" would both decode to "a" in a lenient decoder: the
        // last four bits of 'R' are not zero.
        for token in [
            "YR.YWJj.YWJj",
            "YWJj.YR.YWJj",
            "YWJj.YWJj.YR",
            "YWJj.YWJj.YWJ",
        ] {
            assert_eq!(
                split_compact(token, MAX).unwrap_err(),
                JwsError::Encoding,
                "{token:?}"
            );
        }
        // A real token with only the last signature character changed in
        // its unused bits is a second spelling of the same token: refused.
        let (rest, _) = RFC8037_TOKEN.split_at(RFC8037_TOKEN.len() - 1);
        assert!(RFC8037_TOKEN.ends_with('g'));
        assert_eq!(
            split_compact(&format!("{rest}h"), MAX).unwrap_err(),
            JwsError::Encoding
        );
    }

    #[test]
    fn whitespace_is_refused_anywhere() {
        for token in [
            " YWJj.YWJj.YWJj",
            "YWJj.YWJj.YWJj ",
            "YWJj.YWJj.YWJj\n",
            "YWJj.YWJj.YWJj\r\n",
            "YWJj .YWJj.YWJj",
            "YWJj. YWJj.YWJj",
            "YW\tJj.YWJj.YWJj",
            "YWJj.YW\nJj.YWJj",
            "YWJj.YWJj.YW Jj",
        ] {
            assert_eq!(
                split_compact(token, MAX).unwrap_err(),
                JwsError::Encoding,
                "{token:?}"
            );
        }
    }

    #[test]
    fn characters_of_the_standard_alphabet_are_refused() {
        for token in ["YW+j.YWJj.YWJj", "YWJj.YW/j.YWJj", "YWJj.YWJj.YW+/"] {
            assert_eq!(split_compact(token, MAX).unwrap_err(), JwsError::Encoding);
        }
        split_compact("YW-j.YW_j.YW-_", MAX).unwrap();
    }

    #[test]
    fn a_token_over_the_size_limit_is_refused_before_anything_else() {
        let len = RFC7515_TOKEN.len();
        split_compact(RFC7515_TOKEN, len).unwrap();
        assert_eq!(
            split_compact(RFC7515_TOKEN, len - 1).unwrap_err(),
            JwsError::TooLong
        );
        assert_eq!(
            split_compact(RFC7515_TOKEN, 0).unwrap_err(),
            JwsError::TooLong
        );
        // The length is checked first: this is also malformed in every
        // other way.
        let garbage = " . . . . ".repeat(1000);
        assert_eq!(split_compact(&garbage, 100).unwrap_err(), JwsError::TooLong);
    }

    #[test]
    fn the_algorithm_is_the_keys_and_the_header_cannot_change_it() {
        let es = es256();
        let ed = ed25519();

        // A header that lies about the algorithm changes nothing: the token
        // verifies under the key that signed it and under no other.
        let token = sign_compact(EDDSA_HEADER, b"payload", &es).unwrap();
        let parts = split_compact(&token, MAX).unwrap();
        verify_compact(&parts, &es.public_key()).unwrap();
        assert_eq!(
            verify_compact(&parts, &ed.public_key()).unwrap_err(),
            JwsError::Signature(SignatureError::Invalid)
        );

        // The classic confusion attack: "HS256" with the public key as the
        // MAC key. There is no MAC verification to fall into; the 32-byte
        // tag is simply not a signature.
        for public in [es.public_key(), ed.public_key()] {
            let header = b64url_encode(br#"{"alg":"HS256"}"#);
            let payload = b64url_encode(br#"{"admin":true}"#);
            let input = format!("{header}.{payload}");
            for mac_key in [public.as_bytes().to_vec(), public.to_spki_der()] {
                let mac_key = HmacKey::from_bytes_for_test(&mac_key);
                let tag = b64url_encode(&hmac_sha256(&mac_key, input.as_bytes()));
                let parts = split_compact(&format!("{input}.{tag}"), MAX).unwrap();
                assert_eq!(
                    verify_compact(&parts, &public).unwrap_err(),
                    JwsError::Signature(SignatureError::InvalidLength)
                );
            }
        }
    }

    #[test]
    fn a_der_signature_in_a_token_is_refused() {
        // RFC 7518 section 3.4 requires r || s. A DER signature in a token is
        // a different spelling and is not accepted.
        use crate::sig::testkeys::{P256_POINT, P256_SIG_DER};
        let key =
            PublicKey::from_bytes(SignatureAlgorithm::Es256, &hex::decode(P256_POINT).unwrap())
                .unwrap();
        let der = b64url_encode(&hex::decode(P256_SIG_DER).unwrap());
        let parts = split_compact(&format!("YWJj.YWJj.{der}"), MAX).unwrap();
        assert_eq!(
            verify_compact(&parts, &key).unwrap_err(),
            JwsError::Signature(SignatureError::InvalidLength)
        );
    }

    /// A signer that claims success and returns no signature.
    struct EmptySigner(SigningKey);

    impl Signer for EmptySigner {
        fn algorithm(&self) -> SignatureAlgorithm {
            self.0.algorithm()
        }
        fn key_id(&self) -> tatarus_core::KeyId {
            self.0.key_id()
        }
        fn public_key(&self) -> PublicKey {
            self.0.public_key()
        }
        fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, SignError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn a_signer_that_returns_no_signature_does_not_yield_a_token() {
        assert_eq!(
            sign_compact(b"{}", b"{}", &EmptySigner(es256())),
            Err(JwsError::Sign(SignError::Failed))
        );
    }

    #[test]
    fn signing_refuses_an_empty_header_or_payload() {
        let key = ed25519();
        assert_eq!(
            sign_compact(b"", b"payload", &key).unwrap_err(),
            JwsError::EmptySegment
        );
        assert_eq!(
            sign_compact(EDDSA_HEADER, b"", &key).unwrap_err(),
            JwsError::EmptySegment
        );
    }

    #[test]
    fn debug_of_the_parts_shows_lengths_and_no_token_bytes() {
        let parts = split_compact(RFC7515_TOKEN, MAX).unwrap();
        let verified = verify_compact(
            &parts,
            &PublicKey::from_jwk(RFC7515_JWK.as_bytes()).unwrap(),
        )
        .unwrap();
        let shown = format!("{parts:?} {parts:#?} {verified:?}");
        assert!(shown.contains("payload_len"));
        for segment in RFC7515_TOKEN.split('.') {
            assert!(!shown.contains(segment));
        }
        assert!(!shown.contains("joe"));
        assert!(!shown.contains(&hex::encode(parts.signature())));
        assert!(!shown.contains(&hex::encode(&parts.unverified_payload()[..8])));
    }

    #[test]
    fn pinned_low_s_rejects_the_high_s_spelling_of_an_es256_token() {
        let key = PublicKey::from_jwk(RFC7515_JWK.as_bytes()).unwrap();
        // The RFC 7515 example signature is high-S.
        let parts = split_compact(RFC7515_TOKEN, MAX).unwrap();
        assert_eq!(
            verify_compact_pinned_low_s(&parts, &key).unwrap_err(),
            JwsError::Signature(SignatureError::HighS)
        );
        // The twin (low-S) is accepted.
        let twin = rfc7515_twin();
        let parts = split_compact(&twin, MAX).unwrap();
        verify_compact_pinned_low_s(&parts, &key).unwrap();
    }

    #[test]
    fn product_signed_tokens_pass_pinned_low_s() {
        for (key, header) in [(es256(), ES256_HEADER), (ed25519(), EDDSA_HEADER)] {
            let token = sign_compact(header, br#"{"sub":"agent"}"#, &key).unwrap();
            let parts = split_compact(&token, MAX).unwrap();
            verify_compact_pinned_low_s(&parts, &key.public_key()).unwrap();
        }
    }

    /// A signer that returns what `make` turns the key's own signature into,
    /// standing in for a key manager or hardware module.
    struct Reshaped<'a, F>(&'a SigningKey, F);

    impl<F: Fn(Vec<u8>) -> Vec<u8> + Send + Sync> Signer for Reshaped<'_, F> {
        fn algorithm(&self) -> SignatureAlgorithm {
            self.0.algorithm()
        }

        fn key_id(&self) -> KeyId {
            self.0.key_id()
        }

        fn public_key(&self) -> PublicKey {
            self.0.public_key()
        }

        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
            self.0.sign(message).map(&self.1)
        }
    }

    fn high_spelling(mut signature: Vec<u8>) -> Vec<u8> {
        let fixed = <&mut [u8; 64]>::try_from(signature.as_mut_slice()).unwrap();
        // `SigningKey` returns the low spelling, so its negation is the high one.
        crate::sig::low_s::negate_s_p256(fixed);
        signature
    }

    // T-001: the low-S rule is applied where every token passes, and not in
    // one signer, so the strict verifier accepts what any signer minted.
    #[test]
    fn an_es256_token_is_written_low_s_whatever_the_signer_returns() {
        let key = es256();
        let signer = Reshaped(&key, high_spelling);
        // The signer does return the high spelling.
        let raw = signer.sign(b"message").unwrap();
        assert_eq!(
            signer.public_key().verify_low_s(b"message", &raw),
            Err(SignatureError::HighS)
        );
        for _ in 0..8 {
            let token = sign_compact(ES256_HEADER, br#"{"sub":"agent"}"#, &signer).unwrap();
            let parts = split_compact(&token, MAX).unwrap();
            verify_compact_pinned_low_s(&parts, &signer.public_key()).unwrap();
        }
    }

    #[test]
    fn an_ed25519_signature_is_written_as_the_signer_returned_it() {
        let key = ed25519();
        let token = sign_compact(EDDSA_HEADER, b"payload", &key).unwrap();
        let (signed, signature) = token.rsplit_once('.').unwrap();
        // Ed25519 is deterministic, so signing again gives the bytes to expect.
        assert_eq!(
            signature,
            b64url_encode(&key.sign(signed.as_bytes()).unwrap())
        );
    }

    #[test]
    fn signing_refuses_a_signature_that_is_not_64_bytes() {
        for (key, header) in [(es256(), ES256_HEADER), (ed25519(), EDDSA_HEADER)] {
            for len in [0usize, 1, 63, 65, 72] {
                let signer = Reshaped(&key, move |mut signature: Vec<u8>| {
                    signature.resize(len, 0x30);
                    signature
                });
                assert_eq!(
                    sign_compact(header, b"payload", &signer).unwrap_err(),
                    JwsError::Sign(SignError::Failed),
                    "{len}"
                );
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]
        #[test]
        fn any_header_and_payload_round_trip(
            header in proptest::collection::vec(any::<u8>(), 1..80),
            payload in proptest::collection::vec(any::<u8>(), 1..300),
            ed in any::<bool>(),
        ) {
            let key = if ed { ed25519() } else { es256() };
            let token = sign_compact(&header, &payload, &key).unwrap();
            let parts = split_compact(&token, token.len()).unwrap();
            let verified = verify_compact(&parts, &key.public_key()).unwrap();
            prop_assert_eq!(verified.header(), header.as_slice());
            prop_assert_eq!(verified.payload(), payload.as_slice());
        }
    }

    proptest! {
        #[test]
        fn splitting_never_panics_and_accepts_only_canonical_text(token in "[A-Za-z0-9_.= +/-]{0,60}") {
            if let Ok(parts) = split_compact(&token, 60) {
                let rebuilt = format!(
                    "{}.{}.{}",
                    b64url_encode(parts.unverified_header()),
                    b64url_encode(parts.unverified_payload()),
                    b64url_encode(parts.signature()),
                );
                prop_assert_eq!(rebuilt, token);
            }
        }

        #[test]
        fn arbitrary_compact_jws_verification_never_panics_and_refuses_forgeries(
            raw_token in "\\PC{0,180}",
            header in proptest::collection::vec(any::<u8>(), 1..96),
            payload in proptest::collection::vec(any::<u8>(), 1..128),
            sig in proptest::collection::vec(any::<u8>(), 1..80),
            ed in any::<bool>(),
        ) {
            let key = if ed { ed25519() } else { es256() };
            let pub_key = key.public_key();
            if let Ok(parts) = split_compact(&raw_token, 512) {
                prop_assert!(verify_compact_pinned(&parts, &pub_key).is_err());
                prop_assert!(verify_compact_pinned_low_s(&parts, &pub_key).is_err());
            }

            let forged = format!(
                "{}.{}.{}",
                b64url_encode(&header),
                b64url_encode(&payload),
                b64url_encode(&sig),
            );
            let parts = split_compact(&forged, forged.len()).unwrap();
            prop_assert!(verify_compact_pinned(&parts, &pub_key).is_err());
            prop_assert!(verify_compact_pinned_low_s(&parts, &pub_key).is_err());
        }
    }
}
