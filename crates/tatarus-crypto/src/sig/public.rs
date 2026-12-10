//! Public keys.

use std::fmt;

use aws_lc_rs::signature as lc;
use tatarus_core::KeyId;

use super::{KeyError, SignatureAlgorithm, SignatureError};
use crate::b64::b64url_encode;
use crate::digest::sha256;

/// Bytes in an uncompressed SEC1 P-256 point: `0x04`, x, y.
const P256_POINT_LEN: usize = 65;
/// Bytes in a P-256 coordinate and in an Ed25519 public key.
const FIELD_LEN: usize = 32;
/// The first byte of an uncompressed SEC1 point.
const SEC1_UNCOMPRESSED: u8 = 0x04;
/// Bytes in a signature of either algorithm in its fixed form.
const SIGNATURE_LEN: usize = 64;
/// The longest DER encoding of a P-256 ECDSA signature: two 33-byte INTEGERs
/// with their headers inside a SEQUENCE.
const MAX_ES256_DER_LEN: usize = 72;

/// Everything of a P-256 SubjectPublicKeyInfo (RFC 5480) before the point:
/// `SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 }, BIT STRING {`.
/// DER has one encoding for a value, so comparing this prefix byte for byte
/// accepts exactly that algorithm identifier with exactly those parameters.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
/// Everything of an Ed25519 SubjectPublicKeyInfo (RFC 8410) before the key:
/// `SEQUENCE { SEQUENCE { id-Ed25519 }, BIT STRING {`. RFC 8410 requires the
/// parameters to be absent, and this prefix has none.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The encodings of the Ed25519 points of small order, with the sign bit
/// (the top bit of the last byte) cleared. There are eight such points and,
/// counting non-canonical spellings and both sign bits, fourteen encodings;
/// clearing the sign bit maps them onto these seven.
///
/// The table was computed for this crate from the curve equation with plain
/// integer arithmetic (every y below 2^255 whose point has order 1, 2, 4 or
/// 8), and agrees with the published lists of low-order points.
const ED25519_SMALL_ORDER: [[u8; FIELD_LEN]; 7] = [
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// The prime 2^255 - 19, little-endian. An Ed25519 public key is a value of
/// `y` below this prime and one sign bit.
const ED25519_FIELD_PRIME: [u8; FIELD_LEN] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

/// The key bytes, by algorithm.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Repr {
    /// A point on P-256: the uncompressed SEC1 encoding, and its two
    /// coordinates for the JWK form.
    Es256 {
        sec1: [u8; P256_POINT_LEN],
        x: [u8; FIELD_LEN],
        y: [u8; FIELD_LEN],
    },
    /// An Ed25519 public key as RFC 8032 encodes it.
    Ed25519([u8; FIELD_LEN]),
}

/// A public key that has been checked, with the algorithm it is for.
///
/// A value of this type is a well-formed key: a P-256 key is a point on the
/// curve in uncompressed form, and an Ed25519 key is 32 bytes that are not a
/// small-order point. Whether the key is *trusted* is a separate question
/// that only the caller can answer, by where the key came from.
///
/// The serde form is a JWK object (RFC 7517) with the members `crv`, `kty`,
/// `x` and, for P-256, `y`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey {
    repr: Repr,
    /// The RFC 7638 thumbprint. It is computed when the key is built so that
    /// reading it cannot fail.
    key_id: KeyId,
}

impl PublicKey {
    /// Builds a key from its raw bytes.
    ///
    /// * [`SignatureAlgorithm::Es256`]: the 65-byte uncompressed SEC1 point,
    ///   `0x04 || x || y`. The compressed form, the point at infinity and
    ///   SubjectPublicKeyInfo are refused: one key has one spelling here.
    /// * [`SignatureAlgorithm::Ed25519`]: the 32 bytes of RFC 8032.
    ///
    /// # Errors
    /// Returns [`KeyError`] when the length or the encoding is wrong, when a
    /// P-256 point is not on the curve, or when an Ed25519 key is one of the
    /// small-order points.
    ///
    /// An Ed25519 key that is not a small-order point but does not decode to
    /// a curve point at all is accepted here, because the library offers no
    /// check for it; no signature ever verifies under such a key.
    pub fn from_bytes(algorithm: SignatureAlgorithm, bytes: &[u8]) -> Result<Self, KeyError> {
        let repr = match algorithm {
            SignatureAlgorithm::Es256 => {
                let sec1 =
                    <[u8; P256_POINT_LEN]>::try_from(bytes).map_err(|_| KeyError::InvalidLength)?;
                let (form, coordinates) = sec1.split_first().ok_or(KeyError::InvalidLength)?;
                if *form != SEC1_UNCOMPRESSED {
                    return Err(KeyError::InvalidEncoding);
                }
                let (x, y) = coordinates
                    .split_at_checked(FIELD_LEN)
                    .ok_or(KeyError::InvalidLength)?;
                let x = <[u8; FIELD_LEN]>::try_from(x).map_err(|_| KeyError::InvalidLength)?;
                let y = <[u8; FIELD_LEN]>::try_from(y).map_err(|_| KeyError::InvalidLength)?;
                // The library's parser also takes compressed points and whole
                // SubjectPublicKeyInfo documents. The length and the leading
                // byte were fixed above, so here it can only be deciding
                // whether (x, y) is on the curve.
                lc::ParsedPublicKey::new(&lc::ECDSA_P256_SHA256_FIXED, sec1)
                    .map_err(|_| KeyError::NotOnCurve)?;
                Repr::Es256 { sec1, x, y }
            }
            SignatureAlgorithm::Ed25519 => {
                let key =
                    <[u8; FIELD_LEN]>::try_from(bytes).map_err(|_| KeyError::InvalidLength)?;
                if is_small_order_ed25519(&key) {
                    return Err(KeyError::WeakKey);
                }
                if !is_canonical_ed25519(&key) {
                    return Err(KeyError::InvalidEncoding);
                }
                Repr::Ed25519(key)
            }
        };
        let key_id = thumbprint(&repr)?;
        Ok(Self { repr, key_id })
    }

    /// Builds a key from a DER SubjectPublicKeyInfo, the form inside X.509
    /// certificates and `-----BEGIN PUBLIC KEY-----` files (without the PEM
    /// armour).
    ///
    /// Only two documents are accepted, byte for byte: `id-ecPublicKey` with
    /// the `prime256v1` parameter and an uncompressed point, and `id-Ed25519`
    /// with no parameters. Other curves, explicit curve parameters, a
    /// compressed point and trailing bytes are all refused.
    ///
    /// # Errors
    /// Returns [`KeyError::UnsupportedSpki`] for any other document, and the
    /// errors of [`PublicKey::from_bytes`] for the key inside.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, KeyError> {
        if let Some(point) = der.strip_prefix(&P256_SPKI_PREFIX) {
            if point.len() != P256_POINT_LEN {
                return Err(KeyError::UnsupportedSpki);
            }
            return Self::from_bytes(SignatureAlgorithm::Es256, point);
        }
        if let Some(key) = der.strip_prefix(&ED25519_SPKI_PREFIX) {
            if key.len() != FIELD_LEN {
                return Err(KeyError::UnsupportedSpki);
            }
            return Self::from_bytes(SignatureAlgorithm::Ed25519, key);
        }
        Err(KeyError::UnsupportedSpki)
    }

    /// The key as a DER SubjectPublicKeyInfo; the inverse of
    /// [`PublicKey::from_spki_der`].
    #[must_use]
    pub fn to_spki_der(&self) -> Vec<u8> {
        match &self.repr {
            Repr::Es256 { sec1, .. } => [P256_SPKI_PREFIX.as_slice(), sec1.as_slice()].concat(),
            Repr::Ed25519(key) => [ED25519_SPKI_PREFIX.as_slice(), key.as_slice()].concat(),
        }
    }

    /// The algorithm this key verifies.
    #[must_use]
    pub fn algorithm(&self) -> SignatureAlgorithm {
        match &self.repr {
            Repr::Es256 { .. } => SignatureAlgorithm::Es256,
            Repr::Ed25519(_) => SignatureAlgorithm::Ed25519,
        }
    }

    /// The raw key bytes, in the form [`PublicKey::from_bytes`] takes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match &self.repr {
            Repr::Es256 { sec1, .. } => sec1,
            Repr::Ed25519(key) => key,
        }
    }

    /// The identifier of this key: its RFC 7638 JWK thumbprint with SHA-256,
    /// as unpadded base64url (43 characters).
    ///
    /// The identifier is a function of the key alone, so two parties that
    /// hold the same key agree on it without coordination. It identifies the
    /// key and says nothing about whether the key is trusted.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.key_id.clone()
    }

    /// The key as a JWK in the canonical form of RFC 7638: the required
    /// members only, in lexicographic order, with no whitespace. The SHA-256
    /// digest of this text is the thumbprint.
    #[must_use]
    pub fn to_jwk(&self) -> String {
        canonical_jwk(&self.repr)
    }

    /// The `crv`, `kty`, `x` and `y` members of the JWK form.
    pub(super) fn jwk_members(&self) -> (&'static str, &'static str, String, Option<String>) {
        match &self.repr {
            Repr::Es256 { x, y, .. } => ("P-256", "EC", b64url_encode(x), Some(b64url_encode(y))),
            Repr::Ed25519(key) => ("Ed25519", "OKP", b64url_encode(key), None),
        }
    }

    /// Checks that `signature` is a signature of `message` under this key.
    ///
    /// The signature must be exactly 64 bytes: `r || s` for ES256, the
    /// RFC 8032 form for Ed25519. A DER-encoded ECDSA signature is refused;
    /// use [`PublicKey::verify_es256_der`] where DER is the expected form.
    ///
    /// The algorithm is the key's. Nothing that arrives with the message can
    /// select another.
    ///
    /// # Errors
    /// Returns [`SignatureError::InvalidLength`] for a signature of another
    /// length and [`SignatureError::Invalid`] when it does not verify.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SignatureError> {
        if signature.len() != SIGNATURE_LEN {
            return Err(SignatureError::InvalidLength);
        }
        let (algorithm, key): (&'static dyn lc::VerificationAlgorithm, &[u8]) = match &self.repr {
            Repr::Es256 { sec1, .. } => (&lc::ECDSA_P256_SHA256_FIXED, sec1),
            Repr::Ed25519(key) => (&lc::ED25519, key),
        };
        lc::UnparsedPublicKey::new(algorithm, key)
            .verify(message, signature)
            .map_err(|_| SignatureError::Invalid)
    }

    /// Like [`verify`](Self::verify), but rejects ES256 signatures whose S
    /// component exceeds half the curve order.
    ///
    /// Product-issued tokens always carry the low-S spelling (the signer
    /// normalises), so a high-S signature on a product token is a second
    /// spelling forged by an observer. Third-party tokens that may carry
    /// either spelling should use the lenient [`verify`](Self::verify).
    ///
    /// For Ed25519 this is identical to `verify`: the library already
    /// rejects the second spelling.
    ///
    /// # Errors
    /// Returns [`SignatureError::HighS`] when the S component is too large,
    /// or the errors of [`verify`](Self::verify).
    pub fn verify_low_s(&self, message: &[u8], signature: &[u8]) -> Result<(), SignatureError> {
        if let Repr::Es256 { .. } = &self.repr
            && let Ok(array) = <&[u8; 64]>::try_from(signature)
            && super::low_s::is_high_s_p256(array)
        {
            return Err(SignatureError::HighS);
        }
        self.verify(message, signature)
    }

    /// Checks an ES256 signature in ASN.1 DER form, as X.509 and many
    /// command-line tools produce it, against `message` under this key.
    ///
    /// The fixed 64-byte form is refused here, so the two forms cannot be
    /// confused.
    ///
    /// # Errors
    /// Returns [`SignatureError::WrongAlgorithm`] for an Ed25519 key,
    /// [`SignatureError::InvalidLength`] for more than 72 bytes, and
    /// [`SignatureError::Invalid`] when the signature is not strict DER or
    /// does not verify.
    pub fn verify_es256_der(
        &self,
        message: &[u8],
        der_signature: &[u8],
    ) -> Result<(), SignatureError> {
        let sec1 = match &self.repr {
            Repr::Es256 { sec1, .. } => sec1,
            Repr::Ed25519(_) => return Err(SignatureError::WrongAlgorithm),
        };
        if der_signature.len() > MAX_ES256_DER_LEN {
            return Err(SignatureError::InvalidLength);
        }
        lc::UnparsedPublicKey::new(&lc::ECDSA_P256_SHA256_ASN1, sec1)
            .verify(message, der_signature)
            .map_err(|_| SignatureError::Invalid)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("algorithm", &self.algorithm().as_str())
            .field("key_id", &self.key_id.as_str())
            .finish()
    }
}

/// The canonical JWK text of RFC 7638 section 3.2 for a key.
fn canonical_jwk(repr: &Repr) -> String {
    // The values are fixed names and base64url text, none of which needs
    // JSON escaping, so the text can be assembled directly; a JSON library
    // would not promise the member order the thumbprint depends on.
    match repr {
        Repr::Es256 { x, y, .. } => format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            b64url_encode(x),
            b64url_encode(y)
        ),
        Repr::Ed25519(key) => format!(
            r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#,
            b64url_encode(key)
        ),
    }
}

/// The RFC 7638 thumbprint of a key, as a key identifier.
fn thumbprint(repr: &Repr) -> Result<KeyId, KeyError> {
    let digest = sha256(canonical_jwk(repr).as_bytes());
    // 43 characters of base64url are always a valid key identifier, so this
    // does not fail; the error is mapped instead of unwrapped.
    KeyId::parse(&b64url_encode(digest.as_bytes())).map_err(|_| KeyError::Internal)
}

/// Whether the `y` coordinate of an Ed25519 public key is below the field
/// prime, which is the one spelling RFC 8032 section 5.1.3 allows.
///
/// The library reduces `y` modulo the prime when it decodes a key and does
/// not refuse a value at or above it, so `y` and `y + p` (possible for `y`
/// below 19) would both be accepted as the same key. They would then be two
/// different [`PublicKey`] values with two different key identifiers, and a
/// signer counted by key could be counted twice. Refusing the second spelling
/// keeps one key to one identifier, as for P-256.
fn is_canonical_ed25519(key: &[u8; FIELD_LEN]) -> bool {
    let mut y = *key;
    if let Some(last) = y.last_mut() {
        *last &= 0x7f;
    }
    // Compare as big-endian numbers by walking both from the last byte.
    y.iter().rev().cmp(ED25519_FIELD_PRIME.iter().rev()).is_lt()
}

/// Whether an Ed25519 public key is a point of small order.
///
/// Under such a key some signatures verify for every message (for example
/// the all-zero key with a suitable signature), so a party that can choose
/// its own "public key" could present one signature as covering anything.
/// RFC 8032 verification, which the library implements, does not exclude
/// these keys, so they are excluded when the key is built.
fn is_small_order_ed25519(key: &[u8; FIELD_LEN]) -> bool {
    let mut masked = *key;
    if let Some(last) = masked.last_mut() {
        *last &= 0x7f;
    }
    // Public keys are public: a plain comparison leaks nothing that matters.
    ED25519_SMALL_ORDER.contains(&masked)
}

#[cfg(test)]
mod tests {
    use super::super::testkeys::*;
    use super::*;

    fn p256() -> PublicKey {
        PublicKey::from_bytes(SignatureAlgorithm::Es256, &hex::decode(P256_POINT).unwrap()).unwrap()
    }

    fn ed() -> PublicKey {
        PublicKey::from_bytes(
            SignatureAlgorithm::Ed25519,
            &hex::decode(ED_PUBLIC).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn rfc_7638_thumbprint_of_a_p256_key_matches_an_independent_computation() {
        let key = p256();
        assert_eq!(key.to_jwk(), P256_JWK);
        assert_eq!(key.key_id().as_str(), P256_THUMBPRINT);
    }

    #[test]
    fn rfc_8037_thumbprint_of_an_ed25519_key() {
        let key = PublicKey::from_bytes(
            SignatureAlgorithm::Ed25519,
            &hex::decode(RFC8032_PUBLIC).unwrap(),
        )
        .unwrap();
        assert_eq!(key.to_jwk(), RFC8037_JWK);
        assert_eq!(key.key_id().as_str(), RFC8037_THUMBPRINT);
        assert_eq!(ed().to_jwk(), ED_JWK);
        assert_eq!(ed().key_id().as_str(), ED_THUMBPRINT);
    }

    #[test]
    fn ed25519_rfc_8032_test_1_verifies() {
        let key = PublicKey::from_bytes(
            SignatureAlgorithm::Ed25519,
            &hex::decode(RFC8032_PUBLIC).unwrap(),
        )
        .unwrap();
        let signature = hex::decode(RFC8032_SIG).unwrap();
        key.verify(b"", &signature).unwrap();
        assert_eq!(key.verify(b"x", &signature), Err(SignatureError::Invalid));
    }

    #[test]
    fn verifies_signatures_made_by_openssl() {
        p256()
            .verify(MESSAGE, &hex::decode(P256_SIG_FIXED).unwrap())
            .unwrap();
        p256()
            .verify_es256_der(MESSAGE, &hex::decode(P256_SIG_DER).unwrap())
            .unwrap();
        ed().verify(MESSAGE, &hex::decode(ED_SIG).unwrap()).unwrap();
    }

    /// An Ed25519 signature is `R || S` with `S` below the order `L` of the
    /// group. `S + L` satisfies the same equation, and a verifier that does
    /// not reduce-check `S` accepts it as a second spelling of the signature.
    /// This one does not (RFC 8032, section 5.1.7), which is why only ES256
    /// has two spellings here.
    #[test]
    fn an_ed25519_signature_has_one_spelling() {
        // L = 2^252 + 27742317777372353535851937790883648493, little-endian.
        const L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let signature = hex::decode(ED_SIG).unwrap();
        ed().verify(MESSAGE, &signature).unwrap();

        let mut twin = signature.clone();
        let mut carry = 0_u16;
        for (byte, order) in twin[32..].iter_mut().zip(L) {
            let sum = u16::from(*byte) + u16::from(order) + carry;
            *byte = u8::try_from(sum & 0xff).unwrap();
            carry = sum >> 8;
        }
        // `S` is below `L` and `2L` is below `2^256`, so the sum fits.
        assert_eq!(carry, 0);
        assert_ne!(twin, signature);
        assert_eq!(twin[..32], signature[..32]);
        assert_eq!(ed().verify(MESSAGE, &twin), Err(SignatureError::Invalid));
    }

    #[test]
    fn der_is_refused_by_verify_and_fixed_is_refused_by_verify_es256_der() {
        let der = hex::decode(P256_SIG_DER).unwrap();
        let fixed = hex::decode(P256_SIG_FIXED).unwrap();
        assert_eq!(
            p256().verify(MESSAGE, &der),
            Err(SignatureError::InvalidLength)
        );
        assert_eq!(
            p256().verify_es256_der(MESSAGE, &fixed),
            Err(SignatureError::Invalid)
        );
    }

    #[test]
    fn verify_es256_der_refuses_an_ed25519_key() {
        assert_eq!(
            ed().verify_es256_der(MESSAGE, &hex::decode(P256_SIG_DER).unwrap()),
            Err(SignatureError::WrongAlgorithm)
        );
        assert_eq!(
            ed().verify_es256_der(MESSAGE, &hex::decode(ED_SIG).unwrap()),
            Err(SignatureError::WrongAlgorithm)
        );
    }

    #[test]
    fn der_signatures_must_be_strict_and_bounded() {
        let der = hex::decode(P256_SIG_DER).unwrap();
        let mut trailing = der.clone();
        trailing.push(0);
        assert_eq!(
            p256().verify_es256_der(MESSAGE, &trailing),
            Err(SignatureError::Invalid)
        );
        assert_eq!(
            p256().verify_es256_der(MESSAGE, &der[..der.len() - 1]),
            Err(SignatureError::Invalid)
        );
        assert_eq!(
            p256().verify_es256_der(MESSAGE, &[]),
            Err(SignatureError::Invalid)
        );
        assert_eq!(
            p256().verify_es256_der(MESSAGE, &[0x30; 73]),
            Err(SignatureError::InvalidLength)
        );
        // A BER long-form length for the outer SEQUENCE is not DER.
        let mut ber = vec![0x30, 0x81, der[1]];
        ber.extend_from_slice(&der[2..]);
        assert_eq!(
            p256().verify_es256_der(MESSAGE, &ber),
            Err(SignatureError::Invalid)
        );
    }

    #[test]
    fn the_malleable_twin_of_an_ecdsa_signature_also_verifies() {
        // This is the reason signature bytes are never an identifier: the
        // twin was computed by anyone, without the private key.
        let twin = hex::decode(P256_SIG_TWIN).unwrap();
        assert_ne!(twin, hex::decode(P256_SIG_FIXED).unwrap());
        p256().verify(MESSAGE, &twin).unwrap();
    }

    #[test]
    fn a_flipped_bit_in_the_message_fails() {
        let fixed = hex::decode(P256_SIG_FIXED).unwrap();
        let ed_sig = hex::decode(ED_SIG).unwrap();
        for position in 0..MESSAGE.len() {
            let mut message = MESSAGE.to_vec();
            message[position] ^= 0x01;
            assert_eq!(
                p256().verify(&message, &fixed),
                Err(SignatureError::Invalid)
            );
            assert_eq!(ed().verify(&message, &ed_sig), Err(SignatureError::Invalid));
        }
    }

    #[test]
    fn a_flipped_bit_in_the_signature_fails() {
        let fixed = hex::decode(P256_SIG_FIXED).unwrap();
        let ed_sig = hex::decode(ED_SIG).unwrap();
        for position in 0..64 {
            for bit in 0..8u32 {
                let mut bad = fixed.clone();
                bad[position] ^= 1u8.rotate_left(bit);
                assert_eq!(p256().verify(MESSAGE, &bad), Err(SignatureError::Invalid));
                let mut bad = ed_sig.clone();
                bad[position] ^= 1u8.rotate_left(bit);
                assert_eq!(ed().verify(MESSAGE, &bad), Err(SignatureError::Invalid));
            }
        }
    }

    #[test]
    fn a_flipped_bit_in_the_key_fails_or_is_not_a_key() {
        let fixed = hex::decode(P256_SIG_FIXED).unwrap();
        let point = hex::decode(P256_POINT).unwrap();
        for position in 0..point.len() {
            let mut bad = point.clone();
            bad[position] ^= 0x01;
            match PublicKey::from_bytes(SignatureAlgorithm::Es256, &bad) {
                Ok(key) => assert_eq!(key.verify(MESSAGE, &fixed), Err(SignatureError::Invalid)),
                Err(error) => assert!(
                    matches!(error, KeyError::NotOnCurve | KeyError::InvalidEncoding),
                    "{error:?}"
                ),
            }
        }
        let ed_sig = hex::decode(ED_SIG).unwrap();
        let public = hex::decode(ED_PUBLIC).unwrap();
        for position in 0..public.len() {
            let mut bad = public.clone();
            bad[position] ^= 0x01;
            let key = PublicKey::from_bytes(SignatureAlgorithm::Ed25519, &bad).unwrap();
            assert_eq!(key.verify(MESSAGE, &ed_sig), Err(SignatureError::Invalid));
        }
    }

    #[test]
    fn a_signature_of_one_algorithm_fails_under_a_key_of_the_other() {
        assert_eq!(
            p256().verify(MESSAGE, &hex::decode(ED_SIG).unwrap()),
            Err(SignatureError::Invalid)
        );
        assert_eq!(
            ed().verify(MESSAGE, &hex::decode(P256_SIG_FIXED).unwrap()),
            Err(SignatureError::Invalid)
        );
    }

    #[test]
    fn wrong_length_signatures_are_errors_not_panics() {
        for key in [p256(), ed()] {
            for len in [0usize, 1, 32, 63, 65, 71, 72, 128, 4096] {
                assert_eq!(
                    key.verify(MESSAGE, &vec![0x11; len]),
                    Err(SignatureError::InvalidLength),
                    "{len}"
                );
            }
        }
    }

    #[test]
    fn wrong_length_keys_are_errors_not_panics() {
        for len in [0usize, 1, 31, 32, 33, 64, 66, 91, 4096] {
            assert_eq!(
                PublicKey::from_bytes(SignatureAlgorithm::Es256, &vec![0x04; len]).unwrap_err(),
                KeyError::InvalidLength,
                "{len}"
            );
        }
        for len in [0usize, 1, 31, 33, 44, 64, 65, 4096] {
            assert_eq!(
                PublicKey::from_bytes(SignatureAlgorithm::Ed25519, &vec![0x04; len]).unwrap_err(),
                KeyError::InvalidLength,
                "{len}"
            );
        }
    }

    #[test]
    fn a_compressed_p256_point_is_refused() {
        let point = hex::decode(P256_POINT).unwrap();
        // 0x02 for an even y; the y of the test key ends in 0x48.
        let mut compressed = vec![0x02];
        compressed.extend_from_slice(&point[1..33]);
        assert_eq!(
            PublicKey::from_bytes(SignatureAlgorithm::Es256, &compressed).unwrap_err(),
            KeyError::InvalidLength
        );
        // The same 65 bytes with a compressed or hybrid form byte.
        for form in [0x00u8, 0x02, 0x03, 0x06, 0x07] {
            let mut bad = point.clone();
            bad[0] = form;
            assert_eq!(
                PublicKey::from_bytes(SignatureAlgorithm::Es256, &bad).unwrap_err(),
                KeyError::InvalidEncoding,
                "{form:#x}"
            );
        }
    }

    #[test]
    fn the_point_at_infinity_and_off_curve_points_are_refused() {
        // SEC1 encodes the point at infinity as the single byte 0x00.
        assert_eq!(
            PublicKey::from_bytes(SignatureAlgorithm::Es256, &[0x00]).unwrap_err(),
            KeyError::InvalidLength
        );
        let mut zero = [0u8; 65];
        zero[0] = 0x04;
        assert_eq!(
            PublicKey::from_bytes(SignatureAlgorithm::Es256, &zero).unwrap_err(),
            KeyError::NotOnCurve
        );
        let mut off = hex::decode(P256_POINT).unwrap();
        off[64] ^= 0x01;
        assert_eq!(
            PublicKey::from_bytes(SignatureAlgorithm::Es256, &off).unwrap_err(),
            KeyError::NotOnCurve
        );
        // A coordinate that is not below the field prime.
        let mut big = vec![0x04];
        big.extend_from_slice(&[0xff; 64]);
        assert_eq!(
            PublicKey::from_bytes(SignatureAlgorithm::Es256, &big).unwrap_err(),
            KeyError::NotOnCurve
        );
    }

    #[test]
    fn small_order_ed25519_keys_are_refused_with_either_sign_bit() {
        for encoding in ED25519_SMALL_ORDER {
            assert_eq!(
                PublicKey::from_bytes(SignatureAlgorithm::Ed25519, &encoding).unwrap_err(),
                KeyError::WeakKey
            );
            let mut with_sign = encoding;
            with_sign[31] |= 0x80;
            assert_eq!(
                PublicKey::from_bytes(SignatureAlgorithm::Ed25519, &with_sign).unwrap_err(),
                KeyError::WeakKey
            );
        }
    }

    #[test]
    fn a_non_canonical_ed25519_y_coordinate_is_refused() {
        // y and y + p decode to one point, so a key whose y is at or above
        // the prime is a second spelling of another key.
        let prime = ED25519_FIELD_PRIME;
        // y = p + 2: not small order, and not below p.
        let mut above = prime;
        above[0] = 0xef;
        for sign in [0x00u8, 0x80] {
            let mut key = above;
            key[31] |= sign;
            assert_eq!(
                PublicKey::from_bytes(SignatureAlgorithm::Ed25519, &key).unwrap_err(),
                KeyError::InvalidEncoding,
                "sign bit {sign:#x}"
            );
        }
        // y = p - 2 is below the prime and is not refused on this ground.
        let mut below = prime;
        below[0] = 0xeb;
        assert!(is_canonical_ed25519(&below));
        assert!(!is_canonical_ed25519(&prime));
        assert!(!is_canonical_ed25519(&above));
        // The two keys in the test vectors are canonical.
        for hex_key in [ED_PUBLIC, RFC8032_PUBLIC] {
            let bytes = hex::decode(hex_key).unwrap();
            assert!(PublicKey::from_bytes(SignatureAlgorithm::Ed25519, &bytes).is_ok());
        }
    }

    #[test]
    fn the_small_order_check_is_what_stops_a_universal_forgery() {
        // Under the identity point as the "public key", the signature
        // (R = identity, S = 0) satisfies the RFC 8032 equation for every
        // message. The library accepts it, which is why this crate refuses
        // the key. If the library ever starts refusing it, this test shows
        // that and the check stays as defence in depth.
        let mut identity = [0u8; 32];
        identity[0] = 0x01;
        let mut signature = [0u8; 64];
        signature[0] = 0x01;
        let library_accepts = |message: &[u8]| {
            lc::UnparsedPublicKey::new(&lc::ED25519, identity)
                .verify(message, &signature)
                .is_ok()
        };
        assert!(
            library_accepts(b"any message") && library_accepts(b"another message"),
            "the library now rejects the identity key; keep the check, update this test"
        );
        assert_eq!(
            PublicKey::from_bytes(SignatureAlgorithm::Ed25519, &identity).unwrap_err(),
            KeyError::WeakKey
        );
    }

    #[test]
    fn spki_round_trips_for_both_algorithms() {
        let spki = hex::decode(P256_SPKI).unwrap();
        let key = PublicKey::from_spki_der(&spki).unwrap();
        assert_eq!(key, p256());
        assert_eq!(key.to_spki_der(), spki);

        let spki = hex::decode(ED_SPKI).unwrap();
        let key = PublicKey::from_spki_der(&spki).unwrap();
        assert_eq!(key, ed());
        assert_eq!(key.to_spki_der(), spki);
    }

    #[test]
    fn spki_with_any_other_algorithm_identifier_is_refused() {
        let p256_spki = hex::decode(P256_SPKI).unwrap();
        let ed_spki = hex::decode(ED_SPKI).unwrap();

        // secp384r1 (1.3.132.0.34) in place of prime256v1, lengths adjusted.
        let p384_header = hex::decode("3056301006072a8648ce3d020106052b81040022034200").unwrap();
        let mut p384 = p384_header;
        p384.extend_from_slice(&p256_spki[26..]);
        // X25519 (1.3.101.110) and Ed448 (1.3.101.113) in place of Ed25519.
        let mut x25519 = ed_spki.clone();
        x25519[8] = 0x6e;
        let mut ed448 = ed_spki.clone();
        ed448[8] = 0x71;
        // id-ecPublicKey with the curve OID one bit off.
        let mut other_curve = p256_spki.clone();
        other_curve[22] ^= 0x01;
        // Ed25519 with an explicit NULL parameter, which RFC 8410 forbids.
        let null_params = hex::decode("302c300706032b65700500032100").unwrap();
        let mut ed_null = null_params;
        ed_null.extend_from_slice(&ed_spki[12..]);
        // An RSA key header.
        let rsa = hex::decode("30819f300d06092a864886f70d010101050003818d00").unwrap();

        for (name, der) in [
            ("p384", p384),
            ("x25519", x25519),
            ("ed448", ed448),
            ("other curve", other_curve),
            ("null parameters", ed_null),
            ("rsa", rsa),
            ("empty", Vec::new()),
            ("raw point", hex::decode(P256_POINT).unwrap()),
            ("raw ed25519", hex::decode(ED_PUBLIC).unwrap()),
        ] {
            assert_eq!(
                PublicKey::from_spki_der(&der).unwrap_err(),
                KeyError::UnsupportedSpki,
                "{name}"
            );
        }
    }

    #[test]
    fn spki_with_trailing_or_missing_bytes_is_refused() {
        for spki in [
            hex::decode(P256_SPKI).unwrap(),
            hex::decode(ED_SPKI).unwrap(),
        ] {
            let mut longer = spki.clone();
            longer.push(0);
            assert_eq!(
                PublicKey::from_spki_der(&longer).unwrap_err(),
                KeyError::UnsupportedSpki
            );
            assert_eq!(
                PublicKey::from_spki_der(&spki[..spki.len() - 1]).unwrap_err(),
                KeyError::UnsupportedSpki
            );
        }
    }

    #[test]
    fn spki_with_a_compressed_point_is_refused() {
        // id-ecPublicKey, prime256v1, BIT STRING of 34 bytes holding 02 || x.
        let point = hex::decode(P256_POINT).unwrap();
        let mut der = hex::decode("3039301306072a8648ce3d020106082a8648ce3d030107032200").unwrap();
        der.push(0x02);
        der.extend_from_slice(&point[1..33]);
        assert_eq!(
            PublicKey::from_spki_der(&der).unwrap_err(),
            KeyError::UnsupportedSpki
        );
    }

    #[test]
    fn spki_with_an_off_curve_point_is_refused() {
        let mut spki = hex::decode(P256_SPKI).unwrap();
        let last = spki.len() - 1;
        spki[last] ^= 0x01;
        assert_eq!(
            PublicKey::from_spki_der(&spki).unwrap_err(),
            KeyError::NotOnCurve
        );
    }

    #[test]
    fn raw_bytes_round_trip() {
        for key in [p256(), ed()] {
            let again = PublicKey::from_bytes(key.algorithm(), key.as_bytes()).unwrap();
            assert_eq!(again, key);
            assert_eq!(again.key_id(), key.key_id());
        }
        assert_eq!(p256().algorithm(), SignatureAlgorithm::Es256);
        assert_eq!(ed().algorithm(), SignatureAlgorithm::Ed25519);
        assert_ne!(p256(), ed());
    }

    #[test]
    fn verify_low_s_rejects_the_high_s_twin_and_accepts_the_low_s_one() {
        let fixed = hex::decode(P256_SIG_FIXED).unwrap();
        let twin = hex::decode(P256_SIG_TWIN).unwrap();
        // The lenient verifier accepts both spellings.
        p256().verify(MESSAGE, &fixed).unwrap();
        p256().verify(MESSAGE, &twin).unwrap();
        // The strict verifier rejects the high-S spelling.
        assert_eq!(
            p256().verify_low_s(MESSAGE, &fixed),
            Err(SignatureError::HighS)
        );
        // The strict verifier accepts the low-S spelling.
        p256().verify_low_s(MESSAGE, &twin).unwrap();
    }

    #[test]
    fn verify_low_s_is_identical_to_verify_for_ed25519() {
        let sig = hex::decode(ED_SIG).unwrap();
        ed().verify_low_s(MESSAGE, &sig).unwrap();
        let mut bad = sig.clone();
        bad[0] ^= 0x01;
        assert_eq!(
            ed().verify_low_s(MESSAGE, &bad),
            Err(SignatureError::Invalid)
        );
    }

    #[test]
    fn signing_always_produces_low_s() {
        let key = super::super::SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        for _ in 0..64 {
            let sig = key.sign(MESSAGE).unwrap();
            let array: &[u8; 64] = sig.as_slice().try_into().unwrap();
            assert!(
                !super::super::low_s::is_high_s_p256(array),
                "signer produced a high-S signature"
            );
        }
    }

    #[test]
    fn debug_names_the_algorithm_and_the_key_id() {
        let shown = format!("{:?}", p256());
        assert!(shown.contains("ES256"));
        assert!(shown.contains(P256_THUMBPRINT));
    }
}
