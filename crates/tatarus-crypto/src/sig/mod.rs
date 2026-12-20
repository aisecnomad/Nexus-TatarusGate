//! Signatures: ES256 and Ed25519.
//!
//! Two algorithms and no negotiation. A [`PublicKey`] knows its algorithm, so
//! the algorithm that checks a signature is chosen by the key the verifier
//! already trusts and never by a header that arrived with the signature.
//!
//! * **ES256** is ECDSA over P-256 with SHA-256. A signature is the 64 bytes
//!   `r || s`, each 32 bytes big-endian, as JWS uses. The ASN.1 DER form that
//!   X.509 and many tools produce is accepted only by
//!   [`PublicKey::verify_es256_der`], so each caller says which form it
//!   expects.
//! * **Ed25519** signatures are the 64 bytes of RFC 8032.
//!
//! ECDSA signatures are malleable ((r, s) and (r, n - s) both verify), so nothing in the product may use signature bytes as an identifier or a deduplication key.
//! Identify a signed object by a digest of the bytes that were signed.

mod jwk;
pub(crate) mod low_s;
mod public;
mod signing;

use serde::{Deserialize, Serialize};
use tatarus_core::KeyId;

pub use self::low_s::normalize_s_low_p256;
pub use self::public::PublicKey;
pub use self::signing::SigningKey;

/// A signature algorithm the product uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SignatureAlgorithm {
    /// ECDSA over P-256 with SHA-256, signatures as fixed 64-byte `r || s`.
    #[serde(rename = "ES256")]
    Es256,
    /// Ed25519 (RFC 8032), without prehashing or context.
    #[serde(rename = "Ed25519")]
    Ed25519,
}

impl SignatureAlgorithm {
    /// Every algorithm, for code that must cover all of them.
    pub const ALL: [Self; 2] = [Self::Es256, Self::Ed25519];

    /// The stable name: `ES256` or `Ed25519`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Ed25519 => "Ed25519",
        }
    }

    /// Bytes in a signature of this algorithm. Both are 64.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::Es256 | Self::Ed25519 => 64,
        }
    }
}

impl std::fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a signature was not accepted.
///
/// All three mean the same thing to a caller: the message is not
/// authenticated. They are separate so a log line can tell a malformed input
/// from a forged one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SignatureError {
    /// The signature does not have the length the algorithm requires.
    #[error("signature has the wrong length for the algorithm")]
    InvalidLength,
    /// The operation is for another algorithm than the key's.
    #[error("the key is for another signature algorithm")]
    WrongAlgorithm,
    /// The signature does not verify for this message under this key.
    #[error("signature does not verify")]
    Invalid,
    /// The S component of an ES256 signature exceeds half the curve order.
    /// The signature is cryptographically valid but may be a second spelling
    /// forged by an observer; product-issued tokens always have low-S.
    #[error("ES256 signature has high-S")]
    HighS,
}

/// Why a signature could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SignError {
    /// The library, the random source or the signing device failed.
    #[error("signing failed")]
    Failed,
    /// The holder of the key refused this caller.
    #[error("the caller may not use this signing key")]
    Denied,
    /// The holder of the key could not be reached.
    #[error("the signing key is unavailable")]
    Unavailable,
}

/// Why bytes are not an acceptable key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// The key does not have the length its algorithm and encoding require.
    #[error("key has the wrong length")]
    InvalidLength,
    /// The key is not in the one accepted encoding. For P-256 that is the
    /// uncompressed SEC1 point.
    #[error("key is not in the accepted encoding")]
    InvalidEncoding,
    /// The coordinates are not a point on P-256.
    #[error("point is not on the curve")]
    NotOnCurve,
    /// The Ed25519 key is one of the small-order points, under which forged
    /// signatures verify.
    #[error("key is a small-order point")]
    WeakKey,
    /// The SubjectPublicKeyInfo is not exactly a P-256 or an Ed25519 key.
    #[error("SubjectPublicKeyInfo is not a P-256 or Ed25519 public key")]
    UnsupportedSpki,
    /// The JWK was refused.
    #[error("JWK refused: {0}")]
    Jwk(#[from] JwkError),
    /// The PKCS#8 document is not a private key of the stated algorithm.
    #[error("PKCS#8 document is not a private key of the stated algorithm")]
    Pkcs8,
    /// A key could not be generated.
    #[error("key generation failed")]
    Generation,
    /// The library gave an unexpected result. This is a bug, not bad input.
    #[error("internal error while handling a key")]
    Internal,
}

/// Why a JWK was refused. No variant carries text from the JWK.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JwkError {
    /// Not a JSON object, a member of the wrong type, a known member given
    /// twice, or longer than the size limit.
    #[error("not a well-formed JWK object")]
    Syntax,
    /// A required member is absent.
    #[error("member \"{0}\" is missing")]
    MissingMember(&'static str),
    /// The JWK contains private key material. A public key is expected, and a
    /// party that sends its private key has made a mistake worth stopping.
    #[error("the JWK contains private key material")]
    PrivateKey,
    /// `kty` is neither `EC` nor `OKP`.
    #[error("key type is not supported")]
    UnsupportedKeyType,
    /// `crv` is not `P-256` for `EC` or `Ed25519` for `OKP`.
    #[error("curve is not supported")]
    UnsupportedCurve,
    /// A coordinate is not exactly 32 bytes of unpadded canonical base64url.
    #[error("coordinate is not 32 bytes of canonical base64url")]
    InvalidCoordinate,
    /// `alg` is present and names another algorithm than the key's.
    #[error("\"alg\" does not match the key")]
    AlgorithmMismatch,
    /// `use` is present and is not `sig`.
    #[error("\"use\" is not \"sig\"")]
    UseMismatch,
    /// A member that has no meaning for this key type is present.
    #[error("member \"{0}\" does not belong to this key type")]
    UnexpectedMember(&'static str),
}

/// Something that signs with one key: a key in memory, or a key held by a key
/// manager or a hardware module.
///
/// The trait exists so that DSSE and JWS signing do not care where the key
/// lives. An implementation never reveals the private key.
pub trait Signer: Send + Sync {
    /// The algorithm of the key.
    fn algorithm(&self) -> SignatureAlgorithm;

    /// The identifier of the key: the RFC 7638 thumbprint of its public key.
    fn key_id(&self) -> KeyId;

    /// The public half of the key.
    fn public_key(&self) -> PublicKey;

    /// Signs `message`. The result is 64 bytes for both algorithms; for ES256
    /// it is the fixed-width `r || s` form.
    ///
    /// # Errors
    /// Returns [`SignError`] when the signature cannot be made. There is no
    /// partial result.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError>;
}

#[cfg(test)]
pub(crate) mod testkeys {
    //! Keys and signatures made by other software, for cross-checking.
    //!
    //! The P-256 and second Ed25519 key were generated for these tests with
    //! OpenSSL 3.0.13 and are not used anywhere else:
    //!
    //! ```text
    //! openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256
    //! openssl genpkey -algorithm ED25519
    //! openssl pkcs8 -topk8 -nocrypt -outform DER
    //! openssl pkey -pubout -outform DER
    //! openssl dgst -sha256 -sign            (ECDSA, DER signature)
    //! openssl pkeyutl -sign -rawin          (Ed25519)
    //! ```
    //!
    //! The JWK coordinates and RFC 7638 thumbprints were computed with
    //! Python 3 (`base64`, `hashlib`) from the SPKI bytes and the canonical
    //! JSON written by hand, without this crate.

    /// The message both OpenSSL keys signed.
    pub(crate) const MESSAGE: &[u8] =
        b"tatarusgate cross-implementation vector: ECDSA P-256 with SHA-256";

    pub(crate) const P256_PKCS8: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104206ab76ee1eed84f6e79aaa33445ab5a1f1615a3accc14cd3d4e9aba1ad36d2253a1440342000439d207f637b5cad5c3eb70e421c5a541f4092121ec3145e3dd2027a29653e6d05ca9359ee75be82f2138fb35180f42ce544cf9807d1e8041333f8ebc829e5d48";
    pub(crate) const P256_SPKI: &str = "3059301306072a8648ce3d020106082a8648ce3d0301070342000439d207f637b5cad5c3eb70e421c5a541f4092121ec3145e3dd2027a29653e6d05ca9359ee75be82f2138fb35180f42ce544cf9807d1e8041333f8ebc829e5d48";
    pub(crate) const P256_POINT: &str = "0439d207f637b5cad5c3eb70e421c5a541f4092121ec3145e3dd2027a29653e6d05ca9359ee75be82f2138fb35180f42ce544cf9807d1e8041333f8ebc829e5d48";
    pub(crate) const P256_X: &str = "OdIH9je1ytXD63DkIcWlQfQJISHsMUXj3SAnopZT5tA";
    pub(crate) const P256_Y: &str = "XKk1nudb6C8hOPs1GA9CzlRM-YB9HoBBMz-OvIKeXUg";
    pub(crate) const P256_JWK: &str = r#"{"crv":"P-256","kty":"EC","x":"OdIH9je1ytXD63DkIcWlQfQJISHsMUXj3SAnopZT5tA","y":"XKk1nudb6C8hOPs1GA9CzlRM-YB9HoBBMz-OvIKeXUg"}"#;
    /// base64url(SHA-256(P256_JWK)), computed with Python 3 hashlib.
    pub(crate) const P256_THUMBPRINT: &str = "1a9jwc6Y11qkcSwZm6QrNOVdk2kI0NSxXy34Act1qp4";
    /// OpenSSL's DER signature over [`MESSAGE`].
    pub(crate) const P256_SIG_DER: &str = "3045022038eee0c1cfee909e4357051ad055e1c9571bdb9ea271f40f950e28ca386bdf9f022100ed6f85195da55a7ec31b581f0065c95d6bf7f83a965dea3f9877b1c8dd4b312f";
    /// The same signature as `r || s`.
    pub(crate) const P256_SIG_FIXED: &str = "38eee0c1cfee909e4357051ad055e1c9571bdb9ea271f40f950e28ca386bdf9fed6f85195da55a7ec31b581f0065c95d6bf7f83a965dea3f9877b1c8dd4b312f";
    /// The other valid signature for the same message: `r || (n - s)`,
    /// computed with Python 3 integer arithmetic.
    pub(crate) const P256_SIG_TWIN: &str = "38eee0c1cfee909e4357051ad055e1c9571bdb9ea271f40f950e28ca386bdf9f12907ae5a25aa5823ce4a7e0ff9a36a250ef027310b9b4455b4218fa1f17f422";

    pub(crate) const ED_PKCS8: &str = "302e020100300506032b6570042204204f4025be90a0979289005d1fc8d34b3f9cc702f350b737f43cb7bbe592f1b55d";
    pub(crate) const ED_SPKI: &str =
        "302a300506032b6570032100809798420d767c479e1fbdcb92c5e8ad59692ac67967c686c075a998ed3604d1";
    pub(crate) const ED_PUBLIC: &str =
        "809798420d767c479e1fbdcb92c5e8ad59692ac67967c686c075a998ed3604d1";
    pub(crate) const ED_SIG: &str = "c5d9c2fccb345eef02a5338e99d8e50b30d33736c847f634e4adf3b1744238d01f331e6b6209ccb9c291de53bac1db72c1d5bb6b73ee712cfcd73a062f812d02";
    pub(crate) const ED_JWK: &str =
        r#"{"crv":"Ed25519","kty":"OKP","x":"gJeYQg12fEeeH73LksXorVlpKsZ5Z8aGwHWpmO02BNE"}"#;
    pub(crate) const ED_THUMBPRINT: &str = "LYqNxdWH4ggQ_tKyYqSjmn3A_rdd9hU-5N9K1kFZtI4";

    /// RFC 8032 section 7.1, test 1: public key, and signature of the empty
    /// message.
    pub(crate) const RFC8032_PUBLIC: &str =
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    pub(crate) const RFC8032_SIG: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
    /// The JWK and thumbprint of that key as given in RFC 8037 appendix A.2
    /// and A.3.
    pub(crate) const RFC8037_JWK: &str =
        r#"{"crv":"Ed25519","kty":"OKP","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#;
    pub(crate) const RFC8037_THUMBPRINT: &str = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";
}
