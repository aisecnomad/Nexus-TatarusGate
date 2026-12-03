//! The only TatarusGate crate that calls cryptographic primitives.
//!
//! Everything goes through `aws-lc-rs`, so the FIPS build the specification
//! requires (*Build and release integrity*, FIPS) is a feature switch on this
//! one crate (`aws-lc-rs/fips`), not a change scattered through the codebase.
//! No primitive or construction here is new: SHA-256, HMAC-SHA-256, HKDF
//! (RFC 5869), Ed25519 (RFC 8032) and ECDSA P-256 with fixed-width signatures
//! (JWS `ES256`, RFC 7518 §3.4).
//!
//! Key material never leaves the types in this crate as raw bytes, and no type
//! here prints key material in its `Debug` output.

use std::fmt;

use aws_lc_rs::signature::{self, KeyPair as _};
use aws_lc_rs::{constant_time, digest, hkdf, hmac, rand};

/// Failure of a cryptographic operation. Deliberately carries no detail: a
/// caller must treat every variant as "not verified".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// A signature did not verify.
    BadSignature,
    /// Key bytes were rejected.
    BadKey,
    /// The random number generator or another primitive failed.
    Unavailable,
    /// A digest string was not `sha256:` followed by 64 lowercase hex digits.
    BadDigest,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadSignature => "signature verification failed",
            Self::BadKey => "key rejected",
            Self::Unavailable => "cryptographic primitive unavailable",
            Self::BadDigest => "malformed digest",
        })
    }
}

impl std::error::Error for CryptoError {}

// ---------------------------------------------------------------------------
// Digests
// ---------------------------------------------------------------------------

/// A SHA-256 digest.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sha256Digest(pub [u8; 32]);

impl Sha256Digest {
    /// The `sha256:<64 hex>` form used by tool pins, receipts and AgentBOMs.
    #[must_use]
    pub fn prefixed(&self) -> String {
        format!("sha256:{}", hex::encode(self.0))
    }

    /// Lowercase hex without prefix.
    #[must_use]
    pub fn hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Parses the `sha256:<64 lowercase hex>` form strictly.
    ///
    /// # Errors
    /// [`CryptoError::BadDigest`] for any other shape, including uppercase hex,
    /// so one digest has exactly one spelling.
    pub fn parse_prefixed(text: &str) -> Result<Self, CryptoError> {
        let hex_part = text.strip_prefix("sha256:").ok_or(CryptoError::BadDigest)?;
        if hex_part.len() != 64
            || !hex_part
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(CryptoError::BadDigest);
        }
        let mut out = [0_u8; 32];
        hex::decode_to_slice(hex_part, &mut out).map_err(|_| CryptoError::BadDigest)?;
        Ok(Self(out))
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.prefixed())
    }
}

/// SHA-256 of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> Sha256Digest {
    let d = digest::digest(&digest::SHA256, data);
    let mut out = [0_u8; 32];
    out.copy_from_slice(d.as_ref());
    Sha256Digest(out)
}

/// SHA-256 over the concatenation of `parts`, without copying them together.
#[must_use]
pub fn sha256_parts(parts: &[&[u8]]) -> Sha256Digest {
    let mut ctx = digest::Context::new(&digest::SHA256);
    for part in parts {
        ctx.update(part);
    }
    let mut out = [0_u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    Sha256Digest(out)
}

/// Constant-time equality for secrets and MACs.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    #[allow(deprecated)]
    constant_time::verify_slices_are_equal(a, b).is_ok()
}

/// Fills a fresh array from the system CSPRNG.
///
/// # Errors
/// [`CryptoError::Unavailable`] if the generator fails; callers fail closed.
pub fn random_array<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut out = [0_u8; N];
    rand::fill(&mut out).map_err(|_| CryptoError::Unavailable)?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Keyed hashing and key derivation
// ---------------------------------------------------------------------------

/// An HMAC-SHA-256 key used for keyed hashes: argument hashes in receipts,
/// indexed-identifier hashes for argument provenance, spotlighting markers
/// and approval entry codes.
///
/// Keyed rather than plain hashes, because argument values are often guessable
/// (an amount, an account number): a plain hash in a receipt would let anyone
/// holding the receipt confirm a guess.
pub struct KeyedHasher {
    key: hmac::Key,
}

impl KeyedHasher {
    /// Wraps raw key bytes. Prefer [`MasterKey::derive`].
    #[must_use]
    pub fn from_bytes(key: &[u8]) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, key),
        }
    }

    /// The 32-byte tag of `data`.
    #[must_use]
    pub fn tag(&self, data: &[u8]) -> [u8; 32] {
        let t = hmac::sign(&self.key, data);
        let mut out = [0_u8; 32];
        out.copy_from_slice(t.as_ref());
        out
    }

    /// The tag over length-prefixed fields, so `("ab","c")` and `("a","bc")`
    /// never collide.
    #[must_use]
    pub fn tag_fields(&self, fields: &[&[u8]]) -> [u8; 32] {
        let mut ctx = hmac::Context::with_key(&self.key);
        for field in fields {
            ctx.update(&(field.len() as u64).to_be_bytes());
            ctx.update(field);
        }
        let mut out = [0_u8; 32];
        out.copy_from_slice(ctx.sign().as_ref());
        out
    }

    /// Verifies a tag in constant time.
    #[must_use]
    pub fn verify(&self, data: &[u8], tag: &[u8]) -> bool {
        hmac::verify(&self.key, data, tag).is_ok()
    }
}

impl fmt::Debug for KeyedHasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyedHasher(<redacted>)")
    }
}

/// A tenant master secret from which scoped, time-boxed keys are derived
/// (spec: *Key management*, "Hash + session keys derived via HKDF from tenant
/// master in KM; node gets only own node/pool + current 24 h epoch key").
///
/// In production this value lives in the key manager and only derived keys
/// reach nodes; this type exists so derivation is one audited function.
pub struct MasterKey {
    prk: hkdf::Prk,
}

/// What a derived key is for. Distinct purposes never share a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPurpose {
    /// Keyed hash of call arguments in receipts (per node, per 24 h epoch).
    ReceiptArguments,
    /// Indexed-identifier hashes for argument provenance (per tenant).
    ArgumentIndex,
    /// Approval entry codes (per tenant, per day; Token Service only).
    ApprovalCode,
    /// Sealing legacy MCP session and continuation state (per pool, per epoch).
    SessionSealing,
    /// Keyed digests of content blocks for zone tracking across turns.
    BlockLabel,
}

impl KeyPurpose {
    fn label(self) -> &'static [u8] {
        match self {
            Self::ReceiptArguments => b"receipt-arguments",
            Self::ArgumentIndex => b"argument-index",
            Self::ApprovalCode => b"approval-code",
            Self::SessionSealing => b"session-sealing",
            Self::BlockLabel => b"block-label",
        }
    }
}

struct OkmLen(usize);

impl hkdf::KeyType for OkmLen {
    fn len(&self) -> usize {
        self.0
    }
}

impl MasterKey {
    /// Builds from input keying material (at least 32 bytes).
    ///
    /// # Errors
    /// [`CryptoError::BadKey`] for short material.
    pub fn from_ikm(ikm: &[u8]) -> Result<Self, CryptoError> {
        if ikm.len() < 32 {
            return Err(CryptoError::BadKey);
        }
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"tatarusgate/master/v1");
        Ok(Self {
            prk: salt.extract(ikm),
        })
    }

    /// Derives the key for `purpose`, `scope` (node, pool or tenant id) and
    /// `epoch` (for example the UTC day number). Info fields are
    /// length-prefixed so no two (purpose, scope, epoch) triples collide.
    ///
    /// # Errors
    /// [`CryptoError::Unavailable`] if HKDF fails.
    pub fn derive(
        &self,
        purpose: KeyPurpose,
        scope: &str,
        epoch: u64,
    ) -> Result<KeyedHasher, CryptoError> {
        let label = purpose.label();
        let label_len = (label.len() as u64).to_be_bytes();
        let scope_len = (scope.len() as u64).to_be_bytes();
        let epoch_bytes = epoch.to_be_bytes();
        let info: [&[u8]; 6] = [
            b"tatarusgate/derive/v1",
            &label_len,
            label,
            &scope_len,
            scope.as_bytes(),
            &epoch_bytes,
        ];
        let okm = self
            .prk
            .expand(&info, OkmLen(32))
            .map_err(|_| CryptoError::Unavailable)?;
        let mut key = [0_u8; 32];
        okm.fill(&mut key).map_err(|_| CryptoError::Unavailable)?;
        let hasher = KeyedHasher::from_bytes(&key);
        key.fill(0);
        Ok(hasher)
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

// ---------------------------------------------------------------------------
// Ed25519: node audit keys, receipts, signed security state
// ---------------------------------------------------------------------------

/// DER prefix of an Ed25519 SubjectPublicKeyInfo (RFC 8410).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// An Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ed25519PublicKey(pub [u8; 32]);

impl Ed25519PublicKey {
    /// DER SubjectPublicKeyInfo encoding.
    #[must_use]
    pub fn spki_der(&self) -> [u8; 44] {
        let mut out = [0_u8; 44];
        let (prefix, key) = out.split_at_mut(12);
        prefix.copy_from_slice(&ED25519_SPKI_PREFIX);
        key.copy_from_slice(&self.0);
        out
    }

    /// Key identifier: lowercase hex SHA-256 of the DER SPKI. This is the
    /// Nexus-Symbiote `signer_key_id` convention, so receipts and attestations
    /// from both products name keys the same way.
    #[must_use]
    pub fn key_id(&self) -> String {
        sha256(&self.spki_der()).hex()
    }

    /// Parses a DER SPKI.
    ///
    /// # Errors
    /// [`CryptoError::BadKey`] for anything but an Ed25519 SPKI.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, CryptoError> {
        let key = der
            .strip_prefix(ED25519_SPKI_PREFIX.as_slice())
            .ok_or(CryptoError::BadKey)?;
        let key: [u8; 32] = key.try_into().map_err(|_| CryptoError::BadKey)?;
        Ok(Self(key))
    }

    /// Verifies `signature` over `message`.
    ///
    /// # Errors
    /// [`CryptoError::BadSignature`].
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        signature::UnparsedPublicKey::new(&signature::ED25519, &self.0)
            .verify(message, signature)
            .map_err(|_| CryptoError::BadSignature)
    }
}

impl fmt::Debug for Ed25519PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ed25519PublicKey({})", self.key_id())
    }
}

/// An Ed25519 signing key held in memory (a node audit key, never exported).
pub struct Ed25519Signer {
    pair: signature::Ed25519KeyPair,
    public: Ed25519PublicKey,
}

impl Ed25519Signer {
    /// A fresh key from the system CSPRNG. Node audit keys are self-generated
    /// at start-up and enrolled against the node's SVID.
    ///
    /// # Errors
    /// [`CryptoError::Unavailable`].
    pub fn generate() -> Result<Self, CryptoError> {
        let pair = signature::Ed25519KeyPair::generate().map_err(|_| CryptoError::Unavailable)?;
        Ok(Self::wrap(pair))
    }

    /// A key from a 32-byte seed. For known-answer tests and fixtures only.
    ///
    /// # Errors
    /// [`CryptoError::BadKey`].
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, CryptoError> {
        let pair = signature::Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|_| CryptoError::BadKey)?;
        Ok(Self::wrap(pair))
    }

    fn wrap(pair: signature::Ed25519KeyPair) -> Self {
        let mut public = [0_u8; 32];
        public.copy_from_slice(pair.public_key().as_ref());
        Self {
            pair,
            public: Ed25519PublicKey(public),
        }
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> Ed25519PublicKey {
        self.public
    }

    /// Signs `message`.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let sig = self.pair.sign(message);
        let mut out = [0_u8; 64];
        out.copy_from_slice(sig.as_ref());
        out
    }
}

impl fmt::Debug for Ed25519Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ed25519Signer({})", self.public.key_id())
    }
}

// ---------------------------------------------------------------------------
// ES256: delegation tokens (RFC 9068 profile, RFC 7518 §3.4)
// ---------------------------------------------------------------------------

/// A P-256 public key as an uncompressed SEC1 point (65 bytes).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Es256PublicKey(Vec<u8>);

impl Es256PublicKey {
    /// Parses an uncompressed point.
    ///
    /// # Errors
    /// [`CryptoError::BadKey`] unless 65 bytes starting with 0x04.
    pub fn from_uncompressed(point: &[u8]) -> Result<Self, CryptoError> {
        if point.len() != 65 || point.first() != Some(&0x04) {
            return Err(CryptoError::BadKey);
        }
        Ok(Self(point.to_vec()))
    }

    /// Builds from JWK `x` and `y` coordinates (32 bytes each).
    ///
    /// # Errors
    /// [`CryptoError::BadKey`] for wrong lengths.
    pub fn from_coordinates(x: &[u8], y: &[u8]) -> Result<Self, CryptoError> {
        if x.len() != 32 || y.len() != 32 {
            return Err(CryptoError::BadKey);
        }
        let mut point = Vec::with_capacity(65);
        point.push(0x04);
        point.extend_from_slice(x);
        point.extend_from_slice(y);
        Ok(Self(point))
    }

    /// The uncompressed point.
    #[must_use]
    pub fn as_uncompressed(&self) -> &[u8] {
        &self.0
    }

    /// JWK `x` coordinate.
    #[must_use]
    pub fn x(&self) -> &[u8] {
        self.0.get(1..33).unwrap_or_default()
    }

    /// JWK `y` coordinate.
    #[must_use]
    pub fn y(&self) -> &[u8] {
        self.0.get(33..65).unwrap_or_default()
    }

    /// Verifies a fixed-width (r‖s, 64-byte) ES256 signature.
    ///
    /// # Errors
    /// [`CryptoError::BadSignature`].
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, &self.0)
            .verify(message, signature)
            .map_err(|_| CryptoError::BadSignature)
    }
}

impl fmt::Debug for Es256PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Es256PublicKey({})",
            sha256(&self.0).hex().get(..16).unwrap_or_default()
        )
    }
}

/// A P-256 signing key: a Token Service replica's working key, certified by
/// the issuer key and valid for 12 hours.
pub struct Es256Signer {
    pair: signature::EcdsaKeyPair,
}

impl Es256Signer {
    /// A fresh key.
    ///
    /// # Errors
    /// [`CryptoError::Unavailable`].
    pub fn generate() -> Result<Self, CryptoError> {
        let pair = signature::EcdsaKeyPair::generate(&signature::ECDSA_P256_SHA256_FIXED_SIGNING)
            .map_err(|_| CryptoError::Unavailable)?;
        Ok(Self { pair })
    }

    /// The public key.
    ///
    /// # Errors
    /// [`CryptoError::BadKey`] (cannot happen for keys this type generates).
    pub fn public_key(&self) -> Result<Es256PublicKey, CryptoError> {
        Es256PublicKey::from_uncompressed(self.pair.public_key().as_ref())
    }

    /// Signs `message`, returning r‖s (64 bytes).
    ///
    /// # Errors
    /// [`CryptoError::Unavailable`].
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let rng = rand::SystemRandom::new();
        let sig = self
            .pair
            .sign(&rng, message)
            .map_err(|_| CryptoError::Unavailable)?;
        Ok(sig.as_ref().to_vec())
    }
}

impl fmt::Debug for Es256Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Es256Signer(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    /// Known-answer vector shared with Nexus-Symbiote
    /// (tests/vectors/attestation/inventory-v1.json): seed 00..1f.
    #[test]
    fn ed25519_key_id_matches_symbiote_vector() {
        let seed: [u8; 32] = core::array::from_fn(|i| u8::try_from(i).unwrap());
        let signer = Ed25519Signer::from_seed(&seed).unwrap();
        let der = signer.public_key().spki_der();
        let pem_body = "MCowBQYDK2VwAyEAA6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=";
        assert_eq!(base64_std(&der), pem_body);
        assert_eq!(
            signer.public_key().key_id(),
            "a050837d85070582ccf7394b0988847cc312cb88259b894899f6f239cf1791a5"
        );
        assert_eq!(
            Ed25519PublicKey::from_spki_der(&der).unwrap(),
            signer.public_key()
        );
    }

    #[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
    fn base64_std(bytes: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    #[test]
    fn ed25519_sign_verify_and_tamper() {
        let s = Ed25519Signer::generate().unwrap();
        let sig = s.sign(b"receipt");
        assert!(s.public_key().verify(b"receipt", &sig).is_ok());
        assert_eq!(
            s.public_key().verify(b"receipt!", &sig),
            Err(CryptoError::BadSignature)
        );
    }

    #[test]
    fn es256_sign_verify_and_tamper() {
        let s = Es256Signer::generate().unwrap();
        let pk = s.public_key().unwrap();
        let sig = s.sign(b"header.payload").unwrap();
        assert_eq!(sig.len(), 64);
        assert!(pk.verify(b"header.payload", &sig).is_ok());
        assert!(pk.verify(b"header.payload2", &sig).is_err());
        let rebuilt = Es256PublicKey::from_coordinates(pk.x(), pk.y()).unwrap();
        assert_eq!(rebuilt, pk);
    }

    #[test]
    fn sha256_known_answer_and_prefixed_parse() {
        assert_eq!(
            sha256(b"").hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let d = sha256(b"abc");
        assert_eq!(Sha256Digest::parse_prefixed(&d.prefixed()).unwrap(), d);
        assert!(Sha256Digest::parse_prefixed(&d.prefixed().to_uppercase()).is_err());
        assert!(Sha256Digest::parse_prefixed("sha256:00").is_err());
        assert_eq!(sha256_parts(&[b"a", b"bc"]), d);
    }

    #[test]
    fn derived_keys_are_separated_by_purpose_scope_and_epoch() {
        let m = MasterKey::from_ikm(&[7_u8; 32]).unwrap();
        let a = m
            .derive(KeyPurpose::ReceiptArguments, "node-1", 20_000)
            .unwrap()
            .tag(b"x");
        let b = m
            .derive(KeyPurpose::ReceiptArguments, "node-1", 20_001)
            .unwrap()
            .tag(b"x");
        let c = m
            .derive(KeyPurpose::ReceiptArguments, "node-2", 20_000)
            .unwrap()
            .tag(b"x");
        let d = m
            .derive(KeyPurpose::ApprovalCode, "node-1", 20_000)
            .unwrap()
            .tag(b"x");
        let again = m
            .derive(KeyPurpose::ReceiptArguments, "node-1", 20_000)
            .unwrap()
            .tag(b"x");
        assert_eq!(a, again);
        assert!(a != b && a != c && a != d);
        assert!(MasterKey::from_ikm(&[0_u8; 16]).is_err());
    }

    #[test]
    fn field_tags_do_not_collide_on_concatenation() {
        let k = KeyedHasher::from_bytes(b"k");
        assert_ne!(k.tag_fields(&[b"ab", b"c"]), k.tag_fields(&[b"a", b"bc"]));
        let t = k.tag(b"m");
        assert!(k.verify(b"m", &t));
        assert!(!k.verify(b"n", &t));
    }

    #[test]
    fn debug_output_redacts_keys() {
        let m = MasterKey::from_ikm(&[1_u8; 32]).unwrap();
        assert!(format!("{m:?}").contains("redacted"));
        assert!(format!("{:?}", KeyedHasher::from_bytes(b"secret")).contains("redacted"));
    }
}
