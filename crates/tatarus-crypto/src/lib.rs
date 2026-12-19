//! The one cryptography module of Nexus TatarusGate: digests, MACs, signatures, DSSE, JWS and the key manager interface.
//!
//! Every hash, MAC, signature, key derivation, random byte and authenticated
//! encryption in the product goes through this crate, so that one module is
//! audited and one module changes when an algorithm does. It is the only
//! crate in the workspace that names `aws-lc-rs`.
//!
//! # What is here
//!
//! | Module | Contents |
//! |---|---|
//! | [`digest`] | SHA-256, one-shot and incremental |
//! | [`mac`] | HMAC-SHA-256 over one byte string or over a list of fields |
//! | [`kdf`] | HKDF-SHA-256 and the [`Secret`] container |
//! | [`random`] | Random bytes |
//! | [`ct`] | Constant-time comparison |
//! | [`aead`] | AES-256-GCM with a random nonce |
//! | [`sig`] | ES256 and Ed25519 keys, signatures, JWK and SPKI encodings |
//! | [`rsa`] | RS256 public keys, for checking tokens identity providers sign (verification only) |
//! | [`dsse`] | DSSE envelopes |
//! | [`jws`] | JWS compact serialisation and the base64 helpers |
//! | [`pinned`] | Keys pinned for an identity provider (RS256 or ES256), chosen by `kid` |
//! | [`keymanager`] | The key manager interface |
//! | [`keystore`] | The software key store for evaluation deployments (Unix) |
//!
//! # Rules the crate keeps
//!
//! * **No primitive is implemented here.** Every algorithm is a call into
//!   AWS-LC through `aws-lc-rs`. The code in this crate is encoding, framing
//!   and the checks around those calls.
//! * **No ambient authority.** Nothing here reads the clock or an environment
//!   variable. Randomness comes from [`random`], and the software key store
//!   touches only the directory it is given.
//! * **Secrets do not leak through formatting.** A type that holds key
//!   material has a hand-written `Debug` that prints nothing secret, has no
//!   `Display` and no `Serialize`, and is erased when dropped where the
//!   library allows it.
//! * **A verified value has its own type.** [`dsse::verify`] returns a
//!   [`dsse::VerifiedEnvelope`], and [`jws::verify_compact_pinned`] and
//!   [`jws::verify_compact_rs256_pinned`] return a [`jws::VerifiedCompact`]; a
//!   payload cannot be read as trusted without one.
//!
//! # ECDSA signatures are not identifiers
//!
//! ECDSA signatures are malleable ((r, s) and (r, n - s) both verify), so nothing in the product may use signature bytes as an identifier or a deduplication key.
//! Identify a signed object by a digest of what was signed.
//!
//! # Examples
//!
//! Hash a message and verify the digest round-trips:
//!
//! ```
//! use tatarus_crypto::digest;
//! use tatarus_core::Sha256Digest;
//!
//! let d = digest::sha256(b"hello world");
//! assert_eq!(
//!     d.to_hex(),
//!     "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
//! );
//! ```
//!
//! Incremental hashing produces the same result:
//!
//! ```
//! use tatarus_crypto::digest::{self, Sha256};
//!
//! let mut h = Sha256::new();
//! h.update(b"hello ");
//! h.update(b"world");
//! assert_eq!(h.finish(), digest::sha256(b"hello world"));
//! ```
//!
//! # Failure of the library itself
//!
//! Operations that can fail on their inputs return `Result`. The SHA-256 and
//! HMAC calls return plain values, as the contract for this crate requires;
//! `aws-lc-rs` aborts the thread if AWS-LC reports an internal failure in one
//! of them, which it does only when memory allocation fails.

pub mod aead;
mod b64;
pub mod ct;
pub mod digest;
pub mod dsse;
#[cfg(feature = "fips")]
pub mod fips;
mod framing;
pub mod jws;
pub mod kdf;
pub mod keymanager;
#[cfg(unix)]
pub mod keystore;
pub mod mac;
pub mod pinned;
pub mod random;
pub mod rsa;
mod secret;
pub mod sig;

pub use b64::{Base64Error, b64_decode_strict, b64_encode, b64url_decode_strict, b64url_encode};
pub use ct::constant_time_eq;
pub use digest::{Sha256, sha256};
pub use framing::frame_fields;
pub use kdf::{KdfError, hkdf_sha256, hkdf_sha256_secret};
pub use keymanager::{
    AccessPolicy, DerivationMaster, KeyManager, KeyManagerError, RootKeyClass, RootSigner,
};
#[cfg(unix)]
pub use keystore::{KeyStoreError, SoftwareKeyStore};
pub use mac::{
    HmacKey, hmac_sha256, hmac_sha256_fields, verify_hmac_sha256, verify_hmac_sha256_fields,
};
pub use pinned::{IssuerKey, KeySelection, NotEs256, PinnedKey};
pub use random::RandomError;
pub use rsa::RsaPublicKey;
pub use secret::Secret;
pub use sig::{
    JwkError, KeyError, PublicKey, SignError, SignatureAlgorithm, SignatureError, Signer,
    SigningKey,
};
/// Bytes that are erased when dropped. Returned where this crate hands out a
/// copy of secret material, such as [`SigningKey::to_pkcs8`].
pub use zeroize::Zeroizing;
