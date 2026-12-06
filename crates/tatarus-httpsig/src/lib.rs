//! HTTP message signatures (RFC 9421) for TatarusGate dispatch.
//!
//! This crate implements the signing and verification of HTTP messages
//! per RFC 9421 for TatarusGate's partner dispatch routes. It covers:
//!
//! - **Covered components** per section 2: derived (`@method`, `@path`,
//!   `@authority`, `@target-uri`, `@query`, `@status`) and header fields.
//! - **Signature parameters** per section 2.3: `created`, `expires`,
//!   `keyid`, `alg`, `nonce`, `tag`.
//! - **Signature base** construction per section 2.5.
//! - **Ed25519 signing** using [`tatarus_crypto::SigningKey`].
//! - **Verification** with expiry, clock-skew tolerance, and nonce
//!   replay detection.
//!
//! # Design rules
//!
//! * **No I/O.** Callers extract component values from the HTTP layer
//!   and pass them in a [`MessageComponents`] map.
//! * **Ed25519 only.** The gateway's signing profile is pinned to
//!   Ed25519 via `tatarus-crypto`.
//! * **Nonce replay** is handled by the caller's [`NonceStore`].

pub mod component;
pub mod error;
pub mod nonce;
pub mod params;
pub mod signer;
pub mod verifier;

pub use component::{ComponentId, MessageComponents, build_signature_base};
pub use error::HttpSigError;
pub use nonce::{InMemoryNonceStore, NoopNonceStore, NonceStore};
pub use params::SignatureParams;
pub use signer::{HttpSigner, SignedHeaders};
pub use verifier::{HttpVerifier, VerifierConfig};
