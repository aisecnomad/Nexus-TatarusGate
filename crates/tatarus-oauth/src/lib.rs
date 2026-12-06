//! OAuth 2.1 resource-server token extraction, validation, and request binding.
//!
//! This crate sits between the HTTP layer and the enforcement point's gate 1
//! ([`authenticate`](https://docs.rs/tatarus-pep)). It:
//!
//! 1. **Extracts** Bearer and DPoP-bound tokens from HTTP `Authorization`
//!    headers per RFC 6750 and RFC 9449.
//! 2. **Validates** JWT access-token claims against a list of trusted
//!    issuers, checking audience, expiry, and scopes.
//! 3. **Builds** `WWW-Authenticate` challenges when the request is rejected.
//!
//! # Design rules
//!
//! * **No I/O.** The crate reads HTTP headers and raw token strings; it never
//!   opens a connection. Cryptographic signature verification is the caller's
//!   concern using JWKS material.
//! * **No secrets in Debug.** Token values are always redacted.
//! * **RFC fidelity.** Error responses follow RFC 6750 §3 (Bearer challenge)
//!   and RFC 9449 §7.1 (DPoP error codes).

pub mod challenge;
pub mod claims;
pub mod error;
pub mod extract;
pub mod issuer;
pub mod resource;
pub mod token;
pub mod validate;

pub use challenge::Challenge;
pub use claims::AccessTokenClaims;
pub use error::{BearerErrorCode, OAuthError};
pub use extract::{AuthScheme, DpopProof, Extracted, ExtractedToken, extract_token};
pub use issuer::TrustedIssuer;
pub use resource::{
    ProofRequirement, RejectedRequest, ResourceServerConfig, ValidatedRequest, validate_request,
};
pub use token::ValidatedToken;
pub use validate::TokenValidator;
