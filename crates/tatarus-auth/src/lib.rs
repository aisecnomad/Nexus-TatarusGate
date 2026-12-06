//! OAuth 2.1 resource server for Nexus TatarusGate Gate 1 (Authenticate).
//!
//! Extracts and validates bearer tokens from HTTP requests per RFC 6750,
//! then delegates cryptographic verification to [`tatarus_token`]. This
//! crate has no I/O of its own: the caller supplies the HTTP headers and
//! the verifier.

pub mod bearer;
pub mod challenge;
pub mod error;
pub mod identity;
pub mod resource_server;

pub use bearer::{BearerToken, extract_bearer};
pub use challenge::WwwAuthenticate;
pub use error::AuthError;
pub use identity::{
    IdentityError, IdentityResolver, OidcClaims, OidcVerifier, SpiffeResolver, SpiffeVerifier,
    TrustedDomains, TrustedOidcIssuer, VerifiedOidc, WorkloadIdentity,
};
pub use resource_server::{AuthenticatedCaller, KeyResolver, ResourceServer};
