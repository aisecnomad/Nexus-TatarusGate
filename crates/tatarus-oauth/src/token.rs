//! Validated token: the result of successful JWT validation.

use crate::claims::AccessTokenClaims;

/// A token that has passed structural and claim validation.
///
/// The caller is responsible for cryptographic signature verification using
/// JWKS material; this type attests that the JWT structure is well-formed
/// and the claims satisfy issuer, audience, expiry, and scope constraints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedToken {
    /// The decoded and validated claims.
    pub claims: AccessTokenClaims,
    /// The raw decoded header JSON.
    pub raw_header: String,
}

impl ValidatedToken {
    /// The token's subject claim.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.claims.sub
    }

    /// The OAuth client that obtained the token.
    #[must_use]
    pub fn client_id(&self) -> &str {
        &self.claims.client_id
    }

    /// The token's scopes.
    pub fn scopes(&self) -> impl Iterator<Item = &str> {
        self.claims.scopes()
    }

    /// The token identifier, if present.
    #[must_use]
    pub fn token_id(&self) -> Option<&str> {
        self.claims.jti.as_deref()
    }

    /// The issuer.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.claims.iss
    }
}
