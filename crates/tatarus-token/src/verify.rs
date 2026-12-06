//! Token verification.

use tatarus_canon::{Limits, parse_as};
use tatarus_core::{Clock, KeyId, ResourceUri};
use tatarus_crypto::PublicKey;
use tatarus_crypto::jws;

use crate::claims::DelegationClaims;
use crate::error::TokenError;

/// Clock-skew tolerance: 5 seconds.
const SKEW_TOLERANCE_SECS: i64 = 5;

/// Maximum token length in bytes (16 KiB).
const MAX_TOKEN_LEN: usize = 16_384;

/// A verified delegation token.
///
/// This type can only be constructed by [`TokenVerifier::verify`]. Holding one
/// proves the token's signature was checked, the claims were parsed, the
/// expiry was checked, and the presenter key was confirmed.
#[derive(Debug)]
pub struct VerifiedToken {
    claims: DelegationClaims,
}

impl VerifiedToken {
    /// The verified claims.
    #[must_use]
    pub fn claims(&self) -> &DelegationClaims {
        &self.claims
    }

    /// Consumes the wrapper and returns the claims.
    #[must_use]
    pub fn into_claims(self) -> DelegationClaims {
        self.claims
    }
}

/// Verifies delegation tokens.
pub struct TokenVerifier<'a> {
    issuer: String,
    clock: &'a dyn Clock,
}

impl<'a> TokenVerifier<'a> {
    /// Builds a verifier.
    #[must_use]
    pub fn new(issuer: String, clock: &'a dyn Clock) -> Self {
        Self { issuer, clock }
    }

    /// Verifies a JWS compact token against the given signing key.
    ///
    /// Checks, in order:
    /// 1. JWS structure and signature under `issuer_key`.
    /// 2. Claims parse under strict JSON limits.
    /// 3. Issuer matches.
    /// 4. Token is not expired (with clock-skew tolerance).
    /// 5. Token is not from the future (with clock-skew tolerance).
    /// 6. Audience matches the expected resource.
    /// 7. Presenter key matches the token's `cnf.jkt`.
    ///
    /// # Errors
    /// Returns the first check that fails.
    pub fn verify(
        &self,
        token: &str,
        issuer_key: &PublicKey,
        expected_resource: &ResourceUri,
        presenter_key: &KeyId,
    ) -> Result<VerifiedToken, TokenError> {
        let parts = jws::split_compact(token, MAX_TOKEN_LEN)?;
        let verified = jws::verify_compact_pinned(&parts, issuer_key)?;

        let claims: DelegationClaims =
            parse_as(verified.payload(), &Limits::DEFAULT)?;

        if claims.iss != self.issuer {
            return Err(TokenError::IssuerMismatch);
        }

        let now = self.clock.now();
        let now_secs = now.0.checked_div(1000).unwrap_or(i64::MAX);

        if now_secs >= claims.exp.saturating_add(SKEW_TOLERANCE_SECS) {
            return Err(TokenError::Expired);
        }

        if claims.iat > now_secs.saturating_add(SKEW_TOLERANCE_SECS) {
            return Err(TokenError::NotYetValid);
        }

        if !claims.audience_matches(expected_resource) {
            return Err(TokenError::AudienceMismatch);
        }

        if claims.cnf_jkt != *presenter_key {
            return Err(TokenError::CnfMismatch);
        }

        Ok(VerifiedToken { claims })
    }
}
