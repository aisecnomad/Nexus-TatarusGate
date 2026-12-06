//! Trusted issuer configuration.
//!
//! A [`TrustedIssuer`] holds the configuration for one identity provider that
//! the resource server trusts. The validator checks incoming tokens against
//! the list of trusted issuers.

use serde::{Deserialize, Serialize};

use crate::claims::AccessTokenClaims;
use crate::error::OAuthError;

/// Configuration for one trusted OAuth issuer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedIssuer {
    /// The issuer URL as it appears in the `iss` claim.
    pub issuer_url: String,
    /// The expected audience for tokens from this issuer.
    pub audience: String,
    /// Algorithms the issuer is allowed to use (e.g. `["ES256", "EdDSA"]`).
    pub allowed_algorithms: Vec<String>,
}

impl TrustedIssuer {
    /// Whether this issuer configuration matches the given `iss` claim.
    #[must_use]
    pub fn matches(&self, iss: &str) -> bool {
        self.issuer_url == iss
    }

    /// Validates that the claims carry the expected audience.
    ///
    /// # Errors
    /// Returns [`OAuthError::MissingAudience`] when the token's audience
    /// list does not include this issuer's expected audience.
    pub fn validate_audience(&self, claims: &AccessTokenClaims) -> Result<(), OAuthError> {
        if claims.has_audience(&self.audience) {
            Ok(())
        } else {
            Err(OAuthError::MissingAudience)
        }
    }

    /// Whether the given algorithm name is in this issuer's allowed list.
    #[must_use]
    pub fn allows_algorithm(&self, alg: &str) -> bool {
        self.allowed_algorithms.iter().any(|a| a == alg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_issuer() -> TrustedIssuer {
        TrustedIssuer {
            issuer_url: "https://idp.example.com".into(),
            audience: "https://api.tatarusgate.dev".into(),
            allowed_algorithms: vec!["ES256".into(), "EdDSA".into()],
        }
    }

    #[test]
    fn matches_exact_issuer() {
        let iss = test_issuer();
        assert!(iss.matches("https://idp.example.com"));
        assert!(!iss.matches("https://other.example.com"));
        assert!(!iss.matches("https://idp.example.com/"));
    }

    #[test]
    fn validate_audience_accepts_matching() {
        let iss = test_issuer();
        let claims = AccessTokenClaims {
            iss: "https://idp.example.com".into(),
            sub: "u".into(),
            aud: vec!["https://api.tatarusgate.dev".into()],
            exp: 999,
            iat: 0,
            scope: None,
            client_id: "c".into(),
            jti: None,
        };
        assert!(iss.validate_audience(&claims).is_ok());
    }

    #[test]
    fn validate_audience_rejects_missing() {
        let iss = test_issuer();
        let claims = AccessTokenClaims {
            iss: "https://idp.example.com".into(),
            sub: "u".into(),
            aud: vec!["https://wrong.example.com".into()],
            exp: 999,
            iat: 0,
            scope: None,
            client_id: "c".into(),
            jti: None,
        };
        assert!(matches!(
            iss.validate_audience(&claims),
            Err(OAuthError::MissingAudience)
        ));
    }

    #[test]
    fn allows_algorithm_checks_list() {
        let iss = test_issuer();
        assert!(iss.allows_algorithm("ES256"));
        assert!(iss.allows_algorithm("EdDSA"));
        assert!(!iss.allows_algorithm("RS256"));
    }
}
