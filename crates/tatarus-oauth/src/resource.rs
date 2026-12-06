//! Resource-server configuration and request binding.
//!
//! A [`ResourceServer`] holds the configuration an enforcement point needs to
//! decide whether an HTTP request carries valid OAuth 2.1 credentials. It does
//! not verify signatures (that is [`tatarus_token::TokenVerifier`]); it
//! validates the structural rules: the right scheme, single audience, presence
//! of DPoP proof when required, and maps errors to the correct HTTP status
//! and `WWW-Authenticate` challenge.

use http::header::HeaderMap;
use http::StatusCode;
use serde::{Deserialize, Serialize};

use crate::challenge::Challenge;
use crate::error::{BearerErrorCode, OAuthError};
use crate::extract::{AuthScheme, Extracted, extract_token};

/// Whether the resource requires a DPoP proof of possession.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProofRequirement {
    /// No proof required (Bearer tokens accepted).
    #[default]
    None,
    /// A DPoP proof is required.
    DPoP,
}

/// Configuration for the resource server's token extraction and preliminary
/// validation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceServerConfig {
    /// The realm name for `WWW-Authenticate` challenges.
    pub realm: String,
    /// Whether the resource requires DPoP proofs.
    pub proof_requirement: ProofRequirement,
}

impl ResourceServerConfig {
    /// Creates a config with the given realm and no proof requirement.
    #[must_use]
    pub fn new(realm: impl Into<String>) -> Self {
        Self {
            realm: realm.into(),
            proof_requirement: ProofRequirement::None,
        }
    }

    /// Sets the proof requirement.
    #[must_use]
    pub fn with_proof(mut self, requirement: ProofRequirement) -> Self {
        self.proof_requirement = requirement;
        self
    }
}

/// The result of preliminary request validation: the extracted token is
/// structurally valid and the scheme matches what the resource requires.
#[derive(Debug)]
pub struct ValidatedRequest {
    /// The extracted authentication material.
    pub extracted: Extracted,
}

/// Outcome of a failed request validation, with the HTTP status and
/// challenge header the response should carry.
#[derive(Debug)]
pub struct RejectedRequest {
    /// The HTTP status code (401 or 400).
    pub status: StatusCode,
    /// The `WWW-Authenticate` header value.
    pub challenge: String,
    /// The underlying error.
    pub error: OAuthError,
}

/// Validates the request's authentication headers against the resource-server
/// config.
///
/// This is the enforcement point's first step: extract the token and check
/// that the scheme and structure match what the resource requires, before
/// any cryptographic verification.
pub fn validate_request(
    config: &ResourceServerConfig,
    headers: &HeaderMap,
) -> Result<ValidatedRequest, RejectedRequest> {
    let extracted = extract_token(headers).map_err(|e| rejection(config, &e))?;

    if config.proof_requirement == ProofRequirement::DPoP
        && extracted.token.scheme() == AuthScheme::Bearer
    {
        return Err(rejection(
            config,
            &OAuthError::MissingDpopProof,
        ));
    }

    Ok(ValidatedRequest { extracted })
}

/// Maps an extraction error to a rejection with the right status and challenge.
fn rejection(config: &ResourceServerConfig, error: &OAuthError) -> RejectedRequest {
    let (status, code) = match error {
        OAuthError::MissingAuthorizationHeader => {
            (StatusCode::UNAUTHORIZED, BearerErrorCode::InvalidRequest)
        }
        OAuthError::ExpiredToken => {
            (StatusCode::UNAUTHORIZED, BearerErrorCode::InvalidToken)
        }
        OAuthError::InsufficientScope { .. } => {
            (StatusCode::FORBIDDEN, BearerErrorCode::InsufficientScope)
        }
        OAuthError::MalformedAuthorizationHeader
        | OAuthError::UnsupportedScheme(_)
        | OAuthError::EmptyToken
        | OAuthError::InvalidTokenCharacters
        | OAuthError::MissingDpopProof
        | OAuthError::MalformedDpopProof
        | OAuthError::MultipleAuthorizationHeaders
        | OAuthError::TokenTooLong
        | OAuthError::MalformedJwt(_)
        | OAuthError::ClockSkew
        | OAuthError::UntrustedIssuer(_)
        | OAuthError::MissingAudience
        | OAuthError::SignatureInvalid
        | OAuthError::ClaimsDeserialization(_) => {
            (StatusCode::BAD_REQUEST, BearerErrorCode::InvalidRequest)
        }
    };

    let challenge = Challenge::new()
        .realm(config.realm.clone())
        .error(code)
        .error_description(error.to_string())
        .to_header_value();

    RejectedRequest {
        status,
        challenge,
        error: error.clone(),
    }
}

#[cfg(test)]
mod tests {
    use http::header::{AUTHORIZATION, HeaderMap, HeaderValue};

    use super::*;

    fn config() -> ResourceServerConfig {
        ResourceServerConfig::new("tatarus")
    }

    fn dpop_config() -> ResourceServerConfig {
        ResourceServerConfig::new("tatarus").with_proof(ProofRequirement::DPoP)
    }

    fn bearer_headers(token: &str) -> HeaderMap {
        let mut map = HeaderMap::new();
        let value = format!("Bearer {token}");
        map.insert(AUTHORIZATION, HeaderValue::from_str(&value).unwrap());
        map
    }

    fn dpop_headers(token: &str, proof: &str) -> HeaderMap {
        let mut map = HeaderMap::new();
        let value = format!("DPoP {token}");
        map.insert(AUTHORIZATION, HeaderValue::from_str(&value).unwrap());
        map.insert("dpop", HeaderValue::from_str(proof).unwrap());
        map
    }

    #[test]
    fn accepts_bearer_token() {
        let result = validate_request(&config(), &bearer_headers("abc.def.ghi"));
        assert!(result.is_ok());
        let validated = result.unwrap();
        assert_eq!(validated.extracted.token.scheme(), AuthScheme::Bearer);
    }

    #[test]
    fn rejects_missing_auth() {
        let result = validate_request(&config(), &HeaderMap::new());
        assert!(result.is_err());
        let rej = result.unwrap_err();
        assert_eq!(rej.status, StatusCode::UNAUTHORIZED);
        assert!(rej.challenge.contains("invalid_request"));
    }

    #[test]
    fn dpop_config_rejects_bearer_without_proof() {
        let result = validate_request(
            &dpop_config(),
            &bearer_headers("abc.def.ghi"),
        );
        assert!(result.is_err());
        let rej = result.unwrap_err();
        assert!(rej.challenge.contains("invalid_request"));
    }

    #[test]
    fn dpop_config_accepts_dpop_with_proof() {
        let result = validate_request(
            &dpop_config(),
            &dpop_headers("token123", "proof.jwt.here"),
        );
        assert!(result.is_ok());
        let validated = result.unwrap();
        assert_eq!(validated.extracted.token.scheme(), AuthScheme::DPoP);
        assert!(validated.extracted.dpop_proof.is_some());
    }

    #[test]
    fn challenge_includes_realm() {
        let result = validate_request(&config(), &HeaderMap::new());
        let rej = result.unwrap_err();
        assert!(rej.challenge.contains("realm=\"tatarus\""));
    }

    #[test]
    fn config_round_trips_through_json() {
        let cfg = dpop_config();
        let json = serde_json::to_string(&cfg).unwrap();
        let back: ResourceServerConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back.proof_requirement, ProofRequirement::DPoP);
        assert_eq!(back.realm, "tatarus");
    }
}
