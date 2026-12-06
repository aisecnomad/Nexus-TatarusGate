//! JWT claim validation.
//!
//! [`TokenValidator`] checks the structural integrity of a JWT (three
//! base64url segments) and validates the decoded claims against a list of
//! [`TrustedIssuer`] configurations. It does NOT verify the cryptographic
//! signature — that is the caller's responsibility using JWKS material.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use crate::claims::AccessTokenClaims;
use crate::error::OAuthError;
use crate::issuer::TrustedIssuer;
use crate::token::ValidatedToken;

/// Validates OAuth JWT access tokens against trusted issuers.
#[derive(Debug, Clone)]
pub struct TokenValidator {
    issuers: Vec<TrustedIssuer>,
    clock_skew_secs: i64,
}

impl TokenValidator {
    /// Creates a validator with the given trusted issuers and clock-skew
    /// tolerance.
    #[must_use]
    pub fn new(issuers: Vec<TrustedIssuer>, clock_skew_secs: i64) -> Self {
        Self {
            issuers,
            clock_skew_secs,
        }
    }

    /// Creates a validator with the default 5-second clock-skew tolerance.
    #[must_use]
    pub fn with_default_skew(issuers: Vec<TrustedIssuer>) -> Self {
        Self::new(issuers, 5)
    }

    /// The configured clock-skew tolerance.
    #[must_use]
    pub fn clock_skew_secs(&self) -> i64 {
        self.clock_skew_secs
    }

    /// Validates a raw JWT string: decodes the three segments, deserializes
    /// the claims, and checks issuer, audience, and temporal constraints.
    ///
    /// # Errors
    /// Returns an [`OAuthError`] on structural problems, untrusted issuer,
    /// missing audience, expiry, or clock skew.
    pub fn validate_jwt(
        &self,
        raw_token: &str,
        now_secs: i64,
    ) -> Result<ValidatedToken, OAuthError> {
        let (header_b64, payload_b64) = split_jwt_parts(raw_token)?;

        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_b64)
            .map_err(|e| OAuthError::MalformedJwt(format!("header base64: {e}")))?;
        let raw_header =
            String::from_utf8(header_bytes).map_err(|e| OAuthError::MalformedJwt(e.to_string()))?;

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|e| OAuthError::MalformedJwt(format!("payload base64: {e}")))?;

        let claims: AccessTokenClaims = serde_json::from_slice(&payload_bytes)
            .map_err(|e| OAuthError::ClaimsDeserialization(e.to_string()))?;

        self.validate_claims(&claims, now_secs)?;

        Ok(ValidatedToken { claims, raw_header })
    }

    /// Validates decoded claims against the trusted issuers and temporal
    /// constraints.
    ///
    /// # Errors
    /// Returns [`OAuthError::UntrustedIssuer`], [`OAuthError::MissingAudience`],
    /// [`OAuthError::ExpiredToken`], or [`OAuthError::ClockSkew`].
    pub fn validate_claims(
        &self,
        claims: &AccessTokenClaims,
        now_secs: i64,
    ) -> Result<(), OAuthError> {
        let issuer = self
            .issuers
            .iter()
            .find(|i| i.matches(&claims.iss))
            .ok_or_else(|| OAuthError::UntrustedIssuer(claims.iss.clone()))?;

        issuer.validate_audience(claims)?;

        if now_secs > claims.exp.saturating_add(self.clock_skew_secs) {
            return Err(OAuthError::ExpiredToken);
        }

        if claims.iat > now_secs.saturating_add(self.clock_skew_secs) {
            return Err(OAuthError::ClockSkew);
        }

        Ok(())
    }
}

/// Splits a compact JWS into its three dot-separated segments, returning
/// the header and payload portions (the signature is not decoded here).
fn split_jwt_parts(raw: &str) -> Result<(&str, &str), OAuthError> {
    let mut parts = raw.splitn(4, '.');
    let header = parts
        .next()
        .ok_or_else(|| OAuthError::MalformedJwt("empty token".into()))?;
    let payload = parts
        .next()
        .ok_or_else(|| OAuthError::MalformedJwt("missing payload segment".into()))?;
    let _signature = parts
        .next()
        .ok_or_else(|| OAuthError::MalformedJwt("missing signature segment".into()))?;
    if parts.next().is_some() {
        return Err(OAuthError::MalformedJwt("too many segments".into()));
    }
    if header.is_empty() || payload.is_empty() {
        return Err(OAuthError::MalformedJwt("empty segment".into()));
    }
    Ok((header, payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_issuer() -> TrustedIssuer {
        TrustedIssuer {
            issuer_url: "https://idp.example.com".into(),
            audience: "https://api.tatarusgate.dev".into(),
            allowed_algorithms: vec!["ES256".into()],
        }
    }

    fn encode_jwt(header: &str, payload: &str) -> String {
        let h = URL_SAFE_NO_PAD.encode(header.as_bytes());
        let p = URL_SAFE_NO_PAD.encode(payload.as_bytes());
        let sig = URL_SAFE_NO_PAD.encode(b"fake-signature");
        format!("{h}.{p}.{sig}")
    }

    fn valid_payload(exp: i64, iat: i64) -> String {
        format!(
            r#"{{"iss":"https://idp.example.com","sub":"user:opaque:abc","aud":"https://api.tatarusgate.dev","exp":{exp},"iat":{iat},"client_id":"runner-01"}}"#
        )
    }

    fn validator() -> TokenValidator {
        TokenValidator::new(vec![test_issuer()], 5)
    }

    #[test]
    fn valid_jwt_passes() {
        let jwt = encode_jwt(r#"{"alg":"ES256"}"#, &valid_payload(2_000_000_000, 1_700_000_000));
        let result = validator().validate_jwt(&jwt, 1_700_000_500);
        assert!(result.is_ok());
        let token = result.unwrap();
        assert_eq!(token.subject(), "user:opaque:abc");
        assert_eq!(token.client_id(), "runner-01");
    }

    #[test]
    fn missing_segment_is_malformed() {
        assert!(matches!(
            validator().validate_jwt("header.payload", 0),
            Err(OAuthError::MalformedJwt(_))
        ));
    }

    #[test]
    fn too_many_segments_is_malformed() {
        assert!(matches!(
            validator().validate_jwt("a.b.c.d", 0),
            Err(OAuthError::MalformedJwt(_))
        ));
    }

    #[test]
    fn untrusted_issuer_is_rejected() {
        let payload = r#"{"iss":"https://evil.example.com","sub":"u","aud":"https://api.tatarusgate.dev","exp":99999999999,"iat":0,"client_id":"c"}"#;
        let jwt = encode_jwt(r#"{"alg":"ES256"}"#, payload);
        assert!(matches!(
            validator().validate_jwt(&jwt, 100),
            Err(OAuthError::UntrustedIssuer(_))
        ));
    }

    #[test]
    fn wrong_audience_is_rejected() {
        let payload = r#"{"iss":"https://idp.example.com","sub":"u","aud":"https://wrong.example.com","exp":99999999999,"iat":0,"client_id":"c"}"#;
        let jwt = encode_jwt(r#"{"alg":"ES256"}"#, payload);
        assert!(matches!(
            validator().validate_jwt(&jwt, 100),
            Err(OAuthError::MissingAudience)
        ));
    }

    #[test]
    fn expired_token_is_rejected() {
        let jwt = encode_jwt(r#"{"alg":"ES256"}"#, &valid_payload(100, 0));
        assert!(matches!(
            validator().validate_jwt(&jwt, 200),
            Err(OAuthError::ExpiredToken)
        ));
    }

    #[test]
    fn future_issued_at_is_rejected() {
        let jwt = encode_jwt(r#"{"alg":"ES256"}"#, &valid_payload(99999999999, 99999999990));
        assert!(matches!(
            validator().validate_jwt(&jwt, 100),
            Err(OAuthError::ClockSkew)
        ));
    }

    #[test]
    fn invalid_base64_is_malformed() {
        assert!(matches!(
            validator().validate_jwt("!!!.!!!.!!!", 0),
            Err(OAuthError::MalformedJwt(_))
        ));
    }
}
