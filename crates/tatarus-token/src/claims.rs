//! The delegation-token claim set (RFC 9068).

use serde::{Deserialize, Serialize};
use tatarus_core::limits::delegation::{HOPS_CEILING, TOKEN_MAX_TTL};
use tatarus_core::{Jti, KeyId, ResourceUri, StateIsolation, Subject, Txn, UnixMillis};
use tatarus_crypto::Signer;

use crate::error::TokenError;

/// RFC 7800 confirmation claim: proof-of-possession key binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CnfClaim {
    pub(crate) jkt: KeyId,
}

/// RFC 8693 actor claim: who performed the token exchange.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ActClaim {
    pub(crate) sub: Subject,
}

/// The claims of a delegation token.
///
/// A value of this type exists only when every field has been checked. The
/// only paths that produce one are [`TokenMint`](super::TokenMint),
/// [`TokenExchange`](super::TokenExchange) and [`TokenVerifier`](super::TokenVerifier).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationClaims {
    pub(crate) iss: String,
    pub(crate) sub: Subject,
    pub(crate) aud: ResourceUri,
    pub(crate) exp: i64,
    pub(crate) iat: i64,
    pub(crate) jti: Jti,
    pub(crate) txn: Txn,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) act: Option<ActClaim>,
    pub(crate) cnf: CnfClaim,
    pub(crate) hop_remaining: u8,
    pub(crate) state_isolation: StateIsolation,
}

impl DelegationClaims {
    /// The issuer.
    #[must_use]
    pub fn iss(&self) -> &str { &self.iss }

    /// Who started the delegation tree.
    #[must_use]
    pub fn sub(&self) -> &Subject { &self.sub }

    /// The single resource URI this token authorises.
    #[must_use]
    pub fn aud(&self) -> &ResourceUri { &self.aud }

    /// Expiry time in seconds since the epoch.
    #[must_use]
    pub fn exp(&self) -> i64 { self.exp }

    /// Issued-at time in seconds since the epoch.
    #[must_use]
    pub fn iat(&self) -> i64 { self.iat }

    /// The unique token identifier.
    #[must_use]
    pub fn jti(&self) -> &Jti { &self.jti }

    /// The root delegation-tree ID.
    #[must_use]
    pub fn txn(&self) -> &Txn { &self.txn }

    /// The actor who performed the exchange, if any.
    #[must_use]
    pub fn act_sub(&self) -> Option<&Subject> {
        self.act.as_ref().map(|a| &a.sub)
    }

    /// The JWK thumbprint the presenter must prove.
    #[must_use]
    pub fn cnf_jkt(&self) -> &KeyId { &self.cnf.jkt }

    /// Remaining agentic hops.
    #[must_use]
    pub fn hop_remaining(&self) -> u8 { self.hop_remaining }

    /// Remaining agentic hops (alias for [`hop_remaining`](Self::hop_remaining)).
    #[must_use]
    pub fn hops_remaining(&self) -> u8 { self.hop_remaining }

    /// Whether the token's audience matches the given resource.
    #[must_use]
    pub fn audience_matches(&self, resource: &ResourceUri) -> bool {
        self.aud == *resource
    }

    /// State-isolation mode.
    #[must_use]
    pub fn state_isolation(&self) -> StateIsolation { self.state_isolation }

    /// Lifetime in seconds.
    #[must_use]
    pub fn lifetime_secs(&self) -> i64 { self.exp.saturating_sub(self.iat) }

    /// Whether the token is expired given a current timestamp.
    #[must_use]
    pub fn is_expired(&self, now: &UnixMillis) -> bool {
        let now_secs = now.0.checked_div(1000).unwrap_or(i64::MAX);
        now_secs >= self.exp
    }

    /// Structural validation of claims invariants.
    pub(crate) fn validate(&self) -> Result<(), TokenError> {
        if self.iss.is_empty() {
            return Err(TokenError::InvalidClaims("issuer is empty"));
        }
        if self.exp <= self.iat {
            return Err(TokenError::InvalidClaims("exp must be after iat"));
        }
        let max_ttl = i64::try_from(TOKEN_MAX_TTL.as_secs())
            .unwrap_or(i64::MAX);
        if self.exp.saturating_sub(self.iat) > max_ttl {
            return Err(TokenError::InvalidClaims(
                "lifetime exceeds TOKEN_MAX_TTL",
            ));
        }
        if self.hop_remaining > HOPS_CEILING {
            return Err(TokenError::InvalidClaims(
                "hop_remaining exceeds HOPS_CEILING",
            ));
        }
        Ok(())
    }
}

/// Builds the JWS header for a delegation token (RFC 9068 `at+jwt` type).
pub(crate) fn token_header(signer: &dyn Signer) -> Vec<u8> {
    let alg = signer.algorithm().as_str();
    let kid = signer.key_id();
    format!(r#"{{"alg":"{alg}","kid":"{kid}","typ":"at+jwt"}}"#).into_bytes()
}

/// Maximum serialised token length in bytes.
pub(crate) const TOKEN_MAX_LEN: usize = 4096;

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_core::{Jti, KeyId, ResourceUri, Subject, Txn, UserHandle};

    fn sample_claims() -> DelegationClaims {
        DelegationClaims {
            iss: "tatarus-test".into(),
            sub: Subject::User(UserHandle::from_bytes([1; 8])),
            aud: ResourceUri::parse("https://api.example.com/v1").unwrap(),
            exp: 1_700_000_060,
            iat: 1_700_000_000,
            jti: Jti::from_random([0xaa; 16]),
            txn: Txn::from_random([0xbb; 16]),
            act: None,
            cnf: CnfClaim {
                jkt: KeyId::parse("test-key-thumbprint").unwrap(),
            },
            hop_remaining: 3,
            state_isolation: StateIsolation::PerRequest,
        }
    }

    #[test]
    fn validate_accepts_good_claims() {
        sample_claims().validate().unwrap();
    }

    #[test]
    fn validate_rejects_empty_issuer() {
        let mut c = sample_claims();
        c.iss = String::new();
        assert!(c.validate().is_err());
    }

    #[test]
    fn validate_rejects_exp_at_iat() {
        let mut c = sample_claims();
        c.exp = c.iat;
        assert!(c.validate().is_err());
    }

    #[test]
    fn validate_rejects_excessive_lifetime() {
        let mut c = sample_claims();
        c.exp = c.iat + 61;
        assert!(c.validate().is_err());
    }

    #[test]
    fn validate_rejects_hops_over_ceiling() {
        let mut c = sample_claims();
        c.hop_remaining = HOPS_CEILING + 1;
        assert!(c.validate().is_err());
    }

    #[test]
    fn cnf_serialises_as_nested_object() {
        let c = sample_claims();
        let json = serde_json::to_string(&c).unwrap();
        assert!(json.contains(r#""cnf":{"jkt":"#), "cnf must be nested: {json}");
    }

    #[test]
    fn act_absent_when_none() {
        let c = sample_claims();
        let json = serde_json::to_string(&c).unwrap();
        assert!(!json.contains("\"act\""), "act must be absent: {json}");
    }

    #[test]
    fn act_present_when_set() {
        let mut c = sample_claims();
        c.act = Some(ActClaim {
            sub: Subject::User(UserHandle::from_bytes([2; 8])),
        });
        let json = serde_json::to_string(&c).unwrap();
        assert!(json.contains(r#""act":{"sub":"#), "act must be nested: {json}");
    }

    #[test]
    fn claims_round_trip_through_json() {
        let c = sample_claims();
        let json = serde_json::to_string(&c).unwrap();
        let back: DelegationClaims = serde_json::from_str(&json).unwrap();
        assert_eq!(c, back);
    }
}
