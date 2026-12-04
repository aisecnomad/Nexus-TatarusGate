use tatarusgate_types::error::GateError;
use tatarusgate_types::identity::SpiffeId;
use tatarusgate_types::token::{DelegationToken, MAX_CLOCK_SKEW_SECS, MAX_TOKEN_LIFETIME_SECS};

use crate::revocation::RevocationChecker;

pub struct TokenValidator<R: RevocationChecker> {
    revocation: R,
}

impl<R: RevocationChecker> TokenValidator<R> {
    #[must_use]
    pub const fn new(revocation: R) -> Self {
        Self { revocation }
    }

    /// Validate a delegation token at gate 2.
    ///
    /// Checks in order (fail-fast):
    /// 1. Token not expired (with clock skew tolerance)
    /// 2. Token lifetime does not exceed 60 seconds
    /// 3. Audience matches the target
    /// 4. Key binding (`cnf`) is present
    /// 5. Token not revoked
    /// 6. Delegation chain is valid
    ///
    /// # Errors
    ///
    /// Returns the first validation failure encountered.
    pub fn validate(
        &self,
        token: &DelegationToken,
        target: &SpiffeId,
        now_secs: u64,
    ) -> Result<(), GateError> {
        if token.is_expired(now_secs, MAX_CLOCK_SKEW_SECS) {
            return Err(GateError::TokenExpired {
                expired_at: token.expires_at,
            });
        }

        if token.exceeds_max_lifetime(MAX_TOKEN_LIFETIME_SECS) {
            return Err(GateError::TokenValidationFailed {
                reason: format!(
                    "token lifetime {}s exceeds maximum {}s",
                    token.lifetime_secs(),
                    MAX_TOKEN_LIFETIME_SECS
                ),
            });
        }

        if !token.audience_matches(target) {
            return Err(GateError::AudienceMismatch {
                token_audience: token.audience.as_str().to_string(),
                target: target.as_str().to_string(),
            });
        }

        if !token.has_key_binding() {
            return Err(GateError::KeyBindingMissing);
        }

        if self.revocation.is_revoked(&token.subject) {
            return Err(GateError::TokenRevoked {
                entity: token.subject.as_str().to_string(),
            });
        }

        Self::validate_delegation_chain(token)?;

        Ok(())
    }

    fn validate_delegation_chain(token: &DelegationToken) -> Result<(), GateError> {
        if token.delegation_chain.is_empty() {
            return Ok(());
        }

        let chain_len = token.delegation_chain.len();
        if chain_len > usize::from(token.hop_budget) {
            return Err(GateError::DelegationChainInvalid {
                reason: format!(
                    "chain length {chain_len} exceeds hop budget {}",
                    token.hop_budget
                ),
            });
        }

        let first = &token.delegation_chain[0];
        if first.from != token.issuer {
            return Err(GateError::DelegationChainInvalid {
                reason: "chain root does not match issuer".into(),
            });
        }

        for window in token.delegation_chain.windows(2) {
            if window[0].to != window[1].from {
                return Err(GateError::DelegationChainInvalid {
                    reason: format!(
                        "chain break: {} delegated to {} but next hop is from {}",
                        window[0].from, window[0].to, window[1].from
                    ),
                });
            }
        }

        if let Some(last) = token.delegation_chain.last() {
            if last.to != token.subject {
                return Err(GateError::DelegationChainInvalid {
                    reason: "chain end does not match subject".into(),
                });
            }
        }

        Ok(())
    }
}

impl<R: RevocationChecker> std::fmt::Debug for TokenValidator<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenValidator").finish()
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use tatarusgate_types::token::KeyBinding;

    struct NoRevocations;
    impl RevocationChecker for NoRevocations {
        fn is_revoked(&self, _entity: &SpiffeId) -> bool {
            false
        }
    }

    struct AllRevoked;
    impl RevocationChecker for AllRevoked {
        fn is_revoked(&self, _entity: &SpiffeId) -> bool {
            true
        }
    }

    fn spiffe(id: &str) -> SpiffeId {
        SpiffeId::new(id).expect("valid spiffe id")
    }

    fn valid_token() -> DelegationToken {
        DelegationToken {
            issuer: spiffe("spiffe://trust/issuer"),
            subject: spiffe("spiffe://trust/agent-a"),
            audience: spiffe("spiffe://trust/tool-b"),
            issued_at: 1000,
            expires_at: 1060,
            key_binding: Some(KeyBinding {
                algorithm: "ES256".into(),
                thumbprint: "abc123".into(),
            }),
            delegation_chain: vec![],
            hop_budget: 3,
        }
    }

    #[test]
    fn valid_token_passes() {
        let v = TokenValidator::new(NoRevocations);
        assert!(v
            .validate(&valid_token(), &spiffe("spiffe://trust/tool-b"), 1030)
            .is_ok());
    }

    #[test]
    fn expired_token_rejected() {
        let v = TokenValidator::new(NoRevocations);
        let result = v.validate(&valid_token(), &spiffe("spiffe://trust/tool-b"), 1070);
        assert!(matches!(result, Err(GateError::TokenExpired { .. })));
    }

    #[test]
    fn within_clock_skew_accepted() {
        let v = TokenValidator::new(NoRevocations);
        assert!(v
            .validate(&valid_token(), &spiffe("spiffe://trust/tool-b"), 1063)
            .is_ok());
    }

    #[test]
    fn beyond_clock_skew_rejected() {
        let v = TokenValidator::new(NoRevocations);
        let result = v.validate(&valid_token(), &spiffe("spiffe://trust/tool-b"), 1066);
        assert!(matches!(result, Err(GateError::TokenExpired { .. })));
    }

    #[test]
    fn wrong_audience_rejected() {
        let v = TokenValidator::new(NoRevocations);
        let result = v.validate(&valid_token(), &spiffe("spiffe://trust/tool-c"), 1030);
        assert!(matches!(result, Err(GateError::AudienceMismatch { .. })));
    }

    #[test]
    fn missing_key_binding_rejected() {
        let v = TokenValidator::new(NoRevocations);
        let mut token = valid_token();
        token.key_binding = None;
        let result = v.validate(&token, &spiffe("spiffe://trust/tool-b"), 1030);
        assert!(matches!(result, Err(GateError::KeyBindingMissing)));
    }

    #[test]
    fn revoked_token_rejected() {
        let v = TokenValidator::new(AllRevoked);
        let result = v.validate(&valid_token(), &spiffe("spiffe://trust/tool-b"), 1030);
        assert!(matches!(result, Err(GateError::TokenRevoked { .. })));
    }

    #[test]
    fn excessive_lifetime_rejected() {
        let v = TokenValidator::new(NoRevocations);
        let mut token = valid_token();
        token.expires_at = token.issued_at + 120;
        let result = v.validate(&token, &spiffe("spiffe://trust/tool-b"), 1030);
        assert!(matches!(
            result,
            Err(GateError::TokenValidationFailed { .. })
        ));
    }

    #[test]
    fn hop_budget_exceeded_rejected() {
        use tatarusgate_types::token::DelegationHop;

        let v = TokenValidator::new(NoRevocations);
        let mut token = valid_token();
        token.hop_budget = 1; // allow only 1 hop
        token.delegation_chain = vec![
            DelegationHop {
                from: spiffe("spiffe://trust/issuer"),
                to: spiffe("spiffe://trust/intermediary"),
                timestamp: 1000,
            },
            DelegationHop {
                from: spiffe("spiffe://trust/intermediary"),
                to: spiffe("spiffe://trust/agent-a"),
                timestamp: 1001,
            },
        ];
        let result = v.validate(&token, &spiffe("spiffe://trust/tool-b"), 1030);
        assert!(matches!(
            result,
            Err(GateError::DelegationChainInvalid { .. })
        ));
    }

    #[test]
    fn hop_budget_within_limit_accepted() {
        use tatarusgate_types::token::DelegationHop;

        let v = TokenValidator::new(NoRevocations);
        let mut token = valid_token();
        token.hop_budget = 3;
        token.delegation_chain = vec![DelegationHop {
            from: spiffe("spiffe://trust/issuer"),
            to: spiffe("spiffe://trust/agent-a"),
            timestamp: 1000,
        }];
        let result = v.validate(&token, &spiffe("spiffe://trust/tool-b"), 1030);
        assert!(result.is_ok());
    }
}
