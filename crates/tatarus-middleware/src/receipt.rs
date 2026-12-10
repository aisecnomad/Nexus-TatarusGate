//! Receipt marking for middleware decisions.
//!
//! Every enforcement point signs a receipt for each decision. Because
//! middleware is cooperative (the agent's process can bypass it), its
//! receipts are marked lower assurance. This module captures the
//! assurance metadata that the receipt signer needs.

use serde::{Deserialize, Serialize};
use tatarus_core::{Sha256Digest, SpiffeId, UnixMillis};

use crate::config::AssuranceLevel;
use crate::intercept::InterceptResult;

/// Metadata for a receipt from the middleware adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptMeta {
    /// The enforcement point's identity.
    enforcement_id: SpiffeId,
    /// The assurance level of this enforcement point.
    assurance: AssuranceLevel,
    /// The session token from the Engine handshake (proves
    /// registration).
    session_token: Sha256Digest,
    /// Whether the receipt should be marked lower assurance due to
    /// fail-open.
    downgraded: bool,
    /// When the decision was made.
    decided_at: UnixMillis,
    /// What the Engine decided.
    result: InterceptResult,
}

impl ReceiptMeta {
    /// Creates receipt metadata.
    #[must_use]
    pub fn new(
        enforcement_id: SpiffeId,
        assurance: AssuranceLevel,
        session_token: Sha256Digest,
        result: InterceptResult,
        decided_at: UnixMillis,
    ) -> Self {
        let downgraded = result.lower_assurance()
            || assurance == AssuranceLevel::Cooperative;
        Self {
            enforcement_id,
            assurance,
            session_token,
            downgraded,
            result,
            decided_at,
        }
    }

    /// The enforcement point's identity.
    #[must_use]
    pub fn enforcement_id(&self) -> &SpiffeId {
        &self.enforcement_id
    }

    /// The assurance level.
    #[must_use]
    pub fn assurance(&self) -> AssuranceLevel {
        self.assurance
    }

    /// The session token proving registration.
    #[must_use]
    pub fn session_token(&self) -> &Sha256Digest {
        &self.session_token
    }

    /// Whether the receipt is marked lower assurance.
    #[must_use]
    pub fn is_downgraded(&self) -> bool {
        self.downgraded
    }

    /// When the decision was made.
    #[must_use]
    pub fn decided_at(&self) -> UnixMillis {
        self.decided_at
    }

    /// What the Engine decided.
    #[must_use]
    pub fn result(&self) -> InterceptResult {
        self.result
    }

    /// Whether the receipt represents a decision that allowed
    /// the action.
    #[must_use]
    pub fn action_allowed(&self) -> bool {
        self.result.may_proceed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_id() -> SpiffeId {
        SpiffeId::parse("spiffe://test.example/middleware/m1").expect("valid")
    }

    fn test_token() -> Sha256Digest {
        Sha256Digest::from_bytes([0xcc; 32])
    }

    #[test]
    fn cooperative_allow_is_downgraded() {
        let meta = ReceiptMeta::new(
            test_id(),
            AssuranceLevel::Cooperative,
            test_token(),
            InterceptResult::Allow,
            UnixMillis(1_000_000),
        );
        assert!(meta.is_downgraded());
        assert!(meta.action_allowed());
    }

    #[test]
    fn boundary_allow_is_not_downgraded() {
        let meta = ReceiptMeta::new(
            test_id(),
            AssuranceLevel::Boundary,
            test_token(),
            InterceptResult::Allow,
            UnixMillis(1_000_000),
        );
        assert!(!meta.is_downgraded());
        assert!(meta.action_allowed());
    }

    #[test]
    fn failed_open_always_downgraded() {
        let meta = ReceiptMeta::new(
            test_id(),
            AssuranceLevel::Boundary,
            test_token(),
            InterceptResult::FailedOpen,
            UnixMillis(1_000_000),
        );
        assert!(meta.is_downgraded());
        assert!(meta.action_allowed());
    }

    #[test]
    fn deny_not_allowed() {
        let meta = ReceiptMeta::new(
            test_id(),
            AssuranceLevel::Cooperative,
            test_token(),
            InterceptResult::Deny,
            UnixMillis(1_000_000),
        );
        assert!(!meta.action_allowed());
    }

    #[test]
    fn hold_not_allowed() {
        let meta = ReceiptMeta::new(
            test_id(),
            AssuranceLevel::Cooperative,
            test_token(),
            InterceptResult::Hold,
            UnixMillis(1_000_000),
        );
        assert!(!meta.action_allowed());
    }

    #[test]
    fn failed_closed_not_allowed() {
        let meta = ReceiptMeta::new(
            test_id(),
            AssuranceLevel::Boundary,
            test_token(),
            InterceptResult::FailedClosed,
            UnixMillis(1_000_000),
        );
        assert!(!meta.action_allowed());
        assert!(!meta.is_downgraded());
    }

    #[test]
    fn receipt_accessors() {
        let meta = ReceiptMeta::new(
            test_id(),
            AssuranceLevel::Cooperative,
            test_token(),
            InterceptResult::Allow,
            UnixMillis(42_000),
        );
        assert_eq!(meta.decided_at(), UnixMillis(42_000));
        assert_eq!(meta.result(), InterceptResult::Allow);
        assert_eq!(meta.assurance(), AssuranceLevel::Cooperative);
    }
}
