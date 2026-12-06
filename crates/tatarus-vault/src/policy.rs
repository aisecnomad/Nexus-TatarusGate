//! Release policies that govern when a credential may leave the vault.
//!
//! A release policy is set when a credential is stored and evaluated on
//! every release request. The policy may only narrow access; the platform
//! floor (trust tier, origin pinning) always applies.

use serde::{Deserialize, Serialize};
use tatarus_core::{ResourceUri, TrustTier};

/// Governs the conditions under which a credential may be released.
///
/// Every field defaults to the most restrictive reading: an empty
/// `pinned_origins` set means no origin matches and the credential is never
/// released. A `None` trust tier is read as [`TrustTier::UNTRUSTED`], which
/// is the highest tier number and therefore the least restrictive floor — but
/// origin pinning still applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleasePolicy {
    pinned_origins: Vec<ResourceUri>,
    required_trust_tier: Option<TrustTier>,
    requires_approval: bool,
    max_uses_per_tree: Option<u32>,
}

impl ReleasePolicy {
    /// Builds a policy that pins the credential to one or more origins.
    ///
    /// # Errors
    /// Returns `None` when `pinned_origins` is empty: a credential that can
    /// never be released is a configuration error, not a valid policy.
    #[must_use]
    pub fn new(
        pinned_origins: Vec<ResourceUri>,
        required_trust_tier: Option<TrustTier>,
        requires_approval: bool,
        max_uses_per_tree: Option<u32>,
    ) -> Option<Self> {
        if pinned_origins.is_empty() {
            return None;
        }
        Some(Self {
            pinned_origins,
            required_trust_tier,
            requires_approval,
            max_uses_per_tree,
        })
    }

    /// The canonical resource URIs from which a release request must
    /// originate. A request whose origin is not in this list is denied.
    #[must_use]
    pub fn pinned_origins(&self) -> &[ResourceUri] {
        &self.pinned_origins
    }

    /// The minimum trust tier a caller must present. `None` means any tier
    /// is accepted (after origin checks pass).
    #[must_use]
    pub fn required_trust_tier(&self) -> Option<TrustTier> {
        self.required_trust_tier
    }

    /// Whether the credential requires a human-approval ticket before
    /// release. When `true`, the release request must carry a verified
    /// ticket ID.
    #[must_use]
    pub fn requires_approval(&self) -> bool {
        self.requires_approval
    }

    /// The maximum number of times the credential may be released within a
    /// single delegation tree. `None` means no per-tree limit (the global
    /// rate limit still applies).
    #[must_use]
    pub fn max_uses_per_tree(&self) -> Option<u32> {
        self.max_uses_per_tree
    }

    /// Whether the given origin is in the pinned set.
    #[must_use]
    pub fn origin_allowed(&self, origin: &ResourceUri) -> bool {
        self.pinned_origins.iter().any(|pinned| pinned == origin)
    }

    /// Whether the caller's tier meets the required tier.
    ///
    /// A lower tier number means higher trust. Tier 0 (platform-internal)
    /// satisfies every requirement. When no tier is required, every caller
    /// passes.
    #[must_use]
    pub fn tier_sufficient(&self, caller_tier: TrustTier) -> bool {
        match self.required_trust_tier {
            Some(required) => caller_tier.get() <= required.get(),
            None => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uri(s: &str) -> ResourceUri {
        s.parse().unwrap()
    }

    #[test]
    fn empty_origins_cannot_be_built() {
        assert!(ReleasePolicy::new(vec![], None, false, None).is_none());
    }

    #[test]
    fn origin_check_is_exact() {
        let policy = ReleasePolicy::new(
            vec![uri("https://api.example.com/v1/pay")],
            None,
            false,
            None,
        )
        .unwrap();
        assert!(policy.origin_allowed(&uri("https://api.example.com/v1/pay")));
        assert!(!policy.origin_allowed(&uri("https://api.example.com/v1/refund")));
        assert!(!policy.origin_allowed(&uri("https://evil.example.com/v1/pay")));
    }

    #[test]
    fn tier_check_uses_numeric_order() {
        let policy = ReleasePolicy::new(
            vec![uri("https://api.example.com/svc")],
            Some(TrustTier::new(1).unwrap()),
            false,
            None,
        )
        .unwrap();
        assert!(policy.tier_sufficient(TrustTier::new(0).unwrap()));
        assert!(policy.tier_sufficient(TrustTier::new(1).unwrap()));
        assert!(!policy.tier_sufficient(TrustTier::new(2).unwrap()));
        assert!(!policy.tier_sufficient(TrustTier::UNTRUSTED));
    }

    #[test]
    fn no_required_tier_accepts_everyone() {
        let policy = ReleasePolicy::new(
            vec![uri("https://api.example.com/svc")],
            None,
            false,
            None,
        )
        .unwrap();
        assert!(policy.tier_sufficient(TrustTier::UNTRUSTED));
        assert!(policy.tier_sufficient(TrustTier::new(0).unwrap()));
    }
}
