//! OPA advisory verdicts with restrict-only semantics.
//!
//! The central invariant: OPA can only restrict. An [`OpaVerdict::Allow`] means
//! the advisor has nothing to add — it does **not** grant permission. Only Cedar
//! can grant. This module provides the types and the [`CombinedDecision`] logic
//! that enforces this invariant.

use serde::{Deserialize, Serialize};

/// An advisory verdict from an OPA policy.
///
/// # Security invariant
///
/// `Allow` means "no additional restriction from OPA". It never overrides a
/// Cedar deny. The [`RestrictOnlyFilter`](crate::advisor::RestrictOnlyFilter)
/// enforces this at the call boundary, and [`CombinedDecision::combine`]
/// enforces it at the value level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OpaVerdict {
    /// The advisor has no additional restriction. Cedar's decision stands.
    Allow,
    /// The advisor denies the request with the given reason.
    Deny(String),
    /// The advisor requires human approval before proceeding.
    RequireApproval(String),
    /// The advisor raises taint flags on the delegation tree.
    RaiseTaint(Vec<String>),
}

impl OpaVerdict {
    /// Whether this verdict restricts beyond what Cedar decided.
    #[must_use]
    pub fn is_restrictive(&self) -> bool {
        !matches!(self, Self::Allow)
    }
}

/// Cedar's binary decision on a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CedarDecision {
    /// Cedar allowed the request.
    Allow,
    /// Cedar denied the request.
    Deny,
}

/// The combined decision after Cedar and the OPA advisor.
///
/// The combination is monotonically restrictive: OPA can only tighten, never
/// loosen, Cedar's decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CombinedDecision {
    /// Both Cedar and OPA allow (OPA had nothing to add).
    Allow,
    /// Cedar denied. OPA was not consulted.
    CedarDeny,
    /// Cedar allowed, but OPA denies.
    OpaDeny(String),
    /// Cedar allowed, but OPA requires human approval.
    OpaRequireApproval(String),
    /// Cedar allowed, and OPA raises taint flags (the request still proceeds).
    OpaTaint(Vec<String>),
    /// OPA was unavailable. Cedar's decision stands unmodified.
    OpaUnavailable(CedarDecision),
}

impl CombinedDecision {
    /// Combine a Cedar decision with an OPA advisory verdict.
    ///
    /// # Security invariant
    ///
    /// When Cedar denied, the combined decision is always [`CedarDeny`],
    /// regardless of what OPA says. OPA is not even consulted in this case.
    #[must_use]
    pub fn combine(cedar: CedarDecision, opa: Option<OpaVerdict>) -> Self {
        match cedar {
            CedarDecision::Deny => Self::CedarDeny,
            CedarDecision::Allow => match opa {
                None => Self::OpaUnavailable(CedarDecision::Allow),
                Some(OpaVerdict::Allow) => Self::Allow,
                Some(OpaVerdict::Deny(reason)) => Self::OpaDeny(reason),
                Some(OpaVerdict::RequireApproval(reason)) => Self::OpaRequireApproval(reason),
                Some(OpaVerdict::RaiseTaint(flags)) => Self::OpaTaint(flags),
            },
        }
    }

    /// Whether the request may proceed (possibly with taint).
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        matches!(
            self,
            Self::Allow | Self::OpaTaint(_) | Self::OpaUnavailable(CedarDecision::Allow)
        )
    }

    /// Whether the request is denied.
    #[must_use]
    pub fn is_denied(&self) -> bool {
        matches!(self, Self::CedarDeny | Self::OpaDeny(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cedar_deny_always_wins() {
        let d = CombinedDecision::combine(CedarDecision::Deny, Some(OpaVerdict::Allow));
        assert_eq!(d, CombinedDecision::CedarDeny);
        assert!(d.is_denied());
        assert!(!d.is_allowed());
    }

    #[test]
    fn cedar_deny_ignores_opa_deny() {
        let d = CombinedDecision::combine(
            CedarDecision::Deny,
            Some(OpaVerdict::Deny("opa reason".into())),
        );
        assert_eq!(d, CombinedDecision::CedarDeny);
    }

    #[test]
    fn cedar_deny_ignores_opa_approval() {
        let d = CombinedDecision::combine(
            CedarDecision::Deny,
            Some(OpaVerdict::RequireApproval("hold".into())),
        );
        assert_eq!(d, CombinedDecision::CedarDeny);
    }

    #[test]
    fn cedar_deny_ignores_opa_taint() {
        let d = CombinedDecision::combine(
            CedarDecision::Deny,
            Some(OpaVerdict::RaiseTaint(vec!["pii".into()])),
        );
        assert_eq!(d, CombinedDecision::CedarDeny);
    }

    #[test]
    fn cedar_allow_opa_allow_is_allow() {
        let d = CombinedDecision::combine(CedarDecision::Allow, Some(OpaVerdict::Allow));
        assert_eq!(d, CombinedDecision::Allow);
        assert!(d.is_allowed());
    }

    #[test]
    fn cedar_allow_opa_deny_is_opa_deny() {
        let d = CombinedDecision::combine(
            CedarDecision::Allow,
            Some(OpaVerdict::Deny("policy says no".into())),
        );
        assert_eq!(
            d,
            CombinedDecision::OpaDeny("policy says no".into())
        );
        assert!(d.is_denied());
    }

    #[test]
    fn cedar_allow_opa_require_approval() {
        let d = CombinedDecision::combine(
            CedarDecision::Allow,
            Some(OpaVerdict::RequireApproval("needs human".into())),
        );
        assert_eq!(
            d,
            CombinedDecision::OpaRequireApproval("needs human".into())
        );
        assert!(!d.is_allowed());
        assert!(!d.is_denied());
    }

    #[test]
    fn cedar_allow_opa_taint_is_allowed_with_taint() {
        let flags = vec!["pii".into(), "financial".into()];
        let d = CombinedDecision::combine(
            CedarDecision::Allow,
            Some(OpaVerdict::RaiseTaint(flags.clone())),
        );
        assert_eq!(d, CombinedDecision::OpaTaint(flags));
        assert!(d.is_allowed());
    }

    #[test]
    fn cedar_allow_opa_unavailable_proceeds() {
        let d = CombinedDecision::combine(CedarDecision::Allow, None);
        assert_eq!(
            d,
            CombinedDecision::OpaUnavailable(CedarDecision::Allow)
        );
        assert!(d.is_allowed());
    }

    #[test]
    fn cedar_deny_opa_unavailable_still_denied() {
        let d = CombinedDecision::combine(CedarDecision::Deny, None);
        assert_eq!(d, CombinedDecision::CedarDeny);
        assert!(d.is_denied());
    }

    #[test]
    fn allow_verdict_is_not_restrictive() {
        assert!(!OpaVerdict::Allow.is_restrictive());
    }

    #[test]
    fn deny_verdict_is_restrictive() {
        assert!(OpaVerdict::Deny("x".into()).is_restrictive());
    }

    #[test]
    fn require_approval_verdict_is_restrictive() {
        assert!(OpaVerdict::RequireApproval("x".into()).is_restrictive());
    }

    #[test]
    fn raise_taint_verdict_is_restrictive() {
        assert!(OpaVerdict::RaiseTaint(vec!["x".into()]).is_restrictive());
    }
}
