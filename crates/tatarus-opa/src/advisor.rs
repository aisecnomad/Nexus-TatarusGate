//! OPA advisor trait and restrict-only filter.
//!
//! [`OpaAdvisor`] is what adapters implement for the actual OPA REST API.
//! [`RestrictOnlyFilter`] wraps any advisor and enforces the invariant that
//! OPA can only restrict, never grant.
//!
//! [`InMemoryOpa`] is a test double backed by a `BTreeMap`.

use std::collections::BTreeMap;

use crate::error::OpaError;
use crate::query::OpaQuery;
use crate::verdict::{CedarDecision, CombinedDecision, OpaVerdict};

/// An OPA advisor that evaluates a query and returns a restrict-only verdict.
///
/// Implementations are responsible for transport (REST, gRPC, in-process Wasm)
/// but not for the restrict-only invariant — that is enforced by
/// [`RestrictOnlyFilter`].
pub trait OpaAdvisor {
    /// Evaluate a query against OPA policies.
    ///
    /// # Errors
    ///
    /// Returns an [`OpaError`] when the advisor cannot produce a verdict.
    fn evaluate(&self, query: &OpaQuery) -> Result<OpaVerdict, OpaError>;
}

/// A filter that enforces the restrict-only invariant.
///
/// It wraps an [`OpaAdvisor`] and combines its verdict with Cedar's decision:
///
/// - If Cedar denied, OPA is **not consulted** at all.
/// - If Cedar allowed, OPA may add restrictions (deny, require approval, or
///   raise taint) but cannot grant.
/// - If OPA is unavailable, Cedar's decision stands.
///
/// This is the only correct way to call an OPA advisor from the gateway.
pub struct RestrictOnlyFilter<A> {
    advisor: A,
}

impl<A: OpaAdvisor> RestrictOnlyFilter<A> {
    /// Wrap an advisor in the restrict-only filter.
    #[must_use]
    pub fn new(advisor: A) -> Self {
        Self { advisor }
    }

    /// The inner advisor, for inspection in tests.
    #[must_use]
    pub fn inner(&self) -> &A {
        &self.advisor
    }

    /// Evaluate the OPA advisor, respecting the restrict-only invariant.
    ///
    /// When `cedar` is [`CedarDecision::Deny`], the advisor is not called and
    /// the result is [`CombinedDecision::CedarDeny`].
    ///
    /// When the advisor fails, the result is
    /// [`CombinedDecision::OpaUnavailable`] and Cedar's decision stands.
    #[must_use]
    pub fn decide(&self, cedar: CedarDecision, query: &OpaQuery) -> CombinedDecision {
        match cedar {
            CedarDecision::Deny => CombinedDecision::CedarDeny,
            CedarDecision::Allow => {
                let opa_verdict = self.advisor.evaluate(query).ok();
                CombinedDecision::combine(CedarDecision::Allow, opa_verdict)
            }
        }
    }
}

/// A chain of OPA advisors evaluated in order.
///
/// Each advisor's restrict-only verdict is applied. The most restrictive
/// verdict wins: a deny beats require-approval, which beats taint, which
/// beats allow.
pub struct AdvisorChain {
    advisors: Vec<Box<dyn OpaAdvisor>>,
}

impl AdvisorChain {
    /// Create an empty chain.
    #[must_use]
    pub fn new() -> Self {
        Self {
            advisors: Vec::new(),
        }
    }

    /// Add an advisor to the chain.
    pub fn push(&mut self, advisor: Box<dyn OpaAdvisor>) {
        self.advisors.push(advisor);
    }

    /// The number of advisors in the chain.
    #[must_use]
    pub fn len(&self) -> usize {
        self.advisors.len()
    }

    /// Whether the chain is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.advisors.is_empty()
    }

    /// Evaluate all advisors in order, applying restrict-only semantics.
    ///
    /// If Cedar denied, no advisor is consulted. If any advisor denies, the
    /// combined decision is deny (most restrictive wins). If any advisor
    /// requires approval, the combined decision is require-approval (unless
    /// a later advisor denies). Taint flags from all advisors are merged.
    ///
    /// An unavailable advisor is skipped.
    #[must_use]
    pub fn decide(&self, cedar: CedarDecision, query: &OpaQuery) -> CombinedDecision {
        if cedar == CedarDecision::Deny {
            return CombinedDecision::CedarDeny;
        }

        let mut most_restrictive: Option<OpaVerdict> = None;
        let mut all_taint_flags: Vec<String> = Vec::new();
        let mut any_responded = false;

        for advisor in &self.advisors {
            let verdict = match advisor.evaluate(query) {
                Ok(v) => v,
                Err(_) => continue,
            };
            any_responded = true;

            match &verdict {
                OpaVerdict::Deny(_) => {
                    return CombinedDecision::combine(CedarDecision::Allow, Some(verdict));
                }
                OpaVerdict::RequireApproval(_) => {
                    if !matches!(most_restrictive, Some(OpaVerdict::RequireApproval(_))) {
                        most_restrictive = Some(verdict);
                    }
                }
                OpaVerdict::RaiseTaint(flags) => {
                    all_taint_flags.extend(flags.iter().cloned());
                    if most_restrictive.is_none() {
                        most_restrictive = Some(OpaVerdict::Allow);
                    }
                }
                OpaVerdict::Allow => {
                    if most_restrictive.is_none() {
                        most_restrictive = Some(OpaVerdict::Allow);
                    }
                }
            }
        }

        if !any_responded {
            return CombinedDecision::OpaUnavailable(CedarDecision::Allow);
        }

        // If we collected taint flags and no advisor required approval or denied,
        // return OpaTaint with all merged flags.
        if !all_taint_flags.is_empty() {
            if let Some(OpaVerdict::RequireApproval(_)) = &most_restrictive {
                // require_approval is more restrictive than taint, keep it.
            } else {
                return CombinedDecision::combine(
                    CedarDecision::Allow,
                    Some(OpaVerdict::RaiseTaint(all_taint_flags)),
                );
            }
        }

        CombinedDecision::combine(CedarDecision::Allow, most_restrictive)
    }
}

impl Default for AdvisorChain {
    fn default() -> Self {
        Self::new()
    }
}

/// A test double that maps action names to verdicts.
///
/// Unknown actions return [`OpaVerdict::Allow`]. Actions mapped to `None`
/// simulate an unavailable advisor.
pub struct InMemoryOpa {
    rules: BTreeMap<String, Option<OpaVerdict>>,
}

impl InMemoryOpa {
    /// Create an advisor with no rules (all actions allowed).
    #[must_use]
    pub fn new() -> Self {
        Self {
            rules: BTreeMap::new(),
        }
    }

    /// Add a rule that maps an action to a verdict.
    pub fn add_rule(&mut self, action: String, verdict: OpaVerdict) {
        self.rules.insert(action, Some(verdict));
    }

    /// Add a rule that simulates OPA being unavailable for an action.
    pub fn add_unavailable(&mut self, action: String) {
        self.rules.insert(action, None);
    }
}

impl Default for InMemoryOpa {
    fn default() -> Self {
        Self::new()
    }
}

impl OpaAdvisor for InMemoryOpa {
    fn evaluate(&self, query: &OpaQuery) -> Result<OpaVerdict, OpaError> {
        match self.rules.get(&query.action) {
            None => Ok(OpaVerdict::Allow),
            Some(Some(verdict)) => Ok(verdict.clone()),
            Some(None) => Err(OpaError::Unavailable),
        }
    }
}

/// An advisor that always fails with the given error.
#[cfg(test)]
struct FailingOpa {
    error: OpaError,
}

#[cfg(test)]
impl OpaAdvisor for FailingOpa {
    fn evaluate(&self, _query: &OpaQuery) -> Result<OpaVerdict, OpaError> {
        Err(self.error.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::ActionClass;

    fn test_query(action: &str) -> OpaQuery {
        OpaQuery {
            action: action.into(),
            action_class: ActionClass::InternalRead,
            subject: "usr_test".into(),
            resource: "https://api.example.com".into(),
            namespace: "test-ns".into(),
            context: serde_json::Value::Null,
        }
    }

    // ── RestrictOnlyFilter ──────────────────────────────────────────

    #[test]
    fn filter_cedar_deny_does_not_consult_opa() {
        let mut opa = InMemoryOpa::new();
        opa.add_rule("action".into(), OpaVerdict::Allow);
        let filter = RestrictOnlyFilter::new(opa);

        let d = filter.decide(CedarDecision::Deny, &test_query("action"));
        assert_eq!(d, CombinedDecision::CedarDeny);
    }

    #[test]
    fn filter_cedar_allow_opa_allow_passes() {
        let opa = InMemoryOpa::new();
        let filter = RestrictOnlyFilter::new(opa);

        let d = filter.decide(CedarDecision::Allow, &test_query("action"));
        assert_eq!(d, CombinedDecision::Allow);
    }

    #[test]
    fn filter_opa_deny_overrides_cedar_allow() {
        let mut opa = InMemoryOpa::new();
        opa.add_rule("danger".into(), OpaVerdict::Deny("opa says no".into()));
        let filter = RestrictOnlyFilter::new(opa);

        let d = filter.decide(CedarDecision::Allow, &test_query("danger"));
        assert_eq!(d, CombinedDecision::OpaDeny("opa says no".into()));
    }

    #[test]
    fn filter_opa_allow_cannot_override_cedar_deny() {
        let opa = InMemoryOpa::new();
        let filter = RestrictOnlyFilter::new(opa);

        let d = filter.decide(CedarDecision::Deny, &test_query("action"));
        assert_eq!(d, CombinedDecision::CedarDeny);
        assert!(d.is_denied());
    }

    #[test]
    fn filter_opa_require_approval_escalation() {
        let mut opa = InMemoryOpa::new();
        opa.add_rule(
            "risky".into(),
            OpaVerdict::RequireApproval("needs human".into()),
        );
        let filter = RestrictOnlyFilter::new(opa);

        let d = filter.decide(CedarDecision::Allow, &test_query("risky"));
        assert_eq!(
            d,
            CombinedDecision::OpaRequireApproval("needs human".into())
        );
    }

    #[test]
    fn filter_opa_raise_taint() {
        let mut opa = InMemoryOpa::new();
        opa.add_rule(
            "pii-action".into(),
            OpaVerdict::RaiseTaint(vec!["pii".into()]),
        );
        let filter = RestrictOnlyFilter::new(opa);

        let d = filter.decide(CedarDecision::Allow, &test_query("pii-action"));
        assert_eq!(d, CombinedDecision::OpaTaint(vec!["pii".into()]));
        assert!(d.is_allowed());
    }

    #[test]
    fn filter_opa_unavailable_proceeds() {
        let mut opa = InMemoryOpa::new();
        opa.add_unavailable("flaky".into());
        let filter = RestrictOnlyFilter::new(opa);

        let d = filter.decide(CedarDecision::Allow, &test_query("flaky"));
        assert_eq!(
            d,
            CombinedDecision::OpaUnavailable(CedarDecision::Allow)
        );
        assert!(d.is_allowed());
    }

    #[test]
    fn filter_opa_deadline_exceeded_proceeds() {
        let opa = FailingOpa {
            error: OpaError::DeadlineExceeded,
        };
        let filter = RestrictOnlyFilter::new(opa);

        let d = filter.decide(CedarDecision::Allow, &test_query("slow"));
        assert_eq!(
            d,
            CombinedDecision::OpaUnavailable(CedarDecision::Allow)
        );
    }

    #[test]
    fn filter_opa_malformed_response_proceeds() {
        let opa = FailingOpa {
            error: OpaError::Malformed("bad json".into()),
        };
        let filter = RestrictOnlyFilter::new(opa);

        let d = filter.decide(CedarDecision::Allow, &test_query("broken"));
        assert!(d.is_allowed());
    }

    // ── AdvisorChain ────────────────────────────────────────────────

    #[test]
    fn chain_cedar_deny_skips_all_advisors() {
        let mut chain = AdvisorChain::new();
        let mut opa = InMemoryOpa::new();
        opa.add_rule("x".into(), OpaVerdict::Allow);
        chain.push(Box::new(opa));

        let d = chain.decide(CedarDecision::Deny, &test_query("x"));
        assert_eq!(d, CombinedDecision::CedarDeny);
    }

    #[test]
    fn chain_first_deny_wins() {
        let mut chain = AdvisorChain::new();

        let mut a1 = InMemoryOpa::new();
        a1.add_rule("x".into(), OpaVerdict::Deny("a1 says no".into()));
        chain.push(Box::new(a1));

        let mut a2 = InMemoryOpa::new();
        a2.add_rule("x".into(), OpaVerdict::Allow);
        chain.push(Box::new(a2));

        let d = chain.decide(CedarDecision::Allow, &test_query("x"));
        assert_eq!(d, CombinedDecision::OpaDeny("a1 says no".into()));
    }

    #[test]
    fn chain_merges_taint_flags() {
        let mut chain = AdvisorChain::new();

        let mut a1 = InMemoryOpa::new();
        a1.add_rule("x".into(), OpaVerdict::RaiseTaint(vec!["pii".into()]));
        chain.push(Box::new(a1));

        let mut a2 = InMemoryOpa::new();
        a2.add_rule(
            "x".into(),
            OpaVerdict::RaiseTaint(vec!["financial".into()]),
        );
        chain.push(Box::new(a2));

        let d = chain.decide(CedarDecision::Allow, &test_query("x"));
        match d {
            CombinedDecision::OpaTaint(flags) => {
                assert!(flags.contains(&"pii".to_owned()));
                assert!(flags.contains(&"financial".to_owned()));
            }
            CombinedDecision::Allow
            | CombinedDecision::CedarDeny
            | CombinedDecision::OpaDeny(_)
            | CombinedDecision::OpaRequireApproval(_)
            | CombinedDecision::OpaUnavailable(_) => panic!("expected OpaTaint, got {d:?}"),
        }
    }

    #[test]
    fn chain_require_approval_beats_taint() {
        let mut chain = AdvisorChain::new();

        let mut a1 = InMemoryOpa::new();
        a1.add_rule(
            "x".into(),
            OpaVerdict::RaiseTaint(vec!["pii".into()]),
        );
        chain.push(Box::new(a1));

        let mut a2 = InMemoryOpa::new();
        a2.add_rule(
            "x".into(),
            OpaVerdict::RequireApproval("supervisor needed".into()),
        );
        chain.push(Box::new(a2));

        let d = chain.decide(CedarDecision::Allow, &test_query("x"));
        assert_eq!(
            d,
            CombinedDecision::OpaRequireApproval("supervisor needed".into())
        );
    }

    #[test]
    fn chain_skips_unavailable_advisors() {
        let mut chain = AdvisorChain::new();

        let mut a1 = InMemoryOpa::new();
        a1.add_unavailable("x".into());
        chain.push(Box::new(a1));

        let mut a2 = InMemoryOpa::new();
        a2.add_rule("x".into(), OpaVerdict::Deny("a2 catches it".into()));
        chain.push(Box::new(a2));

        let d = chain.decide(CedarDecision::Allow, &test_query("x"));
        assert_eq!(
            d,
            CombinedDecision::OpaDeny("a2 catches it".into())
        );
    }

    #[test]
    fn chain_all_unavailable_gives_opa_unavailable() {
        let mut chain = AdvisorChain::new();

        let mut a1 = InMemoryOpa::new();
        a1.add_unavailable("x".into());
        chain.push(Box::new(a1));

        let d = chain.decide(CedarDecision::Allow, &test_query("x"));
        assert_eq!(
            d,
            CombinedDecision::OpaUnavailable(CedarDecision::Allow)
        );
    }

    #[test]
    fn chain_empty_gives_opa_unavailable() {
        let chain = AdvisorChain::new();
        assert!(chain.is_empty());

        let d = chain.decide(CedarDecision::Allow, &test_query("x"));
        assert_eq!(
            d,
            CombinedDecision::OpaUnavailable(CedarDecision::Allow)
        );
    }

    // ── InMemoryOpa ─────────────────────────────────────────────────

    #[test]
    fn in_memory_unknown_action_allows() {
        let opa = InMemoryOpa::new();
        let v = opa.evaluate(&test_query("unknown"));
        assert_eq!(v.ok(), Some(OpaVerdict::Allow));
    }

    #[test]
    fn in_memory_configured_action_denies() {
        let mut opa = InMemoryOpa::new();
        opa.add_rule("bad".into(), OpaVerdict::Deny("forbidden".into()));
        let v = opa.evaluate(&test_query("bad"));
        assert_eq!(v.ok(), Some(OpaVerdict::Deny("forbidden".into())));
    }

    #[test]
    fn in_memory_unavailable_returns_error() {
        let mut opa = InMemoryOpa::new();
        opa.add_unavailable("flaky".into());
        let v = opa.evaluate(&test_query("flaky"));
        assert!(v.is_err());
    }
}
