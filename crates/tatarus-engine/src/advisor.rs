//! Restrict-only external policy advisor port for the Local Decision Engine
//! (`RMP-048`, `POL-020`, `POL-028`, `POL-031`).
//!
//! By construction, [`AdvisorVerdict`] has NO `Permit` variant: the advisor can
//! only express [`AdvisorVerdict::NoObjection`] (preserving Cedar's existing
//! `Permit`), [`AdvisorVerdict::RestrictDeny`], or
//! [`AdvisorVerdict::RestrictHold`].

use tatarus_core::RuleId;
use tatarus_policy::{ApproverCount, Approvers, DecisionInput};

/// Restrict-only verdict from an external policy advisor (`RMP-048`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvisorVerdict {
    /// Advisor does not add a restriction; Cedar's existing `Permit` stands.
    NoObjection,
    /// Advisor restricts an otherwise-permitted call to `Deny`.
    RestrictDeny {
        /// Rule identifier explaining the restriction.
        rule_id: RuleId,
    },
    /// Advisor restricts an otherwise-permitted call to `RequireApproval`.
    ///
    /// A verified approval for `rule_id` satisfies this hold on re-evaluation (`POL-049`):
    /// the Engine matches approvals by rule id alone and does not compare `approvers` or
    /// `approver_count` with what the approval was verified against. So an advisor must
    /// return the same approver requirement for a given `rule_id` every time. An advisor
    /// that tightens its answer for the same rule id (for example `Approvers::SelfUser` at
    /// hold time and `Approvers::Group` with two approvers on re-evaluation) is satisfied by
    /// the weaker approval; it must use a new rule id for the stricter requirement instead.
    RestrictHold {
        /// Rule identifier requiring human approval.
        rule_id: RuleId,
        /// Who may approve (`Approvers::SelfUser`, or `Approvers::Group` with its `group` and
        /// `rota`, `POL-036`).
        approvers: Approvers,
        /// Number of distinct approvers required (`1` or `2`).
        approver_count: ApproverCount,
    },
}

/// Approval an external advisor required for one call: the rule and what it asks of
/// the approver, exposed on [`crate::EngineDecision::Hold`] so the approval surface can
/// route a group hold to its rota instead of a self-approval pause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisorHold {
    /// Advisor rule identifier an approval must name.
    pub rule_id: RuleId,
    /// Who may approve.
    pub approvers: Approvers,
    /// Number of distinct approvers required.
    pub approver_count: ApproverCount,
}

/// Timeouts and unavailable advisors cause a `503`. A malformed reply causes
/// a policy error (`403`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvisorFailure {
    /// Advisor did not respond within its deadline.
    Timeout,
    /// Advisor could not be reached.
    Unavailable,
    /// Advisor returned a malformed or non-conformant payload.
    Malformed,
}

/// Port implemented by external policy advisor adapters.
pub trait PolicyAdvisorPort {
    /// Consults the external advisor to narrow a permitted or held call.
    ///
    /// # Errors
    /// Returns [`AdvisorFailure`] on timeout, outage, or malformed response.
    fn consult(&mut self, input: &DecisionInput) -> Result<AdvisorVerdict, AdvisorFailure>;
}

/// Default no-op advisor used when no external policy advisor is configured on a route.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoOpAdvisor;

impl PolicyAdvisorPort for NoOpAdvisor {
    fn consult(&mut self, _input: &DecisionInput) -> Result<AdvisorVerdict, AdvisorFailure> {
        Ok(AdvisorVerdict::NoObjection)
    }
}
