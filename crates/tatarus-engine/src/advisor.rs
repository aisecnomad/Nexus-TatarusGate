//! Restrict-only external policy advisor port for the Local Decision Engine
//! (`RMP-048`, `POL-020`, `POL-028`, `POL-031`).
//!
//! By construction, [`AdvisorVerdict`] has NO `Permit` variant: the advisor can
//! only express [`AdvisorVerdict::NoObjection`] (preserving Cedar's existing
//! `Permit`), [`AdvisorVerdict::RestrictDeny`], or
//! [`AdvisorVerdict::RestrictHold`].

use tatarus_core::{GroupName, RuleId};
use tatarus_policy::{ApproverCount, Approvers, DecisionInput};

/// Restrict-only verdict from an external OPA / Rego advisor (`RMP-048`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvisorVerdict {
    /// Advisor does not add a restriction; Cedar's existing `Permit` stands.
    NoObjection,
    /// Advisor restricts an otherwise-permitted call to `Deny`.
    RestrictDeny {
        /// Rule identifier explaining the restriction.
        rule_id: RuleId,
    },
    /// Advisor restricts an otherwise-permitted call to `RequireApproval` (`CCA-043`).
    RestrictHold {
        /// Rule identifier requiring human approval.
        rule_id: RuleId,
        /// Who must approve the held call (`SelfUser` or `Group { group, rota }`).
        approvers: Approvers,
        /// Number of distinct human approvers required (`One` or `Two`).
        approver_count: ApproverCount,
    },
}

impl AdvisorVerdict {
    /// Convenience constructor for a self-approval advisor hold.
    #[must_use]
    pub const fn restrict_hold_self(rule_id: RuleId) -> Self {
        Self::RestrictHold {
            rule_id,
            approvers: Approvers::SelfUser,
            approver_count: ApproverCount::One,
        }
    }

    /// Convenience constructor for a group-approval advisor hold (`CCA-043`).
    #[must_use]
    pub const fn restrict_hold_group(
        rule_id: RuleId,
        group: GroupName,
        rota: GroupName,
        approver_count: ApproverCount,
    ) -> Self {
        Self::RestrictHold {
            rule_id,
            approvers: Approvers::Group { group, rota },
            approver_count,
        }
    }
}

/// Failure modes of an external policy advisor call (fail closed to `503`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvisorFailure {
    /// Advisor did not respond within its deadline.
    Timeout,
    /// Advisor could not be reached.
    Unavailable,
    /// Advisor returned a malformed or non-conformant payload.
    Malformed,
}

/// Port implemented by external policy advisor adapters (e.g. OPA sidecar).
pub trait PolicyAdvisorPort {
    /// Consults the external advisor strictly to narrow an allowed call.
    ///
    /// # Errors
    /// Returns [`AdvisorFailure`] on timeout, outage, or malformed response.
    fn consult(&mut self, input: &DecisionInput) -> Result<AdvisorVerdict, AdvisorFailure>;
}

/// Default no-op advisor used when no external OPA advisor is configured on a route.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoOpAdvisor;

impl PolicyAdvisorPort for NoOpAdvisor {
    fn consult(&mut self, _input: &DecisionInput) -> Result<AdvisorVerdict, AdvisorFailure> {
        Ok(AdvisorVerdict::NoObjection)
    }
}
