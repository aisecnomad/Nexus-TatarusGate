//! Who must approve a held call, and which approvals count as facts.
//!
//! Architecture specification, "How a rule asks for approval" and "Who may
//! approve".

use std::collections::BTreeSet;

use tatarus_core::{GroupName, RuleId};

/// Who may approve a call that a rule holds.
///
/// The type cannot hold a group without its rota. Architecture specification,
/// "Throughput, fatigue and abuse": "A rule that names a group names its
/// rota."
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Approvers {
    /// The user in `sub`, for an action on their own data.
    SelfUser,
    /// A member of a named group who is on duty in the named rota. The user
    /// in `sub` may not approve.
    Group {
        /// The group whose members may approve.
        group: GroupName,
        /// The rota that covers the route's hours.
        rota: GroupName,
    },
}

/// How many people must approve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ApproverCount {
    /// One approver.
    One,
    /// Two different approvers.
    Two,
}

impl ApproverCount {
    /// The count as a number.
    #[must_use]
    pub const fn get(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 2,
        }
    }
}

/// How the approver uses the code from the independent notice.
///
/// The order is by strength: `Compare < Entry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CodeMode {
    /// The approver checks that the page and the notice show the same code.
    Compare,
    /// The approver types the keyed code from the notice.
    Entry,
}

impl CodeMode {
    /// The name used in annotations and receipts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compare => "compare",
            Self::Entry => "entry",
        }
    }
}

/// What an approval rule asks for, as its annotations state it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HoldSpec {
    pub(crate) approvers: Approvers,
    pub(crate) approver_count: ApproverCount,
    pub(crate) code_mode: CodeMode,
}

/// One rule that holds a call for approval, with what it asks of the approver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hold {
    pub(crate) rule: RuleId,
    pub(crate) approvers: Approvers,
    pub(crate) approver_count: ApproverCount,
    pub(crate) code_mode: CodeMode,
}

impl Hold {
    /// The rule that holds the call. An approval is given for this rule and
    /// lifts no other.
    #[must_use]
    pub fn rule(&self) -> &RuleId {
        &self.rule
    }

    /// Who may approve.
    #[must_use]
    pub fn approvers(&self) -> &Approvers {
        &self.approvers
    }

    /// How many people must approve.
    #[must_use]
    pub fn approver_count(&self) -> ApproverCount {
        self.approver_count
    }

    /// The code mode for this call. It is at least what the rule asks for,
    /// and it is entry mode for every financial transaction, every
    /// destructive call and every call that needs a second approver.
    #[must_use]
    pub fn code_mode(&self) -> CodeMode {
        self.code_mode
    }

    /// The rota that routes the ticket, when the approvers are a group.
    #[must_use]
    pub fn rota(&self) -> Option<&GroupName> {
        match &self.approvers {
            Approvers::SelfUser => None,
            Approvers::Group { rota, .. } => Some(rota),
        }
    }
}

/// The rules for which the Engine holds a verified approval of this exact
/// request.
///
/// Policy treats each entry as a fact: the rule's hold no longer applies. This
/// library cannot verify an approval assertion, so the type carries the
/// obligation instead. The only constructor that adds a rule is
/// [`VerifiedApprovals::from_verified_assertions`], and its contract is that
/// the caller has verified each one.
///
/// Architecture specification, "How a rule asks for approval": "Approval
/// facts enter the context only from an assertion the Engine has verified. A
/// team policy cannot set them."
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VerifiedApprovals(BTreeSet<RuleId>);

impl VerifiedApprovals {
    /// No approvals: the state of every request that carries no ticket.
    #[must_use]
    pub fn none() -> Self {
        Self(BTreeSet::new())
    }

    /// Records the rules whose approvals have been verified.
    ///
    /// **Call only after verifying each approval assertion.** For every rule
    /// passed here the caller must have established all of the following, and
    /// must pass no rule for which any of them failed or could not be checked:
    ///
    /// - the ticket names this rule among the rules that hold the call;
    /// - the digest H recomputed over the final request, as it will be sent,
    ///   equals the digest the approvers signed;
    /// - the required number of assertions verify against the approvers'
    ///   registered keys, and each approver may approve under this rule;
    /// - the ticket has not expired, has not been used, and belongs to this
    ///   `sub`, actor and delegation tree.
    ///
    /// Nothing in a request header, a request body, a tool result or a policy
    /// may ever supply a value for this function.
    #[must_use]
    pub fn from_verified_assertions(rules: impl IntoIterator<Item = RuleId>) -> Self {
        Self(rules.into_iter().collect())
    }

    /// Whether an approval for the rule is recorded.
    #[must_use]
    pub fn contains(&self, rule: &RuleId) -> bool {
        self.0.contains(rule)
    }

    /// The approved rules, in a stable order.
    pub fn iter(&self) -> impl Iterator<Item = &RuleId> {
        self.0.iter()
    }

    pub(crate) fn as_set(&self) -> &BTreeSet<RuleId> {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_mode_is_stronger_than_compare_mode() {
        assert!(CodeMode::Entry > CodeMode::Compare);
        assert_eq!(CodeMode::Compare.max(CodeMode::Entry), CodeMode::Entry);
    }

    #[test]
    fn verified_approvals_start_empty() {
        let rule = RuleId::parse("finance::refunds").unwrap();
        assert!(!VerifiedApprovals::none().contains(&rule));
        assert!(!VerifiedApprovals::default().contains(&rule));
        let approved = VerifiedApprovals::from_verified_assertions([rule.clone()]);
        assert!(approved.contains(&rule));
        assert_eq!(approved.iter().count(), 1);
    }

    #[test]
    fn a_hold_reports_the_rota_of_a_group_only() {
        let rule = RuleId::parse("finance::refunds").unwrap();
        let group = Hold {
            rule: rule.clone(),
            approvers: Approvers::Group {
                group: GroupName::parse("finance-leads").unwrap(),
                rota: GroupName::parse("finance-oncall").unwrap(),
            },
            approver_count: ApproverCount::Two,
            code_mode: CodeMode::Entry,
        };
        assert_eq!(group.rota().unwrap().as_str(), "finance-oncall");
        assert_eq!(group.approver_count().get(), 2);
        let own = Hold {
            rule,
            approvers: Approvers::SelfUser,
            approver_count: ApproverCount::One,
            code_mode: CodeMode::Compare,
        };
        assert!(own.rota().is_none());
    }
}
