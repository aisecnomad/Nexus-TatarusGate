//! Gate 5: the policy decision (spec: *Authorization and policy*, principles
//! 2, 9 and 10).
//!
//! *Rules decide, models advise.* Only a Cedar `permit` can allow. The
//! platform floor is Cedar `forbid` rules that teams cannot weaken; team
//! policy is Cedar (hand-written or compiled from JSON rules); an external
//! OPA advisor can only restrict. Every evaluator must allow; deny wins; any
//! evaluation error is a denial with reason `policy_error`; an unavailable
//! dependency is an outage (503), never an allow and never a refusal.
//!
//! Entry points for the Engine:
//!
//! * [`PolicyBundle::load`] / [`BundleStore::install`] — load a verified
//!   bundle, refusing unknown annotation semantics, floor permits, lint
//!   failures and rollback.
//! * [`evaluate`] — decide one request: [`Decision::Allow`],
//!   [`Decision::Deny`], [`Decision::RequireApproval`] (already re-checked so
//!   nobody is asked in vain) or [`Decision::Unavailable`].
//! * [`parse_advisor_answer`] and the [`Advisor`] trait — the OPA advisor
//!   contract.
//! * [`compile_rules`] — JSON rules to guarded Cedar.
//!
//! Approval rules are `forbid` policies annotated
//! `@effect("require_approval")` and `@approvers("group:<name>" | "subject")`
//! (optionally `@min_approvers("2")`), whose `unless` clause tests
//! `context.approved_rules.contains("<own id>")`. The Engine fills
//! `context.approved_rules` only from verified approvals
//! ([`VerifiedApprovals`]); a request context that already carries it is
//! refused.

mod advisor;
mod bundle;
mod compose;
mod convert;
mod decision;
mod lint;
mod rules;

pub use advisor::{ADVISOR_NAMESPACE, Advisor, AdvisorOutcome, NoAdvisor, parse_advisor_answer};
pub use bundle::{
    ANNOTATION_SEMANTICS_V1, BundleError, BundleSource, BundleStore, FLOOR_NAMESPACE, PolicyBundle,
};
pub use compose::{EntityRecord, EntityRef, PolicyInput, VerifiedApprovals, evaluate};
pub use decision::{
    ApproverSpec, Decision, DenyReason, Dependency, Hold, HoldSource, InvalidRuleId,
    PolicyErrorKind, RuleId,
};
pub use lint::{APPROVED_RULES_ATTR, INPUT_ATTR, LintError, LintWarning, ZONE_ATTRS};
pub use rules::{
    ACTION_CLASSES, CompileError, CompiledRule, CompiledRules, ISO_4217_CODES, compile_rules,
    is_identifier,
};
