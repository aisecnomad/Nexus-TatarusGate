//! A restrict-only advisor hold keeps its approver specification, and an advisor
//! hold whose rule already carries a verified approval no longer holds the call
//! (`RMP-048`, `POL-036`, `POL-049`, `NTG-SWARM-012`, `CCA-043`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use support::{build_policy_store, make_request, refund_schema, single_class};
use tatarus_core::{ActionClass, Effect, GroupName, Reason, RuleId, TraceId, Txn, UnixMillis};
use tatarus_engine::{
    AdvisorFailure, AdvisorHold, AdvisorVerdict, BudgetLedger, DecisionEngine, EngineDecision,
    PolicyAdvisorPort,
};
use tatarus_policy::{ApproverCount, Approvers, DecisionInput, VerifiedApprovals};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);

struct ScriptedAdvisor {
    next: Result<AdvisorVerdict, AdvisorFailure>,
}

impl PolicyAdvisorPort for ScriptedAdvisor {
    fn consult(&mut self, _input: &DecisionInput) -> Result<AdvisorVerdict, AdvisorFailure> {
        self.next.clone()
    }
}

fn advisor_rule() -> RuleId {
    RuleId::parse("opa::large-recipient").unwrap()
}

#[test]
fn advisor_hold_whose_rule_is_already_approved_allows_the_call() {
    let schema = refund_schema();
    let mut engine = DecisionEngine::new(build_policy_store(&schema), BudgetLedger::default())
        .with_advisor(true);
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000201").unwrap();
    let mut req = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000001",
        "tenant-a",
        br#"{"amount_usd": 50.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        true,
    );
    let mut advisor = ScriptedAdvisor {
        next: Ok(AdvisorVerdict::RestrictHold {
            rule_id: advisor_rule(),
            approvers: Approvers::SelfUser,
            approver_count: ApproverCount::One,
        }),
    };

    let held = engine.evaluate_call(&req, &mut advisor, T0);
    assert!(matches!(held.decision, EngineDecision::Hold { .. }));

    // The advisor repeats the same hold after the approval for that rule was verified.
    req.approved_rules = VerifiedApprovals::from_verified_assertions([advisor_rule()]);
    let approved = engine.evaluate_call(&req, &mut advisor, T0);
    assert!(
        matches!(approved.decision, EngineDecision::Allow(_)),
        "an approved advisor hold must not hold the call again"
    );
}

fn group_approvers() -> Approvers {
    Approvers::Group {
        group: GroupName::parse("finance-leads").unwrap(),
        rota: GroupName::parse("finance-oncall").unwrap(),
    }
}

/// Evaluates a small, Cedar-permitted refund against an advisor that holds it.
fn advisor_held(approvers: Approvers, approver_count: ApproverCount) -> EngineDecision {
    let schema = refund_schema();
    let mut engine = DecisionEngine::new(build_policy_store(&schema), BudgetLedger::default())
        .with_advisor(true);
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000202").unwrap();
    let req = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000001",
        "tenant-a",
        br#"{"amount_usd": 50.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        true,
    );
    let mut advisor = ScriptedAdvisor {
        next: Ok(AdvisorVerdict::RestrictHold {
            rule_id: advisor_rule(),
            approvers,
            approver_count,
        }),
    };
    engine.evaluate_call(&req, &mut advisor, T0).decision
}

#[test]
fn advisor_group_hold_pends_on_the_group_and_exposes_the_approver_spec() {
    let EngineDecision::Hold {
        refusal,
        cedar_holds,
        advisor_hold,
        ..
    } = advisor_held(group_approvers(), ApproverCount::Two)
    else {
        panic!("an advisor hold must hold the call");
    };
    assert_eq!(refusal.reason, Reason::ApprovalPendingGroup);
    assert!(cedar_holds.is_none());
    assert_eq!(
        advisor_hold,
        Some(Box::new(AdvisorHold {
            rule_id: advisor_rule(),
            approvers: group_approvers(),
            approver_count: ApproverCount::Two,
        }))
    );
}

#[test]
fn advisor_self_hold_stays_a_self_approval_pause() {
    let EngineDecision::Hold {
        refusal,
        advisor_hold,
        ..
    } = advisor_held(Approvers::SelfUser, ApproverCount::One)
    else {
        panic!("an advisor hold must hold the call");
    };
    assert_eq!(refusal.reason, Reason::ApprovalRequired);
    assert_eq!(advisor_hold.map(|h| h.approvers), Some(Approvers::SelfUser));
}
