//! A restrict-only advisor hold keeps its approver specification, and an advisor
//! hold whose rule already carries a verified approval no longer holds the call
//! (`RMP-048`, `POL-036`, `POL-049`, `NTG-SWARM-012`, `CCA-043`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use support::{build_policy_store, make_request, refund_schema, single_class};
use tatarus_core::{ActionClass, Effect, GroupName, Reason, RuleId, TraceId, Txn, UnixMillis};
use tatarus_engine::{
    AdvisorFailure, AdvisorHold, AdvisorVerdict, BudgetLedger, DecisionEngine, EngineDecision,
    PolicyAdvisorPort, RecordedOutcome,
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

#[test]
fn advisor_outage_records_a_digest_only_if_cedar_issued_a_permit() {
    let schema = refund_schema();
    let mut engine = DecisionEngine::new(build_policy_store(&schema), BudgetLedger::default())
        .with_advisor(true);
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000203").unwrap();
    let mut advisor = ScriptedAdvisor {
        next: Err(AdvisorFailure::Timeout),
    };
    for (amount, permitted) in [("50.00", true), ("2500.00", false)] {
        let args = format!(r#"{{"amount_usd": {amount}}}"#);
        let req = make_request(
            &schema,
            &trace,
            &txn,
            "usr_0000000000000001",
            "tenant-a",
            args.as_bytes(),
            single_class(ActionClass::FinancialTransaction),
            Effect::Additive,
            false,
        );
        let out = engine.evaluate_call(&req, &mut advisor, T0);
        let EngineDecision::Outage { refusal, failure } = out.decision else {
            panic!("expected advisor outage");
        };
        assert_eq!(failure, AdvisorFailure::Timeout);
        assert_eq!(refusal.reason, Reason::DependencyUnavailable);
        assert_eq!(refusal.trace_id.as_ref(), Some(&trace));
        assert_eq!(refusal.retry_after_secs, Some(1));
        assert_eq!(out.record.outcome, RecordedOutcome::Outage);
        assert_eq!(out.record.tenant_id, req.tenant_id);
        assert_eq!(out.record.action_classes, req.tool.classes);
        assert_eq!(out.record.effect, req.tool.effect);
        assert_eq!(out.record.input_digest.is_some(), permitted);
        assert_eq!(
            out.record.task_grant_digest,
            req.task_grant.as_ref().map(|g| g.digest())
        );
        assert_eq!(out.record.anomaly, None);
    }
    assert!(engine.behaviour().counters(&txn).is_none());
    assert_eq!(engine.budgets().txn_call_count("tenant-a", &txn), 0);
}

#[test]
fn advisor_self_user_hold_on_service_subject_denies_even_if_approved() {
    let schema = refund_schema();
    let mut engine = DecisionEngine::new(build_policy_store(&schema), BudgetLedger::default())
        .with_advisor(true);
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000209").unwrap();
    let mut req = make_request(
        &schema,
        &trace,
        &txn,
        "spiffe://corp.example/ns/finance/sa/nightly",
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

    let unapproved = engine.evaluate_call(&req, &mut advisor, T0);
    let EngineDecision::Deny { refusal, .. } = unapproved.decision else {
        panic!("expected PolicyError deny for SelfUser advisor hold on service subject");
    };
    assert_eq!(refusal.reason, Reason::PolicyError);

    req.approved_rules = VerifiedApprovals::from_verified_assertions([advisor_rule()]);
    let with_fact = engine.evaluate_call(&req, &mut advisor, T0);
    let EngineDecision::Deny { refusal, .. } = with_fact.decision else {
        panic!("approved_rules must not clear a SelfUser advisor hold on a service subject");
    };
    assert_eq!(refusal.reason, Reason::PolicyError);
}
