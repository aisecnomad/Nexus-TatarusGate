//! A restrict-only advisor hold keeps its approver specification, and an advisor
//! hold whose rule already carries a verified approval no longer holds the call
//! (`RMP-048`, `POL-036`, `POL-049`, `NTG-SWARM-012`, `CCA-043`).
//!
//! On a tree whose taint has `untrusted_content`, or cannot be read, and for a
//! subject that is not a user, an advisor hold only the user may approve is a policy
//! error, and only an approval a group gave releases a label from a sink (C-5,
//! `INV-11`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use serde_json::json;
use support::{build_policy_store, make_request, refund_schema, single_class};
use tatarus_core::provenance::SinkClass;
use tatarus_core::{
    ActionClass, Effect, GroupName, Reason, RuleId, Stage, TaintFlags, TaintView, TraceId, Txn,
    UnixMillis,
};
use tatarus_engine::{
    AdvisorFailure, AdvisorHold, AdvisorVerdict, BudgetLedger, DecisionEngine, EngineDecision,
    EvaluationOutput, NoOpAdvisor, PolicyAdvisorPort, ProvenanceRules, RecordedOutcome,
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
    let mut engine = DecisionEngine::new(build_policy_store(&schema), BudgetLedger::default());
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
    let mut engine = DecisionEngine::new(build_policy_store(&schema), BudgetLedger::default());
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

fn tainted() -> TaintView {
    TaintView::Known(TaintFlags {
        untrusted_content: true,
        sensitive_data: false,
    })
}

/// One small, Cedar-permitted refund for `sub` on a tree with `tree` taint, with the
/// given verified approvals and provenance rules, against `advisor`.
struct Case<'a> {
    sub: &'a str,
    tree: TaintView,
    approvals: VerifiedApprovals,
    rules: ProvenanceRules,
    classes: ActionClass,
    narrowing: Option<serde_json::Value>,
}

impl Case<'_> {
    fn new(tree: TaintView) -> Self {
        Self {
            sub: "usr_0000000000000001",
            tree,
            approvals: VerifiedApprovals::none(),
            rules: ProvenanceRules::default(),
            classes: ActionClass::FinancialTransaction,
            narrowing: None,
        }
    }

    fn run(self, advisor: &mut dyn PolicyAdvisorPort) -> EvaluationOutput {
        let schema = refund_schema();
        let mut engine = DecisionEngine::new(build_policy_store(&schema), BudgetLedger::default());
        let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
        let txn = Txn::parse("del-00000000-0000-4000-8000-000000000203").unwrap();
        let mut req = make_request(
            &schema,
            &trace,
            &txn,
            self.sub,
            "tenant-a",
            br#"{"amount_usd": 50.00}"#,
            single_class(self.classes),
            Effect::Additive,
            true,
        );
        req.tree_taint = self.tree;
        req.approved_rules = self.approvals;
        req.provenance = self.rules;
        req.narrowed_arg_zones = self.narrowing;
        engine.evaluate_call(&req, advisor, T0)
    }
}

fn self_hold() -> ScriptedAdvisor {
    ScriptedAdvisor {
        next: Ok(AdvisorVerdict::RestrictHold {
            rule_id: advisor_rule(),
            approvers: Approvers::SelfUser,
            approver_count: ApproverCount::One,
        }),
    }
}

fn expect_policy_error(out: &EvaluationOutput, what: &str) {
    assert_eq!(out.record.outcome, RecordedOutcome::Deny, "{what}");
    let EngineDecision::Deny {
        refusal,
        policy_denial,
        sink_denial,
    } = &out.decision
    else {
        panic!("expected a deny: {what}");
    };
    assert_eq!(refusal.reason, Reason::PolicyError, "{what}");
    assert_eq!(refusal.stage, Stage::Authorize, "{what}");
    assert!(policy_denial.is_none() && sink_denial.is_none(), "{what}");
    assert!(out.record.input_digest.is_some(), "Cedar ran first: {what}");
}

#[test]
fn advisor_self_hold_on_a_tree_with_untrusted_content_is_a_policy_error() {
    // The user the content would deceive is not asked, and the user's approval for
    // the advisor's rule does not lift the hold (C-5).
    for tree in [
        tainted(),
        TaintView::Known(TaintFlags::ALL),
        TaintView::Unknown,
    ] {
        let out = Case::new(tree).run(&mut self_hold());
        expect_policy_error(&out, &format!("{tree:?}"));

        let approved = Case {
            approvals: VerifiedApprovals::from_verified_assertions([advisor_rule()]),
            ..Case::new(tree)
        }
        .run(&mut self_hold());
        expect_policy_error(&approved, &format!("{tree:?}, approved"));
    }

    // The control: sensitive data alone leaves the hold a self-approval pause.
    let sensitive_only = TaintView::Known(TaintFlags {
        untrusted_content: false,
        sensitive_data: true,
    });
    let out = Case::new(sensitive_only).run(&mut self_hold());
    let EngineDecision::Hold { refusal, .. } = out.decision else {
        panic!("expected a hold");
    };
    assert_eq!(refusal.reason, Reason::ApprovalRequired);
}

#[test]
fn advisor_self_hold_for_a_subject_that_is_not_a_user_is_a_policy_error() {
    // Nobody could resolve such a ticket, so nobody is asked.
    let out = Case {
        sub: "spiffe://corp.example/ns/payments/sa/nightly",
        ..Case::new(TaintView::Known(TaintFlags::CLEAN))
    }
    .run(&mut self_hold());
    expect_policy_error(&out, "service subject");
}

#[test]
fn advisor_group_hold_on_a_tree_with_untrusted_content_still_pends_on_the_group() {
    let mut advisor = ScriptedAdvisor {
        next: Ok(AdvisorVerdict::RestrictHold {
            rule_id: advisor_rule(),
            approvers: group_approvers(),
            approver_count: ApproverCount::Two,
        }),
    };
    let out = Case::new(tainted()).run(&mut advisor);
    let EngineDecision::Hold {
        refusal,
        advisor_hold,
        ..
    } = out.decision
    else {
        panic!("expected a hold");
    };
    assert_eq!(refusal.reason, Reason::ApprovalPendingGroup);
    assert_eq!(advisor_hold.map(|h| h.approvers), Some(group_approvers()));
}

#[test]
fn on_a_tainted_tree_only_a_group_approval_releases_an_untrusted_argument_to_a_sink() {
    // A refund to an external sink under the strict opt-in. On a tainted tree the
    // amount is a value the index has not seen, so untrusted content, and the label
    // refuses the sink unless a verified approval releases it.
    let external = |tree, approvals| Case {
        approvals,
        rules: ProvenanceRules::strict_per_value(),
        classes: ActionClass::ExternalSink,
        ..Case::new(tree)
    };
    let sink_denied = |out: &EvaluationOutput, what: &str| {
        let EngineDecision::Deny { sink_denial, .. } = &out.decision else {
            panic!("expected a sink denial: {what}");
        };
        let denial = sink_denial.as_ref().expect(what);
        assert_eq!(denial.argument, "amount_usd", "{what}");
        assert_eq!(denial.sink, SinkClass::ExternalSink, "{what}");
    };
    let released = |out: EvaluationOutput, rule: &RuleId, what: &str| {
        assert!(
            matches!(out.decision, EngineDecision::Allow(_)),
            "expected an allow: {what}"
        );
        let record = out.record.provenance.sink_declassification.expect(what);
        assert_eq!(
            record.approver,
            tatarus_core::provenance::Approver::VerifiedApproval {
                rules: [rule.clone()].into_iter().collect()
            },
            "{what}"
        );
    };

    // No approval: denied.
    let out = external(tainted(), VerifiedApprovals::none()).run(&mut NoOpAdvisor);
    sink_denied(&out, "no approval");

    // An approval for the advisor's rule, which asked the user, or for any rule whose
    // approver the Engine cannot place: on this tree it is not one the user may give,
    // and releases nothing.
    let user_rule = VerifiedApprovals::from_verified_assertions([advisor_rule()]);
    let out = external(tainted(), user_rule.clone()).run(&mut NoOpAdvisor);
    sink_denied(&out, "self or unknown approval, no advisor hold");
    let out = external(TaintView::Unknown, user_rule.clone()).run(&mut NoOpAdvisor);
    sink_denied(&out, "self or unknown approval, unknown taint");

    // An approval for the store's group rule releases it.
    let store = build_policy_store(&refund_schema());
    let group_rule = RuleId::parse("payments::team-json-hold-large").unwrap();
    assert!(matches!(
        store.hold_approvers(&group_rule),
        Some(Approvers::Group { .. })
    ));
    let out = external(
        tainted(),
        VerifiedApprovals::from_verified_assertions([group_rule.clone()]),
    )
    .run(&mut NoOpAdvisor);
    released(out, &group_rule, "store group approval");

    // So does the approval of the advisor's group hold that this evaluation raised.
    let mut group_advisor = ScriptedAdvisor {
        next: Ok(AdvisorVerdict::RestrictHold {
            rule_id: advisor_rule(),
            approvers: group_approvers(),
            approver_count: ApproverCount::One,
        }),
    };
    let out = external(tainted(), user_rule.clone()).run(&mut group_advisor);
    released(out, &advisor_rule(), "advisor group approval");

    // The control: on a clean tree, for the user, any verified approval for this exact
    // request still releases (known limit ENG-3).
    let out = Case {
        narrowing: Some(json!({"amount_usd": 3})),
        ..external(
            TaintView::Known(TaintFlags::CLEAN),
            VerifiedApprovals::none(),
        )
    }
    .run(&mut NoOpAdvisor);
    sink_denied(&out, "clean tree, no approval");
    let out = Case {
        narrowing: Some(json!({"amount_usd": 3})),
        ..external(TaintView::Known(TaintFlags::CLEAN), user_rule)
    }
    .run(&mut NoOpAdvisor);
    released(out, &advisor_rule(), "clean tree, user approval");
}
