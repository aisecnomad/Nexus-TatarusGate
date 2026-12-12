//! The adapter behind the Engine: what a call ends as when the advisor
//! allows, denies, holds, answers with something else, or does not answer.
//!
//! The Engine, its Cedar policy and the request are the Engine's own test
//! fixture, read from its crate, so that these tests break when the Engine's
//! fixture changes and do not drift from it. The policy permits a refund to
//! an agent with `payments:write`, holds one over 1,000 USD for a group, and
//! forbids one over 10,000 USD in the platform floor.

#![cfg(test)]

mod common;
#[path = "../../tatarus-engine/tests/support/mod.rs"]
mod support;

use std::time::Duration;

use common::{FakeOpa, Script, advisor_at, me};
use support::{build_policy_store, make_request, refund_schema, single_class};
use tatarus_advisor_opa::{MAX_DEADLINE, OpaAdvisor};
use tatarus_core::{ActionClass, Effect, GroupName, Reason, RuleId, TraceId, Txn, UnixMillis};
use tatarus_engine::{
    AdvisorFailure, AdvisorHold, BudgetLedger, DecisionEngine, EngineDecision, EvaluationOutput,
};
use tatarus_policy::{ApproverCount, Approvers};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const ALLOW: &str = r#"{"result":{"decision":"allow"}}"#;

/// Evaluates a refund of `amount` USD through the Engine with `advisor`.
fn refund(advisor: &mut OpaAdvisor, amount: &str) -> EvaluationOutput {
    let schema = refund_schema();
    let mut engine = DecisionEngine::new(build_policy_store(&schema), BudgetLedger::default())
        .with_advisor(true);
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000301").unwrap();
    let arguments = format!(r#"{{"amount_usd": {amount}}}"#);
    let request = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000001",
        "tenant-a",
        arguments.as_bytes(),
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        true,
    );
    engine.evaluate_call(&request, advisor, T0)
}

/// [`refund`] with `body` queued as the advisor's answer, and the request
/// the stand-in read. Asked again when the advisor's answer was only late:
/// see [`FakeOpa::ask`].
fn refund_answered(
    opa: &FakeOpa,
    advisor: &mut OpaAdvisor,
    amount: &str,
    body: &str,
) -> (EvaluationOutput, Option<common::Received>) {
    let mut last = None;
    for _ in 0..8 {
        opa.answer(body);
        let output = refund(advisor, amount);
        let request = opa.received.recv_timeout(common::LONG).ok();
        let late = matches!(
            output.decision,
            EngineDecision::Outage {
                failure: AdvisorFailure::Timeout,
                ..
            }
        );
        last = Some((output, request));
        if !late {
            break;
        }
    }
    last.unwrap()
}

fn refusal_reason(decision: &EngineDecision) -> Reason {
    match decision {
        EngineDecision::Deny { refusal, .. }
        | EngineDecision::Hold { refusal, .. }
        | EngineDecision::BudgetDenied { refusal, .. }
        | EngineDecision::Outage { refusal, .. } => refusal.reason,
        EngineDecision::Allow(_) => panic!("the call was allowed"),
    }
}

#[test]
fn the_advisor_is_asked_about_exactly_what_the_engine_evaluated() {
    let opa = FakeOpa::start();
    let mut advisor = opa.advisor(MAX_DEADLINE);
    let (output, sent) = refund_answered(&opa, &mut advisor, "50.00", ALLOW);
    assert!(matches!(output.decision, EngineDecision::Allow(_)));

    // The decision record carries the digest of the input Cedar evaluated.
    // The document the advisor was sent hashes to it.
    let sent = sent.unwrap();
    let document = &sent.body[b"{\"input\":".len()..sent.body.len().saturating_sub(1)];
    assert_eq!(
        Some(tatarus_crypto::sha256(document)),
        output.record.input_digest
    );

    // A refund's amount is a Cedar decimal under the tool schema's own name
    // for it. The example policy reads exactly this (`rego/advisor.rego`),
    // and `live_opa` runs it on the same document: if the Engine writes the
    // amount another way, this fails before a policy goes on reading a
    // member that is no longer there and allowing what it should hold.
    let read: serde_json::Value = serde_json::from_slice(&sent.body).unwrap();
    assert_eq!(
        read["input"]["context"]["input"],
        serde_json::json!({ "amount_usd": { "__extn": { "arg": "50.0000", "fn": "decimal" } } })
    );
}

#[test]
fn an_advisor_deny_denies_a_call_cedar_permits() {
    let opa = FakeOpa::start();
    let mut advisor = opa.advisor(MAX_DEADLINE);
    let (output, _) = refund_answered(
        &opa,
        &mut advisor,
        "50.00",
        r#"{"result":{"decision":"deny","rule":"opa::no-refunds-at-night"}}"#,
    );
    assert!(matches!(output.decision, EngineDecision::Deny { .. }));
    assert_eq!(refusal_reason(&output.decision), Reason::PolicyDenied);
}

#[test]
fn an_advisor_hold_holds_the_call_for_the_approvers_it_named() {
    let opa = FakeOpa::start();
    let mut advisor = opa.advisor(MAX_DEADLINE);
    let (output, _) = refund_answered(
        &opa,
        &mut advisor,
        "50.00",
        r#"{"result":{"decision":"require_approval","rule":"opa::large-recipient","approvers":"group","group":"finance-leads","rota":"finance-oncall","approver_count":2}}"#,
    );
    let EngineDecision::Hold {
        refusal,
        cedar_holds,
        advisor_hold,
        ..
    } = output.decision
    else {
        panic!("an advisor hold must hold the call");
    };
    assert_eq!(refusal.reason, Reason::ApprovalPendingGroup);
    assert!(cedar_holds.is_none());
    assert_eq!(
        advisor_hold.as_deref(),
        Some(&AdvisorHold {
            rule_id: RuleId::parse("opa::large-recipient").unwrap(),
            approvers: Approvers::Group {
                group: GroupName::parse("finance-leads").unwrap(),
                rota: GroupName::parse("finance-oncall").unwrap(),
            },
            approver_count: ApproverCount::Two,
        })
    );
}

#[test]
fn an_advisor_allow_does_not_permit_what_cedar_forbids_or_lift_what_cedar_holds() {
    let opa = FakeOpa::start();
    let mut advisor = opa.advisor(MAX_DEADLINE);

    // The platform floor forbids a refund over 10,000 USD. The advisor is
    // there and would say allow. It is not asked: no connection is made to
    // it. The call is denied.
    let output = refund(&mut advisor, "20000.00");
    assert!(matches!(output.decision, EngineDecision::Deny { .. }));
    assert_eq!(refusal_reason(&output.decision), Reason::PolicyDenied);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        opa.connections(),
        0,
        "the advisor was asked about a call Cedar denied"
    );

    // The team's rule holds a refund over 1,000 USD. The advisor is asked,
    // says allow, and the hold stands.
    let (output, sent) = refund_answered(&opa, &mut advisor, "5000.00", ALLOW);
    let EngineDecision::Hold {
        cedar_holds,
        advisor_hold,
        ..
    } = output.decision
    else {
        panic!("the team's hold must stand");
    };
    assert!(cedar_holds.is_some());
    assert!(advisor_hold.is_none());
    assert!(sent.is_some());
}

#[test]
fn an_answer_that_cannot_be_used_denies_with_policy_error() {
    let opa = FakeOpa::start();
    let mut advisor = opa.advisor(MAX_DEADLINE);
    for body in [
        // The decision path names a rule the policy does not define.
        "{}",
        r#"{"result":{"decision":"permit"}}"#,
        r#"{"result":{"decision":"require_approval","approvers":"self","approver_count":1}}"#,
        r#"{"result":["allow"]}"#,
        r#"["id",{"decision":"allow"}]"#,
        // A hold that names a rule of the platform floor.
        r#"{"result":{"decision":"require_approval","rule":"platform::two-person","approvers":"self","approver_count":1}}"#,
    ] {
        let (output, _) = refund_answered(&opa, &mut advisor, "50.00", body);
        assert!(
            matches!(output.decision, EngineDecision::Deny { .. }),
            "{body}"
        );
        assert_eq!(
            refusal_reason(&output.decision),
            Reason::PolicyError,
            "{body}"
        );
    }
}

#[test]
fn an_advisor_that_does_not_answer_is_an_outage_and_the_call_does_not_run() {
    let opa = FakeOpa::start();
    let mut advisor = opa.advisor(Duration::from_millis(10));
    opa.next(Script::Silence);
    let EngineDecision::Outage { refusal, failure } = refund(&mut advisor, "50.00").decision else {
        panic!("a silent advisor must be an outage");
    };
    assert_eq!(refusal.reason, Reason::DependencyUnavailable);
    assert_eq!(failure, AdvisorFailure::Timeout);

    // No advisor at all.
    let dir = tempfile::TempDir::new().unwrap();
    let mut absent = advisor_at(&dir.path().join("opa.sock"), me(), MAX_DEADLINE);
    let EngineDecision::Outage { refusal, failure } = refund(&mut absent, "50.00").decision else {
        panic!("an absent advisor must be an outage");
    };
    assert_eq!(refusal.reason, Reason::DependencyUnavailable);
    assert_eq!(failure, AdvisorFailure::Unavailable);
}
