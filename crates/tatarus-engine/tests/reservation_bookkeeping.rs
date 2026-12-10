//! Reservation bookkeeping: an `OperationId` maps to at most one live reservation, and
//! `close_operation` never drops its mapping for a reservation that is still live
//! (`LIFE-147`, `MED-167`, `AG-AUD-013`, `CCA-044`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use support::{build_policy_store, make_request, refund_schema, single_class};
use tatarus_core::{
    ActionClass, Effect, OperationId, Outcome, Reason, Stage, Subject, TraceId, Txn, UnixMillis,
};
use tatarus_engine::{
    AdvisorFailure, AdvisorVerdict, BudgetKey, BudgetLedger, DecisionEngine, EngineAllowed,
    EngineDecision, NoOpAdvisor, PolicyAdvisorPort,
};
use tatarus_policy::DecisionInput;

const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const UNITS: u64 = 100;

fn key() -> BudgetKey {
    BudgetKey {
        tenant_id: "tenant-a".to_owned(),
        subject: Subject::parse("usr_0000000000000001").unwrap(),
        pod: None,
    }
}

fn engine() -> DecisionEngine {
    let schema = refund_schema();
    DecisionEngine::new(build_policy_store(&schema), BudgetLedger::default())
}

fn call(engine: &mut DecisionEngine, operation: &str) -> EngineDecision {
    let schema = refund_schema();
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000301").unwrap();
    let mut req = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000001",
        "tenant-a",
        br#"{"amount_usd": 50.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    req.estimated_budget_units = UNITS;
    req.operation_id = OperationId::parse(operation).unwrap();
    engine.evaluate_call(&req, &mut NoOpAdvisor, T0).decision
}

fn allowed(decision: EngineDecision) -> Box<EngineAllowed> {
    let EngineDecision::Allow(allowed) = decision else {
        panic!("expected Allow");
    };
    allowed
}

const OP_A: &str = "op-00000000-0000-4000-8000-00000000000a";
const OP_B: &str = "op-00000000-0000-4000-8000-00000000000b";

#[test]
fn reusing_a_live_operation_id_is_refused_and_reserves_nothing_more() {
    let mut engine = engine();
    let first = allowed(call(&mut engine, OP_A));
    assert_eq!(engine.budgets().total_used(&key()), UNITS);

    let EngineDecision::Deny { refusal, .. } = call(&mut engine, OP_A) else {
        panic!("a reused OperationId must be denied");
    };
    assert_eq!(refusal.reason, Reason::PolicyError);
    assert_eq!(refusal.stage, Stage::Validate);
    // Only the first reservation is live, and closing the operation frees all of it.
    assert_eq!(engine.budgets().total_used(&key()), UNITS);
    assert!(engine.close_operation(&key(), &first.operation, Outcome::NotSent, None));
    assert_eq!(engine.budgets().total_used(&key()), 0);

    // Once closed the identifier is free again.
    allowed(call(&mut engine, OP_A));
}

#[test]
fn zero_unit_settle_refusal_keeps_the_operation_mapping_so_it_can_still_be_released() {
    let mut engine = engine();
    let allow = allowed(call(&mut engine, OP_A));

    // The ledger refuses zero units on a non-zero reservation; the reservation is
    // still live, so the operation must still be closable.
    assert!(!engine.close_operation(&key(), &allow.operation, Outcome::Committed, Some(0)));
    assert_eq!(
        engine.budgets().reserved_units(&key(), allow.reservation),
        Some(UNITS)
    );
    assert_eq!(engine.budgets().total_used(&key()), UNITS);

    assert!(engine.close_operation(&key(), &allow.operation, Outcome::NotSent, None));
    assert_eq!(
        engine.budgets().reserved_units(&key(), allow.reservation),
        None
    );
    assert_eq!(engine.budgets().total_used(&key()), 0);
}

#[test]
fn committed_without_usage_settles_the_reserved_amount_instead_of_leaking_it() {
    let mut engine = engine();
    let allow = allowed(call(&mut engine, OP_B));

    assert!(engine.close_operation(&key(), &allow.operation, Outcome::Committed, None));
    // Fail closed: the estimate stays debited as settled spend and no reservation
    // handle stays live.
    assert_eq!(
        engine.budgets().reserved_units(&key(), allow.reservation),
        None
    );
    assert_eq!(engine.budgets().total_used(&key()), UNITS);
    assert!(!engine.release_rejected_call(&key(), allow.reservation));
    assert_eq!(engine.budgets().total_used(&key()), UNITS);
    // The operation is closed.
    assert!(!engine.close_operation(&key(), &allow.operation, Outcome::NotSent, None));
}

/// An advisor that has no objection and counts how often it was asked.
struct CountingAdvisor(u32);

impl PolicyAdvisorPort for CountingAdvisor {
    fn consult(&mut self, _input: &DecisionInput) -> Result<AdvisorVerdict, AdvisorFailure> {
        self.0 = self.0.saturating_add(1);
        Ok(AdvisorVerdict::NoObjection)
    }
}

#[test]
fn a_reused_live_operation_id_is_refused_before_cedar_or_the_advisor_is_asked() {
    let schema = refund_schema();
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000302").unwrap();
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
    req.estimated_budget_units = UNITS;
    req.operation_id = OperationId::parse(OP_A).unwrap();

    let mut engine = engine();
    let mut advisor = CountingAdvisor(0);
    assert!(matches!(
        engine.evaluate_call(&req, &mut advisor, T0).decision,
        EngineDecision::Allow(_)
    ));
    assert_eq!(advisor.0, 1);

    let again = engine.evaluate_call(&req, &mut advisor, T0);
    let EngineDecision::Deny { refusal, .. } = again.decision else {
        panic!("a reused OperationId must be denied");
    };
    assert_eq!(
        (refusal.reason, refusal.stage),
        (Reason::PolicyError, Stage::Validate)
    );
    // Refused as input: the advisor was not asked again, no policy ran, and the record
    // carries no input digest because no permit was formed.
    assert_eq!(advisor.0, 1);
    assert_eq!(again.record.policy_eval_micros, 0);
    assert_eq!(again.record.input_digest, None);
    assert_eq!(engine.budgets().total_used(&key()), UNITS);
}

#[test]
fn an_unknown_outcome_without_usage_holds_the_reservation_until_the_outcome_is_known() {
    let mut engine = engine();
    let allow = allowed(call(&mut engine, OP_A));

    // Sent, and no answer: nothing is settled or released, the units stay held, and the
    // operation stays open.
    assert!(engine.close_operation(&key(), &allow.operation, Outcome::Unknown, None));
    assert_eq!(
        engine.budgets().reserved_units(&key(), allow.reservation),
        Some(UNITS)
    );
    assert_eq!(engine.budgets().total_used(&key()), UNITS);
    assert!(engine.close_operation(&key(), &allow.operation, Outcome::Unknown, None));

    // The adapter learns what happened and closes it with the usage.
    assert!(engine.close_operation(&key(), &allow.operation, Outcome::Committed, Some(40)));
    assert_eq!(
        engine.budgets().reserved_units(&key(), allow.reservation),
        None
    );
    assert_eq!(engine.budgets().total_used(&key()), 40);
    assert!(!engine.close_operation(&key(), &allow.operation, Outcome::Unknown, None));
}

#[test]
fn a_rejected_outcome_releases_the_reservation() {
    let mut engine = engine();
    let allow = allowed(call(&mut engine, OP_A));
    assert_eq!(engine.budgets().total_used(&key()), UNITS);

    // The PEP refused the call after Allow: nothing was sent, so the units come back.
    assert!(engine.close_operation(&key(), &allow.operation, Outcome::Rejected, None));
    assert_eq!(
        engine.budgets().reserved_units(&key(), allow.reservation),
        None
    );
    assert_eq!(engine.budgets().total_used(&key()), 0);
    assert!(!engine.close_operation(&key(), &allow.operation, Outcome::Rejected, None));
}

#[test]
fn an_unknown_outcome_with_usage_settles_at_those_units() {
    let mut engine = engine();
    let allow = allowed(call(&mut engine, OP_A));

    // The call was sent and the adapter knows its usage: settle at that, not the estimate.
    assert!(engine.close_operation(&key(), &allow.operation, Outcome::Unknown, Some(40)));
    assert_eq!(
        engine.budgets().reserved_units(&key(), allow.reservation),
        None
    );
    assert_eq!(engine.budgets().total_used(&key()), 40);
    assert!(!engine.close_operation(&key(), &allow.operation, Outcome::Unknown, None));
}
