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
    BudgetKey, BudgetLedger, DecisionEngine, EngineAllowed, EngineDecision, NoOpAdvisor,
};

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
    assert!(engine.close_operation(&first.operation, Outcome::NotSent, None));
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
    assert!(!engine.close_operation(&allow.operation, Outcome::Committed, Some(0)));
    assert_eq!(
        engine.budgets().reserved_units(allow.reservation),
        Some(UNITS)
    );
    assert_eq!(engine.budgets().total_used(&key()), UNITS);

    assert!(engine.close_operation(&allow.operation, Outcome::NotSent, None));
    assert_eq!(engine.budgets().reserved_units(allow.reservation), None);
    assert_eq!(engine.budgets().total_used(&key()), 0);
}

#[test]
fn committed_without_usage_settles_the_reserved_amount_instead_of_leaking_it() {
    let mut engine = engine();
    let allow = allowed(call(&mut engine, OP_B));

    assert!(engine.close_operation(&allow.operation, Outcome::Committed, None));
    // Fail closed: the estimate stays debited as settled spend and no reservation
    // handle stays live.
    assert_eq!(engine.budgets().reserved_units(allow.reservation), None);
    assert_eq!(engine.budgets().total_used(&key()), UNITS);
    assert!(!engine.release_rejected_call(allow.reservation));
    assert_eq!(engine.budgets().total_used(&key()), UNITS);
    // The operation is closed.
    assert!(!engine.close_operation(&allow.operation, Outcome::NotSent, None));
}
