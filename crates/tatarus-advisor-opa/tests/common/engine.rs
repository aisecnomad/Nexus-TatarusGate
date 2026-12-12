//! Exercise the same Engine request with either OPA or its scripted stand-in.

#[path = "../../../tatarus-engine/tests/support/mod.rs"]
mod support;

use support::{build_policy_store, make_request, refund_schema, single_class};
use tatarus_advisor_opa::OpaAdvisor;
use tatarus_core::{ActionClass, Effect, TraceId, Txn, UnixMillis};
use tatarus_engine::{BudgetLedger, DecisionEngine, EvaluationOutput};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);

/// Evaluates a refund of `amount` USD through the Engine with `advisor`.
pub(crate) fn refund(advisor: &mut OpaAdvisor, amount: &str) -> EvaluationOutput {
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
