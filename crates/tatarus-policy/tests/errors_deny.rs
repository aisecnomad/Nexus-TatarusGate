//! An error is a deny.
//!
//! Architecture specification, "Rules that hold everywhere": an error while
//! evaluating policy is never an allow. Each test says what Cedar's default
//! semantics would have answered for the same policies and request.

// Clippy's allowances for `unwrap`, `expect` and `panic` apply to code under
// `cfg(test)`. An integration test crate is built with that cfg, and this line
// tells clippy so for the helper functions that are not themselves `#[test]`.
#![cfg(test)]

mod common;

use common::{
    HOLD_OVER_500, PERMIT_REFUNDS, decimal, expect_allow, expect_deny, input, refund, rule, store,
};
use serde_json::{Value, json};
use tatarus_core::Reason;
use tatarus_policy::{
    BoundsFault, Decision, DenialDetail, EvaluationErrorKind, RequestFault, evaluate, explain,
};

/// A condition that passes strict validation and raises an integer overflow
/// when it is evaluated, for a request whose `hops_left` is at least 1: the
/// test requests carry 2, and a count of hops is never negative.
const OVERFLOWS: &str = "context.hops_left + 9223372036854775807 > 0";

fn assert_evaluation_error(decision: &Decision, failing_rule: &str) {
    let Decision::Deny(denial) = decision else {
        panic!("expected deny: {decision:?}");
    };
    assert_eq!(denial.reason(), Reason::PolicyError);
    assert_eq!(
        denial.detail(),
        &DenialDetail::EvaluationError(EvaluationErrorKind::IntegerOverflow)
    );
    assert_eq!(denial.deciding_rule(), Some(&rule(failing_rule)));
    let failures: Vec<&str> = explain(decision)
        .passes
        .iter()
        .flat_map(|pass| &pass.stages)
        .flat_map(|stage| &stage.errored)
        .map(|failure| failure.rule.as_str())
        .collect();
    assert_eq!(failures, [failing_rule]);
}

#[test]
fn an_evaluation_error_in_a_floor_forbid_is_a_deny_even_though_a_permit_matches() {
    // Cedar's default: the forbid that raised the error is skipped, the team
    // permit matches, and the answer is allow, with the error only in the
    // diagnostics.
    let floor =
        format!(r#"@id("broken") forbid (principal, action, resource) when {{ {OVERFLOWS} }};"#);
    let store = store(&floor, &[("finance", PERMIT_REFUNDS)]);
    assert_evaluation_error(&evaluate(&store, &input()), "platform::broken");
}

#[test]
fn an_evaluation_error_in_a_team_forbid_is_a_deny_even_though_a_permit_matches() {
    // Cedar's default: the forbid is skipped and the permit allows.
    let team = format!(
        r#"{PERMIT_REFUNDS}
        @id("broken") forbid (principal, action, resource) when {{ {OVERFLOWS} }};"#
    );
    let store = store("", &[("finance", &team)]);
    assert_evaluation_error(&evaluate(&store, &input()), "finance::broken");
}

#[test]
fn an_evaluation_error_in_a_team_permit_is_a_deny_even_though_another_permit_matches() {
    // Cedar's default: the permit that raised the error is skipped, the
    // other permit matches, and the answer is allow.
    let team = format!(
        r#"{PERMIT_REFUNDS}
        @id("broken")
        permit (principal, action == Tatarus::Action::"tools/call", resource)
        when {{ {OVERFLOWS} }};"#
    );
    let store = store("", &[("finance", &team)]);
    assert_evaluation_error(&evaluate(&store, &input()), "finance::broken");
}

#[test]
fn an_evaluation_error_in_an_approval_rule_is_a_deny_and_not_a_hold() {
    // Cedar's default: the rule is skipped, so the hold silently disappears
    // and the call is allowed without anyone being asked.
    let team = format!(
        r#"{PERMIT_REFUNDS}
        @id("broken") @effect("require_approval") @approvers("self")
        forbid (principal, action, resource) when {{ {OVERFLOWS} }}
        unless {{ context.approved_rules.contains("finance::broken") }};"#
    );
    let store = store("", &[("finance", &team)]);
    assert_evaluation_error(&evaluate(&store, &input()), "finance::broken");
}

#[test]
fn an_evaluation_error_outranks_a_forbid_and_a_hold() {
    let team = format!(
        r#"{PERMIT_REFUNDS}{HOLD_OVER_500}
        @id("always") forbid (principal, action, resource) when {{ context.hops_left >= 0 }};
        @id("broken") forbid (principal, action, resource) when {{ {OVERFLOWS} }};"#
    );
    let store = store("", &[("finance", &team)]);
    let decision = evaluate(&store, &refund("900.0000"));
    assert_evaluation_error(&decision, "finance::broken");
    // The trace still shows the rules that were satisfied.
    let satisfied = &explain(&decision).passes[0].stages[1].satisfied;
    assert_eq!(
        satisfied,
        &[rule("finance::always"), rule("finance::refunds-over-500")]
    );
}

#[test]
fn an_evaluation_error_in_the_other_team_of_a_cross_namespace_call_is_a_deny() {
    // Cedar's default over the union of all policies: the broken forbid is
    // skipped and the permits allow.
    let support = r#"
        @id("use-finance-tools")
        permit (principal, action == Tatarus::Action::"tools/call", resource)
        when { resource.namespace == "finance" };
    "#;
    let finance = format!(
        r#"{PERMIT_REFUNDS}
        @id("broken") forbid (principal, action, resource) when {{ {OVERFLOWS} }};"#
    );
    let store = store("", &[("support", support), ("finance", &finance)]);
    let mut call = input();
    call.principal.id =
        tatarus_core::SpiffeId::parse("spiffe://prod.example/ns/support/sa/helpdesk").unwrap();
    assert_evaluation_error(&evaluate(&store, &call), "finance::broken");
}

fn permissive_store() -> tatarus_policy::PolicyStore {
    let team = format!("{PERMIT_REFUNDS}{HOLD_OVER_500}");
    store("", &[("finance", &team)])
}

fn request_fault(input_value: Value) -> DenialDetail {
    let mut call = input();
    call.context.input = input_value;
    let decision = evaluate(&permissive_store(), &call);
    assert!(
        explain(&decision).passes.is_empty(),
        "no policy may run: {decision:?}"
    );
    let denial = expect_deny(decision);
    assert_eq!(denial.reason(), Reason::PolicyError);
    assert_eq!(denial.deciding_rule(), None);
    denial.detail().clone()
}

#[test]
fn an_argument_of_the_wrong_type_is_a_deny() {
    // Cedar's default, without checking the request against the schema: the
    // guarded rule calls greaterThan on a string, which is a type error, the
    // rule is skipped, and the permit allows a refund of any size.
    assert_eq!(
        request_fault(json!({ "amount_usd": "900.00" })),
        DenialDetail::RequestInvalid(RequestFault::Schema)
    );
    // A whole number is not a decimal either.
    assert_eq!(
        request_fault(json!({ "amount_usd": 900 })),
        DenialDetail::RequestInvalid(RequestFault::Schema)
    );
    assert_eq!(
        request_fault(json!({ "amount_usd": true })),
        DenialDetail::RequestInvalid(RequestFault::Schema)
    );
    assert_eq!(
        request_fault(json!({ "note": decimal("1.0000") })),
        DenialDetail::RequestInvalid(RequestFault::Schema)
    );
    assert_eq!(
        request_fault(json!({ "amount_usd": { "nested": decimal("1.0000") } })),
        DenialDetail::RequestInvalid(RequestFault::Schema)
    );
}

#[test]
fn an_argument_the_schema_does_not_declare_is_a_deny() {
    // Cedar's default: the extra attribute is simply there. A rule compiled
    // for `amount_usd` does not see `amount`, the guard's else branch is the
    // only protection, and a permit that reads nothing allows.
    assert_eq!(
        request_fault(json!({ "amount": decimal("900.0000") })),
        DenialDetail::RequestInvalid(RequestFault::Schema)
    );
}

#[test]
fn a_malformed_decimal_is_a_deny() {
    // Cedar's default: building the context fails, and what happens next is
    // up to the caller. A caller that went on with an empty context would
    // evaluate the rules as if no amount had been given.
    for bad in [
        "900.00000",
        "nine hundred",
        "",
        "1e3",
        "900,00",
        "99999999999999999999.0000",
    ] {
        assert_eq!(
            request_fault(json!({ "amount_usd": decimal(bad) })),
            DenialDetail::RequestInvalid(RequestFault::Context),
            "{bad:?}"
        );
    }
}

#[test]
fn values_without_a_cedar_form_are_a_deny() {
    for bad in [json!(900.5), json!(null)] {
        assert_eq!(
            request_fault(json!({ "amount_usd": bad })),
            DenialDetail::RequestInvalid(RequestFault::Context)
        );
    }
}

#[test]
fn escapes_in_arguments_cannot_smuggle_another_type() {
    // The entity escape in a string slot, an unknown extension function, and
    // an extension value of another type than declared.
    let entity =
        json!({ "note": { "__entity": { "type": "Tatarus::Tool", "id": "erp/issue_refund" } } });
    assert_eq!(
        request_fault(entity),
        DenialDetail::RequestInvalid(RequestFault::Schema)
    );
    let unknown = json!({ "amount_usd": { "__extn": { "fn": "money", "arg": "1" } } });
    assert_eq!(
        request_fault(unknown),
        DenialDetail::RequestInvalid(RequestFault::Context)
    );
    let expr = json!({ "note": { "__expr": "context.sub" } });
    assert_eq!(
        request_fault(expr),
        DenialDetail::RequestInvalid(RequestFault::Context)
    );
}

#[test]
fn arguments_that_are_not_an_object_or_exceed_the_limits_are_a_deny() {
    for bad in [json!(null), json!([]), json!("{}")] {
        assert_eq!(
            request_fault(bad),
            DenialDetail::ArgumentsOutOfBounds(BoundsFault::NotAnObject)
        );
    }

    let mut deep = json!("x");
    for _ in 0..200 {
        deep = json!({ "note": deep });
    }
    assert_eq!(
        request_fault(deep),
        DenialDetail::ArgumentsOutOfBounds(BoundsFault::TooDeep)
    );

    let wide = json!({ "note": vec![0; 250_000] });
    assert_eq!(
        request_fault(wide),
        DenialDetail::ArgumentsOutOfBounds(BoundsFault::TooManyValues)
    );

    let mut call = input();
    call.context.arg_zones = json!([1, 2]);
    assert_eq!(
        expect_deny(evaluate(&permissive_store(), &call)).detail(),
        &DenialDetail::ArgumentsOutOfBounds(BoundsFault::NotAnObject)
    );
}

#[test]
fn a_zone_of_the_wrong_type_is_a_deny() {
    let mut call = refund("10.0000");
    call.context.arg_zones = json!({ "amount_usd": "2" });
    let denial = expect_deny(evaluate(&permissive_store(), &call));
    assert_eq!(
        denial.detail(),
        &DenialDetail::RequestInvalid(RequestFault::Schema)
    );
}

#[test]
fn the_same_store_allows_a_well_formed_request() {
    // The control for the tests above: nothing but the malformed argument
    // caused their denials.
    expect_allow(evaluate(&permissive_store(), &refund("10.0000")));
}
