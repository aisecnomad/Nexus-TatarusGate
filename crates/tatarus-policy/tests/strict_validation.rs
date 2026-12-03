//! What the loader's check for rules that fail open on a missing value
//! decides, decided through the public interface: which rules load, and what a
//! request that leaves an argument out gets from the rules that do.

// See the note in `permit_binding.rs`.
#![cfg(test)]

mod common;

use common::{
    PERMIT_REFUNDS, decimal, expect_allow, expect_deny, input, namespace, schema, source, store,
};
use serde_json::json;
use tatarus_core::EnforcementMode;
use tatarus_policy::{DecisionInput, DenialDetail, FindingKind, TeamPolicy, evaluate};

/// Whether the team bundle is refused for failing open on a missing value.
fn refused_as_fail_open(policies: &str) -> bool {
    let schema = schema();
    match TeamPolicy::load(namespace("finance"), &source(&schema, policies, 2)) {
        Ok(_) => false,
        Err(error) => error
            .findings()
            .iter()
            .any(|finding| finding.kind == FindingKind::FailsOpenOnMissingValue),
    }
}

/// A refund call with the given arguments, in the given mode.
fn call(arguments: serde_json::Value, mode: EnforcementMode) -> DecisionInput {
    let mut call = input();
    // Every argument that is present is in zone 2.
    call.context.arg_zones = match arguments.as_object() {
        Some(members) => json!(
            members
                .keys()
                .map(|name| (name.clone(), json!(2)))
                .collect::<serde_json::Map<_, _>>()
        ),
        None => json!({}),
    };
    call.context.input = arguments;
    call.context.mode = mode;
    call
}

/// Forbids a refund over 500 and a refund without a note. A request that
/// leaves out the amount and keeps the note is not stopped by it, because the
/// first part is false and the second is false.
const OVER_500_OR_NO_NOTE: &str = r#"
    @id("over-500-or-no-note")
    forbid (principal, action == Tatarus::Action::"tools/call", resource)
    when {
      (context.input has amount_usd &&
       context.input.amount_usd.greaterThan(decimal("500.0000"))) ||
      !(context.input has note)
    };
"#;

#[test]
fn a_forbid_that_a_request_with_one_attribute_missing_slips_past_is_refused_at_load() {
    // Without the check this loads, and the request below is allowed. The
    // check that assumed every tested attribute missing at once saw only a
    // rule that matches then.
    assert!(refused_as_fail_open(OVER_500_OR_NO_NOTE));
}

#[test]
fn the_fail_closed_form_of_the_same_rule_loads_and_stops_each_request() {
    let fail_closed = r#"
        @id("over-500-or-no-note")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when {
          (if context.input has amount_usd
           then context.input.amount_usd.greaterThan(decimal("500.0000"))
           else true) ||
          !(context.input has note)
        };
    "#;
    assert!(!refused_as_fail_open(fail_closed));
    let store = store(
        "",
        &[("finance", &format!("{PERMIT_REFUNDS}{fail_closed}"))],
    );
    let gateway = EnforcementMode::Gateway;
    let amount = |text: &str| decimal(text);
    expect_allow(evaluate(
        &store,
        &call(
            json!({ "amount_usd": amount("100.0000"), "note": "x" }),
            gateway,
        ),
    ));
    for arguments in [
        json!({ "amount_usd": amount("900.0000"), "note": "x" }),
        // The amount left out: stopped, which is what the refused form missed.
        json!({ "note": "x" }),
        json!({ "amount_usd": amount("100.0000") }),
        json!({}),
    ] {
        let denial = expect_deny(evaluate(&store, &call(arguments.clone(), gateway)));
        assert_eq!(denial.detail(), &DenialDetail::Forbidden, "{arguments}");
    }
}

// ---- Limits, pinned -------------------------------------------------------------

#[test]
fn known_limit_a_forbid_with_an_unrelated_alternative_does_not_stop_a_request_without_the_argument()
{
    // `(has a && a > 500) || context.boundary` is true whenever `boundary` is,
    // so it is not guaranteed to be inert and it loads. In a mode that is not
    // a boundary, a request that leaves out the amount is not stopped by it.
    // The analysis cannot know that `boundary` is false for the requests that
    // matter, and it does not prove a rule fails closed. If this rule starts
    // to be refused, this test fails, and the documentation of
    // `FindingKind::FailsOpenOnMissingValue` must change with it.
    let rule = r#"
        @id("over-500-or-boundary")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when {
          (context.input has amount_usd &&
           context.input.amount_usd.greaterThan(decimal("500.0000"))) ||
          context.boundary
        };
    "#;
    assert!(!refused_as_fail_open(rule));
    let store = store("", &[("finance", &format!("{PERMIT_REFUNDS}{rule}"))]);
    let middleware = EnforcementMode::Middleware;
    let over = json!({ "amount_usd": decimal("900.0000") });
    expect_deny(evaluate(&store, &call(over, middleware)));
    expect_allow(evaluate(&store, &call(json!({}), middleware)));
}

#[test]
fn known_limit_a_permit_limited_by_an_unless_clause_grants_a_request_without_the_argument() {
    // A permit is not checked: one that does not match when a value is
    // missing grants nothing. This permit matches then, because its limit is
    // the `unless` clause of a guarded read, so the limit is not applied to a
    // request that leaves the amount out.
    let permit = r#"
        @id("refunds-up-to-100")
        permit (principal, action == Tatarus::Action::"tools/call", resource)
        when { resource.name == "issue_refund" }
        unless {
          context.input has amount_usd &&
          context.input.amount_usd.greaterThan(decimal("100.0000"))
        };
    "#;
    let store = store("", &[("finance", permit)]);
    let gateway = EnforcementMode::Gateway;
    expect_allow(evaluate(
        &store,
        &call(json!({ "amount_usd": decimal("50.0000") }), gateway),
    ));
    expect_deny(evaluate(
        &store,
        &call(json!({ "amount_usd": decimal("900.0000") }), gateway),
    ));
    expect_allow(evaluate(&store, &call(json!({}), gateway)));

    // The form that applies the limit to every request.
    let limited = r#"
        @id("refunds-up-to-100")
        permit (principal, action == Tatarus::Action::"tools/call", resource)
        when {
          resource.name == "issue_refund" &&
          (if context.input has amount_usd
           then context.input.amount_usd.lessThanOrEqual(decimal("100.0000"))
           else false)
        };
    "#;
    let store = common::store("", &[("finance", limited)]);
    expect_allow(evaluate(
        &store,
        &call(json!({ "amount_usd": decimal("50.0000") }), gateway),
    ));
    expect_deny(evaluate(&store, &call(json!({}), gateway)));
}
