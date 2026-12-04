//! What the loader's checks for rules that fail open on a missing value
//! decide, decided through the public interface: which rules load, and what a
//! request that leaves an argument out gets from the rules that do. A
//! restricting rule must not stop matching when an argument is left out, and a
//! permit must not start to.

// See the note in `permit_binding.rs`.
#![cfg(test)]

mod common;

use common::{
    PERMIT_REFUNDS, decimal, expect_allow, expect_deny, input, namespace, schema, source, store,
};
use serde_json::json;
use tatarus_core::EnforcementMode;
use tatarus_policy::{
    BundleOwner, Decision, DecisionInput, DenialDetail, FindingKind, TeamPolicy, evaluate, lint,
};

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

/// Whether the team bundle is refused because a permit can match a request
/// that leaves an argument out and not the same request with it.
fn refused_as_grant_on_missing(policies: &str) -> bool {
    let schema = schema();
    match TeamPolicy::load(namespace("finance"), &source(&schema, policies, 2)) {
        Ok(_) => false,
        Err(error) => error
            .findings()
            .iter()
            .any(|finding| finding.kind == FindingKind::GrantsOnMissingValue),
    }
}

/// Whether the team bundle loads.
fn loads(policies: &str) -> bool {
    let schema = schema();
    TeamPolicy::load(namespace("finance"), &source(&schema, policies, 2)).is_ok()
}

/// A forbid with this `when` condition.
fn forbid_when(condition: &str) -> String {
    format!(
        r#"@id("x")
           forbid (principal, action == Tatarus::Action::"tools/call", resource)
           when {{ {condition} }};"#
    )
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
fn a_forbid_with_an_unrelated_alternative_is_refused_so_the_argument_cannot_be_left_out() {
    // `(has a && a > 500) || context.boundary` is true whenever `boundary` is,
    // so it is not certainly inert. Until the loader also checked the shape of
    // a rule, it loaded, and in a mode that is not a boundary a request that
    // left out the amount was not stopped by it: this test recorded that as a
    // limit. The shape check refuses it, and so it refuses the
    // `if ... then ... else context.boundary` spelling of the same rule.
    for when in [
        r#"(context.input has amount_usd &&
            context.input.amount_usd.greaterThan(decimal("500.0000"))) ||
           context.boundary"#,
        r#"if context.input has amount_usd
           then context.input.amount_usd.greaterThan(decimal("500.0000"))
           else context.boundary"#,
    ] {
        let rule = format!(
            r#"@id("over-500-or-boundary")
               forbid (principal, action == Tatarus::Action::"tools/call", resource)
               when {{ {when} }};"#
        );
        assert!(refused_as_fail_open(&rule), "{when}");
    }
}

/// A permit that grants a refund call, with the given conditions.
fn refund_permit(conditions: &str) -> String {
    format!(
        r#"
        @id("refunds-up-to-100")
        permit (principal, action == Tatarus::Action::"tools/call", resource)
        {conditions};
    "#
    )
}

/// What a refund permit grants: an amount of 50, an amount of 900, and a call
/// with no amount at all, in the gateway mode.
fn grants(permit: &str) -> [bool; 3] {
    let store = store("", &[("finance", permit)]);
    let gateway = EnforcementMode::Gateway;
    [
        json!({ "amount_usd": decimal("50.0000") }),
        json!({ "amount_usd": decimal("900.0000") }),
        json!({}),
    ]
    .map(|arguments| {
        matches!(
            evaluate(&store, &call(arguments, gateway)),
            Decision::Allow(_)
        )
    })
}

#[test]
fn a_permit_limited_by_an_unless_clause_is_refused_so_the_argument_cannot_be_left_out() {
    // The limit is the `unless` clause of a guarded read, and the clause is
    // false for a request that leaves the amount out, so the permit matches
    // it. Whoever composes a call chooses which arguments it carries, so the
    // limit applied to nobody who left the amount out: this loaded, and
    // allowed a refund with no amount while it denied one of 900.
    let permit = refund_permit(
        r#"when { resource.name == "issue_refund" }
           unless {
             context.input has amount_usd &&
             context.input.amount_usd.greaterThan(decimal("100.0000"))
           }"#,
    );
    assert!(refused_as_grant_on_missing(&permit));
}

#[test]
fn the_fail_closed_forms_of_a_permit_limit_load_and_grant_only_a_call_that_carries_the_amount() {
    // The form the guide prescribes, the same limit written with `&&`, and the
    // `unless` clause whose `else` is `true`. Each grants 50 and not 900, and
    // each denies the call that leaves the amount out.
    for conditions in [
        r#"when {
             resource.name == "issue_refund" &&
             (if context.input has amount_usd
              then context.input.amount_usd.lessThanOrEqual(decimal("100.0000"))
              else false)
           }"#,
        r#"when {
             resource.name == "issue_refund" &&
             context.input has amount_usd &&
             context.input.amount_usd.lessThanOrEqual(decimal("100.0000"))
           }"#,
        r#"when { resource.name == "issue_refund" }
           unless {
             if context.input has amount_usd
             then context.input.amount_usd.greaterThan(decimal("100.0000"))
             else true
           }"#,
    ] {
        let permit = refund_permit(conditions);
        assert!(!refused_as_grant_on_missing(&permit), "{conditions}");
        assert_eq!(grants(&permit), [true, false, false], "{conditions}");
    }
}

#[test]
fn a_permit_that_a_missing_argument_can_widen_is_refused_in_every_spelling() {
    // Each of these matches a call that leaves out the amount or the note and
    // does not match the same call with it, for some other values of the
    // request. The first four match only because of what is missing.
    for conditions in [
        // The permit is granted by the note's absence.
        r#"when { !(context.input has note) }"#,
        r#"unless { context.input has note }"#,
        // The forbid form: a missing amount matches.
        r#"when {
             if context.input has amount_usd
             then context.input.amount_usd.lessThanOrEqual(decimal("100.0000"))
             else true
           }"#,
        r#"when {
             (context.input has amount_usd &&
              context.input.amount_usd.lessThanOrEqual(decimal("100.0000"))) ||
             !(context.input has note)
           }"#,
        // A missing amount is decided by some other fact of the request.
        r#"when {
             if context.input has amount_usd
             then context.input.amount_usd.lessThanOrEqual(decimal("100.0000"))
             else context.boundary
           }"#,
        r#"unless {
             (context.input has amount_usd &&
              context.input.amount_usd.greaterThan(decimal("100.0000"))) ||
             context.boundary
           }"#,
        // One clause in the wrong form is enough.
        r#"when { context.input has amount_usd } unless { context.input has note }"#,
    ] {
        let permit = refund_permit(conditions);
        assert!(refused_as_grant_on_missing(&permit), "{conditions}");
    }
}

#[test]
fn a_negation_loads_over_the_guard_that_stops_a_missing_argument_and_not_over_the_one_that_lets_it_pass()
 {
    // The guide says which uses of `!` the loader accepts. `!` over a guard
    // whose `else` is `true` is false for a call that leaves the argument out,
    // so the rule does not stop it. `!` over a guard whose `else` is `false`
    // is true for that call. A `!` in a condition that is joined to the guard
    // does not change what the guard does.
    let over = r#"context.input.amount_usd.greaterThan(decimal("500.0000"))"#;
    let guard =
        |otherwise: &str| format!("if context.input has amount_usd then {over} else {otherwise}");
    let negated_open = forbid_when(&format!("!({})", guard("true")));
    assert!(refused_as_fail_open(&negated_open));
    let negated_closed = forbid_when(&format!("!({})", guard("false")));
    assert!(loads(&negated_closed));
    let joined = forbid_when(&format!("({}) && !context.boundary", guard("true")));
    assert!(loads(&joined));
}

#[test]
fn a_correct_permit_with_the_has_test_inside_an_extension_call_is_refused() {
    // A cost of the check, pinned (P3). With no amount the receiver is
    // 999999.0000, which is not within 100.0000, so this permit never grants a
    // call that leaves the amount out. The check does not follow a `has` test
    // that is the receiver of an extension call, so it refuses the permit.
    let permit = refund_permit(
        r#"when {
             (if context.input has amount_usd
              then context.input.amount_usd
              else decimal("999999.0000")).lessThanOrEqual(decimal("100.0000"))
           }"#,
    );
    assert!(refused_as_grant_on_missing(&permit));
}

// ---- Names the schema does not declare ----------------------------------------

/// The paths that the loader reports as not declared, for a team bundle of one
/// forbid with this condition.
fn undeclared(condition: &str) -> Vec<String> {
    let schema = schema();
    let text = format!(
        r#"@id("x") forbid (principal, action == Tatarus::Action::"tools/call", resource)
           when {{ {condition} }};"#
    );
    lint(
        &BundleOwner::Team(namespace("finance")),
        &source(&schema, &text, 2),
    )
    .into_iter()
    .filter_map(|finding| {
        if let FindingKind::UndeclaredAttribute(path) = finding.kind {
            Some(path)
        } else {
            None
        }
    })
    .collect()
}

#[test]
fn a_has_test_of_a_name_the_schema_does_not_declare_is_reported_with_its_path() {
    // Each is the fail-closed form with one name misspelt. The validator accepts
    // every one, and each would match every call.
    for (condition, path) in [
        (
            r#"if context.input has amout_usd
               then context.input.amout_usd.greaterThan(decimal("500.0000")) else true"#,
            "context.input.amout_usd",
        ),
        (
            "if context.arg_zones has amout_usd then context.arg_zones.amout_usd >= 3 else true",
            "context.arg_zones.amout_usd",
        ),
        (
            "if context has hops_lft then context.hops_lft < 1 else true",
            "context.hops_lft",
        ),
        (
            "if context.tree has sensitive_dat then context.tree.sensitive_dat else true",
            "context.tree.sensitive_dat",
        ),
        (
            "if principal has trust_tir then principal.trust_tir > 1 else true",
            "principal.trust_tir",
        ),
        (
            "if resource has high_impct then resource.high_impct else true",
            "resource.high_impct",
        ),
        // The extended form `x has a.b` tests `x.a` and `x.a.b`. Only the first
        // name that is not declared is reported, not every step after it.
        (
            "context has tree.sensitive_dat",
            "context.tree.sensitive_dat",
        ),
        ("context has tre.sensitive_data", "context.tre"),
    ] {
        assert_eq!(undeclared(condition), [path], "{condition}");
    }
}

#[test]
fn a_has_test_of_a_declared_name_is_not_reported() {
    for condition in [
        "context.input has amount_usd",
        "context.input has note",
        "context.arg_zones has amount_usd",
        "context has hops_left",
        "context.tree has sensitive_data",
        "principal has trust_tier",
        "resource has high_impact",
        "context has tree.sensitive_data",
    ] {
        assert_eq!(undeclared(condition), Vec::<String>::new(), "{condition}");
    }
}

#[test]
fn the_message_names_the_path_and_what_to_check() {
    let message =
        FindingKind::UndeclaredAttribute("context.input.amout_usd".to_owned()).to_string();
    assert!(message.contains("context.input.amout_usd"), "{message}");
    assert!(message.contains("does not declare"), "{message}");
}
