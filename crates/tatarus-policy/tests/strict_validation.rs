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
use tatarus_policy::{
    BASE_SCHEMA, BundleOwner, DecisionInput, DenialDetail, FindingKind, PlatformFloor,
    PolicySchema, PolicyStore, Severity, TeamPolicy, evaluate, lint,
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

#[test]
fn a_permit_limited_by_an_unless_clause_that_reads_has_is_refused_at_load() {
    // P2 fix: the unsafe form is now refused at load time. The permit's
    // `unless { has x && x > 100 }` would grant a request that leaves `x`
    // out, because the `has` test is false and the clause is not satisfied.
    let permit = r#"
        @id("refunds-up-to-100")
        permit (principal, action == Tatarus::Action::"tools/call", resource)
        when { resource.name == "issue_refund" }
        unless {
          context.input has amount_usd &&
          context.input.amount_usd.greaterThan(decimal("100.0000"))
        };
    "#;
    let schema = schema();
    let err = TeamPolicy::load(namespace("finance"), &source(&schema, permit, 2)).unwrap_err();
    assert!(
        err.findings()
            .iter()
            .any(|f| f.kind == FindingKind::PermitUnlessFailsOpen),
        "{err}"
    );

    // The safe form writes the limit as a `when` clause with `else false`.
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
    assert!(loads(limited));
    let store = common::store("", &[("finance", limited)]);
    let gateway = EnforcementMode::Gateway;
    expect_allow(evaluate(
        &store,
        &call(json!({ "amount_usd": decimal("50.0000") }), gateway),
    ));
    expect_deny(evaluate(&store, &call(json!({}), gateway)));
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

// ---- Whole records that hold an optional attribute ------------------------------

/// The base schema with these declarations of `input`, and a zone for each
/// name in `zones`.
fn schema_with(input: &str, zones: &[&str]) -> PolicySchema {
    let zones: Vec<String> = zones.iter().map(|name| format!("{name}?: Long")).collect();
    PolicySchema::parse(
        &BASE_SCHEMA
            .replace("input: {},", &format!("input: {{ {input} }},"))
            .replace(
                "arg_zones: {},",
                &format!("arg_zones: {{ {} }},", zones.join(", ")),
            ),
    )
    .unwrap()
}

/// Two accounts, each with a currency that a request may leave out.
fn transfer_schema() -> PolicySchema {
    schema_with(
        "from?: { account: String, currency?: String }, \
         to?: { account: String, currency?: String }",
        &["from", "to"],
    )
}

/// The values that the loader reports as used whole, for a team bundle of
/// these policies. Any other error fails the test: a rule that strict
/// validation refuses says nothing about this check.
fn used_whole(schema: &PolicySchema, policies: &str) -> Vec<String> {
    lint(
        &BundleOwner::Team(namespace("finance")),
        &source(schema, policies, 2),
    )
    .into_iter()
    .filter(|finding| finding.severity() == Severity::Error)
    .map(|finding| {
        let FindingKind::WholeValueWithOptionalAttribute(path) = finding.kind else {
            panic!("another error: {}\n{policies}", finding.kind);
        };
        path
    })
    .collect()
}

#[test]
fn a_forbid_that_compares_records_cannot_be_dodged_by_leaving_out_an_optional_member() {
    // Found by review. Records are equal when their attributes are, so this
    // rule read which optional attributes the two accounts carry without a
    // `has` test of either. It loaded, it denied a transfer from an account
    // to itself, and it allowed the same transfer with the currency left out
    // of one side, which a backend that defaults the currency treats as the
    // same transfer.
    let schema = transfer_schema();
    let both = ["context.input.from", "context.input.to"];
    for when in [
        "if context.input has from && context.input has to
         then context.input.from == context.input.to else true",
        "if context.input has from && context.input has to
         then !(context.input.from != context.input.to) else true",
    ] {
        assert_eq!(used_whole(&schema, &forbid_when(when)), both, "{when}");
    }

    // The same rule over the attributes loads and stops both requests.
    let by_attribute = forbid_when(
        "if context.input has from && context.input has to
         then context.input.from.account == context.input.to.account else true",
    );
    assert_eq!(used_whole(&schema, &by_attribute), Vec::<String>::new());
    let floor = PlatformFloor::load(&source(&schema, "", 1)).unwrap();
    let policies = format!("{PERMIT_REFUNDS}{by_attribute}");
    let team = TeamPolicy::load(namespace("finance"), &source(&schema, &policies, 2)).unwrap();
    let store = PolicyStore::new(common::trust_domain(), floor, vec![team]).unwrap();
    let gateway = EnforcementMode::Gateway;
    for arguments in [
        json!({ "from": { "account": "A", "currency": "USD" },
                "to": { "account": "A", "currency": "USD" } }),
        // The currency left out of one side: what the refused form let pass.
        json!({ "from": { "account": "A", "currency": "USD" }, "to": { "account": "A" } }),
        json!({ "from": { "account": "A" }, "to": { "account": "A" } }),
    ] {
        let denial = expect_deny(evaluate(&store, &call(arguments.clone(), gateway)));
        assert_eq!(denial.detail(), &DenialDetail::Forbidden, "{arguments}");
    }
    expect_allow(evaluate(
        &store,
        &call(
            json!({ "from": { "account": "A" }, "to": { "account": "B" } }),
            gateway,
        ),
    ));
}

#[test]
fn a_whole_record_with_an_optional_member_is_refused_in_every_rule_and_every_position() {
    let schema = transfer_schema();
    let both = ["context.input.from", "context.input.to"];
    let guarded = |then: &str, otherwise: &str| {
        format!("if context.input has from && context.input has to then {then} else {otherwise}")
    };
    let equal = "context.input.from == context.input.to";
    let differ = "context.input.from != context.input.to";

    // An approval rule, which is a forbid until it is approved.
    let hold = format!(
        r#"@id("x")
           @effect("require_approval")
           @approvers("self")
           forbid (principal, action == Tatarus::Action::"tools/call", resource)
           when {{ {} }}
           unless {{ context.approved_rules.contains("finance::x") }};"#,
        guarded(equal, "true")
    );
    assert_eq!(used_whole(&schema, &hold), both);

    // A permit that the comparison limits. Leaving the currency out of one
    // side makes the two differ, so the first permit would start to match and
    // the second would lose the clause that holds it back.
    let permit = |conditions: &str| {
        format!(
            r#"@id("x")
               permit (principal, action == Tatarus::Action::"tools/call", resource)
               when {{ resource.name == "issue_refund" }} {conditions};"#
        )
    };
    for conditions in [
        format!("when {{ {} }}", guarded(differ, "false")),
        format!("unless {{ {} }}", guarded(equal, "true")),
    ] {
        assert_eq!(
            used_whole(&schema, &permit(&conditions)),
            both,
            "{conditions}"
        );
    }

    // Inside another value, and behind an operator that picks one of the two.
    for when in [
        guarded("[context.input.from].contains(context.input.to)", "true"),
        guarded(
            "{ a: context.input.from } == { a: context.input.to }",
            "true",
        ),
        guarded(
            "(if context.boundary then context.input.from else context.input.to) == \
             context.input.to",
            "true",
        ),
    ] {
        assert_eq!(used_whole(&schema, &forbid_when(&when)), both, "{when}");
    }

    // The argument record itself has optional attributes.
    assert_eq!(
        used_whole(&schema, &forbid_when("context.input == context.input")),
        ["context.input"]
    );
    assert_eq!(
        used_whole(
            &schema,
            &forbid_when("context.arg_zones == context.arg_zones")
        ),
        ["context.arg_zones"]
    );
}

#[test]
fn a_whole_record_with_an_optional_member_is_refused_without_any_has_test() {
    // Both accounts are required, so nothing needs a guard and the rule holds
    // no `has` test at all. The currency can still be left out.
    let schema = schema_with(
        "from: { account: String, currency?: String }, \
         to: { account: String, currency?: String }",
        &["from", "to"],
    );
    assert_eq!(
        used_whole(
            &schema,
            &forbid_when("context.input.from == context.input.to")
        ),
        ["context.input.from", "context.input.to"]
    );
}

#[test]
fn a_set_test_with_records_that_have_an_optional_member_is_refused() {
    // The optional attribute is two levels down: in a record in a set, and in
    // a record in a record.
    let schema = schema_with(
        "items: Set<{ sku: String, qty?: Long }>, \
         item: { sku: String, qty?: Long }, \
         others: Set<{ sku: String, qty?: Long }>, \
         order: { id: String, line: { sku: String, qty?: Long } }, \
         last: { id: String, line: { sku: String, qty?: Long } }",
        &["items", "item", "others", "order", "last"],
    );
    for (when, paths) in [
        (
            "context.input.items.contains(context.input.item)",
            vec!["context.input.item", "context.input.items"],
        ),
        (
            "context.input.items.containsAll(context.input.others)",
            vec!["context.input.items", "context.input.others"],
        ),
        (
            "context.input.items.containsAny(context.input.others)",
            vec!["context.input.items", "context.input.others"],
        ),
        (
            "context.input.items == context.input.others",
            vec!["context.input.items", "context.input.others"],
        ),
        (
            "context.input.order == context.input.last",
            vec!["context.input.last", "context.input.order"],
        ),
        (
            "context.input.order.line == context.input.item",
            vec!["context.input.item", "context.input.order.line"],
        ),
    ] {
        assert_eq!(used_whole(&schema, &forbid_when(when)), paths, "{when}");
    }
}

#[test]
fn what_reads_no_optional_member_of_a_record_loads() {
    let schema = schema_with(
        "from?: { account: String, currency?: String }, \
         to?: { account: String, currency?: String }, \
         payer: { account: String, bank: String }, \
         payee: { account: String, bank: String }, \
         tags: Set<String>, \
         items: Set<{ sku: String, qty?: Long }>",
        &["from", "to", "payer", "payee", "tags", "items"],
    );
    for when in [
        // An attribute read and a `has` test read one attribute, not the value.
        "if context.input has from then context.input.from.account == \"A\" else true",
        "if context.input has from
         then (if context.input.from has currency
               then context.input.from.currency == \"USD\" else true)
         else true",
        "if context.input has from.currency
         then context.input.from.currency == \"USD\" else true",
        // Records in which nothing can be left out.
        "context.input.payer == context.input.payee",
        "context.input.payer != context.input.payee",
        "[context.input.payer].contains(context.input.payee)",
        // A set of values that are not records.
        "context.input.tags.contains(\"urgent\")",
        "context.input.tags == context.input.tags",
        // Whether a set is empty reads no attribute of its elements.
        "context.input.items.isEmpty()",
        // Entities are equal when their identifiers are.
        "principal == principal",
    ] {
        let rule = forbid_when(when);
        assert_eq!(used_whole(&schema, &rule), Vec::<String>::new(), "{when}");
        assert!(
            TeamPolicy::load(namespace("finance"), &source(&schema, &rule, 2)).is_ok(),
            "{when}"
        );
    }
}

#[test]
fn a_list_context_makes_a_required_call_record_optional_for_the_whole_value_check() {
    // `tools/list` binds `ListContext`, where every argument is optional.
    // A forbid that compares two records required on `tools/call` can be
    // dodged on a listing by leaving a member out, so the loader must see
    // the list shape as well as the call shape.
    let call_input = "{ payer: { account: String, bank: String }, \
                       payee: { account: String, bank: String } }";
    let list_input = "{ payer?: { account?: String, bank?: String }, \
                       payee?: { account?: String, bank?: String } }";
    let call_context = BASE_SCHEMA
        .split("  type CallContext = {")
        .nth(1)
        .and_then(|rest| rest.split("  };").next())
        .unwrap()
        .to_owned();
    let list_context = call_context
        .replace("input: {},", &format!("input: {list_input},"))
        .replace("arg_zones: {},", "arg_zones: { amount_usd?: Long },");
    let text = BASE_SCHEMA
        .replace(
            "  action \"tools/call\", \"tools/list\" appliesTo {\n    principal: [Agent],\n    resource: [Tool],\n    context: CallContext,\n  };",
            &format!(
                "  type ListContext = {{{list_context}  }};\n\n  action \"tools/call\" appliesTo {{\n    principal: [Agent],\n    resource: [Tool],\n    context: CallContext,\n  }};\n\n  action \"tools/list\" appliesTo {{\n    principal: [Agent],\n    resource: [Tool],\n    context: ListContext,\n  }};"
            ),
        )
        .replace("input: {},", &format!("input: {call_input},"))
        .replace("arg_zones: {},", "arg_zones: { amount_usd?: Long },");
    let schema = PolicySchema::parse(&text).unwrap_or_else(|error| panic!("{error}\n{text}"));
    // An unconstrained action is validated against CallContext, where the
    // members are required, so strict validation lets the comparison load.
    // The same rule then runs on tools/list, where those members are optional.
    let rule = r#"@id("x")
        forbid (principal, action, resource)
        when {
          if context.input has payer && context.input has payee
          then context.input.payer == context.input.payee
          else true
        };"#;
    // The same comparison scoped to tools/call stays legal: those records
    // are required on a call.
    let call_only = r#"@id("y")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when { context.input.payer == context.input.payee };"#;
    assert_eq!(used_whole(&schema, call_only), Vec::<String>::new());
    assert_eq!(
        used_whole(&schema, rule),
        ["context.input.payee", "context.input.payer"]
    );
}

#[test]
fn the_message_names_the_value_and_what_to_write_instead() {
    let message =
        FindingKind::WholeValueWithOptionalAttribute("context.input.from".to_owned()).to_string();
    assert!(message.contains("`context.input.from`"), "{message}");
    assert!(message.contains("compare its attributes"), "{message}");
}
