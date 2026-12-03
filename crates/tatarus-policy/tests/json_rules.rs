//! JSON rules, compiled, loaded and evaluated.
//!
//! Architecture specification, "Policy languages": the compiler is "tested
//! against the Cedar reference implementation with generated inputs: at each
//! boundary, with the attribute missing and with a value of the wrong type".
//! Here the reference implementation is the Cedar evaluator inside
//! `tatarus_policy::evaluate`, reached through the same loader that loads
//! hand-written policy. The expected answer comes from a separate model of
//! the comparison, written with integer arithmetic.

// Clippy's allowances for `unwrap`, `expect` and `panic` apply to code under
// `cfg(test)`. An integration test crate is built with that cfg, and this line
// tells clippy so for the helper functions that are not themselves `#[test]`.
#![cfg(test)]

mod common;

use common::{
    approved, decimal, expect_allow, expect_deny, expect_holds, held_rules, input, namespace,
    refund, rule, schema, source,
};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed};
use serde_json::{Value, json};
use tatarus_core::{ActionClass, ActionClasses, GroupName, Reason};
use tatarus_policy::{
    ApproverCount, Approvers, BundleOwner, CodeMode, Decision, DecisionInput, DenialDetail,
    FindingKind, PlatformFloor, PolicyStore, RequestFault, RuleError, TeamPolicy, compile_rules,
    evaluate, lint,
};

fn finance() -> BundleOwner {
    BundleOwner::Team(namespace("finance"))
}

/// Compiles the rules and loads them as the policy of the finance team, with
/// an empty platform floor.
fn store_from_rules(rules: &str) -> PolicyStore {
    let text = compile_rules(&finance(), rules).unwrap_or_else(|e| panic!("does not compile: {e}"));
    let schema = schema();
    let floor = PlatformFloor::load(&source(&schema, "", 1)).unwrap();
    let team = TeamPolicy::load(namespace("finance"), &source(&schema, &text, 2))
        .unwrap_or_else(|e| panic!("compiled text does not load: {e}\n{text}"));
    PolicyStore::new(common::trust_domain(), floor, [team]).unwrap()
}

// ---- The refund example of the specification ---------------------------------

/// The listing in the specification, with the rota that "A rule that names a
/// group names its rota" requires, and a permit that lets the refund tool run.
const REFUND_RULES: &str = r#"[
    {
        "id": "allow-refunds",
        "match": { "tool": "issue_refund" },
        "effect": "permit"
    },
    {
        "id": "refunds-over-500-need-approval",
        "action_class": "financial_transaction",
        "match": { "tool": "issue_refund" },
        "when": { "arguments.amount_usd": { "gt": 500 } },
        "effect": "require_approval",
        "approvers": { "group": "finance-leads", "rota": "finance-oncall" }
    }
]"#;

const REFUND_RULE_ID: &str = "finance::refunds-over-500-need-approval";

#[test]
fn the_refund_example_allows_499_99_and_500_and_holds_500_01() {
    let store = store_from_rules(REFUND_RULES);

    for amount in ["499.9900", "500.0000", "0.0001", "-5.0000"] {
        expect_allow(evaluate(&store, &refund(amount)));
    }

    for amount in ["500.0100", "500.0001", "900.0000", "99999999999.9999"] {
        let holds = expect_holds(evaluate(&store, &refund(amount)));
        assert_eq!(held_rules(&holds), [REFUND_RULE_ID], "{amount}");
        let hold = holds.first();
        assert_eq!(
            hold.approvers(),
            &Approvers::Group {
                group: GroupName::parse("finance-leads").unwrap(),
                rota: GroupName::parse("finance-oncall").unwrap(),
            }
        );
        assert_eq!(hold.approver_count(), ApproverCount::One);
        // The rule says nothing about the code mode. The call is a financial
        // transaction, and the evaluator raises the mode to entry for those.
        assert_eq!(hold.code_mode(), CodeMode::Entry);
    }
}

#[test]
fn the_refund_example_holds_a_call_with_no_amount() {
    // The guard's else branch: a missing amount triggers the rule instead of
    // slipping past it.
    let store = store_from_rules(REFUND_RULES);
    let holds = expect_holds(evaluate(&store, &input()));
    assert_eq!(held_rules(&holds), [REFUND_RULE_ID]);
}

#[test]
fn the_refund_example_denies_an_amount_given_as_a_string() {
    // Under a policy engine that does not check the request against the
    // schema, `"600.00"` is a string, `greaterThan` on it is a type error,
    // Cedar skips the rule and the permit allows a refund of any size. Here
    // the request is refused before any rule runs.
    let store = store_from_rules(REFUND_RULES);
    for wrong in [
        json!("600.00"),
        json!("499.99"),
        json!(600),
        json!(true),
        json!(null),
        json!(600.5),
    ] {
        let mut call = input();
        call.context.input = json!({ "amount_usd": wrong });
        let denial = expect_deny(evaluate(&store, &call));
        assert_eq!(denial.reason(), Reason::PolicyError, "{wrong}");
        assert!(
            matches!(denial.detail(), DenialDetail::RequestInvalid(_)),
            "{wrong}: {:?}",
            denial.detail()
        );
    }
}

#[test]
fn the_refund_example_is_lifted_only_by_an_approval_of_its_own_rule() {
    let store = store_from_rules(REFUND_RULES);

    let mut call = refund("500.0100");
    call.context.approved_rules = approved(&[REFUND_RULE_ID]);
    expect_allow(evaluate(&store, &call));

    // With the amount missing too.
    let mut call = input();
    call.context.approved_rules = approved(&[REFUND_RULE_ID]);
    expect_allow(evaluate(&store, &call));

    let mut call = refund("500.0100");
    call.context.approved_rules = approved(&["finance::allow-refunds", "platform::x", "hr::y"]);
    expect_holds(evaluate(&store, &call));
}

#[test]
fn the_refund_listing_without_a_rota_is_refused() {
    // The listing in the specification names a group and no rota, and the
    // specification elsewhere says that a rule that names a group names its
    // rota. The compiler follows the second statement.
    let listing = r#"{
        "id": "refunds-over-500-need-approval",
        "action_class": "financial_transaction",
        "match": { "tool": "issue_refund" },
        "when": { "arguments.amount_usd": { "gt": 500 } },
        "effect": "require_approval",
        "approvers": { "group": "finance-leads" }
    }"#;
    let err = compile_rules(&finance(), &format!("[{listing}]")).unwrap_err();
    assert_eq!(err.error, RuleError::GroupWithoutRota);
}

#[test]
fn a_refund_rule_that_forbids_denies_at_the_same_boundary() {
    let rules = r#"[
        {"id": "allow-refunds", "match": {"tool": "issue_refund"}, "effect": "permit"},
        {"id": "refunds-over-500-need-approval",
         "action_class": "financial_transaction",
         "match": {"tool": "issue_refund"},
         "when": {"arguments.amount_usd": {"gt": 500}},
         "effect": "forbid"}
    ]"#;
    let store = store_from_rules(rules);
    expect_allow(evaluate(&store, &refund("500.0000")));
    for call in [refund("500.0001"), input()] {
        let denial = expect_deny(evaluate(&store, &call));
        assert_eq!(denial.reason(), Reason::PolicyDenied);
        assert_eq!(denial.deciding_rule(), Some(&rule(REFUND_RULE_ID)));
    }
}

// ---- Compiled output goes through the loader ---------------------------------

#[test]
fn compiled_rules_are_validated_like_hand_written_cedar() {
    let schema = schema();
    let load = |rules: &str, owner: &BundleOwner| {
        let text = compile_rules(owner, rules).unwrap();
        match owner {
            BundleOwner::Platform => PlatformFloor::load(&source(&schema, &text, 1)).map(drop),
            BundleOwner::Team(team) => {
                TeamPolicy::load(team.clone(), &source(&schema, &text, 2)).map(drop)
            }
        }
    };

    // A number compared with a string argument is a type error at load.
    let mistyped = r#"[{"id": "x", "when": {"arguments.note": {"gt": 5}}, "effect": "forbid"}]"#;
    assert!(load(mistyped, &finance()).is_err());
    // And a string compared with a decimal.
    let mistyped =
        r#"[{"id": "x", "when": {"arguments.amount_usd": {"eq": "5"}}, "effect": "forbid"}]"#;
    assert!(load(mistyped, &finance()).is_err());

    // The compiler does not know that the floor may not permit. The loader
    // does.
    let floor_permit = r#"[{"id": "x", "match": {"tool": "t"}, "effect": "permit"}]"#;
    let err = load(floor_permit, &BundleOwner::Platform).unwrap_err();
    assert!(
        err.findings()
            .iter()
            .any(|f| f.kind == FindingKind::PermitInFloor),
        "{err}"
    );

    // Two rules with one identifier compile, and the loader refuses them.
    let twice = r#"[{"id": "x", "effect": "forbid"}, {"id": "x", "effect": "forbid"}]"#;
    let err = load(twice, &finance()).unwrap_err();
    assert!(
        err.findings()
            .iter()
            .any(|f| f.kind == FindingKind::DuplicateId),
        "{err}"
    );

    // A rule that compiles, is well typed and is in order loads.
    let fine = r#"[{"id": "x", "when": {"arguments.amount_usd": {"gt": 5}}, "effect": "forbid"}]"#;
    assert!(load(fine, &finance()).is_ok());
    assert!(load(fine, &BundleOwner::Platform).is_ok());
}

#[test]
fn a_rule_that_reads_an_argument_the_schema_does_not_declare_fails_closed() {
    // Cedar's validator accepts `if context.input has amount then ... else
    // true` when `amount` is not declared: for a closed record, `has` is
    // false for every valid request. What that means for the rule is decided
    // by the compiler's guard, and both readings are safe. A restricting rule
    // applies to every call. A permit never grants, and the validator says so
    // in a warning.
    let schema = schema();
    let owner = finance();

    let forbid = compile_rules(
        &owner,
        r#"[{"id": "x", "when": {"arguments.amout_usd": {"gt": 500}}, "effect": "forbid"}]"#,
    )
    .unwrap();
    let permit =
        "@id(\"allow\") permit (principal, action == Tatarus::Action::\"tools/call\", resource);";
    let text = format!("{permit}\n{forbid}");
    let team = TeamPolicy::load(namespace("finance"), &source(&schema, &text, 2)).unwrap();
    let store = PolicyStore::new(
        common::trust_domain(),
        PlatformFloor::load(&source(&schema, "", 1)).unwrap(),
        [team],
    )
    .unwrap();
    for call in [refund("1.0000"), input()] {
        let denial = expect_deny(evaluate(&store, &call));
        assert_eq!(denial.deciding_rule(), Some(&rule("finance::x")));
    }

    let grant = compile_rules(
        &owner,
        r#"[{"id": "y", "match": {"tool": "issue_refund"},
             "when": {"arguments.amout_usd": {"lte": 500}}, "effect": "permit"}]"#,
    )
    .unwrap();
    let findings = lint(&owner, &source(&schema, &grant, 2));
    assert!(
        matches!(findings.as_slice(), [f] if matches!(f.kind, FindingKind::ValidationWarning(_))),
        "{findings:?}"
    );
    let team = TeamPolicy::load(namespace("finance"), &source(&schema, &grant, 2)).unwrap();
    let store = PolicyStore::new(
        common::trust_domain(),
        PlatformFloor::load(&source(&schema, "", 1)).unwrap(),
        [team],
    )
    .unwrap();
    let denial = expect_deny(evaluate(&store, &refund("1.0000")));
    assert!(matches!(denial.detail(), DenialDetail::NoPermit { .. }));
}

// ---- Strings, booleans and tree flags ----------------------------------------

#[test]
fn string_boolean_and_tree_comparisons_follow_the_same_missing_value_rule() {
    let rules = r#"[
        {"id": "allow-all-tools", "match": {"backend": "erp"}, "effect": "permit"},
        {"id": "note-is-secret", "when": {"arguments.note": {"eq": "secret"}}, "effect": "forbid"},
        {"id": "no-dry-run", "when": {"arguments.dry_run": {"eq": false}}, "effect": "forbid"},
        {"id": "tainted-sink", "action_class": "external_sink",
         "when": {"tree.untrusted_content": {"eq": true}}, "effect": "forbid"}
    ]"#;
    let store = store_from_rules(rules);
    let call = |arguments: Value| {
        let mut call = input();
        call.context.input = arguments;
        call
    };

    // Both rules read an optional argument, so a call without them is
    // forbidden by both. Only a call that carries a safe value for each is
    // allowed.
    let denial = expect_deny(evaluate(&store, &call(json!({}))));
    assert_eq!(denial.reason(), Reason::PolicyDenied);

    expect_allow(evaluate(
        &store,
        &call(json!({ "note": "public", "dry_run": true })),
    ));

    let denial = expect_deny(evaluate(
        &store,
        &call(json!({ "note": "secret", "dry_run": true })),
    ));
    assert_eq!(
        denial.deciding_rule(),
        Some(&rule("finance::note-is-secret"))
    );
    let denial = expect_deny(evaluate(
        &store,
        &call(json!({ "note": "public", "dry_run": false })),
    ));
    assert_eq!(denial.deciding_rule(), Some(&rule("finance::no-dry-run")));
    // A string where a boolean is declared, and the reverse.
    for wrong in [
        json!({ "note": "public", "dry_run": "true" }),
        json!({ "note": true, "dry_run": true }),
        json!({ "note": decimal("1.0000"), "dry_run": true }),
    ] {
        let denial = expect_deny(evaluate(&store, &call(wrong)));
        assert_eq!(denial.reason(), Reason::PolicyError);
    }

    // The tree rule applies to external sinks only, and only when the tree
    // holds untrusted content.
    let sink = |tainted: bool| {
        let mut c = call(json!({ "note": "public", "dry_run": true }));
        c.resource.classes = ActionClasses::from_recorded(Some(&[ActionClass::ExternalSink]));
        c.context.tree = tatarus_core::TaintView::Known(tatarus_core::TaintFlags {
            untrusted_content: tainted,
            sensitive_data: false,
        });
        c
    };
    expect_allow(evaluate(&store, &sink(false)));
    let denial = expect_deny(evaluate(&store, &sink(true)));
    assert_eq!(denial.deciding_rule(), Some(&rule("finance::tainted-sink")));
    // The same taint on a tool outside that class does not matter.
    let mut internal = sink(true);
    internal.resource.classes = ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord]));
    expect_allow(evaluate(&store, &internal));
    // A tree whose taint record is unreadable counts as tainted.
    let mut unknown = sink(false);
    unknown.context.tree = tatarus_core::TaintView::Unknown;
    expect_deny(evaluate(&store, &unknown));
}

#[test]
fn a_permit_with_a_missing_argument_does_not_grant() {
    let rules = r#"[
        {"id": "small-refunds", "match": {"tool": "issue_refund"},
         "when": {"arguments.amount_usd": {"lte": 50}}, "effect": "permit"}
    ]"#;
    let store = store_from_rules(rules);
    expect_allow(evaluate(&store, &refund("50.0000")));
    // Cedar's default for an unguarded read of an absent attribute is an
    // error, the permit is skipped and the call is denied for lack of a
    // permit. The guarded form reaches the same answer without an error.
    for call in [refund("50.0001"), input()] {
        let denial = expect_deny(evaluate(&store, &call));
        assert_eq!(denial.reason(), Reason::PolicyDenied);
        assert!(matches!(denial.detail(), DenialDetail::NoPermit { .. }));
    }
}

// ---- Generated boundaries ----------------------------------------------------

/// How the generated amount is supplied to the evaluator.
#[derive(Debug, Clone, Copy)]
enum Amount {
    /// The threshold, minus 0.0001, plus 0.0001, or exactly the threshold:
    /// the three sides of the boundary.
    Offset(i64),
    /// A value far below or far above the threshold.
    Far(i64),
    Missing,
    /// A string, an integer, a boolean, an object or null.
    WrongType(u8),
}

#[derive(Debug, Clone, Copy)]
enum Operator {
    Gt,
    Gte,
    Lt,
    Lte,
    Eq,
}

impl Operator {
    fn name(self) -> &'static str {
        match self {
            Self::Gt => "gt",
            Self::Gte => "gte",
            Self::Lt => "lt",
            Self::Lte => "lte",
            Self::Eq => "eq",
        }
    }

    /// The reference model: the comparison on integers scaled by 10,000.
    fn holds(self, value: i64, threshold: i64) -> bool {
        match self {
            Self::Gt => value > threshold,
            Self::Gte => value >= threshold,
            Self::Lt => value < threshold,
            Self::Lte => value <= threshold,
            Self::Eq => value == threshold,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Effect {
    Forbid,
    RequireApproval,
    Permit,
}

/// Writes an integer scaled by 10,000 as a decimal with four places.
fn decimal_text(scaled: i64) -> String {
    let sign = if scaled < 0 { "-" } else { "" };
    let magnitude = i128::from(scaled).unsigned_abs();
    format!("{sign}{}.{:04}", magnitude / 10_000, magnitude % 10_000)
}

/// The largest threshold the compiler accepts, scaled: just below 10^11.
const MAX_SCALED: i64 = 999_999_999_999_999;

fn amount_strategy() -> impl Strategy<Value = Amount> {
    prop_oneof![
        4 => (-1_i64..=1).prop_map(Amount::Offset),
        2 => prop_oneof![Just(-1_000_000_i64), Just(1_000_000_i64)].prop_map(Amount::Far),
        1 => Just(Amount::Missing),
        2 => (0_u8..5).prop_map(Amount::WrongType),
    ]
}

fn wrong_type(kind: u8, threshold: i64) -> Value {
    match kind {
        0 => json!(decimal_text(threshold)),
        1 => json!(threshold / 10_000),
        2 => json!(true),
        3 => json!({ "amount": decimal(&decimal_text(threshold)) }),
        _ => Value::Null,
    }
}

fn config() -> Config {
    Config {
        cases: 96,
        // Deterministic: the same inputs on every run, and no file written
        // when a case fails.
        rng_seed: RngSeed::Fixed(0x7a7a_2026),
        failure_persistence: None,
        ..Config::default()
    }
}

fn operator_strategy() -> impl Strategy<Value = Operator> {
    prop_oneof![
        Just(Operator::Gt),
        Just(Operator::Gte),
        Just(Operator::Lt),
        Just(Operator::Lte),
        Just(Operator::Eq),
    ]
}

fn effect_strategy() -> impl Strategy<Value = Effect> {
    prop_oneof![
        Just(Effect::Forbid),
        Just(Effect::RequireApproval),
        Just(Effect::Permit),
    ]
}

fn threshold_strategy() -> impl Strategy<Value = i64> {
    prop_oneof![
        // Around the thresholds the specification and the limits name.
        Just(5_000_000_i64),
        Just(0),
        Just(1),
        Just(-1),
        Just(MAX_SCALED),
        Just(-MAX_SCALED),
        -MAX_SCALED..=MAX_SCALED,
        -100_000_i64..=100_000,
    ]
}

proptest! {
    #![proptest_config(config())]

    /// For every operator, every effect and every threshold, the compiled
    /// rule behaves as the model says on each side of the boundary, with the
    /// argument missing, and with an argument of the wrong type. A wrong type
    /// is always a deny with `policy_error`; a missing argument always lets a
    /// restricting rule apply and never lets a permit grant.
    #[test]
    fn compiled_comparisons_agree_with_the_cedar_evaluator(
        operator in operator_strategy(),
        effect in effect_strategy(),
        threshold in threshold_strategy(),
        amount in amount_strategy(),
        integer_form in any::<bool>(),
    ) {
        // The threshold as the author writes it: a whole number when it is
        // one and the author feels like it, otherwise with four places.
        let written = if integer_form && threshold % 10_000 == 0 {
            (threshold / 10_000).to_string()
        } else {
            decimal_text(threshold)
        };
        let effect_name = match effect {
            Effect::Forbid => "forbid",
            Effect::RequireApproval => "require_approval",
            Effect::Permit => "permit",
        };
        let approvers = match effect {
            Effect::RequireApproval => r#", "approvers": "self""#,
            Effect::Forbid | Effect::Permit => "",
        };
        let subject = format!(
            r#"{{"id": "subject", "match": {{"tool": "issue_refund"}},
                "when": {{"arguments.amount_usd": {{"{}": {written}}}}},
                "effect": "{effect_name}"{approvers}}}"#,
            operator.name()
        );
        let catch = r#"{"id": "allow-refunds", "match": {"tool": "issue_refund"}, "effect": "permit"}"#;
        let rules = match effect {
            Effect::Forbid | Effect::RequireApproval => format!("[{catch}, {subject}]"),
            Effect::Permit => format!("[{subject}]"),
        };
        let store = store_from_rules(&rules);

        let mut call: DecisionInput = input();
        let mut value: Option<i64> = None;
        match amount {
            Amount::Offset(delta) => value = threshold.checked_add(delta),
            Amount::Far(delta) => value = threshold.checked_add(delta),
            Amount::Missing | Amount::WrongType(_) => {}
        }
        match amount {
            Amount::Offset(_) | Amount::Far(_) => {
                let scaled = value.unwrap_or(0);
                call.context.input = json!({ "amount_usd": decimal(&decimal_text(scaled)) });
            }
            Amount::Missing => call.context.input = json!({}),
            Amount::WrongType(kind) => {
                call.context.input = json!({ "amount_usd": wrong_type(kind, threshold) });
            }
        }

        let decision = evaluate(&store, &call);
        let subject_rule = rule("finance::subject");
        let applies = match (amount, value) {
            (Amount::Missing, _) => Some(matches!(effect, Effect::Forbid | Effect::RequireApproval)),
            (Amount::Offset(_) | Amount::Far(_), Some(v)) => Some(operator.holds(v, threshold)),
            (Amount::WrongType(_), _) | (Amount::Offset(_) | Amount::Far(_), None) => None,
        };

        match (applies, effect, decision) {
            // A value of the wrong type is a deny with policy_error, whatever
            // the rule says.
            (None, _, Decision::Deny(denial)) => {
                prop_assert_eq!(denial.reason(), Reason::PolicyError);
                prop_assert!(matches!(
                    denial.detail(),
                    DenialDetail::RequestInvalid(RequestFault::Schema | RequestFault::Context)
                ));
            }
            (Some(true), Effect::Forbid, Decision::Deny(denial)) => {
                prop_assert_eq!(denial.reason(), Reason::PolicyDenied);
                prop_assert_eq!(denial.deciding_rule(), Some(&subject_rule));
            }
            (Some(true), Effect::RequireApproval, Decision::RequireApproval(holds)) => {
                prop_assert_eq!(held_rules(&holds), ["finance::subject"]);
            }
            (Some(false), Effect::Forbid | Effect::RequireApproval, Decision::Allow(permit)) => {
                prop_assert_eq!(permit.rules(), [rule("finance::allow-refunds")]);
            }
            (Some(true), Effect::Permit, Decision::Allow(permit)) => {
                prop_assert_eq!(permit.rules(), [subject_rule]);
            }
            (Some(false), Effect::Permit, Decision::Deny(denial)) => {
                prop_assert_eq!(denial.reason(), Reason::PolicyDenied);
                let is_no_permit = matches!(denial.detail(), DenialDetail::NoPermit { .. });
                prop_assert!(is_no_permit);
            }
            (applies, effect, decision) => {
                prop_assert!(
                    false,
                    "operator {operator:?}, effect {effect:?}, threshold {threshold}, \
                     amount {amount:?}: model says applies={applies:?}, evaluator says {decision:?}"
                );
            }
        }
    }
}

#[test]
fn the_three_sides_of_every_boundary_are_exercised_without_generation() {
    // The generated test above covers these by chance. This one covers them
    // by construction, for the threshold of the specification.
    for (operator, below, at, above) in [
        ("gt", false, false, true),
        ("gte", false, true, true),
        ("lt", true, false, false),
        ("lte", true, true, false),
        ("eq", false, true, false),
    ] {
        let rules = format!(
            r#"[{{"id": "allow-refunds", "match": {{"tool": "issue_refund"}}, "effect": "permit"}},
                {{"id": "subject", "match": {{"tool": "issue_refund"}},
                  "when": {{"arguments.amount_usd": {{"{operator}": 500}}}}, "effect": "forbid"}}]"#
        );
        let store = store_from_rules(&rules);
        for (amount, forbidden) in [("499.9999", below), ("500.0000", at), ("500.0001", above)] {
            let decision = evaluate(&store, &refund(amount));
            assert_eq!(
                matches!(decision, Decision::Deny(_)),
                forbidden,
                "{operator} {amount}: {decision:?}"
            );
        }
    }
}
