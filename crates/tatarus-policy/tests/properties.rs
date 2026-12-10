//! Properties of the decision procedure, for generated requests and bundles.
//!
//! Each property is something that must hold for every request, so a single
//! example proves little. The generator is seeded, so a run is repeatable.

// Clippy's allowances for `unwrap`, `expect` and `panic` apply to code under
// `cfg(test)`. An integration test crate is built with that cfg, and this line
// tells clippy so for the helper functions that are not themselves `#[test]`.
#![cfg(test)]

mod common;

use std::collections::BTreeSet;
use std::sync::LazyLock;

use common::{input, namespace, rule, schema, source};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed};
use serde_json::{Value, json};
use tatarus_core::{
    ActionClass, ActionClasses, BackendName, Effect, EnforcementMode, KeyCustody, RuleId, SpiffeId,
    TaintFlags, TaintView,
};
use tatarus_policy::{
    BundleOwner, Decision, DecisionInput, PlatformFloor, PolicyAction, PolicyStore, TeamPolicy,
    VerifiedApprovals, evaluate, lint,
};

fn config(cases: u32) -> Config {
    Config {
        cases,
        // A fixed seed makes the run repeatable, and no file is written when a
        // case fails.
        rng_seed: RngSeed::Fixed(0x7a7a_2027),
        failure_persistence: None,
        ..Config::default()
    }
}

// ---- The bundle under test ---------------------------------------------------

const FLOOR: &str = r#"
    @id("no-exfiltration")
    forbid (principal, action, resource)
    when { context.tree.untrusted_content && context.tree.sensitive_data };

    @id("no-evaluation-keys")
    forbid (principal, action, resource)
    when { context.key_custody == "evaluation" && resource.high_impact };

    @id("destructive-needs-approval")
    @effect("require_approval")
    @approvers("self")
    @code_mode("entry")
    forbid (principal, action == Tatarus::Action::"tools/call", resource)
    when { resource.effect == "destructive" }
    unless { context.approved_rules.contains("platform::destructive-needs-approval") };
"#;

const FINANCE: &str = r#"
    @id("use-finance-tools")
    permit (principal, action, resource)
    when { resource.namespace == "finance" };

    @id("refunds-over-500")
    @effect("require_approval")
    @approvers("group:finance-leads")
    @rota("finance-oncall")
    forbid (principal, action == Tatarus::Action::"tools/call", resource)
    when {
      if context.input has amount_usd
      then context.input.amount_usd.greaterThan(decimal("500.0000"))
      else true
    }
    unless { context.approved_rules.contains("finance::refunds-over-500") };

    @id("confirm-with-user")
    @effect("require_approval")
    @approvers("self")
    forbid (principal, action == Tatarus::Action::"tools/call", resource)
    when { resource.name == "issue_refund" && context.sub_is_user }
    unless { context.approved_rules.contains("finance::confirm-with-user") };

    @id("agents-need-hops")
    forbid (principal, action, resource)
    when { context.hops_left == 0 && resource.agentic };
"#;

const SUPPORT: &str = r#"
    @id("use-finance-tools")
    permit (principal, action, resource)
    when { resource.namespace == "finance" };

    @id("ask-first")
    @effect("require_approval")
    @approvers("self")
    forbid (principal, action == Tatarus::Action::"tools/call", resource)
    when { resource.high_impact }
    unless { context.approved_rules.contains("support::ask-first") };
"#;

/// The rules of [`STORE`] that hold a call, and three that hold nothing.
const CANDIDATES: [&str; 8] = [
    "platform::destructive-needs-approval",
    "finance::refunds-over-500",
    "finance::confirm-with-user",
    "support::ask-first",
    "platform::no-exfiltration",
    "finance::use-finance-tools",
    "hr::unrelated",
    "finance::unrelated",
];

static STORE: LazyLock<PolicyStore> = LazyLock::new(|| {
    let schema = schema();
    let floor = PlatformFloor::load(&source(&schema, FLOOR, 1)).unwrap();
    let teams = [
        TeamPolicy::load(namespace("finance"), &source(&schema, FINANCE, 2)).unwrap(),
        TeamPolicy::load(namespace("support"), &source(&schema, SUPPORT, 3)).unwrap(),
    ];
    PolicyStore::new(common::trust_domain(), floor, teams).unwrap()
});

#[test]
fn the_bundles_under_test_pass_lint_without_findings() {
    let schema = schema();
    for (owner, text) in [
        (BundleOwner::Platform, FLOOR),
        (BundleOwner::Team(namespace("finance")), FINANCE),
        (BundleOwner::Team(namespace("support")), SUPPORT),
    ] {
        assert_eq!(lint(&owner, &source(&schema, text, 1)), [], "{owner}");
    }
}

// ---- Generated requests ------------------------------------------------------

fn amount_strategy() -> impl Strategy<Value = Option<Value>> {
    prop_oneof![
        3 => Just(None),
        8 => (-20_000_i64..=20_000_000).prop_map(|scaled| {
            let sign = if scaled < 0 { "-" } else { "" };
            let magnitude = scaled.unsigned_abs();
            Some(common::decimal(&format!("{sign}{}.{:04}", magnitude / 10_000, magnitude % 10_000)))
        }),
        1 => Just(Some(json!("600.00"))),
        1 => Just(Some(json!(600))),
        1 => Just(Some(Value::Null)),
    ]
}

fn taint_strategy() -> impl Strategy<Value = TaintView> {
    // Most requests come from clean trees, so that the properties are also
    // tested on requests that nothing in the floor refuses.
    prop_oneof![
        8 => Just(TaintView::Known(TaintFlags::CLEAN)),
        1 => Just(TaintView::Known(TaintFlags {
            untrusted_content: true,
            sensitive_data: false
        })),
        1 => Just(TaintView::Known(TaintFlags {
            untrusted_content: false,
            sensitive_data: true
        })),
        1 => Just(TaintView::Known(TaintFlags::ALL)),
        1 => Just(TaintView::Assumed),
        1 => Just(TaintView::Unknown),
    ]
}

fn classes_strategy() -> impl Strategy<Value = ActionClasses> {
    prop_oneof![
        1 => Just(ActionClasses::from_recorded(None)),
        4 => Just(ActionClasses::from_recorded(Some(&[
            ActionClass::InternalRecord
        ]))),
        2 => Just(ActionClasses::from_recorded(Some(&[
            ActionClass::FinancialTransaction
        ]))),
        1 => Just(ActionClasses::from_recorded(Some(&[
            ActionClass::ExternalSink,
            ActionClass::InternalRecord
        ]))),
    ]
}

fn effect_strategy() -> impl Strategy<Value = Effect> {
    prop_oneof![
        4 => Just(Effect::ReadOnly),
        3 => Just(Effect::Additive),
        1 => Just(Effect::Destructive)
    ]
}

/// A request that varies every fact the rules above read.
fn request_strategy() -> impl Strategy<Value = DecisionInput> {
    let who = (
        prop_oneof![6 => Just(0_usize), 2 => Just(1), 1 => Just(2)],
        prop_oneof![5 => Just(0_usize), 1 => Just(1)],
        prop::bool::weighted(0.15),
        prop::bool::weighted(0.15),
    );
    let tool = (
        classes_strategy(),
        effect_strategy(),
        prop::bool::weighted(0.3),
        prop_oneof![
            3 => Just("issue_refund"),
            2 => Just("search"),
            1 => Just("delete_ledger")
        ],
    );
    let facts = (
        amount_strategy(),
        taint_strategy(),
        prop::bool::weighted(0.15),
        prop_oneof![1 => Just(0_u8), 4 => 1_u8..4],
        any::<bool>(),
    );
    (who, tool, facts).prop_map(
        |(
            (principal_ns, resource_ns, list, sub_is_service),
            (classes, effect, agentic, name),
            (amount, tree, evaluation_keys, hops, middleware),
        )| {
            let mut call = input();
            let namespace_name = ["finance", "support", "hr"][principal_ns];
            call.principal.id = SpiffeId::parse(&format!(
                "spiffe://prod.example/ns/{namespace_name}/sa/agent"
            ))
            .unwrap();
            call.principal.entry = BackendName::parse("agent").unwrap();
            call.resource.namespace = namespace(["finance", "support"][resource_ns]);
            call.resource.name = tatarus_core::ToolName::parse(name).unwrap();
            call.resource.classes = classes;
            call.resource.effect = effect;
            call.resource.agentic = agentic;
            call.action = if list {
                PolicyAction::ToolsList
            } else {
                PolicyAction::ToolsCall
            };
            if sub_is_service {
                call.context.sub =
                    tatarus_core::Subject::parse("spiffe://prod.example/ns/finance/sa/cron")
                        .unwrap();
            }
            call.context.input = match amount {
                Some(value) => json!({ "amount_usd": value }),
                None => json!({}),
            };
            call.context.tree = tree;
            call.context.key_custody = if evaluation_keys {
                KeyCustody::Evaluation
            } else {
                KeyCustody::Hardware
            };
            call.context.hops_left = hops;
            call.context.mode = if middleware {
                EnforcementMode::Middleware
            } else {
                EnforcementMode::Gateway
            };
            call
        },
    )
}

/// How restrictive a decision is: allow, then hold, then deny.
fn rank(decision: &Decision) -> u8 {
    match decision {
        Decision::Allow(_) => 0,
        Decision::RequireApproval(_) => 1,
        Decision::Deny(_) => 2,
    }
}

// ---- The floor cannot be argued with -----------------------------------------

proptest! {
    #![proptest_config(config(400))]

    /// Whatever the request carries, a satisfied plain forbid of the floor
    /// leads to a deny, and an allow means that none was satisfied. The
    /// predicate below is written from the rule text and not from the
    /// evaluator.
    #[test]
    fn a_satisfied_floor_forbid_is_never_an_allow(call in request_strategy()) {
        let decision = evaluate(&STORE, &call);
        let exfiltration = call.context.tree.effective().is_exfiltration_risk();
        let evaluation_keys = call.context.key_custody == KeyCustody::Evaluation
            && call.resource.classes.is_high_impact();
        let forbidden = exfiltration || evaluation_keys;
        if forbidden {
            prop_assert!(matches!(decision, Decision::Deny(_)), "{decision:?}");
        }
        if let Decision::Allow(permit) = &decision {
            prop_assert!(!forbidden);
            prop_assert!(!permit.rules().is_empty());
        }
    }
}

// ---- Garbage in the arguments ------------------------------------------------

fn json_strategy() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| json!(n)),
        "[ -~]{0,12}".prop_map(Value::String),
        Just(json!({ "__extn": { "fn": "decimal", "arg": "1.5" } })),
        Just(json!({ "__entity": { "type": "Tatarus::Agent", "id": "x" } })),
    ];
    leaf.prop_recursive(4, 48, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..5).prop_map(Value::Array),
            prop::collection::btree_map("[a-z_]{1,10}", inner, 0..5)
                .prop_map(|map| Value::Object(map.into_iter().collect())),
            prop::collection::btree_map(
                prop_oneof![Just("amount_usd".to_owned()), Just("note".to_owned())],
                Just(json!("x")),
                0..3
            )
            .prop_map(|map| Value::Object(map.into_iter().collect())),
        ]
    })
}

proptest! {
    #![proptest_config(config(300))]

    /// Arguments of any shape never make `evaluate` panic, and a request is
    /// allowed only when every argument name is one the schema declares.
    #[test]
    fn arbitrary_arguments_never_panic_and_only_declared_ones_pass(
        arguments in json_strategy(),
        zones in json_strategy(),
    ) {
        let mut call = input();
        call.context.input = arguments.clone();
        call.context.arg_zones = zones;
        let decision = evaluate(&STORE, &call);
        if let Decision::Allow(_) = decision {
            let declared: BTreeSet<&str> = ["amount_usd", "note", "dry_run"].into();
            let Value::Object(members) = &arguments else {
                return Err(TestCaseError::fail("allowed with arguments that are not an object"));
            };
            prop_assert!(members.keys().all(|key| declared.contains(key.as_str())));
        }
    }
}

// ---- A forbid added to a bundle never lets anything through ------------------

/// Pieces of a team bundle that the property below combines.
const TEAM_PIECES: [&str; 5] = [
    r#"@id("use-finance-tools") permit (principal, action, resource) when { resource.namespace == "finance" };"#,
    r#"@id("refunds-over-500") @effect("require_approval") @approvers("self")
       forbid (principal, action == Tatarus::Action::"tools/call", resource)
       when { if context.input has amount_usd then context.input.amount_usd.greaterThan(decimal("500.0000")) else true }
       unless { context.approved_rules.contains("finance::refunds-over-500") };"#,
    r#"@id("dry-run-only") forbid (principal, action, resource)
       when { if context.input has dry_run then context.input.dry_run == false else true };"#,
    r#"@id("no-tainted") forbid (principal, action, resource) when { context.tree.untrusted_content };"#,
    r#"@id("small-only") permit (principal, action == Tatarus::Action::"tools/call", resource)
       when { if context.input has amount_usd then context.input.amount_usd.lessThan(decimal("100.0000")) else false };"#,
];

/// The forbids that get added. The last one fails every time it is evaluated
/// for a request whose `hops_left` is at least 1.
const EXTRA_FORBIDS: [&str; 6] = [
    r#"@id("extra") forbid (principal, action, resource) when { context.tree.sensitive_data };"#,
    r#"@id("extra") forbid (principal, action, resource)
       when { if context.input has amount_usd then context.input.amount_usd.greaterThan(decimal("600.0000")) else true };"#,
    r#"@id("extra") forbid (principal, action, resource) when { context.key_custody == "evaluation" };"#,
    r#"@id("extra") @effect("require_approval") @approvers("self")
       forbid (principal, action, resource) when { resource.high_impact }
       unless { context.approved_rules.contains("OWNER::extra") };"#,
    r#"@id("extra") forbid (principal, action, resource) when { context.hops_left + 9223372036854775807 > 0 };"#,
    r#"@id("extra") forbid (principal, action, resource) when { context.hops_left >= 0 };"#,
];

proptest! {
    #![proptest_config(config(150))]

    /// Adding a forbid, plain, approval or failing, to the floor or to a team
    /// never turns a deny into an allow, and an allow after the addition was
    /// an allow before it.
    #[test]
    fn adding_a_forbid_never_turns_a_deny_into_an_allow(
        pieces in 0_u8..(1 << TEAM_PIECES.len()),
        extra in 0_usize..EXTRA_FORBIDS.len(),
        in_floor in any::<bool>(),
        call in request_strategy(),
    ) {
        let team: String = TEAM_PIECES
            .iter()
            .enumerate()
            .filter(|(i, _)| pieces & (1 << i) != 0)
            .map(|(_, piece)| *piece)
            .collect::<Vec<_>>()
            .join("\n");
        let owner = if in_floor { "platform" } else { "finance" };
        let extra = EXTRA_FORBIDS[extra].replace("OWNER", owner);

        let schema = schema();
        let build = |floor: &str, team: &str| {
            let floor = PlatformFloor::load(&source(&schema, floor, 1)).unwrap();
            let finance = TeamPolicy::load(namespace("finance"), &source(&schema, team, 2)).unwrap();
            let support = TeamPolicy::load(namespace("support"), &source(&schema, SUPPORT, 3)).unwrap();
            PolicyStore::new(common::trust_domain(), floor, [finance, support]).unwrap()
        };
        let before = build(FLOOR, &team);
        let after = if in_floor {
            build(&format!("{FLOOR}\n{extra}"), &team)
        } else {
            build(FLOOR, &format!("{team}\n{extra}"))
        };

        let (b, a) = (evaluate(&before, &call), evaluate(&after, &call));
        prop_assert!(!(rank(&b) == 2 && rank(&a) != 2), "before {b:?}\nafter {a:?}");
        prop_assert!(!(rank(&a) == 0 && rank(&b) != 0), "before {b:?}\nafter {a:?}");
    }
}

// ---- An approval never turns an allow into a deny ----------------------------

proptest! {
    #![proptest_config(config(400))]

    /// For a bundle that passes lint, adding one verified approval to the
    /// request never makes the decision more restrictive. A deny stays a
    /// deny, because no approval is read by anything but the rule it belongs
    /// to, and the second evaluation that decides whether to ask anybody
    /// assumes every hold approved already.
    #[test]
    fn adding_an_approved_rule_never_turns_an_allow_into_a_deny(
        call in request_strategy(),
        mask in prop::collection::vec(any::<bool>(), CANDIDATES.len()),
        added in 0_usize..CANDIDATES.len(),
    ) {
        let rules = |mask: &[bool]| -> Vec<RuleId> {
            CANDIDATES
                .iter()
                .zip(mask)
                .filter(|(_, on)| **on)
                .map(|(id, _)| rule(id))
                .collect()
        };
        let mut with = mask.clone();
        if let Some(slot) = with.get_mut(added) {
            *slot = true;
        }

        let mut small = call.clone();
        small.context.approved_rules = VerifiedApprovals::from_verified_assertions(rules(&mask));
        let mut large = call;
        large.context.approved_rules = VerifiedApprovals::from_verified_assertions(rules(&with));

        let (before, after) = (evaluate(&STORE, &small), evaluate(&STORE, &large));
        prop_assert!(rank(&after) <= rank(&before), "before {before:?}\nafter {after:?}");
        if rank(&before) == 2 {
            prop_assert_eq!(rank(&after), 2);
        }
    }
}

#[test]
fn the_generated_requests_reach_every_kind_of_decision() {
    // A property that holds because its generator never reaches the
    // interesting cases proves nothing. This counts what the generator
    // produces, with the seed the properties use.
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::{RngAlgorithm, TestRng, TestRunner};

    let mut runner = TestRunner::new_with_rng(
        config(1),
        TestRng::from_seed(RngAlgorithm::default(), &[7; 32]),
    );
    let strategy = request_strategy();
    let (mut allowed, mut held, mut denied, mut floor_forbidden, mut errors) = (0, 0, 0, 0, 0);
    for _ in 0..600 {
        let call = strategy.new_tree(&mut runner).unwrap().current();
        let forbidden = call.context.tree.effective().is_exfiltration_risk()
            || (call.context.key_custody == KeyCustody::Evaluation
                && call.resource.classes.is_high_impact());
        match evaluate(&STORE, &call) {
            Decision::Allow(_) => allowed += 1,
            Decision::RequireApproval(_) => held += 1,
            Decision::Deny(denial) => {
                denied += 1;
                floor_forbidden += usize::from(forbidden);
                errors += usize::from(denial.reason() == tatarus_core::Reason::PolicyError);
            }
        }
    }
    println!(
        "allowed {allowed}, held {held}, denied {denied} (floor {floor_forbidden}, errors {errors})"
    );
    for (what, count) in [
        ("allowed", allowed),
        ("held", held),
        ("denied", denied),
        ("denied by the floor", floor_forbidden),
        ("denied with policy_error", errors),
    ] {
        assert!(count >= 20, "only {count} requests were {what}");
    }
}
