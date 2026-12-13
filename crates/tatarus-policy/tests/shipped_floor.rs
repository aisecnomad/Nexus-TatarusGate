//! The platform floor that ships with Release 1a (ADR 0027): it loads
//! strictly on the base schema and on a deployment schema, it carries no
//! permit, and each of its rules decides the case it is written for and no
//! other.

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use common::{
    PERMIT_REFUNDS, approved, classes, expect_allow, expect_deny, expect_holds, held_rules, input,
    rule, schema, source, store,
};
use tatarus_core::{ActionClass, Effect, EnforcementMode, KeyCustody, TaintFlags, TaintView};
use tatarus_policy::{
    ApproverCount, Approvers, BASE_SCHEMA, BundleOwner, CodeMode, DecisionInput, DenialDetail,
    PlatformFloor, PolicySchema, RELEASE_1A_FLOOR, evaluate, lint,
};

/// The floor with a team that permits the refund tool, so a call the floor
/// does not stop is allowed and the floor's effect shows alone.
fn finance_store() -> tatarus_policy::PolicyStore {
    store(RELEASE_1A_FLOOR, &[("finance", PERMIT_REFUNDS)])
}

// Simulated grant facts for the independent floor cases.
fn covered_grant() -> tatarus_policy::GrantContext {
    tatarus_policy::GrantContext {
        digest: Some(tatarus_crypto::sha256(b"verified grant")),
        clauses: std::collections::BTreeSet::from([r#"{"argument":"amount_usd","bound":"unbounded","selector":{"class":"financial_transaction"}}"#.to_owned()]),
        covered: true,
    }
}

/// The refund call in a state the floor lets through to its holds: gateway
/// mode, hardware keys and the high-assurance proof.
fn qualified() -> DecisionInput {
    let mut call = input();
    call.context.high_assurance = true;
    call.context.task_grant = covered_grant();
    call
}

#[test]
fn shipped_text_is_the_file_in_the_crate() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/floor/release-1a.cedar");
    let on_disk = std::fs::read_to_string(path).unwrap();
    assert_eq!(RELEASE_1A_FLOOR, on_disk);
}

#[test]
fn loads_strictly_on_the_base_schema_and_on_a_deployment_schema() {
    let base = PolicySchema::parse(BASE_SCHEMA).unwrap();
    PlatformFloor::load(&source(&base, RELEASE_1A_FLOOR, 1)).expect("base schema");
    let deployment = schema();
    PlatformFloor::load(&source(&deployment, RELEASE_1A_FLOOR, 1)).expect("deployment schema");
}

#[test]
fn lint_reports_nothing() {
    let deployment = schema();
    let findings = lint(
        &BundleOwner::Platform,
        &source(&deployment, RELEASE_1A_FLOOR, 1),
    );
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn text_carries_forbids_and_holds_only() {
    // A permit in the floor would be refused by `PlatformFloor::load`, so
    // this is the same fact read from the text: the floor cannot widen.
    assert!(!RELEASE_1A_FLOOR.contains("\npermit"));
    assert!(!RELEASE_1A_FLOOR.contains(" permit (") && !RELEASE_1A_FLOOR.contains("\tpermit"));
}

#[test]
fn every_rule_is_named_and_every_hold_names_itself_in_its_unless() {
    let ids: Vec<&str> = RELEASE_1A_FLOOR
        .lines()
        .filter_map(|l| l.trim().strip_prefix("@id(\""))
        .map(|rest| rest.trim_end_matches("\")"))
        .collect();
    assert_eq!(
        ids,
        [
            "gateway-mode-only",
            "no-code-execution",
            "high-impact-needs-hardware-keys",
            "high-impact-needs-high-assurance",
            "financial-transaction-needs-approval",
            "destructive-needs-approval",
            "production-write-needs-approval",
            "tainted-sink-needs-approval",
            "outside-task-needs-approval",
        ]
    );
    for id in ids.iter().filter(|id| id.ends_with("-needs-approval")) {
        let marker = format!("context.approved_rules.contains(\"platform::{id}\")");
        assert!(
            RELEASE_1A_FLOOR.contains(&marker),
            "{id} does not release itself"
        );
    }
}

// ---- forbids ----

#[test]
fn a_call_outside_gateway_mode_is_forbidden_before_anything_else() {
    for mode in [
        EnforcementMode::BoundarySidecar,
        EnforcementMode::CooperativeSidecar,
        EnforcementMode::Middleware,
        EnforcementMode::ToolHook,
    ] {
        let mut call = qualified();
        call.context.mode = mode;
        let denial = expect_deny(evaluate(&finance_store(), &call));
        assert_eq!(denial.detail(), &DenialDetail::Forbidden);
        assert_eq!(
            denial.deciding_rule(),
            Some(&rule("platform::gateway-mode-only")),
            "{mode:?}"
        );
    }
}

#[test]
fn code_execution_is_forbidden_even_when_approved() {
    let mut call = qualified();
    call.resource.classes = classes(&[ActionClass::CodeExecution]);
    call.context.approved_rules = approved(&[
        "platform::financial-transaction-needs-approval",
        "platform::destructive-needs-approval",
    ]);
    let denial = expect_deny(evaluate(&finance_store(), &call));
    assert_eq!(
        denial.deciding_rule(),
        Some(&rule("platform::no-code-execution"))
    );
}

#[test]
fn a_high_impact_call_on_evaluation_keys_is_forbidden() {
    let mut call = qualified();
    call.context.key_custody = KeyCustody::Evaluation;
    let denial = expect_deny(evaluate(&finance_store(), &call));
    assert_eq!(
        denial.deciding_rule(),
        Some(&rule("platform::high-impact-needs-hardware-keys"))
    );
}

#[test]
fn a_high_impact_call_without_the_high_assurance_proof_is_forbidden() {
    let call = input();
    assert!(!call.context.high_assurance);
    let denial = expect_deny(evaluate(&finance_store(), &call));
    assert_eq!(
        denial.deciding_rule(),
        Some(&rule("platform::high-impact-needs-high-assurance"))
    );
}

#[test]
fn an_internal_record_write_needs_neither_hardware_keys_nor_the_proof() {
    let mut call = input();
    call.resource.classes = classes(&[ActionClass::InternalRecord]);
    call.context.key_custody = KeyCustody::Evaluation;
    call.context.task_grant = covered_grant();
    call.context.high_assurance = false;
    let permit = expect_allow(evaluate(&finance_store(), &call));
    assert_eq!(permit.rules(), [rule("finance::allow-refunds")]);
}

// ---- holds ----

#[test]
fn a_financial_transaction_is_held_for_the_user_until_approved() {
    let holds = expect_holds(evaluate(&finance_store(), &qualified()));
    assert_eq!(
        held_rules(&holds),
        ["platform::financial-transaction-needs-approval"]
    );

    let mut call = qualified();
    call.context.approved_rules = approved(&["platform::financial-transaction-needs-approval"]);
    expect_allow(evaluate(&finance_store(), &call));
}

#[test]
fn an_approval_of_another_rule_does_not_release_the_hold() {
    let mut call = qualified();
    call.context.approved_rules = approved(&[
        "finance::financial-transaction-needs-approval",
        "platform::destructive-needs-approval",
    ]);
    let holds = expect_holds(evaluate(&finance_store(), &call));
    assert_eq!(
        held_rules(&holds),
        ["platform::financial-transaction-needs-approval"]
    );
}

#[test]
fn a_destructive_call_is_held_whatever_its_class() {
    let mut call = qualified();
    call.resource.classes = classes(&[ActionClass::InternalRecord]);
    call.resource.effect = Effect::Destructive;
    let holds = expect_holds(evaluate(&finance_store(), &call));
    assert_eq!(held_rules(&holds), ["platform::destructive-needs-approval"]);
}

#[test]
fn a_production_write_is_held_and_a_production_read_is_not() {
    for class in [
        ActionClass::ProductionDatabase,
        ActionClass::ProductionFilesystem,
    ] {
        let mut call = qualified();
        call.resource.classes = classes(&[class]);
        call.resource.effect = Effect::Additive;
        let holds = expect_holds(evaluate(&finance_store(), &call));
        assert_eq!(
            held_rules(&holds),
            ["platform::production-write-needs-approval"],
            "{class:?}"
        );

        call.resource.effect = Effect::ReadOnly;
        expect_allow(evaluate(&finance_store(), &call));
    }
}

#[test]
fn a_sink_call_is_held_on_a_sensitive_tree_with_untrusted_or_assumed_content() {
    let mut call = qualified();
    call.resource.classes = classes(&[ActionClass::ExternalSink]);

    // A clean, known tree: not held by the taint rule.
    call.context.tree = TaintView::Known(TaintFlags::CLEAN);
    expect_allow(evaluate(&finance_store(), &call));

    // Sensitive data alone, nothing untrusted: not held by the taint rule.
    call.context.tree = TaintView::Known(TaintFlags {
        untrusted_content: false,
        sensitive_data: true,
    });
    expect_allow(evaluate(&finance_store(), &call));

    // Untrusted content alone, nothing sensitive: not held by the taint rule.
    call.context.tree = TaintView::Known(TaintFlags {
        untrusted_content: true,
        sensitive_data: false,
    });
    expect_allow(evaluate(&finance_store(), &call));

    // Both flags: held.
    call.context.tree = TaintView::Known(TaintFlags::ALL);
    let holds = expect_holds(evaluate(&finance_store(), &call));
    assert_eq!(
        held_rules(&holds),
        ["platform::tainted-sink-needs-approval"]
    );

    // No live taint in Release 1a: the view is assumed or unknown, both read
    // as fully tainted, and the call is held.
    for view in [TaintView::Assumed, TaintView::Unknown] {
        call.context.tree = view;
        let holds = expect_holds(evaluate(&finance_store(), &call));
        assert_eq!(
            held_rules(&holds),
            ["platform::tainted-sink-needs-approval"],
            "{view:?}"
        );
    }
}

#[test]
fn every_hold_asks_the_user_alone_in_entry_mode() {
    // The approval contract of each shipped hold, as the evaluator reads it
    // from the rule's annotations: the user in `sub` approves, one approver,
    // and the code is entered rather than compared. A rule whose
    // `@approvers` or `@code_mode` annotation is dropped or changed fails
    // here, not only in the text check above.
    let financial = qualified();

    let mut destructive = qualified();
    destructive.resource.classes = classes(&[ActionClass::InternalRecord]);
    destructive.resource.effect = Effect::Destructive;

    let mut production_write = qualified();
    production_write.resource.classes = classes(&[ActionClass::ProductionDatabase]);
    production_write.resource.effect = Effect::Additive;

    let mut tainted_sink = qualified();
    tainted_sink.resource.classes = classes(&[ActionClass::ExternalSink]);
    tainted_sink.context.tree = TaintView::Known(TaintFlags::ALL);

    for (call, id) in [
        (financial, "platform::financial-transaction-needs-approval"),
        (destructive, "platform::destructive-needs-approval"),
        (
            production_write,
            "platform::production-write-needs-approval",
        ),
        (tainted_sink, "platform::tainted-sink-needs-approval"),
    ] {
        let holds = expect_holds(evaluate(&finance_store(), &call));
        assert_eq!(holds.count(), 1, "{id}");
        let hold = holds.first();
        assert_eq!(hold.rule(), &rule(id));
        assert_eq!(hold.approvers(), &Approvers::SelfUser, "{id}");
        assert_eq!(hold.approver_count(), ApproverCount::One, "{id}");
        assert_eq!(hold.code_mode(), CodeMode::Entry, "{id}");
    }
}

#[test]
fn several_holds_are_reported_together_and_released_together() {
    let mut call = qualified();
    call.resource.classes =
        classes(&[ActionClass::FinancialTransaction, ActionClass::ExternalSink]);
    call.resource.effect = Effect::Destructive;
    call.context.tree = TaintView::Unknown;
    let holds = expect_holds(evaluate(&finance_store(), &call));
    let mut held = held_rules(&holds);
    held.sort_unstable();
    assert_eq!(
        held,
        [
            "platform::destructive-needs-approval",
            "platform::financial-transaction-needs-approval",
            "platform::tainted-sink-needs-approval",
        ]
    );

    call.context.approved_rules = approved(&[
        "platform::destructive-needs-approval",
        "platform::financial-transaction-needs-approval",
    ]);
    let holds = expect_holds(evaluate(&finance_store(), &call));
    assert_eq!(
        held_rules(&holds),
        ["platform::tainted-sink-needs-approval"]
    );

    call.context.approved_rules = approved(&[
        "platform::destructive-needs-approval",
        "platform::financial-transaction-needs-approval",
        "platform::tainted-sink-needs-approval",
    ]);
    expect_allow(evaluate(&finance_store(), &call));
}

#[test]
fn a_team_cannot_lift_a_floor_hold_but_can_add_to_it() {
    // A team permit, however wide, never removes a floor hold. (The loader
    // refuses an unscoped permit outright, so this one is as wide as a team
    // can write.)
    let wide_permit = r#"
        @id("allow-everything-in-finance")
        permit (principal, action, resource)
        when { resource.namespace == "finance" };
    "#;
    let holds = expect_holds(evaluate(
        &store(RELEASE_1A_FLOOR, &[("finance", wide_permit)]),
        &qualified(),
    ));
    assert_eq!(
        held_rules(&holds),
        ["platform::financial-transaction-needs-approval"]
    );

    // A team hold stacks on the floor's.
    let team = format!("{PERMIT_REFUNDS}{}", common::HOLD_OVER_500);
    let mut call = common::refund("750.0000");
    call.context.high_assurance = true;
    call.context.task_grant = covered_grant();
    let holds = expect_holds(evaluate(
        &store(RELEASE_1A_FLOOR, &[("finance", &team)]),
        &call,
    ));
    let mut held = held_rules(&holds);
    held.sort_unstable();
    assert_eq!(
        held,
        [
            "finance::refunds-over-500",
            "platform::financial-transaction-needs-approval",
        ]
    );
}

#[test]
fn without_a_team_permit_nothing_is_allowed() {
    let empty_team = store(RELEASE_1A_FLOOR, &[("finance", "")]);
    let mut call = qualified();
    call.resource.classes = classes(&[ActionClass::InternalRecord]);
    let denial = expect_deny(evaluate(&empty_team, &call));
    assert_eq!(denial.deciding_rule(), None);
}

#[test]
fn the_task_floor_holds_a_write_without_authority_and_a_read_outside_a_matching_clause() {
    let store = finance_store();
    let mut call = qualified();
    call.resource.classes = classes(&[ActionClass::InternalRecord]);
    call.context.task_grant = Default::default();
    let holds = expect_holds(evaluate(&store, &call));
    assert_eq!(
        held_rules(&holds),
        ["platform::outside-task-needs-approval"]
    );
    call.context.approved_rules = approved(&["platform::outside-task-needs-approval"]);
    expect_allow(evaluate(&store, &call));
    call.context.approved_rules = approved(&[]);
    call.resource.effect = Effect::ReadOnly;
    expect_allow(evaluate(&store, &call));
    call.context.task_grant = covered_grant();
    call.context.task_grant.covered = false;
    let holds = expect_holds(evaluate(&store, &call));
    assert_eq!(
        held_rules(&holds),
        ["platform::outside-task-needs-approval"]
    );
}
