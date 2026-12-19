//! The decision table of the evaluator: one test per row.
//!
//! Architecture specification, "How the stages compose".

// Clippy's allowances for `unwrap`, `expect` and `panic` apply to code under
// `cfg(test)`. An integration test crate is built with that cfg, and this line
// tells clippy so for the helper functions that are not themselves `#[test]`.
#![cfg(test)]

mod common;

use common::{
    HOLD_OVER_500, PERMIT_REFUNDS, approved, classes, expect_allow, expect_deny, expect_holds,
    held_rules, input, namespace, refund, rule, schema, source, store,
};
use serde_json::json;
use tatarus_core::{
    ActionClass, BackendName, Effect, GroupName, Reason, SpiffeId, Subject, TaintView, ToolName,
};
use tatarus_policy::{
    ApproverCount, Approvers, BASE_SCHEMA, BundleOwner, BundleVersion, CodeMode, Decision,
    DenialDetail, PlatformFloor, PolicyAction, PolicySchema, PolicyStore, StageKind, StoreError,
    TeamPolicy, evaluate, explain,
};

const HOLD_SELF: &str = r#"
    @id("confirm-with-user")
    @effect("require_approval")
    @approvers("self")
    forbid (principal, action == Tatarus::Action::"tools/call", resource)
    when { resource.name == "issue_refund" }
    unless { context.approved_rules.contains("finance::confirm-with-user") };
"#;

const FORBID_EVALUATION_KEYS: &str = r#"
    @id("no-evaluation-keys")
    forbid (principal, action, resource)
    when { context.key_custody == "evaluation" && resource.high_impact };
"#;

fn finance_store(team: &str) -> PolicyStore {
    store("", &[("finance", team)])
}

#[test]
fn no_bundle_for_the_principals_namespace_is_a_deny() {
    let store = store("", &[]);
    let decision = evaluate(&store, &input());
    assert!(explain(&decision).passes.is_empty());
    let denial = expect_deny(decision);
    assert_eq!(denial.reason(), Reason::PolicyDenied);
    assert_eq!(
        denial.detail(),
        &DenialDetail::NoBundle {
            namespace: namespace("finance")
        }
    );
    assert_eq!(denial.deciding_rule(), None);
}

#[test]
fn an_empty_bundle_is_a_deny_because_no_permit_matches() {
    let denial = expect_deny(evaluate(&finance_store(""), &input()));
    assert_eq!(denial.reason(), Reason::PolicyDenied);
    assert_eq!(
        denial.detail(),
        &DenialDetail::NoPermit {
            namespace: namespace("finance")
        }
    );
}

#[test]
fn a_matching_permit_alone_is_an_allow() {
    let call = input();
    let permit = expect_allow(evaluate(&finance_store(PERMIT_REFUNDS), &call));
    assert_eq!(permit.rules(), [rule("finance::allow-refunds")]);
    assert_eq!(permit.principal(), &call.principal.id);
    assert_eq!(permit.action(), PolicyAction::ToolsCall);
    assert_eq!(permit.backend().as_str(), "erp");
    assert_eq!(permit.tool().as_str(), "issue_refund");
    assert_eq!(permit.floor_version(), BundleVersion(1));
    assert_eq!(
        permit.team_versions(),
        [(namespace("finance"), BundleVersion(2))]
    );
}

#[test]
fn a_permit_that_does_not_match_is_a_deny() {
    let mut call = input();
    call.resource.name = ToolName::parse("delete_ledger").unwrap();
    let denial = expect_deny(evaluate(&finance_store(PERMIT_REFUNDS), &call));
    assert_eq!(denial.reason(), Reason::PolicyDenied);
    assert!(matches!(denial.detail(), DenialDetail::NoPermit { .. }));
}

#[test]
fn a_permit_for_tools_call_does_not_permit_tools_list() {
    let mut call = input();
    call.action = PolicyAction::ToolsList;
    let store = finance_store(PERMIT_REFUNDS);
    assert!(matches!(
        expect_deny(evaluate(&store, &call)).detail(),
        DenialDetail::NoPermit { .. }
    ));

    let listing = r#"
        @id("list-all")
        permit (principal, action == Tatarus::Action::"tools/list", resource);
    "#;
    let permit = expect_allow(evaluate(&finance_store(listing), &call));
    assert_eq!(permit.action(), PolicyAction::ToolsList);
}

#[test]
fn a_tools_list_request_with_arguments_is_refused() {
    let listing = r#"
        @id("list-all")
        permit (principal, action == Tatarus::Action::"tools/list", resource);
    "#;
    let store = finance_store(listing);
    let mut with_input = input();
    with_input.action = PolicyAction::ToolsList;
    with_input.context.input = serde_json::json!({ "amount_usd": 1 });
    assert_eq!(
        expect_deny(evaluate(&store, &with_input)).detail(),
        &DenialDetail::RequestInvalid(tatarus_policy::RequestFault::Schema)
    );
    let mut with_zone = input();
    with_zone.action = PolicyAction::ToolsList;
    with_zone.context.arg_zones = serde_json::json!({ "amount_usd": 1 });
    assert_eq!(
        expect_deny(evaluate(&store, &with_zone)).detail(),
        &DenialDetail::RequestInvalid(tatarus_policy::RequestFault::Schema)
    );
}

#[test]
fn a_permit_and_a_plain_forbid_is_a_deny_that_names_the_forbid() {
    let team = format!("{PERMIT_REFUNDS}{FORBID_EVALUATION_KEYS}");
    let mut call = input();
    call.context.key_custody = tatarus_core::KeyCustody::Evaluation;
    let denial = expect_deny(evaluate(&finance_store(&team), &call));
    assert_eq!(denial.reason(), Reason::PolicyDenied);
    assert_eq!(denial.detail(), &DenialDetail::Forbidden);
    assert_eq!(
        denial.deciding_rule(),
        Some(&rule("finance::no-evaluation-keys"))
    );

    // The same bundle allows the call once the forbid's condition is false.
    expect_allow(evaluate(&finance_store(&team), &input()));
}

#[test]
fn an_unapproved_approval_rule_is_require_approval() {
    let team = format!("{PERMIT_REFUNDS}{HOLD_OVER_500}");
    let holds = expect_holds(evaluate(&finance_store(&team), &refund("500.0100")));
    assert_eq!(holds.count(), 1);
    assert!(holds.contains(&rule("finance::refunds-over-500")));
    let hold = holds.first();
    assert_eq!(hold.rule(), &rule("finance::refunds-over-500"));
    assert_eq!(
        hold.approvers(),
        &Approvers::Group {
            group: GroupName::parse("finance-leads").unwrap(),
            rota: GroupName::parse("finance-oncall").unwrap(),
        }
    );
    assert_eq!(hold.rota().unwrap().as_str(), "finance-oncall");
    assert_eq!(hold.approver_count(), ApproverCount::One);
}

#[test]
fn an_approval_rule_whose_condition_is_false_does_not_hold() {
    let team = format!("{PERMIT_REFUNDS}{HOLD_OVER_500}");
    expect_allow(evaluate(&finance_store(&team), &refund("500.0000")));
}

#[test]
fn an_approved_approval_rule_is_an_allow() {
    let team = format!("{PERMIT_REFUNDS}{HOLD_OVER_500}");
    let mut call = refund("500.0100");
    call.context.approved_rules = approved(&["finance::refunds-over-500"]);
    let decision = evaluate(&finance_store(&team), &call);
    assert_eq!(explain(&decision).passes.len(), 1);
    expect_allow(decision);
}

#[test]
fn an_approval_for_a_different_rule_does_not_lift_the_hold() {
    let team = format!("{PERMIT_REFUNDS}{HOLD_OVER_500}{HOLD_SELF}");
    for other in [
        "finance::refunds-over-501",
        "finance::allow-refunds",
        "platform::refunds-over-500",
        "hr::refunds-over-500",
    ] {
        let mut call = refund("500.0100");
        call.context.approved_rules = approved(&[other, "finance::confirm-with-user"]);
        let holds = expect_holds(evaluate(&finance_store(&team), &call));
        assert_eq!(held_rules(&holds), ["finance::refunds-over-500"], "{other}");
    }
}

#[test]
fn two_approval_rules_with_one_approved_leave_the_other() {
    let team = format!("{PERMIT_REFUNDS}{HOLD_OVER_500}{HOLD_SELF}");
    let store = finance_store(&team);

    let both = expect_holds(evaluate(&store, &refund("900.0000")));
    assert_eq!(
        held_rules(&both),
        ["finance::confirm-with-user", "finance::refunds-over-500"]
    );
    assert_eq!(both.first().approvers(), &Approvers::SelfUser);
    assert_eq!(both.first().rota(), None);

    let mut call = refund("900.0000");
    call.context.approved_rules = approved(&["finance::refunds-over-500"]);
    let one = expect_holds(evaluate(&store, &call));
    assert_eq!(held_rules(&one), ["finance::confirm-with-user"]);

    call.context.approved_rules =
        approved(&["finance::refunds-over-500", "finance::confirm-with-user"]);
    expect_allow(evaluate(&store, &call));
}

#[test]
fn an_approval_rule_and_a_plain_forbid_is_a_deny_at_once() {
    let team = format!("{PERMIT_REFUNDS}{HOLD_OVER_500}{FORBID_EVALUATION_KEYS}");
    let mut call = refund("900.0000");
    call.context.key_custody = tatarus_core::KeyCustody::Evaluation;
    let decision = evaluate(&finance_store(&team), &call);
    // The first evaluation decides. Nobody is asked to approve a call that a
    // forbid refuses anyway.
    assert_eq!(explain(&decision).passes.len(), 1);
    let denial = expect_deny(decision);
    assert_eq!(denial.reason(), Reason::PolicyDenied);
    assert_eq!(
        denial.deciding_rule(),
        Some(&rule("finance::no-evaluation-keys"))
    );
}

#[test]
fn an_approval_rule_and_no_permit_is_a_deny_at_once() {
    let decision = evaluate(&finance_store(HOLD_OVER_500), &refund("900.0000"));
    assert_eq!(explain(&decision).passes.len(), 1);
    let denial = expect_deny(decision);
    assert_eq!(denial.reason(), Reason::PolicyDenied);
    assert!(matches!(denial.detail(), DenialDetail::NoPermit { .. }));
}

fn cross_namespace_call() -> tatarus_policy::DecisionInput {
    let mut call = input();
    call.principal.id = SpiffeId::parse("spiffe://prod.example/ns/support/sa/helpdesk").unwrap();
    call.principal.entry = BackendName::parse("helpdesk").unwrap();
    call
}

const SUPPORT_PERMIT: &str = r#"
    @id("use-finance-tools")
    permit (principal, action == Tatarus::Action::"tools/call", resource)
    when { resource.namespace == "finance" };
"#;

#[test]
fn a_cross_namespace_call_needs_a_permit_from_both_teams() {
    let call = cross_namespace_call();

    let both = store(
        "",
        &[("support", SUPPORT_PERMIT), ("finance", PERMIT_REFUNDS)],
    );
    let permit = expect_allow(evaluate(&both, &call));
    assert_eq!(
        permit.rules(),
        [
            rule("finance::allow-refunds"),
            rule("support::use-finance-tools")
        ]
    );
    assert_eq!(
        permit.team_versions(),
        [
            (namespace("support"), BundleVersion(2)),
            (namespace("finance"), BundleVersion(3))
        ]
    );

    let only_caller = store("", &[("support", SUPPORT_PERMIT), ("finance", "")]);
    assert_eq!(
        expect_deny(evaluate(&only_caller, &call)).detail(),
        &DenialDetail::NoPermit {
            namespace: namespace("finance")
        }
    );

    let only_owner = store("", &[("support", ""), ("finance", PERMIT_REFUNDS)]);
    assert_eq!(
        expect_deny(evaluate(&only_owner, &call)).detail(),
        &DenialDetail::NoPermit {
            namespace: namespace("support")
        }
    );
}

#[test]
fn a_cross_namespace_call_is_denied_when_either_team_has_no_bundle() {
    let call = cross_namespace_call();
    let no_owner = store("", &[("support", SUPPORT_PERMIT)]);
    assert_eq!(
        expect_deny(evaluate(&no_owner, &call)).detail(),
        &DenialDetail::NoBundle {
            namespace: namespace("finance")
        }
    );
    let no_caller = store("", &[("finance", PERMIT_REFUNDS)]);
    assert_eq!(
        expect_deny(evaluate(&no_caller, &call)).detail(),
        &DenialDetail::NoBundle {
            namespace: namespace("support")
        }
    );
}

#[test]
fn a_forbid_or_hold_of_either_team_applies_to_a_cross_namespace_call() {
    let call = cross_namespace_call();
    let owner_forbids = format!(
        r#"{PERMIT_REFUNDS}
        @id("finance-agents-only")
        forbid (principal, action, resource) when {{ principal.namespace != "finance" }};"#
    );
    let store_a = store(
        "",
        &[("support", SUPPORT_PERMIT), ("finance", &owner_forbids)],
    );
    assert_eq!(
        expect_deny(evaluate(&store_a, &call)).deciding_rule(),
        Some(&rule("finance::finance-agents-only"))
    );

    let caller_holds = format!(
        r#"{SUPPORT_PERMIT}
        @id("ask-first") @effect("require_approval") @approvers("self")
        forbid (principal, action, resource) when {{ resource.high_impact }}
        unless {{ context.approved_rules.contains("support::ask-first") }};"#
    );
    let owner_holds = format!("{PERMIT_REFUNDS}{HOLD_OVER_500}");
    let store_b = store("", &[("support", &caller_holds), ("finance", &owner_holds)]);
    let holds = expect_holds(evaluate(&store_b, &call));
    assert_eq!(
        held_rules(&holds),
        ["finance::refunds-over-500", "support::ask-first"]
    );
}

#[test]
fn a_floor_forbid_beats_a_team_permit() {
    let floor = r#"
        @id("no-exfiltration")
        forbid (principal, action, resource)
        when { context.tree.untrusted_content && context.tree.sensitive_data };
    "#;
    let store = store(floor, &[("finance", PERMIT_REFUNDS)]);
    expect_allow(evaluate(&store, &input()));

    let mut call = input();
    call.context.tree = TaintView::Known(tatarus_core::TaintFlags::ALL);
    let denial = expect_deny(evaluate(&store, &call));
    assert_eq!(denial.reason(), Reason::PolicyDenied);
    assert_eq!(
        denial.deciding_rule(),
        Some(&rule("platform::no-exfiltration"))
    );

    // A tree whose taint record cannot be trusted is read as fully tainted.
    call.context.tree = TaintView::Unknown;
    let denial = expect_deny(evaluate(&store, &call));
    assert_eq!(
        denial.deciding_rule(),
        Some(&rule("platform::no-exfiltration"))
    );
}

#[test]
fn holds_of_the_floor_and_of_the_team_are_collected_together() {
    let floor = r#"
        @id("destructive-needs-approval")
        @effect("require_approval")
        @approvers("self")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when { resource.effect == "destructive" }
        unless { context.approved_rules.contains("platform::destructive-needs-approval") };
    "#;
    let team = format!("{PERMIT_REFUNDS}{HOLD_OVER_500}");
    let store = store(floor, &[("finance", &team)]);
    let mut call = refund("900.0000");
    call.resource.effect = Effect::Destructive;

    let decision = evaluate(&store, &call);
    let trace = explain(&decision);
    assert_eq!(trace.passes.len(), 2);
    assert_eq!(
        trace.passes[1].approved,
        [
            rule("finance::refunds-over-500"),
            rule("platform::destructive-needs-approval")
        ]
    );
    let holds = expect_holds(decision);
    assert_eq!(
        held_rules(&holds),
        [
            "finance::refunds-over-500",
            "platform::destructive-needs-approval"
        ]
    );

    // A team approval does not lift the floor's hold, and the reverse.
    call.context.approved_rules = approved(&["finance::refunds-over-500"]);
    let holds = expect_holds(evaluate(&store, &call));
    assert_eq!(held_rules(&holds), ["platform::destructive-needs-approval"]);
    call.context.approved_rules = approved(&["platform::destructive-needs-approval"]);
    let holds = expect_holds(evaluate(&store, &call));
    assert_eq!(held_rules(&holds), ["finance::refunds-over-500"]);
}

#[test]
fn an_approval_for_a_rule_that_does_not_hold_changes_nothing() {
    let team = format!("{PERMIT_REFUNDS}{HOLD_OVER_500}");
    let mut call = refund("10.0000");
    call.context.approved_rules = approved(&["finance::refunds-over-500", "hr::unknown"]);
    expect_allow(evaluate(&finance_store(&team), &call));
}

#[test]
fn a_principal_without_a_namespace_is_denied_as_an_error() {
    let mut call = input();
    call.principal.id = SpiffeId::parse("spiffe://prod.example/workload/refund-bot").unwrap();
    let decision = evaluate(&finance_store(PERMIT_REFUNDS), &call);
    assert!(explain(&decision).passes.is_empty());
    let denial = expect_deny(decision);
    assert_eq!(denial.reason(), Reason::PolicyError);
    assert_eq!(denial.detail(), &DenialDetail::PrincipalWithoutNamespace);
}

fn hold_mode(policy: &str, change: impl FnOnce(&mut tatarus_policy::DecisionInput)) -> CodeMode {
    let team = format!("{PERMIT_REFUNDS}{policy}");
    let mut call = input();
    change(&mut call);
    expect_holds(evaluate(&finance_store(&team), &call))
        .first()
        .code_mode()
}

#[test]
fn entry_mode_is_required_for_financial_destructive_and_two_approver_calls() {
    let internal = |call: &mut tatarus_policy::DecisionInput| {
        call.resource.classes = classes(&[ActionClass::InternalRecord]);
    };
    // An ordinary internal write keeps the mode the rule asks for.
    assert_eq!(hold_mode(HOLD_SELF, internal), CodeMode::Compare);
    let entry_rule = HOLD_SELF.replace(
        "@approvers(\"self\")",
        "@approvers(\"self\") @code_mode(\"entry\")",
    );
    assert_eq!(hold_mode(&entry_rule, internal), CodeMode::Entry);

    // A financial transaction.
    assert_eq!(hold_mode(HOLD_SELF, |_| {}), CodeMode::Entry);
    // A destructive call.
    assert_eq!(
        hold_mode(HOLD_SELF, |call| {
            internal(call);
            call.resource.effect = Effect::Destructive;
        }),
        CodeMode::Entry
    );
    // A second approver.
    let two = r#"
        @id("two") @effect("require_approval")
        @approvers("group:finance-leads") @rota("finance-oncall") @approver_count("2")
        forbid (principal, action, resource) when { resource.name == "issue_refund" }
        unless { context.approved_rules.contains("finance::two") };
    "#;
    assert_eq!(hold_mode(two, internal), CodeMode::Entry);
}

#[test]
fn derived_facts_follow_from_the_typed_input() {
    let team = format!(
        r#"{PERMIT_REFUNDS}
        @id("users-only") forbid (principal, action, resource) when {{ !context.sub_is_user }};
        @id("boundary-only") forbid (principal, action, resource) when {{ !context.boundary }};
        @id("own-agents-only") forbid (principal, action, resource)
          when {{ principal.namespace != "finance" || principal.entry != "refund-bot" }};
        @id("low-impact-only") forbid (principal, action, resource)
          when {{ !resource.high_impact && resource.classes.contains("internal_record") }};"#
    );
    let store = finance_store(&team);
    expect_allow(evaluate(&store, &input()));

    let mut service = input();
    service.context.sub = Subject::parse("spiffe://prod.example/ns/finance/sa/nightly").unwrap();
    assert_eq!(
        expect_deny(evaluate(&store, &service)).deciding_rule(),
        Some(&rule("finance::users-only"))
    );

    let mut hook = input();
    hook.context.mode = tatarus_core::EnforcementMode::ToolHook;
    assert_eq!(
        expect_deny(evaluate(&store, &hook)).deciding_rule(),
        Some(&rule("finance::boundary-only"))
    );

    let mut internal = input();
    internal.resource.classes = classes(&[ActionClass::InternalRecord]);
    assert_eq!(
        expect_deny(evaluate(&store, &internal)).deciding_rule(),
        Some(&rule("finance::low-impact-only"))
    );
}

#[test]
fn every_remaining_fact_of_the_request_reaches_policy_with_its_own_value() {
    // One forbid per fact, each true only for a value that differs from the
    // default request. If the evaluator wrote a constant for a fact, or the
    // value of another one, the rule for it would not fire.
    let team = format!(
        r#"{PERMIT_REFUNDS}
        @id("trust-tier") forbid (principal, action, resource) when {{ principal.trust_tier == 2 }};
        @id("autonomy") forbid (principal, action, resource) when {{ principal.autonomy_level == 5 }};
        @id("server-tier") forbid (principal, action, resource) when {{ resource.server_trust_tier == 3 }};
        @id("agentic") forbid (principal, action, resource) when {{ resource.agentic }};
        @id("mode") forbid (principal, action, resource) when {{ context.mode == "middleware" }};
        @id("assurance") forbid (principal, action, resource) when {{ context.high_assurance }};
        @id("scope") forbid (principal, action, resource) when {{ !context.scope.contains("ledger:write") }};
        @id("record-scope") forbid (principal, action, resource) when {{ !context.record_in_task_scope }};"#
    );
    let store = finance_store(&team);
    expect_allow(evaluate(&store, &input()));

    type Change = fn(&mut tatarus_policy::DecisionInput);
    let cases: [(&str, Change); 8] = [
        ("trust-tier", |call| {
            call.principal.trust_tier = tatarus_core::TrustTier::new(2).unwrap();
        }),
        ("autonomy", |call| {
            call.principal.autonomy_level = tatarus_core::AutonomyLevel::L5;
        }),
        ("server-tier", |call| {
            call.resource.server_trust_tier = tatarus_core::TrustTier::new(3).unwrap();
        }),
        ("agentic", |call| call.resource.agentic = true),
        ("mode", |call| {
            call.context.mode = tatarus_core::EnforcementMode::Middleware;
        }),
        ("assurance", |call| call.context.high_assurance = true),
        ("scope", |call| call.context.scope.clear()),
        ("record-scope", |call| {
            call.context.record_in_task_scope = false
        }),
    ];
    for (name, change) in cases {
        let mut call = input();
        change(&mut call);
        let denial = expect_deny(evaluate(&store, &call));
        assert_eq!(
            denial.deciding_rule(),
            Some(&rule(&format!("finance::{name}"))),
            "{name}"
        );
    }
}

#[test]
fn the_trace_lists_every_stage_with_its_rules_and_versions() {
    let floor = r#"
        @id("never") forbid (principal, action, resource) when { context.hops_left > 3 };
    "#;
    let team = format!("{PERMIT_REFUNDS}{HOLD_OVER_500}");
    let store = store(floor, &[("finance", &team)]);
    assert_eq!(store.floor_version(), BundleVersion(1));
    assert_eq!(
        store.team_version(&namespace("finance")),
        Some(BundleVersion(2))
    );
    assert_eq!(store.team_version(&namespace("hr")), None);

    let decision = evaluate(&store, &refund("900.0000"));
    let trace = explain(&decision);
    assert_eq!(trace.floor_version, BundleVersion(1));
    assert_eq!(
        trace.team_versions,
        [(namespace("finance"), BundleVersion(2))]
    );
    assert_eq!(trace.passes.len(), 2);

    let first = &trace.passes[0];
    assert!(first.approved.is_empty());
    let kinds: Vec<StageKind> = first.stages.iter().map(|stage| stage.kind).collect();
    assert_eq!(
        kinds,
        [
            StageKind::FloorForbids,
            StageKind::TeamForbids,
            StageKind::TeamPermits
        ]
    );
    assert_eq!(first.stages[0].owner, BundleOwner::Platform);
    assert_eq!(first.stages[0].version, BundleVersion(1));
    assert!(first.stages[0].satisfied.is_empty());
    assert_eq!(
        first.stages[1].owner,
        BundleOwner::Team(namespace("finance"))
    );
    assert_eq!(
        first.stages[1].satisfied,
        [rule("finance::refunds-over-500")]
    );
    assert_eq!(first.stages[2].satisfied, [rule("finance::allow-refunds")]);
    assert!(first.stages.iter().all(|stage| stage.errored.is_empty()));
    assert!(first.stages.iter().all(|stage| !stage.unexpected_response));

    let second = &trace.passes[1];
    assert_eq!(second.approved, [rule("finance::refunds-over-500")]);
    assert!(second.stages[1].satisfied.is_empty());
    assert_eq!(second.stages[2].satisfied, [rule("finance::allow-refunds")]);
    assert!(matches!(decision, Decision::RequireApproval(_)));

    // A cross-namespace call has five stages.
    let both = common::store(
        "",
        &[("support", SUPPORT_PERMIT), ("finance", PERMIT_REFUNDS)],
    );
    let decision = evaluate(&both, &cross_namespace_call());
    assert_eq!(explain(&decision).passes[0].stages.len(), 5);
}

#[test]
fn a_store_refuses_two_bundles_for_one_namespace() {
    let schema = schema();
    let floor = PlatformFloor::load(&source(&schema, "", 1)).unwrap();
    let a = TeamPolicy::load(namespace("finance"), &source(&schema, PERMIT_REFUNDS, 2)).unwrap();
    let b = TeamPolicy::load(namespace("finance"), &source(&schema, "", 3)).unwrap();
    assert_eq!(
        PolicyStore::new(common::trust_domain(), floor, [a, b]).unwrap_err(),
        StoreError::DuplicateTeam(namespace("finance"))
    );
}

#[test]
fn a_store_refuses_a_team_bundle_validated_against_another_schema() {
    let schema = schema();
    let base = PolicySchema::parse(BASE_SCHEMA).unwrap();
    let floor = PlatformFloor::load(&source(&schema, "", 1)).unwrap();
    let team = TeamPolicy::load(namespace("finance"), &source(&base, "", 2)).unwrap();
    assert_eq!(
        PolicyStore::new(common::trust_domain(), floor, [team]).unwrap_err(),
        StoreError::SchemaMismatch(namespace("finance"))
    );
    // The same schema text parsed twice is the same schema.
    let again = common::schema();
    let floor = PlatformFloor::load(&source(&schema, "", 1)).unwrap();
    let team = TeamPolicy::load(namespace("finance"), &source(&again, "", 2)).unwrap();
    assert!(PolicyStore::new(common::trust_domain(), floor, [team]).is_ok());
}

#[test]
fn arguments_are_readable_only_through_the_schema() {
    // Under the base schema no argument is declared, so a call that carries
    // one does not validate and is denied.
    let base = PolicySchema::parse(BASE_SCHEMA).unwrap();
    let floor = PlatformFloor::load(&source(&base, "", 1)).unwrap();
    let permit_all =
        r#"@id("all") permit (principal, action == Tatarus::Action::"tools/call", resource);"#;
    let team = TeamPolicy::load(namespace("finance"), &source(&base, permit_all, 2)).unwrap();
    let store = PolicyStore::new(common::trust_domain(), floor, [team]).unwrap();
    assert_eq!(store.schema().text(), BASE_SCHEMA);

    expect_allow(evaluate(&store, &input()));
    let mut call = input();
    call.context.input = json!({ "note": "hello" });
    assert_eq!(
        expect_deny(evaluate(&store, &call)).reason(),
        Reason::PolicyError
    );
}
