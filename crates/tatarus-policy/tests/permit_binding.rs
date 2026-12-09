//! A permit is bound to the request it was issued for, a hold that nobody can
//! resolve is a deny, and a principal of another trust domain is a deny.

// Clippy's allowances for `unwrap`, `expect` and `panic` apply to code under
// `cfg(test)`. An integration test crate is built with that cfg, and this line
// tells clippy so for the helper functions that are not themselves `#[test]`.
#![cfg(test)]

mod common;

use common::{
    HOLD_OVER_500, PERMIT_REFUNDS, decimal, expect_allow, expect_deny, expect_holds, input,
    namespace, refund, rule, schema, source, store, trust_domain,
};
use serde_json::{Value, json};
use tatarus_core::{
    ActionClass, EnforcementMode, KeyCustody, Reason, ScopeName, SpiffeId, Subject, TaintFlags,
    TaintView, ToolName, TrustDomain, TrustTier,
};
use tatarus_policy::{
    Approvers, DecisionInput, DenialDetail, PlatformFloor, PolicyAction, PolicyStore, RequestFault,
    RuleTaint, TeamPolicy, VerifiedApprovals, evaluate, evaluate_with_rule_taint, explain,
};

/// Permits every tool call and every listing of the ERP backend.
const PERMIT_ERP: &str = r#"
    @id("allow-erp")
    permit (principal, action, resource) when { resource.backend == "erp" };
"#;

// ---- A permit covers the request that was evaluated --------------------------

#[test]
fn a_permit_covers_the_input_it_was_issued_for() {
    let store = store("", &[("finance", PERMIT_REFUNDS)]);
    let call = refund("100.0000");
    let permit = expect_allow(evaluate(&store, &call));
    assert!(permit.covers(&call));
    // Evaluating again gives the same digest: it is a function of the input.
    let again = expect_allow(evaluate(&store, &call));
    assert_eq!(permit.input_digest(), again.input_digest());
}

#[test]
fn a_permit_for_one_amount_does_not_cover_a_different_amount() {
    let store = store("", &[("finance", PERMIT_REFUNDS)]);
    let permit = expect_allow(evaluate(&store, &refund("100.0000")));
    assert!(permit.covers(&refund("100.0000")));
    for other in ["100.0001", "50000.0000", "0.0000"] {
        assert!(!permit.covers(&refund(other)), "{other}");
    }
    // A call without the argument is another call as well.
    assert!(!permit.covers(&input()));
}

#[test]
fn a_tools_list_permit_does_not_cover_a_tools_call() {
    let store = store("", &[("finance", PERMIT_ERP)]);
    let mut list = input();
    list.action = PolicyAction::ToolsList;
    let permit = expect_allow(evaluate(&store, &list));
    assert_eq!(permit.action(), PolicyAction::ToolsList);
    assert!(permit.covers(&list));

    let call = input();
    assert!(!permit.covers(&call));
    // The other way round as well.
    let call_permit = expect_allow(evaluate(&store, &call));
    assert!(call_permit.covers(&call));
    assert!(!call_permit.covers(&list));
    assert_ne!(permit.input_digest(), call_permit.input_digest());
}

#[test]
fn the_order_of_object_members_does_not_change_what_a_permit_covers() {
    // The same arguments, with the members written in two orders at two
    // levels. The digest is taken over the canonical form (RFC 8785), which
    // sorts members, so both spellings are one request.
    let store = store("", &[("finance", PERMIT_REFUNDS)]);
    let one = |text: &str| -> Value { serde_json::from_str(text).unwrap() };
    let mut forwards = input();
    forwards.context.input = one(
        r#"{"amount_usd": {"__extn": {"fn": "decimal", "arg": "9.0000"}}, "note": "a", "dry_run": false}"#,
    );
    forwards.context.arg_zones = one(r#"{"amount_usd": 2, "note": 3, "dry_run": 1}"#);
    let mut backwards = input();
    backwards.context.input = one(
        r#"{"dry_run": false, "note": "a", "amount_usd": {"__extn": {"arg": "9.0000", "fn": "decimal"}}}"#,
    );
    backwards.context.arg_zones = one(r#"{"dry_run": 1, "note": 3, "amount_usd": 2}"#);

    let permit = expect_allow(evaluate(&store, &forwards));
    assert!(permit.covers(&backwards));
    // A different value in the same shape is still not covered.
    backwards.context.input = one(
        r#"{"dry_run": true, "note": "a", "amount_usd": {"__extn": {"arg": "9.0000", "fn": "decimal"}}}"#,
    );
    assert!(!permit.covers(&backwards));
}

/// A named change to one fact of a request.
type Change = (&'static str, Box<dyn Fn(&mut DecisionInput)>);

#[test]
fn a_permit_covers_only_the_input_for_every_fact_that_policy_reads() {
    let store = store("", &[("finance", PERMIT_REFUNDS)]);
    let base = refund("100.0000");
    let permit = expect_allow(evaluate(&store, &base));
    assert!(permit.covers(&base));

    let changes: Vec<Change> = vec![
        (
            "principal id",
            Box::new(|c| {
                c.principal.id =
                    SpiffeId::parse("spiffe://prod.example/ns/finance/sa/other-bot").unwrap();
            }),
        ),
        (
            "principal entry",
            Box::new(|c| {
                c.principal.entry = tatarus_core::BackendName::parse("other").unwrap();
            }),
        ),
        (
            "principal trust tier",
            Box::new(|c| c.principal.trust_tier = TrustTier::new(2).unwrap()),
        ),
        (
            "tool name",
            Box::new(|c| c.resource.name = ToolName::parse("issue_refund_all").unwrap()),
        ),
        (
            "tool backend",
            Box::new(|c| c.resource.backend = tatarus_core::BackendName::parse("erp2").unwrap()),
        ),
        (
            "tool classes",
            Box::new(|c| c.resource.classes = common::classes(&[ActionClass::InternalRecord])),
        ),
        ("tool agentic", Box::new(|c| c.resource.agentic = true)),
        (
            "sub",
            Box::new(|c| c.context.sub = Subject::parse("usr_0000000000000001").unwrap()),
        ),
        (
            "scope",
            Box::new(|c| {
                c.context
                    .scope
                    .insert(ScopeName::parse("ledger:admin").unwrap());
            }),
        ),
        (
            "taint",
            Box::new(|c| c.context.tree = TaintView::Known(TaintFlags::ALL)),
        ),
        (
            "arg zones",
            Box::new(|c| c.context.arg_zones = json!({ "amount_usd": 3 })),
        ),
        (
            "task scope",
            Box::new(|c| c.context.record_in_task_scope = false),
        ),
        (
            "mode",
            Box::new(|c| c.context.mode = EnforcementMode::Middleware),
        ),
        (
            "high assurance",
            Box::new(|c| c.context.high_assurance = true),
        ),
        ("hops", Box::new(|c| c.context.hops_left = 0)),
        (
            "key custody",
            Box::new(|c| c.context.key_custody = KeyCustody::Evaluation),
        ),
        (
            "approvals",
            Box::new(|c| {
                c.context.approved_rules =
                    VerifiedApprovals::from_verified_assertions([rule("finance::something")]);
            }),
        ),
    ];
    for (what, change) in changes {
        let mut changed = base.clone();
        change(&mut changed);
        assert!(!permit.covers(&changed), "{what}");
    }
}

#[test]
fn a_permit_records_what_it_covered() {
    let store = store("", &[("finance", PERMIT_REFUNDS)]);
    let mut call = refund("100.0000");
    call.context.tree = TaintView::Unknown;
    let permit = expect_allow(evaluate(&store, &call));
    assert_eq!(permit.principal(), &call.principal.id);
    assert_eq!(permit.action(), PolicyAction::ToolsCall);
    assert_eq!(permit.namespace(), &namespace("finance"));
    assert_eq!(permit.backend(), &call.resource.backend);
    assert_eq!(permit.tool(), &call.resource.name);
    assert_eq!(permit.arg_zones(), &json!({ "amount_usd": 2 }));
    // An unknown taint record was decided as fully tainted, and is recorded
    // as what it was decided as.
    assert_eq!(permit.taint(), TaintFlags::ALL);
    assert_eq!(
        permit.input_digest(),
        expect_allow(evaluate(&store, &call)).input_digest()
    );
    assert_eq!(permit.floor_version(), store.floor_version());
    assert_eq!(
        permit.team_versions(),
        &[(
            namespace("finance"),
            store.team_version(&namespace("finance")).unwrap()
        )]
    );
    assert!(permit.issued_under(&store));
}

#[test]
fn a_permit_for_one_request_does_not_cover_another_that_differs_in_a_recorded_fact() {
    // Each change touches one of the facts the permit records on its own,
    // beside the digest. `covers` refuses each of them.
    let store = store("", &[("finance", &format!("{PERMIT_REFUNDS}{PERMIT_ERP}"))]);
    let base = refund("100.0000");
    let permit = expect_allow(evaluate(&store, &base));
    assert!(permit.covers(&base));

    let changes: Vec<Change> = vec![
        (
            "principal",
            Box::new(|c| {
                c.principal.id =
                    SpiffeId::parse("spiffe://prod.example/ns/finance/sa/other-bot").unwrap();
            }),
        ),
        ("action", Box::new(|c| c.action = PolicyAction::ToolsList)),
        (
            "namespace",
            Box::new(|c| c.resource.namespace = namespace("support")),
        ),
        (
            "backend",
            Box::new(|c| c.resource.backend = tatarus_core::BackendName::parse("erp2").unwrap()),
        ),
        (
            "tool",
            Box::new(|c| c.resource.name = ToolName::parse("issue_credit").unwrap()),
        ),
        (
            "arg-zone record",
            Box::new(|c| c.context.arg_zones = json!({ "amount_usd": 1 })),
        ),
        (
            "taint",
            Box::new(|c| {
                c.context.tree = TaintView::Known(TaintFlags {
                    untrusted_content: false,
                    sensitive_data: true,
                });
            }),
        ),
        (
            "taint unknown",
            Box::new(|c| c.context.tree = TaintView::Unknown),
        ),
        (
            "digest only: an argument value",
            Box::new(|c| c.context.input = json!({ "amount_usd": decimal("100.0001") })),
        ),
    ];
    for (what, change) in changes {
        let mut changed = base.clone();
        change(&mut changed);
        assert!(!permit.covers(&changed), "{what}");
        // The same change made to a request that is then evaluated gives a
        // permit of its own, which does not cover the first request either.
        if let tatarus_policy::Decision::Allow(other) = evaluate(&store, &changed) {
            assert!(!other.covers(&base), "{what}");
            assert!(other.covers(&changed), "{what}");
        }
    }
}

#[test]
fn a_permit_is_issued_under_the_store_that_decided_and_no_other() {
    let issuing = store("", &[("finance", PERMIT_REFUNDS), ("support", PERMIT_ERP)]);
    let call = refund("100.0000");
    let permit = expect_allow(evaluate(&issuing, &call));
    assert!(permit.issued_under(&issuing));

    // The same bundles at other versions, and a store without the team.
    let schema = schema();
    let other_floor = PlatformFloor::load(&source(&schema, "", 9)).unwrap();
    let same_team =
        TeamPolicy::load(namespace("finance"), &source(&schema, PERMIT_REFUNDS, 2)).unwrap();
    let new_floor = PolicyStore::new(trust_domain(), other_floor, [same_team]).unwrap();
    assert!(!permit.issued_under(&new_floor));

    let same_floor = PlatformFloor::load(&source(&schema, "", 1)).unwrap();
    let other_team =
        TeamPolicy::load(namespace("finance"), &source(&schema, PERMIT_REFUNDS, 9)).unwrap();
    let new_team = PolicyStore::new(trust_domain(), same_floor, [other_team]).unwrap();
    assert!(!permit.issued_under(&new_team));

    let same_floor = PlatformFloor::load(&source(&schema, "", 1)).unwrap();
    let unrelated =
        TeamPolicy::load(namespace("support"), &source(&schema, PERMIT_ERP, 3)).unwrap();
    let without_team = PolicyStore::new(trust_domain(), same_floor, [unrelated]).unwrap();
    assert!(!permit.issued_under(&without_team));

    // A store that differs only in a team the permit did not need is still
    // the policy the permit was decided under.
    let same_floor = PlatformFloor::load(&source(&schema, "", 1)).unwrap();
    let same_team =
        TeamPolicy::load(namespace("finance"), &source(&schema, PERMIT_REFUNDS, 2)).unwrap();
    let other_support =
        TeamPolicy::load(namespace("support"), &source(&schema, PERMIT_ERP, 9)).unwrap();
    let other_team_changed =
        PolicyStore::new(trust_domain(), same_floor, [same_team, other_support]).unwrap();
    assert!(permit.issued_under(&other_team_changed));
}

#[test]
fn a_permit_is_not_issued_under_a_store_of_another_trust_domain() {
    let issuing = store("", &[("finance", PERMIT_REFUNDS)]);
    let permit = expect_allow(evaluate(&issuing, &refund("100.0000")));
    // The same bundles at the same versions, for another trust domain.
    let schema = schema();
    let floor = PlatformFloor::load(&source(&schema, "", 1)).unwrap();
    let team = TeamPolicy::load(namespace("finance"), &source(&schema, PERMIT_REFUNDS, 2)).unwrap();
    let elsewhere =
        PolicyStore::new(TrustDomain::parse("other.example").unwrap(), floor, [team]).unwrap();
    assert!(!permit.issued_under(&elsewhere));
    assert!(!permit.authorizes(&elsewhere, &refund("100.0000")));
}

#[test]
fn a_permit_authorizes_only_its_input_under_the_store_that_issued_it() {
    let issuing = store("", &[("finance", PERMIT_REFUNDS)]);
    let call = refund("100.0000");
    let permit = expect_allow(evaluate(&issuing, &call));
    assert!(permit.authorizes(&issuing, &call));
    // A store built again from the same bundles at the same versions is the
    // same policy.
    let rebuilt = store("", &[("finance", PERMIT_REFUNDS)]);
    assert!(permit.authorizes(&rebuilt, &call));

    // Another input under the same store.
    assert!(!permit.authorizes(&issuing, &refund("100.0001")));
    let mut tainted = call.clone();
    tainted.context.tree = TaintView::Unknown;
    assert!(!permit.authorizes(&issuing, &tainted));

    // The same input under a store with another bundle version.
    let schema = schema();
    let floor = PlatformFloor::load(&source(&schema, "", 1)).unwrap();
    let team = TeamPolicy::load(namespace("finance"), &source(&schema, PERMIT_REFUNDS, 3)).unwrap();
    let republished = PolicyStore::new(trust_domain(), floor, [team]).unwrap();
    assert!(permit.covers(&call));
    assert!(!permit.authorizes(&republished, &call));
}

#[test]
fn an_input_without_a_canonical_form_is_never_covered() {
    let store = store("", &[("finance", PERMIT_REFUNDS)]);
    let permit = expect_allow(evaluate(&store, &refund("100.0000")));
    // A float has no Cedar form, so `evaluate` could never have allowed it,
    // and the canonical form would write `1.0` and `1` alike.
    let mut float = refund("100.0000");
    float.context.input = json!({ "note": 1.5 });
    assert!(!permit.covers(&float));
    // A member that is not an object is out of bounds.
    let mut bad = refund("100.0000");
    bad.context.input = json!([]);
    assert!(!permit.covers(&bad));
}

#[test]
fn an_allow_for_an_input_that_has_no_canonical_form_is_a_deny() {
    // `count` is a Long in the schema. Cedar accepts a Long of 2^53 + 1. The
    // canonical form refuses it, so no permit could be bound to the request,
    // and it is not allowed.
    let store = store("", &[("finance", PERMIT_REFUNDS)]);
    let mut call = input();
    call.context.input = json!({ "count": 9_007_199_254_740_993_i64 });
    let denial = expect_deny(evaluate(&store, &call));
    assert_eq!(denial.reason(), Reason::PolicyError);
    assert_eq!(
        denial.detail(),
        &DenialDetail::RequestInvalid(RequestFault::NotCanonical)
    );
    // The largest integer that canonical JSON keeps exact is allowed.
    call.context.input = json!({ "count": 9_007_199_254_740_991_i64 });
    let permit = expect_allow(evaluate(&store, &call));
    assert!(permit.covers(&call));
}

#[test]
fn a_number_from_2_to_the_53_reaches_policy_as_a_float_or_not_at_all() {
    // The canonical JSON reader refuses every number from 2^53 up to 10^21
    // however it is written (V9, `Range`), so `9007199254740992` never gets
    // as far as policy.
    assert!(
        tatarus_canon::parse(
            br#"{"count": 9007199254740992}"#,
            &tatarus_canon::Limits::DEFAULT,
        )
        .is_err()
    );
    // From 10^21 up the reader accepts a number written with an exponent. It
    // holds that as a double, not as an integer, and policy has no Cedar value
    // for a double. If a conversion ever handed Cedar this as a Long, an
    // amount could be compared exactly here and as a rounded double in the
    // backend.
    let store = store("", &[("finance", PERMIT_REFUNDS)]);
    let parsed =
        tatarus_canon::parse(br#"{"count": 1e21}"#, &tatarus_canon::Limits::DEFAULT).unwrap();
    let mut call = input();
    call.context.input = tatarus_canon::to_serde_json(&parsed).unwrap();
    let denial = expect_deny(evaluate(&store, &call));
    assert!(
        matches!(denial.detail(), DenialDetail::RequestInvalid(_)),
        "{:?}",
        denial.detail()
    );
    // The control: the largest integer that is held as an integer is allowed.
    let parsed = tatarus_canon::parse(
        br#"{"count": 9007199254740991}"#,
        &tatarus_canon::Limits::DEFAULT,
    )
    .unwrap();
    call.context.input = tatarus_canon::to_serde_json(&parsed).unwrap();
    let permit = expect_allow(evaluate(&store, &call));
    assert!(permit.covers(&call));
}

#[test]
fn nobody_is_asked_to_approve_an_input_that_has_no_canonical_form() {
    let store = store(
        "",
        &[("finance", &format!("{PERMIT_REFUNDS}{HOLD_OVER_500}"))],
    );
    let mut call = refund("500.0100");
    // Held, as the control shows.
    expect_holds(evaluate(&store, &call));
    call.context.input = json!({
        "amount_usd": decimal("500.0100"),
        "count": 9_007_199_254_740_993_i64
    });
    let denial = expect_deny(evaluate(&store, &call));
    assert_eq!(
        denial.detail(),
        &DenialDetail::RequestInvalid(RequestFault::NotCanonical)
    );
}

// ---- A hold that nobody can resolve is a deny --------------------------------

const OWN_REFUNDS: &str = r#"
    @id("own-refunds")
    @effect("require_approval")
    @approvers("self")
    forbid (principal, action == Tatarus::Action::"tools/call", resource)
    unless { context.approved_rules.contains("finance::own-refunds") };
"#;

fn service_subject() -> Subject {
    Subject::parse("spiffe://prod.example/ns/finance/sa/nightly").unwrap()
}

#[test]
fn a_self_approval_hold_for_a_subject_that_is_not_a_user_is_a_deny() {
    let store = store(
        "",
        &[("finance", &format!("{PERMIT_REFUNDS}{OWN_REFUNDS}"))],
    );

    // The control: for the user in `sub` the call is held.
    let holds = expect_holds(evaluate(&store, &input()));
    assert_eq!(holds.first().rule(), &rule("finance::own-refunds"));

    // For a service subject nobody could resolve the ticket.
    let mut call = input();
    call.context.sub = service_subject();
    let denial = expect_deny(evaluate(&store, &call));
    assert_eq!(denial.reason(), Reason::PolicyError);
    assert_eq!(denial.detail(), &DenialDetail::SelfApprovalWithoutUser);
    assert_eq!(denial.deciding_rule(), Some(&rule("finance::own-refunds")));
}

#[test]
fn an_approval_fact_for_a_self_rule_does_not_count_for_a_subject_that_is_not_a_user() {
    // Only a user can approve under `@approvers("self")`, so a fact that
    // says otherwise is not one a verified assertion produced. It must not
    // turn the deny into a hold or an allow.
    let store = store(
        "",
        &[("finance", &format!("{PERMIT_REFUNDS}{OWN_REFUNDS}"))],
    );
    let mut call = input();
    call.context.sub = service_subject();
    call.context.approved_rules =
        VerifiedApprovals::from_verified_assertions([rule("finance::own-refunds")]);
    let denial = expect_deny(evaluate(&store, &call));
    assert_eq!(denial.detail(), &DenialDetail::SelfApprovalWithoutUser);

    // For the user it is what it should be: the approval lifts the hold.
    call.context.sub = input().context.sub;
    expect_allow(evaluate(&store, &call));
}

#[test]
fn a_group_approval_hold_is_not_affected_for_a_subject_that_is_not_a_user() {
    let store = store(
        "",
        &[("finance", &format!("{PERMIT_REFUNDS}{HOLD_OVER_500}"))],
    );
    let mut call = refund("500.0100");
    call.context.sub = service_subject();
    let holds = expect_holds(evaluate(&store, &call));
    assert_eq!(holds.first().rule(), &rule("finance::refunds-over-500"));
}

#[test]
fn a_self_approval_rule_that_does_not_match_does_not_deny_a_service_subject() {
    // The rule holds only calls of a tool this request does not name.
    let rule_text = r#"
        @id("own-deletes")
        @effect("require_approval")
        @approvers("self")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when { resource.name == "delete_ledger" }
        unless { context.approved_rules.contains("finance::own-deletes") };
    "#;
    let store = store("", &[("finance", &format!("{PERMIT_REFUNDS}{rule_text}"))]);
    let mut call = input();
    call.context.sub = service_subject();
    expect_allow(evaluate(&store, &call));
}

#[test]
fn a_self_approval_rule_of_the_floor_denies_a_service_subject_too() {
    let floor = OWN_REFUNDS.replace("finance::own-refunds", "platform::own-refunds");
    let store = store(&floor, &[("finance", PERMIT_REFUNDS)]);
    let mut call = input();
    call.context.sub = service_subject();
    let denial = expect_deny(evaluate(&store, &call));
    assert_eq!(denial.detail(), &DenialDetail::SelfApprovalWithoutUser);
    assert_eq!(denial.deciding_rule(), Some(&rule("platform::own-refunds")));
}

// ---- A self approval does not count on a tree with untrusted content ---------
//
// Open question C-5, decided fail closed. A tool result that carried
// instructions taints the tree with `untrusted_content`. The content that
// tainted the tree may be what asked for a later high-impact call, and the
// user it would deceive is the user a `@approvers("self")` hold would ask.

/// A tree that has taken in untrusted content and nothing sensitive: the
/// state after a tool result carried instructions, before any data joined
/// them.
fn untrusted_tree() -> TaintView {
    TaintView::Known(TaintFlags {
        untrusted_content: true,
        sensitive_data: false,
    })
}

#[test]
fn a_self_approval_hold_on_a_tree_with_untrusted_content_is_a_deny() {
    let store = store(
        "",
        &[("finance", &format!("{PERMIT_REFUNDS}{OWN_REFUNDS}"))],
    );

    // The control: on a clean tree the call is held for the user.
    let holds = expect_holds(evaluate(&store, &input()));
    assert_eq!(holds.first().approvers(), &Approvers::SelfUser);

    // A tree whose taint record cannot be read is fully tainted.
    for tree in [untrusted_tree(), TaintView::Unknown] {
        let mut call = input();
        call.context.tree = tree;
        let decision = evaluate(&store, &call);
        // The first evaluation decides: nobody is asked.
        assert_eq!(explain(&decision).passes.len(), 1, "{tree:?}");
        let denial = expect_deny(decision);
        assert_eq!(denial.reason(), Reason::PolicyError, "{tree:?}");
        assert_eq!(
            denial.detail(),
            &DenialDetail::SelfApprovalUnderUntrustedContent,
            "{tree:?}"
        );
        assert_eq!(
            denial.deciding_rule(),
            Some(&rule("finance::own-refunds")),
            "{tree:?}"
        );
    }
}

#[test]
fn sensitive_data_alone_leaves_a_self_approval_hold_as_it_is() {
    // Only untrusted content can have asked for the call. Data that must not
    // leave is the other flag; the floor's exfiltration rule is about both.
    let store = store(
        "",
        &[("finance", &format!("{PERMIT_REFUNDS}{OWN_REFUNDS}"))],
    );
    let mut call = input();
    call.context.tree = TaintView::Known(TaintFlags {
        untrusted_content: false,
        sensitive_data: true,
    });
    let holds = expect_holds(evaluate(&store, &call));
    assert_eq!(holds.count(), 1);
    assert_eq!(holds.first().rule(), &rule("finance::own-refunds"));
    assert_eq!(holds.first().approvers(), &Approvers::SelfUser);
}

#[test]
fn an_approval_fact_for_a_self_rule_does_not_count_on_a_tree_with_untrusted_content() {
    // The user may not approve on such a tree, so a fact that says they did
    // is not one a verified assertion produced. It must not turn the deny
    // into a hold or an allow.
    let store = store(
        "",
        &[("finance", &format!("{PERMIT_REFUNDS}{OWN_REFUNDS}"))],
    );
    let mut call = input();
    call.context.tree = untrusted_tree();
    call.context.approved_rules =
        VerifiedApprovals::from_verified_assertions([rule("finance::own-refunds")]);
    let decision = evaluate(&store, &call);
    assert!(
        explain(&decision).passes[0].approved.is_empty(),
        "the self approval must not reach the rules"
    );
    let denial = expect_deny(decision);
    assert_eq!(
        denial.detail(),
        &DenialDetail::SelfApprovalUnderUntrustedContent
    );
    assert_eq!(denial.deciding_rule(), Some(&rule("finance::own-refunds")));

    // On a clean tree it is what it should be: the approval lifts the hold.
    call.context.tree = input().context.tree;
    expect_allow(evaluate(&store, &call));
}

#[test]
fn a_group_approval_hold_on_a_tree_with_untrusted_content_is_held_for_the_group() {
    let store = store(
        "",
        &[("finance", &format!("{PERMIT_REFUNDS}{HOLD_OVER_500}"))],
    );
    let mut call = refund("500.0100");
    call.context.tree = untrusted_tree();
    let holds = expect_holds(evaluate(&store, &call));
    assert_eq!(holds.count(), 1);
    assert_eq!(holds.first().rule(), &rule("finance::refunds-over-500"));
    assert!(
        matches!(holds.first().approvers(), Approvers::Group { .. }),
        "{:?}",
        holds.first().approvers()
    );

    // The group's approval lifts it, as on a clean tree.
    call.context.approved_rules =
        VerifiedApprovals::from_verified_assertions([rule("finance::refunds-over-500")]);
    expect_allow(evaluate(&store, &call));
}

#[test]
fn a_self_hold_beside_a_group_hold_on_a_tree_with_untrusted_content_is_a_deny() {
    // The group could approve its rule, but nobody may approve the other
    // one, so the group is not asked in vain.
    let store = store(
        "",
        &[(
            "finance",
            &format!("{PERMIT_REFUNDS}{HOLD_OVER_500}{OWN_REFUNDS}"),
        )],
    );
    let mut call = refund("500.0100");
    // The control: on a clean tree both rules hold.
    assert_eq!(expect_holds(evaluate(&store, &call)).count(), 2);

    call.context.tree = untrusted_tree();
    let decision = evaluate(&store, &call);
    assert_eq!(explain(&decision).passes.len(), 1);
    let denial = expect_deny(decision);
    assert_eq!(
        denial.detail(),
        &DenialDetail::SelfApprovalUnderUntrustedContent
    );
    assert_eq!(denial.deciding_rule(), Some(&rule("finance::own-refunds")));
}

#[test]
fn a_self_approval_rule_of_the_floor_denies_a_tree_with_untrusted_content_too() {
    let floor = OWN_REFUNDS.replace("finance::own-refunds", "platform::own-refunds");
    let store = store(&floor, &[("finance", PERMIT_REFUNDS)]);
    let mut call = input();
    call.context.tree = untrusted_tree();
    let denial = expect_deny(evaluate(&store, &call));
    assert_eq!(
        denial.detail(),
        &DenialDetail::SelfApprovalUnderUntrustedContent
    );
    assert_eq!(denial.deciding_rule(), Some(&rule("platform::own-refunds")));
}

#[test]
fn untrusted_content_without_a_self_approval_hold_changes_nothing() {
    // A permit alone still allows, a plain forbid still denies as a forbid,
    // and a self approval rule that does not match the call does not deny.
    let permit_only = store("", &[("finance", PERMIT_REFUNDS)]);
    let mut call = input();
    call.context.tree = untrusted_tree();
    expect_allow(evaluate(&permit_only, &call));

    let forbid = format!(
        r#"{PERMIT_REFUNDS}
        @id("no-refunds-on-untrusted-content") forbid (principal, action, resource)
        when {{ context.tree.untrusted_content && resource.name == "issue_refund" }};"#
    );
    let with_forbid = store("", &[("finance", &forbid)]);
    let denial = expect_deny(evaluate(&with_forbid, &call));
    assert_eq!(denial.reason(), Reason::PolicyDenied);
    assert_eq!(denial.detail(), &DenialDetail::Forbidden);

    let other_tool = r#"
        @id("own-deletes")
        @effect("require_approval")
        @approvers("self")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when { resource.name == "delete_ledger" }
        unless { context.approved_rules.contains("finance::own-deletes") };
    "#;
    let with_other_hold = store("", &[("finance", &format!("{PERMIT_REFUNDS}{other_tool}"))]);
    expect_allow(evaluate(&with_other_hold, &call));
}

#[test]
fn a_self_approval_hold_stays_a_deny_when_the_rules_read_untrusted_content_cleared() {
    // A caller that has shown every argument to be trusted may let the rules
    // read the flag cleared. The user is still the user the content that
    // tainted the tree would deceive, so the hold is refused as before, and
    // the user's own approval fact is still not read (C-5, INV-11).
    let store = store(
        "",
        &[("finance", &format!("{PERMIT_REFUNDS}{OWN_REFUNDS}"))],
    );
    let cleared = RuleTaint::UntrustedContentCleared;

    // The control: on a clean tree the option changes nothing.
    let holds = expect_holds(evaluate_with_rule_taint(&store, &input(), cleared));
    assert_eq!(holds.first().approvers(), &Approvers::SelfUser);

    for tree in [untrusted_tree(), TaintView::Unknown] {
        let mut call = input();
        call.context.tree = tree;
        let denial = expect_deny(evaluate_with_rule_taint(&store, &call, cleared));
        assert_eq!(denial.reason(), Reason::PolicyError, "{tree:?}");
        assert_eq!(
            denial.detail(),
            &DenialDetail::SelfApprovalUnderUntrustedContent,
            "{tree:?}"
        );
        assert_eq!(
            denial.deciding_rule(),
            Some(&rule("finance::own-refunds")),
            "{tree:?}"
        );

        // The user's approval does not turn it into an allow.
        call.context.approved_rules =
            VerifiedApprovals::from_verified_assertions([rule("finance::own-refunds")]);
        let decision = evaluate_with_rule_taint(&store, &call, cleared);
        assert!(
            explain(&decision).passes[0].approved.is_empty(),
            "the self approval must not reach the rules: {tree:?}"
        );
        assert_eq!(
            expect_deny(decision).detail(),
            &DenialDetail::SelfApprovalUnderUntrustedContent,
            "{tree:?}"
        );
    }
}

#[test]
fn only_the_rules_read_untrusted_content_cleared_and_the_permit_records_the_tree() {
    let forbid = format!(
        r#"{PERMIT_REFUNDS}
        @id("no-refunds-on-untrusted-content") forbid (principal, action, resource)
        when {{ context.tree.untrusted_content && resource.name == "issue_refund" }};
        @id("no-refunds-on-sensitive-data") forbid (principal, action, resource)
        when {{ context.tree.sensitive_data && resource.name == "issue_refund" }};"#
    );
    let store = store("", &[("finance", &forbid)]);
    let cleared = RuleTaint::UntrustedContentCleared;
    let mut call = refund("100.0000");
    call.context.tree = untrusted_tree();

    // The tree's own taint: the rule forbids.
    let denial = expect_deny(evaluate(&store, &call));
    assert_eq!(denial.detail(), &DenialDetail::Forbidden);
    assert_eq!(
        expect_deny(evaluate_with_rule_taint(&store, &call, RuleTaint::Tree)).detail(),
        &DenialDetail::Forbidden
    );

    // Cleared for the rules: allowed, and the permit records and covers the
    // tree's taint, not the cleared view.
    let permit = expect_allow(evaluate_with_rule_taint(&store, &call, cleared));
    assert_eq!(permit.taint(), untrusted_tree().effective());
    assert!(permit.covers(&call));

    // `sensitive_data` is never cleared.
    let mut sensitive = call.clone();
    sensitive.context.tree = TaintView::Known(TaintFlags::ALL);
    let denial = expect_deny(evaluate_with_rule_taint(&store, &sensitive, cleared));
    assert_eq!(
        denial.deciding_rule(),
        Some(&rule("finance::no-refunds-on-sensitive-data"))
    );

    // A record that cannot be read has nothing known to relax: the rules read
    // it as fully tainted.
    call.context.tree = TaintView::Unknown;
    let decision = evaluate_with_rule_taint(&store, &call, cleared);
    assert!(
        explain(&decision).passes[0].stages.iter().any(|stage| stage
            .satisfied
            .contains(&rule("finance::no-refunds-on-untrusted-content"))),
        "{decision:?}"
    );
    assert_eq!(expect_deny(decision).detail(), &DenialDetail::Forbidden);
    assert_eq!(cleared.flags_for(TaintView::Unknown), TaintFlags::ALL);
    assert_eq!(
        cleared.flags_for(TaintView::Known(TaintFlags::ALL)),
        TaintFlags {
            untrusted_content: false,
            sensitive_data: true,
        }
    );
    assert_eq!(
        RuleTaint::Tree.flags_for(untrusted_tree()),
        untrusted_tree().effective()
    );
}

#[test]
fn the_store_names_the_approver_of_each_approval_rule() {
    let floor = OWN_REFUNDS.replace("finance::own-refunds", "platform::own-refunds");
    let store = store(
        &floor,
        &[("finance", &format!("{PERMIT_REFUNDS}{HOLD_OVER_500}"))],
    );
    assert_eq!(
        store.hold_approvers(&rule("platform::own-refunds")),
        Some(&Approvers::SelfUser)
    );
    assert!(matches!(
        store.hold_approvers(&rule("finance::refunds-over-500")),
        Some(Approvers::Group { .. })
    ));
    // A permit is not an approval rule, and an unknown rule has no approver.
    assert_eq!(store.hold_approvers(&rule("finance::allow-refunds")), None);
    assert_eq!(store.hold_approvers(&rule("finance::no-such-rule")), None);
}

// ---- The trust domain is part of who the principal is ------------------------

#[test]
fn a_principal_of_another_trust_domain_is_denied_whatever_its_namespace() {
    let store = store("", &[("finance", PERMIT_REFUNDS)]);
    assert_eq!(store.trust_domain().as_str(), "prod.example");
    expect_allow(evaluate(&store, &input()));

    for foreign in [
        "spiffe://other.example/ns/finance/sa/refund-bot",
        // Domains that merely contain, extend or end with the configured one.
        "spiffe://prod.example.evil/ns/finance/sa/refund-bot",
        "spiffe://evil.prod.example/ns/finance/sa/refund-bot",
        "spiffe://prod/ns/finance/sa/refund-bot",
    ] {
        let mut call = input();
        call.principal.id = SpiffeId::parse(foreign).unwrap();
        let decision = evaluate(&store, &call);
        assert!(
            explain(&decision).passes.is_empty(),
            "no policy is evaluated for {foreign}"
        );
        let denial = expect_deny(decision);
        assert_eq!(denial.reason(), Reason::PolicyError, "{foreign}");
        assert_eq!(
            denial.detail(),
            &DenialDetail::ForeignTrustDomain,
            "{foreign}"
        );
        assert_eq!(denial.deciding_rule(), None);

        // The same holds for a listing.
        call.action = PolicyAction::ToolsList;
        let denial = expect_deny(evaluate(&store, &call));
        assert_eq!(
            denial.detail(),
            &DenialDetail::ForeignTrustDomain,
            "{foreign}"
        );
    }
}

#[test]
fn the_trust_domain_is_the_stores_and_not_a_fixed_name() {
    let schema = schema();
    let floor = PlatformFloor::load(&source(&schema, "", 1)).unwrap();
    let team = TeamPolicy::load(namespace("finance"), &source(&schema, PERMIT_REFUNDS, 2)).unwrap();
    let store =
        PolicyStore::new(TrustDomain::parse("other.example").unwrap(), floor, [team]).unwrap();
    // The fixture principal belongs to `prod.example`.
    let denial = expect_deny(evaluate(&store, &input()));
    assert_eq!(denial.detail(), &DenialDetail::ForeignTrustDomain);
    let mut call = input();
    call.principal.id = SpiffeId::parse("spiffe://other.example/ns/finance/sa/refund-bot").unwrap();
    expect_allow(evaluate(&store, &call));
    assert_ne!(trust_domain().as_str(), store.trust_domain().as_str());
}

#[test]
fn the_trust_domain_is_an_attribute_of_the_agent_that_policy_can_read() {
    let by_domain = r#"
        @id("only-prod")
        forbid (principal, action, resource)
        when { principal.trust_domain != "prod.example" };
    "#;
    let store = store(by_domain, &[("finance", PERMIT_REFUNDS)]);
    // The attribute holds the principal's own domain: the forbid does not
    // match, and the call is allowed.
    expect_allow(evaluate(&store, &input()));

    let by_equal = r#"
        @id("no-prod")
        forbid (principal, action, resource)
        when { principal.trust_domain == "prod.example" };
    "#;
    let store = common::store(by_equal, &[("finance", PERMIT_REFUNDS)]);
    let denial = expect_deny(evaluate(&store, &input()));
    assert_eq!(denial.detail(), &DenialDetail::Forbidden);
    assert_eq!(denial.deciding_rule(), Some(&rule("platform::no-prod")));
}
