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
    DecisionInput, DenialDetail, PlatformFloor, PolicyAction, PolicyStore, RequestFault,
    TeamPolicy, VerifiedApprovals, evaluate, explain,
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
fn the_document_of_an_input_hashes_to_the_digest_its_permit_carries() {
    let store = store("", &[("finance", PERMIT_REFUNDS)]);
    let call = refund("100.0000");
    let permit = expect_allow(evaluate(&store, &call));
    let document = call.canonical_document().unwrap();
    assert_eq!(tatarus_crypto::sha256(&document), permit.input_digest());
    // The document names its layout, and another amount is another document.
    let read: Value = serde_json::from_slice(&document).unwrap();
    assert_eq!(read["format"], json!("tatarus-policy/decision-input/2"));
    assert_ne!(document, refund("100.0001").canonical_document().unwrap());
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

#[test]
fn p1_permit_redeem_binds_exact_input_and_policy_store_versions() {
    use tatarus_policy::{BundleVersion, PermitRedemptionError};

    let schema = schema();
    let floor_v1 = PlatformFloor::load(&source(&schema, "", 1)).unwrap();
    let team_v2 =
        TeamPolicy::load(namespace("finance"), &source(&schema, PERMIT_REFUNDS, 2)).unwrap();
    let store_v1 = PolicyStore::new(trust_domain(), floor_v1, [team_v2]).unwrap();

    // Exact input + matching store succeeds and owns the covered DecisionInput.
    let call = refund("50.0000");
    let permit = expect_allow(evaluate(&store_v1, &call));
    let expected_digest = permit.input_digest();
    let authorized = permit.redeem(call.clone(), &store_v1).unwrap();
    assert_eq!(authorized.input_digest(), expected_digest);
    assert_eq!(authorized.floor_version(), BundleVersion(1));
    assert_eq!(
        authorized.team_versions(),
        &[(namespace("finance"), BundleVersion(2))]
    );
    assert_eq!(authorized.input(), &call);

    // Mutated input fails with InputMismatch.
    let permit = expect_allow(evaluate(&store_v1, &call));
    let tampered = refund("500.0000");
    assert_eq!(
        permit.redeem(tampered, &store_v1).unwrap_err(),
        PermitRedemptionError::InputMismatch
    );

    // Upgraded platform floor version fails with PolicyVersionMismatch.
    let floor_v2 = PlatformFloor::load(&source(&schema, "", 2)).unwrap();
    let team_v2_again =
        TeamPolicy::load(namespace("finance"), &source(&schema, PERMIT_REFUNDS, 2)).unwrap();
    let store_floor_v2 = PolicyStore::new(trust_domain(), floor_v2, [team_v2_again]).unwrap();
    let permit = expect_allow(evaluate(&store_v1, &call));
    assert_eq!(
        permit.redeem(call.clone(), &store_floor_v2).unwrap_err(),
        PermitRedemptionError::PolicyVersionMismatch
    );

    // Upgraded team bundle version fails with PolicyVersionMismatch.
    let floor_v1_again = PlatformFloor::load(&source(&schema, "", 1)).unwrap();
    let team_v3 =
        TeamPolicy::load(namespace("finance"), &source(&schema, PERMIT_REFUNDS, 3)).unwrap();
    let store_team_v3 = PolicyStore::new(trust_domain(), floor_v1_again, [team_v3]).unwrap();
    let permit = expect_allow(evaluate(&store_v1, &call));
    assert_eq!(
        permit.redeem(call, &store_team_v3).unwrap_err(),
        PermitRedemptionError::PolicyVersionMismatch
    );
}

#[test]
fn a_permit_covers_the_grant_and_only_one_dispatch_envelope() {
    use tatarus_core::{OperationId, ResourceUri, Txn};
    use tatarus_crypto::sha256;
    use tatarus_policy::{DispatchBinding, GrantContext};

    let store = store("", &[("finance", PERMIT_REFUNDS)]);
    let mut call = refund("100.0000");
    call.context.task_grant = GrantContext {
        digest: Some(sha256(b"grant")),
        clauses: [r#"{"argument":"amount_usd","bound":"unbounded","selector":{"class":"financial_transaction"}}"#.into()].into(),
        covered: true,
    };
    let simulated = expect_allow(evaluate(&store, &call));
    let binding = DispatchBinding {
        txn: Txn::parse("del-00000000-0000-4000-8000-000000000010").unwrap(),
        operation: OperationId::from_random([1; 16]),
        audience: ResourceUri::parse("https://mcp.example/erp").unwrap(),
        registry_version: 10,
        registry_digest: sha256(b"registry"),
        policy_version: sha256(b"bundles"),
        request_digest: sha256(b"payload"),
    };
    call.dispatch = Some(binding.clone());
    assert!(!simulated.covers(&call));
    let permit = expect_allow(evaluate(&store, &call));
    assert!(permit.covers(&call));
    for other in [
        DispatchBinding {
            txn: Txn::parse("del-00000000-0000-4000-8000-000000000011").unwrap(),
            ..binding.clone()
        },
        DispatchBinding {
            operation: OperationId::from_random([2; 16]),
            ..binding.clone()
        },
        DispatchBinding {
            audience: ResourceUri::parse("https://mcp.example/other").unwrap(),
            ..binding.clone()
        },
        DispatchBinding {
            registry_version: 11,
            ..binding.clone()
        },
        DispatchBinding {
            registry_digest: sha256(b"other"),
            ..binding.clone()
        },
        DispatchBinding {
            policy_version: sha256(b"other"),
            ..binding.clone()
        },
        DispatchBinding {
            request_digest: sha256(b"other"),
            ..binding.clone()
        },
    ] {
        call.dispatch = Some(other);
        assert!(!permit.covers(&call));
    }
    call.dispatch = Some(binding);
    call.context.task_grant.digest = Some(sha256(b"another grant"));
    assert!(!permit.covers(&call));
    call.context.task_grant.digest = Some(sha256(b"grant"));
    call.context.task_grant.covered = false;
    assert!(!permit.covers(&call));
    call.context.task_grant.covered = true;
    call.context.task_grant.clauses.clear();
    assert!(!permit.covers(&call));
}
