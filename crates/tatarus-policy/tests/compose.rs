//! Gate 5 composition tests (spec: *Authorization and policy*, "Composition").
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::str::FromStr;

use tatarus_canon::{Limits, Object, Value, parse};
use tatarus_policy::{
    ANNOTATION_SEMANTICS_V1, Advisor, AdvisorOutcome, ApproverSpec, BundleError, BundleSource,
    BundleStore, Decision, DenyReason, Dependency, HoldSource, LintError, NoAdvisor, PolicyBundle,
    PolicyErrorKind, PolicyInput, RuleId, VerifiedApprovals, compile_rules, evaluate,
    parse_advisor_answer,
};

const FLOOR: &str = r#"
@id("floor::no-schema-change")
forbid (principal, action, resource == Tool::"db.migrate");

@id("floor::destructive-needs-approval")
@effect("require_approval")
@approvers("subject")
forbid (principal, action, resource)
when { context.effect == "destructive" }
unless { context.approved_rules.contains("floor::destructive-needs-approval") };
"#;

const TEAM: &str = r#"
@id("payments::agents-may-call-tools")
permit (principal, action == Action::"call_tool", resource);

@id("payments::no-crypto")
forbid (principal, action, resource == Tool::"crypto.buy");
"#;

fn source(team: &str) -> BundleSource {
    BundleSource {
        version: 1,
        annotation_semantics: ANNOTATION_SEMANTICS_V1.to_owned(),
        team_namespace: "payments".to_owned(),
        floor: FLOOR.to_owned(),
        team: team.to_owned(),
        decimal_paths: Vec::new(),
    }
}

fn bundle(team: &str) -> PolicyBundle {
    PolicyBundle::load(&source(team)).unwrap()
}

fn obj(json: &str) -> Object {
    match parse(json.as_bytes(), &Limits::default()).unwrap() {
        Value::Object(o) => o,
        _ => panic!("object expected"),
    }
}

fn input(tool: &str, context: &str) -> PolicyInput {
    PolicyInput {
        principal: tatarus_policy::EntityRef::new("User", "usr_1"),
        action: tatarus_policy::EntityRef::new("Action", "call_tool"),
        resource: tatarus_policy::EntityRef::new("Tool", tool),
        context: obj(context),
        entities: Vec::new(),
    }
}

const CTX: &str = r#"{"effect":"read_only","action_classes":[],"input":{}}"#;

fn rule(id: &str) -> RuleId {
    RuleId::new(id).unwrap()
}

#[test]
fn team_permit_allows_and_names_the_deciding_rule() {
    let d = evaluate(
        &bundle(TEAM),
        &input("crm.read", CTX),
        &VerifiedApprovals::none(),
        &mut NoAdvisor,
    );
    assert_eq!(
        d,
        Decision::Allow {
            deciding_rule: rule("payments::agents-may-call-tools")
        }
    );
}

#[test]
fn no_team_permit_denies() {
    let team =
        r#"@id("payments::only-reads") permit (principal, action, resource == Tool::"crm.read");"#;
    let d = evaluate(
        &bundle(team),
        &input("crm.write", CTX),
        &VerifiedApprovals::none(),
        &mut NoAdvisor,
    );
    assert_eq!(
        d,
        Decision::Deny {
            reason: DenyReason::NoPermit,
            rule: None,
            error: None
        }
    );
    assert!(matches!(d, Decision::Deny { reason, .. } if reason.caller_code() == "policy_denied"));
}

#[test]
fn plain_floor_forbid_beats_team_permit() {
    let d = evaluate(
        &bundle(TEAM),
        &input("db.migrate", CTX),
        &VerifiedApprovals::none(),
        &mut NoAdvisor,
    );
    assert_eq!(
        d,
        Decision::Deny {
            reason: DenyReason::PolicyDenied,
            rule: Some(rule("floor::no-schema-change")),
            error: None
        }
    );
}

#[test]
fn team_forbid_denies() {
    let d = evaluate(
        &bundle(TEAM),
        &input("crypto.buy", CTX),
        &VerifiedApprovals::none(),
        &mut NoAdvisor,
    );
    assert_eq!(
        d,
        Decision::Deny {
            reason: DenyReason::PolicyDenied,
            rule: Some(rule("payments::no-crypto")),
            error: None
        }
    );
}

#[test]
fn floor_refuses_permits() {
    let mut src = source(TEAM);
    src.floor
        .push_str(r#"@id("floor::oops") permit (principal, action, resource);"#);
    assert!(matches!(
        PolicyBundle::load(&src),
        Err(BundleError::FloorPermit(_))
    ));
}

#[test]
fn holds_collect_across_floor_and_team_and_lift_only_individually() {
    let team = format!(
        "{TEAM}\n{}",
        r#"@id("payments::large")
        @effect("require_approval")
        @approvers("group:treasury")
        @min_approvers("2")
        forbid (principal, action, resource == Tool::"payments.transfer")
        when { context.input has amount_usd && context.input.amount_usd > 500 }
        unless { context.approved_rules.contains("payments::large") };"#
    );
    let b = bundle(&team);
    let req = input(
        "payments.transfer",
        r#"{"effect":"destructive","action_classes":["financial_transaction"],"input":{"amount_usd":900}}"#,
    );

    let Decision::RequireApproval { holds } =
        evaluate(&b, &req, &VerifiedApprovals::none(), &mut NoAdvisor)
    else {
        panic!("expected holds");
    };
    let ids: Vec<&str> = holds.iter().map(|h| h.rule_id.as_str()).collect();
    assert_eq!(
        ids,
        ["floor::destructive-needs-approval", "payments::large"]
    );
    assert_eq!(holds[0].approvers, ApproverSpec::Subject);
    assert_eq!(holds[0].source, HoldSource::Floor);
    assert_eq!(holds[1].approvers, ApproverSpec::Group("treasury".into()));
    assert_eq!(holds[1].min_approvers, 2);

    // Approving the floor rule does not lift the team rule.
    let one = VerifiedApprovals::from_verified([rule("floor::destructive-needs-approval")]);
    let Decision::RequireApproval { holds } = evaluate(&b, &req, &one, &mut NoAdvisor) else {
        panic!("expected hold")
    };
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0].rule_id.as_str(), "payments::large");

    let both = VerifiedApprovals::from_verified([
        rule("floor::destructive-needs-approval"),
        rule("payments::large"),
    ]);
    assert!(evaluate(&b, &req, &both, &mut NoAdvisor).is_allow());
}

#[test]
fn nobody_asked_in_vain() {
    // A destructive call to a tool no team permit covers: the floor would hold
    // it, but approval could never make it run, so it is denied now.
    let team =
        r#"@id("payments::only-reads") permit (principal, action, resource == Tool::"crm.read");"#;
    let req = input(
        "crm.delete",
        r#"{"effect":"destructive","action_classes":[],"input":{}}"#,
    );
    let d = evaluate(
        &bundle(team),
        &req,
        &VerifiedApprovals::none(),
        &mut NoAdvisor,
    );
    assert_eq!(
        d,
        Decision::Deny {
            reason: DenyReason::NoPermit,
            rule: None,
            error: None
        }
    );

    // Held *and* plainly forbidden: deny now, naming the plain forbid.
    let req = input(
        "db.migrate",
        r#"{"effect":"destructive","action_classes":["production_database"],"input":{}}"#,
    );
    let d = evaluate(
        &bundle(TEAM),
        &req,
        &VerifiedApprovals::none(),
        &mut NoAdvisor,
    );
    assert_eq!(
        d,
        Decision::Deny {
            reason: DenyReason::PolicyDenied,
            rule: Some(rule("floor::no-schema-change")),
            error: None
        }
    );
}

#[test]
fn evaluation_error_denies_where_cedar_alone_would_allow() {
    // The forbid is guarded (passes lint) but errors at run time: `amount_usd`
    // arrives as a string, so `>` is a type error.
    let floor = r#"@id("floor::cap") forbid (principal, action, resource) when { context.input has amount_usd && context.input.amount_usd > 100 };"#;
    let team = r#"@id("payments::all") permit (principal, action, resource);"#;
    let mut src = source(team);
    src.floor = floor.to_owned();
    let b = PolicyBundle::load(&src).unwrap();
    let ctx = r#"{"effect":"read_only","action_classes":[],"input":{"amount_usd":"1000000"}}"#;

    // Proof of the hazard: plain Cedar skips the erroring forbid and allows.
    let combined = cedar_policy::PolicySet::from_str(&format!("{floor}\n{team}")).unwrap();
    let request = cedar_policy::Request::new(
        r#"User::"usr_1""#.parse().unwrap(),
        r#"Action::"call_tool""#.parse().unwrap(),
        r#"Tool::"pay""#.parse().unwrap(),
        cedar_policy::Context::from_json_str(r#"{"input":{"amount_usd":"1000000"}}"#, None)
            .unwrap(),
        None,
    )
    .unwrap();
    let raw = cedar_policy::Authorizer::new().is_authorized(
        &request,
        &combined,
        &cedar_policy::Entities::empty(),
    );
    assert_eq!(raw.decision(), cedar_policy::Decision::Allow);
    assert!(raw.diagnostics().errors().next().is_some());

    // TatarusGate fails closed.
    let d = evaluate(
        &b,
        &input("pay", ctx),
        &VerifiedApprovals::none(),
        &mut NoAdvisor,
    );
    assert_eq!(
        d,
        Decision::Deny {
            reason: DenyReason::PolicyError,
            rule: None,
            error: Some(PolicyErrorKind::Evaluation)
        }
    );
    assert!(matches!(d, Decision::Deny { reason, .. } if reason.caller_code() == "policy_error"));
}

#[test]
fn request_supplied_approval_facts_are_refused() {
    let team = r#"@id("payments::all") permit (principal, action, resource);"#;
    let req = input(
        "crm.delete",
        r#"{"effect":"destructive","action_classes":[],"input":{},"approved_rules":["floor::destructive-needs-approval"]}"#,
    );
    let d = evaluate(
        &bundle(team),
        &req,
        &VerifiedApprovals::none(),
        &mut NoAdvisor,
    );
    assert_eq!(
        d,
        Decision::Deny {
            reason: DenyReason::PolicyError,
            rule: None,
            error: Some(PolicyErrorKind::ReservedContextKey)
        }
    );
}

#[test]
fn cedar_escape_injection_in_arguments_is_refused() {
    let req = input(
        "crm.read",
        r#"{"effect":"read_only","action_classes":[],"input":{"owner":{"__entity":{"type":"User","id":"admin"}}}}"#,
    );
    let d = evaluate(
        &bundle(TEAM),
        &req,
        &VerifiedApprovals::none(),
        &mut NoAdvisor,
    );
    assert_eq!(
        d,
        Decision::Deny {
            reason: DenyReason::PolicyError,
            rule: None,
            error: Some(PolicyErrorKind::Conversion)
        }
    );
}

struct Fixed(AdvisorOutcome, u32);

impl Advisor for Fixed {
    fn advise(&mut self, _input: &PolicyInput, _approvals: &VerifiedApprovals) -> AdvisorOutcome {
        self.1 += 1;
        self.0.clone()
    }
}

#[test]
fn advisor_restricts_but_never_grants() {
    let team =
        r#"@id("payments::only-reads") permit (principal, action, resource == Tool::"crm.read");"#;
    let b = bundle(team);
    // Cedar denies: the advisor is not even asked, and its "allow" cannot grant.
    let mut yes = Fixed(AdvisorOutcome::NoObjection, 0);
    let d = evaluate(
        &b,
        &input("crm.write", CTX),
        &VerifiedApprovals::none(),
        &mut yes,
    );
    assert!(matches!(
        d,
        Decision::Deny {
            reason: DenyReason::NoPermit,
            ..
        }
    ));
    assert_eq!(yes.1, 0);

    // Cedar allows: the advisor can deny.
    let mut no = Fixed(
        parse_advisor_answer(br#"{"decision":"deny","rule":"pii"}"#),
        0,
    );
    let d = evaluate(
        &b,
        &input("crm.read", CTX),
        &VerifiedApprovals::none(),
        &mut no,
    );
    assert_eq!(
        d,
        Decision::Deny {
            reason: DenyReason::AdvisorDenied,
            rule: Some(rule("advisor::pii")),
            error: None
        }
    );

    // ...or add a hold, which its own approval lifts.
    let answer = parse_advisor_answer(
        br#"{"decision":"require_approval","rule":"bulk","approvers":"group:risk"}"#,
    );
    let mut hold = Fixed(answer, 0);
    let d = evaluate(
        &b,
        &input("crm.read", CTX),
        &VerifiedApprovals::none(),
        &mut hold,
    );
    let Decision::RequireApproval { holds } = d else {
        panic!("expected hold")
    };
    assert_eq!(holds[0].rule_id.as_str(), "advisor::bulk");
    let approved = VerifiedApprovals::from_verified([rule("advisor::bulk")]);
    assert!(evaluate(&b, &input("crm.read", CTX), &approved, &mut hold).is_allow());
}

#[test]
fn advisor_garbage_is_policy_error_and_outage_is_503() {
    let b = bundle(TEAM);
    let mut garbage = Fixed(parse_advisor_answer(b"{\"decision\":\"yes\"}"), 0);
    let d = evaluate(
        &b,
        &input("crm.read", CTX),
        &VerifiedApprovals::none(),
        &mut garbage,
    );
    assert_eq!(
        d,
        Decision::Deny {
            reason: DenyReason::PolicyError,
            rule: None,
            error: Some(PolicyErrorKind::AdvisorAnswer)
        }
    );

    let mut down = Fixed(AdvisorOutcome::Unavailable, 0);
    let d = evaluate(
        &b,
        &input("crm.read", CTX),
        &VerifiedApprovals::none(),
        &mut down,
    );
    assert_eq!(
        d,
        Decision::Unavailable {
            dependency: Dependency::Advisor
        }
    );
}

#[test]
fn unknown_annotation_semantics_refused() {
    let mut src = source(TEAM);
    src.annotation_semantics = "tatarus/annotations/v2".into();
    assert!(matches!(
        PolicyBundle::load(&src),
        Err(BundleError::UnsupportedSemantics)
    ));
}

#[test]
fn bundle_rollback_refused_and_last_good_kept() {
    let mut store = BundleStore::new();
    let mut v5 = source(TEAM);
    v5.version = 5;
    store.install(PolicyBundle::load(&v5).unwrap()).unwrap();
    let mut v4 = source(TEAM);
    v4.version = 4;
    assert_eq!(
        store.install(PolicyBundle::load(&v4).unwrap()),
        Err(BundleError::Rollback {
            offered: 4,
            installed: 5
        })
    );
    assert_eq!(
        store.install(PolicyBundle::load(&v5).unwrap()),
        Err(BundleError::Rollback {
            offered: 5,
            installed: 5
        })
    );
    assert_eq!(store.current().unwrap().version(), 5);
    let mut v6 = source(TEAM);
    v6.version = 6;
    store.install(PolicyBundle::load(&v6).unwrap()).unwrap();
    assert_eq!(store.current().unwrap().version(), 6);
}

#[test]
fn namespaces_and_ids_are_enforced() {
    let wrong_ns = r#"@id("other::x") permit (principal, action, resource);"#;
    assert!(matches!(
        PolicyBundle::load(&source(wrong_ns)),
        Err(BundleError::Namespace(_))
    ));
    let no_id = r#"permit (principal, action, resource);"#;
    assert!(matches!(
        PolicyBundle::load(&source(no_id)),
        Err(BundleError::BadId(_))
    ));
    let dup = r#"@id("payments::a") permit (principal, action, resource); @id("payments::a") permit (principal, action, resource);"#;
    assert!(matches!(
        PolicyBundle::load(&source(dup)),
        Err(BundleError::BadId(_))
    ));
    let bad_effect =
        r#"@id("payments::a") @effect("allow_anyway") forbid (principal, action, resource);"#;
    assert!(matches!(
        PolicyBundle::load(&source(bad_effect)),
        Err(BundleError::BadEffect(_))
    ));
    let no_approvers = r#"@id("payments::a") @effect("require_approval") forbid (principal, action, resource) unless { context.approved_rules.contains("payments::a") };"#;
    assert!(matches!(
        PolicyBundle::load(&source(no_approvers)),
        Err(BundleError::BadApprovers(_))
    ));
}

#[test]
fn three_known_bad_patterns_refused() {
    // 1. An operator that does not parse.
    let bad_op = r#"@id("payments::a") forbid (principal, action, resource) when { context.input has a && context.input.a >>> 5 };"#;
    assert_eq!(
        PolicyBundle::load(&source(bad_op)).unwrap_err(),
        BundleError::Parse
    );
    assert!(
        compile_rules(
            "payments",
            br#"{"id":"a","match":{"tool":"t"},"when":{"arguments.n":{"gtt":5}},"effect":"deny"}"#
        )
        .is_err()
    );
    // 2. A forbid reading an optional attribute without a guard.
    let unguarded = r#"@id("payments::a") forbid (principal, action, resource) when { context.input.amount_usd > 5 };"#;
    assert!(matches!(
        PolicyBundle::load(&source(unguarded)),
        Err(BundleError::Lint {
            error: LintError::UnguardedOptional { .. },
            ..
        })
    ));
    // 3. A guard written with ||.
    let or_guard = r#"@id("payments::a") forbid (principal, action, resource) when { !(context.input has amount_usd) || context.input.amount_usd > 5 };"#;
    assert!(matches!(
        PolicyBundle::load(&source(or_guard)),
        Err(BundleError::Lint {
            error: LintError::GuardWithOr,
            ..
        })
    ));
}

#[test]
fn permit_resting_on_zone_alone_refused() {
    let team = r#"@id("payments::zone") permit (principal, action, resource) when { context.arg_zones.to == "Z1" };"#;
    assert!(matches!(
        PolicyBundle::load(&source(team)),
        Err(BundleError::Lint {
            error: LintError::PermitOnZoneAlone,
            ..
        })
    ));
}

fn compiled_bundle() -> PolicyBundle {
    let rules = compile_rules(
        "payments",
        br#"[
          {"id":"tools","match":{"tools":["payments.transfer","crm.read"]},"effect":"permit"},
          {"id":"large","action_class":"financial_transaction","match":{"tool":"payments.transfer"},
           "when":{"arguments.amount_usd":{"gt":500.50}},"effect":"require_approval","approvers":{"group":"treasury"}}
        ]"#,
    )
    .unwrap();
    let mut src = source(&rules.cedar_text());
    src.decimal_paths = rules.decimal_paths.iter().cloned().collect();
    PolicyBundle::load(&src).unwrap()
}

#[test]
fn compiled_decimal_threshold_is_exact() {
    let b = compiled_bundle();
    let call = |amount: &str| {
        let ctx = format!(
            r#"{{"effect":"additive","action_classes":["financial_transaction"],"input":{{"amount_usd":{amount}}}}}"#
        );
        evaluate(
            &b,
            &input("payments.transfer", &ctx),
            &VerifiedApprovals::none(),
            &mut NoAdvisor,
        )
    };
    assert!(call("500.50").is_allow(), "500.50 is not above 500.50");
    assert!(call("500").is_allow(), "integer amounts become decimals");
    let Decision::RequireApproval { holds } = call("500.51") else {
        panic!("500.51 must hold")
    };
    assert_eq!(holds[0].rule_id.as_str(), "payments::large");
    // More precision than Cedar's four places cannot be compared: deny.
    assert!(matches!(
        call("500.50001"),
        Decision::Deny {
            reason: DenyReason::PolicyError,
            ..
        }
    ));
}

#[test]
fn compiled_rule_holds_when_optional_attribute_missing() {
    let b = compiled_bundle();
    let ctx = r#"{"effect":"additive","action_classes":["financial_transaction"],"input":{}}"#;
    let d = evaluate(
        &b,
        &input("payments.transfer", ctx),
        &VerifiedApprovals::none(),
        &mut NoAdvisor,
    );
    let Decision::RequireApproval { holds } = d else {
        panic!("missing amount must hold, got {d:?}")
    };
    assert_eq!(holds[0].rule_id.as_str(), "payments::large");
    // A null argument reads as missing: still held.
    let ctx = r#"{"effect":"additive","action_classes":["financial_transaction"],"input":{"amount_usd":null}}"#;
    let d = evaluate(
        &b,
        &input("payments.transfer", ctx),
        &VerifiedApprovals::none(),
        &mut NoAdvisor,
    );
    assert!(matches!(d, Decision::RequireApproval { .. }));
}

#[test]
fn a_class_rule_reads_the_class_set_and_only_known_classes_compile() {
    let b = compiled_bundle();
    let call = |classes: &str| {
        let ctx = format!(
            r#"{{"effect":"additive","action_classes":{classes},"input":{{"amount_usd":900}}}}"#
        );
        evaluate(
            &b,
            &input("payments.transfer", &ctx),
            &VerifiedApprovals::none(),
            &mut NoAdvisor,
        )
    };
    // A tool in several classes carries the rule of each.
    assert!(matches!(
        call(r#"["external_sink","financial_transaction"]"#),
        Decision::RequireApproval { .. }
    ));
    assert!(call(r#"["external_sink"]"#).is_allow());
    // No class set at all is an evaluation error, which denies.
    let no_set = evaluate(
        &b,
        &input(
            "payments.transfer",
            r#"{"effect":"additive","input":{"amount_usd":900}}"#,
        ),
        &VerifiedApprovals::none(),
        &mut NoAdvisor,
    );
    assert!(matches!(
        no_set,
        Decision::Deny {
            reason: DenyReason::PolicyError,
            ..
        }
    ));

    // A misspelt class would compile to a rule that never matches.
    for class in [r#""financial""#, r#""internal_record""#, r#""""#, "1"] {
        let doc = format!(
            r#"{{"id":"r","action_class":{class},"match":{{"tool":"t"}},"effect":"deny"}}"#
        );
        assert!(
            matches!(
                compile_rules("payments", doc.as_bytes()),
                Err(tatarus_policy::CompileError::Member { ref member, .. }) if member == "action_class"
            ),
            "{class}"
        );
    }
}
