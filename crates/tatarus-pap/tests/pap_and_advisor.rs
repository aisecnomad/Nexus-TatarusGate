//! End-to-end security and lifecycle tests for `tatarus-pap` (`pap` + `policy-advisor`):
//! `POL-009`, `POL-015`, `POL-018`, `POL-020..023`, `POL-025..027`, `POL-029..033`,
//! `POL-130`, `POL-131`, `POL-135..142`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::time::Duration;

use serde_json::json;
use tatarus_canon::{Limits as CanonLimits, parse as parse_canon};
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, Effect, EnforcementMode, KeyCustody,
    Namespace, PersonId, Reason, RuleId, ScopeName, SpiffeId, Subject, TaintFlags, TaintView,
    ToolName, TrustDomain, TrustTier, UnixMillis,
};
use tatarus_crypto::{RootKeyClass, SignatureAlgorithm, SigningKey, sha256};
use tatarus_pap::{
    AdvisorError, AdvisorHold, AdvisorPlacement, AdvisorReply, AdvisorRequest, AdvisorVerdict,
    BundleLoadError, BundleOwnerDoc, BundleSignError, CanaryObservation, CanaryThresholds,
    ComposedDecision, ConvergenceStatus, ConvergenceTracker, DecisionOutcomeClass, DenySource,
    EngineBundleLoader, LOCAL_ADVISOR_DEADLINE, LoadedPolicy, POLICY_BUNDLE_SCHEMA_VERSION,
    PolicyAdvisorPort, PolicyBundleDocument, RollbackCause, RolloutError, RolloutStage, ShadowCase,
    StagedRollout, ToolSchemaSpec, TrafficMetrics, compose_with_advisor, generate_policy_schema,
    lint_for_publish, rollback_policy_bundle, run_shadow_evaluation, sign_policy_bundle,
    team_owner,
};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BundleOwner, BundleSource, BundleVersion, CallContext, DecisionInput,
    PlatformFloor, PolicyAction, PolicySchema, PolicyStore, Principal, TeamPolicy, Tool,
    VerifiedApprovals, compile_rules, evaluate,
};
use tatarus_trust::{Role, StatementError, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner};

const DOMAIN: &str = "corp.example";
const T0: UnixMillis = UnixMillis(1_800_000_000_000);

fn days(n: u64) -> Duration {
    Duration::from_secs(n.saturating_mul(86_400))
}

fn build_test_roots() -> (
    TrustRoots,
    SigningKey, // alice_k1 (PolicySigner)
    SigningKey, // alice_k2 (same person alice, PolicySigner)
    SigningKey, // bob_k1   (PolicySigner)
    SigningKey, // carol_k1 (RegistryReviewer ONLY)
) {
    let root_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let alice_k1 = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let alice_k2 = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let bob_k1 = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let carol_k1 = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();

    let alice = PersonId::parse("person:alice").unwrap();
    let bob = PersonId::parse("person:bob").unwrap();
    let carol = PersonId::parse("person:carol").unwrap();

    let doc = TrustRootsDocument::new(
        TrustDomain::parse(DOMAIN).unwrap(),
        1,
        KeyCustody::Evaluation,
        vec![TrustRoot {
            class: RootKeyClass::Issuer,
            key: root_key.public_key(),
            not_before: T0,
            not_after: T0.plus(days(90)),
        }],
        vec![
            TrustSigner {
                subject: alice.clone(),
                key: alice_k1.public_key(),
                roles: BTreeSet::from([Role::PolicySigner]),
                not_after: T0.plus(days(90)),
            },
            TrustSigner {
                subject: alice,
                key: alice_k2.public_key(),
                roles: BTreeSet::from([Role::PolicySigner]),
                not_after: T0.plus(days(90)),
            },
            TrustSigner {
                subject: bob,
                key: bob_k1.public_key(),
                roles: BTreeSet::from([Role::PolicySigner]),
                not_after: T0.plus(days(90)),
            },
            TrustSigner {
                subject: carol,
                key: carol_k1.public_key(),
                roles: BTreeSet::from([Role::RegistryReviewer]),
                not_after: T0.plus(days(90)),
            },
        ],
    );
    let bytes = doc.to_canonical_bytes().unwrap();
    let digest = sha256(&bytes);
    let roots = TrustRoots::load(&bytes, &digest).unwrap();
    (roots, alice_k1, alice_k2, bob_k1, carol_k1)
}

fn refund_tools_schema() -> tatarus_pap::GeneratedSchema {
    let refund_schema = parse_canon(
        br#"{
            "type": "object",
            "properties": {
                "amount_usd": { "type": "number" },
                "order_id": { "type": "string" }
            },
            "required": ["amount_usd", "order_id"],
            "additionalProperties": false
        }"#,
        &CanonLimits::default(),
    )
    .unwrap();
    let contact_schema = parse_canon(
        br#"{
            "type": "object",
            "properties": {
                "contact_id": { "type": "string" }
            },
            "required": ["contact_id"],
            "additionalProperties": false
        }"#,
        &CanonLimits::default(),
    )
    .unwrap();

    generate_policy_schema(&[
        ToolSchemaSpec {
            backend: BackendName::parse("payments").unwrap(),
            tool: ToolName::parse("issue_refund").unwrap(),
            input_schema: refund_schema,
        },
        ToolSchemaSpec {
            backend: BackendName::parse("crm").unwrap(),
            tool: ToolName::parse("update_contact").unwrap(),
            input_schema: contact_schema,
        },
    ])
    .unwrap()
}

fn sample_input(
    backend: &str,
    tool: &str,
    amount_decimal: Option<&str>,
    record_in_task_scope: bool,
) -> DecisionInput {
    let mut input_map = serde_json::Map::new();
    let mut zones_map = serde_json::Map::new();
    if let Some(amt) = amount_decimal {
        input_map.insert(
            "amount_usd".to_owned(),
            json!({ "__extn": { "fn": "decimal", "arg": amt } }),
        );
        zones_map.insert("amount_usd".to_owned(), json!(1));
    }
    input_map.insert("order_id".to_owned(), json!("ord_secret_canary_9999"));
    zones_map.insert("order_id".to_owned(), json!(1));

    DecisionInput {
        principal: Principal {
            id: SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/billing/sa/refund-agent")).unwrap(),
            entry: BackendName::parse("refund-agent").unwrap(),
            trust_tier: TrustTier::new(1).unwrap(),
            autonomy_level: AutonomyLevel::L3,
        },
        action: PolicyAction::ToolsCall,
        resource: Tool {
            namespace: Namespace::parse("billing").unwrap(),
            backend: BackendName::parse(backend).unwrap(),
            name: ToolName::parse(tool).unwrap(),
            classes: ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction])),
            effect: Effect::Additive,
            server_trust_tier: TrustTier::new(1).unwrap(),
            agentic: false,
        },
        context: CallContext {
            sub: Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
            scope: BTreeSet::from([ScopeName::parse("payments.refund").unwrap()]),
            tree: TaintView::Known(TaintFlags::CLEAN),
            input: serde_json::Value::Object(input_map),
            arg_zones: serde_json::Value::Object(zones_map),
            record_in_task_scope,
            mode: EnforcementMode::Gateway,
            high_assurance: false,
            hops_left: 2,
            key_custody: KeyCustody::Evaluation,
            approved_rules: VerifiedApprovals::none(),
        },
    }
}

#[test]
fn schema_generation_covers_approved_tools_and_blocks_unknown_attributes() {
    let generated = refund_tools_schema();
    assert_eq!(
        generated.input_attributes,
        BTreeSet::from([
            "amount_usd".to_owned(),
            "contact_id".to_owned(),
            "order_id".to_owned(),
        ])
    );

    // Policy reading `record_in_task_scope` and declared `amount_usd` validates (`POL-021`, `POL-130`).
    let valid_team = r#"
@id("billing::allow-refund-in-scope")
permit (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    resource.backend == "payments" &&
    resource.name == "issue_refund" &&
    context.record_in_task_scope
};
"#;
    TeamPolicy::load(
        Namespace::parse("billing").unwrap(),
        &BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(1),
            schema: &generated.schema,
            policies: valid_team,
        },
    )
    .unwrap();

    // Direct read of undeclared attribute fails strict validation (`POL-021`).
    let bad_attr = r#"
@id("billing::bad-attr")
permit (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    context.input.undeclared_secret_field == "x"
};
"#;
    assert!(
        TeamPolicy::load(
            Namespace::parse("billing").unwrap(),
            &BundleSource {
                annotation_semantics: ANNOTATION_SEMANTICS,
                version: BundleVersion(1),
                schema: &generated.schema,
                policies: bad_attr,
            },
        )
        .is_err()
    );

    // Compiled JSON rule reading an optional attribute emits namespace-qualified ID + `else true` guard (`POL-025`, `POL-026`),
    // and fails strict validation on a type mismatch identically to hand-written Cedar (`POL-022`).
    let wrong_type_rule = r#"[
        {
            "id": "wrong-type-amount",
            "effect": "forbid",
            "match": { "tool": "issue_refund" },
            "when": { "arguments.amount_usd": { "eq": "not-a-decimal" } }
        }
    ]"#;
    let compiled = compile_rules(
        &BundleOwner::Team(Namespace::parse("billing").unwrap()),
        wrong_type_rule,
    )
    .unwrap();
    assert!(compiled.contains("billing::wrong-type-amount"));
    assert!(compiled.contains("else true"));
    assert!(
        TeamPolicy::load(
            Namespace::parse("billing").unwrap(),
            &BundleSource {
                annotation_semantics: ANNOTATION_SEMANTICS,
                version: BundleVersion(1),
                schema: &generated.schema,
                policies: &compiled,
            },
        )
        .is_err()
    );
}

#[test]
fn signed_platform_floor_requires_two_distinct_policy_signers_and_refuses_rollback() {
    let (roots, alice_k1, alice_k2, bob_k1, carol_k1) = build_test_roots();
    let generated = refund_tools_schema();

    let floor_v4_policies = r#"
@id("platform::deny-untrusted-refund")
forbid (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    context.tree.untrusted_content && resource.name == "issue_refund"
};
"#;
    let floor_v5_policies = r#"
@id("platform::deny-untrusted-refund")
forbid (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    context.tree.untrusted_content && resource.name == "issue_refund"
};

@id("platform::deny-huge-refund")
forbid (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    if context.input has amount_usd then context.input.amount_usd.greaterThan(decimal("10000.0000")) else true
};
"#;

    let doc_v4 = PolicyBundleDocument {
        schema_version: POLICY_BUNDLE_SCHEMA_VERSION,
        trust_domain: DOMAIN.to_owned(),
        owner: BundleOwnerDoc::Platform,
        version: BundleVersion(4),
        annotation_semantics: ANNOTATION_SEMANTICS,
        schema_digest: generated.digest,
        policies: floor_v4_policies.to_owned(),
        rollback_of: None,
    };

    let mut loader = EngineBundleLoader::new(DOMAIN, 2);

    // 1. Single signer refused (`POL-131`).
    let env_one = sign_policy_bundle(
        &doc_v4,
        &generated.schema,
        &generated.schema_text,
        &[&alice_k1],
    )
    .unwrap();
    assert!(matches!(
        loader.load_envelope(
            &env_one,
            &roots,
            &BundleOwnerDoc::Platform,
            &generated.schema,
            &generated.schema_text,
            T0,
        ),
        Err(BundleLoadError::Statement(
            StatementError::InsufficientSigners {
                required: 2,
                found: 1,
            }
        ))
    ));

    // 2. Same person signing with two different keys STILL counts as 1 person (`POL-131`).
    let env_same_person = sign_policy_bundle(
        &doc_v4,
        &generated.schema,
        &generated.schema_text,
        &[&alice_k1, &alice_k2],
    )
    .unwrap();
    assert!(matches!(
        loader.load_envelope(
            &env_same_person,
            &roots,
            &BundleOwnerDoc::Platform,
            &generated.schema,
            &generated.schema_text,
            T0,
        ),
        Err(BundleLoadError::Statement(
            StatementError::InsufficientSigners {
                required: 2,
                found: 1,
            }
        ))
    ));

    // 3. Signer without Role::PolicySigner (Carol is RegistryReviewer) does not count (`POL-131`).
    let env_wrong_role = sign_policy_bundle(
        &doc_v4,
        &generated.schema,
        &generated.schema_text,
        &[&alice_k1, &carol_k1],
    )
    .unwrap();
    assert!(matches!(
        loader.load_envelope(
            &env_wrong_role,
            &roots,
            &BundleOwnerDoc::Platform,
            &generated.schema,
            &generated.schema_text,
            T0,
        ),
        Err(BundleLoadError::Statement(
            StatementError::InsufficientSigners {
                required: 2,
                found: 1,
            }
        ))
    ));

    // 4. Two distinct PolicySigners (Alice + Bob) succeed at v4!
    let env_v4 = sign_policy_bundle(
        &doc_v4,
        &generated.schema,
        &generated.schema_text,
        &[&alice_k1, &bob_k1],
    )
    .unwrap();
    let loaded_v4 = loader
        .load_envelope(
            &env_v4,
            &roots,
            &BundleOwnerDoc::Platform,
            &generated.schema,
            &generated.schema_text,
            T0,
        )
        .unwrap();
    assert_eq!(loaded_v4.document.version, BundleVersion(4));
    assert_eq!(loaded_v4.signers.len(), 2);
    assert!(matches!(loaded_v4.loaded, LoadedPolicy::Platform(_)));

    // 5. Re-loading identical v4 bytes is idempotent (restart recovery).
    loader
        .load_envelope(
            &env_v4,
            &roots,
            &BundleOwnerDoc::Platform,
            &generated.schema,
            &generated.schema_text,
            T0,
        )
        .unwrap();

    // 6. Conflicting content at same version v4 is refused (`POL-140`).
    let doc_v4_conflict = PolicyBundleDocument {
        policies: floor_v5_policies.to_owned(),
        ..doc_v4.clone()
    };
    let env_v4_conflict = sign_policy_bundle(
        &doc_v4_conflict,
        &generated.schema,
        &generated.schema_text,
        &[&alice_k1, &bob_k1],
    )
    .unwrap();
    assert!(matches!(
        loader.load_envelope(
            &env_v4_conflict,
            &roots,
            &BundleOwnerDoc::Platform,
            &generated.schema,
            &generated.schema_text,
            T0,
        ),
        Err(BundleLoadError::ConflictingDigest {
            version: BundleVersion(4),
            ..
        })
    ));

    // 7. Upgrade to v5 succeeds.
    let doc_v5 = PolicyBundleDocument {
        version: BundleVersion(5),
        policies: floor_v5_policies.to_owned(),
        ..doc_v4.clone()
    };
    let env_v5 = sign_policy_bundle(
        &doc_v5,
        &generated.schema,
        &generated.schema_text,
        &[&alice_k1, &bob_k1],
    )
    .unwrap();
    loader
        .load_envelope(
            &env_v5,
            &roots,
            &BundleOwnerDoc::Platform,
            &generated.schema,
            &generated.schema_text,
            T0,
        )
        .unwrap();
    assert_eq!(
        loader.active_version(&BundleOwnerDoc::Platform),
        Some(BundleVersion(5))
    );

    // 8. Replaying validly signed v4 onto v5 Engine is REFUSED (`POL-140`).
    assert!(matches!(
        loader.load_envelope(
            &env_v4,
            &roots,
            &BundleOwnerDoc::Platform,
            &generated.schema,
            &generated.schema_text,
            T0,
        ),
        Err(BundleLoadError::Rollback {
            active: BundleVersion(5),
            presented: BundleVersion(4),
            ..
        })
    ));

    // 9. Rollback must re-sign under a strictly higher version (`POL-139`).
    assert!(matches!(
        rollback_policy_bundle(
            &doc_v4,
            BundleVersion(5),
            BundleVersion(5),
            &generated.schema,
            &generated.schema_text,
            &[&alice_k1, &bob_k1],
        ),
        Err(BundleSignError::RollbackVersionNotHigher { .. })
    ));

    let (doc_v6_rollback, env_v6_rollback) = rollback_policy_bundle(
        &doc_v4,
        BundleVersion(5),
        BundleVersion(6),
        &generated.schema,
        &generated.schema_text,
        &[&alice_k1, &bob_k1],
    )
    .unwrap();
    assert_eq!(doc_v6_rollback.version, BundleVersion(6));
    assert_eq!(doc_v6_rollback.rollback_of, Some(BundleVersion(4)));
    assert_eq!(doc_v6_rollback.policies, doc_v4.policies);

    // Engine running v5 accepts the re-signed v6 rollback bundle!
    let loaded_v6 = loader
        .load_envelope(
            &env_v6_rollback,
            &roots,
            &BundleOwnerDoc::Platform,
            &generated.schema,
            &generated.schema_text,
            T0,
        )
        .unwrap();
    assert_eq!(loaded_v6.document.version, BundleVersion(6));
    assert_eq!(loaded_v6.document.policies, doc_v4.policies);
    assert_eq!(
        loader.active_version(&BundleOwnerDoc::Platform),
        Some(BundleVersion(6))
    );

    // 10. Presenting bundle against a different PolicySchema fails closed.
    let base_schema = PolicySchema::parse(tatarus_policy::BASE_SCHEMA).unwrap();
    assert!(matches!(
        loader.load_envelope(
            &env_v6_rollback,
            &roots,
            &BundleOwnerDoc::Platform,
            &base_schema,
            tatarus_policy::BASE_SCHEMA,
            T0,
        ),
        Err(BundleLoadError::SchemaDigestMismatch)
    ));
}

#[test]
fn publish_lint_reports_unmatchable_rules_and_overridden_permits() {
    let generated = refund_tools_schema();
    let owner = team_owner(Namespace::parse("billing").unwrap());

    // Contradictory condition (`false`) -> Cedar flags impossible policy (`POL-136`),
    // AND permit unconditionally overridden by floor forbid -> flagged (`POL-137`).
    let floor_text = r#"
@id("platform::block-all-refunds")
forbid (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    resource.name == "issue_refund"
};
"#;
    let candidate_text = r#"
@id("billing::impossible-rule")
forbid (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    false && resource.name == "issue_refund"
};

@id("billing::shadowed-permit")
permit (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    resource.name == "issue_refund"
};
"#;

    let report = lint_for_publish(
        &owner,
        BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(1),
            schema: &generated.schema,
            policies: candidate_text,
        },
        Some(floor_text),
    );
    assert!(!report.has_errors());
    assert!(
        report
            .unmatchable_rules()
            .iter()
            .any(|r| r.contains("impossible-rule")),
        "expected unmatchable rule warning, got findings: {:?}",
        report.policy_findings
    );
    assert!(
        report.overridden_permits.iter().any(|op| {
            op.permit_rule.as_str() == "billing::shadowed-permit"
                && op.overridden_by.as_str() == "platform::block-all-refunds"
        }),
        "expected shadowed-permit to be reported as overridden by platform::block-all-refunds, got {:?}",
        report.overridden_permits
    );
}

#[test]
fn shadow_evaluation_lists_exact_changed_requests_without_leaking_values() {
    let generated = refund_tools_schema();
    let td = TrustDomain::parse(DOMAIN).unwrap();
    let ns = Namespace::parse("billing").unwrap();

    let floor = PlatformFloor::load(&BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version: BundleVersion(1),
        schema: &generated.schema,
        policies: "",
    })
    .unwrap();

    // Active bundle: allows refunds <= 500, denies > 500, denies CRM updates.
    let active_team = TeamPolicy::load(
        ns.clone(),
        &BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(1),
            schema: &generated.schema,
            policies: r#"
@id("billing::allow-refund")
permit (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    resource.backend == "payments" && resource.name == "issue_refund"
};

@id("billing::cap-500")
forbid (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    if context.input has amount_usd then context.input.amount_usd.greaterThan(decimal("500.0000")) else true
};
"#,
        },
    )
    .unwrap();

    // Candidate bundle: lowers refund cap to 100 (changes 250 from Allow->Deny) AND adds CRM update permit (changes CRM from Deny->Allow).
    let candidate_team = TeamPolicy::load(
        ns,
        &BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(2),
            schema: &generated.schema,
            policies: r#"
@id("billing::allow-refund")
permit (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    resource.backend == "payments" && resource.name == "issue_refund"
};

@id("billing::cap-100")
forbid (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    resource.name == "issue_refund" &&
    (if context.input has amount_usd then context.input.amount_usd.greaterThan(decimal("100.0000")) else true)
};

@id("billing::allow-crm-in-scope")
permit (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    resource.backend == "crm" && resource.name == "update_contact" && context.record_in_task_scope
};
"#,
        },
    )
    .unwrap();

    let floor_candidate = PlatformFloor::load(&BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version: BundleVersion(1),
        schema: &generated.schema,
        policies: "",
    })
    .unwrap();
    let active_store = PolicyStore::new(td.clone(), floor, [active_team]).unwrap();
    let candidate_store = PolicyStore::new(td, floor_candidate, [candidate_team]).unwrap();

    let cases = vec![
        // Unchanged Allow ($50 refund)
        ShadowCase {
            case_id: "case-1-small-refund".to_owned(),
            input: sample_input("payments", "issue_refund", Some("50.0000"), true),
        },
        // Changed Allow -> Deny ($250 refund)
        ShadowCase {
            case_id: "case-2-medium-refund".to_owned(),
            input: sample_input("payments", "issue_refund", Some("250.0000"), true),
        },
        // Unchanged Deny ($900 refund)
        ShadowCase {
            case_id: "case-3-large-refund".to_owned(),
            input: sample_input("payments", "issue_refund", Some("900.0000"), true),
        },
        // Changed Deny -> Allow (CRM update in scope)
        ShadowCase {
            case_id: "case-4-crm-update".to_owned(),
            input: sample_input("crm", "update_contact", None, true),
        },
    ];

    let report = run_shadow_evaluation(&active_store, &candidate_store, &cases);
    assert_eq!(report.total_replayed, 4);
    assert_eq!(report.unchanged, 2);
    assert_eq!(report.changes.len(), 2);
    assert_eq!(report.newly_denied, 1);
    assert_eq!(report.newly_allowed, 1);
    assert_eq!(report.newly_held, 0);

    let changed_ids: Vec<&str> = report.changes.iter().map(|c| c.case_id.as_str()).collect();
    assert_eq!(
        changed_ids,
        vec!["case-2-medium-refund", "case-4-crm-update"]
    );
    assert_eq!(
        report.changes[0].active_decision.outcome_class(),
        DecisionOutcomeClass::Allow
    );
    assert_eq!(
        report.changes[0].candidate_decision.outcome_class(),
        DecisionOutcomeClass::Deny
    );
    assert_eq!(
        report.changes[1].active_decision.outcome_class(),
        DecisionOutcomeClass::Deny
    );
    assert_eq!(
        report.changes[1].candidate_decision.outcome_class(),
        DecisionOutcomeClass::Allow
    );

    // Shadow report never leaks raw argument values (`ord_secret_canary_9999`).
    let dbg = format!("{report:?}");
    assert!(!dbg.contains("ord_secret_canary_9999"));
}

#[test]
fn staged_rollout_gates_publish_on_canary_auto_rolls_back_and_tracks_convergence() {
    let thresholds = CanaryThresholds {
        min_samples: 100,
        max_denial_rate_increase_bps: 200, // +2.00%
        max_error_rate_increase_bps: 50,   // +0.50%
    };
    let baseline = TrafficMetrics {
        total_requests: 1_000,
        denials: 10, // 1.00% (100 bps)
        errors: 0,   // 0.00%
    };

    // 1. Publishing before canary passes is ALWAYS refused (`POL-141`).
    let mut r1 = StagedRollout::new(BundleVersion(4), BundleVersion(5), thresholds);
    assert!(matches!(
        r1.publish(T0),
        Err(RolloutError::CanaryNotPassed {
            stage: RolloutStage::Draft
        })
    ));
    r1.mark_shadow_evaluated().unwrap();
    assert!(matches!(
        r1.publish(T0),
        Err(RolloutError::CanaryNotPassed {
            stage: RolloutStage::ShadowEvaluated
        })
    ));
    r1.start_canary().unwrap();
    assert!(matches!(
        r1.publish(T0),
        Err(RolloutError::CanaryNotPassed {
            stage: RolloutStage::CanaryRunning
        })
    ));

    // 2. Denial jump triggers automatic rollback to v4 (`POL-135`) and blocks publication (`POL-141`).
    let obs_deny_jump = r1
        .observe_canary(
            baseline,
            TrafficMetrics {
                total_requests: 100,
                denials: 10, // 10.00% (1000 bps vs 100 bps baseline -> +900 bps > 200 bps!)
                errors: 0,
            },
        )
        .unwrap();
    assert!(matches!(
        obs_deny_jump,
        CanaryObservation::AutoRolledBack {
            restored_version: BundleVersion(4),
            cause: RollbackCause::DenialJump { .. }
        }
    ));
    assert!(matches!(
        r1.publish(T0),
        Err(RolloutError::CanaryNotPassed {
            stage: RolloutStage::RolledBack { .. }
        })
    ));

    // 3. Error jump triggers automatic rollback to v4 (`POL-135`).
    let mut r2 = StagedRollout::new(BundleVersion(4), BundleVersion(5), thresholds);
    r2.mark_shadow_evaluated().unwrap();
    r2.start_canary().unwrap();
    let obs_err_jump = r2
        .observe_canary(
            baseline,
            TrafficMetrics {
                total_requests: 20,
                denials: 0,
                errors: 1, // 5.00% (500 bps > 50 bps!)
            },
        )
        .unwrap();
    assert!(matches!(
        obs_err_jump,
        CanaryObservation::AutoRolledBack {
            restored_version: BundleVersion(4),
            cause: RollbackCause::ErrorJump { .. }
        }
    ));

    // 4. Clean canary passes and unlocks publication (`POL-141`).
    let mut r3 = StagedRollout::new(BundleVersion(4), BundleVersion(5), thresholds);
    r3.mark_shadow_evaluated().unwrap();
    r3.start_canary().unwrap();
    assert_eq!(
        r3.observe_canary(
            baseline,
            TrafficMetrics {
                total_requests: 50,
                denials: 1,
                errors: 0,
            },
        )
        .unwrap(),
        CanaryObservation::Collecting {
            samples: 50,
            required: 100,
        }
    );
    assert_eq!(
        r3.observe_canary(
            baseline,
            TrafficMetrics {
                total_requests: 100,
                denials: 2, // 2.00% (200 bps vs 100 bps -> +100 bps <= 200 bps)
                errors: 0,
            },
        )
        .unwrap(),
        CanaryObservation::Passed
    );
    assert_eq!(r3.publish(T0).unwrap(), BundleVersion(5));

    // 5. Convergence tracking within rollout window (`POL-142`).
    let mut tracker = ConvergenceTracker::new(
        BundleVersion(5),
        T0,
        Duration::from_secs(60),
        [
            ("engine-a".to_owned(), BundleVersion(4)),
            ("engine-b".to_owned(), BundleVersion(4)),
        ],
    );
    tracker.report_engine_version("engine-a", BundleVersion(5));
    // Within 60 s window -> InProgress.
    assert_eq!(
        tracker.check(T0.plus(Duration::from_secs(30))),
        ConvergenceStatus::InProgress {
            pending_engines: vec!["engine-b".to_owned()]
        }
    );
    // Past 60 s window with engine-b still at v4 -> LaggingAlert!
    assert_eq!(
        tracker.check(T0.plus(Duration::from_secs(61))),
        ConvergenceStatus::LaggingAlert {
            lagging_engines: vec!["engine-b".to_owned()]
        }
    );
    // Once engine-b catches up -> Converged.
    tracker.report_engine_version("engine-b", BundleVersion(5));
    assert_eq!(
        tracker.check(T0.plus(Duration::from_secs(62))),
        ConvergenceStatus::Converged
    );
}

struct StubAdvisor {
    calls: usize,
    last_request: Option<AdvisorRequest>,
    last_deadline: Option<Duration>,
    response: Result<AdvisorReply, AdvisorError>,
}

impl StubAdvisor {
    fn new(response: Result<AdvisorReply, AdvisorError>) -> Self {
        Self {
            calls: 0,
            last_request: None,
            last_deadline: None,
            response,
        }
    }
}

impl PolicyAdvisorPort for StubAdvisor {
    fn advise(
        &mut self,
        request: &AdvisorRequest,
        deadline: Duration,
    ) -> Result<AdvisorReply, AdvisorError> {
        self.calls = self.calls.saturating_add(1);
        self.last_request = Some(request.clone());
        self.last_deadline = Some(deadline);
        self.response.clone()
    }
}

#[test]
fn restrict_only_external_policy_advisor_enforces_all_invariants() {
    let generated = refund_tools_schema();
    let td = TrustDomain::parse(DOMAIN).unwrap();
    let ns = Namespace::parse("billing").unwrap();

    let floor = PlatformFloor::load(&BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version: BundleVersion(1),
        schema: &generated.schema,
        policies: "",
    })
    .unwrap();
    let team = TeamPolicy::load(
        ns,
        &BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(1),
            schema: &generated.schema,
            policies: r#"
@id("billing::scoped-refund-permit")
permit (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    resource.backend == "payments" && resource.name == "issue_refund"
};

@id("billing::large-refund")
@effect("require_approval")
@approvers("group:finance-leads")
@rota("finance-oncall")
forbid (principal, action == Tatarus::Action::"tools/call", resource)
when {
    if context.input has amount_usd
    then context.input.amount_usd.greaterThan(decimal("500.0000"))
    else true
}
unless { context.approved_rules.contains("billing::large-refund") };

"#,
        },
    )
    .unwrap();
    let store = PolicyStore::new(td, floor, [team]).unwrap();

    let allowed_input = sample_input("payments", "issue_refund", Some("50.0000"), true);
    let denied_input = sample_input("crm", "update_contact", None, true);

    // 1. Deadline placement limits (`POL-033`): local = 5ms, remote <= 50ms, > 50ms refused.
    assert_eq!(
        AdvisorPlacement::LocalHost.deadline(),
        LOCAL_ADVISOR_DEADLINE
    );
    assert!(AdvisorPlacement::remote(Duration::ZERO).is_err());
    assert!(AdvisorPlacement::remote(Duration::from_millis(51)).is_err());
    let remote_30ms = AdvisorPlacement::remote(Duration::from_millis(30)).unwrap();
    assert_eq!(remote_30ms.deadline(), Duration::from_millis(30));

    // 2. No advisor configured -> Cedar permit stands with zero advisor calls (`POL-009`).
    let cedar_allow = evaluate(&store, &allowed_input);
    let no_adv = compose_with_advisor(&allowed_input, cedar_allow, None);
    assert!(matches!(no_adv, ComposedDecision::Allow(ref p) if p.covers(&allowed_input)));

    // 3. Cedar Deny + Advisor Allow -> STILL Denied (`POL-020`, `POL-023`, `POL-031`).
    let mut allow_all = StubAdvisor::new(Ok(AdvisorReply {
        verdict: AdvisorVerdict::Allow,
        elapsed: Duration::from_millis(1),
    }));
    let cedar_deny = evaluate(&store, &denied_input);
    let composed_deny = compose_with_advisor(
        &denied_input,
        cedar_deny,
        Some((&mut allow_all, AdvisorPlacement::LocalHost)),
    );
    assert!(matches!(
        composed_deny,
        ComposedDecision::Deny {
            source: DenySource::Cedar,
            reason: Reason::PolicyDenied,
            ..
        }
    ));
    // Short-circuited: advisor wasn't even called when Cedar already denied.
    assert_eq!(allow_all.calls, 0);

    // 4. Cedar Allow + Advisor Allow (within 5 ms) -> Allow(Permit), exact DecisionInput sent (`POL-029`, `POL-031`).
    let mut local_ok = StubAdvisor::new(Ok(AdvisorReply {
        verdict: AdvisorVerdict::Allow,
        elapsed: Duration::from_millis(4),
    }));
    let cedar_allow = evaluate(&store, &allowed_input);
    let composed_allow = compose_with_advisor(
        &allowed_input,
        cedar_allow,
        Some((&mut local_ok, AdvisorPlacement::LocalHost)),
    );
    assert!(matches!(composed_allow, ComposedDecision::Allow(ref p) if p.covers(&allowed_input)));
    assert_eq!(local_ok.calls, 1);
    assert_eq!(local_ok.last_deadline, Some(Duration::from_millis(5)));
    assert_eq!(
        local_ok.last_request.unwrap(),
        AdvisorRequest::from_decision_input(&allowed_input)
    );

    // 5. Cedar Allow + Advisor Deny -> Denied by Advisor (`POL-009`, `POL-015`, `POL-023`).
    let mut opa_deny = StubAdvisor::new(Ok(AdvisorReply {
        verdict: AdvisorVerdict::Deny {
            advisor_rule: Some("opa::billing::freeze-window".to_owned()),
        },
        elapsed: Duration::from_millis(2),
    }));
    let composed_opa_deny = compose_with_advisor(
        &allowed_input,
        evaluate(&store, &allowed_input),
        Some((&mut opa_deny, AdvisorPlacement::LocalHost)),
    );
    assert!(matches!(
        composed_opa_deny,
        ComposedDecision::Deny {
            source: DenySource::Advisor,
            reason: Reason::PolicyDenied,
            advisor_rule: Some(ref r),
            ..
        } if r == "opa::billing::freeze-window"
    ));

    // 6. Cedar Allow + Advisor RequireApproval -> RequireApproval (`POL-030`).
    let hold_rule = RuleId::parse("billing::opa-manual-check").unwrap();
    let mut opa_hold = StubAdvisor::new(Ok(AdvisorReply {
        verdict: AdvisorVerdict::RequireApproval {
            hold: AdvisorHold {
                rule: hold_rule.clone(),
                category: Some("financial_review".to_owned()),
            },
        },
        elapsed: Duration::from_millis(12),
    }));
    let composed_hold = compose_with_advisor(
        &allowed_input,
        evaluate(&store, &allowed_input),
        Some((&mut opa_hold, remote_30ms)),
    );
    assert!(matches!(
        composed_hold,
        ComposedDecision::RequireApproval {
            advisor_hold: Some(ref h),
            ..
        } if h.rule == hold_rule
    ));

    // Unusable replies are policy errors. The advisor cannot impersonate the
    // platform or a Cedar rule that already holds this call.
    let held_input = sample_input("payments", "issue_refund", Some("600.0000"), true);
    assert!(matches!(
        evaluate(&store, &held_input),
        tatarus_policy::Decision::RequireApproval(_)
    ));
    for (input, response) in [
        (&allowed_input, Err(AdvisorError::MalformedReply)),
        (
            &allowed_input,
            Ok(AdvisorVerdict::Deny {
                advisor_rule: Some("platform::audit".to_owned()),
            }),
        ),
        (
            &allowed_input,
            Ok(AdvisorVerdict::RequireApproval {
                hold: AdvisorHold {
                    rule: RuleId::parse("platform::audit").unwrap(),
                    category: None,
                },
            }),
        ),
        (
            &held_input,
            Ok(AdvisorVerdict::RequireApproval {
                hold: AdvisorHold {
                    rule: RuleId::parse("billing::large-refund").unwrap(),
                    category: None,
                },
            }),
        ),
    ] {
        let mut stub = StubAdvisor::new(response.map(|verdict| AdvisorReply {
            verdict,
            elapsed: Duration::ZERO,
        }));
        let decision = compose_with_advisor(
            input,
            evaluate(&store, input),
            Some((&mut stub, AdvisorPlacement::LocalHost)),
        );
        assert!(matches!(
            decision,
            ComposedDecision::Deny {
                source: DenySource::Advisor,
                reason: Reason::PolicyError,
                cedar_denial: None,
                advisor_rule: None
            }
        ));
    }

    // 7. Advisor unavailable -> HTTP 503 + Retry-After, NEVER Allow (`POL-018`).
    let mut opa_down = StubAdvisor::new(Err(AdvisorError::Unavailable));
    let composed_down = compose_with_advisor(
        &allowed_input,
        evaluate(&store, &allowed_input),
        Some((&mut opa_down, remote_30ms)),
    );
    assert!(matches!(
        composed_down,
        ComposedDecision::Outage(ref o)
            if o.http_status == 503
                && o.retry_after_secs >= 1
                && o.reason == Reason::DependencyUnavailable
    ));

    // 8. Advisor replies Allow LATE (6 ms > 5 ms local deadline) -> HTTP 503 Timeout, NEVER Allow (`POL-018`, `POL-033`).
    let mut opa_late = StubAdvisor::new(Ok(AdvisorReply {
        verdict: AdvisorVerdict::Allow,
        elapsed: Duration::from_millis(6),
    }));
    let composed_late = compose_with_advisor(
        &allowed_input,
        evaluate(&store, &allowed_input),
        Some((&mut opa_late, AdvisorPlacement::LocalHost)),
    );
    assert!(matches!(
        composed_late,
        ComposedDecision::Outage(ref o)
            if o.http_status == 503
                && o.retry_after_secs >= 1
                && matches!(o.detail, AdvisorError::Timeout { deadline_ms: 5 })
    ));
}
