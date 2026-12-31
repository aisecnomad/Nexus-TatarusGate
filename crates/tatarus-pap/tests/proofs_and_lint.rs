//! Publish-time proofs, schema generation, JSON rule compilation, and PAP lint tests
//! (`POL-021`, `POL-022`, `POL-025..026`, `POL-053`, `POL-055..056`, `POL-060..064`,
//! `POL-070`, `POL-123`, `POL-130`, `POL-136..137`, `RMP-049`).

#![cfg(test)]

mod common;

use common::{NOW_MS, make_keyring, make_payments_backend, make_refund_input};
use tatarus_canon::{Limits, parse};
use tatarus_core::{Namespace, RuleId, ScopeName, ToolName, UnixMillis};
use tatarus_crypto::Signer;
use tatarus_pap::{
    ConfinementAxis, PapLintKind, ProofError, SchemaGenError, TeamBundleEntry, TeamInventory,
    bundle::SignPlatformRequest, compile_team_json_rules, generate_policy_schema_from_backends,
    lint_bundle, prove_team_bundle, sign_platform_bundle,
};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BundleOwner, BundleSource, BundleVersion, Decision, FindingKind, evaluate,
};
use tatarus_registry::ToolEntry;
use tatarus_registry::pin::pin_tool_definition;

#[test]
fn schema_generation_captures_approved_tool_types_and_rejects_conflicts() {
    let backend = make_payments_backend(true);
    let schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
    assert!(schema.text().contains("record_in_task_scope: Bool"));
    assert!(schema.text().contains("invoice_id: String"));
    assert!(schema.text().contains("amount_usd?: decimal"));

    // Referencing an unknown attribute fails strict bundle validation (`POL-021`, `POL-117`).
    let keyring = make_keyring();
    let finance = Namespace::parse("finance").unwrap();
    let bad_cedar = r#"
        @id("bad-attr")
        permit (principal, action, resource)
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance" &&
            context.input.nonexistent_field == "x"
        };
    "#;
    let err = prove_team_bundle(
        &keyring.trust_domain,
        &finance,
        BundleVersion(1),
        &schema,
        bad_cedar,
        &TeamInventory::default(),
    )
    .unwrap_err();
    assert!(matches!(err, ProofError::EngineLoad { .. }));

    // Conflicting argument types across tools fail closed (`SchemaGenError::ConflictingArgumentType`).
    let mut conflicting_backend = make_payments_backend(true);
    let raw_second = br#"{
        "name": "other_tool",
        "description": "Conflicting invoice_id type",
        "inputSchema": {
            "type": "object",
            "properties": {
                "invoice_id": { "type": "integer" }
            }
        }
    }"#;
    let val_second = parse(raw_second, &Limits::DEFAULT).unwrap();
    let pin_second = pin_tool_definition(&val_second).unwrap();
    conflicting_backend.tools.push(ToolEntry::new(
        ToolName::parse("other_tool").unwrap(),
        val_second,
        pin_second,
        ScopeName::parse("payments:other").unwrap(),
    ));
    let conflict_err = generate_policy_schema_from_backends(&[&conflicting_backend]).unwrap_err();
    assert!(matches!(
        conflict_err,
        SchemaGenError::ConflictingArgumentType { .. }
    ));
}

#[test]
fn team_confinement_rejects_foreign_principal_or_resource_with_engine_counterexample() {
    let keyring = make_keyring();
    let backend = make_payments_backend(true);
    let schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
    let finance = Namespace::parse("finance").unwrap();

    // 1. Unconfined principal (`resource.namespace == "finance"` only) -> fails with Principal counterexample!
    let unconfined_principal = r#"
        @id("open-principal")
        permit (
            principal,
            action == Tatarus::Action::"tools/call",
            resource
        )
        when {
            resource.namespace == "finance" &&
            resource.name == "issue_refund"
        };
    "#;
    let err_p = prove_team_bundle(
        &keyring.trust_domain,
        &finance,
        BundleVersion(1),
        &schema,
        unconfined_principal,
        &TeamInventory::default(),
    )
    .unwrap_err();
    let ProofError::TeamConfinementViolation(cx) = err_p else {
        panic!("expected TeamConfinementViolation, got {err_p:?}");
    };
    assert_eq!(cx.axis, ConfinementAxis::Principal);
    assert_eq!(cx.rule.as_str(), "finance::open-principal");
    assert!(
        cx.confirmed_by_engine,
        "tatarus_policy::evaluate must confirm the synthesized cross-team match"
    );

    // 2. Unconfined resource (`principal.namespace == "finance"` only) -> fails with Resource counterexample!
    let unconfined_resource = r#"
        @id("open-resource")
        permit (
            principal,
            action == Tatarus::Action::"tools/call",
            resource
        )
        when {
            principal.namespace == "finance" &&
            resource.name == "issue_refund"
        };
    "#;
    let err_r = prove_team_bundle(
        &keyring.trust_domain,
        &finance,
        BundleVersion(1),
        &schema,
        unconfined_resource,
        &TeamInventory::default(),
    )
    .unwrap_err();
    let ProofError::TeamConfinementViolation(cx) = err_r else {
        panic!("expected TeamConfinementViolation, got {err_r:?}");
    };
    assert_eq!(cx.axis, ConfinementAxis::Resource);
    assert_eq!(cx.rule.as_str(), "finance::open-resource");
    assert!(cx.confirmed_by_engine);

    // 3. Adversarial disjunction `principal.namespace == "finance" || context.boundary` must NOT bypass Proof 1!
    let disjunctive_smuggle = r#"
        @id("smuggle-or")
        permit (principal, action, resource)
        when {
            (principal.namespace == "finance" || context.boundary) &&
            resource.namespace == "finance"
        };
    "#;
    assert!(matches!(
        prove_team_bundle(
            &keyring.trust_domain,
            &finance,
            BundleVersion(1),
            &schema,
            disjunctive_smuggle,
            &TeamInventory::default(),
        ),
        Err(ProofError::TeamConfinementViolation(_))
    ));

    // 4. Properly confined team policy (including compiled JSON rules + Registry owned backend) passes!
    let inventory = TeamInventory::from_owned_backends([(finance.clone(), backend)]);
    let json_rules = r#"[
        {
            "id": "refunds-over-500-hold",
            "action_class": "financial_transaction",
            "match": { "backend": "payments-mcp", "tool": "issue_refund" },
            "when": { "arguments.amount_usd": { "gt": 500 } },
            "effect": "require_approval",
            "approvers": { "group": "finance-leads", "rota": "finance-oncall" }
        }
    ]"#;
    let compiled_hold = compile_team_json_rules(&finance, json_rules).unwrap();
    let confined_permit = r#"
        @id("allow-finance-refunds")
        permit (
            principal == Tatarus::Agent::"spiffe://prod.tatarus.internal/ns/finance/sa/refund-agent",
            action == Tatarus::Action::"tools/call",
            resource == Tatarus::Tool::"payments-mcp/issue_refund"
        )
        when { context.record_in_task_scope };
    "#;
    let combined = format!("{confined_permit}\n{compiled_hold}");
    let (_, report) = prove_team_bundle(
        &keyring.trust_domain,
        &finance,
        BundleVersion(1),
        &schema,
        &combined,
        &inventory,
    )
    .unwrap();
    assert!(report.team_confinement_proved);
    assert!(report.non_skippable_forbids_proved);
}

#[test]
fn floor_monotonicity_blocks_quiet_weakening_and_enforces_two_signer_exceptions() {
    let keyring = make_keyring();
    let backend = make_payments_backend(true);
    let schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
    let finance = Namespace::parse("finance").unwrap();
    let inventory = TeamInventory::from_owned_backends([(finance.clone(), backend)]);
    let as_of = UnixMillis(NOW_MS);

    let floor_v1 = r#"
        @id("block-destructive")
        forbid (principal, action, resource)
        when { resource.effect == "destructive" };

        @id("hold-large-refund")
        @effect("require_approval")
        @approvers("group:finance-leads")
        @rota("finance-oncall")
        @approver_count("2")
        @code_mode("entry")
        forbid (principal, action, resource)
        when {
            if context.input has amount_usd then
                context.input.amount_usd.greaterThan(decimal("500.0000"))
            else
                true
        }
        unless { context.approved_rules.contains("platform::hold-large-refund") };
    "#;

    let team_cedar = r#"
        @id("allow-refund")
        permit (principal, action, resource)
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance"
        };
    "#;

    // Removing `block-destructive` without naming an exception fails Proof 2 with a counterexample!
    let weakened_floor = r#"
        @id("hold-large-refund")
        @effect("require_approval")
        @approvers("group:finance-leads")
        @rota("finance-oncall")
        @approver_count("2")
        @code_mode("entry")
        forbid (principal, action, resource)
        when {
            if context.input has amount_usd then
                context.input.amount_usd.greaterThan(decimal("500.0000"))
            else
                true
        }
        unless { context.approved_rules.contains("platform::hold-large-refund") };
    "#;

    let two_signers: [&dyn Signer; 2] = [&keyring.alice, &keyring.bob];
    let err_no_exc = sign_platform_bundle(SignPlatformRequest {
        trust_domain: keyring.trust_domain.clone(),
        version: BundleVersion(2),
        schema: &schema,
        floor_cedar: weakened_floor.to_owned(),
        teams: vec![TeamBundleEntry {
            namespace: finance.clone(),
            cedar: team_cedar.to_owned(),
        }],
        previous_floor: Some((floor_v1, &schema)),
        floor_exceptions: Vec::new(),
        inventory: &inventory,
        recorded_corpus: &[],
        roots: &keyring.roots,
        signers: &two_signers,
        as_of,
    })
    .unwrap_err();
    assert!(matches!(
        err_no_exc,
        tatarus_pap::BundleSignError::Proof(ProofError::FloorMonotonicityViolation(_))
    ));

    // Weakening `@approver_count("2")` -> `@approver_count("1")` also fails Proof 2!
    let weakened_hold_count = floor_v1.replace("@approver_count(\"2\")", "@approver_count(\"1\")");
    let corpus = [make_refund_input("750.0000")];
    let err_count = sign_platform_bundle(SignPlatformRequest {
        trust_domain: keyring.trust_domain.clone(),
        version: BundleVersion(2),
        schema: &schema,
        floor_cedar: weakened_hold_count,
        teams: vec![TeamBundleEntry {
            namespace: finance.clone(),
            cedar: team_cedar.to_owned(),
        }],
        previous_floor: Some((floor_v1, &schema)),
        floor_exceptions: Vec::new(),
        inventory: &inventory,
        recorded_corpus: &corpus,
        roots: &keyring.roots,
        signers: &two_signers,
        as_of,
    })
    .unwrap_err();
    assert!(matches!(
        err_count,
        tatarus_pap::BundleSignError::Proof(ProofError::FloorMonotonicityViolation(_))
    ));

    // Naming the exception with ONLY ONE signer (or two keys of the SAME person!) fails!
    let same_person_two_keys: [&dyn Signer; 2] = [&keyring.alice, &keyring.alice_second_key];
    let err_one_person = sign_platform_bundle(SignPlatformRequest {
        trust_domain: keyring.trust_domain.clone(),
        version: BundleVersion(2),
        schema: &schema,
        floor_cedar: weakened_floor.to_owned(),
        teams: vec![TeamBundleEntry {
            namespace: finance.clone(),
            cedar: team_cedar.to_owned(),
        }],
        previous_floor: Some((floor_v1, &schema)),
        floor_exceptions: vec![RuleId::parse("platform::block-destructive").unwrap()],
        inventory: &inventory,
        recorded_corpus: &[],
        roots: &keyring.roots,
        signers: &same_person_two_keys,
        as_of,
    })
    .unwrap_err();
    assert!(matches!(
        err_one_person,
        tatarus_pap::BundleSignError::Proof(ProofError::FloorExceptionNeedsTwoSigners {
            signer_count: 1
        })
    ));

    // Naming the exception with TWO distinct `Role::PolicySigner` people succeeds (`POL-062`)!
    let (_env, report, verified_signers) = sign_platform_bundle(SignPlatformRequest {
        trust_domain: keyring.trust_domain,
        version: BundleVersion(2),
        schema: &schema,
        floor_cedar: weakened_floor.to_owned(),
        teams: vec![TeamBundleEntry {
            namespace: finance,
            cedar: team_cedar.to_owned(),
        }],
        previous_floor: Some((floor_v1, &schema)),
        floor_exceptions: vec![RuleId::parse("platform::block-destructive").unwrap()],
        inventory: &inventory,
        recorded_corpus: &corpus,
        roots: &keyring.roots,
        signers: &two_signers,
        as_of,
    })
    .unwrap();
    assert!(report.floor_monotonicity_proved);
    assert_eq!(verified_signers.len(), 2);
}

#[test]
fn floor_monotonicity_rejects_cross_type_long_decimal_subsumption() {
    let keyring = make_keyring();
    let finance = Namespace::parse("finance").unwrap();
    let as_of = UnixMillis(NOW_MS);

    let make_backend_with_item_count = |json_type: &str| {
        let mut backend = make_payments_backend(true);
        backend.tools.clear();
        let raw_tool = format!(
            r#"{{
                "name": "issue_refund",
                "description": "Refund with {json_type} item_count",
                "inputSchema": {{
                    "type": "object",
                    "required": ["invoice_id"],
                    "properties": {{
                        "invoice_id": {{ "type": "string" }},
                        "item_count": {{ "type": "{json_type}" }}
                    }}
                }}
            }}"#
        );
        let val = parse(raw_tool.as_bytes(), &Limits::DEFAULT).unwrap();
        let pin = pin_tool_definition(&val).unwrap();
        backend.tools.push(ToolEntry::new(
            ToolName::parse("issue_refund").unwrap(),
            val,
            pin,
            ScopeName::parse("payments:refund").unwrap(),
        ));
        backend
    };

    // Retype `item_count` from `number` (`decimal`, 10^-4-scaled) to `integer` (`Long`).
    // `decimal("0.0600")` has scaled value `600`, which previously compared `>= 500`
    // against raw `Long(500)` and silently allowed an 8,333x floor weakening.
    let prev_backend = make_backend_with_item_count("number");
    let prev_schema = generate_policy_schema_from_backends(&[&prev_backend]).unwrap();
    let next_backend = make_backend_with_item_count("integer");
    let next_schema = generate_policy_schema_from_backends(&[&next_backend]).unwrap();
    let next_inventory = TeamInventory::from_owned_backends([(finance.clone(), next_backend)]);

    let prev_floor = r#"
        @id("hold-small-decimal")
        @effect("require_approval")
        @approvers("group:finance-leads")
        @rota("finance-oncall")
        @approver_count("2")
        @code_mode("entry")
        forbid (principal, action, resource)
        when {
            if context.input has item_count then
                context.input.item_count.greaterThan(decimal("0.0600"))
            else
                true
        }
        unless { context.approved_rules.contains("platform::hold-small-decimal") };
    "#;

    let next_floor = r#"
        @id("hold-small-decimal")
        @effect("require_approval")
        @approvers("group:finance-leads")
        @rota("finance-oncall")
        @approver_count("2")
        @code_mode("entry")
        forbid (principal, action, resource)
        when {
            if context.input has item_count then
                context.input.item_count > 500
            else
                true
        }
        unless { context.approved_rules.contains("platform::hold-small-decimal") };
    "#;

    let team_cedar = r#"
        @id("allow-refund")
        permit (principal, action, resource)
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance"
        };
    "#;

    let two_signers: [&dyn Signer; 2] = [&keyring.alice, &keyring.bob];
    let err = sign_platform_bundle(SignPlatformRequest {
        trust_domain: keyring.trust_domain.clone(),
        version: BundleVersion(2),
        schema: &next_schema,
        floor_cedar: next_floor.to_owned(),
        teams: vec![TeamBundleEntry {
            namespace: finance.clone(),
            cedar: team_cedar.to_owned(),
        }],
        previous_floor: Some((prev_floor, &prev_schema)),
        floor_exceptions: Vec::new(),
        inventory: &next_inventory,
        recorded_corpus: &[],
        roots: &keyring.roots,
        signers: &two_signers,
        as_of,
    })
    .unwrap_err();
    assert!(
        matches!(
            err,
            tatarus_pap::BundleSignError::Proof(ProofError::FloorMonotonicityViolation(_))
        ),
        "expected FloorMonotonicityViolation, got {err:?}"
    );

    // Naming the explicit exception with two distinct policy signers succeeds.
    let (_env, report, signers) = sign_platform_bundle(SignPlatformRequest {
        trust_domain: keyring.trust_domain,
        version: BundleVersion(2),
        schema: &next_schema,
        floor_cedar: next_floor.to_owned(),
        teams: vec![TeamBundleEntry {
            namespace: finance,
            cedar: team_cedar.to_owned(),
        }],
        previous_floor: Some((prev_floor, &prev_schema)),
        floor_exceptions: vec![RuleId::parse("platform::hold-small-decimal").unwrap()],
        inventory: &next_inventory,
        recorded_corpus: &[],
        roots: &keyring.roots,
        signers: &two_signers,
        as_of,
    })
    .unwrap();
    assert!(report.floor_monotonicity_proved);
    assert_eq!(signers.len(), 2);
}

#[test]
fn non_skippable_forbids_currency_pairing_velocity_limits_and_lint_hold() {
    let keyring = make_keyring();
    let finance = Namespace::parse("finance").unwrap();
    let backend_with_vel = make_payments_backend(true);
    let schema = generate_policy_schema_from_backends(&[&backend_with_vel]).unwrap();
    let inv_with_vel = TeamInventory::from_owned_backends([(finance.clone(), backend_with_vel)]);

    // 1. Three known-bad patterns (`POL-055`, `POL-056`, `POL-063`):
    //    (a) unparseable operator, (b) unguarded optional read, (c) `||`-combined `has` guard.
    for bad in [
        "@id(\"bad-op\") forbid (principal, action, resource) when { resource.namespace == \"finance\" && resource.name === \"x\" };",
        "@id(\"unguarded\") forbid (principal, action, resource) when { resource.namespace == \"finance\" && context.input.retry_count > 3 };",
        "@id(\"or-guard\") forbid (principal, action, resource) when { resource.namespace == \"finance\" && ((context.input has retry_count && context.input.retry_count > 3) || context.high_assurance) };",
    ] {
        assert!(
            prove_team_bundle(
                &keyring.trust_domain,
                &finance,
                BundleVersion(1),
                &schema,
                bad,
                &inv_with_vel,
            )
            .is_err(),
            "known-bad pattern should fail: {bad}"
        );
    }

    // 2. `POL-070`: Unqualified `amount` without `currency == "<ISO4217>"` is rejected; with ISO 4217 `currency == "EUR"` passes!
    let unqualified_amount = r#"
        @id("raw-amount")
        forbid (principal, action, resource)
        when {
            resource.namespace == "finance" &&
            (if context.input has amount then
                context.input.amount.greaterThan(decimal("100.0000"))
            else
                true)
        };
    "#;
    assert!(matches!(
        prove_team_bundle(
            &keyring.trust_domain,
            &finance,
            BundleVersion(1),
            &schema,
            unqualified_amount,
            &inv_with_vel,
        ),
        Err(ProofError::UnqualifiedAmountWithoutCurrency { .. })
    ));

    // Flat `&&` with `else true` fails open when `currency` is omitted and `amount <= 100`.
    let flat_else_true_bypass = r#"
        @id("eur-amount-bypass")
        forbid (principal, action, resource)
        when {
            resource.namespace == "finance" &&
            (if context.input has currency then context.input.currency == "EUR" else true) &&
            (if context.input has amount then context.input.amount.greaterThan(decimal("100.0000")) else true)
        };
    "#;
    assert!(matches!(
        prove_team_bundle(
            &keyring.trust_domain,
            &finance,
            BundleVersion(1),
            &schema,
            flat_else_true_bypass,
            &inv_with_vel,
        ),
        Err(ProofError::UnqualifiedAmountWithoutCurrency { .. })
    ));

    // Properly nested: omitting `currency` unconditionally fires `forbid`, while
    // present `currency` requires ISO "EUR" before evaluating the `amount` threshold.
    let qualified_with_iso = r#"
        @id("eur-amount")
        forbid (principal, action, resource)
        when {
            resource.namespace == "finance" &&
            (if context.input has currency then (
                context.input.currency == "EUR" &&
                (if context.input has amount then context.input.amount.greaterThan(decimal("100.0000")) else true)
            ) else true)
        };
    "#;
    prove_team_bundle(
        &keyring.trust_domain,
        &finance,
        BundleVersion(1),
        &schema,
        qualified_with_iso,
        &inv_with_vel,
    )
    .unwrap();

    // 3. `POL-123`: Financial per-call threshold without Registry `cumulative_limit` is rejected!
    let backend_no_vel = make_payments_backend(false);
    let inv_no_vel = TeamInventory::from_owned_backends([(finance.clone(), backend_no_vel)]);
    let per_call_rule = r#"
        @id("per-call-no-vel")
        forbid (principal, action, resource)
        when {
            resource.namespace == "finance" &&
            resource.name == "issue_refund" &&
            (if context.input has amount_usd then context.input.amount_usd.greaterThan(decimal("500.0000")) else true)
        };
    "#;
    assert!(matches!(
        prove_team_bundle(
            &keyring.trust_domain,
            &finance,
            BundleVersion(1),
            &schema,
            per_call_rule,
            &inv_no_vel,
        ),
        Err(ProofError::ThresholdWithoutVelocityLimit { .. })
    ));

    // 4. `POL-136` & `POL-137`: `lint_bundle` reports unmatchable contradictory rule and overridden permit!
    let lint_target = r#"
        @id("never-matches")
        forbid (principal, action, resource)
        when {
            resource.namespace == "finance" &&
            resource.name == "issue_refund" &&
            resource.name == "cancel_refund"
        };

        @id("broad-forbid")
        forbid (principal, action, resource)
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance"
        };

        @id("dead-permit")
        permit (
            principal,
            action == Tatarus::Action::"tools/call",
            resource
        )
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance" &&
            resource.name == "issue_refund"
        };
    "#;
    let findings = lint_bundle(
        &BundleOwner::Team(finance),
        &BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(1),
            schema: &schema,
            policies: lint_target,
        },
        None,
    );
    assert!(findings.iter().any(|f| {
        f.rule.as_ref().map(RuleId::as_str) == Some("finance::never-matches")
            && f.kind == PapLintKind::UnmatchableRule
    }));
    assert!(findings.iter().any(|f| {
        f.rule.as_ref().map(RuleId::as_str) == Some("finance::dead-permit")
            && matches!(
                &f.kind,
                PapLintKind::PermitAlwaysOverridden { overriding_forbid }
                    if overriding_forbid.as_str() == "finance::broad-forbid"
            )
    }));

    // Verify that `tatarus_policy::evaluate` confirms `dead-permit` is indeed overridden!
    let (store, _) = tatarus_pap::prove_platform_bundle(&tatarus_pap::proofs::PlatformProofInput {
        trust_domain: &keyring.trust_domain,
        version: BundleVersion(1),
        schema: &schema,
        floor_cedar: "",
        teams: &[(Namespace::parse("finance").unwrap(), lint_target.to_owned())],
        previous_floor: None,
        floor_exceptions: &[],
        distinct_signer_count: 2,
        inventory: &inv_with_vel,
        recorded_corpus: &[],
    })
    .unwrap();
    assert!(matches!(
        evaluate(&store, &make_refund_input("10.0000")),
        Decision::Deny(_)
    ));
}

#[test]
fn pol070_currency_bypass_pol123_cross_tool_velocity_and_tools_list_floor_probes_fail_closed() {
    let keyring = make_keyring();
    let mut backend = make_payments_backend(true);
    let finance = Namespace::parse("finance").unwrap();

    // Add a second financial tool (`wire_transfer`) to test POL-123 across multiple financial tools (`NTG-SWARM-011`).
    let raw_wire = br#"{
        "name": "wire_transfer",
        "description": "Send wire transfer",
        "inputSchema": {
            "type": "object",
            "required": ["invoice_id"],
            "properties": {
                "invoice_id": { "type": "string" },
                "amount_usd": { "type": "number" },
                "currency": { "type": "string" }
            }
        }
    }"#;
    let val_wire = parse(raw_wire, &Limits::DEFAULT).unwrap();
    let pin_wire = pin_tool_definition(&val_wire).unwrap();
    let wire_tool = ToolEntry::new(
        ToolName::parse("wire_transfer").unwrap(),
        val_wire,
        pin_wire,
        ScopeName::parse("payments:wire").unwrap(),
    )
    .with_action_classes(vec![tatarus_core::ActionClass::FinancialTransaction]);
    backend.tools.push(wire_tool);

    let schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
    assert!(
        schema.text().contains("type ListContext"),
        "schema must declare ListContext with optional input fields for tools/list (AG-AUD-026)"
    );

    // 1. POL-070: Unqualified `amount` with negated currency (`currency != "USD"`), invalid ISO-4217 (`"BOGUS"`),
    // or `if ... then ... else true` on a `permit` MUST all fail closed (`Grok-2`, `AG-AUD-004`, `NTG-SWARM-010`).
    for bad_currency_cedar in [
        r#"
            @id("negated-currency")
            permit (principal, action == Tatarus::Action::"tools/call", resource)
            when {
                principal.namespace == "finance" &&
                resource.namespace == "finance" &&
                context.input has amount &&
                context.input has currency &&
                context.input.amount.lessThan(decimal("100.0000")) &&
                context.input.currency != "USD"
            };
        "#,
        r#"
            @id("invalid-iso-currency")
            permit (principal, action == Tatarus::Action::"tools/call", resource)
            when {
                principal.namespace == "finance" &&
                resource.namespace == "finance" &&
                context.input has amount &&
                context.input has currency &&
                context.input.amount.lessThan(decimal("100.0000")) &&
                context.input.currency == "BOGUS"
            };
        "#,
        r#"
            @id("else-true-permit-bypass")
            permit (principal, action == Tatarus::Action::"tools/call", resource)
            when {
                principal.namespace == "finance" &&
                resource.namespace == "finance" &&
                context.input has amount &&
                context.input.amount.lessThan(decimal("100.0000")) &&
                (if context.input has currency then context.input.currency == "USD" else true)
            };
        "#,
    ] {
        let inv = TeamInventory::from_owned_backends([(finance.clone(), backend.clone())]);
        let err = prove_team_bundle(
            &keyring.trust_domain,
            &finance,
            BundleVersion(1),
            &schema,
            bad_currency_cedar,
            &inv,
        )
        .unwrap_err();
        assert!(
            matches!(err, ProofError::UnqualifiedAmountWithoutCurrency { .. }),
            "expected UnqualifiedAmountWithoutCurrency, got {err:?}"
        );
    }

    // 2. POL-123: `issue_refund` has `cumulative_limit` (from `make_payments_backend(true)`),
    // while `wire_transfer` does NOT. A wildcard team financial threshold rule matching both
    // tools MUST fail closed with `ThresholdWithoutVelocityLimit` on `wire_transfer` (`F105-2..3`, `NTG-SWARM-011`).
    let partial_vel_inv = TeamInventory::from_owned_backends([(finance.clone(), backend.clone())]);
    let wildcard_threshold_rule = r#"
        @id("allow-small-usd-finance")
        permit (principal, action == Tatarus::Action::"tools/call", resource)
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance" &&
            context.input has amount_usd &&
            context.input.amount_usd.lessThan(decimal("100.0000"))
        };
    "#;
    let vel_err = prove_team_bundle(
        &keyring.trust_domain,
        &finance,
        BundleVersion(1),
        &schema,
        wildcard_threshold_rule,
        &partial_vel_inv,
    )
    .unwrap_err();
    assert!(
        matches!(
            vel_err,
            ProofError::ThresholdWithoutVelocityLimit { ref tool, .. } if tool.as_str().contains("wire_transfer")
        ),
        "expected ThresholdWithoutVelocityLimit for wire_transfer, got {vel_err:?}"
    );

    // 3. AG-AUD-005: Narrowing a platform floor forbid from unconstrained `action` (covering
    // both `tools/call` and `tools/list`) to `action == Action::"tools/call"` without a
    // two-signer floor exception MUST fail floor monotonicity!
    let base_backend = make_payments_backend(true);
    let full_vel_inv = TeamInventory::from_owned_backends([(finance.clone(), base_backend)]);
    let wildcard_permit = r#"
        @id("allow-all-finance")
        permit (principal, action == Tatarus::Action::"tools/call", resource)
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance"
        };
    "#;
    let prev_floor = r#"
        @id("block-untrusted-taint")
        forbid (principal, action, resource)
        when { context.tree.untrusted_content };
    "#;
    let narrowed_floor = r#"
        @id("block-untrusted-taint")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when { context.tree.untrusted_content };
    "#;
    let two_signers: [&dyn Signer; 2] = [&keyring.alice, &keyring.bob];
    let mono_err = sign_platform_bundle(SignPlatformRequest {
        trust_domain: keyring.trust_domain.clone(),
        version: BundleVersion(2),
        schema: &schema,
        floor_cedar: narrowed_floor.to_owned(),
        teams: vec![TeamBundleEntry {
            namespace: finance,
            cedar: wildcard_permit.to_owned(),
        }],
        previous_floor: Some((prev_floor, &schema)),
        floor_exceptions: Vec::new(),
        inventory: &full_vel_inv,
        recorded_corpus: &[],
        roots: &keyring.roots,
        signers: &two_signers,
        as_of: UnixMillis(NOW_MS),
    })
    .unwrap_err();
    assert!(matches!(
        mono_err,
        tatarus_pap::BundleSignError::Proof(ProofError::FloorMonotonicityViolation(_))
    ));
}

/// A one-tool financial backend (`issue_refund`) whose `inputSchema` is `properties`, with or
/// without a Registry velocity limit, so the `POL-070` and `POL-123` probes can use attribute
/// shapes (integer minor units, nested records) that the shared fixture does not declare.
fn financial_backend_with_input(
    properties: &str,
    required: &str,
    with_velocity_limit: bool,
) -> tatarus_registry::BackendEntry {
    let mut backend = make_payments_backend(with_velocity_limit);
    let raw = format!(
        r#"{{
            "name": "issue_refund",
            "description": "Refund a customer charge",
            "inputSchema": {{ "type": "object", "required": {required}, "properties": {properties} }}
        }}"#
    );
    let val = parse(raw.as_bytes(), &Limits::DEFAULT).unwrap();
    let pin = pin_tool_definition(&val).unwrap();
    let mut tool = ToolEntry::new(
        ToolName::parse("issue_refund").unwrap(),
        val,
        pin,
        ScopeName::parse("payments:refund").unwrap(),
    )
    .with_action_classes(vec![tatarus_core::ActionClass::FinancialTransaction]);
    tool.cumulative_limit = backend
        .tools
        .first()
        .and_then(|t| t.cumulative_limit.clone());
    backend.tools = vec![tool];
    backend
}

const NESTED_FEE_PROPERTIES: &str = r#"{
    "invoice_id": { "type": "string" },
    "amount": { "type": "number" },
    "currency": { "type": "string" },
    "fee": {
        "type": "object",
        "properties": { "amount": { "type": "number" }, "currency": { "type": "string" } }
    }
}"#;

const MINOR_UNIT_PROPERTIES: &str = r#"{
    "invoice_id": { "type": "string" },
    "amount_minor": { "type": "integer" },
    "currency": { "type": "string" }
}"#;

fn prove_finance_rule(
    properties: &str,
    with_velocity_limit: bool,
    cedar: &str,
) -> Result<(), ProofError> {
    prove_finance_rule_requiring(properties, r#"["invoice_id"]"#, with_velocity_limit, cedar)
}

fn prove_finance_rule_requiring(
    properties: &str,
    required: &str,
    with_velocity_limit: bool,
    cedar: &str,
) -> Result<(), ProofError> {
    let keyring = make_keyring();
    let finance = Namespace::parse("finance").unwrap();
    let backend = financial_backend_with_input(properties, required, with_velocity_limit);
    let schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
    let inv = TeamInventory::from_owned_backends([(finance.clone(), backend)]);
    prove_team_bundle(
        &keyring.trust_domain,
        &finance,
        BundleVersion(1),
        &schema,
        cedar,
        &inv,
    )
    .map(|_| ())
}

fn finance_permit(id: &str, condition: &str) -> String {
    format!(
        r#"
        @id("{id}")
        permit (principal, action == Tatarus::Action::"tools/call", resource)
        when {{
            principal.namespace == "finance" &&
            resource.namespace == "finance" &&
            {condition}
        }};
    "#
    )
}

#[test]
fn pol070_currency_pairing_sees_the_amount_through_wrapped_operands() {
    // The amount is wrapped in an if-then-else or an integer expression, so it is not the bare
    // operand. Each of these compares an unqualified amount with no currency test, and each must
    // fail exactly as the direct comparison does (`UnqualifiedAmountWithoutCurrency`).
    let payments = r#"{
        "invoice_id": { "type": "string" },
        "amount": { "type": "number" },
        "amount_usd": { "type": "number" },
        "currency": { "type": "string" }
    }"#;
    for (label, properties, condition) in [
        (
            "if-then-else receiver",
            payments,
            r#"context.input has amount &&
               (if context.input has amount then context.input.amount else decimal("0.0")).lessThan(decimal("100.0000"))"#,
        ),
        (
            "if-then-else with both arms the amount",
            payments,
            r#"context.input has amount &&
               (if true then context.input.amount else context.input.amount).greaterThan(decimal("100.0000"))"#,
        ),
        (
            "if-then-else in the argument position",
            payments,
            r#"context.input has amount &&
               decimal("5.0000").lessThan(if true then context.input.amount else decimal("0.0"))"#,
        ),
        (
            "multiplied minor units",
            MINOR_UNIT_PROPERTIES,
            "context.input has amount_minor && context.input.amount_minor * 1 > 1000",
        ),
        (
            "added minor units",
            MINOR_UNIT_PROPERTIES,
            "context.input has amount_minor && context.input.amount_minor + 0 > 1000",
        ),
        (
            "subtracted minor units",
            MINOR_UNIT_PROPERTIES,
            "context.input has amount_minor && 1000 < context.input.amount_minor - 0",
        ),
        (
            "negated minor units",
            MINOR_UNIT_PROPERTIES,
            "context.input has amount_minor && -context.input.amount_minor < -1000",
        ),
        (
            "amount in a set literal, contains",
            MINOR_UNIT_PROPERTIES,
            "context.input has amount_minor && [context.input.amount_minor, 3].contains(10)",
        ),
        (
            "amount as the contained element",
            MINOR_UNIT_PROPERTIES,
            "context.input has amount_minor && [10, 20].contains(context.input.amount_minor)",
        ),
        (
            "amount in a set literal, containsAll",
            MINOR_UNIT_PROPERTIES,
            "context.input has amount_minor && [context.input.amount_minor].containsAll([5])",
        ),
        (
            "amount in a set literal, containsAny",
            MINOR_UNIT_PROPERTIES,
            "context.input has amount_minor && [context.input.amount_minor].containsAny([5, 6])",
        ),
        (
            "minor units behind a conditional",
            MINOR_UNIT_PROPERTIES,
            "context.input has amount_minor && (if true then context.input.amount_minor else 0) > 1000",
        ),
    ] {
        let err = prove_finance_rule(properties, true, &finance_permit("wrapped", condition))
            .expect_err(label);
        assert!(
            matches!(err, ProofError::UnqualifiedAmountWithoutCurrency { .. }),
            "{label}: expected UnqualifiedAmountWithoutCurrency, got {err:?}"
        );
    }

    // The same wrapped shapes with the amount's own currency pinned are still accepted.
    for (label, properties, condition) in [
        (
            "paired if-then-else receiver",
            payments,
            r#"context.input has amount && context.input has currency && context.input.currency == "USD" &&
               (if context.input has amount then context.input.amount else decimal("0.0")).lessThan(decimal("100.0000"))"#,
        ),
        (
            "paired multiplied minor units",
            MINOR_UNIT_PROPERTIES,
            r#"context.input has amount_minor && context.input has currency && context.input.currency == "USD" &&
               context.input.amount_minor * 1 > 1000"#,
        ),
        (
            "paired added minor units",
            MINOR_UNIT_PROPERTIES,
            r#"context.input has amount_minor && context.input has currency && context.input.currency == "USD" &&
               context.input.amount_minor + 0 > 1000"#,
        ),
        (
            "paired subtracted minor units",
            MINOR_UNIT_PROPERTIES,
            r#"context.input has amount_minor && context.input has currency && context.input.currency == "USD" &&
               1000 < context.input.amount_minor - 0"#,
        ),
        (
            "paired set-membership",
            MINOR_UNIT_PROPERTIES,
            r#"context.input has amount_minor && context.input has currency && context.input.currency == "USD" &&
               [10, 20].contains(context.input.amount_minor)"#,
        ),
        (
            "paired negated minor units",
            MINOR_UNIT_PROPERTIES,
            r#"context.input has amount_minor && context.input has currency && context.input.currency == "EUR" &&
               -context.input.amount_minor < -1000"#,
        ),
    ] {
        prove_finance_rule(properties, true, &finance_permit("paired", condition))
            .unwrap_or_else(|e| panic!("{label}: a paired wrapped amount must pass, got {e:?}"));
    }
}

#[test]
fn pol123_velocity_pairing_sees_the_amount_through_wrapped_operands() {
    // `amount_usd` fixes its own currency, so only the velocity pairing applies. On a
    // `FinancialTransaction` tool without `cumulative_limit`, a wrapped threshold must fail
    // exactly as the direct one does; with the limit present it is accepted.
    let properties = r#"{
        "invoice_id": { "type": "string" },
        "amount_usd": { "type": "number" }
    }"#;
    let direct = r#"context.input has amount_usd && context.input.amount_usd.greaterThan(decimal("500.0000"))"#;
    let wrapped_forms = [
        r#"context.input has amount_usd &&
           (if context.input has amount_usd then context.input.amount_usd else decimal("0.0")).greaterThan(decimal("500.0000"))"#,
        r#"context.input has amount_usd &&
           decimal("500.0000").lessThan(if true then context.input.amount_usd else decimal("0.0"))"#,
    ];
    assert!(matches!(
        prove_finance_rule(properties, false, &finance_permit("direct", direct)),
        Err(ProofError::ThresholdWithoutVelocityLimit { .. })
    ));
    for wrapped in wrapped_forms {
        let err =
            prove_finance_rule(properties, false, &finance_permit("wrapped", wrapped)).unwrap_err();
        assert!(
            matches!(err, ProofError::ThresholdWithoutVelocityLimit { .. }),
            "expected ThresholdWithoutVelocityLimit, got {err:?}"
        );
        prove_finance_rule(properties, true, &finance_permit("wrapped", wrapped))
            .expect("a wrapped threshold on a tool with a velocity limit is accepted");
    }

    // Integer minor units behind arithmetic carry the same pairing.
    let minor_usd = r#"{
        "invoice_id": { "type": "string" },
        "amount_minor_usd": { "type": "integer" }
    }"#;
    let err = prove_finance_rule(
        minor_usd,
        false,
        &finance_permit(
            "minor",
            "context.input has amount_minor_usd && context.input.amount_minor_usd * 1 > 50000",
        ),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        ProofError::ThresholdWithoutVelocityLimit { .. }
    ));
}

#[test]
fn pol070_currency_must_be_the_sibling_of_the_compared_amount() {
    let amount_below = r#"context.input.amount.lessThan(decimal("100.0000"))"#;
    // A nested record's currency does not pin the currency of the top-level amount, and the
    // top-level currency does not pin the nested fee's amount.
    for (label, condition) in [
        (
            "fee.currency pins amount",
            format!(
                r#"context.input has amount && context.input has fee && context.input.fee has currency &&
                   context.input.fee.currency == "USD" && {amount_below}"#
            ),
        ),
        (
            "currency pins fee.amount",
            r#"context.input has currency && context.input has fee && context.input.fee has amount &&
               context.input.currency == "USD" && context.input.fee.amount.lessThan(decimal("100.0000"))"#
                .to_owned(),
        ),
        (
            "fee.currency pins amount, wrapped",
            r#"context.input has amount && context.input has fee && context.input.fee has currency &&
               context.input.fee.currency == "USD" &&
               (if context.input has amount then context.input.amount else decimal("0.0")).lessThan(decimal("100.0000"))"#
                .to_owned(),
        ),
        (
            "fee.currency pins amount, reversed equality",
            format!(
                r#"context.input has amount && context.input has fee && context.input.fee has currency &&
                   "USD" == context.input.fee.currency && {amount_below}"#
            ),
        ),
    ] {
        let err = prove_finance_rule(NESTED_FEE_PROPERTIES, true, &finance_permit("cross", &condition))
            .expect_err(label);
        assert!(
            matches!(err, ProofError::UnqualifiedAmountWithoutCurrency { .. }),
            "{label}: expected UnqualifiedAmountWithoutCurrency, got {err:?}"
        );
    }

    // The siblings pair, at the top level and inside the nested record.
    for (label, condition) in [
        (
            "top-level currency pins amount",
            format!(
                r#"context.input has amount && context.input has currency &&
                   context.input.currency == "USD" && {amount_below}"#
            ),
        ),
        (
            "fee.currency pins fee.amount",
            r#"context.input has fee && context.input.fee has amount && context.input.fee has currency &&
               context.input.fee.currency == "USD" && context.input.fee.amount.lessThan(decimal("100.0000"))"#
                .to_owned(),
        ),
        (
            "both siblings pinned",
            format!(
                r#"context.input has amount && context.input has currency && context.input has fee &&
                   context.input.fee has amount && context.input.fee has currency &&
                   context.input.currency == "USD" && context.input.fee.currency == "EUR" &&
                   {amount_below} &&
                   context.input.fee.amount.lessThan(decimal("100.0000"))"#
            ),
        ),
    ] {
        prove_finance_rule(NESTED_FEE_PROPERTIES, true, &finance_permit("sibling", &condition))
            .unwrap_or_else(|e| panic!("{label}: a sibling pairing must pass, got {e:?}"));
    }

    // Pinning only one of two compared amounts leaves the other unqualified.
    let one_of_two = r#"context.input has amount && context.input has currency && context.input has fee &&
        context.input.fee has amount &&
        context.input.currency == "USD" &&
        context.input.amount.lessThan(decimal("100.0000")) &&
        context.input.fee.amount.lessThan(decimal("100.0000"))"#;
    assert!(matches!(
        prove_finance_rule(
            NESTED_FEE_PROPERTIES,
            true,
            &finance_permit("one-of-two", one_of_two)
        ),
        Err(ProofError::UnqualifiedAmountWithoutCurrency { .. })
    ));
}

#[test]
fn pol070_an_amount_read_through_a_computed_record_is_uninspectable() {
    // `(if c then context.input else context.input).amount` reads the amount through a record the
    // proof cannot name, so no currency attribute can be shown to be its sibling. (Every argument
    // is required here so that the policy loads and reaches the proof: the loader refuses a whole
    // use of a record that has an optional attribute, which the next test pins.)
    let properties = r#"{
        "invoice_id": { "type": "string" },
        "amount": { "type": "number" },
        "currency": { "type": "string" }
    }"#;
    let all_required = r#"["invoice_id", "amount", "currency"]"#;
    let condition = r#"context.input has currency && context.input.currency == "USD" &&
        (if true then context.input else context.input).amount.lessThan(decimal("100.0000"))"#;
    let err = prove_finance_rule_requiring(
        properties,
        all_required,
        true,
        &finance_permit("computed", condition),
    )
    .unwrap_err();
    assert!(
        matches!(err, ProofError::UninspectablePolicy(_)),
        "expected UninspectablePolicy, got {err:?}"
    );

    // A record literal that holds `context.input` is a computed record as well.
    let condition = r#"context.input has currency && context.input.currency == "USD" &&
        {"a": context.input}.a.amount.lessThan(decimal("100.0000"))"#;
    let err = prove_finance_rule_requiring(
        properties,
        all_required,
        true,
        &finance_permit("literal", condition),
    )
    .unwrap_err();
    assert!(
        matches!(err, ProofError::UninspectablePolicy(_)),
        "record literal: expected UninspectablePolicy, got {err:?}"
    );
}

#[test]
fn pol070_a_computed_record_with_an_optional_argument_is_refused_at_load() {
    // The same two rules over arguments of which `currency` may be left out. `context.input` then
    // stands as a whole value that has an optional attribute, and `tatarus-policy` refuses that in
    // every policy before any proof runs: a comparison of such a record changes when a request
    // leaves the attribute out, and the loader does not tell a read through the record from one.
    let properties = r#"{
        "invoice_id": { "type": "string" },
        "amount": { "type": "number" },
        "currency": { "type": "string" }
    }"#;
    for (id, condition) in [
        (
            "computed",
            r#"context.input has currency && context.input.currency == "USD" &&
               (if true then context.input else context.input).amount.lessThan(decimal("100.0000"))"#,
        ),
        (
            "literal",
            r#"context.input has currency && context.input.currency == "USD" &&
               {"a": context.input}.a.amount.lessThan(decimal("100.0000"))"#,
        ),
    ] {
        let err = prove_finance_rule_requiring(
            properties,
            r#"["invoice_id", "amount"]"#,
            true,
            &finance_permit(id, condition),
        )
        .unwrap_err();
        let ProofError::EngineLoad { error, .. } = &err else {
            panic!("{id}: expected EngineLoad, got {err:?}");
        };
        assert!(
            error.findings().iter().all(|finding| finding.kind
                == FindingKind::WholeValueWithOptionalAttribute("context.input".to_owned())),
            "{id}: {err:?}"
        );
    }
}

#[test]
fn pol070_forbid_fail_closed_does_not_apply_under_negative_polarity() {
    // Under `unless` or `when { !(...) }`, `else true` is fail-open (it skips the
    // `forbid` when `currency` is omitted) and must fail closed end-to-end
    // (rejected by `tatarus-policy` EngineLoad `FailsOpenOnMissingValue` at Layer 1,
    // and directly verified against Proof 3 at Layer 2 in `proofs::negative_polarity_tests`).
    let forbid_unless = r#"
        @id("bypass_forbid_unless")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance"
        }
        unless {
            if (if context.input has currency then context.input.currency == "USD" else true)
            then (context.input has amount && context.input.amount.lessThan(decimal("100.0000")))
            else false
        };
    "#;
    let err = prove_finance_rule(NESTED_FEE_PROPERTIES, true, forbid_unless).unwrap_err();
    assert!(
        matches!(
            err,
            ProofError::UnqualifiedAmountWithoutCurrency { .. } | ProofError::EngineLoad { .. }
        ),
        "forbid unless if-then-else must fail closed, got {err:?}"
    );

    let forbid_when_not = r#"
        @id("bypass_forbid_when_not")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance" &&
            !(if (if context.input has currency then context.input.currency == "USD" else true)
              then (context.input has amount && context.input.amount.lessThan(decimal("100.0000")))
              else false)
        };
    "#;
    let err = prove_finance_rule(NESTED_FEE_PROPERTIES, true, forbid_when_not).unwrap_err();
    assert!(
        matches!(
            err,
            ProofError::UnqualifiedAmountWithoutCurrency { .. } | ProofError::EngineLoad { .. }
        ),
        "forbid when !if-then-else must fail closed, got {err:?}"
    );
}

#[test]
fn pol070_and_pol123_refuse_whole_record_equality_on_context_input() {
    let no_curr_props = r#"{
        "invoice_id": { "type": "string" },
        "amount": { "type": "number" }
    }"#;
    let rec_eq_top = finance_permit(
        "bypass_rec_top",
        r#"context.input == { invoice_id: "x", amount: decimal("100.0000") }"#,
    );
    for with_velocity in [true, false] {
        let err = prove_finance_rule_requiring(
            no_curr_props,
            r#"["invoice_id", "amount"]"#,
            with_velocity,
            &rec_eq_top,
        )
        .unwrap_err();
        assert!(
            matches!(err, ProofError::UninspectablePolicy(_)),
            "top-level record equality (with_velocity={with_velocity}) must fail closed, got {err:?}"
        );
    }

    let req_props = r#"{
        "invoice_id": { "type": "string" },
        "amount": { "type": "number" },
        "currency": { "type": "string" }
    }"#;
    let rec_eq_bad_curr = finance_permit(
        "bypass_rec_bad_curr",
        r#"context.input == { invoice_id: "x", amount: decimal("100.0000"), currency: "FAKE_NOT_ISO" }"#,
    );
    let err = prove_finance_rule_requiring(
        req_props,
        r#"["invoice_id", "amount", "currency"]"#,
        true,
        &rec_eq_bad_curr,
    )
    .unwrap_err();
    assert!(
        matches!(err, ProofError::UninspectablePolicy(_)),
        "record equality with non-ISO currency must fail closed, got {err:?}"
    );

    let nested_req_props = r#"{
        "invoice_id": { "type": "string" },
        "fee": {
            "type": "object",
            "properties": {
                "amount": { "type": "number" }
            },
            "required": ["amount"]
        }
    }"#;
    let rec_eq_nested = finance_permit(
        "bypass_rec_nested",
        r#"context.input has fee && context.input.fee == { amount: decimal("100.0000") }"#,
    );
    let err = prove_finance_rule_requiring(
        nested_req_props,
        r#"["invoice_id", "fee"]"#,
        false,
        &rec_eq_nested,
    )
    .unwrap_err();
    assert!(
        matches!(err, ProofError::UninspectablePolicy(_)),
        "nested record equality must fail closed, got {err:?}"
    );
}
