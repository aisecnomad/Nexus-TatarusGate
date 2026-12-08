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
    ANNOTATION_SEMANTICS, BundleOwner, BundleSource, BundleVersion, Decision, evaluate,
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

    let qualified_with_iso = r#"
        @id("eur-amount")
        forbid (principal, action, resource)
        when {
            resource.namespace == "finance" &&
            (if context.input has currency then context.input.currency == "EUR" else true) &&
            (if context.input has amount then context.input.amount.greaterThan(decimal("100.0000")) else true)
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

#[test]
fn arithmetic_operand_evasion_and_nested_schema_decimal_are_caught_by_proofs() {
    let keyring = make_keyring();
    let finance = Namespace::parse("finance").unwrap();
    let mut backend_with_vel = make_payments_backend(true);
    let base_schema = generate_policy_schema_from_backends(&[&backend_with_vel]).unwrap();
    let nested_schema = tatarus_policy::PolicySchema::parse(&format!(
        "{}\n",
        base_schema.text().replace(
            "amount_usd?: decimal",
            "amount?: Long,\n        currency?: String,\n        amount_usd?: decimal,\n        payment?: { val?: decimal, currency?: String }"
        )
    ))
    .unwrap();

    // 1. `context.input.amount + 1 > 100` without currency MUST fail POL-070 (`AG-AUD-004`, `NTG-SWARM-010`).
    let inv_ok = TeamInventory::from_owned_backends([(finance.clone(), backend_with_vel.clone())]);
    let arith_rule = r#"
        @id("arith-no-currency")
        permit (principal, action == Tatarus::Action::"tools/call", resource)
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance" &&
            context.input has amount &&
            (context.input.amount + 1) > 100
        };
    "#;
    let err = prove_team_bundle(
        &keyring.trust_domain,
        &finance,
        BundleVersion(1),
        &nested_schema,
        arith_rule,
        &inv_ok,
    )
    .unwrap_err();
    assert!(
        matches!(err, ProofError::UnqualifiedAmountWithoutCurrency { ref attribute, .. } if attribute == "amount"),
        "expected arithmetic amount comparison to fail POL-070, got {err:?}"
    );

    // 2. Nested record `decimal` field `payment.val` (non-monetary leaf name!) MUST trigger
    // POL-123 velocity-limit enforcement on FinancialTransaction tools without `cumulative_limit` (`NTG-SWARM-011`).
    backend_with_vel.tools[0].cumulative_limit = None;
    let inv_no_vel = TeamInventory::from_owned_backends([(finance.clone(), backend_with_vel)]);
    let nested_decimal_rule = r#"
        @id("nested-decimal-threshold")
        permit (principal, action == Tatarus::Action::"tools/call", resource)
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance" &&
            context.input has payment &&
            context.input.payment has val &&
            context.input.payment.val.lessThan(decimal("100.0000"))
        };
    "#;
    let vel_err = prove_team_bundle(
        &keyring.trust_domain,
        &finance,
        BundleVersion(1),
        &nested_schema,
        nested_decimal_rule,
        &inv_no_vel,
    )
    .unwrap_err();
    assert!(
        matches!(vel_err, ProofError::ThresholdWithoutVelocityLimit { .. }),
        "expected nested schema decimal comparison to fail POL-123, got {vel_err:?}"
    );
}

#[test]
fn unmatchable_floor_forbid_nested_currency_scope_complex_monetary_and_corpus_checks_fail_closed() {
    let keyring = make_keyring();
    let finance = Namespace::parse("finance").unwrap();
    let backend = make_payments_backend(true);
    let base_schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
    let rich_schema = tatarus_policy::PolicySchema::parse(&format!(
        "{}\n",
        base_schema.text().replace(
            "amount_usd?: decimal",
            "amount?: Long,\n        currency?: String,\n        amount_usd?: decimal,\n        fee?: { amount?: Long, currency?: String }"
        )
    ))
    .unwrap();
    let inv = TeamInventory::from_owned_backends([(finance.clone(), backend)]);

    // 1. CC-SWARM-005: An unmatchable/impossible platform floor forbid (`resource.name == "a" && resource.name == "b"` or `when { false }`)
    // MUST be rejected at proof time (never silently downgraded to a warning).
    let impossible_floor = r#"
        @id("dead-floor-rule")
        forbid (principal, action, resource)
        when {
            false
        };
    "#;
    let floor_err = tatarus_pap::prove_platform_bundle(&tatarus_pap::proofs::PlatformProofInput {
        trust_domain: &keyring.trust_domain,
        version: BundleVersion(1),
        schema: &rich_schema,
        floor_cedar: impossible_floor,
        teams: &[],
        previous_floor: None,
        floor_exceptions: &[],
        distinct_signer_count: 2,
        inventory: &inv,
        recorded_corpus: &[],
    })
    .unwrap_err();
    assert!(
        matches!(floor_err, ProofError::UninspectablePolicy { .. }),
        "expected impossible floor rule to fail closed with UninspectablePolicy, got {floor_err:?}"
    );

    // 2. CCA-006 (part A): `fee.currency == "USD"` MUST NOT satisfy the currency guard for top-level `amount`!
    let cross_scope_currency = r#"
        @id("wrong-scope-currency")
        permit (principal, action == Tatarus::Action::"tools/call", resource)
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance" &&
            context.input has amount &&
            context.input has fee &&
            context.input.fee has currency &&
            context.input.fee.currency == "USD" &&
            context.input.amount < 500
        };
    "#;
    let scope_err = prove_team_bundle(
        &keyring.trust_domain,
        &finance,
        BundleVersion(1),
        &rich_schema,
        cross_scope_currency,
        &inv,
    )
    .unwrap_err();
    assert!(
        matches!(
            scope_err,
            ProofError::UnqualifiedAmountWithoutCurrency { ref attribute, .. } if attribute == "amount"
        ),
        "expected nested fee.currency not to satisfy top-level amount currency guard, got {scope_err:?}"
    );

    // Positive control: `fee.currency == "USD"` DOES guard `fee.amount` in the same parent scope!
    let matched_scope_currency = r#"
        @id("matched-scope-currency")
        permit (principal, action == Tatarus::Action::"tools/call", resource)
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance" &&
            context.input has fee &&
            context.input.fee has currency &&
            context.input.fee has amount &&
            context.input.fee.currency == "USD" &&
            context.input.fee.amount < 500
        };
    "#;
    assert!(
        prove_team_bundle(
            &keyring.trust_domain,
            &finance,
            BundleVersion(1),
            &rich_schema,
            matched_scope_currency,
            &inv,
        )
        .is_ok()
    );

    // 3. CCA-006 (part B): Complex arithmetic (`amount * 1 < 500`) even WITH valid currency and velocity limit
    // MUST fail closed as `UninspectablePolicy` because static reasoning cannot verify scaled monetary semantics.
    let complex_arith = r#"
        @id("scaled-amount")
        permit (principal, action == Tatarus::Action::"tools/call", resource)
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance" &&
            context.input has amount &&
            context.input has currency &&
            context.input.currency == "USD" &&
            (context.input.amount * 2) < 500
        };
    "#;
    let arith_err = prove_team_bundle(
        &keyring.trust_domain,
        &finance,
        BundleVersion(1),
        &rich_schema,
        complex_arith,
        &inv,
    )
    .unwrap_err();
    assert!(
        matches!(arith_err, ProofError::UninspectablePolicy { .. }),
        "expected arithmetic over monetary field to fail closed with UninspectablePolicy, got {arith_err:?}"
    );

    // 4. CCA-037: Recorded corpus replay MUST seed permissive team bundles for real team namespaces
    // (not only synthetic probe namespaces) so floor weakenings on real traffic are caught, AND
    // MUST fail closed when a corpus entry belongs to a foreign trust domain.
    let prev_floor = r#"
        @id("cap-refund")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when {
            if context.input has amount_usd then
                context.input.amount_usd.greaterThan(decimal("100.0000"))
            else
                true
        };
    "#;
    let weaker_floor = r#"
        @id("cap-refund")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when {
            if context.input has amount_usd then
                context.input.amount_usd.greaterThan(decimal("200.0000"))
            else
                true
        };
    "#;
    let corpus_input = make_refund_input("150.0000");
    let mono_err = tatarus_pap::prove_platform_bundle(&tatarus_pap::proofs::PlatformProofInput {
        trust_domain: &keyring.trust_domain,
        version: BundleVersion(2),
        schema: &rich_schema,
        floor_cedar: weaker_floor,
        teams: &[],
        previous_floor: Some((prev_floor, &rich_schema)),
        floor_exceptions: &[],
        distinct_signer_count: 2,
        inventory: &inv,
        recorded_corpus: &[corpus_input],
    })
    .unwrap_err();
    assert!(
        matches!(mono_err, ProofError::FloorMonotonicityViolation(_)),
        "expected real-namespace corpus entry to detect floor weakening, got {mono_err:?}"
    );

    // Foreign trust-domain corpus entry must fail closed instead of looking like a legitimate baseline deny.
    let mut foreign_input = make_refund_input("50.0000");
    foreign_input.principal.id =
        tatarus_core::SpiffeId::parse("spiffe://evil.tatarus.internal/ns/finance/sa/agent")
            .unwrap();
    let foreign_err =
        tatarus_pap::prove_platform_bundle(&tatarus_pap::proofs::PlatformProofInput {
            trust_domain: &keyring.trust_domain,
            version: BundleVersion(2),
            schema: &rich_schema,
            floor_cedar: prev_floor,
            teams: &[],
            previous_floor: Some((prev_floor, &rich_schema)),
            floor_exceptions: &[],
            distinct_signer_count: 2,
            inventory: &inv,
            recorded_corpus: &[foreign_input],
        })
        .unwrap_err();
    assert!(
        matches!(foreign_err, ProofError::UninspectablePolicy { .. }),
        "expected foreign-domain corpus entry to fail closed with UninspectablePolicy, got {foreign_err:?}"
    );
}

#[test]
fn negative_polarity_forbid_guard_and_whole_record_monetary_comparisons_fail_closed() {
    let keyring = make_keyring();
    let finance = Namespace::parse("finance").unwrap();
    let backend = make_payments_backend(true);
    let base_schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
    let rich_schema = tatarus_policy::PolicySchema::parse(&format!(
        "{}\n",
        base_schema.text().replace(
            "amount_usd?: decimal",
            "invoice_id?: String,\n        amount?: decimal,\n        currency?: String,\n        amount_usd?: decimal,\n        fee?: { amount?: decimal, currency?: String }"
        )
    ))
    .unwrap();
    let inv = TeamInventory::from_owned_backends([(finance.clone(), backend)]);

    // 1. Negative polarity `unless` with `if has currency then currency == "USD" else true`
    // evaluates to `true` when `currency` is omitted, SKIPPING the forbid (fail-open!).
    let bypass_unless = r#"
        @id("bypass-forbid-unless")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when { principal.namespace == "finance" && resource.namespace == "finance" }
        unless {
            if (if context.input has currency then context.input.currency == "USD" else true)
            then (context.input has amount && context.input.amount.lessThan(decimal("100.0000")))
            else false
        };
    "#;
    let err_unless = prove_team_bundle(
        &keyring.trust_domain,
        &finance,
        BundleVersion(1),
        &rich_schema,
        bypass_unless,
        &inv,
    )
    .unwrap_err();
    assert!(
        matches!(
            err_unless,
            ProofError::UnqualifiedAmountWithoutCurrency { .. }
        ) || matches!(
            &err_unless,
            ProofError::EngineLoad { error, .. }
                if error
                    .findings()
                    .iter()
                    .any(|f| matches!(f.kind, tatarus_policy::FindingKind::FailsOpenOnMissingValue))
        ),
        "expected unless polarity forbid-fail-closed bypass to fail closed, got {err_unless:?}"
    );

    // 2. Negated `when { !(...) }` equivalent MUST also fail closed.
    let bypass_not = r#"
        @id("bypass-forbid-not")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when {
            principal.namespace == "finance" && resource.namespace == "finance" &&
            !(
                if (if context.input has currency then context.input.currency == "USD" else true)
                then (context.input has amount && context.input.amount.lessThan(decimal("100.0000")))
                else false
            )
        };
    "#;
    let err_not = prove_team_bundle(
        &keyring.trust_domain,
        &finance,
        BundleVersion(1),
        &rich_schema,
        bypass_not,
        &inv,
    )
    .unwrap_err();
    assert!(
        matches!(err_not, ProofError::UnqualifiedAmountWithoutCurrency { .. })
            || matches!(
                &err_not,
                ProofError::EngineLoad { error, .. }
                    if error.findings().iter().any(|f| {
                        matches!(f.kind, tatarus_policy::FindingKind::FailsOpenOnMissingValue)
                    })
            ),
        "expected negated when forbid-fail-closed bypass to fail closed, got {err_not:?}"
    );

    // 3. Genuine positive-polarity `forbid` with `if has currency then currency == "EUR" else true`
    // still fails closed properly and continues to prove cleanly.
    let valid_forbid = r#"
        @id("valid-forbid-guard")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when {
            principal.namespace == "finance" && resource.namespace == "finance" &&
            (if context.input has currency then context.input.currency == "USD" else true) &&
            (if context.input has amount then context.input.amount.greaterThan(decimal("100.0000")) else true)
        };
    "#;
    prove_team_bundle(
        &keyring.trust_domain,
        &finance,
        BundleVersion(1),
        &rich_schema,
        valid_forbid,
        &inv,
    )
    .expect("positive-polarity fail-closed forbid must still be accepted");

    // 4. Whole-record `context.input == { ... }` and nested decimal record `context.input.fee == { ... }`
    // comparisons MUST fail closed so currency and velocity checks cannot be evaded.
    let exact_schema = tatarus_policy::PolicySchema::parse(&format!(
        "{}\n",
        base_schema
            .text()
            .replace(
                "amount?: decimal, amount_usd?: decimal, currency?: String, expedite?: Bool, invoice_id: String, retry_count?: Long",
                "amount: decimal, currency: String, fee: { amount: decimal, currency: String }, invoice_id: String, order: { amount: decimal, currency: String }",
            )
            .replace(
                "amount?: decimal, amount_usd?: decimal, currency?: String, expedite?: Bool, invoice_id?: String, retry_count?: Long",
                "amount?: decimal, currency?: String, fee?: { amount?: decimal, currency?: String }, invoice_id?: String, order?: { amount?: decimal, currency?: String }",
            )
    ))
    .unwrap();
    // Self-equality on whole context.input fails closed even on rich_schema.
    let whole_self_err = prove_team_bundle(
        &keyring.trust_domain,
        &finance,
        BundleVersion(1),
        &rich_schema,
        r#"
            @id("whole-input-self-eq")
            forbid (principal, action == Tatarus::Action::"tools/call", resource)
            when {
                principal.namespace == "finance" && resource.namespace == "finance" &&
                context.input == context.input
            };
        "#,
        &inv,
    )
    .unwrap_err();
    assert!(
        matches!(whole_self_err, ProofError::UninspectablePolicy { .. }),
        "expected whole context.input comparison to fail closed with UninspectablePolicy, got {whole_self_err:?}"
    );
    assert!(
        exact_schema.text().contains("order: { amount: decimal"),
        "unexpected base_schema layout:\n{}",
        base_schema.text()
    );
    for whole_record_cedar in [
        r#"
            @id("whole-input-fake-currency")
            forbid (principal, action == Tatarus::Action::"tools/call", resource)
            when {
                principal.namespace == "finance" && resource.namespace == "finance" &&
                context.input == {
                    invoice_id: "x",
                    amount: decimal("100.0000"),
                    currency: "FAKE_NOT_ISO",
                    fee: { amount: decimal("100.0000"), currency: "FAKE" },
                    order: { amount: decimal("100.0000"), currency: "FAKE" }
                }
            };
        "#,
        r#"
            @id("nested-order-record-eq")
            forbid (principal, action == Tatarus::Action::"tools/call", resource)
            when {
                principal.namespace == "finance" && resource.namespace == "finance" &&
                context.input.order == { amount: decimal("100.0000"), currency: "FAKE" }
            };
        "#,
    ] {
        let err = prove_team_bundle(
            &keyring.trust_domain,
            &finance,
            BundleVersion(1),
            &exact_schema,
            whole_record_cedar,
            &inv,
        )
        .unwrap_err();
        assert!(
            matches!(err, ProofError::UninspectablePolicy { .. }),
            "expected whole/nested non-monetary record comparison to fail closed with UninspectablePolicy, got {err:?}"
        );
    }
    let fee_err = prove_team_bundle(
        &keyring.trust_domain,
        &finance,
        BundleVersion(1),
        &exact_schema,
        r#"
            @id("nested-fee-record-eq")
            forbid (principal, action == Tatarus::Action::"tools/call", resource)
            when {
                principal.namespace == "finance" && resource.namespace == "finance" &&
                context.input.fee == { amount: decimal("100.0000"), currency: "FAKE" }
            };
        "#,
        &inv,
    )
    .unwrap_err();
    assert!(
        matches!(
            fee_err,
            ProofError::UninspectablePolicy { .. }
                | ProofError::UnqualifiedAmountWithoutCurrency { .. }
        ),
        "expected nested fee record comparison to fail closed, got {fee_err:?}"
    );

    // 5. Collection membership over an unguarded monetary field MUST still require currency.
    let contains_cedar = r#"
        @id("contains-amount")
        permit (principal, action == Tatarus::Action::"tools/call", resource)
        when {
            principal.namespace == "finance" && resource.namespace == "finance" &&
            context.input has amount &&
            [decimal("100.0000")].contains(context.input.amount)
        };
    "#;
    let err_contains = prove_team_bundle(
        &keyring.trust_domain,
        &finance,
        BundleVersion(1),
        &rich_schema,
        contains_cedar,
        &inv,
    )
    .unwrap_err();
    assert!(
        matches!(
            err_contains,
            ProofError::UnqualifiedAmountWithoutCurrency { .. }
        ),
        "expected contains() over monetary attr to require currency, got {err_contains:?}"
    );
}
