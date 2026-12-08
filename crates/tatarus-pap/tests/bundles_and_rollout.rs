//! Signed bundle ceremonies, Engine anti-rollback & last-good retention, shadow diffing,
//! staged canary rollout, automatic rollback, and 15-minute rollout freshness window tests
//! (`POL-039`, `POL-051..052`, `POL-131`, `POL-134..135`, `POL-138..142`,
//! `MODE-153..159`, `MODE-162`, `MODE-165..170`, `MODE-181..182`, `RMP-052`).

#![cfg(test)]

mod common;

use common::{NOW_MS, make_keyring, make_payments_backend, make_refund_input};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{Namespace, Reason, TrustDomain, UnixMillis};
use tatarus_crypto::Signer;
use tatarus_pap::{
    BundleLoadError, BundleSignError, CanaryOutcome, CanaryThresholds, EngineBundleFreshness,
    EngineBundleLoader, EngineNodeStatus, OutcomeSummary, POLICY_BUNDLE_SCHEMA,
    PolicyBundleDocument, PolicyBundleKind, ROLLOUT_ALERT_HALF_WINDOW_MS, ROLLOUT_WINDOW_MS,
    RecordedRequest, RolloutError, RolloutPipeline, RolloutStage, TeamBundleEntry, TeamInventory,
    TrafficWindow, bundle::SignPlatformRequest, check_engine_bundle_freshness,
    check_fleet_rollout_lag, generate_policy_schema_from_backends, rollback_platform_bundle,
    shadow_evaluate, sign_platform_bundle, verify_policy_bundle_envelope,
};
use tatarus_policy::{BundleVersion, Decision, evaluate};
use tatarus_trust::{payload_type, sign_statement};

#[test]
fn platform_bundle_enforces_two_distinct_signers_and_engine_retains_last_good_across_faults() {
    let keyring = make_keyring();
    let backend = make_payments_backend(true);
    let schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
    let finance = Namespace::parse("finance").unwrap();
    let inventory = TeamInventory::from_owned_backends([(finance.clone(), backend)]);
    let as_of = UnixMillis(NOW_MS);

    let team_cedar = r#"
        @id("allow-refund")
        permit (principal, action, resource)
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance"
        };
    "#;

    // 1. Permit in floor is refused before signing (`POL-039`).
    let two_signers: [&dyn Signer; 2] = [&keyring.alice, &keyring.bob];
    assert!(
        sign_platform_bundle(SignPlatformRequest {
            trust_domain: keyring.trust_domain.clone(),
            version: BundleVersion(1),
            schema: &schema,
            floor_cedar: "@id(\"bad\") permit (principal, action, resource);".to_owned(),
            teams: vec![TeamBundleEntry {
                namespace: finance.clone(),
                cedar: team_cedar.to_owned(),
            }],
            previous_floor: None,
            floor_exceptions: Vec::new(),
            inventory: &inventory,
            recorded_corpus: &[],
            roots: &keyring.roots,
            signers: &two_signers,
            as_of,
        })
        .is_err()
    );

    // 2. Single signer, same person signing with two keys, and non-PolicySigner role are ALL refused (`POL-131`, `MODE-157`).
    let single_signer: [&dyn Signer; 1] = [&keyring.alice];
    let same_person: [&dyn Signer; 2] = [&keyring.alice, &keyring.alice_second_key];
    let wrong_role: [&dyn Signer; 2] = [&keyring.alice, &keyring.eve_kill_only];
    for bad_signers in [&single_signer[..], &same_person[..], &wrong_role[..]] {
        let err = sign_platform_bundle(SignPlatformRequest {
            trust_domain: keyring.trust_domain.clone(),
            version: BundleVersion(4),
            schema: &schema,
            floor_cedar: String::new(),
            teams: vec![TeamBundleEntry {
                namespace: finance.clone(),
                cedar: team_cedar.to_owned(),
            }],
            previous_floor: None,
            floor_exceptions: Vec::new(),
            inventory: &inventory,
            recorded_corpus: &[],
            roots: &keyring.roots,
            signers: bad_signers,
            as_of,
        })
        .unwrap_err();
        assert!(matches!(err, BundleSignError::Statement(_)));
    }

    // 3. Valid 2-signer v4 and v6 platform bundles.
    let (env_v4, _, _) = sign_platform_bundle(SignPlatformRequest {
        trust_domain: keyring.trust_domain.clone(),
        version: BundleVersion(4),
        schema: &schema,
        floor_cedar: String::new(),
        teams: vec![TeamBundleEntry {
            namespace: finance.clone(),
            cedar: team_cedar.to_owned(),
        }],
        previous_floor: None,
        floor_exceptions: Vec::new(),
        inventory: &inventory,
        recorded_corpus: &[],
        roots: &keyring.roots,
        signers: &two_signers,
        as_of,
    })
    .unwrap();

    let strict_floor_v5 = r#"
        @id("block-over-500")
        forbid (principal, action, resource)
        when {
            if context.input has amount_usd then
                context.input.amount_usd.greaterThan(decimal("500.0000"))
            else
                true
        };
    "#;
    let (env_v5, _, _) = sign_platform_bundle(SignPlatformRequest {
        trust_domain: keyring.trust_domain.clone(),
        version: BundleVersion(5),
        schema: &schema,
        floor_cedar: strict_floor_v5.to_owned(),
        teams: vec![TeamBundleEntry {
            namespace: finance.clone(),
            cedar: team_cedar.to_owned(),
        }],
        previous_floor: Some(("", &schema)),
        floor_exceptions: Vec::new(),
        inventory: &inventory,
        recorded_corpus: &[],
        roots: &keyring.roots,
        signers: &two_signers,
        as_of,
    })
    .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("version-state.json");
    {
        let mut loader = EngineBundleLoader::open(
            keyring.trust_domain.clone(),
            keyring.roots.clone(),
            &state_path,
        )
        .unwrap();

        assert_eq!(
            loader.apply_envelope(&env_v4, as_of).unwrap(),
            BundleVersion(4)
        );
        assert_eq!(loader.running_version(), Some(BundleVersion(4)));
        assert!(matches!(
            evaluate(
                loader.active().unwrap().store(),
                &make_refund_input("750.0000")
            ),
            Decision::Allow(_)
        ));

        assert_eq!(
            loader.apply_envelope(&env_v5, as_of).unwrap(),
            BundleVersion(5)
        );
        assert_eq!(loader.running_version(), Some(BundleVersion(5)));
        assert!(matches!(
            evaluate(
                loader.active().unwrap().store(),
                &make_refund_input("750.0000")
            ),
            Decision::Deny(_)
        ));

        // Attempt to downgrade back to validly signed v4 fails (`POL-140`, `MODE-154`), and v5 stays active (`MODE-155`)!
        let downgrade_err = loader.apply_envelope(&env_v4, as_of).unwrap_err();
        assert!(matches!(downgrade_err, BundleLoadError::Rollback(_)));
        assert_eq!(loader.running_version(), Some(BundleVersion(5)));

        // Unsupported `annotationSemantics: 99` is rejected (`POL-052`) and v5 stays active!
        let future_doc = PolicyBundleDocument {
            schema: POLICY_BUNDLE_SCHEMA.to_owned(),
            trust_domain: keyring.trust_domain.clone(),
            version: 6,
            annotation_semantics: 99,
            policy_schema: schema.text().to_owned(),
            is_rollback: false,
            kind: PolicyBundleKind::Platform {
                floor_cedar: String::new(),
                teams: vec![TeamBundleEntry {
                    namespace: finance,
                    cedar: team_cedar.to_owned(),
                }],
                floor_exceptions: Vec::new(),
            },
        };
        let other_domain = TrustDomain::parse("staging.tatarus.internal").unwrap();
        let other_doc = PolicyBundleDocument {
            trust_domain: other_domain.clone(),
            ..future_doc.clone()
        };
        let other_bytes = canonical_bytes_of(&other_doc).unwrap();
        let other_env =
            sign_statement(payload_type::POLICY_BUNDLE, &other_bytes, &two_signers).unwrap();
        assert!(matches!(
            verify_policy_bundle_envelope(&other_env, &keyring.roots, as_of),
            Err(BundleLoadError::TrustDomainMismatch { expected, found })
                if expected == keyring.trust_domain && found == other_domain
        ));

        let future_bytes = canonical_bytes_of(&future_doc).unwrap();
        let future_env =
            sign_statement(payload_type::POLICY_BUNDLE, &future_bytes, &two_signers).unwrap();
        let sem_err = loader.apply_envelope(&future_env, as_of).unwrap_err();
        assert!(matches!(
            sem_err,
            BundleLoadError::UnsupportedAnnotationSemantics { found: 99 }
        ));
        assert_eq!(loader.running_version(), Some(BundleVersion(5)));

        // Tampered envelope bytes fail signature verification (`MODE-153`) and v5 stays active!
        let mut raw_bytes = canonical_bytes_of(&env_v5).unwrap();
        if let Some(last) = raw_bytes.last_mut() {
            *last = b'!';
        }
        assert!(loader.apply_envelope_bytes(&raw_bytes, as_of).is_err());
        assert_eq!(loader.running_version(), Some(BundleVersion(5)));
        assert_eq!(loader.rejected_attempts(), 3);
    }

    // Reopen `VersionGuard` after restart: v4 is STILL rejected (`MODE-154`), and `rollback_platform_bundle`
    // re-signs v4's exact content under v6, which loads cleanly (`POL-139`, `MODE-158`)!
    let mut restarted =
        EngineBundleLoader::open(keyring.trust_domain, keyring.roots.clone(), &state_path).unwrap();
    assert!(matches!(
        restarted.apply_envelope(&env_v4, as_of),
        Err(BundleLoadError::Rollback(_))
    ));

    let (rollback_v6, rollback_doc, _) = rollback_platform_bundle(
        &env_v4,
        Some(&env_v5),
        None,
        &keyring.roots,
        &two_signers,
        as_of,
    )
    .unwrap();
    assert_eq!(rollback_doc.version, 6);
    assert!(rollback_doc.is_rollback);
    assert_eq!(
        restarted.apply_envelope(&rollback_v6, as_of).unwrap(),
        BundleVersion(6)
    );
    assert!(restarted.active().unwrap().is_rollback());
    assert!(matches!(
        evaluate(
            restarted.active().unwrap().store(),
            &make_refund_input("750.0000")
        ),
        Decision::Allow(_)
    ));
}

#[test]
fn shadow_diff_staged_rollout_auto_rollback_and_fifteen_minute_freshness_window() {
    let keyring = make_keyring();
    let backend = make_payments_backend(true);
    let schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
    let finance = Namespace::parse("finance").unwrap();
    let inventory = TeamInventory::from_owned_backends([(finance.clone(), backend)]);

    let team_cedar = r#"
        @id("allow-refund")
        permit (principal, action, resource)
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance"
        };
    "#;
    let floor_cand = r#"
        @id("block-over-500")
        forbid (principal, action, resource)
        when {
            if context.input has amount_usd then
                context.input.amount_usd.greaterThan(decimal("500.0000"))
            else
                true
        };
    "#;

    let (baseline_store, _) =
        tatarus_pap::prove_platform_bundle(&tatarus_pap::proofs::PlatformProofInput {
            trust_domain: &keyring.trust_domain,
            version: BundleVersion(1),
            schema: &schema,
            floor_cedar: "",
            teams: &[(finance.clone(), team_cedar.to_owned())],
            previous_floor: None,
            floor_exceptions: &[],
            distinct_signer_count: 2,
            inventory: &inventory,
            recorded_corpus: &[],
        })
        .unwrap();
    let (candidate_store, _) =
        tatarus_pap::prove_platform_bundle(&tatarus_pap::proofs::PlatformProofInput {
            trust_domain: &keyring.trust_domain,
            version: BundleVersion(2),
            schema: &schema,
            floor_cedar: floor_cand,
            teams: &[(finance, team_cedar.to_owned())],
            previous_floor: Some(("", &schema)),
            floor_exceptions: &[],
            distinct_signer_count: 2,
            inventory: &inventory,
            recorded_corpus: &[],
        })
        .unwrap();

    // 1. Shadow evaluation (`POL-138`): lists ONLY the 2 requests over $500 whose decision changes!
    let corpus = vec![
        RecordedRequest {
            request_id: "req-100".to_owned(),
            input: make_refund_input("100.0000"),
        },
        RecordedRequest {
            request_id: "req-600".to_owned(),
            input: make_refund_input("600.0000"),
        },
        RecordedRequest {
            request_id: "req-500".to_owned(),
            input: make_refund_input("500.0000"),
        },
        RecordedRequest {
            request_id: "req-500-01".to_owned(),
            input: make_refund_input("500.0100"),
        },
    ];
    let shadow = shadow_evaluate(&baseline_store, &candidate_store, &corpus);
    assert_eq!(shadow.total_requests, 4);
    assert_eq!(shadow.diffs.len(), 2);
    assert_eq!(shadow.diffs.first().unwrap().request_id, "req-600");
    assert_eq!(shadow.diffs.get(1).unwrap().request_id, "req-500-01");
    assert!(matches!(
        shadow.diffs.first().unwrap().candidate,
        OutcomeSummary::Deny {
            reason: Reason::PolicyDenied,
            ..
        }
    ));

    // 2. Staged rollout order & canary failure auto-rollback (`POL-134`, `POL-135`, `POL-141`, `MODE-168`).
    // Candidates enter only as signed bundles (`CCA-038`).
    let t0 = UnixMillis(NOW_MS);
    let two_signers: [&dyn Signer; 2] = [&keyring.alice, &keyring.bob];
    let sign_candidate = |version: u64| {
        sign_platform_bundle(SignPlatformRequest {
            trust_domain: keyring.trust_domain.clone(),
            version: BundleVersion(version),
            schema: &schema,
            floor_cedar: floor_cand.to_owned(),
            teams: vec![TeamBundleEntry {
                namespace: Namespace::parse("finance").unwrap(),
                cedar: team_cedar.to_owned(),
            }],
            previous_floor: Some(("", &schema)),
            floor_exceptions: Vec::new(),
            inventory: &inventory,
            recorded_corpus: &[],
            roots: &keyring.roots,
            signers: &two_signers,
            as_of: t0,
        })
        .unwrap()
        .0
    };
    let env_v2 = sign_candidate(2);
    let env_v3 = sign_candidate(3);
    let mut pipeline = RolloutPipeline::new(BundleVersion(1), t0);
    pipeline
        .stage_verified_bundle(&env_v2, &keyring.roots, t0)
        .unwrap();

    // Skipping straight to `publish` or `start_canary` is refused!
    assert!(matches!(
        pipeline.publish(&[], t0),
        Err(RolloutError::StageOrderViolation { .. })
    ));
    assert!(matches!(
        pipeline.start_canary(),
        Err(RolloutError::StageOrderViolation { .. })
    ));

    pipeline.record_lint_passed().unwrap();
    pipeline.record_proofs_passed().unwrap();
    pipeline.record_scenarios_passed().unwrap();
    let shadow_stage = pipeline
        .run_shadow_stage(&baseline_store, &candidate_store, &corpus)
        .unwrap();
    assert_eq!(shadow_stage.diffs.len(), 2);
    pipeline.start_canary().unwrap();

    // Canary jump in denials triggers automatic rollback, and freshness timestamp keeps naming v1!
    let outcome = pipeline
        .evaluate_canary(
            TrafficWindow {
                total_requests: 1_000,
                denials: 10,
                policy_errors: 0,
            },
            TrafficWindow {
                total_requests: 200,
                denials: 40, // 2000 bps vs 100 + 500 bps!
                policy_errors: 0,
            },
            CanaryThresholds::default(),
        )
        .unwrap();
    assert!(matches!(
        outcome,
        CanaryOutcome::AutoRolledBack {
            reverted_to: BundleVersion(1),
            ..
        }
    ));
    assert_eq!(
        pipeline.freshness_bundle_fields(7).newest_bundle_version,
        BundleVersion(1)
    );

    // 3. Passing canary + fleet `annotationSemantics` gate (`MODE-169`) + publication (`POL-141`).
    pipeline
        .stage_verified_bundle(&env_v3, &keyring.roots, t0)
        .unwrap();
    pipeline.record_lint_passed().unwrap();
    pipeline.record_proofs_passed().unwrap();
    pipeline.record_scenarios_passed().unwrap();
    let _shadow_stage2 = pipeline
        .run_shadow_stage(&baseline_store, &candidate_store, &corpus)
        .unwrap();
    pipeline.start_canary().unwrap();
    assert_eq!(
        pipeline
            .evaluate_canary(
                TrafficWindow {
                    total_requests: 1_000,
                    denials: 10,
                    policy_errors: 0,
                },
                TrafficWindow {
                    total_requests: 200,
                    denials: 4,
                    policy_errors: 0,
                },
                CanaryThresholds::default(),
            )
            .unwrap(),
        CanaryOutcome::Passed
    );

    // Lagging Engine with `supported_annotation_semantics: 0` blocks publication (`MODE-169`).
    let fleet_with_outdated = [
        EngineNodeStatus {
            node_id: "engine-a".to_owned(),
            running_version: BundleVersion(1),
            supported_annotation_semantics: 1,
        },
        EngineNodeStatus {
            node_id: "engine-outdated".to_owned(),
            running_version: BundleVersion(1),
            supported_annotation_semantics: 0,
        },
    ];
    let sem_refusal = pipeline
        .publish(
            &fleet_with_outdated,
            UnixMillis(NOW_MS.saturating_add(1_000)),
        )
        .unwrap_err();
    assert_eq!(
        sem_refusal,
        RolloutError::UnsupportedSemanticsOnNodes {
            required: 1,
            lagging_nodes: vec!["engine-outdated".to_owned()],
        }
    );

    let fleet_ready = [
        EngineNodeStatus {
            node_id: "engine-a".to_owned(),
            running_version: BundleVersion(3),
            supported_annotation_semantics: 1,
        },
        EngineNodeStatus {
            node_id: "engine-b".to_owned(),
            running_version: BundleVersion(1),
            supported_annotation_semantics: 1,
        },
    ];
    let pub_time = UnixMillis(NOW_MS.saturating_add(5_000));
    let published = pipeline.publish(&fleet_ready, pub_time).unwrap();
    assert_eq!(published.version, BundleVersion(3));
    assert_eq!(
        pipeline.stage_log(),
        &[
            "lint",
            "proofs",
            "unit_tests",
            "shadow_evaluation",
            "canary_started",
            "canary_passed",
            "published"
        ]
    );

    // 4. Immediate rollback publication skips canary (`MODE-170`): v3's published content,
    // re-signed as v4, publishes once lint and proofs are recorded (`CCA-038`).
    let (rb_v4, _, _) = rollback_platform_bundle(
        &env_v3,
        None,
        Some(BundleVersion(4)),
        &keyring.roots,
        &two_signers,
        t0,
    )
    .unwrap();
    pipeline
        .stage_verified_bundle(&rb_v4, &keyring.roots, t0)
        .unwrap();
    pipeline.record_lint_passed().unwrap();
    pipeline.record_proofs_passed().unwrap();
    let rb_pub = pipeline
        .publish(&fleet_ready, UnixMillis(NOW_MS.saturating_add(6_000)))
        .unwrap();
    assert!(rb_pub.is_rollback);
    assert_eq!(
        pipeline.candidate_stage(),
        Some(&RolloutStage::Published {
            published_at: UnixMillis(NOW_MS.saturating_add(6_000))
        })
    );

    // 5. 15-minute rollout window & 7.5-minute alert counted strictly from `bundle_published_at` (`MODE-165..167`, `MODE-181..182`).
    let ts = pipeline.freshness_bundle_fields(42);
    let base_ms = ts.bundle_published_at.as_millis();
    let half_i64 = i64::try_from(ROLLOUT_ALERT_HALF_WINDOW_MS).unwrap();
    let full_i64 = i64::try_from(ROLLOUT_WINDOW_MS).unwrap();

    // Engine already on v4 stays Fresh indefinitely even if PAP is down (`MODE-181`).
    assert_eq!(
        check_engine_bundle_freshness(
            BundleVersion(4),
            &ts,
            UnixMillis(base_ms.saturating_add(3_600_000)),
        ),
        EngineBundleFreshness::Fresh
    );

    // Engine still on v1: before 7.5 min -> InRolloutWindow; at 7.5 min -> LagAlert; past 15 min -> 503 Stale!
    assert!(matches!(
        check_engine_bundle_freshness(
            BundleVersion(1),
            &ts,
            UnixMillis(base_ms.saturating_add(half_i64.saturating_sub(1))),
        ),
        EngineBundleFreshness::InRolloutWindow { .. }
    ));
    assert!(matches!(
        check_engine_bundle_freshness(
            BundleVersion(1),
            &ts,
            UnixMillis(base_ms.saturating_add(half_i64)),
        ),
        EngineBundleFreshness::LagAlert { .. }
    ));
    assert!(matches!(
        check_engine_bundle_freshness(
            BundleVersion(1),
            &ts,
            UnixMillis(base_ms.saturating_add(full_i64.saturating_add(1))),
        ),
        EngineBundleFreshness::StaleRestrictHighImpactAndDelegations { .. }
    ));

    let alerts = check_fleet_rollout_lag(
        &fleet_ready,
        &ts,
        UnixMillis(base_ms.saturating_add(half_i64)),
    );
    // Both `engine-a` (v3) and `engine-b` (v1) are < v4, so 2 alerts fire (`MODE-167`)!
    assert_eq!(alerts.len(), 2);
}

#[test]
fn engine_hot_reload_enforces_floor_monotonicity_rollback_computes_weakened_exceptions_and_publish_rejects_empty_fleet()
 {
    let keyring = make_keyring();
    let backend = make_payments_backend(true);
    let schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
    let finance = Namespace::parse("finance").unwrap();
    let inventory = TeamInventory::from_owned_backends([(finance.clone(), backend)]);
    let as_of = UnixMillis(NOW_MS);
    let two_signers: [&dyn Signer; 2] = [&keyring.alice, &keyring.bob];

    let team_cedar = r#"
        @id("allow-refund")
        permit (principal, action, resource)
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance"
        };
    "#;
    // v1 has a weaker threshold (> 1000); v2 tightens the same rule ID to (> 100).
    let floor_v1 = r#"
        @id("cap-refund")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when {
            if context.input has amount_usd then
                context.input.amount_usd.greaterThan(decimal("1000.0000"))
            else
                true
        };
    "#;
    let floor_v2 = r#"
        @id("cap-refund")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when {
            if context.input has amount_usd then
                context.input.amount_usd.greaterThan(decimal("100.0000"))
            else
                true
        };
    "#;

    let (env_v1, _, _) = sign_platform_bundle(SignPlatformRequest {
        trust_domain: keyring.trust_domain.clone(),
        version: BundleVersion(1),
        schema: &schema,
        floor_cedar: floor_v1.to_owned(),
        teams: vec![TeamBundleEntry {
            namespace: finance.clone(),
            cedar: team_cedar.to_owned(),
        }],
        previous_floor: None,
        floor_exceptions: Vec::new(),
        inventory: &inventory,
        recorded_corpus: &[],
        roots: &keyring.roots,
        signers: &two_signers,
        as_of,
    })
    .unwrap();

    let (env_v2, _, _) = sign_platform_bundle(SignPlatformRequest {
        trust_domain: keyring.trust_domain.clone(),
        version: BundleVersion(2),
        schema: &schema,
        floor_cedar: floor_v2.to_owned(),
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
    .unwrap();

    // 1. `EngineBundleLoader` loads v1 -> v2, then REJECTS an out-of-band v3 signed with
    // `previous_floor: None` that weakens `cap-refund` back to `1000.0000` without `floor_exceptions` (`TG-AUD-054`).
    let (env_v3_sneaky, _, _) = sign_platform_bundle(SignPlatformRequest {
        trust_domain: keyring.trust_domain.clone(),
        version: BundleVersion(3),
        schema: &schema,
        floor_cedar: floor_v1.to_owned(),
        teams: vec![TeamBundleEntry {
            namespace: finance,
            cedar: team_cedar.to_owned(),
        }],
        previous_floor: None,
        floor_exceptions: Vec::new(),
        inventory: &inventory,
        recorded_corpus: &[],
        roots: &keyring.roots,
        signers: &two_signers,
        as_of,
    })
    .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let mut loader = EngineBundleLoader::open(
        keyring.trust_domain.clone(),
        keyring.roots.clone(),
        &dir.path().join("vg.json"),
    )
    .unwrap();
    assert_eq!(
        loader.apply_envelope(&env_v1, as_of).unwrap(),
        BundleVersion(1)
    );
    assert_eq!(
        loader.apply_envelope(&env_v2, as_of).unwrap(),
        BundleVersion(2)
    );
    let load_err = loader.apply_envelope(&env_v3_sneaky, as_of).unwrap_err();
    assert!(matches!(load_err, BundleLoadError::FloorMonotonicity(_)));
    assert_eq!(loader.running_version(), Some(BundleVersion(2)));

    // 2. Two-signer `rollback_platform_bundle_with_inventory` from v2 back to v1 computes
    // `platform::cap-refund` in `floor_exceptions` (even though the rule ID still exists in v1,
    // because its predicate was weakened!) and passes both publish-time proofs and `EngineBundleLoader` (`Grok-4`, `TG-AUD-016`, `NTG-SWARM-018`).
    let (rb_env, rb_doc, _) = tatarus_pap::rollback_platform_bundle_with_inventory(
        &env_v1,
        Some(&env_v2),
        Some(BundleVersion(4)),
        &inventory,
        &keyring.roots,
        &two_signers,
        as_of,
    )
    .unwrap();
    let PolicyBundleKind::Platform {
        ref floor_exceptions,
        ..
    } = rb_doc.kind
    else {
        panic!("expected platform rollback bundle");
    };
    assert_eq!(floor_exceptions.len(), 1);
    assert_eq!(floor_exceptions[0].as_str(), "platform::cap-refund");
    assert_eq!(
        loader.apply_envelope(&rb_env, as_of).unwrap(),
        BundleVersion(4)
    );

    // 3. `RolloutPipeline`: `stage_verified_bundle` stages DSSE-verified bundles (`F105-4`, `AG-AUD-006`),
    // single-sample canary denial does NOT trigger false auto-rollback (`NTG-SWARM-026`),
    // and `publish(&[], ...)` rejects an empty fleet (`NTG-SWARM-026`). The rollback names
    // v1's content, so the pipeline publishes v1 first (`CCA-038`).
    let store_ref = loader.active().unwrap().store();
    let one_engine = [EngineNodeStatus {
        node_id: "engine-a".to_owned(),
        running_version: BundleVersion(1),
        supported_annotation_semantics: 1,
    }];
    let mut pipeline = RolloutPipeline::new(BundleVersion(0), as_of);
    pipeline
        .stage_verified_bundle(&env_v1, &keyring.roots, as_of)
        .unwrap();
    pipeline.record_lint_passed().unwrap();
    pipeline.record_proofs_passed().unwrap();
    pipeline.record_scenarios_passed().unwrap();
    pipeline
        .run_shadow_stage(store_ref, store_ref, &[])
        .unwrap();
    pipeline.start_canary().unwrap();
    let healthy = TrafficWindow {
        total_requests: 100,
        denials: 0,
        policy_errors: 0,
    };
    assert_eq!(
        pipeline
            .evaluate_canary(healthy, healthy, CanaryThresholds::default())
            .unwrap(),
        CanaryOutcome::Passed
    );
    pipeline.publish(&one_engine, as_of).unwrap();
    pipeline
        .stage_verified_bundle(&rb_env, &keyring.roots, as_of)
        .unwrap();
    pipeline.record_lint_passed().unwrap();
    pipeline.record_proofs_passed().unwrap();
    assert_eq!(
        pipeline.publish(&[], as_of).unwrap_err(),
        RolloutError::EmptyFleet
    );

    let mut normal_pipe = RolloutPipeline::new(BundleVersion(1), as_of);
    normal_pipe
        .stage_verified_bundle(&env_v2, &keyring.roots, as_of)
        .unwrap();
    normal_pipe.record_lint_passed().unwrap();
    normal_pipe.record_proofs_passed().unwrap();
    normal_pipe.record_scenarios_passed().unwrap();
    normal_pipe
        .run_shadow_stage(store_ref, store_ref, &[])
        .unwrap();
    normal_pipe.start_canary().unwrap();
    // 1 request with 1 denial (`total_requests = 1 < min_denial_samples = 10`) returns `InsufficientTraffic` rather than falsely rolling back!
    let early_outcome = normal_pipe
        .evaluate_canary(
            TrafficWindow {
                total_requests: 100,
                denials: 1,
                policy_errors: 0,
            },
            TrafficWindow {
                total_requests: 1,
                denials: 1,
                policy_errors: 0,
            },
            CanaryThresholds {
                min_canary_requests: 10,
                ..CanaryThresholds::default()
            },
        )
        .unwrap();
    assert_eq!(
        early_outcome,
        CanaryOutcome::InsufficientTraffic {
            observed: 1,
            required: 10,
        }
    );

    // 4. AG-AUD-006: `stage_verified_bundle` refuses 1-signer Team bundles, and
    // `with_require_verified_rollbacks(true)` refuses raw `stage_candidate(..., true)`
    // while accepting a two-signer verified platform rollback envelope.
    let one_signer: [&dyn Signer; 1] = [&keyring.alice];
    let (team_env, _, _) = tatarus_pap::sign_team_bundle(
        keyring.trust_domain.clone(),
        Namespace::parse("finance").unwrap(),
        BundleVersion(5),
        &schema,
        team_cedar.to_owned(),
        &inventory,
        &keyring.roots,
        &one_signer,
        as_of,
    )
    .unwrap();
    let mut strict_pipe =
        RolloutPipeline::new(BundleVersion(1), as_of).with_require_verified_rollbacks(true);
    assert!(matches!(
        strict_pipe.stage_verified_bundle(&team_env, &keyring.roots, as_of),
        Err(RolloutError::BundleVerification(_))
    ));
    assert_eq!(
        strict_pipe
            .stage_candidate(BundleVersion(5), 1, true)
            .unwrap_err(),
        RolloutError::UnverifiedRollbackRejected
    );
    strict_pipe
        .stage_verified_bundle(&rb_env, &keyring.roots, as_of)
        .unwrap();
    let fleet_one = vec![EngineNodeStatus {
        node_id: "engine-strict".to_owned(),
        running_version: BundleVersion(1),
        supported_annotation_semantics: 1,
    }];
    let strict_pub = strict_pipe.publish(&fleet_one, as_of).unwrap();
    assert!(strict_pub.is_rollback);
    assert_eq!(strict_pub.version, BundleVersion(4));
}

#[test]
fn team_bundle_confinement_rollback_history_persisted_floor_and_canary_validation_fail_closed() {
    let keyring = make_keyring();
    let backend = make_payments_backend(true);
    let schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
    let finance = Namespace::parse("finance").unwrap();
    let other_ns = Namespace::parse("billing").unwrap();
    let inventory = TeamInventory::from_owned_backends([(finance.clone(), backend)]);
    let as_of = UnixMillis(NOW_MS);
    let one_signer: [&dyn Signer; 1] = [&keyring.alice];
    let two_signers: [&dyn Signer; 2] = [&keyring.alice, &keyring.bob];

    // 1. CC-SWARM-022: A standalone Team bundle signed directly (bypassing PAP) with an
    // unconfined permit MUST be rejected by `verify_policy_bundle_envelope`!
    let unconfined_team_doc = tatarus_pap::PolicyBundleDocument {
        schema: tatarus_pap::POLICY_BUNDLE_SCHEMA.to_owned(),
        trust_domain: keyring.trust_domain.clone(),
        version: 1,
        annotation_semantics: tatarus_policy::ANNOTATION_SEMANTICS,
        policy_schema: schema.text().to_owned(),
        is_rollback: false,
        kind: PolicyBundleKind::Team {
            namespace: finance.clone(),
            cedar: r#"@id("escape") permit (principal, action == Tatarus::Action::"tools/call", resource) when { resource.name == "issue_refund" };"#.to_owned(),
        },
    };
    let unconfined_team_env = tatarus_trust::sign_statement(
        tatarus_trust::payload_type::POLICY_BUNDLE,
        &tatarus_canon::canonical_bytes_of(&unconfined_team_doc).unwrap(),
        &one_signer,
    )
    .unwrap();
    let unconfined_err =
        tatarus_pap::verify_policy_bundle_envelope(&unconfined_team_env, &keyring.roots, as_of)
            .unwrap_err();
    assert!(
        matches!(unconfined_err, BundleLoadError::FloorMonotonicity(_)),
        "expected unconfined standalone team bundle to fail Proof 1 confinement, got {unconfined_err:?}"
    );

    // Valid confined team bundle signed by Alice passes namespace+signer allowlist ONLY for finance + Alice!
    let confined_team_cedar = r#"
        @id("allow-finance-only")
        permit (principal, action == Tatarus::Action::"tools/call", resource)
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance"
        };
    "#;
    let (team_env, _, _) = tatarus_pap::sign_team_bundle(
        keyring.trust_domain.clone(),
        finance.clone(),
        BundleVersion(1),
        &schema,
        confined_team_cedar.to_owned(),
        &inventory,
        &keyring.roots,
        &one_signer,
        as_of,
    )
    .unwrap();
    let only_bob = std::collections::BTreeSet::from([tatarus_core::PersonId::parse(
        "person:bob0002",
    )
    .unwrap()]);
    let only_alice = std::collections::BTreeSet::from([tatarus_core::PersonId::parse(
        "person:alice01",
    )
    .unwrap()]);
    assert!(matches!(
        tatarus_pap::verify_team_bundle_envelope_for_namespace(
            &team_env,
            &keyring.roots,
            &finance,
            &only_bob,
            as_of
        ),
        Err(BundleLoadError::UnauthorizedTeamSigner { .. })
    ));
    assert!(matches!(
        tatarus_pap::verify_team_bundle_envelope_for_namespace(
            &team_env,
            &keyring.roots,
            &other_ns,
            &only_alice,
            as_of
        ),
        Err(BundleLoadError::UnauthorizedTeamSigner { .. })
    ));
    assert!(
        tatarus_pap::verify_team_bundle_envelope_for_namespace(
            &team_env,
            &keyring.roots,
            &finance,
            &only_alice,
            as_of
        )
        .is_ok()
    );

    // 2. CCA-038: Rollback bundle with forged `is_rollback: true` carrying uncanaried policy content
    // MUST be rejected when published history tracking is active, and forged `is_rollback: true`
    // with an unconfined team permit MUST always be rejected by `stage_verified_bundle`.
    let floor_v1 = r#"
        @id("cap-refund")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when {
            if context.input has amount_usd then
                context.input.amount_usd.greaterThan(decimal("1000.0000"))
            else
                true
        };
    "#;
    let floor_v2 = r#"
        @id("cap-refund")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when {
            if context.input has amount_usd then
                context.input.amount_usd.greaterThan(decimal("100.0000"))
            else
                true
        };
    "#;
    let (env_v1, _, _) = sign_platform_bundle(SignPlatformRequest {
        trust_domain: keyring.trust_domain.clone(),
        version: BundleVersion(1),
        schema: &schema,
        floor_cedar: floor_v1.to_owned(),
        teams: vec![TeamBundleEntry {
            namespace: finance.clone(),
            cedar: confined_team_cedar.to_owned(),
        }],
        previous_floor: None,
        floor_exceptions: Vec::new(),
        inventory: &inventory,
        recorded_corpus: &[],
        roots: &keyring.roots,
        signers: &two_signers,
        as_of,
    })
    .unwrap();
    let (doc_v1, _) =
        tatarus_pap::verify_policy_bundle_envelope(&env_v1, &keyring.roots, as_of).unwrap();
    let (env_v2, _, _) = sign_platform_bundle(SignPlatformRequest {
        trust_domain: keyring.trust_domain.clone(),
        version: BundleVersion(2),
        schema: &schema,
        floor_cedar: floor_v2.to_owned(),
        teams: vec![TeamBundleEntry {
            namespace: finance.clone(),
            cedar: confined_team_cedar.to_owned(),
        }],
        previous_floor: Some((floor_v1, &schema)),
        floor_exceptions: Vec::new(),
        inventory: &inventory,
        recorded_corpus: &[],
        roots: &keyring.roots,
        signers: &two_signers,
        as_of,
    })
    .unwrap();

    let forged_uncanaried_rb_doc = tatarus_pap::PolicyBundleDocument {
        schema: tatarus_pap::POLICY_BUNDLE_SCHEMA.to_owned(),
        trust_domain: keyring.trust_domain.clone(),
        version: 3,
        annotation_semantics: tatarus_policy::ANNOTATION_SEMANTICS,
        policy_schema: schema.text().to_owned(),
        is_rollback: true,
        kind: PolicyBundleKind::Platform {
            floor_cedar: String::new(),
            teams: vec![TeamBundleEntry {
                namespace: finance.clone(),
                cedar: confined_team_cedar.to_owned(),
            }],
            floor_exceptions: Vec::new(),
        },
    };
    let forged_uncanaried_rb_env = tatarus_trust::sign_statement(
        tatarus_trust::payload_type::POLICY_BUNDLE,
        &tatarus_canon::canonical_bytes_of(&forged_uncanaried_rb_doc).unwrap(),
        &two_signers,
    )
    .unwrap();

    let mut history_pipe =
        RolloutPipeline::new(BundleVersion(1), as_of).with_require_published_rollback_history(true);
    history_pipe.record_published_content_digest(
        RolloutPipeline::platform_content_digest(&doc_v1).unwrap(),
    );
    assert_eq!(
        history_pipe
            .stage_verified_bundle(&forged_uncanaried_rb_env, &keyring.roots, as_of)
            .unwrap_err(),
        RolloutError::RollbackContentNotPreviouslyPublished
    );

    // Genuine rollback to previously published v1 content succeeds!
    let (real_rb_env, _, _) = tatarus_pap::rollback_platform_bundle_with_inventory(
        &env_v1,
        Some(&env_v2),
        Some(BundleVersion(3)),
        &inventory,
        &keyring.roots,
        &two_signers,
        as_of,
    )
    .unwrap();
    history_pipe
        .stage_verified_bundle(&real_rb_env, &keyring.roots, as_of)
        .unwrap();

    // Forged `is_rollback: true` with unconfined team permit is always rejected by `stage_verified_bundle`.
    let forged_unconfined_rb_doc = tatarus_pap::PolicyBundleDocument {
        schema: tatarus_pap::POLICY_BUNDLE_SCHEMA.to_owned(),
        trust_domain: keyring.trust_domain.clone(),
        version: 4,
        annotation_semantics: tatarus_policy::ANNOTATION_SEMANTICS,
        policy_schema: schema.text().to_owned(),
        is_rollback: true,
        kind: PolicyBundleKind::Platform {
            floor_cedar: String::new(),
            teams: vec![TeamBundleEntry {
                namespace: finance.clone(),
                cedar: r#"@id("escape") permit (principal, action == Tatarus::Action::"tools/call", resource) when { resource.name == "issue_refund" };"#.to_owned(),
            }],
            floor_exceptions: Vec::new(),
        },
    };
    let forged_unconfined_rb_env = tatarus_trust::sign_statement(
        tatarus_trust::payload_type::POLICY_BUNDLE,
        &tatarus_canon::canonical_bytes_of(&forged_unconfined_rb_doc).unwrap(),
        &two_signers,
    )
    .unwrap();
    let mut basic_pipe = RolloutPipeline::new(BundleVersion(1), as_of);
    assert!(matches!(
        basic_pipe.stage_verified_bundle(&forged_unconfined_rb_env, &keyring.roots, as_of),
        Err(RolloutError::BundleVerification(_))
    ));

    // 3. CCA-039: `EngineBundleLoader::with_floor_state_path` enforces floor monotonicity ACROSS
    // Engine restarts and fails closed if the persisted floor snapshot is deleted or tampered.
    let (env_v3_weaken_no_exc, _, _) = sign_platform_bundle(SignPlatformRequest {
        trust_domain: keyring.trust_domain.clone(),
        version: BundleVersion(3),
        schema: &schema,
        floor_cedar: floor_v1.to_owned(),
        teams: vec![TeamBundleEntry {
            namespace: finance,
            cedar: confined_team_cedar.to_owned(),
        }],
        previous_floor: None,
        floor_exceptions: Vec::new(),
        inventory: &inventory,
        recorded_corpus: &[],
        roots: &keyring.roots,
        signers: &two_signers,
        as_of,
    })
    .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let vg_path = dir.path().join("vg.json");
    let floor_path = dir.path().join("floor.json");
    {
        let mut loader1 = EngineBundleLoader::new(
            keyring.trust_domain.clone(),
            keyring.roots.clone(),
            VersionGuard::open(&vg_path).unwrap(),
        )
        .with_floor_state_path(floor_path.clone())
        .unwrap();
        let applied = loader1
            .apply_envelope_chain(&[&env_v1, &env_v2], as_of)
            .unwrap();
        assert_eq!(applied, Some(BundleVersion(2)));
    }
    // Simulated restart: fresh `EngineBundleLoader` with same VersionGuard + floor state path
    // MUST still reject v3 weakening `cap-refund` without `floor_exceptions`!
    {
        let mut loader2 = EngineBundleLoader::new(
            keyring.trust_domain.clone(),
            keyring.roots.clone(),
            VersionGuard::open(&vg_path).unwrap(),
        )
        .with_floor_state_path(floor_path.clone())
        .unwrap();
        let err = loader2
            .apply_envelope(&env_v3_weaken_no_exc, as_of)
            .unwrap_err();
        assert!(
            matches!(err, BundleLoadError::FloorMonotonicity(_)),
            "expected persisted floor monotonicity violation after restart, got {err:?}"
        );
    }
    // Deleting the persisted floor snapshot while VersionGuard records v2 MUST fail closed!
    std::fs::remove_file(&floor_path).unwrap();
    {
        let err = EngineBundleLoader::new(
            keyring.trust_domain.clone(),
            keyring.roots.clone(),
            VersionGuard::open(&vg_path).unwrap(),
        )
        .with_floor_state_path(floor_path)
        .unwrap_err();
        assert!(
            matches!(err, BundleLoadError::PersistedFloorState(_)),
            "expected PersistedFloorState error when snapshot missing, got {err:?}"
        );
    }

    // 4. CCA-042: Canary evaluation rejects `min_canary_requests == 0` and impossible counters
    // (`denials > total_requests` or `policy_errors > total_requests`).
    let mut shadow_loader = EngineBundleLoader::new(
        keyring.trust_domain.clone(),
        keyring.roots.clone(),
        VersionGuard::open(&dir.path().join("vg-shadow.json")).unwrap(),
    );
    shadow_loader.apply_envelope(&env_v1, as_of).unwrap();
    let store_ref = shadow_loader.active().unwrap().store();
    let mut canary_pipe = RolloutPipeline::new(BundleVersion(1), as_of);
    canary_pipe
        .stage_candidate(BundleVersion(2), 1, false)
        .unwrap();
    canary_pipe.record_lint_passed().unwrap();
    canary_pipe.record_proofs_passed().unwrap();
    canary_pipe.record_scenarios_passed().unwrap();
    canary_pipe
        .run_shadow_stage(store_ref, store_ref, &[])
        .unwrap();
    canary_pipe.start_canary().unwrap();

    assert!(matches!(
        canary_pipe.evaluate_canary(
            TrafficWindow {
                total_requests: 100,
                denials: 1,
                policy_errors: 0
            },
            TrafficWindow {
                total_requests: 0,
                denials: 0,
                policy_errors: 0
            },
            CanaryThresholds {
                min_canary_requests: 0,
                ..CanaryThresholds::default()
            },
        ),
        Err(RolloutError::InvalidCanaryInput(_))
    ));
    assert!(matches!(
        canary_pipe.evaluate_canary(
            TrafficWindow {
                total_requests: 10,
                denials: 11,
                policy_errors: 0
            },
            TrafficWindow {
                total_requests: 100,
                denials: 1,
                policy_errors: 0
            },
            CanaryThresholds::default(),
        ),
        Err(RolloutError::InvalidCanaryInput(_))
    ));
    assert!(matches!(
        canary_pipe.evaluate_canary(
            TrafficWindow {
                total_requests: 100,
                denials: 1,
                policy_errors: 0
            },
            TrafficWindow {
                total_requests: 100,
                denials: 0,
                policy_errors: 101
            },
            CanaryThresholds::default(),
        ),
        Err(RolloutError::InvalidCanaryInput(_))
    ));
}
