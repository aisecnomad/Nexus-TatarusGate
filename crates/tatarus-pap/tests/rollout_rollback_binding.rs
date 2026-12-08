//! A rollback skips the canary only with content the rollout published before, and
//! a canary passes only on traffic (`MODE-170`, `POL-135`, `POL-141`; `CCA-038`,
//! `CCA-042`, independent audit).
//!
//! Before the fix `stage_verified_bundle` copied `is_rollback` from any two-signer
//! document, so new, weaker content marked as a rollback published from `Staged`
//! with no canary, and `stage_candidate` took the flag as a bare bool from any
//! caller. A canary with `min_canary_requests = 0` passed on zero requests.

#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeSet;

use common::{NOW_MS, PapKeyring, make_keyring, make_payments_backend};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{KeyCustody, Namespace, PersonId, RuleId, TrustDomain, UnixMillis};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{RootKeyClass, SignatureAlgorithm, Signer, SigningKey, sha256};
use tatarus_pap::proofs::PlatformProofInput;
use tatarus_pap::{
    BundleLoadError, CanaryOutcome, CanaryThresholds, EngineNodeStatus, POLICY_BUNDLE_SCHEMA,
    PolicyBundleDocument, PolicyBundleKind, RolloutError, RolloutPipeline, RolloutStage,
    TeamBundleEntry, TeamInventory, TrafficWindow, bundle::SignPlatformRequest,
    generate_policy_schema_from_backends, prove_platform_bundle, rollback_platform_bundle,
    sign_platform_bundle,
};
use tatarus_policy::{ANNOTATION_SEMANTICS, BundleVersion, PolicySchema, PolicyStore};
use tatarus_trust::{
    Role, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner, payload_type, sign_statement,
};

const TEAM: &str = r#"
    @id("allow-refund")
    permit (principal, action, resource)
    when {
        principal.namespace == "finance" &&
        resource.namespace == "finance"
    };
"#;

const OVER_500: &str = r#"
    @id("block-over-500")
    forbid (principal, action, resource)
    when {
        if context.input has amount_usd then
            context.input.amount_usd.greaterThan(decimal("500.0000"))
        else
            true
    };
"#;

struct Fixture {
    keyring: PapKeyring,
    schema: PolicySchema,
    inventory: TeamInventory,
    as_of: UnixMillis,
    store: PolicyStore,
}

fn fixture() -> Fixture {
    let keyring = make_keyring();
    let backend = make_payments_backend(true);
    let schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
    let inventory =
        TeamInventory::from_owned_backends([(Namespace::parse("finance").unwrap(), backend)]);
    let (store, _) = prove_platform_bundle(&PlatformProofInput {
        trust_domain: &keyring.trust_domain,
        version: BundleVersion(1),
        schema: &schema,
        floor_cedar: "",
        teams: &[],
        previous_floor: None,
        floor_exceptions: &[],
        distinct_signer_count: 2,
        inventory: &TeamInventory::default(),
        recorded_corpus: &[],
    })
    .unwrap();
    Fixture {
        keyring,
        schema,
        inventory,
        as_of: UnixMillis(NOW_MS),
        store,
    }
}

fn fleet() -> [EngineNodeStatus; 1] {
    [EngineNodeStatus {
        node_id: "engine-a".to_owned(),
        running_version: BundleVersion(1),
        supported_annotation_semantics: ANNOTATION_SEMANTICS,
    }]
}

fn finance_team() -> Vec<TeamBundleEntry> {
    vec![TeamBundleEntry {
        namespace: Namespace::parse("finance").unwrap(),
        cedar: TEAM.to_owned(),
    }]
}

impl Fixture {
    fn sign(&self, version: u64, floor: &str) -> Envelope {
        let two: [&dyn Signer; 2] = [&self.keyring.alice, &self.keyring.bob];
        sign_platform_bundle(SignPlatformRequest {
            trust_domain: self.keyring.trust_domain.clone(),
            version: BundleVersion(version),
            schema: &self.schema,
            floor_cedar: floor.to_owned(),
            teams: finance_team(),
            previous_floor: None,
            floor_exceptions: Vec::new(),
            inventory: &self.inventory,
            recorded_corpus: &[],
            roots: &self.keyring.roots,
            signers: &two,
            as_of: self.as_of,
        })
        .unwrap()
        .0
    }

    /// A rollback document signed by two policy signers, as they can outside
    /// `rollback_platform_bundle`.
    fn sign_rollback_doc(&self, doc: &PolicyBundleDocument) -> Envelope {
        let two: [&dyn Signer; 2] = [&self.keyring.alice, &self.keyring.bob];
        sign_statement(
            payload_type::POLICY_BUNDLE,
            &canonical_bytes_of(doc).unwrap(),
            &two,
        )
        .unwrap()
    }

    fn rollback_doc(&self, version: u64, floor: &str) -> PolicyBundleDocument {
        PolicyBundleDocument {
            schema: POLICY_BUNDLE_SCHEMA.to_owned(),
            trust_domain: self.keyring.trust_domain.clone(),
            version,
            annotation_semantics: ANNOTATION_SEMANTICS,
            policy_schema: self.schema.text().to_owned(),
            is_rollback: true,
            kind: PolicyBundleKind::Platform {
                floor_cedar: floor.to_owned(),
                teams: finance_team(),
                floor_exceptions: Vec::new(),
            },
        }
    }

    /// Takes a staged normal candidate through every stage and a healthy canary.
    fn canary_and_publish(&self, pipeline: &mut RolloutPipeline) {
        pipeline.record_lint_passed().unwrap();
        pipeline.record_proofs_passed().unwrap();
        pipeline.record_scenarios_passed().unwrap();
        pipeline
            .run_shadow_stage(&self.store, &self.store, &[])
            .unwrap();
        pipeline.start_canary().unwrap();
        let healthy = TrafficWindow {
            total_requests: 200,
            denials: 0,
            policy_errors: 0,
        };
        assert_eq!(
            pipeline
                .evaluate_canary(healthy, healthy, CanaryThresholds::default())
                .unwrap(),
            CanaryOutcome::Passed
        );
        pipeline.publish(&fleet(), self.as_of).unwrap();
    }

    fn published(&self, envelopes: &[&Envelope]) -> RolloutPipeline {
        let mut pipeline = RolloutPipeline::new(BundleVersion(1), self.as_of);
        for envelope in envelopes {
            pipeline
                .stage_verified_bundle(envelope, &self.keyring.roots, self.as_of)
                .unwrap();
            self.canary_and_publish(&mut pipeline);
        }
        pipeline
    }
}

/// Trust roots for another trust domain, with the same two policy signers.
fn other_domain_roots(keyring: &PapKeyring) -> TrustRoots {
    let not_before = UnixMillis(NOW_MS.saturating_sub(86_400_000));
    let not_after = UnixMillis(NOW_MS.saturating_add(86_400_000));
    let signer = |subject: &str, key: &SigningKey| TrustSigner {
        subject: PersonId::parse(subject).unwrap(),
        key: key.public_key().clone(),
        roles: BTreeSet::from([Role::PolicySigner]),
        not_after,
    };
    let bytes = TrustRootsDocument::new(
        TrustDomain::parse("staging.tatarus.internal").unwrap(),
        1,
        KeyCustody::Hardware,
        vec![TrustRoot {
            class: RootKeyClass::Issuer,
            key: SigningKey::generate(SignatureAlgorithm::Es256)
                .unwrap()
                .public_key()
                .clone(),
            not_before,
            not_after,
        }],
        vec![
            signer("person:alice01", &keyring.alice),
            signer("person:bob0002", &keyring.bob),
        ],
    )
    .to_canonical_bytes()
    .unwrap();
    TrustRoots::load(&bytes, &sha256(&bytes)).unwrap()
}

#[test]
fn a_rollback_bundle_whose_content_was_never_published_is_not_staged() {
    let fx = fixture();
    // New content (no floor at all), signed by two policy signers and marked as a rollback.
    let envelope = fx.sign_rollback_doc(&fx.rollback_doc(7, ""));
    let mut pipeline = RolloutPipeline::new(BundleVersion(1), fx.as_of);
    match pipeline.stage_verified_bundle(&envelope, &fx.keyring.roots, fx.as_of) {
        Err(RolloutError::RollbackContentNotPublished { version }) => {
            assert_eq!(version, BundleVersion(7));
        }
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(doc) => panic!(
            "a never-published rollback was staged as version {}",
            doc.version
        ),
    }
    assert_eq!(pipeline.candidate_stage(), None);
    assert!(matches!(
        pipeline.publish(&fleet(), fx.as_of),
        Err(RolloutError::StageOrderViolation { .. })
    ));
    assert_eq!(pipeline.last_published().version, BundleVersion(1));
}

#[test]
fn a_rollback_of_published_content_publishes_after_lint_and_proofs_without_a_canary() {
    let fx = fixture();
    let two: [&dyn Signer; 2] = [&fx.keyring.alice, &fx.keyring.bob];
    let v2 = fx.sign(2, "");
    let v3 = fx.sign(3, OVER_500);
    let mut pipeline = fx.published(&[&v2, &v3]);
    assert_eq!(pipeline.last_published().version, BundleVersion(3));

    // v2's content re-signed as v4 by `rollback_platform_bundle`.
    let (rollback, _, _) = rollback_platform_bundle(
        &v2,
        Some(&v3),
        Some(BundleVersion(4)),
        &fx.keyring.roots,
        &two,
        fx.as_of,
    )
    .unwrap();
    pipeline
        .stage_verified_bundle(&rollback, &fx.keyring.roots, fx.as_of)
        .unwrap();

    // Not before lint and proofs are recorded on the rollback content.
    for (step, current) in [
        ("staged", RolloutStage::Staged),
        ("linted", RolloutStage::Linted),
    ] {
        match pipeline.publish(&fleet(), fx.as_of) {
            Err(RolloutError::StageOrderViolation {
                attempted: "publish_rollback",
                current: found,
            }) => assert_eq!(found, current, "{step}"),
            other => panic!("{step}: a rollback published before its proofs: {other:?}"),
        }
        if step == "staged" {
            pipeline.record_lint_passed().unwrap();
        }
    }
    pipeline.record_proofs_passed().unwrap();
    let record = pipeline.publish(&fleet(), fx.as_of).unwrap();
    assert_eq!(record.version, BundleVersion(4));
    assert!(record.is_rollback);
    assert_eq!(
        pipeline.stage_log(),
        &["lint", "proofs", "published_rollback"]
    );

    // A rollback to the content a rollback published is also published content.
    let (again, _, _) = rollback_platform_bundle(
        &rollback,
        None,
        Some(BundleVersion(5)),
        &fx.keyring.roots,
        &two,
        fx.as_of,
    )
    .unwrap();
    pipeline
        .stage_verified_bundle(&again, &fx.keyring.roots, fx.as_of)
        .unwrap();
}

#[test]
fn the_content_match_covers_every_policy_field_and_nothing_else() {
    let fx = fixture();
    let v2 = fx.sign(2, OVER_500);
    let mut pipeline = fx.published(&[&v2]);

    // Same content, new version and new floor exceptions: published content.
    let mut same = fx.rollback_doc(4, OVER_500);
    if let PolicyBundleKind::Platform {
        floor_exceptions, ..
    } = &mut same.kind
    {
        floor_exceptions.push(RuleId::parse("platform::block-over-500").unwrap());
    }
    pipeline
        .stage_verified_bundle(&fx.sign_rollback_doc(&same), &fx.keyring.roots, fx.as_of)
        .unwrap();

    let refused = |pipeline: &mut RolloutPipeline,
                   what: &str,
                   doc: &PolicyBundleDocument,
                   roots: &TrustRoots| {
        let envelope = fx.sign_rollback_doc(doc);
        match pipeline.stage_verified_bundle(&envelope, roots, fx.as_of) {
            Err(RolloutError::RollbackContentNotPublished { version }) => {
                assert_eq!(version, BundleVersion(doc.version), "{what}");
            }
            other => panic!("{what}: {other:?}"),
        }
    };
    let roots = fx.keyring.roots.clone();

    refused(
        &mut pipeline,
        "weaker floor",
        &fx.rollback_doc(5, ""),
        &roots,
    );

    let mut other_teams = fx.rollback_doc(5, OVER_500);
    if let PolicyBundleKind::Platform { teams, .. } = &mut other_teams.kind {
        teams[0].cedar = "@id(\"allow-all\") permit (principal, action, resource);".to_owned();
    }
    refused(&mut pipeline, "other team policy", &other_teams, &roots);

    let mut other_schema = fx.rollback_doc(5, OVER_500);
    other_schema.policy_schema.push('\n');
    refused(&mut pipeline, "other policy schema", &other_schema, &roots);

    let mut other_semantics = fx.rollback_doc(5, OVER_500);
    other_semantics.annotation_semantics = ANNOTATION_SEMANTICS.saturating_add(1);
    refused(
        &mut pipeline,
        "other annotationSemantics",
        &other_semantics,
        &roots,
    );

    let staging = other_domain_roots(&fx.keyring);
    let mut other_domain = fx.rollback_doc(5, OVER_500);
    other_domain.trust_domain = staging.trust_domain().clone();
    refused(&mut pipeline, "other trust domain", &other_domain, &staging);
}

#[test]
fn a_team_bundle_marked_as_a_rollback_is_refused_as_a_team_bundle() {
    let fx = fixture();
    let doc = PolicyBundleDocument {
        kind: PolicyBundleKind::Team {
            namespace: Namespace::parse("finance").unwrap(),
            cedar: TEAM.to_owned(),
        },
        ..fx.rollback_doc(9, "")
    };
    let mut pipeline = RolloutPipeline::new(BundleVersion(1), fx.as_of);
    match pipeline.stage_verified_bundle(&fx.sign_rollback_doc(&doc), &fx.keyring.roots, fx.as_of) {
        Err(RolloutError::BundleVerification(reason)) => {
            assert_eq!(reason, BundleLoadError::ExpectedPlatformBundle.to_string());
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_zero_minimum_does_not_let_a_canary_without_traffic_pass() {
    let fx = fixture();
    let mut pipeline = RolloutPipeline::new(BundleVersion(1), fx.as_of);
    pipeline
        .stage_verified_bundle(&fx.sign(2, OVER_500), &fx.keyring.roots, fx.as_of)
        .unwrap();
    pipeline.record_lint_passed().unwrap();
    pipeline.record_proofs_passed().unwrap();
    pipeline.record_scenarios_passed().unwrap();
    pipeline
        .run_shadow_stage(&fx.store, &fx.store, &[])
        .unwrap();
    pipeline.start_canary().unwrap();

    let zero_minimum = CanaryThresholds {
        min_canary_requests: 0,
        ..CanaryThresholds::default()
    };
    let window = |total_requests| TrafficWindow {
        total_requests,
        denials: 0,
        policy_errors: 0,
    };
    assert_eq!(
        pipeline
            .evaluate_canary(window(0), window(0), zero_minimum)
            .unwrap(),
        CanaryOutcome::InsufficientTraffic {
            observed: 0,
            required: 1,
        }
    );
    assert_eq!(
        pipeline.candidate_stage(),
        Some(&RolloutStage::CanaryRunning)
    );
    assert!(matches!(
        pipeline.publish(&fleet(), fx.as_of),
        Err(RolloutError::StageOrderViolation { .. })
    ));

    // One clean request is enough when the minimum is 0 or 1.
    assert_eq!(
        pipeline
            .evaluate_canary(window(100), window(1), zero_minimum)
            .unwrap(),
        CanaryOutcome::Passed
    );
    pipeline.publish(&fleet(), fx.as_of).unwrap();
}

#[test]
fn the_canary_does_not_flag_a_candidate_that_denies_less() {
    // The canary detects over-restriction only (`CCA-042`): a candidate whose denial
    // rate falls from 10% to 0% passes it.
    let fx = fixture();
    let mut pipeline = RolloutPipeline::new(BundleVersion(1), fx.as_of);
    pipeline
        .stage_verified_bundle(&fx.sign(2, ""), &fx.keyring.roots, fx.as_of)
        .unwrap();
    pipeline.record_lint_passed().unwrap();
    pipeline.record_proofs_passed().unwrap();
    pipeline.record_scenarios_passed().unwrap();
    pipeline
        .run_shadow_stage(&fx.store, &fx.store, &[])
        .unwrap();
    pipeline.start_canary().unwrap();
    assert_eq!(
        pipeline
            .evaluate_canary(
                TrafficWindow {
                    total_requests: 1_000,
                    denials: 100,
                    policy_errors: 0,
                },
                TrafficWindow {
                    total_requests: 200,
                    denials: 0,
                    policy_errors: 0,
                },
                CanaryThresholds::default(),
            )
            .unwrap(),
        CanaryOutcome::Passed
    );
}
