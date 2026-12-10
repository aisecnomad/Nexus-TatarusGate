//! The Release 1a platform floor passes the publish-time proofs and is signed
//! by two policy signers (`POL-060..064`, `POL-131`), against a deployment
//! schema generated from a Registry backend.

#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{NOW_MS, make_keyring, make_payments_backend, make_refund_input};
use tatarus_core::{Namespace, UnixMillis};
use tatarus_crypto::Signer;
use tatarus_pap::{
    TeamBundleEntry, TeamInventory, bundle::SignPlatformRequest,
    generate_policy_schema_from_backends, lint_bundle, proofs::PlatformProofInput,
    prove_platform_bundle, sign_platform_bundle,
};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BundleOwner, BundleSource, BundleVersion, RELEASE_1A_FLOOR,
};

const TEAM: &str = r#"
    @id("allow-refunds")
    permit (principal, action == Tatarus::Action::"tools/call", resource)
    when {
        principal.namespace == "finance" &&
        resource.namespace == "finance" &&
        resource.backend == "payments-mcp" &&
        resource.name == "issue_refund"
    };
"#;

#[test]
fn the_shipped_floor_proves_and_signs_with_a_registry_backend() {
    let keyring = make_keyring();
    let finance = Namespace::parse("finance").unwrap();
    let backend = make_payments_backend(true);
    let schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
    let inventory = TeamInventory::from_owned_backends([(finance.clone(), backend)]);
    let teams = [(finance.clone(), TEAM.to_owned())];
    let corpus = [make_refund_input("750.0000"), make_refund_input("5.0000")];

    let (store, report) = prove_platform_bundle(&PlatformProofInput {
        trust_domain: &keyring.trust_domain,
        version: BundleVersion(1),
        schema: &schema,
        floor_cedar: RELEASE_1A_FLOOR,
        teams: &teams,
        previous_floor: None,
        floor_exceptions: &[],
        distinct_signer_count: 2,
        inventory: &inventory,
        recorded_corpus: &corpus,
    })
    .expect("the shipped floor proves");
    assert!(report.team_confinement_proved);
    assert!(report.non_skippable_forbids_proved);
    assert_eq!(report.verified_team_count, 1);
    assert_eq!(store.floor_version(), BundleVersion(1));

    // The same text, republished as version 2 over itself, weakens nothing.
    let (_, report) = prove_platform_bundle(&PlatformProofInput {
        trust_domain: &keyring.trust_domain,
        version: BundleVersion(2),
        schema: &schema,
        floor_cedar: RELEASE_1A_FLOOR,
        teams: &teams,
        previous_floor: Some((RELEASE_1A_FLOOR, &schema)),
        floor_exceptions: &[],
        distinct_signer_count: 2,
        inventory: &inventory,
        recorded_corpus: &corpus,
    })
    .expect("the floor over itself proves");
    assert!(report.floor_monotonicity_proved);

    let two_signers: [&dyn Signer; 2] = [&keyring.alice, &keyring.bob];
    let (envelope, report, signers) = sign_platform_bundle(SignPlatformRequest {
        trust_domain: keyring.trust_domain.clone(),
        version: BundleVersion(1),
        schema: &schema,
        floor_cedar: RELEASE_1A_FLOOR.to_owned(),
        teams: vec![TeamBundleEntry {
            namespace: finance,
            cedar: TEAM.to_owned(),
        }],
        previous_floor: None,
        floor_exceptions: Vec::new(),
        inventory: &inventory,
        recorded_corpus: &corpus,
        roots: &keyring.roots,
        signers: &two_signers,
        as_of: UnixMillis(NOW_MS),
    })
    .expect("two policy signers sign the shipped floor");
    assert!(report.non_skippable_forbids_proved);
    assert_eq!(signers.len(), 2);
    assert_eq!(envelope.signatures.len(), 2);
}

#[test]
fn the_shipped_floor_has_no_lint_findings_on_a_registry_schema() {
    let backend = make_payments_backend(false);
    let schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
    let findings = lint_bundle(
        &BundleOwner::Platform,
        &BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(1),
            schema: &schema,
            policies: RELEASE_1A_FLOOR,
        },
        None,
    );
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn dropping_a_floor_rule_without_an_exception_is_refused() {
    let keyring = make_keyring();
    let finance = Namespace::parse("finance").unwrap();
    let backend = make_payments_backend(true);
    let schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
    let inventory = TeamInventory::from_owned_backends([(finance.clone(), backend)]);
    let teams = [(finance, TEAM.to_owned())];
    let corpus = [make_refund_input("750.0000")];

    let start = RELEASE_1A_FLOOR
        .find("@id(\"financial-transaction-needs-approval\")")
        .unwrap();
    let end = start + RELEASE_1A_FLOOR[start..].find(";\n").unwrap() + 2;
    let weakened = format!("{}{}", &RELEASE_1A_FLOOR[..start], &RELEASE_1A_FLOOR[end..]);
    let err = prove_platform_bundle(&PlatformProofInput {
        trust_domain: &keyring.trust_domain,
        version: BundleVersion(2),
        schema: &schema,
        floor_cedar: &weakened,
        teams: &teams,
        previous_floor: Some((RELEASE_1A_FLOOR, &schema)),
        floor_exceptions: &[],
        distinct_signer_count: 2,
        inventory: &inventory,
        recorded_corpus: &corpus,
    })
    .unwrap_err();
    assert!(
        matches!(err, tatarus_pap::ProofError::FloorMonotonicityViolation(_)),
        "{err:?}"
    );
}
