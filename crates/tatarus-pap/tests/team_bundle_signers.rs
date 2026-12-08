//! A standalone team bundle carries the authority of the platform bundle, so it
//! needs the same two distinct policy signers, and the platform rollout never
//! stages one (`POL-131`; `CC-SWARM-022`, independent audit of the closed PRs).
//!
//! The trust roots give `Role::PolicySigner` to a person for the whole
//! platform policy, not for one namespace. Before the fix one such signer alone
//! could sign and verify a team bundle for any namespace. With
//! `tatarusctl policy verify --version-state`, that bundle advanced the team's
//! anti-rollback watermark. The rollout staged it as a platform candidate.

#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{NOW_MS, make_keyring, make_payments_backend};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{Namespace, UnixMillis};
use tatarus_crypto::Signer;
use tatarus_pap::{
    BundleLoadError, BundleSignError, MIN_PLATFORM_SIGNERS, MIN_TEAM_SIGNERS, POLICY_BUNDLE_SCHEMA,
    PolicyBundleDocument, PolicyBundleKind, RolloutError, RolloutPipeline, TeamInventory,
    generate_policy_schema_from_backends, sign_team_bundle, verify_policy_bundle_envelope,
};
use tatarus_policy::{ANNOTATION_SEMANTICS, BundleVersion, PolicySchema};
use tatarus_trust::{StatementError, payload_type, sign_statement};

const FINANCE_CEDAR: &str = r#"
    @id("allow-refund")
    permit (principal, action, resource)
    when {
        principal.namespace == "finance" &&
        resource.namespace == "finance"
    };
"#;

fn finance() -> Namespace {
    Namespace::parse("finance").unwrap()
}

fn schema_and_inventory() -> (PolicySchema, TeamInventory) {
    let backend = make_payments_backend(true);
    let schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
    let inventory = TeamInventory::from_owned_backends([(finance(), backend)]);
    (schema, inventory)
}

#[test]
fn a_team_bundle_needs_as_many_signers_as_the_platform_bundle() {
    assert_eq!(MIN_TEAM_SIGNERS, MIN_PLATFORM_SIGNERS);
}

#[test]
fn a_team_bundle_is_signed_only_by_two_distinct_policy_signers() {
    let keyring = make_keyring();
    let (schema, inventory) = schema_and_inventory();
    let as_of = UnixMillis(NOW_MS);
    let sign = |signers: &[&dyn Signer]| {
        sign_team_bundle(
            keyring.trust_domain.clone(),
            finance(),
            BundleVersion(3),
            &schema,
            FINANCE_CEDAR.to_owned(),
            &inventory,
            &keyring.roots,
            signers,
            as_of,
        )
    };

    let one: [&dyn Signer; 1] = [&keyring.alice];
    let same_person: [&dyn Signer; 2] = [&keyring.alice, &keyring.alice_second_key];
    let wrong_role: [&dyn Signer; 2] = [&keyring.alice, &keyring.eve_kill_only];
    for (what, signers) in [
        ("one signer", &one[..]),
        ("one person with two keys", &same_person[..]),
        ("a signer without the role", &wrong_role[..]),
    ] {
        match sign(signers) {
            Err(BundleSignError::Statement(StatementError::InsufficientSigners {
                required,
                ..
            })) => assert_eq!(required, MIN_PLATFORM_SIGNERS, "{what}"),
            Err(other) => panic!("{what}: refused for another reason: {other}"),
            Ok(_) => panic!("{what}: a team bundle was signed"),
        }
    }

    let two: [&dyn Signer; 2] = [&keyring.alice, &keyring.bob];
    let (envelope, _report, signers) = sign(&two).unwrap();
    assert_eq!(signers.len(), 2);
    let (doc, verified) = verify_policy_bundle_envelope(&envelope, &keyring.roots, as_of).unwrap();
    assert!(matches!(doc.kind, PolicyBundleKind::Team { .. }));
    assert_eq!(verified.signers().len(), 2);
}

#[test]
fn a_team_bundle_signed_by_one_policy_signer_does_not_verify() {
    // Signed outside `sign_team_bundle`, as anyone holding one key can.
    let keyring = make_keyring();
    let (schema, _) = schema_and_inventory();
    let as_of = UnixMillis(NOW_MS);
    let doc = PolicyBundleDocument {
        schema: POLICY_BUNDLE_SCHEMA.to_owned(),
        trust_domain: keyring.trust_domain.clone(),
        version: 1_000_000,
        annotation_semantics: ANNOTATION_SEMANTICS,
        policy_schema: schema.text().to_owned(),
        is_rollback: false,
        kind: PolicyBundleKind::Team {
            namespace: finance(),
            cedar: FINANCE_CEDAR.to_owned(),
        },
    };
    let bytes = canonical_bytes_of(&doc).unwrap();
    let one: [&dyn Signer; 1] = [&keyring.bob];
    let envelope = sign_statement(payload_type::POLICY_BUNDLE, &bytes, &one).unwrap();

    match verify_policy_bundle_envelope(&envelope, &keyring.roots, as_of) {
        Err(BundleLoadError::Statement(StatementError::InsufficientSigners {
            required, ..
        })) => assert_eq!(required, MIN_PLATFORM_SIGNERS),
        Err(other) => panic!("refused for another reason: {other}"),
        Ok((doc, verified)) => panic!(
            "a one-signer team bundle verified: version {} signed by {:?}",
            doc.version,
            verified
                .signers()
                .iter()
                .map(|s| s.subject.as_str())
                .collect::<Vec<_>>()
        ),
    }
}

#[test]
fn the_platform_rollout_does_not_stage_a_team_bundle() {
    let keyring = make_keyring();
    let (schema, inventory) = schema_and_inventory();
    let as_of = UnixMillis(NOW_MS);
    let two: [&dyn Signer; 2] = [&keyring.alice, &keyring.bob];
    let (envelope, _, _) = sign_team_bundle(
        keyring.trust_domain.clone(),
        finance(),
        BundleVersion(9),
        &schema,
        FINANCE_CEDAR.to_owned(),
        &inventory,
        &keyring.roots,
        &two,
        as_of,
    )
    .unwrap();

    let mut pipeline = RolloutPipeline::new(BundleVersion(1), as_of);
    match pipeline.stage_verified_bundle(&envelope, &keyring.roots, as_of) {
        Err(RolloutError::BundleVerification(reason)) => {
            assert_eq!(reason, BundleLoadError::ExpectedPlatformBundle.to_string())
        }
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(doc) => panic!(
            "a team bundle was staged as platform candidate version {}",
            doc.version
        ),
    }
}
