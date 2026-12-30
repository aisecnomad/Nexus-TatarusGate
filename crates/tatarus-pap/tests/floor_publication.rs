//! Independent signing and review of ordinary RC-8 floor publications.

#![cfg(test)]

mod common;

use common::{NOW_MS, PapKeyring, make_keyring, make_payments_backend, make_refund_input};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{Effect, KeyId, Namespace, RuleId, UnixMillis};
use tatarus_crypto::{PublicKey, SignError, SignatureAlgorithm, Signer, dsse::Envelope};
use tatarus_pap::{
    BundleSignError, FloorCheck, FloorPublication, PolicyBundleDocument, PolicyBundleKind,
    ProofError, RELEASE_1A_FLOOR, TeamBundleEntry, TeamInventory, bundle::SignPlatformRequest,
    generate_policy_schema_from_backends, sign_platform_bundle, verify_policy_bundle_envelope,
};
use tatarus_policy::{BundleVersion, DecisionInput};
use tatarus_trust::{MAX_VERSION, payload_type, sign_statement};

const NOW: UnixMillis = UnixMillis(NOW_MS);

struct Fixture {
    keys: PapKeyring,
    current: Envelope,
    inventory: TeamInventory,
    call: DecisionInput,
}

impl Fixture {
    fn new() -> Self {
        let keys = make_keyring();
        let finance = Namespace::parse("finance").unwrap();
        let backend = make_payments_backend(true);
        let schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
        let inventory = TeamInventory::from_owned_backends([(finance.clone(), backend)]);
        let (current, _, _) = sign_platform_bundle(SignPlatformRequest {
            trust_domain: keys.trust_domain.clone(),
            version: BundleVersion(7),
            schema: &schema,
            floor_cedar: RELEASE_1A_FLOOR.to_owned(),
            teams: vec![TeamBundleEntry {
                namespace: finance,
                cedar: r#"@id("refund") permit (principal, action, resource)
                    when { principal.namespace == "finance" && resource.namespace == "finance" };"#
                    .to_owned(),
            }],
            previous_floor: None,
            floor_exceptions: Vec::new(),
            inventory: &inventory,
            recorded_corpus: &[],
            roots: &keys.roots,
            signers: &[&keys.alice, &keys.bob],
            as_of: NOW,
        })
        .unwrap();
        // Only the financial transaction hold applies to this call.
        let mut call = make_refund_input("750.0000");
        call.context.high_assurance = true;
        call.resource.effect = Effect::ReadOnly;
        Self {
            keys,
            current,
            inventory,
            call,
        }
    }

    fn request(&self) -> FloorPublication<'_> {
        FloorPublication {
            current: &self.current,
            floor_cedar: RELEASE_1A_FLOOR,
            recorded_corpus: std::slice::from_ref(&self.call),
            inventory: &self.inventory,
            roots: &self.keys.roots,
            as_of: NOW,
        }
    }
}

fn signed(doc: &PolicyBundleDocument, signers: &[&dyn Signer]) -> Envelope {
    sign_statement(
        payload_type::POLICY_BUNDLE,
        &canonical_bytes_of(doc).unwrap(),
        signers,
    )
    .unwrap()
}

// Verify that failed checks happen before a request reaches the signing device.
struct MustNotSign<'a>(&'a dyn Signer);

impl Signer for MustNotSign<'_> {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.0.algorithm()
    }
    fn key_id(&self) -> KeyId {
        self.0.key_id()
    }
    fn public_key(&self) -> PublicKey {
        self.0.public_key()
    }
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, SignError> {
        panic!("signing device called on a refused publication")
    }
}

#[test]
fn two_people_publish_the_exact_next_bundle_and_an_independent_reviewer_replays_it() {
    let f = Fixture::new();
    let r = f.request();
    let proposal = r.propose(&f.keys.alice).unwrap();
    assert_eq!(proposal.signers.len(), 1);
    assert!(verify_policy_bundle_envelope(&proposal.envelope, r.roots, NOW).is_err());
    assert!(r.review(&proposal.envelope).is_err());

    let issued = r.cosign(&proposal.envelope, &f.keys.bob).unwrap();
    assert_eq!(issued.envelope.payload, proposal.envelope.payload);
    assert_eq!(issued.signers.len(), 2);
    let reviewed = r.review(&issued.envelope).unwrap();
    let (mut expected, _) = verify_policy_bundle_envelope(&f.current, r.roots, NOW).unwrap();
    expected.version = 8;
    assert_eq!(reviewed.document, expected);
    assert_eq!(reviewed.signers, issued.signers);
    assert_eq!(reviewed.proof, issued.proof);
    assert_eq!(reviewed.proof, proposal.proof);
    assert!(reviewed.proof.floor_monotonicity_proved);
    assert!(reviewed.proof.team_confinement_proved);
    assert!(reviewed.proof.non_skippable_forbids_proved);
    assert_eq!(reviewed.proof.verified_team_count, 1);

    let mut bad = f.call.clone();
    bad.context.input = serde_json::json!({"undeclared": 1});
    let other = FloorPublication {
        recorded_corpus: &[bad],
        ..r
    };
    for result in [
        other.propose(&MustNotSign(&f.keys.alice)),
        other.cosign(&proposal.envelope, &MustNotSign(&f.keys.bob)),
        other.review(&issued.envelope),
    ] {
        assert!(matches!(
            result,
            Err(BundleSignError::Proof(ProofError::RecordedInputNotJudged {
                floor: "previous",
                index: 0,
                ..
            }))
        ));
    }
}

#[test]
fn malformed_approvals_and_two_keys_of_one_person_are_refused_before_cosigning() {
    let f = Fixture::new();
    let r = f.request();
    let proposal = r.propose(&f.keys.alice).unwrap();
    let bob = MustNotSign(&f.keys.bob);
    assert!(r.propose(&MustNotSign(&f.keys.eve_kill_only)).is_err());
    for key in [
        &f.keys.alice,
        &f.keys.alice_second_key,
        &f.keys.eve_kill_only,
    ] {
        assert!(r.cosign(&proposal.envelope, &MustNotSign(key)).is_err());
        let bad = signed(&proposal.document, &[&f.keys.alice, key]);
        assert!(r.review(&bad).is_err());
    }
    let mut changed = proposal.envelope.clone();
    changed.payload.push(b' ');
    for bad in [
        changed,
        signed(&proposal.document, &[&f.keys.eve_kill_only]),
        signed(&proposal.document, &[&f.keys.alice, &f.keys.bob]),
        sign_statement(payload_type::POLICY_BUNDLE, b"{}", &[&f.keys.alice]).unwrap(),
    ] {
        assert!(r.cosign(&bad, &bob).is_err());
    }
}

#[test]
fn authenticated_but_different_successors_are_refused() {
    let f = Fixture::new();
    let r = f.request();
    let proposal = r.propose(&f.keys.alice).unwrap();
    let mut jumped = proposal.document.clone();
    jumped.version = 9;
    let mut changed = proposal.document.clone();
    if let PolicyBundleKind::Platform { teams, .. } = &mut changed.kind {
        teams.clear();
    }
    let mut wrong_schema = proposal.document.clone();
    wrong_schema.policy_schema.push(' ');
    let mut different_floor = proposal.document;
    if let PolicyBundleKind::Platform { floor_cedar, .. } = &mut different_floor.kind {
        floor_cedar.push(' ');
    }
    for doc in [jumped, changed, wrong_schema, different_floor] {
        let proposed = signed(&doc, &[&f.keys.alice]);
        let issued = signed(&doc, &[&f.keys.alice, &f.keys.bob]);
        assert!(matches!(
            r.cosign(&proposed, &MustNotSign(&f.keys.bob)),
            Err(BundleSignError::FloorPublicationMismatch)
        ));
        assert!(matches!(
            r.review(&issued),
            Err(BundleSignError::FloorPublicationMismatch)
        ));
    }
}

#[test]
fn all_three_weakenings_return_the_actual_proof_witness_without_a_signature() {
    let f = Fixture::new();
    let exempt = |team: &str| {
        RELEASE_1A_FLOOR.replace(
        r#"resource.classes.contains("financial_transaction")"#,
        &format!(r#"resource.classes.contains("financial_transaction") && principal.namespace != "{team}""#),
    )
    };
    for (candidate, expected) in [
        (
            RELEASE_1A_FLOOR.replace("!context.high_assurance", "false"),
            FloorCheck::Probe,
        ),
        (exempt("finance"), FloorCheck::RecordedInput),
        (exempt("support"), FloorCheck::Subsumption),
    ] {
        let r = FloorPublication {
            floor_cedar: &candidate,
            ..f.request()
        };
        let BundleSignError::Proof(ProofError::FloorMonotonicityViolation(witness)) =
            r.check().unwrap_err()
        else {
            panic!("missing weakening witness")
        };
        assert_eq!(witness.found_by, expected);
        let result = r.propose(&MustNotSign(&f.keys.alice));
        assert!(matches!(result, Err(BundleSignError::Proof(
            ProofError::FloorMonotonicityViolation(found))) if found == witness));
    }
}

#[test]
fn publication_requires_a_corpus_and_a_signed_ordinary_current_platform() {
    let f = Fixture::new();
    let r = f.request();
    assert!(
        FloorPublication {
            recorded_corpus: &[],
            ..r
        }
        .check()
        .is_err()
    );
    let (doc, _) = verify_policy_bundle_envelope(&f.current, r.roots, NOW).unwrap();
    let partial = signed(&doc, &[&f.keys.alice]);
    assert!(
        FloorPublication {
            current: &partial,
            ..r
        }
        .check()
        .is_err()
    );
    let mut rollback = doc.clone();
    rollback.is_rollback = true;
    let mut exhausted = doc.clone();
    exhausted.version = MAX_VERSION;
    let mut exception = doc.clone();
    if let PolicyBundleKind::Platform {
        floor_exceptions, ..
    } = &mut exception.kind
    {
        floor_exceptions.push(RuleId::parse("platform::no-code-execution").unwrap());
    }
    let mut team = doc;
    team.kind = PolicyBundleKind::Team {
        namespace: Namespace::parse("finance").unwrap(),
        cedar: String::new(),
    };
    for invalid in [rollback, exhausted, exception, team] {
        let current = signed(&invalid, &[&f.keys.alice, &f.keys.bob]);
        let bad = FloorPublication {
            current: &current,
            ..r
        };
        assert!(bad.propose(&MustNotSign(&f.keys.alice)).is_err());
    }
}
