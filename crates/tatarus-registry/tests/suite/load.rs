//! Loading a signed file: who must have signed, what is read, and the order of the checks.

use tatarus_canon::{Value, canonical_bytes_of, to_canonical_bytes, to_value};
use tatarus_crypto::dsse::{self, Envelope};
use tatarus_crypto::{Signer, sha256};
use tatarus_registry::{
    MAX_ENVELOPE_BYTES, PAYLOAD_TYPE, REQUIRED_SIGNERS, Registry, RegistryError, RegistryFile,
    SCHEMA, VERSION_KIND, VERSION_SCOPE, ValidationError, sign_registry,
};
use tatarus_trust::{PayloadError, RollbackError, StatementError, payload_type, sign_statement};

use crate::common::{HOUR, T0, World, envelope_bytes, tool_mut, trust_domain, valid_file};

#[test]
fn a_valid_file_signed_by_two_reviewers_loads() {
    let world = World::new();
    let file = valid_file();
    let bytes = world.sign_by_two(&file);
    let registry = world.load(&bytes).unwrap();

    assert_eq!(registry.version(), 1);
    assert_eq!(registry.generated_at(), T0);
    assert_eq!(registry.trust_domain(), &trust_domain());
    assert_eq!(registry.agents().len(), 2);
    assert_eq!(registry.backends().len(), 3);
    // The digest is the digest of the signed payload, which is the canonical form of the file.
    assert_eq!(
        registry.digest(),
        &sha256(&file.to_canonical_bytes().unwrap())
    );
    let signers: Vec<&str> = registry
        .signers()
        .iter()
        .map(|signer| signer.subject.as_str())
        .collect();
    assert_eq!(signers, ["person:reviewer-alice", "person:reviewer-bob"]);
}

#[test]
fn the_required_number_of_signers_is_two() {
    assert_eq!(REQUIRED_SIGNERS, 2);
    assert_eq!(PAYLOAD_TYPE, "application/vnd.tatarusgate.registry.v1+json");
}

#[test]
fn three_reviewers_are_accepted_too() {
    let world = World::new();
    let bytes = world.sign(&valid_file(), &[&world.alice, &world.bob, &world.carol]);
    assert_eq!(world.load(&bytes).unwrap().signers().len(), 3);
}

#[test]
fn one_signature_is_refused() {
    let world = World::new();
    let bytes = world.sign(&valid_file(), &[&world.alice]);
    assert!(matches!(
        world.load(&bytes),
        Err(RegistryError::Statement(
            StatementError::InsufficientSigners {
                required: 2,
                found: 1
            }
        ))
    ));
}

#[test]
fn two_signatures_by_one_person_are_refused() {
    let world = World::new();
    let bytes = world.sign(&valid_file(), &[&world.alice, &world.alice_second]);
    assert!(matches!(
        world.load(&bytes),
        Err(RegistryError::Statement(
            StatementError::InsufficientSigners {
                required: 2,
                found: 1
            }
        ))
    ));
}

#[test]
fn a_signer_without_the_registry_reviewer_role_does_not_count() {
    let world = World::new();
    let bytes = world.sign(&valid_file(), &[&world.alice, &world.pat]);
    assert!(matches!(
        world.load(&bytes),
        Err(RegistryError::Statement(
            StatementError::InsufficientSigners {
                required: 2,
                found: 1
            }
        ))
    ));
}

#[test]
fn a_signer_who_is_not_in_the_roots_does_not_count() {
    let world = World::new();
    let bytes = world.sign(&valid_file(), &[&world.alice, &world.stranger]);
    assert!(matches!(
        world.load(&bytes),
        Err(RegistryError::Statement(
            StatementError::InsufficientSigners {
                required: 2,
                found: 1
            }
        ))
    ));
}

#[test]
fn a_signer_whose_key_has_expired_at_the_given_time_does_not_count() {
    let world = World::with_bob_key_expiring_at(T0.plus(HOUR));
    let bytes = world.sign_by_two(&valid_file());
    // The same bytes: accepted while Bob's key is valid, refused once it has expired.
    assert!(Registry::load(&bytes, &world.roots, &world.guard, T0).is_ok());
    assert!(matches!(
        Registry::load(&bytes, &world.roots, &world.guard, T0.plus(HOUR * 2)),
        Err(RegistryError::Statement(
            StatementError::InsufficientSigners {
                required: 2,
                found: 1
            }
        ))
    ));
}

#[test]
fn a_file_signed_as_another_kind_of_statement_is_refused() {
    let world = World::new();
    let payload = valid_file().to_canonical_bytes().unwrap();
    let signers: Vec<&dyn Signer> = vec![world.alice.signer(), world.bob.signer()];
    let envelope = sign_statement(payload_type::POLICY_BUNDLE, &payload, &signers).unwrap();
    assert!(matches!(
        world.load(&envelope_bytes(&envelope)),
        Err(RegistryError::Statement(StatementError::PayloadType))
    ));
}

#[test]
fn a_payload_that_is_not_in_canonical_form_is_refused() {
    let world = World::new();
    let mut payload = valid_file().to_canonical_bytes().unwrap();
    payload.push(b'\n');
    let signers: Vec<&dyn Signer> = vec![world.alice.signer(), world.bob.signer()];
    let envelope = dsse::sign(PAYLOAD_TYPE, &payload, &signers).unwrap();
    assert!(matches!(
        world.load(&envelope_bytes(&envelope)),
        Err(RegistryError::Statement(StatementError::Payload(
            PayloadError::NotCanonical
        )))
    ));
}

#[test]
fn a_payload_with_a_member_the_file_does_not_have_is_refused() {
    let world = World::new();
    let mut value = to_value(&valid_file()).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .insert("owner_note", Value::from("trust me"))
        .unwrap();
    let envelope = sign_value(&world, &value);
    assert!(matches!(
        world.load(&envelope),
        Err(RegistryError::Statement(StatementError::Payload(
            PayloadError::Decode(_)
        )))
    ));
}

/// Signs a JSON value as the payload, by Alice and Bob.
fn sign_value(world: &World, value: &Value) -> Vec<u8> {
    let payload = to_canonical_bytes(value);
    let signers: Vec<&dyn Signer> = vec![world.alice.signer(), world.bob.signer()];
    let envelope: Envelope = sign_statement(PAYLOAD_TYPE, &payload, &signers).unwrap();
    envelope_bytes(&envelope)
}

#[test]
fn an_explicit_null_for_an_absent_member_is_refused_because_it_is_a_second_spelling() {
    let world = World::new();
    let file = valid_file();
    let mut value = to_value(&file).unwrap();
    // The search tool does not state whether the server previews, so the member is absent.
    let tool = value
        .pointer_mut("/backends/1/tools/0")
        .and_then(Value::as_object_mut)
        .unwrap();
    assert!(tool.get("preview_supported").is_none());
    tool.insert("preview_supported", Value::Null).unwrap();
    assert!(matches!(
        world.load(&sign_value(&world, &value)),
        Err(RegistryError::NotExact)
    ));
    // Without the null the same file loads.
    assert!(world.load_file(&file).is_ok());
}

#[test]
fn a_jwk_with_a_member_the_key_type_would_drop_is_refused() {
    let world = World::new();
    let mut value = to_value(&valid_file()).unwrap();
    let key = value
        .pointer_mut("/approvers/0/credentials/0/public_key")
        .and_then(Value::as_object_mut)
        .unwrap();
    key.insert("kid", Value::from("any")).unwrap();
    assert!(matches!(
        world.load(&sign_value(&world, &value)),
        Err(RegistryError::NotExact)
    ));
}

#[test]
fn a_file_for_another_trust_domain_is_refused() {
    let world = World::new();
    let mut file = valid_file();
    file.trust_domain = tatarus_core::TrustDomain::parse("other.example").unwrap();
    assert!(matches!(
        world.load_file(&file),
        Err(RegistryError::TrustDomain)
    ));
}

#[test]
fn the_trust_domain_is_checked_before_the_rules() {
    let world = World::new();
    let mut file = valid_file();
    file.trust_domain = tatarus_core::TrustDomain::parse("other.example").unwrap();
    file.agents.push(file.agents[0].clone());
    assert!(matches!(
        world.load_file(&file),
        Err(RegistryError::TrustDomain)
    ));
}

#[test]
fn a_file_with_another_schema_is_refused() {
    let world = World::new();
    let mut file = valid_file();
    file.schema = "tatarusgate/registry/v2".to_owned();
    assert!(matches!(
        world.load_file(&file),
        Err(RegistryError::Invalid(ValidationError::Schema))
    ));
    assert_eq!(SCHEMA, "tatarusgate/registry/v1");
}

#[test]
fn bytes_that_are_not_an_envelope_are_refused() {
    let world = World::new();
    for bytes in [
        &b""[..],
        b"not json",
        b"[]",
        b"{}",
        br#"{"payloadType":"x","payload":"","signatures":[],"extra":1}"#,
    ] {
        assert!(
            matches!(world.load(bytes), Err(RegistryError::Envelope(_))),
            "{:?}",
            String::from_utf8_lossy(bytes)
        );
    }
}

#[test]
fn an_envelope_over_the_size_limit_is_refused_before_it_is_parsed() {
    let world = World::new();
    let bytes = vec![b' '; MAX_ENVELOPE_BYTES + 1];
    assert!(matches!(
        world.load(&bytes),
        Err(RegistryError::Envelope(_))
    ));
}

#[test]
fn an_envelope_with_a_duplicate_member_is_refused() {
    let world = World::new();
    let signed = world.sign_by_two(&valid_file());
    let text = String::from_utf8(signed).unwrap();
    let doubled = text.replacen("{\"payload\"", "{\"payloadType\":\"x\",\"payload\"", 1);
    assert_ne!(text, doubled);
    assert!(matches!(
        world.load(doubled.as_bytes()),
        Err(RegistryError::Envelope(_))
    ));
}

#[test]
fn a_lower_version_is_refused_and_the_same_file_again_is_accepted() {
    let world = World::new();
    let mut five = valid_file();
    five.version = 5;
    let bytes_five = world.sign_by_two(&five);
    assert_eq!(world.load(&bytes_five).unwrap().version(), 5);

    let mut four = valid_file();
    four.version = 4;
    assert!(matches!(
        world.load_file(&four),
        Err(RegistryError::Version(RollbackError::Rollback {
            presented: 4,
            highest: 5
        }))
    ));

    // A restart reads the same file again.
    assert_eq!(world.load(&bytes_five).unwrap().version(), 5);

    // A higher version moves forward.
    let mut six = valid_file();
    six.version = 6;
    assert_eq!(world.load_file(&six).unwrap().version(), 6);
}

#[test]
fn another_file_with_the_same_version_is_refused() {
    let world = World::new();
    world.load_file(&valid_file()).unwrap();
    let mut other = valid_file();
    other.generated_at = T0.plus(HOUR);
    assert!(matches!(
        world.load_file(&other),
        Err(RegistryError::Version(RollbackError::ConflictingDigest {
            version: 1
        }))
    ));
}

#[test]
fn a_file_that_fails_validation_does_not_advance_the_version() {
    let world = World::new();
    let mut broken = valid_file();
    broken.version = 9;
    broken.agents.push(broken.agents[0].clone());
    assert!(matches!(
        world.load_file(&broken),
        Err(RegistryError::Invalid(
            ValidationError::DuplicateName { .. }
        ))
    ));
    assert!(
        world
            .guard
            .highest(VERSION_KIND, VERSION_SCOPE)
            .unwrap()
            .is_none(),
        "the version guard recorded a file that was refused"
    );

    // So the file that replaces it, at a lower version, is accepted.
    let mut good = valid_file();
    good.version = 2;
    assert_eq!(world.load_file(&good).unwrap().version(), 2);
    assert_eq!(
        world
            .guard
            .highest(VERSION_KIND, VERSION_SCOPE)
            .unwrap()
            .map(|(version, _)| version),
        Some(2)
    );
}

#[test]
fn a_file_with_too_few_signatures_does_not_advance_the_version_either() {
    let world = World::new();
    let mut file = valid_file();
    file.version = 9;
    let bytes = world.sign(&file, &[&world.alice]);
    assert!(world.load(&bytes).is_err());
    assert!(
        world
            .guard
            .highest(VERSION_KIND, VERSION_SCOPE)
            .unwrap()
            .is_none()
    );
}

#[test]
fn the_version_is_recorded_for_the_registry_of_the_platform() {
    let world = World::new();
    let registry = world.registry();
    assert_eq!(
        world.guard.highest("registry", "platform").unwrap(),
        Some((1, *registry.digest()))
    );
}

#[test]
fn a_file_that_cannot_be_written_as_canonical_json_cannot_be_signed() {
    let world = World::new();
    let mut file = valid_file();
    file.version = u64::MAX;
    let signers: Vec<&dyn Signer> = vec![world.alice.signer(), world.bob.signer()];
    assert!(sign_registry(&file, &signers).is_err());
    assert!(sign_registry(&valid_file(), &[]).is_err());
}

#[test]
fn a_file_with_a_bad_pin_signed_by_two_reviewers_is_still_refused() {
    // The signatures say who approved the file, never that it is right.
    let world = World::new();
    let mut file = valid_file();
    tool_mut(&mut file, "ledger", "get_balance").pin = crate::common::wrong_pin();
    assert!(matches!(
        world.load_file(&file),
        Err(RegistryError::Invalid(ValidationError::PinMismatch { .. }))
    ));
}

#[test]
fn the_valid_file_reads_back_to_the_same_value() {
    let file = valid_file();
    let bytes = canonical_bytes_of(&file).unwrap();
    let again: RegistryFile =
        tatarus_canon::parse_as(&bytes, &tatarus_canon::Limits::DEFAULT).unwrap();
    assert_eq!(again, file);
}
