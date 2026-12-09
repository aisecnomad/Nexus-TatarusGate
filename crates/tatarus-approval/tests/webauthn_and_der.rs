//! Integration and adversarial tests for WebAuthn Level 2 assertion verification and strict minimal DER signatures.
#![cfg(test)]

mod common;

use tatarus_approval::{
    AssertionError, AssertionResponse, Ceremony, ChallengeId, RelyingParty, der_signature_to_fixed,
    encoded_webauthn_challenge, verify_assertion,
};
use tatarus_core::{PersonId, RuleId, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, b64url_encode, sha256};
use tatarus_registry::{ApproverEntry, Credential, CredentialId};

use crate::common::{ORIGIN, RP_ID, T0, TestWorld, build_es256_assertion, fixed_es256_to_der};

const UP_UV: u8 = 0x01 | 0x04;

#[test]
fn relying_party_enforces_https_origin_and_domain_suffix_rules() {
    assert!(RelyingParty::new("https://approve.eval.example", "approve.eval.example").is_ok());
    assert!(RelyingParty::new("https://approve.eval.example", "eval.example").is_ok());
    assert!(RelyingParty::new("https://approve.eval.example:8443", "eval.example").is_ok());

    for (bad_origin, bad_rp) in [
        ("http://approve.eval.example", "approve.eval.example"),
        ("https://approve.eval.example/", "approve.eval.example"),
        ("https://approve.eval.example/path", "approve.eval.example"),
        ("https://approve.eval.example?x=1", "approve.eval.example"),
        ("https://approve.eval.example#frag", "approve.eval.example"),
        ("https://user@approve.eval.example", "approve.eval.example"),
        ("https://APPROVE.eval.example", "approve.eval.example"),
        ("https://approve.eval.example:+443", "approve.eval.example"),
        ("https://approve.eval.example:0", "approve.eval.example"),
        ("https://approve.eval.example:0443", "approve.eval.example"),
        ("https://approve.eval.example:99999", "approve.eval.example"),
        ("https://localhost", "localhost"),
        ("https://127.0.0.1", "127.0.0.1"),
        ("https://evilapprove.eval.example", "approve.eval.example"),
        ("https://approve.eval.example", "other.example"),
    ] {
        assert!(
            matches!(
                RelyingParty::new(bad_origin, bad_rp),
                Err(AssertionError::InvalidRelyingParty(_))
            ),
            "expected rejection for ({bad_origin}, {bad_rp})"
        );
    }
}

#[test]
fn webauthn_level2_accepts_valid_es256_and_ed25519_and_enforces_every_check() {
    let world = TestWorld::new();
    let alice = world
        .registry
        .approver_by_person(&PersonId::parse("person:alice").unwrap())
        .unwrap();
    let alice_cred = &alice.credentials[0];
    let challenge_id = ChallengeId::from_bytes([0x33; 32]);
    let h = sha256(b"approved-wire-request");
    let rule_id = RuleId::parse("finance::wire_hold").unwrap();
    let ceremony = Ceremony {
        challenge_id,
        h: &h,
        rule_id: &rule_id,
    };

    let built = build_es256_assertion(
        &world.rp,
        &world.keys.alice_primary,
        &challenge_id,
        &h,
        UP_UV | 0x08 | 0x10, // UP + UV + BE + BS
        1,
    );
    let verified = verify_assertion(
        &world.rp,
        alice,
        alice_cred,
        0,
        &ceremony,
        &AssertionResponse {
            credential_id: alice_cred.credential_id.as_str(),
            authenticator_data: &built.auth_data,
            client_data_json: &built.client_data_json,
            signature: &built.signature_der,
        },
    )
    .unwrap();
    assert_eq!(verified.person().as_str(), "person:alice");
    assert_eq!(verified.sign_count(), 1);
    assert!(verified.backed_up());

    // Wrong credential ID -> UnknownCredential.
    assert_eq!(
        verify_assertion(
            &world.rp,
            alice,
            alice_cred,
            0,
            &ceremony,
            &AssertionResponse {
                credential_id: "wrong-cred-id",
                authenticator_data: &built.auth_data,
                client_data_json: &built.client_data_json,
                signature: &built.signature_der,
            },
        ),
        Err(AssertionError::UnknownCredential)
    );

    // Revoked approver -> ApproverRevoked.
    let dave = world
        .registry
        .approver_by_person(&PersonId::parse("person:revoked-dave").unwrap())
        .unwrap();
    let dave_cred = &dave.credentials[0];
    let dave_built = build_es256_assertion(
        &world.rp,
        &world.keys.revoked_dave,
        &challenge_id,
        &h,
        UP_UV,
        1,
    );
    assert_eq!(
        verify_assertion(
            &world.rp,
            dave,
            dave_cred,
            0,
            &ceremony,
            &AssertionResponse {
                credential_id: dave_cred.credential_id.as_str(),
                authenticator_data: &dave_built.auth_data,
                client_data_json: &dave_built.client_data_json,
                signature: &dave_built.signature_der,
            },
        ),
        Err(AssertionError::ApproverRevoked)
    );

    // Credential scoped to another RP ID -> CredentialRpIdMismatch.
    let mut wrong_rp_cred = alice_cred.clone();
    wrong_rp_cred.rp_id = "other.eval.example".to_owned();
    assert_eq!(
        verify_assertion(
            &world.rp,
            alice,
            &wrong_rp_cred,
            0,
            &ceremony,
            &AssertionResponse {
                credential_id: wrong_rp_cred.credential_id.as_str(),
                authenticator_data: &built.auth_data,
                client_data_json: &built.client_data_json,
                signature: &built.signature_der,
            },
        ),
        Err(AssertionError::CredentialRpIdMismatch)
    );

    // Missing UP, missing UV, BS without BE, AT=1, ED mismatch.
    for (bad_flags, expected_err) in [
        (0x04_u8, AssertionError::UserNotPresent),
        (0x01_u8, AssertionError::UserNotVerified),
        (
            UP_UV | 0x10,
            AssertionError::AuthenticatorData("BS flag set while BE flag is clear"),
        ),
        (
            UP_UV | 0x40,
            AssertionError::AuthenticatorData(
                "AT attested credential data forbidden in webauthn.get assertion",
            ),
        ),
        (
            UP_UV | 0x80,
            AssertionError::AuthenticatorData("ED flag set with empty extension payload"),
        ),
    ] {
        let b = build_es256_assertion(
            &world.rp,
            &world.keys.alice_primary,
            &challenge_id,
            &h,
            bad_flags,
            2,
        );
        assert_eq!(
            verify_assertion(
                &world.rp,
                alice,
                alice_cred,
                0,
                &ceremony,
                &AssertionResponse {
                    credential_id: alice_cred.credential_id.as_str(),
                    authenticator_data: &b.auth_data,
                    client_data_json: &b.client_data_json,
                    signature: &b.signature_der,
                },
            ),
            Err(expected_err)
        );
    }

    // Wrong ceremony type, wrong challenge, wrong origin, crossOrigin: true, topOrigin, duplicate JSON key.
    let ch_b64 = encoded_webauthn_challenge(&challenge_id, &h);
    for (bad_client_json, expected) in [
        (
            format!(r#"{{"type":"webauthn.create","challenge":"{ch_b64}","origin":"{ORIGIN}"}}"#),
            AssertionError::WrongCeremonyType,
        ),
        (
            format!(r#"{{"type":"webauthn.get","challenge":"AAAA","origin":"{ORIGIN}"}}"#),
            AssertionError::ChallengeMismatch,
        ),
        (
            format!(
                r#"{{"type":"webauthn.get","challenge":"{ch_b64}","origin":"https://phish.eval.example"}}"#
            ),
            AssertionError::OriginMismatch,
        ),
        (
            format!(
                r#"{{"type":"webauthn.get","challenge":"{ch_b64}","origin":"{ORIGIN}","crossOrigin":true}}"#
            ),
            AssertionError::CrossOriginFramed,
        ),
        (
            format!(
                r#"{{"type":"webauthn.get","challenge":"{ch_b64}","origin":"{ORIGIN}","topOrigin":"https://evil.example"}}"#
            ),
            AssertionError::CrossOriginFramed,
        ),
        (
            format!(
                r#"{{"type":"webauthn.get","type":"webauthn.get","challenge":"{ch_b64}","origin":"{ORIGIN}"}}"#
            ),
            AssertionError::ClientData("not strict JSON"),
        ),
    ] {
        assert_eq!(
            verify_assertion(
                &world.rp,
                alice,
                alice_cred,
                0,
                &ceremony,
                &AssertionResponse {
                    credential_id: alice_cred.credential_id.as_str(),
                    authenticator_data: &built.auth_data,
                    client_data_json: bad_client_json.as_bytes(),
                    signature: &built.signature_der,
                },
            ),
            Err(expected)
        );
    }

    // Counter rollback check runs AFTER signature verification:
    // 1. Valid signature with non-advancing counter -> ClonedAuthenticator.
    assert_eq!(
        verify_assertion(
            &world.rp,
            alice,
            alice_cred,
            1,
            &ceremony,
            &AssertionResponse {
                credential_id: alice_cred.credential_id.as_str(),
                authenticator_data: &built.auth_data,
                client_data_json: &built.client_data_json,
                signature: &built.signature_der,
            },
        ),
        Err(AssertionError::ClonedAuthenticator)
    );
    // 2. Invalid signature with rolled-back counter -> InvalidSignature (NOT ClonedAuthenticator!).
    let wrong_sig = build_es256_assertion(&world.rp, &world.keys.bob, &challenge_id, &h, UP_UV, 1);
    assert_eq!(
        verify_assertion(
            &world.rp,
            alice,
            alice_cred,
            10,
            &ceremony,
            &AssertionResponse {
                credential_id: alice_cred.credential_id.as_str(),
                authenticator_data: &built.auth_data,
                client_data_json: &built.client_data_json,
                signature: &wrong_sig.signature_der,
            },
        ),
        Err(AssertionError::InvalidSignature)
    );
    // 3. Stateless authenticator (0 -> 0) is allowed.
    let zero_ctr = build_es256_assertion(
        &world.rp,
        &world.keys.alice_primary,
        &challenge_id,
        &h,
        UP_UV,
        0,
    );
    assert!(
        verify_assertion(
            &world.rp,
            alice,
            alice_cred,
            0,
            &ceremony,
            &AssertionResponse {
                credential_id: alice_cred.credential_id.as_str(),
                authenticator_data: &zero_ctr.auth_data,
                client_data_json: &zero_ctr.client_data_json,
                signature: &zero_ctr.signature_der,
            },
        )
        .is_ok()
    );

    // Programmatic Ed25519 credential verification works cleanly as well.
    let ed_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let ed_cred = Credential {
        credential_id: CredentialId::parse(&b64url_encode(&[0xee; 16])).unwrap(),
        public_key: ed_key.public_key(),
        rp_id: RP_ID.to_owned(),
        enrolled_at: UnixMillis(T0.as_millis()),
    };
    let ed_entry = ApproverEntry {
        person: PersonId::parse("person:ed-tester").unwrap(),
        user: None,
        credentials: vec![ed_cred.clone()],
        revoked: false,
    };
    let mut signed = zero_ctr.auth_data.clone();
    signed.extend_from_slice(sha256(&zero_ctr.client_data_json).as_bytes());
    let ed_sig = ed_key.sign(&signed).unwrap();
    assert!(
        verify_assertion(
            &world.rp,
            &ed_entry,
            &ed_cred,
            0,
            &ceremony,
            &AssertionResponse {
                credential_id: ed_cred.credential_id.as_str(),
                authenticator_data: &zero_ctr.auth_data,
                client_data_json: &zero_ctr.client_data_json,
                signature: &ed_sig,
            },
        )
        .is_ok()
    );
}

#[test]
fn strict_minimal_der_rejects_all_ber_and_non_canonical_respellings() {
    let mut raw = [0x11_u8; 64];
    raw[0] = 0x80; // MSB set on r -> requires one leading 0x00 in DER
    raw[32] = 0x7f; // MSB clear on s -> forbids leading 0x00 in DER
    let valid_der = fixed_es256_to_der(&raw);
    assert_eq!(der_signature_to_fixed(&valid_der), Some(raw));

    // 1. Raw 64-byte fixed signature must NOT parse as DER.
    assert!(der_signature_to_fixed(&raw).is_none());
    // 2. Empty input.
    assert!(der_signature_to_fixed(&[]).is_none());
    // 3. Wrong outer tag.
    let mut wrong_tag = valid_der.clone();
    wrong_tag[0] = 0x31;
    assert!(der_signature_to_fixed(&wrong_tag).is_none());
    // 4. Indefinite length `0x80` and long-form length `0x81`.
    let mut long_len = vec![0x30, 0x81, valid_der[1]];
    long_len.extend_from_slice(&valid_der[2..]);
    assert!(der_signature_to_fixed(&long_len).is_none());
    // 5. Trailing garbage byte after SEQUENCE.
    let mut trailing = valid_der.clone();
    trailing.push(0x00);
    assert!(der_signature_to_fixed(&trailing).is_none());
    // 6. Extra trailing byte inside SEQUENCE after `s`.
    let mut inner_trailing = valid_der;
    inner_trailing[1] = inner_trailing[1].saturating_add(1);
    inner_trailing.push(0x00);
    assert!(der_signature_to_fixed(&inner_trailing).is_none());
    // 7. Zero `r` (`02 01 00`) and zero `s`.
    assert!(der_signature_to_fixed(&[0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01]).is_none());
    assert!(der_signature_to_fixed(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00]).is_none());
    // 8. Negative integer (`02 01 80` without leading `0x00`).
    assert!(der_signature_to_fixed(&[0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01]).is_none());
    // 9. Redundant leading zero (`02 02 00 7f` where MSB of `0x7f` is clear).
    assert!(
        der_signature_to_fixed(&[0x30, 0x07, 0x02, 0x02, 0x00, 0x7f, 0x02, 0x01, 0x01]).is_none()
    );
    // 10. 33-byte magnitude (exceeds P-256 32-byte coordinate width).
    let mut over_r = vec![0x30, 38, 0x02, 33];
    over_r.extend_from_slice(&[0x01; 33]);
    over_r.extend_from_slice(&[0x02, 0x01, 0x01]);
    assert!(der_signature_to_fixed(&over_r).is_none());
}

#[test]
fn der_sequence_length_one_off_in_either_direction_is_refused() {
    // L7: only the SEQUENCE length byte is wrong. `r` and `s` still parse from the bytes
    // that follow and nothing trails them, so the length check alone refuses these.
    let mut raw = [0x11_u8; 64];
    raw[0] = 0x80;
    raw[32] = 0x7f;
    let valid_der = fixed_es256_to_der(&raw);
    assert_eq!(der_signature_to_fixed(&valid_der), Some(raw));
    let body_len = valid_der.len() - 2;
    assert_eq!(usize::from(valid_der[1]), body_len);

    let mut one_long = valid_der.clone();
    one_long[1] += 1;
    assert!(der_signature_to_fixed(&one_long).is_none());

    let mut one_short = valid_der;
    one_short[1] -= 1;
    assert!(der_signature_to_fixed(&one_short).is_none());
}

#[test]
fn verify_assertion_rejects_credential_not_owned_by_approver() {
    let world = TestWorld::new();
    let alice = world
        .registry
        .approver_by_person(&PersonId::parse("person:alice").unwrap())
        .unwrap();
    let bob = world
        .registry
        .approver_by_person(&PersonId::parse("person:bob").unwrap())
        .unwrap();
    let bob_cred = &bob.credentials[0];

    let challenge_id = ChallengeId::from_bytes([0x44; 32]);
    let h = sha256(b"cross-approver-credential-swap");
    let rule_id = RuleId::parse("finance::wire_hold").unwrap();
    let ceremony = Ceremony {
        challenge_id,
        h: &h,
        rule_id: &rule_id,
    };

    // Bob signs validly using Bob's credential, but caller pairs Bob's credential with Alice's ApproverEntry.
    let built = build_es256_assertion(&world.rp, &world.keys.bob, &challenge_id, &h, UP_UV, 1);
    assert_eq!(
        verify_assertion(
            &world.rp,
            alice,
            bob_cred,
            0,
            &ceremony,
            &AssertionResponse {
                credential_id: bob_cred.credential_id.as_str(),
                authenticator_data: &built.auth_data,
                client_data_json: &built.client_data_json,
                signature: &built.signature_der,
            },
        ),
        Err(AssertionError::UnknownCredential)
    );
}
