//! The statements, the records that carry them, and what it takes to trust a
//! record: acceptance and refusal for each rule.

use std::sync::Arc;
use std::time::Duration;

use proptest::prelude::*;
use tatarus_core::{KeyCustody, ManualClock, Reason};
use tatarus_crypto::dsse::{self, Envelope};
use tatarus_crypto::{SignatureAlgorithm, Signer, SigningKey, sha256};
use tatarus_trust::verify_node_chain;
use tatarus_wal::statement::{
    Approver, Approvers, BackendReference, BoundError, BundleVersions, Scopes, payload_type,
};
use tatarus_wal::{NodeSigner, RecordError, SignerError, Statement, StatementKind, WalRecord};

use crate::common::{
    HOUR, NOW, Node, Pki, approval_use, digest, engine, high_impact_intent, intent, key_id, mint,
    op, outcome, revocation, token_service,
};

fn hardware() -> Pki {
    Pki::new(KeyCustody::Hardware)
}

fn all_statements() -> Vec<Statement> {
    let node = engine();
    vec![
        Statement::Intent(high_impact_intent(&node, 1, NOW)),
        Statement::Outcome(outcome(&node, 1, NOW, tatarus_core::Outcome::Committed)),
        Statement::Mint(mint(&token_service(), 1, Some(1), NOW)),
        Statement::ApprovalUse(approval_use(1, NOW, key_id())),
        Statement::RevocationAccepted(revocation(NOW)),
    ]
}

// ---- Payload types --------------------------------------------------------

#[test]
fn the_dispatch_intent_payload_type_is_the_one_the_trust_crate_names() {
    assert_eq!(
        payload_type::DISPATCH_INTENT,
        tatarus_trust::payload_type::DISPATCH_INTENT
    );
}

#[test]
fn every_payload_type_is_distinct_and_names_its_kind() {
    let mut seen = std::collections::BTreeSet::new();
    for kind in StatementKind::ALL {
        let name = kind.payload_type();
        assert!(
            name.starts_with("application/vnd.tatarusgate.") && name.ends_with(".v1+json"),
            "{name}"
        );
        assert!(seen.insert(name), "{name} is used twice");
        assert_eq!(StatementKind::from_payload_type(name), Some(kind));
    }
    assert_eq!(seen.len(), payload_type::ALL.len());
}

#[test]
fn payload_types_are_compared_exactly() {
    for text in [
        "",
        "application/vnd.tatarusgate.dispatch-intent.v1+json ",
        "Application/vnd.tatarusgate.dispatch-intent.v1+json",
        "application/vnd.tatarusgate.dispatch-intent.v2+json",
        "application/vnd.tatarusgate.unknown.v1+json",
        "application/json",
    ] {
        assert_eq!(StatementKind::from_payload_type(text), None, "{text:?}");
    }
}

// ---- Statements -----------------------------------------------------------

#[test]
fn every_statement_round_trips_through_its_canonical_payload() {
    for statement in all_statements() {
        let bytes = statement.canonical_payload().unwrap();
        let back = Statement::parse(statement.kind(), &bytes).unwrap();
        assert_eq!(back, statement);
        assert_eq!(back.canonical_payload().unwrap(), bytes);
    }
}

fn canonical_intent() -> (String, Vec<u8>) {
    let statement = Statement::Intent(intent(&engine(), 1, NOW));
    let bytes = statement.canonical_payload().unwrap();
    (String::from_utf8(bytes.clone()).unwrap(), bytes)
}

#[test]
fn a_payload_with_an_unknown_member_is_refused() {
    let (text, _) = canonical_intent();
    // "zzz" sorts after every member, so the result is in canonical order and
    // only the member itself is wrong.
    let tampered = format!("{},\"zzz\":1}}", text.trim_end_matches('}'));
    assert_ne!(tampered, text);
    assert!(Statement::parse(StatementKind::DispatchIntent, tampered.as_bytes()).is_err());
}

#[test]
fn a_payload_that_is_not_in_canonical_form_is_refused() {
    let (text, canonical) = canonical_intent();
    assert!(Statement::parse(StatementKind::DispatchIntent, &canonical).is_ok());

    // Whitespace.
    let spaced = text.replacen("{\"", "{ \"", 1);
    assert!(Statement::parse(StatementKind::DispatchIntent, spaced.as_bytes()).is_err());

    // An optional member written as null is the same statement under another
    // spelling, which would give one statement two digests.
    let with_null = text.replacen("\"backend\":", "\"approval_h\":null,\"backend\":", 1);
    assert_ne!(with_null, text);
    assert!(Statement::parse(StatementKind::DispatchIntent, with_null.as_bytes()).is_err());

    // A number spelled another way.
    let float = text.replacen("\"registry_version\":3", "\"registry_version\":3.0", 1);
    assert_ne!(float, text);
    assert!(Statement::parse(StatementKind::DispatchIntent, float.as_bytes()).is_err());
}

#[test]
fn a_payload_with_a_repeated_member_is_refused() {
    let (text, _) = canonical_intent();
    let repeated = text.replacen("{\"", "{\"high_impact\":true,\"", 1);
    assert!(Statement::parse(StatementKind::DispatchIntent, repeated.as_bytes()).is_err());
}

#[test]
fn a_payload_is_read_only_as_the_kind_its_payload_type_names() {
    let (_, canonical) = canonical_intent();
    for kind in StatementKind::ALL {
        if kind != StatementKind::DispatchIntent {
            assert!(
                Statement::parse(kind, &canonical).is_err(),
                "an intent was read as {kind}"
            );
        }
    }
}

#[test]
fn a_payload_larger_than_any_statement_is_refused_before_it_is_read() {
    let big = vec![b' '; 64 * 1024];
    assert!(Statement::parse(StatementKind::DispatchIntent, &big).is_err());
}

#[test]
fn a_statement_says_what_it_is_about() {
    let node = engine();
    let intent = Statement::Intent(intent(&node, 4, NOW));
    assert_eq!(intent.operation_id(), Some(&op(4)));
    assert_eq!(intent.node(), Some(&node));
    assert_eq!(intent.time(), NOW);
    let mint_without_operation = Statement::Mint(mint(&token_service(), 2, None, NOW));
    assert_eq!(mint_without_operation.operation_id(), None);
    assert!(mint_without_operation.jti().is_some());
    assert_eq!(
        Statement::RevocationAccepted(revocation(NOW)).operation_id(),
        None
    );
    assert_eq!(Statement::RevocationAccepted(revocation(NOW)).node(), None);
}

#[test]
fn only_statements_of_high_impact_work_are_high_impact() {
    let node = engine();
    assert!(Statement::Intent(high_impact_intent(&node, 1, NOW)).is_high_impact());
    assert!(!Statement::Intent(intent(&node, 1, NOW)).is_high_impact());
    assert!(Statement::ApprovalUse(approval_use(1, NOW, key_id())).is_high_impact());
    assert!(
        !Statement::Outcome(outcome(&node, 1, NOW, tatarus_core::Outcome::Unknown))
            .is_high_impact()
    );
    assert!(!Statement::RevocationAccepted(revocation(NOW)).is_high_impact());
    let plain = mint(&token_service(), 1, Some(1), NOW);
    assert!(!Statement::Mint(plain.clone()).is_high_impact());
    let approved = tatarus_wal::statement::MintRecord {
        approval_h: Some(digest(9)),
        ..plain
    };
    assert!(Statement::Mint(approved).is_high_impact());
}

// ---- Bounded values -------------------------------------------------------

#[test]
fn a_backend_reference_is_printable_ascii_of_bounded_length() {
    assert!(BackendReference::parse("pay_0001").is_ok());
    assert!(BackendReference::parse(&"a".repeat(256)).is_ok());
    assert_eq!(BackendReference::parse(""), Err(BoundError::Length));
    assert_eq!(
        BackendReference::parse(&"a".repeat(257)),
        Err(BoundError::Length)
    );
    for bad in ["tab\there", "new\nline", "caf\u{e9}", "\u{7f}", "\u{0}"] {
        assert_eq!(
            BackendReference::parse(bad),
            Err(BoundError::Characters),
            "{bad:?}"
        );
    }
}

proptest! {
    #[test]
    fn a_backend_reference_is_accepted_exactly_when_it_is_short_printable_ascii(
        text in ".{0,300}",
    ) {
        let expected = !text.is_empty()
            && text.len() <= 256
            && text.bytes().all(|b| (0x20..=0x7e).contains(&b));
        prop_assert_eq!(BackendReference::parse(&text).is_ok(), expected);
    }
}

#[test]
fn approvers_are_between_one_and_eight_distinct_people() {
    let person = |n: u8| Approver {
        person: tatarus_core::PersonId::parse(&format!("person:p{n}")).unwrap(),
        key_id: key_id(),
    };
    assert_eq!(Approvers::new(Vec::new()).unwrap_err(), BoundError::Count);
    assert!(Approvers::new((0..8).map(person).collect()).is_ok());
    assert_eq!(
        Approvers::new((0..9).map(person).collect()).unwrap_err(),
        BoundError::Count
    );
    // One person with two keys is one approver: the two-person rules count
    // people.
    assert_eq!(
        Approvers::new(vec![person(1), person(1)]).unwrap_err(),
        BoundError::Duplicate
    );
}

#[test]
fn scopes_and_bundle_versions_are_bounded() {
    let scopes = |n: usize| {
        (0..n)
            .map(|i| tatarus_core::ScopeName::parse(&format!("scope:s{i}")).unwrap())
            .collect()
    };
    assert!(Scopes::new(scopes(32)).is_ok());
    assert_eq!(Scopes::new(scopes(33)).unwrap_err(), BoundError::Count);

    let bundles = |n: usize| {
        (0..n)
            .map(|i| {
                (
                    tatarus_core::Namespace::parse(&format!("team-{i}")).unwrap(),
                    1_u64,
                )
            })
            .collect()
    };
    assert_eq!(
        BundleVersions::new(bundles(0)).unwrap_err(),
        BoundError::Count
    );
    assert!(BundleVersions::new(bundles(32)).is_ok());
    assert_eq!(
        BundleVersions::new(bundles(33)).unwrap_err(),
        BoundError::Count
    );
}

#[test]
fn bounded_values_are_checked_when_a_payload_is_read() {
    let statement =
        Statement::Outcome(outcome(&engine(), 1, NOW, tatarus_core::Outcome::Committed));
    let canonical = String::from_utf8(statement.canonical_payload().unwrap()).unwrap();
    let with_tab = canonical.replacen("pay_0001", "pay\\t0001", 1);
    assert_ne!(with_tab, canonical);
    assert!(Statement::parse(StatementKind::DispatchOutcome, with_tab.as_bytes()).is_err());
}

// ---- Records --------------------------------------------------------------

#[test]
fn a_records_digest_is_the_sha256_of_its_canonical_envelope() {
    let pki = hardware();
    let node = pki.node(&engine());
    let record = pki.sign(&node, &Statement::Intent(intent(&engine(), 1, NOW)));
    assert_eq!(record.digest(), sha256(record.canonical_bytes()));
    let reread = WalRecord::from_stored_bytes(record.canonical_bytes()).unwrap();
    assert_eq!(reread.digest(), record.digest());
    assert_eq!(reread.kind(), StatementKind::DispatchIntent);
}

#[test]
fn signing_the_same_statement_again_gives_the_same_record() {
    // A retry must be recognisable as the same record, so that a replica
    // that holds it writes nothing.
    let pki = hardware();
    let node = pki.node(&engine());
    let statement = Statement::Intent(intent(&engine(), 1, NOW));
    let first = pki.sign(&node, &statement);
    let second = pki.sign(&node, &statement);
    assert_eq!(first.digest(), second.digest());
    assert_eq!(first, second);
}

#[test]
fn different_statements_have_different_digests() {
    let pki = hardware();
    let node = pki.node(&engine());
    let a = pki.sign(&node, &Statement::Intent(intent(&engine(), 1, NOW)));
    let b = pki.sign(&node, &Statement::Intent(intent(&engine(), 2, NOW)));
    assert_ne!(a.digest(), b.digest());
}

#[test]
fn stored_bytes_that_are_not_the_canonical_envelope_are_refused() {
    let pki = hardware();
    let node = pki.node(&engine());
    let record = pki.sign(&node, &Statement::Intent(intent(&engine(), 1, NOW)));
    let mut spaced = record.canonical_bytes().to_vec();
    spaced.insert(1, b' ');
    assert_eq!(
        WalRecord::from_stored_bytes(&spaced).unwrap_err(),
        RecordError::Malformed
    );
    assert!(WalRecord::from_stored_bytes(b"not json").is_err());
    assert!(WalRecord::from_stored_bytes(&[]).is_err());
}

#[test]
fn an_envelope_of_an_unknown_payload_type_is_refused_before_its_payload_is_read() {
    let pki = hardware();
    let node = pki.node(&engine());
    let envelope = dsse::sign(
        "application/vnd.tatarusgate.unknown.v1+json",
        b"{}",
        &[node.key.as_ref() as &dyn Signer],
    )
    .unwrap();
    let error = WalRecord::from_envelope(envelope).unwrap_err();
    assert_eq!(error, RecordError::UnknownPayloadType);
    assert_eq!(error.reason(), Reason::UnsupportedOperation);
}

#[test]
fn an_envelope_must_carry_exactly_one_signature() {
    let pki = hardware();
    let node = pki.node(&engine());
    let other = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let payload = Statement::Intent(intent(&engine(), 1, NOW))
        .canonical_payload()
        .unwrap();
    let signers: [&dyn Signer; 2] = [node.key.as_ref(), &other];
    let two = dsse::sign(payload_type::DISPATCH_INTENT, &payload, &signers).unwrap();
    assert_eq!(
        WalRecord::from_envelope(two).unwrap_err(),
        RecordError::SignatureCount
    );
    let none = Envelope {
        signatures: Vec::new(),
        ..dsse::sign(
            payload_type::DISPATCH_INTENT,
            &payload,
            &[node.key.as_ref() as &dyn Signer],
        )
        .unwrap()
    };
    assert_eq!(
        WalRecord::from_envelope(none).unwrap_err(),
        RecordError::SignatureCount
    );
}

#[test]
fn an_envelope_with_a_payload_too_large_for_a_statement_is_refused() {
    let pki = hardware();
    let node = pki.node(&engine());
    let payload = vec![b'x'; 17 * 1024];
    let envelope = dsse::sign(
        payload_type::DISPATCH_INTENT,
        &payload,
        &[node.key.as_ref() as &dyn Signer],
    )
    .unwrap();
    let error = WalRecord::from_envelope(envelope).unwrap_err();
    assert_eq!(error, RecordError::PayloadTooLarge);
    assert_eq!(error.reason(), Reason::TooLarge);
}

// ---- Verification ---------------------------------------------------------

fn certified(pki: &Pki, node: &crate::common::Node) -> tatarus_trust::CertifiedKey {
    verify_node_chain(&node.chain, &pki.roots, NOW).unwrap()
}

#[test]
fn a_record_signed_by_a_certified_node_key_verifies_and_is_attributed() {
    let pki = hardware();
    let node = pki.node(&engine());
    let key = certified(&pki, &node);
    for statement in [
        Statement::Intent(high_impact_intent(&engine(), 1, NOW)),
        Statement::Outcome(outcome(&engine(), 1, NOW, tatarus_core::Outcome::Committed)),
        Statement::ApprovalUse(approval_use(1, NOW, key_id())),
        Statement::RevocationAccepted(revocation(NOW)),
    ] {
        let record = WalRecord::sign(&statement, node.key.as_ref()).unwrap();
        let verified = record
            .verify_with_chain(&node.chain, &pki.roots, NOW)
            .unwrap();
        assert_eq!(verified.statement(), &statement);
        assert_eq!(verified.subject(), &engine());
        assert_eq!(verified.custody(), KeyCustody::Hardware);
        assert_eq!(verified.digest(), record.digest());
        assert_eq!(verified.signer_key_id(), &key.key_id());
    }
}

#[test]
fn a_record_verifies_through_its_chain_and_the_pinned_roots() {
    let pki = hardware();
    let node = pki.node(&engine());
    let record = pki.sign(&node, &Statement::Intent(intent(&engine(), 1, NOW)));
    assert!(
        record
            .verify_with_chain(&node.chain, &pki.roots, NOW)
            .is_ok()
    );
}

#[test]
fn a_chain_from_another_authority_is_refused() {
    let pki = hardware();
    let foreign = hardware();
    let node = pki.node(&engine());
    let impostor = foreign.node(&engine());
    let record = WalRecord::sign(
        &Statement::Intent(intent(&engine(), 1, NOW)),
        impostor.key.as_ref(),
    )
    .unwrap();
    let error = record
        .verify_with_chain(&impostor.chain, &pki.roots, NOW)
        .unwrap_err();
    assert!(matches!(error, RecordError::Chain(_)), "{error:?}");
    assert_eq!(error.reason(), Reason::Unauthenticated);
    // The honest node's chain does not vouch for the impostor's signature.
    let error = record
        .verify_with_chain(&node.chain, &pki.roots, NOW)
        .unwrap_err();
    assert_eq!(error, RecordError::UnknownKey);
}

#[test]
fn a_chain_is_not_accepted_outside_the_keys_window() {
    let pki = hardware();
    let node = pki.node(&engine());
    let record = pki.sign(&node, &Statement::Intent(intent(&engine(), 1, NOW)));
    let after = NOW.plus(Duration::from_secs(10 * 60 * 60));
    assert!(matches!(
        record
            .verify_with_chain(&node.chain, &pki.roots, after)
            .unwrap_err(),
        RecordError::Chain(_)
    ));
    let before = NOW.minus(Duration::from_secs(3 * 60 * 60));
    assert!(
        record
            .verify_with_chain(&node.chain, &pki.roots, before)
            .is_err()
    );
}

#[test]
fn a_record_signed_by_another_key_than_the_certified_one_is_refused() {
    let pki = hardware();
    let node = pki.node(&engine());
    let other = pki.node(&engine());
    let key = certified(&pki, &node);
    let record = WalRecord::sign(
        &Statement::Intent(intent(&engine(), 1, NOW)),
        other.key.as_ref(),
    )
    .unwrap();
    assert_eq!(record.verify(&key).unwrap_err(), RecordError::UnknownKey);
}

#[test]
fn a_record_whose_payload_was_changed_after_signing_is_refused() {
    let pki = hardware();
    let node = pki.node(&engine());
    let key = certified(&pki, &node);
    let record = pki.sign(&node, &Statement::Intent(intent(&engine(), 1, NOW)));
    let mut envelope = record.envelope().clone();
    let last = envelope.payload.len().saturating_sub(2);
    envelope.payload[last] ^= 0x01;
    let tampered = WalRecord::from_envelope(envelope).unwrap();
    assert_eq!(
        tampered.verify(&key).unwrap_err(),
        RecordError::BadSignature
    );
}

#[test]
fn a_signature_over_one_payload_type_does_not_carry_to_another() {
    let pki = hardware();
    let node = pki.node(&engine());
    let key = certified(&pki, &node);
    let record = pki.sign(&node, &Statement::Intent(intent(&engine(), 1, NOW)));
    // The same payload and signature under the payload type of an outcome:
    // the type is covered by the signature, so this does not verify.
    let mut envelope = record.envelope().clone();
    envelope.payload_type = payload_type::DISPATCH_OUTCOME.to_owned();
    let relabelled = WalRecord::from_envelope(envelope).unwrap();
    assert_eq!(
        relabelled.verify(&key).unwrap_err(),
        RecordError::BadSignature
    );
}

#[test]
fn a_signed_payload_that_is_not_a_statement_of_its_kind_is_refused() {
    let pki = hardware();
    let node = pki.node(&engine());
    let key = certified(&pki, &node);
    let envelope = dsse::sign(
        payload_type::DISPATCH_INTENT,
        br#"{"hello":"world"}"#,
        &[node.key.as_ref() as &dyn Signer],
    )
    .unwrap();
    let record = WalRecord::from_envelope(envelope).unwrap();
    let error = record.verify(&key).unwrap_err();
    assert!(matches!(error, RecordError::Statement(_)));
    assert_eq!(error.reason(), Reason::MalformedRequest);
}

#[test]
fn a_statement_that_names_another_writer_than_the_key_is_refused() {
    let pki = hardware();
    let node = pki.node(&engine());
    let key = certified(&pki, &node);
    // The engine's key signs a mint that says the Token Service wrote it.
    let record = WalRecord::sign(
        &Statement::Mint(mint(&token_service(), 1, Some(1), NOW)),
        node.key.as_ref(),
    )
    .unwrap();
    let error = record.verify(&key).unwrap_err();
    assert_eq!(error, RecordError::NodeMismatch);
    assert_eq!(error.reason(), Reason::Unauthenticated);
}

#[test]
fn a_statement_dated_outside_the_keys_validity_is_refused() {
    let pki = hardware();
    let node = pki.node(&engine());
    let key = certified(&pki, &node);
    for time in [
        NOW.minus(Duration::from_secs(2 * 60 * 60)),
        NOW.plus(Duration::from_secs(10 * 60 * 60)),
    ] {
        let record = WalRecord::sign(
            &Statement::Intent(intent(&engine(), 1, time)),
            node.key.as_ref(),
        )
        .unwrap();
        assert_eq!(
            record.verify(&key).unwrap_err(),
            RecordError::OutsideKeyWindow
        );
    }
}

#[test]
fn a_key_that_is_not_a_node_audit_key_is_refused() {
    let pki = hardware();
    let node = pki.node(&engine());
    let record = pki.sign(&node, &Statement::Intent(intent(&engine(), 1, NOW)));
    assert_eq!(
        record.verify(&pki.enrolment_certified()).unwrap_err(),
        RecordError::WrongKeyClass
    );
}

#[test]
fn a_node_key_that_is_not_ed25519_is_refused() {
    let pki = hardware();
    let es256 = Arc::new(SigningKey::generate(SignatureAlgorithm::Es256).unwrap());
    let node = pki.node_for_key(es256, &engine(), None, NOW.minus(HOUR), NOW.plus(HOUR));
    let key = certified(&pki, &node);
    let record = WalRecord::sign(
        &Statement::Intent(intent(&engine(), 1, NOW)),
        node.key.as_ref(),
    )
    .unwrap();
    assert_eq!(
        record.verify(&key).unwrap_err(),
        RecordError::WrongAlgorithm
    );
}

#[test]
fn a_high_impact_statement_under_evaluation_custody_is_refused() {
    let pki = Pki::new(KeyCustody::Evaluation);
    let node = pki.node(&engine());
    let key = certified(&pki, &node);
    assert_eq!(key.custody(), KeyCustody::Evaluation);

    let refused = WalRecord::sign(
        &Statement::Intent(high_impact_intent(&engine(), 1, NOW)),
        node.key.as_ref(),
    )
    .unwrap();
    let error = refused.verify(&key).unwrap_err();
    assert_eq!(error, RecordError::EvaluationCustody);
    assert_eq!(error.reason(), Reason::EvaluationKeyCustody);

    // What is not high-impact is recorded as usual: an outcome closes what an
    // intent opened, and a kill must always be recordable.
    for statement in [
        Statement::Intent(intent(&engine(), 2, NOW)),
        Statement::Outcome(outcome(&engine(), 2, NOW, tatarus_core::Outcome::Unknown)),
        Statement::RevocationAccepted(revocation(NOW)),
    ] {
        let record = WalRecord::sign(&statement, node.key.as_ref()).unwrap();
        assert!(record.verify(&key).is_ok(), "{statement:?}");
    }
    let approval = WalRecord::sign(
        &Statement::ApprovalUse(approval_use(1, NOW, key_id())),
        node.key.as_ref(),
    )
    .unwrap();
    assert_eq!(
        approval.verify(&key).unwrap_err(),
        RecordError::EvaluationCustody
    );
}

/// The custody a replica acts on and the custody the key manager attests
/// agree, and the attestation is checked under the pinned enrolment root:
/// the software store attests evaluation, so no record signed under its
/// chain is high-impact, and a hardware claim written over its attestation
/// is refused as a forgery.
#[test]
fn the_custody_gate_agrees_with_the_attestation_under_the_pinned_root() {
    for custody in [KeyCustody::Evaluation, KeyCustody::Hardware] {
        let pki = Pki::new(custody);
        let node = pki.node(&engine());
        let key = certified(&pki, &node);
        let root = pki
            .roots
            .roots_for(tatarus_crypto::RootKeyClass::Enrolment, NOW)
            .next()
            .unwrap()
            .key
            .clone();
        let attested = pki.custody_attestation.verify(&root, NOW).unwrap();
        assert_eq!(attested.custody(), custody);
        assert_eq!(attested.key_id(), &root.key_id());

        let record = WalRecord::sign(
            &Statement::Intent(high_impact_intent(&engine(), 1, NOW)),
            node.key.as_ref(),
        )
        .unwrap();
        let verdict = record.verify_with_chain(&node.chain, &pki.roots, NOW);
        assert_eq!(
            verdict.is_ok(),
            attested.permits_high_impact(),
            "{custody:?}"
        );
        if let Ok(verified) = verdict {
            assert_eq!(verified.custody(), attested.custody());
        }
        // The enrolment certificate above the node key names the attestation
        // it was issued on, and it checks again through the chain.
        let rechecked =
            tatarus_trust::verify_custody_attestation(&key, &pki.custody_attestation, &pki.roots)
                .unwrap();
        assert_eq!(rechecked.custody(), attested.custody());
        assert_eq!(rechecked.key_id(), attested.key_id());

        // A hardware claim written over the attestation does not verify.
        let mut forged = pki.custody_attestation.clone();
        forged.custody = KeyCustody::Hardware;
        assert_eq!(
            forged.verify(&root, NOW),
            if custody == KeyCustody::Hardware {
                Ok(attested)
            } else {
                Err(tatarus_crypto::CustodyError::BadSignature)
            }
        );
        // And an attestation under a root the replica does not pin is not
        // believed whatever it says.
        let other = Pki::new(KeyCustody::Hardware);
        assert_eq!(
            other.custody_attestation.verify(&root, NOW),
            Err(tatarus_crypto::CustodyError::UnknownAttester)
        );
    }
}

#[test]
fn a_high_impact_statement_under_hardware_custody_is_accepted() {
    let pki = hardware();
    let node = pki.node(&engine());
    let key = certified(&pki, &node);
    let record = WalRecord::sign(
        &Statement::Intent(high_impact_intent(&engine(), 1, NOW)),
        node.key.as_ref(),
    )
    .unwrap();
    assert!(
        record
            .verify_with_chain(&node.chain, &pki.roots, NOW)
            .is_ok()
    );
    // A certified key on its own carries no attestation: it attributes at
    // evaluation custody, so the high-impact statement is refused.
    assert_eq!(key.custody(), KeyCustody::Hardware);
    assert_eq!(
        record.verify(&key).unwrap_err(),
        RecordError::EvaluationCustody
    );
}

// ---- The attestation behind hardware custody (C3) --------------------------

/// What each side decides for a high-impact intent signed by `node`: the
/// reader's (and the replica's) verification through the chain, and the
/// writer's own signer. Both must agree.
fn high_impact_verdict(pki: &Pki, node: &Node) -> Result<KeyCustody, (RecordError, SignerError)> {
    let statement = Statement::Intent(high_impact_intent(&engine(), 1, NOW));
    let record = WalRecord::sign(&statement, node.key.as_ref()).unwrap();
    let read = record.verify_with_chain(&node.chain, &pki.roots, NOW);
    let signer = pki.signer(node);
    let written = signer.sign(&statement, &ManualClock::new(NOW));
    match (read, written) {
        (Ok(verified), Ok(_)) => {
            assert_eq!(signer.custody(), verified.custody());
            Ok(verified.custody())
        }
        (Err(read), Err(written)) => {
            assert_eq!(signer.custody(), KeyCustody::Evaluation);
            Err((read, written))
        }
        (read, written) => panic!("the reader and the writer disagree: {read:?} {written:?}"),
    }
}

/// The refusal a high-impact intent meets when the chain's custody rests on
/// no attestation that checks: evaluation custody, on both sides. What is
/// not high-impact is still recorded under the same chain.
fn assert_refused_as_evaluation(pki: &Pki, node: &Node) {
    let (read, written) = high_impact_verdict(pki, node).unwrap_err();
    assert_eq!(read, RecordError::EvaluationCustody);
    assert_eq!(read.reason(), Reason::EvaluationKeyCustody);
    assert_eq!(written, SignerError::EvaluationCustody);
    assert_eq!(written.reason(), Reason::EvaluationKeyCustody);
    let ordinary = pki.sign(node, &Statement::Intent(intent(&engine(), 2, NOW)));
    let verified = ordinary
        .verify_with_chain(&node.chain, &pki.roots, NOW)
        .unwrap();
    assert_eq!(verified.custody(), KeyCustody::Evaluation);
}

#[test]
fn a_chain_carrying_the_attestation_its_enrolment_certificate_names_admits_high_impact() {
    let pki = hardware();
    let node = pki.node(&engine());
    assert_eq!(
        node.chain.custody_attestation.as_ref(),
        Some(&pki.custody_attestation)
    );
    assert_eq!(high_impact_verdict(&pki, &node), Ok(KeyCustody::Hardware));

    // The same through the replica's door: a record that arrives with its
    // chain, as it does in an append request.
    let record = pki
        .sign(
            &node,
            &Statement::Intent(high_impact_intent(&engine(), 1, NOW)),
        )
        .with_chain(Arc::new(node.chain.clone()));
    let verified = record
        .verify_with_chain(record.chain().unwrap(), &pki.roots, NOW)
        .unwrap();
    assert_eq!(verified.custody(), KeyCustody::Hardware);
}

#[test]
fn a_chain_without_its_attestation_is_evaluation_custody_whatever_its_certificate_says() {
    let pki = hardware();
    let node = pki.node_carrying(&engine(), None);
    // The certificates still say hardware and still verify: only the proof
    // is missing.
    let key = certified(&pki, &node);
    assert_eq!(key.custody(), KeyCustody::Hardware);
    assert_eq!(
        tatarus_trust::verify_custody_attestation(&key, &pki.custody_attestation, &pki.roots)
            .unwrap()
            .custody(),
        KeyCustody::Hardware
    );
    assert_refused_as_evaluation(&pki, &node);
}

#[test]
fn an_attestation_other_than_the_one_the_certificate_names_is_refused() {
    let pki = hardware();
    // Genuine, by the pinned root, hardware, but a different statement (a
    // later expiry), so a different digest.
    let other = pki.attest_enrolment_root(NOW.plus(HOUR.saturating_mul(30)));
    assert_eq!(other.custody, KeyCustody::Hardware);
    assert_ne!(other, pki.custody_attestation);
    let node = pki.node_carrying(&engine(), Some(other.clone()));
    assert_eq!(
        tatarus_trust::verify_custody_attestation(&certified(&pki, &node), &other, &pki.roots)
            .unwrap_err(),
        tatarus_trust::CertificateError::CustodyAttestationMismatch
    );
    assert_refused_as_evaluation(&pki, &node);
}

#[test]
fn an_attestation_by_a_root_that_is_not_pinned_is_refused() {
    let pki = hardware();
    let foreign = Pki::new(KeyCustody::Hardware).custody_attestation;
    assert_eq!(foreign.custody, KeyCustody::Hardware);

    // An enrolment certificate, signed by the pinned root, that names the
    // foreign attestation: the chain's custody is already evaluation, and
    // the attestation it carries does not change that.
    let named = pki.node_naming(&engine(), &foreign, Some(foreign.clone()));
    let key = certified(&pki, &named);
    assert_eq!(key.custody(), KeyCustody::Evaluation);
    assert_eq!(
        tatarus_trust::verify_custody_attestation(&key, &foreign, &pki.roots).unwrap_err(),
        tatarus_trust::CertificateError::NoCustodyAttestation
    );
    assert_refused_as_evaluation(&pki, &named);

    // The same attestation relabelled as the pinned root's own: the
    // certificate now reads hardware, and the signature decides.
    let mut relabelled = foreign;
    relabelled.attester = pki.custody_attestation.attester.clone();
    relabelled.key_id = pki.custody_attestation.key_id.clone();
    let node = pki.node_naming(&engine(), &relabelled, Some(relabelled.clone()));
    let key = certified(&pki, &node);
    assert_eq!(key.custody(), KeyCustody::Hardware);
    assert_eq!(
        tatarus_trust::verify_custody_attestation(&key, &relabelled, &pki.roots).unwrap_err(),
        tatarus_trust::CertificateError::Custody(tatarus_crypto::CustodyError::BadSignature)
    );
    assert_refused_as_evaluation(&pki, &node);
}

#[test]
fn an_evaluation_attestation_rewritten_to_say_hardware_is_refused() {
    let pki = hardware();
    // The software store's own attestation, signed by the pinned enrolment
    // root over evaluation, with its class rewritten; an issuer that did not
    // check it named it in a hardware certificate.
    let mut forged = pki.evaluation_attestation();
    forged.custody = KeyCustody::Hardware;
    let node = pki.node_naming(&engine(), &forged, Some(forged.clone()));
    let key = certified(&pki, &node);
    assert_eq!(key.custody(), KeyCustody::Hardware);
    assert_eq!(
        tatarus_trust::verify_custody_attestation(&key, &forged, &pki.roots).unwrap_err(),
        tatarus_trust::CertificateError::Custody(tatarus_crypto::CustodyError::BadSignature)
    );
    assert_refused_as_evaluation(&pki, &node);
}

#[test]
fn an_attestation_that_had_expired_when_the_certificate_was_issued_is_refused() {
    let pki = hardware();
    // Genuine and hardware, but past its expiry two hours before the
    // enrolment certificate was signed.
    let stale = pki.attest_enrolment_root(NOW.minus(HOUR.saturating_mul(4)));
    let node = pki.node_naming(&engine(), &stale, Some(stale.clone()));
    let key = certified(&pki, &node);
    assert_eq!(key.custody(), KeyCustody::Hardware);
    assert_eq!(
        tatarus_trust::verify_custody_attestation(&key, &stale, &pki.roots).unwrap_err(),
        tatarus_trust::CertificateError::Custody(tatarus_crypto::CustodyError::Expired)
    );
    assert_refused_as_evaluation(&pki, &node);
}

#[test]
fn every_record_error_maps_to_a_reason_without_text_from_the_record() {
    let errors = [
        RecordError::UnknownPayloadType,
        RecordError::PayloadTooLarge,
        RecordError::SignatureCount,
        RecordError::Malformed,
        RecordError::Encode,
        RecordError::WrongKeyClass,
        RecordError::WrongAlgorithm,
        RecordError::UnknownKey,
        RecordError::BadSignature,
        RecordError::NodeMismatch,
        RecordError::OutsideKeyWindow,
        RecordError::EvaluationCustody,
        RecordError::WriterNotGranted,
    ];
    for error in errors {
        // The reason is one of the fixed list, and the message is fixed text.
        assert!(Reason::ALL.contains(&error.reason()), "{error:?}");
        assert!(!error.to_string().is_empty());
    }
}

// ---- The writer's side ----------------------------------------------------

#[test]
fn a_node_signer_signs_what_a_replica_would_accept_and_attaches_its_chain() {
    let pki = hardware();
    let node = pki.node(&engine());
    let record = pki.sign(
        &node,
        &Statement::Intent(high_impact_intent(&engine(), 1, NOW)),
    );
    assert_eq!(record.chain().unwrap().as_ref(), &node.chain);
    assert!(
        record
            .verify_with_chain(&node.chain, &pki.roots, NOW)
            .is_ok()
    );
}

#[test]
fn a_node_signer_will_not_be_built_for_a_chain_that_certifies_another_key() {
    let pki = hardware();
    let node = pki.node(&engine());
    let stranger = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
    let signer: Arc<dyn Signer> = stranger;
    assert!(matches!(
        NodeSigner::new(signer, node.chain.clone(), &pki.roots, NOW).unwrap_err(),
        SignerError::KeyMismatch
    ));
}

#[test]
fn a_node_signer_will_not_be_built_for_a_chain_from_another_authority() {
    let pki = hardware();
    let foreign = hardware();
    let node = foreign.node(&engine());
    let signer: Arc<dyn Signer> = node.key.clone();
    assert!(matches!(
        NodeSigner::new(signer, node.chain.clone(), &pki.roots, NOW).unwrap_err(),
        SignerError::Chain(_)
    ));
}

#[test]
fn a_node_signer_will_not_be_built_for_a_key_that_is_not_ed25519() {
    let pki = hardware();
    let es256 = Arc::new(SigningKey::generate(SignatureAlgorithm::Es256).unwrap());
    let node = pki.node_for_key(es256, &engine(), None, NOW.minus(HOUR), NOW.plus(HOUR));
    let signer: Arc<dyn Signer> = node.key.clone();
    assert!(matches!(
        NodeSigner::new(signer, node.chain.clone(), &pki.roots, NOW).unwrap_err(),
        SignerError::WrongAlgorithm
    ));
}

#[test]
fn a_node_signer_refuses_to_sign_once_its_key_is_out_of_force() {
    let pki = hardware();
    let node = pki.node(&engine());
    let signer = pki.signer(&node);
    let statement = Statement::Intent(intent(&engine(), 1, NOW));
    let late = ManualClock::new(signer.not_after());
    let error = signer.sign(&statement, &late).unwrap_err();
    assert!(matches!(error, SignerError::KeyNotInForce));
    assert_eq!(error.reason(), Reason::RecordUnavailable);
}

#[test]
fn a_node_signer_refuses_a_statement_that_names_another_writer() {
    let pki = hardware();
    let node = pki.node(&engine());
    let signer = pki.signer(&node);
    let clock = ManualClock::new(NOW);
    let statement = Statement::Mint(mint(&token_service(), 1, Some(1), NOW));
    assert!(matches!(
        signer.sign(&statement, &clock).unwrap_err(),
        SignerError::NodeMismatch
    ));
}

#[test]
fn a_node_signer_refuses_a_high_impact_statement_under_evaluation_custody() {
    let pki = Pki::new(KeyCustody::Evaluation);
    let node = pki.node(&engine());
    let signer = pki.signer(&node);
    let clock = ManualClock::new(NOW);
    let error = signer
        .sign(
            &Statement::Intent(high_impact_intent(&engine(), 1, NOW)),
            &clock,
        )
        .unwrap_err();
    assert!(matches!(error, SignerError::EvaluationCustody));
    assert_eq!(error.reason(), Reason::EvaluationKeyCustody);
    assert_eq!(error.reason().http_status(), 403);
    // A call that is not high-impact is signed.
    assert!(
        signer
            .sign(&Statement::Intent(intent(&engine(), 2, NOW)), &clock)
            .is_ok()
    );
}

#[test]
fn a_node_signer_refuses_a_statement_dated_outside_its_keys_window() {
    let pki = hardware();
    let node = pki.node(&engine());
    let signer = pki.signer(&node);
    let clock = ManualClock::new(NOW);
    let far = NOW.plus(Duration::from_secs(20 * 60 * 60));
    assert!(matches!(
        signer
            .sign(&Statement::Intent(intent(&engine(), 1, far)), &clock)
            .unwrap_err(),
        SignerError::KeyNotInForce
    ));
}
