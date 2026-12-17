//! H2: no public path from caller-stated hashes to an `AppendOnlyProof`.
//!
//! `VerifiedEntry` is minted only by `AuditLedger` after signature and
//! recomputed-hash checks, so the two attacks the old structural verifier
//! accepted on untrusted hashes — an altered receipt carrying its stale
//! stored hash, and a chain rewritten end to end — are refused at
//! construction.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use std::time::Duration;

use common::{AuditTestWorld, T0, default_pod_uid, sample_receipt_body};
use tatarus_audit_ledger::integrity::{
    AirGappedVerifier, proof_from_evidence, verify_append_only, verify_hash_linkage,
};
use tatarus_audit_ledger::{AuditLedger, LedgerError, ReceiptEnvelopePayload, SignedReceipt};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::Sha256Digest;
use tatarus_crypto::{SignatureAlgorithm, SigningKey, dsse};
use tatarus_trust::payload_type;

fn enrolled_ledger(
    world: &AuditTestWorld,
) -> (
    AuditLedger,
    tatarus_core::SpiffeId,
    SigningKey,
    Vec<SignedReceipt>,
) {
    let (node, key, enrolled) = world.enrol_node("gateway-a", T0);
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    ledger
        .register_node_chain(enrolled.chain, &world.roots, T0)
        .unwrap();
    let mut prev: Option<Sha256Digest> = None;
    let mut signed = Vec::new();
    for seq in 1..=3_u64 {
        let ts = T0.plus(Duration::from_secs(seq));
        let (receipt, link) =
            SignedReceipt::sign(sample_receipt_body(&node, seq, ts, None, None), prev, &key)
                .unwrap();
        ledger.append_receipt(&receipt, &world.roots, ts).unwrap();
        prev = Some(link);
        signed.push(receipt);
    }
    (ledger, node, key, signed)
}

#[test]
fn verified_entries_mint_a_proof_and_streaming_agrees() {
    let world = AuditTestWorld::new();
    let (ledger, node, _key, signed) = enrolled_ledger(&world);
    let as_of = T0.plus(Duration::from_secs(60));

    // From stored receipts and from re-verifying presented receipts alike.
    let stored = ledger.verified_entries(&node).unwrap();
    let presented: Vec<_> = signed
        .iter()
        .map(|receipt| {
            ledger
                .verify_receipt_entry(receipt, &world.roots, as_of)
                .unwrap()
        })
        .collect();
    assert_eq!(stored, presented);
    assert_eq!(stored[0].sequence(), 1);
    assert_eq!(stored[0].prev_hash(), None);
    assert_eq!(stored[1].prev_hash(), Some(stored[0].entry_hash()));

    let evidence = verify_append_only(&stored);
    assert!(evidence.is_clean());
    let proof = proof_from_evidence(&evidence, &stored).unwrap();
    assert_eq!(proof.first_sequence(), 1);
    assert_eq!(proof.last_sequence(), 3);
    assert_eq!(proof.entries_verified(), 3);
    assert_eq!(proof.first_hash(), stored[0].entry_hash());
    assert_eq!(proof.last_hash(), stored[2].entry_hash());
    assert_eq!(proof.node_id(), &node);
    assert_eq!(proof.pod_uid(), Some(&default_pod_uid()));

    let mut verifier = AirGappedVerifier::new();
    verifier.verify_batch(&stored);
    assert_eq!(verifier.finish(), evidence);
}

#[test]
fn altered_receipt_with_stale_hash_is_refused_at_construction() {
    let world = AuditTestWorld::new();
    let (ledger, node, key, signed) = enrolled_ledger(&world);
    let as_of = T0.plus(Duration::from_secs(60));

    // Alter the body (a different policy bundle decided) but keep the
    // original stored receipt_hash, then re-sign with the enrolled key so
    // the signature is genuine: only the recomputed hash can catch this.
    let original: ReceiptEnvelopePayload =
        serde_json::from_slice(&signed[1].envelope.payload).unwrap();
    let mut altered_body = original.body.clone();
    altered_body.policy_bundle_version = 999;
    let stale = ReceiptEnvelopePayload {
        body: altered_body,
        prev_receipt_hash: original.prev_receipt_hash,
        receipt_hash: original.receipt_hash,
    };
    let forged = SignedReceipt {
        envelope: dsse::sign(
            payload_type::RECEIPT,
            &canonical_bytes_of(&stale).unwrap(),
            &[&key],
        )
        .unwrap(),
    };
    assert_eq!(
        ledger.verify_receipt_entry(&forged, &world.roots, as_of),
        Err(LedgerError::ReceiptHashMismatch {
            node_id: node.clone(),
            seq: 2,
        })
    );

    // The untrusted projection of the same altered entry still links up
    // structurally — which is exactly why linkage evidence cannot mint a
    // proof.
    let projections: Vec<_> = ledger
        .verified_entries(&node)
        .unwrap()
        .iter()
        .map(|entry| entry.as_audit_entry().clone())
        .collect();
    assert!(verify_hash_linkage(&projections).is_clean());
}

#[test]
fn rewritten_chain_with_recomputed_hashes_but_bad_signatures_is_refused() {
    let world = AuditTestWorld::new();
    let (ledger, node, _key, _signed) = enrolled_ledger(&world);
    let as_of = T0.plus(Duration::from_secs(60));

    // Rewrite history end to end under an attacker key: bodies, hashes and
    // links all recomputed consistently, so only the signature check
    // against the enrolled key stands in the way.
    let attacker = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut prev: Option<Sha256Digest> = None;
    for seq in 1..=3_u64 {
        let ts = T0.plus(Duration::from_secs(seq));
        let mut body = sample_receipt_body(&node, seq, ts, None, None);
        body.policy_bundle_version = 999;
        let (receipt, link) = SignedReceipt::sign(body, prev, &attacker).unwrap();
        assert!(matches!(
            ledger.verify_receipt_entry(&receipt, &world.roots, as_of),
            Err(LedgerError::InvalidSignature(_))
        ));
        prev = Some(link);
    }
}

#[test]
fn sequence_zero_receipt_is_rejected_with_or_without_prev() {
    let world = AuditTestWorld::new();
    let (ledger, node, key, _signed) = enrolled_ledger(&world);
    let as_of = T0.plus(Duration::from_secs(60));

    // `SignedReceipt::sign` already refuses seq 0. A hand-built canonical
    // payload signed by the enrolled key is the path `verify_receipt_entry`
    // must close, whether or not a previous hash is attached.
    for prev_receipt_hash in [None, Some(Sha256Digest::from_bytes([0xAB; 32]))] {
        let body = sample_receipt_body(&node, 0, T0, None, None);
        let receipt_hash = body.canonical_hash().unwrap();
        let payload = ReceiptEnvelopePayload {
            body,
            prev_receipt_hash,
            receipt_hash,
        };
        let signed = SignedReceipt {
            envelope: dsse::sign(
                payload_type::RECEIPT,
                &canonical_bytes_of(&payload).unwrap(),
                &[&key],
            )
            .unwrap(),
        };
        assert_eq!(
            ledger.verify_receipt_entry(&signed, &world.roots, as_of),
            Err(LedgerError::InvalidSequence {
                expected: 1,
                got: 0,
            })
        );
    }
}
