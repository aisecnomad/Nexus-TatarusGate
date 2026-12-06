//! Integration and adversarial security tests for SVID-attested enrolment, 1,000-receipt chains,
//! cross-node isolation, 10s checkpoints, Key-Manager countersigning, lag alerts, stream gaps,
//! and verified spool recovery (`RMP-036`, `OBS-037..040`, `OBS-064..075`, `OBS-084..087`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::time::Duration;

use common::{AuditTestWorld, T0, sample_receipt_body, spiffe};
use tatarus_audit_ledger::chain::CHECKPOINT_SCHEMA;
use tatarus_audit_ledger::{
    AuditLedger, CheckpointPayload, CheckpointStatus, EnrolmentError, GapStatus, LedgerError,
    MerkleTree, SignedCheckpoint, SignedReceipt, VerifiedSvidAttestation, enrol_node_audit_key,
    sign_enrolment_request, verify_consistency_proof, verify_inclusion_proof,
};
use tatarus_canon::{Limits, parse_as};
use tatarus_core::Sha256Digest;
use tatarus_crypto::{KeyManager, KeyManagerError, SignatureAlgorithm, SigningKey, sha256};

#[test]
fn enrolment_requires_valid_svid_rejects_non_ed25519_and_svid_key_reuse_and_survives_svid_rotation()
{
    let world = AuditTestWorld::new();
    let node_a = spiffe("gateway-a");
    let svid_es256 = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let audit_ed25519 = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let seven_days = Duration::from_secs(7 * 24 * 60 * 60);

    // 1. `OBS-069`: Non-Ed25519 audit key is rejected at request construction!
    let wrong_alg_audit = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    assert_eq!(
        sign_enrolment_request(
            node_a.clone(),
            None,
            &svid_es256,
            &wrong_alg_audit,
            T0,
            T0.plus(seven_days),
        ),
        Err(EnrolmentError::AuditKeyNotEd25519(
            SignatureAlgorithm::Es256
        ))
    );

    // 2. `OBS-071`: Reusing the SVID key itself as the receipt audit key is rejected!
    let svid_ed25519 = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    assert_eq!(
        sign_enrolment_request(
            node_a.clone(),
            None,
            &svid_ed25519,
            &svid_ed25519,
            T0,
            T0.plus(seven_days),
        ),
        Err(EnrolmentError::SvidKeyReusedAsAuditKey)
    );

    // 3. `OBS-070`: Missing SVID (`None`), expired SVID, and another workload's SVID are all refused!
    let valid_req = sign_enrolment_request(
        node_a.clone(),
        None,
        &svid_es256,
        &audit_ed25519,
        T0,
        T0.plus(seven_days),
    )
    .unwrap();

    assert_eq!(
        enrol_node_audit_key(
            &valid_req,
            None,
            &world.enrolment_signing_key,
            &world.enrolment_cert,
            &world.roots,
            T0,
        ),
        Err(EnrolmentError::MissingSvidAttestation)
    );

    let expired_svid = VerifiedSvidAttestation {
        spiffe_id: node_a.clone(),
        svid_public_key: svid_es256.public_key(),
        svid_not_before: T0,
        svid_not_after: T0.plus(Duration::from_secs(60 * 60)),
        pod_uid: None,
    };
    assert_eq!(
        enrol_node_audit_key(
            &valid_req,
            Some(&expired_svid),
            &world.enrolment_signing_key,
            &world.enrolment_cert,
            &world.roots,
            T0.plus(Duration::from_secs(60 * 60)),
        ),
        Err(EnrolmentError::SvidExpiredOrNotYetValid)
    );

    let wrong_workload_svid = VerifiedSvidAttestation {
        spiffe_id: spiffe("gateway-b"),
        svid_public_key: svid_es256.public_key(),
        svid_not_before: T0,
        svid_not_after: T0.plus(Duration::from_secs(60 * 60)),
        pod_uid: None,
    };
    assert_eq!(
        enrol_node_audit_key(
            &valid_req,
            Some(&wrong_workload_svid),
            &world.enrolment_signing_key,
            &world.enrolment_cert,
            &world.roots,
            T0,
        ),
        Err(EnrolmentError::WorkloadIdentityMismatch)
    );

    // 4. Valid SVID enrols cleanly, AND receipts written before SVID rotation STILL verify 48 hours
    //    later — after multiple 1-hour SVID rotations and after the 12-hour EnrolmentSigning key expired (`OBS-071`)!
    let enrolled = enrol_node_audit_key(
        &valid_req,
        Some(&expired_svid),
        &world.enrolment_signing_key,
        &world.enrolment_cert,
        &world.roots,
        T0,
    )
    .unwrap();
    assert_ne!(
        enrolled.certified.public_key(),
        &expired_svid.svid_public_key
    );

    let mut ledger = AuditLedger::new(world.ledger_id);
    ledger
        .register_node_chain(enrolled.chain, &world.roots, T0)
        .unwrap();

    let (r1, _) = SignedReceipt::sign(
        sample_receipt_body(&node_a, 1, T0, None, None),
        None,
        &audit_ed25519,
    )
    .unwrap();

    // Advance 48 hours (48 SVID rotations later, 36h past enrolment-signing key expiry):
    let two_days_later = T0.plus(Duration::from_secs(48 * 60 * 60));
    let (seq, _) = ledger
        .append_receipt(&r1, &world.roots, two_days_later)
        .unwrap();
    assert_eq!(seq, 1);
}

#[test]
fn thousand_receipt_chain_cross_node_isolation_checkpoints_countersigning_and_lag_alerts() {
    let world = AuditTestWorld::new();
    let (node_a, key_a, enrolled_a) = world.enrol_node("gateway-a", T0);
    let (node_b, key_b, enrolled_b) = world.enrol_node("gateway-b", T0);

    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    ledger
        .register_node_chain(enrolled_a.chain, &world.roots, T0)
        .unwrap();
    ledger
        .register_node_chain(enrolled_b.chain, &world.roots, T0)
        .unwrap();

    // 1. `OBS-037..039`: Build and verify a 1,000-receipt chain on `node_a`, checking canonical
    //    RFC 8785 hash invariance, sequence contiguity, and `prev_receipt_hash` linkage!
    let mut prev_link: Option<Sha256Digest> = None;
    let mut all_signed = Vec::with_capacity(1_000);
    for seq in 1..=1_000_u64 {
        let ts = T0.plus(Duration::from_millis(seq.saturating_mul(10)));
        let body = sample_receipt_body(&node_a, seq, ts, None, None);

        // `OBS-039`: Re-ordering JSON keys / whitespace produces the exact same canonical hash!
        let pretty = serde_json::to_vec_pretty(&body).unwrap();
        let reparsed: tatarus_audit_ledger::ReceiptBody =
            parse_as(&pretty, &Limits::DEFAULT).unwrap();
        assert_eq!(
            body.canonical_hash().unwrap(),
            reparsed.canonical_hash().unwrap()
        );

        let (signed, link) = SignedReceipt::sign(body, prev_link, &key_a).unwrap();
        let (accepted_seq, accepted_link) =
            ledger.append_receipt(&signed, &world.roots, ts).unwrap();
        assert_eq!(accepted_seq, seq);
        assert_eq!(accepted_link, link);
        prev_link = Some(link);
        all_signed.push(signed);
    }
    assert_eq!(ledger.chain_len(&node_a), 1_000);

    // 2. `OBS-037`, `OBS-038`, `OBS-074`: Removing a receipt (skipping seq 1001 -> sending 1002),
    //    breaking `prev_receipt_hash`, or signing with an unenrolled key all fail with node + position diagnostics!
    let (skipped_1002, _) = SignedReceipt::sign(
        sample_receipt_body(&node_a, 1_002, T0.plus(Duration::from_secs(11)), None, None),
        prev_link,
        &key_a,
    )
    .unwrap();
    assert_eq!(
        ledger.append_receipt(
            &skipped_1002,
            &world.roots,
            T0.plus(Duration::from_secs(11))
        ),
        Err(LedgerError::InvalidSequence {
            expected: 1_001,
            got: 1_002,
        })
    );
    assert_eq!(all_signed.len(), 1_000);

    // Broken `prev_receipt_hash` on seq 1001 fails with `BrokenHashChain { node_id, seq: 1001 }`:
    let (bad_prev, _) = SignedReceipt::sign(
        sample_receipt_body(&node_a, 1_001, T0.plus(Duration::from_secs(11)), None, None),
        Some(sha256(b"wrong-prev-link")),
        &key_a,
    )
    .unwrap();
    assert_eq!(
        ledger.append_receipt(&bad_prev, &world.roots, T0.plus(Duration::from_secs(11))),
        Err(LedgerError::BrokenHashChain {
            node_id: node_a.clone(),
            seq: 1_001,
        })
    );

    // 3. `OBS-068` & `OBS-087`: Cross-node isolation! `key_a` CANNOT submit receipts or checkpoints
    //    claiming `node_b`, and `node_b`'s chain stays untouched at 0!
    let (cross_node_forged, _) = SignedReceipt::sign(
        sample_receipt_body(&node_b, 1, T0, None, None),
        None,
        &key_a,
    )
    .unwrap();
    assert!(matches!(
        ledger.append_receipt(&cross_node_forged, &world.roots, T0),
        Err(LedgerError::InvalidSignature(_))
    ));
    assert_eq!(ledger.chain_len(&node_b), 0);

    let (b1, b1_link) = SignedReceipt::sign(
        sample_receipt_body(&node_b, 1, T0, None, None),
        None,
        &key_b,
    )
    .unwrap();
    ledger.append_receipt(&b1, &world.roots, T0).unwrap();
    assert_eq!(ledger.chain_len(&node_b), 1);
    let _ = b1_link;

    // 4. `OBS-072..075` & `RMP-036`: Node signs 10-second RFC 6962 checkpoint over 1,000 receipts;
    //    Audit Ledger verifies root, countersigns via KeyManager (`RootKeyClass::LedgerCheckpoint`),
    //    and verifies inclusion & consistency proofs!
    let root_1000 = ledger.current_merkle_root(&node_a).unwrap();
    let cp1_time = T0.plus(Duration::from_secs(10));
    let cp1 = SignedCheckpoint::sign(
        CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: node_a.clone(),
            checkpoint_seq: 1,
            tree_size: 1_000,
            merkle_root: root_1000,
            last_receipt_link_hash: prev_link,
            signed_at: cp1_time,
        },
        &key_a,
    )
    .unwrap();

    let cs1 = ledger
        .submit_checkpoint(&cp1, &world.roots, &world.km, cp1_time)
        .unwrap();
    assert!(!cs1.arrived_late);
    assert!(matches!(cs1.status, CheckpointStatus::Countersigned { .. }));
    cs1.verify_signatures(&key_a.public_key(), &world.roots)
        .unwrap();

    // Inclusion proof for receipt #500 verifies against the countersigned checkpoint!
    let (inc_proof, leaf_bytes) = ledger.receipt_inclusion_proof(&node_a, 500, 1_000).unwrap();
    verify_inclusion_proof(&inc_proof, &leaf_bytes, &cs1.payload.merkle_root).unwrap();

    // Unauthorized ledger identity is refused by KeyManager (`AccessDenied`):
    let rogue_ledger = AuditLedger::new(spiffe("rogue-service"));
    let _ = rogue_ledger;
    assert_eq!(
        world.km.sign_with_root(
            tatarus_crypto::RootKeyClass::LedgerCheckpoint,
            &spiffe("rogue-service"),
            b"probe",
        ),
        Err(KeyManagerError::AccessDenied)
    );

    // 5. `OBS-075` note + `OBS-085`: While KeyManager is temporarily unavailable, receipts still
    //    append and a delayed checkpoint (>20s after cp1 -> after next checkpoint was due!) is
    //    accepted as `PendingCountersignature` with `arrived_late == true`, then countersigned once
    //    KeyManager recovers!
    world.km.set_unavailable(true);
    let (r1001, link_1001) = SignedReceipt::sign(
        sample_receipt_body(&node_a, 1_001, T0.plus(Duration::from_secs(15)), None, None),
        prev_link,
        &key_a,
    )
    .unwrap();
    ledger
        .append_receipt(&r1001, &world.roots, T0.plus(Duration::from_secs(15)))
        .unwrap();

    let root_1001 = ledger.current_merkle_root(&node_a).unwrap();
    let cp2_signed = T0.plus(Duration::from_secs(20));
    let cp2_received_late = T0.plus(Duration::from_secs(31)); // > cp1 (10s) + 2*10s (30s) -> late!
    let cp2 = SignedCheckpoint::sign(
        CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: node_a.clone(),
            checkpoint_seq: 2,
            tree_size: 1_001,
            merkle_root: root_1001,
            last_receipt_link_hash: Some(link_1001),
            signed_at: cp2_signed,
        },
        &key_a,
    )
    .unwrap();

    let cs2 = ledger
        .submit_checkpoint(&cp2, &world.roots, &world.km, cp2_received_late)
        .unwrap();
    assert!(cs2.arrived_late);
    assert_eq!(cs2.status, CheckpointStatus::PendingCountersignature);

    //Consistency proof between checkpoint 1 (1000) and checkpoint 2 (1001) verifies!
    let cproof = ledger
        .checkpoint_consistency_proof(&node_a, 1_000, 1_001)
        .unwrap();
    verify_consistency_proof(&cproof, &root_1000, &root_1001).unwrap();

    // KeyManager recovers -> pending checkpoint is countersigned!
    world.km.set_unavailable(false);
    let countersigned_now = ledger
        .countersign_pending_checkpoints(&world.km, T0.plus(Duration::from_secs(32)))
        .unwrap();
    assert_eq!(countersigned_now, 1);
    ledger.checkpoints(&node_a)[1]
        .verify_signatures(&key_a.public_key(), &world.roots)
        .unwrap();

    // Split-view equivocation at same `tree_size = 1001` with different root is caught!
    let equivocated = SignedCheckpoint::sign(
        CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: node_a.clone(),
            checkpoint_seq: 3,
            tree_size: 1_001,
            merkle_root: sha256(b"equivocated-root"),
            last_receipt_link_hash: Some(link_1001),
            signed_at: T0.plus(Duration::from_secs(33)),
        },
        &key_a,
    )
    .unwrap();
    assert_eq!(
        ledger.submit_checkpoint(
            &equivocated,
            &world.roots,
            &world.km,
            T0.plus(Duration::from_secs(33)),
        ),
        Err(LedgerError::SplitViewDetected {
            node_id: node_a.clone(),
            tree_size: 1_001,
        })
    );

    // 6. `OBS-086`: Checkpoint lag alert fires strictly after 30s (`node_b` has had zero checkpoints
    //    since T0, whereas `node_a` had cp2 at T0 + 31s)!
    let alerts_at_30s = ledger.evaluate_checkpoint_lag(T0.plus(Duration::from_secs(30)));
    assert!(alerts_at_30s.is_empty());

    let alerts_at_31s = ledger.evaluate_checkpoint_lag(T0.plus(Duration::from_millis(30_001)));
    assert_eq!(alerts_at_31s.len(), 1);
    assert_eq!(alerts_at_31s[0].node_id, node_b);
}

#[test]
fn stream_flush_gap_marking_evidence_pack_and_verified_spool_recovery() {
    let world = AuditTestWorld::new();
    let (node_a, key_a, enrolled_a) = world.enrol_node("gateway-spool", T0);
    let (_, key_other, _) = world.enrol_node("gateway-other", T0);

    let mut ledger = AuditLedger::new(world.ledger_id);
    ledger
        .register_node_chain(enrolled_a.chain, &world.roots, T0)
        .unwrap();

    // Node produces 4 receipts locally and signs a checkpoint at `tree_size = 4`,
    // then crashes after streaming only receipts 1 and 2 (`OBS-065..067`)!
    let mut local_tree = MerkleTree::new();
    let mut prev = None;
    let mut spooled = Vec::new();
    for seq in 1..=4_u64 {
        let (signed, link) = SignedReceipt::sign(
            sample_receipt_body(&node_a, seq, T0.plus(Duration::from_secs(seq)), None, None),
            prev,
            &key_a,
        )
        .unwrap();
        local_tree.push_leaf(&signed.envelope.payload);
        prev = Some(link);
        spooled.push(signed);
    }

    // Stream receipts 1 and 2:
    ledger
        .append_receipt(&spooled[0], &world.roots, T0.plus(Duration::from_secs(1)))
        .unwrap();
    ledger
        .append_receipt(&spooled[1], &world.roots, T0.plus(Duration::from_secs(2)))
        .unwrap();

    // Node's checkpoint covering `tree_size = 4` also arrives before stream drop:
    let cp4 = SignedCheckpoint::sign(
        CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: node_a.clone(),
            checkpoint_seq: 1,
            tree_size: 4,
            merkle_root: local_tree.root(),
            last_receipt_link_hash: prev,
            signed_at: T0.plus(Duration::from_secs(5)),
        },
        &key_a,
    )
    .unwrap();
    ledger
        .submit_checkpoint(
            &cp4,
            &world.roots,
            &world.km,
            T0.plus(Duration::from_secs(5)),
        )
        .unwrap();

    // `OBS-065`: Stream drops without flush -> ledger marks gap after seq 2!
    let gap = ledger
        .mark_unflushed_disconnect(&node_a, T0.plus(Duration::from_secs(6)))
        .unwrap();
    assert_eq!(gap.after_seq, 2);
    assert_eq!(gap.status, GapStatus::Open);

    // `OBS-066`: Exported evidence pack lists the open gap naming `node_a` and `after_seq: 2`!
    let pack = ledger.export_evidence_pack(T0, T0.plus(Duration::from_secs(10)));
    assert_eq!(pack.gaps.len(), 1);
    assert_eq!(pack.gaps[0].node_id, node_a);
    assert_eq!(pack.gaps[0].after_seq, 2);
    assert_eq!(pack.gaps[0].status, GapStatus::Open);

    // `OBS-067` negative case A: Recovering spool receipts signed by another key fails and leaves gap Open!
    let (forged_3, f3_link) = SignedReceipt::sign(
        sample_receipt_body(&node_a, 3, T0.plus(Duration::from_secs(3)), None, None),
        Some(sha256(&spooled[1].envelope.payload)),
        &key_other,
    )
    .unwrap();
    let (forged_4, _) = SignedReceipt::sign(
        sample_receipt_body(&node_a, 4, T0.plus(Duration::from_secs(4)), None, None),
        Some(f3_link),
        &key_other,
    )
    .unwrap();
    assert!(
        ledger
            .recover_spool_gap(
                &node_a,
                &[forged_3, forged_4],
                &world.roots,
                T0.plus(Duration::from_secs(7)),
            )
            .is_err()
    );
    assert_eq!(ledger.gaps(&node_a)[0].status, GapStatus::Open);

    // `OBS-067` negative case B: Node's own key re-signs an altered receipt #3 (different timestamp ->
    // valid hash chain, valid node signature, BUT disagrees with checkpoint `tree_size = 4`!) ->
    // refused with `CheckpointRootMismatch` and gap stays Open!
    let (altered_3, alt3_link) = SignedReceipt::sign(
        sample_receipt_body(&node_a, 3, T0.plus(Duration::from_secs(99)), None, None),
        Some(sha256(&spooled[1].envelope.payload)),
        &key_a,
    )
    .unwrap();
    let (altered_4, _) = SignedReceipt::sign(
        sample_receipt_body(&node_a, 4, T0.plus(Duration::from_secs(4)), None, None),
        Some(alt3_link),
        &key_a,
    )
    .unwrap();
    assert_eq!(
        ledger.recover_spool_gap(
            &node_a,
            &[altered_3, altered_4],
            &world.roots,
            T0.plus(Duration::from_secs(7)),
        ),
        Err(LedgerError::CheckpointRootMismatch {
            node_id: node_a.clone(),
            tree_size: 4,
        })
    );
    assert_eq!(ledger.gaps(&node_a)[0].status, GapStatus::Open);
    assert_eq!(ledger.chain_len(&node_a), 2);

    // `OBS-067` positive case: Genuine recovered spool receipts [3, 4] match BOTH the hash chain
    // and checkpoint `tree_size = 4` -> gap closes cleanly!
    let closed = ledger
        .recover_spool_gap(
            &node_a,
            &spooled[2..4],
            &world.roots,
            T0.plus(Duration::from_secs(8)),
        )
        .unwrap();
    assert_eq!(
        closed.status,
        GapStatus::ClosedByVerifiedSpool {
            recovered_through_seq: 4,
            closed_at: T0.plus(Duration::from_secs(8)),
        }
    );
    assert_eq!(ledger.chain_len(&node_a), 4);

    // `OBS-064`: Graceful flush closes the stream without opening any new gap!
    ledger.close_stream_flushed(&node_a).unwrap();
    assert_eq!(ledger.gaps(&node_a).len(), 1);
}
