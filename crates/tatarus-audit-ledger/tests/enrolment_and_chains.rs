//! Integration and adversarial security tests for SVID-attested enrolment, 1,000-receipt chains,
//! cross-node and per-pod-replica isolation, historical key rotation, 10s checkpoints,
//! Key-Manager countersigning, lag alerts, stream gaps, and verified spool recovery
//! (`RMP-036`, `OBS-037..040`, `OBS-064..075`, `OBS-084..087`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::time::Duration;

use common::{
    AuditTestWorld, T0, default_pod_uid, sample_receipt_body, sample_receipt_body_for_pod, spiffe,
};
use tatarus_audit_ledger::chain::CHECKPOINT_SCHEMA;
use tatarus_audit_ledger::{
    AuditLedger, CheckpointPayload, CheckpointStatus, EnrolmentError, GapStatus, LedgerError,
    MerkleTree, NodeInstanceId, SignedCheckpoint, SignedReceipt, VerifiedSvidAttestation,
    enrol_node_audit_key, sign_enrolment_request, verify_consistency_proof, verify_inclusion_proof,
};
use tatarus_canon::{Limits, parse_as};
use tatarus_core::{PodUid, Sha256Digest};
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
        sample_receipt_body_for_pod(&node_a, None, 1, T0, None, None),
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
            pod_uid: Some(default_pod_uid()),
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
            pod_uid: Some(default_pod_uid()),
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

    // Consistency proof between checkpoint 1 (1000) and checkpoint 2 (1001) verifies!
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
            pod_uid: Some(default_pod_uid()),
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
            pod_uid: Some(default_pod_uid()),
            checkpoint_seq: 1,
            tree_size: 4,
            merkle_root: local_tree.root(),
            last_receipt_link_hash: prev,
            signed_at: T0.plus(Duration::from_secs(5)),
        },
        &key_a,
    )
    .unwrap();
    let mut wrong_link_ledger = ledger.clone();
    let pending = ledger
        .submit_checkpoint(
            &cp4,
            &world.roots,
            &world.km,
            T0.plus(Duration::from_secs(5)),
        )
        .unwrap();

    assert_eq!(pending.status, CheckpointStatus::PendingReceiptVerification);
    assert_eq!(
        ledger
            .countersign_pending_checkpoints(&world.km, T0.plus(Duration::from_secs(6)))
            .unwrap(),
        0
    );

    // A matching Merkle root alone cannot close a gap or authorize a signature.
    let wrong_link = SignedCheckpoint::sign(
        CheckpointPayload {
            last_receipt_link_hash: Some(sha256(b"different receipt link")),
            ..pending.payload.clone()
        },
        &key_a,
    )
    .unwrap();
    let received = T0.plus(Duration::from_secs(5));
    assert_eq!(
        wrong_link_ledger
            .submit_checkpoint(&wrong_link, &world.roots, &world.km, received)
            .unwrap()
            .status,
        CheckpointStatus::PendingReceiptVerification
    );
    wrong_link_ledger
        .mark_unflushed_disconnect(&node_a, received)
        .unwrap();
    assert!(matches!(
        wrong_link_ledger.recover_spool_gap(&node_a, &spooled[2..], &world.roots, received),
        Err(LedgerError::CheckpointRootMismatch { tree_size: 4, .. })
    ));
    assert_eq!(wrong_link_ledger.chain_len(&node_a), 2);
    assert_eq!(wrong_link_ledger.gaps(&node_a)[0].status, GapStatus::Open);
    assert_eq!(
        wrong_link_ledger
            .countersign_pending_checkpoints(&world.km, received)
            .unwrap(),
        0
    );

    // `OBS-065`: Stream drops without flush -> ledger marks gap after seq 2 (and repeated disconnect is idempotent)!
    let gap = ledger
        .mark_unflushed_disconnect(&node_a, T0.plus(Duration::from_secs(6)))
        .unwrap();
    let gap_dup = ledger
        .mark_unflushed_disconnect(&node_a, T0.plus(Duration::from_secs(6)))
        .unwrap();
    assert_eq!(gap, gap_dup);
    assert_eq!(ledger.gaps(&node_a).len(), 1);
    assert_eq!(gap.after_seq, 2);
    assert_eq!(gap.status, GapStatus::Open);

    // `OBS-066`: Exported evidence pack lists the open gap naming `node_a`, `pod_uid`, and `after_seq: 2`!
    let pack = ledger.export_evidence_pack(T0, T0.plus(Duration::from_secs(10)));
    assert_eq!(pack.gaps.len(), 1);
    assert_eq!(pack.gaps[0].node_id, node_a);
    assert_eq!(pack.gaps[0].pod_uid, Some(default_pod_uid()));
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
        sample_receipt_body(
            &node_a,
            3,
            T0.plus(Duration::from_millis(3_500)),
            None,
            None,
        ),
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

    assert_eq!(
        ledger
            .countersign_pending_checkpoints(&world.km, T0.plus(Duration::from_secs(9)))
            .unwrap(),
        1
    );
    let checkpoint = &ledger.checkpoints(&node_a)[0];
    assert!(matches!(
        checkpoint.status,
        CheckpointStatus::Countersigned { .. }
    ));
    checkpoint
        .verify_signatures(&key_a.public_key(), &world.roots)
        .unwrap();
    assert_eq!(
        ledger
            .countersign_pending_checkpoints(&world.km, T0.plus(Duration::from_secs(10)))
            .unwrap(),
        0
    );

    // `OBS-064`: Graceful flush closes the stream without opening any new gap!
    ledger.close_stream_flushed(&node_a).unwrap();
    assert_eq!(ledger.gaps(&node_a).len(), 1);
}

#[test]
fn two_pod_replicas_sharing_one_spiffe_id_maintain_isolated_chains_checkpoints_and_key_rotations() {
    let world = AuditTestWorld::new();
    let pod_1 = PodUid::parse("pod-00000000-0000-4000-8000-000000000101").unwrap();
    let pod_2 = PodUid::parse("pod-00000000-0000-4000-8000-000000000102").unwrap();

    // Two legitimate Kubernetes pod replicas sharing the exact same service-account `SpiffeId`!
    let (shared_spiffe, key_1a, enrolled_1a) =
        world.enrol_node_pod("gateway-shared", Some(pod_1.clone()), T0);
    let (_, key_2, enrolled_2) = world.enrol_node_pod("gateway-shared", Some(pod_2.clone()), T0);

    let inst_1 = NodeInstanceId::new(shared_spiffe.clone(), Some(pod_1.clone()));
    let inst_2 = NodeInstanceId::new(shared_spiffe.clone(), Some(pod_2.clone()));

    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    ledger
        .register_node_chain(enrolled_1a.chain.clone(), &world.roots, T0)
        .unwrap();
    ledger
        .register_node_chain(enrolled_2.chain, &world.roots, T0)
        .unwrap();

    // 1. Both replicas append independent `seq = 1, 2` receipt chains without colliding!
    let (p1_r1, p1_link1) = SignedReceipt::sign(
        sample_receipt_body_for_pod(&shared_spiffe, Some(pod_1.clone()), 1, T0, None, None),
        None,
        &key_1a,
    )
    .unwrap();
    let (p1_r2, p1_link2) = SignedReceipt::sign(
        sample_receipt_body_for_pod(
            &shared_spiffe,
            Some(pod_1.clone()),
            2,
            T0.plus(Duration::from_secs(1)),
            None,
            None,
        ),
        Some(p1_link1),
        &key_1a,
    )
    .unwrap();
    ledger.append_receipt(&p1_r1, &world.roots, T0).unwrap();
    ledger
        .append_receipt(&p1_r2, &world.roots, T0.plus(Duration::from_secs(1)))
        .unwrap();

    let (p2_r1, p2_link1) = SignedReceipt::sign(
        sample_receipt_body_for_pod(&shared_spiffe, Some(pod_2.clone()), 1, T0, None, None),
        None,
        &key_2,
    )
    .unwrap();
    ledger.append_receipt(&p2_r1, &world.roots, T0).unwrap();

    assert_eq!(ledger.chain_len_for_instance(&inst_1), 2);
    assert_eq!(ledger.chain_len_for_instance(&inst_2), 1);

    // 2. Cross-pod spoofing on the SAME `SpiffeId` is refused: `pod_1`'s key cannot sign for `pod_2`!
    let (cross_pod_forged, _) = SignedReceipt::sign(
        sample_receipt_body_for_pod(
            &shared_spiffe,
            Some(pod_2.clone()),
            2,
            T0.plus(Duration::from_secs(2)),
            None,
            None,
        ),
        Some(p2_link1),
        &key_1a,
    )
    .unwrap();
    assert!(matches!(
        ledger.append_receipt(
            &cross_pod_forged,
            &world.roots,
            T0.plus(Duration::from_secs(2))
        ),
        Err(LedgerError::InvalidSignature(_))
    ));
    assert_eq!(ledger.chain_len_for_instance(&inst_2), 1);

    // 3. `pod_1` submits checkpoint #1 (`tree_size = 2`) under `key_1a`; `pod_2` submits checkpoint #1 (`tree_size = 1`) under `key_2`.
    let p1_cp1 = SignedCheckpoint::sign(
        CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: shared_spiffe.clone(),
            pod_uid: Some(pod_1.clone()),
            checkpoint_seq: 1,
            tree_size: 2,
            merkle_root: ledger.current_merkle_root_for_instance(&inst_1).unwrap(),
            last_receipt_link_hash: Some(p1_link2),
            signed_at: T0.plus(Duration::from_secs(3)),
        },
        &key_1a,
    )
    .unwrap();
    ledger
        .submit_checkpoint(
            &p1_cp1,
            &world.roots,
            &world.km,
            T0.plus(Duration::from_secs(3)),
        )
        .unwrap();

    let p2_cp1 = SignedCheckpoint::sign(
        CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: shared_spiffe.clone(),
            pod_uid: Some(pod_2.clone()),
            checkpoint_seq: 1,
            tree_size: 1,
            merkle_root: ledger.current_merkle_root_for_instance(&inst_2).unwrap(),
            last_receipt_link_hash: Some(p2_link1),
            signed_at: T0.plus(Duration::from_secs(3)),
        },
        &key_2,
    )
    .unwrap();
    ledger
        .submit_checkpoint(
            &p2_cp1,
            &world.roots,
            &world.km,
            T0.plus(Duration::from_secs(3)),
        )
        .unwrap();

    // 4. Ambiguous bare `&SpiffeId` disconnect fails closed when multiple pods share `shared_spiffe`!
    assert_eq!(
        ledger.mark_unflushed_disconnect(&shared_spiffe, T0.plus(Duration::from_secs(4))),
        Err(LedgerError::AmbiguousNodeInstance(shared_spiffe.clone()))
    );

    // Instance-scoped disconnect isolates the gap to `pod_1`, while `pod_2` keeps streaming live (`seq = 2`)!
    ledger
        .mark_unflushed_disconnect_instance(&inst_1, T0.plus(Duration::from_secs(4)))
        .unwrap();

    let (p2_r2, _) = SignedReceipt::sign(
        sample_receipt_body_for_pod(
            &shared_spiffe,
            Some(pod_2),
            2,
            T0.plus(Duration::from_secs(5)),
            None,
            None,
        ),
        Some(p2_link1),
        &key_2,
    )
    .unwrap();
    ledger
        .append_receipt(&p2_r2, &world.roots, T0.plus(Duration::from_secs(5)))
        .unwrap();
    assert_eq!(ledger.chain_len_for_instance(&inst_2), 2);

    // 5. Audit-key rotation on `pod_1` (`key_1a` -> `key_1b`):
    //    - `pod_1` spooled receipt #3 under `key_1a` before rotating to `key_1b` at `T0 + 6s`,
    //    - then enrolled `key_1b` on `pod_1`, spooled receipt #4 under `key_1b`, and signed checkpoint #2 (`tree_size = 4`) under `key_1b`.
    let (p1_r3_old_key, p1_link3) = SignedReceipt::sign(
        sample_receipt_body_for_pod(
            &shared_spiffe,
            Some(pod_1.clone()),
            3,
            T0.plus(Duration::from_secs(5)),
            None,
            None,
        ),
        Some(p1_link2),
        &key_1a,
    )
    .unwrap();

    let (_, key_1b, enrolled_1b) = world.enrol_node_pod(
        "gateway-shared",
        Some(pod_1.clone()),
        T0.plus(Duration::from_secs(6)),
    );
    ledger
        .register_node_chain(
            enrolled_1b.chain.clone(),
            &world.roots,
            T0.plus(Duration::from_secs(6)),
        )
        .unwrap();

    // Retries and delayed registrations must retain the live key and the open spool gap.
    let now = T0.plus(Duration::from_secs(7));
    ledger
        .register_node_chain(enrolled_1b.chain, &world.roots, now)
        .unwrap();
    assert_eq!(
        ledger.register_node_chain(enrolled_1a.chain, &world.roots, now),
        Err(LedgerError::InvalidKeyRotation)
    );
    let (_, _, delayed) = world.enrol_node_pod("gateway-shared", Some(pod_1.clone()), T0);
    assert_eq!(
        ledger.register_node_chain(delayed.chain, &world.roots, now),
        Err(LedgerError::InvalidKeyRotation)
    );
    assert!(matches!(
        ledger.append_receipt(&p1_r3_old_key, &world.roots, now),
        Err(LedgerError::InvalidSignature(_))
    ));

    let (p1_r4_new_key, p1_link4) = SignedReceipt::sign(
        sample_receipt_body_for_pod(
            &shared_spiffe,
            Some(pod_1.clone()),
            4,
            T0.plus(Duration::from_secs(7)),
            None,
            None,
        ),
        Some(p1_link3),
        &key_1b,
    )
    .unwrap();

    let mut local_p1_tree = MerkleTree::new();
    for env_bytes in [
        &p1_r1.envelope.payload,
        &p1_r2.envelope.payload,
        &p1_r3_old_key.envelope.payload,
        &p1_r4_new_key.envelope.payload,
    ] {
        local_p1_tree.push_leaf(env_bytes);
    }

    let p1_cp2 = SignedCheckpoint::sign(
        CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: shared_spiffe,
            pod_uid: Some(pod_1),
            checkpoint_seq: 2,
            tree_size: 4,
            merkle_root: local_p1_tree.root(),
            last_receipt_link_hash: Some(p1_link4),
            signed_at: T0.plus(Duration::from_secs(8)),
        },
        &key_1b,
    )
    .unwrap();
    ledger
        .submit_checkpoint(
            &p1_cp2,
            &world.roots,
            &world.km,
            T0.plus(Duration::from_secs(8)),
        )
        .unwrap();

    // Historical checkpoint #1 (signed by `key_1a`) AND checkpoint #2 (signed by `key_1b`) BOTH verify!
    ledger
        .verify_stored_checkpoint(&inst_1, 1, &world.roots)
        .unwrap();
    ledger
        .verify_stored_checkpoint(&inst_1, 2, &world.roots)
        .unwrap();

    // Mixed pre-rotation (`key_1a`) + post-rotation (`key_1b`) spool batch recovers cleanly!
    let closed = ledger
        .recover_spool_gap_instance(
            &inst_1,
            &[p1_r3_old_key, p1_r4_new_key],
            &world.roots,
            T0.plus(Duration::from_secs(9)),
        )
        .unwrap();
    assert_eq!(
        closed.status,
        GapStatus::ClosedByVerifiedSpool {
            recovered_through_seq: 4,
            closed_at: T0.plus(Duration::from_secs(9)),
        }
    );
    assert_eq!(ledger.chain_len_for_instance(&inst_1), 4);

    // Exported EvidencePack preserves BOTH pod replicas losslessly!
    let pack = ledger.export_evidence_pack(T0, T0.plus(Duration::from_secs(10)));
    assert_eq!(pack.receipts_by_instance.get(&inst_1).unwrap().len(), 4);
    assert_eq!(pack.receipts_by_instance.get(&inst_2).unwrap().len(), 2);
    assert_eq!(pack.checkpoints_by_instance.get(&inst_1).unwrap().len(), 2);
    assert_eq!(pack.checkpoints_by_instance.get(&inst_2).unwrap().len(), 1);
}

#[test]
fn retired_key_cannot_sign_post_rotation_spooled_receipt_during_recovery() {
    let world = AuditTestWorld::new();
    let pod = Some(default_pod_uid());
    let (node, key_a, enrolled_a) = world.enrol_node_pod("gw-rot", pod.clone(), T0);
    let inst = NodeInstanceId {
        node_id: node.clone(),
        pod_uid: pod.clone(),
    };

    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    ledger
        .register_node_chain(enrolled_a.chain, &world.roots, T0)
        .unwrap();

    let (r1, link1) = SignedReceipt::sign(
        sample_receipt_body_for_pod(
            &node,
            pod.clone(),
            1,
            T0.plus(Duration::from_secs(1)),
            None,
            None,
        ),
        None,
        &key_a,
    )
    .unwrap();
    ledger
        .append_receipt(&r1, &world.roots, T0.plus(Duration::from_secs(1)))
        .unwrap();

    ledger
        .mark_unflushed_disconnect_instance(&inst, T0.plus(Duration::from_secs(2)))
        .unwrap();

    // Rotate from key_a -> key_b at T0 + 10s.
    let rot_at = T0.plus(Duration::from_secs(10));
    let (_, _key_b, enrolled_b) = world.enrol_node_pod("gw-rot", pod.clone(), rot_at);
    ledger
        .register_node_chain(enrolled_b.chain, &world.roots, rot_at)
        .unwrap();

    // Forged/compromised old key_a attempts to sign a spooled receipt timestamped AFTER rotation!
    let (post_rot_old_key, _) = SignedReceipt::sign(
        sample_receipt_body_for_pod(&node, pod, 2, T0.plus(Duration::from_secs(12)), None, None),
        Some(link1),
        &key_a,
    )
    .unwrap();
    let res = ledger.recover_spool_gap_instance(
        &inst,
        &[post_rot_old_key],
        &world.roots,
        T0.plus(Duration::from_secs(15)),
    );
    assert!(
        matches!(res, Err(LedgerError::InvalidSignature(_))),
        "expected retired key post-rotation spool receipt to be rejected, got {res:?}"
    );
}

#[test]
fn flushed_closed_future_timestamps_checkpoint_windows_lag_and_countersign_isolation() {
    use tatarus_audit_ledger::chain::MAX_RECEIPT_CLOCK_SKEW;

    let world = AuditTestWorld::new();
    let (node_a, key_a, enrolled_a) = world.enrol_node("gw-a-sec", T0);
    let (node_b, key_b, enrolled_b) = world.enrol_node("gw-b-sec", T0);
    let inst_a = NodeInstanceId {
        node_id: node_a.clone(),
        pod_uid: Some(default_pod_uid()),
    };
    let inst_b = NodeInstanceId {
        node_id: node_b.clone(),
        pod_uid: Some(default_pod_uid()),
    };

    let mut ledger = AuditLedger::new(world.ledger_id);
    ledger
        .register_node_chain(enrolled_a.chain, &world.roots, T0)
        .unwrap();
    ledger
        .register_node_chain(enrolled_b.chain, &world.roots, T0)
        .unwrap();

    // 1. Future-dated live receipt beyond MAX_RECEIPT_CLOCK_SKEW is refused (`AG-AUD-038`).
    let (future_r, _) = SignedReceipt::sign(
        sample_receipt_body(
            &node_a,
            1,
            T0.plus(MAX_RECEIPT_CLOCK_SKEW + Duration::from_secs(5)),
            None,
            None,
        ),
        None,
        &key_a,
    )
    .unwrap();
    assert!(matches!(
        ledger.append_receipt(&future_r, &world.roots, T0),
        Err(LedgerError::InvalidNodeChain(_))
    ));

    // Append valid receipt #1 on both A and B.
    let (r1_a, link1_a) = SignedReceipt::sign(
        sample_receipt_body(&node_a, 1, T0.plus(Duration::from_secs(1)), None, None),
        None,
        &key_a,
    )
    .unwrap();
    ledger
        .append_receipt(&r1_a, &world.roots, T0.plus(Duration::from_secs(1)))
        .unwrap();

    let (r1_b, link1_b) = SignedReceipt::sign(
        sample_receipt_body(&node_b, 1, T0.plus(Duration::from_secs(1)), None, None),
        None,
        &key_b,
    )
    .unwrap();
    ledger
        .append_receipt(&r1_b, &world.roots, T0.plus(Duration::from_secs(1)))
        .unwrap();

    // 2. `NTG-SWARM-015`: Checkpoint `signed_at` outside key validity (before enrolment/not_before) is refused.
    let mut tree_a = MerkleTree::new();
    tree_a.push_leaf(&r1_a.envelope.payload);
    let backdated_cp = SignedCheckpoint::sign(
        CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: node_a.clone(),
            pod_uid: Some(default_pod_uid()),
            checkpoint_seq: 1,
            tree_size: 1,
            merkle_root: tree_a.root(),
            last_receipt_link_hash: Some(link1_a),
            signed_at: tatarus_core::UnixMillis(T0.0.saturating_sub(1_000)),
        },
        &key_a,
    )
    .unwrap();
    assert!(matches!(
        ledger.submit_checkpoint(
            &backdated_cp,
            &world.roots,
            &world.km,
            T0.plus(Duration::from_secs(2))
        ),
        Err(LedgerError::InvalidSignature(_))
    ));

    // 3. `NTG-SWARM-031`: A `PendingReceiptVerification` future checkpoint does NOT suppress lag alerts!
    let (r2_a, link2_a) = SignedReceipt::sign(
        sample_receipt_body(&node_a, 2, T0.plus(Duration::from_secs(2)), None, None),
        Some(link1_a),
        &key_a,
    )
    .unwrap();
    tree_a.push_leaf(&r2_a.envelope.payload);
    let pending_a = SignedCheckpoint::sign(
        CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: node_a.clone(),
            pod_uid: Some(default_pod_uid()),
            checkpoint_seq: 1,
            tree_size: 2,
            merkle_root: tree_a.root(),
            last_receipt_link_hash: Some(link2_a),
            signed_at: T0.plus(Duration::from_secs(25)),
        },
        &key_a,
    )
    .unwrap();
    let cp_a = ledger
        .submit_checkpoint(
            &pending_a,
            &world.roots,
            &world.km,
            T0.plus(Duration::from_secs(25)),
        )
        .unwrap();
    assert_eq!(cp_a.status, CheckpointStatus::PendingReceiptVerification);

    let lag_alerts = ledger.evaluate_checkpoint_lag(T0.plus(Duration::from_secs(35)));
    assert!(
        lag_alerts.iter().any(|a| a.node_id == node_a),
        "PendingReceiptVerification checkpoint must not suppress lag alert on node A"
    );

    // 4. `AG-AUD-071`: KeyManager refusal on node A does NOT block countersigning healthy node B!
    let (r2_b, link2_b) = SignedReceipt::sign(
        sample_receipt_body(&node_b, 2, T0.plus(Duration::from_secs(2)), None, None),
        Some(link1_b),
        &key_b,
    )
    .unwrap();
    let mut tree_b = MerkleTree::new();
    tree_b.push_leaf(&r1_b.envelope.payload);
    tree_b.push_leaf(&r2_b.envelope.payload);
    let pending_b = SignedCheckpoint::sign(
        CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: node_b.clone(),
            pod_uid: Some(default_pod_uid()),
            checkpoint_seq: 1,
            tree_size: 2,
            merkle_root: tree_b.root(),
            last_receipt_link_hash: Some(link2_b),
            signed_at: T0.plus(Duration::from_secs(3)),
        },
        &key_b,
    )
    .unwrap();
    let cp_b = ledger
        .submit_checkpoint(
            &pending_b,
            &world.roots,
            &world.km,
            T0.plus(Duration::from_secs(3)),
        )
        .unwrap();
    assert_eq!(cp_b.status, CheckpointStatus::PendingReceiptVerification);

    ledger
        .append_receipt(&r2_a, &world.roots, T0.plus(Duration::from_secs(4)))
        .unwrap();
    ledger
        .append_receipt(&r2_b, &world.roots, T0.plus(Duration::from_secs(4)))
        .unwrap();

    struct FailFirstSignKm<'a, K: KeyManager> {
        inner: &'a K,
        tripped: std::sync::atomic::AtomicBool,
    }
    impl<K: KeyManager> KeyManager for FailFirstSignKm<'_, K> {
        fn custody(&self) -> tatarus_core::KeyCustody {
            self.inner.custody()
        }
        fn root_public_key(
            &self,
            class: tatarus_crypto::RootKeyClass,
        ) -> Result<tatarus_crypto::PublicKey, KeyManagerError> {
            self.inner.root_public_key(class)
        }
        fn sign_with_root(
            &self,
            class: tatarus_crypto::RootKeyClass,
            caller: &tatarus_core::SpiffeId,
            message: &[u8],
        ) -> Result<Vec<u8>, KeyManagerError> {
            if !self.tripped.swap(true, std::sync::atomic::Ordering::SeqCst) {
                return Err(KeyManagerError::AccessDenied);
            }
            self.inner.sign_with_root(class, caller, message)
        }
        fn derive(
            &self,
            master: tatarus_crypto::DerivationMaster,
            caller: &tatarus_core::SpiffeId,
            info: &[&[u8]],
        ) -> Result<tatarus_crypto::Secret<32>, KeyManagerError> {
            self.inner.derive(master, caller, info)
        }
    }

    let fail_first_km = FailFirstSignKm {
        inner: &world.km,
        tripped: std::sync::atomic::AtomicBool::new(false),
    };
    // The ledger countersigns at its own current time, which is never earlier than an arrival it
    // attests (node A's checkpoint arrived at `T0 + 25 s`), so the retry runs at `T0 + 30 s`.
    let cs_res =
        ledger.countersign_pending_checkpoints(&fail_first_km, T0.plus(Duration::from_secs(30)));
    assert!(matches!(
        cs_res,
        Err(LedgerError::KeyManager(KeyManagerError::AccessDenied))
    ));
    assert_eq!(
        ledger.checkpoints_for_instance(&inst_a)[0].status,
        CheckpointStatus::PendingCountersignature
    );
    assert!(matches!(
        ledger.checkpoints_for_instance(&inst_b)[0].status,
        CheckpointStatus::Countersigned { .. }
    ));

    // 5. `AG-AUD-038`: `FlushedClosed` on node B excludes it from lag alerts and refuses live appends/checkpoints.
    ledger.close_stream_flushed_instance(&inst_b).unwrap();
    let post_close_alerts = ledger.evaluate_checkpoint_lag(T0.plus(Duration::from_secs(120)));
    assert!(
        post_close_alerts.iter().all(|a| a.node_id != node_b),
        "cleanly FlushedClosed node B must not raise lag alerts"
    );
    assert!(
        post_close_alerts.iter().any(|a| a.node_id == node_a),
        "node A must still raise lag alert"
    );

    let (r3_b, _) = SignedReceipt::sign(
        sample_receipt_body(&node_b, 3, T0.plus(Duration::from_secs(6)), None, None),
        Some(link2_b),
        &key_b,
    )
    .unwrap();
    assert_eq!(
        ledger.append_receipt(&r3_b, &world.roots, T0.plus(Duration::from_secs(6))),
        Err(LedgerError::StreamClosed(node_b.clone()))
    );
    let closed_cp = SignedCheckpoint::sign(
        CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: node_b.clone(),
            pod_uid: Some(default_pod_uid()),
            checkpoint_seq: 2,
            tree_size: 2,
            merkle_root: tree_b.root(),
            last_receipt_link_hash: Some(link2_b),
            signed_at: T0.plus(Duration::from_secs(6)),
        },
        &key_b,
    )
    .unwrap();
    assert_eq!(
        ledger.submit_checkpoint(
            &closed_cp,
            &world.roots,
            &world.km,
            T0.plus(Duration::from_secs(6))
        ),
        Err(LedgerError::StreamClosed(node_b))
    );
    assert!(ledger.chain_len_for_instance(&inst_a) == 2);
}

#[test]
fn backdated_enrolment_request_is_refused_and_valid_enrolment_clamps_not_before() {
    use tatarus_audit_ledger::enrolment::MAX_ENROLMENT_REQUEST_AGE;

    let world = AuditTestWorld::new();
    let node_id = spiffe("gateway-enrol-clamp");
    let svid_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let audit_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let as_of = T0.plus(Duration::from_secs(3_600));
    let svid = VerifiedSvidAttestation {
        spiffe_id: node_id.clone(),
        svid_public_key: svid_key.public_key(),
        svid_not_before: T0,
        svid_not_after: as_of.plus(Duration::from_secs(3_600)),
        pod_uid: None,
    };

    // 1. Backdated `requested_at` (> 5 minutes before `as_of`) is refused (`TG-AUD-063`).
    let stale_requested_at =
        as_of.minus(MAX_ENROLMENT_REQUEST_AGE.saturating_add(Duration::from_secs(1)));
    let stale_req = sign_enrolment_request(
        node_id.clone(),
        None,
        &svid_key,
        &audit_key,
        stale_requested_at,
        as_of.plus(Duration::from_secs(7 * 24 * 3_600)),
    )
    .unwrap();
    assert_eq!(
        enrol_node_audit_key(
            &stale_req,
            Some(&svid),
            &world.enrolment_signing_key,
            &world.enrolment_cert,
            &world.roots,
            as_of,
        ),
        Err(EnrolmentError::InvalidAuditLifetime)
    );

    // 2. Fresh request within skew (2 minutes before `as_of`) enrols cleanly, AND its issued
    //    certificate `not_before` is clamped to `as_of` (so it is NOT valid 1 minute before `as_of`).
    let recent_requested_at = as_of.minus(Duration::from_secs(120));
    let recent_req = sign_enrolment_request(
        node_id,
        None,
        &svid_key,
        &audit_key,
        recent_requested_at,
        as_of.plus(Duration::from_secs(7 * 24 * 3_600)),
    )
    .unwrap();
    let enrolled = enrol_node_audit_key(
        &recent_req,
        Some(&svid),
        &world.enrolment_signing_key,
        &world.enrolment_cert,
        &world.roots,
        as_of,
    )
    .unwrap();
    assert!(
        !enrolled
            .certified
            .is_valid_at(as_of.minus(Duration::from_secs(60)))
    );
    assert!(enrolled.certified.is_valid_at(as_of));
}

#[test]
fn countersignature_binds_arrival_metadata_node_sig_and_distinct_payload_type_cc_swarm_007() {
    use tatarus_audit_ledger::LEDGER_COUNTERSIGNATURE_PAYLOAD_TYPE;

    let world = AuditTestWorld::new();
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    let (node_id, key, enrolled) = world.enrol_node("node-cs-bind", T0);
    ledger
        .register_node_chain(enrolled.chain, &world.roots, T0)
        .unwrap();

    let (r1, link1) = SignedReceipt::sign(
        sample_receipt_body(&node_id, 1, T0.plus(Duration::from_secs(1)), None, None),
        None,
        &key,
    )
    .unwrap();
    ledger
        .append_receipt(&r1, &world.roots, T0.plus(Duration::from_secs(1)))
        .unwrap();

    let mut tree = MerkleTree::new();
    tree.push_leaf(&r1.envelope.payload);
    // Submit late (>= 2 * CHECKPOINT_INTERVAL = 20s after enrolment at T0) so arrived_late == true.
    let late_time = T0.plus(Duration::from_secs(25));
    let signed_cp = SignedCheckpoint::sign(
        CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: node_id.clone(),
            pod_uid: Some(default_pod_uid()),
            checkpoint_seq: 1,
            tree_size: 1,
            merkle_root: tree.root(),
            last_receipt_link_hash: Some(link1),
            signed_at: late_time,
        },
        &key,
    )
    .unwrap();
    let cp = ledger
        .submit_checkpoint(&signed_cp, &world.roots, &world.km, late_time)
        .unwrap();
    assert!(cp.arrived_late);
    cp.verify_signatures(&key.public_key(), &world.roots)
        .unwrap();

    // Must use distinct countersignature payload type (not CHECKPOINT).
    let CheckpointStatus::Countersigned {
        ref ledger_countersignature,
        ..
    } = cp.status
    else {
        panic!("expected Countersigned status");
    };
    assert_eq!(
        ledger_countersignature.payload_type,
        LEDGER_COUNTERSIGNATURE_PAYLOAD_TYPE
    );

    // 1. Laundering `arrived_late` from true to false breaks countersignature verification.
    let mut laundered_late = cp.clone();
    laundered_late.arrived_late = false;
    assert!(matches!(
        laundered_late.verify_signatures(&key.public_key(), &world.roots),
        Err(LedgerError::InvalidCountersignature(_))
    ));

    // 2. Editing `received_at` breaks countersignature verification.
    let mut edited_received = cp.clone();
    edited_received.received_at = T0.plus(Duration::from_secs(5));
    assert!(matches!(
        edited_received.verify_signatures(&key.public_key(), &world.roots),
        Err(LedgerError::InvalidCountersignature(_))
    ));

    // 3. Backdating outer `countersigned_at` breaks countersignature verification.
    let mut backdated_cs = cp.clone();
    if let CheckpointStatus::Countersigned {
        countersigned_at, ..
    } = &mut backdated_cs.status
    {
        *countersigned_at = T0;
    }
    assert!(matches!(
        backdated_cs.verify_signatures(&key.public_key(), &world.roots),
        Err(LedgerError::InvalidCountersignature(_))
    ));

    // 4. Reusing the node's CHECKPOINT envelope as ledger_countersignature fails with WrongPayloadType.
    let mut cross_type = cp.clone();
    cross_type.status = CheckpointStatus::Countersigned {
        ledger_countersignature: cp.node_envelope.clone(),
        countersigned_at: late_time,
    };
    assert!(matches!(
        cross_type.verify_signatures(&key.public_key(), &world.roots),
        Err(LedgerError::WrongPayloadType)
    ));
}

#[test]
fn pending_checkpoint_distance_capacity_and_quarantine_prevent_permanent_wedge_cca_050() {
    let world = AuditTestWorld::new();
    let mut ledger = AuditLedger::with_limits(world.ledger_id.clone(), 4, 2, 10, 6);
    let (node_id, key, enrolled) = world.enrol_node("node-wedge", T0);
    ledger
        .register_node_chain(enrolled.chain, &world.roots, T0)
        .unwrap();

    // Append 3 genuine receipts.
    let mut prev_link = None;
    let mut tree = MerkleTree::new();
    for seq in 1_u64..=3 {
        let ts = T0.plus(Duration::from_secs(seq));
        let (r, link) = SignedReceipt::sign(
            sample_receipt_body(&node_id, seq, ts, None, None),
            prev_link,
            &key,
        )
        .unwrap();
        tree.push_leaf(&r.envelope.payload);
        ledger.append_receipt(&r, &world.roots, ts).unwrap();
        prev_link = Some(link);
    }

    // 1. A future pending checkpoint far ahead (tree_size = 3 + 5 = 8 > max_distance 4) is refused!
    let far_cp = SignedCheckpoint::sign(
        CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: node_id.clone(),
            pod_uid: Some(default_pod_uid()),
            checkpoint_seq: 1,
            tree_size: 8,
            merkle_root: Sha256Digest::from_bytes([0xAA; 32]),
            last_receipt_link_hash: Some(Sha256Digest::from_bytes([0xBB; 32])),
            signed_at: T0.plus(Duration::from_secs(4)),
        },
        &key,
    )
    .unwrap();
    assert!(matches!(
        ledger.submit_checkpoint(
            &far_cp,
            &world.roots,
            &world.km,
            T0.plus(Duration::from_secs(4)),
        ),
        Err(LedgerError::PendingCheckpointTooFarAhead {
            tree_size: 8,
            current_chain_len: 3,
            max_distance: 4,
            ..
        })
    ));

    // 2. Compromised/buggy node submits pending checkpoint at tree_size = 4 with a bogus root.
    let bogus_cp = SignedCheckpoint::sign(
        CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: node_id.clone(),
            pod_uid: Some(default_pod_uid()),
            checkpoint_seq: 1,
            tree_size: 4,
            merkle_root: Sha256Digest::from_bytes([0xDE; 32]),
            last_receipt_link_hash: Some(Sha256Digest::from_bytes([0xAD; 32])),
            signed_at: T0.plus(Duration::from_secs(5)),
        },
        &key,
    )
    .unwrap();
    let stored = ledger
        .submit_checkpoint(
            &bogus_cp,
            &world.roots,
            &world.km,
            T0.plus(Duration::from_secs(5)),
        )
        .unwrap();
    assert_eq!(stored.status, CheckpointStatus::PendingReceiptVerification);

    // Genuine receipt 4 fails against the bogus pending checkpoint.
    let (r4, link4) = SignedReceipt::sign(
        sample_receipt_body(&node_id, 4, T0.plus(Duration::from_secs(6)), None, None),
        prev_link,
        &key,
    )
    .unwrap();
    assert!(matches!(
        ledger.append_receipt(&r4, &world.roots, T0.plus(Duration::from_secs(6))),
        Err(LedgerError::CheckpointRootMismatch { tree_size: 4, .. })
    ));

    // Operator quarantines unverified pending checkpoints; genuine receipt 4 now appends cleanly!
    let quarantined = ledger.quarantine_pending_checkpoints(&node_id).unwrap();
    assert_eq!(quarantined.len(), 1);
    assert_eq!(quarantined[0].payload.checkpoint_seq, 1);

    ledger
        .append_receipt(&r4, &world.roots, T0.plus(Duration::from_secs(6)))
        .unwrap();
    tree.push_leaf(&r4.envelope.payload);
    assert_eq!(ledger.chain_len(&node_id), 4);

    // Monotonic checkpoint_seq advances cleanly to 2 and verifies via verify_stored_checkpoint.
    let good_cp = SignedCheckpoint::sign(
        CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: node_id.clone(),
            pod_uid: Some(default_pod_uid()),
            checkpoint_seq: 2,
            tree_size: 4,
            merkle_root: tree.root(),
            last_receipt_link_hash: Some(link4),
            signed_at: T0.plus(Duration::from_secs(7)),
        },
        &key,
    )
    .unwrap();
    ledger
        .submit_checkpoint(
            &good_cp,
            &world.roots,
            &world.km,
            T0.plus(Duration::from_secs(7)),
        )
        .unwrap();
    ledger
        .verify_stored_checkpoint(
            &NodeInstanceId::new(node_id.clone(), Some(default_pod_uid())),
            2,
            &world.roots,
        )
        .unwrap();

    // 3. Receipt capacity cap (6 receipts) refuses the 7th receipt with CapacityExceeded.
    let mut link = Some(link4);
    for seq in 5_u64..=6 {
        let ts = T0.plus(Duration::from_secs(seq + 3));
        let (r, next_link) = SignedReceipt::sign(
            sample_receipt_body(&node_id, seq, ts, None, None),
            link,
            &key,
        )
        .unwrap();
        ledger.append_receipt(&r, &world.roots, ts).unwrap();
        link = Some(next_link);
    }
    let (r7, _) = SignedReceipt::sign(
        sample_receipt_body(&node_id, 7, T0.plus(Duration::from_secs(10)), None, None),
        link,
        &key,
    )
    .unwrap();
    assert!(matches!(
        ledger.append_receipt(&r7, &world.roots, T0.plus(Duration::from_secs(10))),
        Err(LedgerError::CapacityExceeded {
            kind: "receipts",
            ..
        })
    ));
}
