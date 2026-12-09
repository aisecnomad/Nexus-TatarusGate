//! A receipt refused by the stream-order rules (`T-017`) changes nothing that a later honest
//! recovery depends on: the chain, the Merkle root, the gaps, the stored checkpoints and their
//! status, the quarantine list and the evidence pack. The honest receipts are then taken, and a
//! pending checkpoint over them is countersigned.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::time::Duration;

use common::{AuditTestWorld, T0, default_pod_uid, sample_receipt_body_for_pod};
use tatarus_audit_ledger::{
    AuditLedger, CHECKPOINT_SCHEMA, ChainGap, CheckpointPayload, CheckpointStatus,
    CountersignedCheckpoint, EvidencePack, GapStatus, LedgerError, MerkleTree, NodeInstanceId,
    SignedCheckpoint, SignedReceipt,
};
use tatarus_core::{PodUid, Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::SigningKey;

fn at(millis: u64) -> UnixMillis {
    T0.plus(Duration::from_millis(millis))
}

#[derive(Clone)]
struct Stream {
    node: SpiffeId,
    pod: Option<PodUid>,
    next_seq: u64,
    prev: Option<Sha256Digest>,
    tree: MerkleTree,
}

impl Stream {
    fn sign(&mut self, key: &SigningKey, timestamp: UnixMillis) -> SignedReceipt {
        let body = sample_receipt_body_for_pod(
            &self.node,
            self.pod.clone(),
            self.next_seq,
            timestamp,
            None,
            None,
        );
        let (receipt, link) = SignedReceipt::sign(body, self.prev, key).unwrap();
        self.next_seq = self.next_seq.saturating_add(1);
        self.prev = Some(link);
        self.tree.push_leaf(&receipt.envelope.payload);
        receipt
    }

    fn checkpoint(
        &self,
        key: &SigningKey,
        checkpoint_seq: u64,
        signed_at: UnixMillis,
    ) -> SignedCheckpoint {
        SignedCheckpoint::sign(
            CheckpointPayload {
                schema: CHECKPOINT_SCHEMA.to_owned(),
                node_id: self.node.clone(),
                pod_uid: self.pod.clone(),
                checkpoint_seq,
                tree_size: self.tree.len(),
                merkle_root: self.tree.root(),
                last_receipt_link_hash: self.prev,
                signed_at,
            },
            key,
        )
        .unwrap()
    }
}

type Snapshot = (
    u64,
    Option<Sha256Digest>,
    Vec<ChainGap>,
    Vec<CountersignedCheckpoint>,
    usize,
    EvidencePack,
);

fn snapshot(ledger: &AuditLedger, inst: &NodeInstanceId) -> Snapshot {
    (
        ledger.chain_len_for_instance(inst),
        ledger.current_merkle_root_for_instance(inst),
        ledger.gaps_for_instance(inst).to_vec(),
        ledger.checkpoints_for_instance(inst).to_vec(),
        ledger.quarantined_checkpoints_for_instance(inst).len(),
        ledger.export_evidence_pack(T0, at(1_000_000)),
    )
}

/// The node checkpoints its stream through its first successor receipt (pending at the ledger),
/// then a holder of the leaked retired key, and a sender of out-of-order timestamps, try
/// recoveries that the stream-order rules refuse. Nothing moves: chain, root, gaps, the pending
/// checkpoint and its status, the quarantine list and the evidence pack. The node's own spool
/// then closes the gap and the pending checkpoint is countersigned.
#[test]
fn refused_recoveries_change_nothing_a_later_honest_recovery_needs() {
    let world = AuditTestWorld::new();
    let pod = Some(default_pod_uid());
    let (node, key_a, enrolled_a) = world.enrol_node_pod("gw-t017-atomic", pod.clone(), T0);
    let inst = NodeInstanceId::new(node.clone(), pod.clone());
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    ledger
        .register_node_chain(enrolled_a.chain, &world.roots, T0)
        .unwrap();
    let mut stream = Stream {
        node: node.clone(),
        pod: pod.clone(),
        next_seq: 1,
        prev: None,
        tree: MerkleTree::new(),
    };
    let a1 = stream.sign(&key_a, at(1_000));
    ledger.append_receipt(&a1, &world.roots, at(1_000)).unwrap();
    ledger
        .mark_unflushed_disconnect_instance(&inst, at(2_000))
        .unwrap();

    let before_a2 = stream.clone();
    let a2 = stream.sign(&key_a, at(3_000));
    let (_, key_b, enrolled_b) = world.enrol_node_pod("gw-t017-atomic", pod.clone(), at(10_000));
    ledger
        .register_node_chain(enrolled_b.chain, &world.roots, at(10_000))
        .unwrap();
    let b3 = stream.sign(&key_b, at(11_000));
    let cp = stream.checkpoint(&key_b, 1, at(11_000));
    let stored = ledger
        .submit_checkpoint(&cp, &world.roots, &world.km, at(11_000))
        .unwrap();
    assert_eq!(stored.status, CheckpointStatus::PendingReceiptVerification);

    let before = snapshot(&ledger, &inst);

    // A time regression inside the batch.
    let mut bad = before_a2.clone();
    let x2 = bad.sign(&key_a, at(3_000));
    let x3 = bad.sign(&key_a, at(2_999));
    assert!(matches!(
        ledger.recover_spool_gap_instance(&inst, &[x2, x3], &world.roots, at(20_000)),
        Err(LedgerError::ReceiptTimestampRegression { seq: 3, .. })
    ));
    assert_eq!(snapshot(&ledger, &inst), before);

    // The leaked retired key after the successor, inside one batch.
    let mut bad = before_a2.clone();
    let y2 = bad.sign(&key_b, at(10_000));
    let y3 = bad.sign(&key_a, at(9_000));
    assert!(matches!(
        ledger.recover_spool_gap_instance(&inst, &[y2, y3], &world.roots, at(20_000)),
        Err(LedgerError::RetiredKeyAfterSuccessor { seq: 3, .. })
    ));
    assert_eq!(snapshot(&ledger, &inst), before);

    // The honest spool closes the gap; the pending checkpoint then verifies and is countersigned.
    let closed = ledger
        .recover_spool_gap_instance(&inst, &[a2, b3], &world.roots, at(20_000))
        .unwrap();
    assert!(matches!(
        closed.status,
        GapStatus::ClosedByVerifiedSpool {
            recovered_through_seq: 3,
            ..
        }
    ));
    assert_eq!(
        ledger
            .countersign_pending_checkpoints(&world.km, at(20_000))
            .unwrap(),
        1
    );
    assert!(matches!(
        ledger.checkpoints_for_instance(&inst)[0].status,
        CheckpointStatus::Countersigned { .. }
    ));
}

/// A live receipt refused by the stream-order rules leaves the Merkle tree, the pending checkpoint
/// that pins its position, and the stream as they were; the clamped receipt is then taken and
/// verifies the pending checkpoint.
#[test]
fn a_refused_live_receipt_leaves_the_tree_and_the_pending_checkpoint_untouched() {
    let world = AuditTestWorld::new();
    let pod = Some(default_pod_uid());
    let (node, key_a, enrolled_a) = world.enrol_node_pod("gw-t017-atomic-live", pod.clone(), T0);
    let inst = NodeInstanceId::new(node.clone(), pod.clone());
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    ledger
        .register_node_chain(enrolled_a.chain, &world.roots, T0)
        .unwrap();
    let mut stream = Stream {
        node: node.clone(),
        pod,
        next_seq: 1,
        prev: None,
        tree: MerkleTree::new(),
    };
    let a1 = stream.sign(&key_a, at(5_000));
    ledger.append_receipt(&a1, &world.roots, at(5_000)).unwrap();

    let mut regressing = stream.clone();
    let a2_bad = regressing.sign(&key_a, at(4_000));
    let a2 = stream.sign(&key_a, at(5_000));
    let cp = stream.checkpoint(&key_a, 1, at(5_000));
    ledger
        .submit_checkpoint(&cp, &world.roots, &world.km, at(5_000))
        .unwrap();
    let before = snapshot(&ledger, &inst);

    assert!(matches!(
        ledger.append_receipt(&a2_bad, &world.roots, at(6_000)),
        Err(LedgerError::ReceiptTimestampRegression { seq: 2, .. })
    ));
    assert_eq!(snapshot(&ledger, &inst), before);

    ledger.append_receipt(&a2, &world.roots, at(6_000)).unwrap();
    assert_eq!(
        ledger
            .countersign_pending_checkpoints(&world.km, at(6_000))
            .unwrap(),
        1
    );
}
