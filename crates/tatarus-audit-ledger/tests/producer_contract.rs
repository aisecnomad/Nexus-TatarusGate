//! The receipt producer contract (`T-017`, set out in the crate documentation), pinned by the
//! refusal a producer earns when it breaks a rule. Each test signs what a non-compliant producer
//! signs, shows the refusal and what it costs, and then shows the compliant receipt being taken:
//!
//! - stamp a receipt when it is sequenced, `max(now, last)`, not when its decision is made;
//! - once that stamp reaches the successor's `issued_at`, sign with the successor;
//! - once a newer key has signed, never sign with an older one.
//!
//! A refused receipt is already signed, and may already be spooled and covered by a checkpoint
//! the node sent. The ledger cannot skip a position, so the replica goes on only once the producer
//! re-signs from that position, after an operator sets aside any checkpoint that pinned it.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::time::Duration;

use common::{AuditTestWorld, T0, default_pod_uid, sample_receipt_body_for_pod, spiffe};
use tatarus_audit_ledger::{
    AuditLedger, CHECKPOINT_SCHEMA, CheckpointPayload, CheckpointStatus, GapStatus, LedgerError,
    MerkleTree, NodeInstanceId, SignedCheckpoint, SignedReceipt,
};
use tatarus_core::{PodUid, Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::SigningKey;

/// `T0` plus `millis` milliseconds: every instant in this file.
fn at(millis: u64) -> UnixMillis {
    T0.plus(Duration::from_millis(millis))
}

/// One replica's stream as its node signs it, with the Merkle tree its checkpoints commit to.
#[derive(Clone)]
struct Stream {
    node: SpiffeId,
    pod: Option<PodUid>,
    next_seq: u64,
    prev: Option<Sha256Digest>,
    tree: MerkleTree,
}

impl Stream {
    fn new(node: &SpiffeId, pod: Option<PodUid>) -> Self {
        Self {
            node: node.clone(),
            pod,
            next_seq: 1,
            prev: None,
            tree: MerkleTree::new(),
        }
    }

    /// Signs the stream's next receipt with `key`, stamped `timestamp`.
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

    /// Signs a checkpoint with `key` over everything the stream has signed so far.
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

/// One enrolled replica and the audit key it registered with.
struct Replica {
    world: AuditTestWorld,
    ledger: AuditLedger,
    node: SpiffeId,
    pod: Option<PodUid>,
    inst: NodeInstanceId,
    key_a: SigningKey,
}

fn enrol(sa: &str) -> Replica {
    let world = AuditTestWorld::new();
    let pod = Some(default_pod_uid());
    let (node, key_a, enrolled) = world.enrol_node_pod(sa, pod.clone(), T0);
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    ledger
        .register_node_chain(enrolled.chain, &world.roots, T0)
        .unwrap();
    Replica {
        inst: NodeInstanceId::new(node.clone(), pod.clone()),
        world,
        ledger,
        node,
        pod,
        key_a,
    }
}

/// Stamp at sequencing time, live. Two decisions are made at T0 + 2.001 s and T0 + 2.000 s, each
/// stamped when it was made, and the node's writer sequences them in the other order. The node's
/// checkpoint over them has already been sent. Live, the second receipt is refused. Re-stamped,
/// it no longer matches the node's own checkpoint, so it is taken only after an operator sets
/// that checkpoint aside, and the receipt first signed for that decision is never stored.
#[test]
fn a_live_receipt_must_be_stamped_when_it_is_sequenced() {
    let mut r = enrol("gw-contract-live");
    let mut s = Stream::new(&r.node, r.pod.clone());
    let a1 = s.sign(&r.key_a, at(1_000));
    r.ledger
        .append_receipt(&a1, &r.world.roots, at(1_000))
        .unwrap();
    let a2 = s.sign(&r.key_a, at(2_001));
    r.ledger
        .append_receipt(&a2, &r.world.roots, at(2_001))
        .unwrap();

    let before_a3 = s.clone();
    let a3 = s.sign(&r.key_a, at(2_000));
    let cp = s.checkpoint(&r.key_a, 1, at(2_500));
    let stored = r
        .ledger
        .submit_checkpoint(&cp, &r.world.roots, &r.world.km, at(2_500))
        .unwrap();
    assert_eq!(stored.status, CheckpointStatus::PendingReceiptVerification);

    assert_eq!(
        r.ledger.append_receipt(&a3, &r.world.roots, at(2_600)),
        Err(LedgerError::ReceiptTimestampRegression {
            node_id: r.node.clone(),
            seq: 3,
            previous: at(2_001),
            got: at(2_000),
        })
    );
    let mut restamped = before_a3;
    let a3_clamped = restamped.sign(&r.key_a, at(2_001));
    assert_eq!(
        r.ledger
            .append_receipt(&a3_clamped, &r.world.roots, at(2_600)),
        Err(LedgerError::CheckpointRootMismatch {
            node_id: r.node.clone(),
            tree_size: 3,
        })
    );
    r.ledger
        .quarantine_checkpoints(&r.inst, &[1], &spiffe("operator"), &r.world.km, at(3_000))
        .unwrap();
    r.ledger
        .append_receipt(&a3_clamped, &r.world.roots, at(3_000))
        .unwrap();
    assert_eq!(r.ledger.chain_len_for_instance(&r.inst), 3);
}

/// Stamp at sequencing time, spooled. The same reorder in a spool: the batch is refused, the gap
/// stays open, and every live receipt is refused until a recovery succeeds. The receipts before
/// the refused one recover as they are. The refused receipt never recovers as signed, so the
/// producer re-signs it and the rest of its spool, clamped, and that recovery is taken.
#[test]
fn a_spooled_receipt_must_be_stamped_when_it_is_sequenced() {
    let mut r = enrol("gw-contract-spool");
    let mut s = Stream::new(&r.node, r.pod.clone());
    let a1 = s.sign(&r.key_a, at(1_000));
    r.ledger
        .append_receipt(&a1, &r.world.roots, at(1_000))
        .unwrap();
    r.ledger
        .mark_unflushed_disconnect_instance(&r.inst, at(1_500))
        .unwrap();
    let a2 = s.sign(&r.key_a, at(2_001));
    let after_a2 = s.clone();
    let a3 = s.sign(&r.key_a, at(2_000));
    let a4 = s.sign(&r.key_a, at(3_000));

    assert!(matches!(
        r.ledger.recover_spool_gap_instance(
            &r.inst,
            &[a2.clone(), a3.clone(), a4.clone()],
            &r.world.roots,
            at(10_000)
        ),
        Err(LedgerError::ReceiptTimestampRegression { seq: 3, .. })
    ));
    assert_eq!(
        r.ledger.gaps_for_instance(&r.inst)[0].status,
        GapStatus::Open
    );
    assert_eq!(
        r.ledger.append_receipt(&a4, &r.world.roots, at(10_000)),
        Err(LedgerError::OpenGapBlocksLiveAppend(r.node.clone()))
    );

    r.ledger
        .recover_spool_gap_instance(&r.inst, &[a2], &r.world.roots, at(10_000))
        .unwrap();
    r.ledger
        .mark_unflushed_disconnect_instance(&r.inst, at(10_500))
        .unwrap();
    assert!(matches!(
        r.ledger
            .recover_spool_gap_instance(&r.inst, &[a3, a4], &r.world.roots, at(11_000)),
        Err(LedgerError::ReceiptTimestampRegression { seq: 3, .. })
    ));
    assert_eq!(r.ledger.chain_len_for_instance(&r.inst), 2);

    let mut resigned = after_a2;
    let a3 = resigned.sign(&r.key_a, at(2_001));
    let a4 = resigned.sign(&r.key_a, at(3_000));
    r.ledger
        .recover_spool_gap_instance(&r.inst, &[a3, a4], &r.world.roots, at(11_000))
        .unwrap();
    assert_eq!(r.ledger.chain_len_for_instance(&r.inst), 4);
}

/// Sign with the successor once the stamp reaches its `issued_at`. A node clock 50 ms ahead
/// (inside `MAX_RECEIPT_CLOCK_SKEW`) stamps A's last live receipt at T0 + 9.050 s, and the
/// rotation is certified at T0 + 9.040 s. The clock is corrected, and the next decision, made at
/// T0 + 9.020 s, is signed with A, the key of that moment. Unclamped, it goes back in time;
/// clamped to T0 + 9.050 s, it falls after A's retirement. Neither is taken. The clamped stamp
/// has reached B's `issued_at`, so the receipt must be signed with B, and that is taken.
#[test]
fn once_the_stamp_reaches_the_successors_issue_time_the_successor_must_sign() {
    let mut r = enrol("gw-contract-skew");
    let mut s = Stream::new(&r.node, r.pod.clone());
    let a1 = s.sign(&r.key_a, at(9_050));
    r.ledger
        .append_receipt(&a1, &r.world.roots, at(9_000))
        .unwrap();

    let (_, key_b, enrolled_b) =
        r.world
            .enrol_node_pod("gw-contract-skew", r.pod.clone(), at(9_040));
    r.ledger
        .register_node_chain(enrolled_b.chain, &r.world.roots, at(9_040))
        .unwrap();
    r.ledger
        .mark_unflushed_disconnect_instance(&r.inst, at(9_100))
        .unwrap();

    let mut unclamped = s.clone();
    let a2 = unclamped.sign(&r.key_a, at(9_020));
    assert_eq!(
        r.ledger
            .recover_spool_gap_instance(&r.inst, &[a2], &r.world.roots, at(20_000)),
        Err(LedgerError::ReceiptTimestampRegression {
            node_id: r.node.clone(),
            seq: 2,
            previous: at(9_050),
            got: at(9_020),
        })
    );
    let mut clamped = s.clone();
    let a2 = clamped.sign(&r.key_a, at(9_050));
    assert!(matches!(
        r.ledger.recover_spool_gap_instance(&r.inst, &[a2], &r.world.roots, at(20_000)),
        Err(LedgerError::InvalidSignature(why)) if why.contains("validity window")
    ));
    let b2 = s.sign(&key_b, at(9_050));
    r.ledger
        .recover_spool_gap_instance(&r.inst, &[b2], &r.world.roots, at(20_000))
        .unwrap();
}

/// Never sign with an older key once a newer one has signed. The producer signs each receipt with
/// the key that was active when its decision was made: decision X at T0 + 9.999 s (key A) is
/// written after decision Y at T0 + 10.001 s (key B, certified at T0 + 10 s). The spool
/// `[B@10.001, A@9.999]` is refused whole. Signed with B at the clamped stamp, the same two
/// receipts are taken.
#[test]
fn once_a_newer_key_has_signed_no_older_key_may_sign() {
    let mut r = enrol("gw-contract-switch");
    let mut s = Stream::new(&r.node, r.pod.clone());
    let a1 = s.sign(&r.key_a, at(1_000));
    r.ledger
        .append_receipt(&a1, &r.world.roots, at(1_000))
        .unwrap();
    r.ledger
        .mark_unflushed_disconnect_instance(&r.inst, at(2_000))
        .unwrap();
    let (_, key_b, enrolled_b) =
        r.world
            .enrol_node_pod("gw-contract-switch", r.pod.clone(), at(10_000));
    r.ledger
        .register_node_chain(enrolled_b.chain, &r.world.roots, at(10_000))
        .unwrap();

    let before = s.clone();
    let y2 = s.sign(&key_b, at(10_001));
    let x3 = s.sign(&r.key_a, at(9_999));
    assert_eq!(
        r.ledger
            .recover_spool_gap_instance(&r.inst, &[y2, x3], &r.world.roots, at(20_000)),
        Err(LedgerError::RetiredKeyAfterSuccessor {
            node_id: r.node.clone(),
            seq: 3,
        })
    );
    let mut s = before;
    let y2 = s.sign(&key_b, at(10_001));
    let x3 = s.sign(&key_b, at(10_001));
    r.ledger
        .recover_spool_gap_instance(&r.inst, &[y2, x3], &r.world.roots, at(20_000))
        .unwrap();
}
