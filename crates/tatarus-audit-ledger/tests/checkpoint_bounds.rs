//! What one replica may hold in the Audit Ledger is bounded, a checkpoint may run only so far
//! ahead of the receipts the ledger has stored, and an operator can set aside a checkpoint whose
//! receipts never verified without losing it as evidence (ledger finding `CCA-050`, extending
//! `NTG-SWARM-031` and `AG-AUD-038`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::time::Duration;

use common::{AuditTestWorld, T0, default_pod_uid, sample_receipt_body, spiffe};
use tatarus_audit_ledger::{
    AuditLedger, CHECKPOINT_SCHEMA, CheckpointPayload, CheckpointStatus, GapStatus,
    LEDGER_QUARANTINE_PAYLOAD_TYPE, LedgerError, MerkleTree, NodeInstanceId, QuarantineRefusal,
    ReplicaLimits, SignedCheckpoint, SignedReceipt,
};
use tatarus_core::limits::audit::{CHECKPOINT_INTERVAL, CHECKPOINT_LAG_ALERT};
use tatarus_core::{Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::{KeyManagerError, SigningKey, sha256};

/// The operator every order in this file is attributed to.
fn operator() -> SpiffeId {
    spiffe("audit-operator")
}

/// A node-signed checkpoint beside the payload it signed.
struct Signed {
    signed: SignedCheckpoint,
    payload: CheckpointPayload,
}

/// One enrolled replica with the receipts it has signed, whether or not the ledger holds them.
struct Node {
    id: SpiffeId,
    key: SigningKey,
    instance: NodeInstanceId,
    /// Receipts `1..=n` with their link hashes, signed in one chain.
    receipts: Vec<(SignedReceipt, Sha256Digest)>,
    checkpoint_seq: u64,
}

impl Node {
    fn enrol(world: &AuditTestWorld, ledger: &mut AuditLedger, sa: &str, signed: u64) -> Self {
        let (id, key, enrolled) = world.enrol_node(sa, T0);
        ledger
            .register_node_chain(enrolled.chain, &world.roots, T0)
            .unwrap();
        let mut receipts = Vec::new();
        let mut prev = None;
        for seq in 1..=signed {
            let (receipt, link) = SignedReceipt::sign(
                sample_receipt_body(&id, seq, at(seq), None, None),
                prev,
                &key,
            )
            .unwrap();
            prev = Some(link);
            receipts.push((receipt, link));
        }
        let instance = NodeInstanceId {
            node_id: id.clone(),
            pod_uid: Some(default_pod_uid()),
        };
        Self {
            id,
            key,
            instance,
            receipts,
            checkpoint_seq: 0,
        }
    }

    fn append(
        &self,
        ledger: &mut AuditLedger,
        world: &AuditTestWorld,
        seq: u64,
    ) -> Result<(), LedgerError> {
        let (receipt, _) = &self.receipts[usize::try_from(seq.checked_sub(1).unwrap()).unwrap()];
        ledger
            .append_receipt(receipt, &world.roots, at(seq))
            .map(|_| ())
    }

    /// The root and link of the node's own chain at `tree_size`.
    fn truth_at(&self, tree_size: u64) -> (Sha256Digest, Option<Sha256Digest>) {
        let mut tree = MerkleTree::new();
        let mut link = None;
        for (receipt, receipt_link) in self
            .receipts
            .iter()
            .take(usize::try_from(tree_size).unwrap())
        {
            tree.push_leaf(&receipt.envelope.payload);
            link = Some(*receipt_link);
        }
        (tree.root(), link)
    }

    /// Signs the node's next checkpoint, with the given `tree_size`, root and link.
    fn checkpoint(
        &mut self,
        tree_size: u64,
        merkle_root: Sha256Digest,
        last_receipt_link_hash: Option<Sha256Digest>,
        signed_at: UnixMillis,
    ) -> Signed {
        self.checkpoint_seq = self.checkpoint_seq.saturating_add(1);
        let payload = CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: self.id.clone(),
            pod_uid: Some(default_pod_uid()),
            checkpoint_seq: self.checkpoint_seq,
            tree_size,
            merkle_root,
            last_receipt_link_hash,
            signed_at,
        };
        let signed = SignedCheckpoint::sign(payload.clone(), &self.key).unwrap();
        Signed { signed, payload }
    }

    /// Signs the node's next checkpoint over its true chain at `tree_size`.
    fn honest_checkpoint(&mut self, tree_size: u64, signed_at: UnixMillis) -> Signed {
        let (root, link) = self.truth_at(tree_size);
        self.checkpoint(tree_size, root, link, signed_at)
    }
}

fn at(seconds: u64) -> UnixMillis {
    T0.plus(Duration::from_secs(seconds))
}

fn limits(
    max_receipts: usize,
    max_checkpoints: usize,
    max_pending_checkpoints: usize,
    max_pending_distance: u64,
) -> ReplicaLimits {
    ReplicaLimits::new(
        max_receipts,
        max_checkpoints,
        max_pending_checkpoints,
        max_pending_distance,
    )
    .unwrap()
}

/// The finding's own regression: three receipts, then a node-signed checkpoint at `tree_size`
/// 4 with a root the chain will never produce. On `main` that checkpoint refuses receipt 4 for
/// good and no later checkpoint can be smaller, so the replica is wedged. Now the refusal still
/// stands (the checkpoint left the node first, so the receipt is the suspect), the operator sets
/// the checkpoint aside with its evidence intact, receipt 4 appends, the node's numbering is
/// kept, and the next honest checkpoint is countersigned.
#[test]
fn a_pending_checkpoint_with_a_wrong_root_is_set_aside_and_receipt_four_still_appends() {
    let world = AuditTestWorld::new();
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    let mut node = Node::enrol(&world, &mut ledger, "gateway-a", 6);
    for seq in 1..=3 {
        node.append(&mut ledger, &world, seq).unwrap();
    }

    let (_, true_link_4) = node.truth_at(4);
    let wrong = node.checkpoint(4, sha256(b"a root the chain never had"), true_link_4, at(4));
    let stored = ledger
        .submit_checkpoint(&wrong.signed, &world.roots, &world.km, at(4))
        .unwrap();
    assert_eq!(stored.status, CheckpointStatus::PendingReceiptVerification);

    // The pinned receipt is refused, and the chain does not move.
    assert_eq!(
        node.append(&mut ledger, &world, 4),
        Err(LedgerError::CheckpointRootMismatch {
            node_id: node.id.clone(),
            tree_size: 4,
        })
    );
    assert_eq!(ledger.chain_len_for_instance(&node.instance), 3);
    // No later checkpoint can undo it on its own: the node cannot shrink its tree, and its honest
    // checkpoint at the same size disagrees with the stored one.
    let honest_same_size = node.honest_checkpoint(4, at(5));
    assert!(matches!(
        ledger.submit_checkpoint(&honest_same_size.signed, &world.roots, &world.km, at(5)),
        Err(LedgerError::SplitViewDetected { tree_size: 4, .. })
    ));
    node.checkpoint_seq = node.checkpoint_seq.saturating_sub(1);

    // The operator looks and names the unverifiable checkpoint; the ledger signs the order.
    let set_aside = ledger
        .quarantine_checkpoints(&node.instance, &[1], &operator(), &world.km, at(6))
        .unwrap();
    assert_eq!(set_aside.len(), 1);
    assert_eq!(set_aside[0].checkpoint, stored);
    assert_eq!(set_aside[0].chain_len_at_quarantine, 3);
    assert_eq!(set_aside[0].operator, operator());
    assert_eq!(set_aside[0].quarantined_at, at(6));
    assert_eq!(set_aside[0].instance_id(), node.instance);
    assert_eq!(
        set_aside[0].ledger_statement.payload_type,
        LEDGER_QUARANTINE_PAYLOAD_TYPE
    );
    set_aside[0].verify_statement(&world.roots).unwrap();
    assert!(ledger.checkpoints_for_instance(&node.instance).is_empty());
    assert_eq!(
        ledger.quarantined_checkpoints_for_instance(&node.instance),
        set_aside.as_slice()
    );
    // Naming it again is refused by name, and changes nothing.
    assert_eq!(
        ledger.quarantine_checkpoints(&node.instance, &[1], &operator(), &world.km, at(6)),
        Err(LedgerError::CheckpointNotQuarantinable {
            node_id: node.id.clone(),
            checkpoint_seq: 1,
            reason: QuarantineRefusal::AlreadySetAside,
        })
    );

    // Receipt 4 now appends on the hash chain alone, and the chain goes on.
    node.append(&mut ledger, &world, 4).unwrap();
    node.append(&mut ledger, &world, 5).unwrap();
    assert_eq!(ledger.chain_len_for_instance(&node.instance), 5);

    // The set-aside checkpoint keeps its place in the node's numbering: a checkpoint that reuses
    // `checkpoint_seq` 1 is refused, and the node's honest `checkpoint_seq` 2 is countersigned.
    let reused_seq = SignedCheckpoint::sign(
        CheckpointPayload {
            checkpoint_seq: 1,
            ..honest_same_size.payload.clone()
        },
        &node.key,
    )
    .unwrap();
    assert_eq!(
        ledger.submit_checkpoint(&reused_seq, &world.roots, &world.km, at(7)),
        Err(LedgerError::InvalidCheckpointSequence {
            expected: 2,
            got: 1,
        })
    );
    let honest = node.honest_checkpoint(5, at(7));
    assert_eq!(honest.payload.checkpoint_seq, 2);
    let record = ledger
        .submit_checkpoint(&honest.signed, &world.roots, &world.km, at(7))
        .unwrap();
    assert!(matches!(
        record.status,
        CheckpointStatus::Countersigned { .. }
    ));
    ledger
        .verify_stored_checkpoint(&node.instance, 2, &world.roots)
        .unwrap();
    assert!(matches!(
        ledger.verify_stored_checkpoint(&node.instance, 1, &world.roots),
        Err(LedgerError::InvalidCheckpointSequence { got: 1, .. })
    ));

    // The evidence pack carries the set-aside checkpoint beside the chain it could not pin. It
    // is listed by the instant the ledger received it, as stored checkpoints are: a window that
    // holds its arrival shows it whether or not it also holds the order, and a window that
    // closes before it arrived does not.
    let pack = ledger.export_evidence_pack(T0, at(10));
    assert_eq!(pack.quarantined_checkpoints, set_aside);
    assert_eq!(pack.checkpoints_by_instance[&node.instance].len(), 1);
    assert_eq!(
        ledger
            .export_evidence_pack(T0, at(5))
            .quarantined_checkpoints,
        set_aside
    );
    assert_eq!(
        ledger
            .export_evidence_pack(at(4), at(4))
            .quarantined_checkpoints,
        set_aside
    );
    assert!(
        ledger
            .export_evidence_pack(T0, at(3))
            .quarantined_checkpoints
            .is_empty()
    );
    assert!(
        ledger
            .export_evidence_pack(at(5), at(10))
            .quarantined_checkpoints
            .is_empty()
    );
    let json = serde_json::to_value(&pack.quarantined_checkpoints).unwrap();
    assert_eq!(json.as_array().unwrap().len(), 1);
    assert_eq!(json[0]["chain_len_at_quarantine"], serde_json::json!(3));
    assert_eq!(
        json[0]["operator"],
        serde_json::json!(operator().to_string())
    );
    assert_eq!(
        json[0]["ledger_statement"]["payloadType"],
        serde_json::json!(LEDGER_QUARANTINE_PAYLOAD_TYPE)
    );
    assert_eq!(
        json[0]["checkpoint"]["status"],
        serde_json::to_value(&CheckpointStatus::PendingReceiptVerification).unwrap()
    );

    // Verified checkpoints are never set aside, and the lag clock still rests on the last
    // verified checkpoint, never on one that was set aside.
    assert_eq!(
        ledger.quarantine_checkpoints(&node.instance, &[2], &operator(), &world.km, at(8)),
        Err(LedgerError::CheckpointNotQuarantinable {
            node_id: node.id.clone(),
            checkpoint_seq: 2,
            reason: QuarantineRefusal::Verified,
        })
    );
    assert_eq!(ledger.checkpoints_for_instance(&node.instance).len(), 1);
    assert!(
        ledger
            .evaluate_checkpoint_lag(at(7).plus(CHECKPOINT_LAG_ALERT))
            .is_empty()
    );
    assert_eq!(
        ledger
            .evaluate_checkpoint_lag(at(8).plus(CHECKPOINT_LAG_ALERT))
            .len(),
        1
    );
}

/// A set-aside checkpoint no longer pins a spool recovery either: the gap closes on the hash
/// chain and on the checkpoints that remain.
#[test]
fn quarantine_frees_a_spool_recovery_the_pending_checkpoint_blocked() {
    let world = AuditTestWorld::new();
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    let mut node = Node::enrol(&world, &mut ledger, "gateway-b", 4);
    node.append(&mut ledger, &world, 1).unwrap();
    node.append(&mut ledger, &world, 2).unwrap();
    let honest_2 = node.honest_checkpoint(2, at(2));
    ledger
        .submit_checkpoint(&honest_2.signed, &world.roots, &world.km, at(2))
        .unwrap();

    let (_, link_4) = node.truth_at(4);
    let wrong = node.checkpoint(4, sha256(b"not the root of receipts 1..4"), link_4, at(3));
    ledger
        .submit_checkpoint(&wrong.signed, &world.roots, &world.km, at(3))
        .unwrap();
    ledger
        .mark_unflushed_disconnect_instance(&node.instance, at(4))
        .unwrap();

    let spool: Vec<SignedReceipt> = node.receipts[2..4].iter().map(|(r, _)| r.clone()).collect();
    assert!(matches!(
        ledger.recover_spool_gap_instance(&node.instance, &spool, &world.roots, at(5)),
        Err(LedgerError::CheckpointRootMismatch { tree_size: 4, .. })
    ));
    assert_eq!(
        ledger.gaps_for_instance(&node.instance)[0].status,
        GapStatus::Open
    );

    let set_aside = ledger
        .quarantine_checkpoints(&node.instance, &[2], &operator(), &world.km, at(6))
        .unwrap();
    assert_eq!(set_aside.len(), 1);
    assert_eq!(set_aside[0].checkpoint.payload.checkpoint_seq, 2);
    // The verified checkpoint at size 2 stays and still pins the recovered prefix.
    assert_eq!(ledger.checkpoints_for_instance(&node.instance).len(), 1);

    let closed = ledger
        .recover_spool_gap_instance(&node.instance, &spool, &world.roots, at(7))
        .unwrap();
    assert!(matches!(
        closed.status,
        GapStatus::ClosedByVerifiedSpool {
            recovered_through_seq: 4,
            ..
        }
    ));
    assert_eq!(ledger.chain_len_for_instance(&node.instance), 4);
}

/// A checkpoint may claim only so many receipts the ledger has not stored, and only so many
/// checkpoints may wait for their receipts at one time. Both refusals leave the chain and the
/// numbering untouched, so the node resends the same checkpoint once the receipts have landed.
#[test]
fn a_checkpoint_may_run_only_so_far_ahead_and_only_so_many_may_wait() {
    let world = AuditTestWorld::new();
    let mut ledger =
        AuditLedger::with_limits(world.ledger_id.clone(), limits(1 << 10, 1 << 10, 1, 2));
    assert_eq!(ledger.limits().max_pending_distance(), 2);
    assert_eq!(ledger.limits().max_pending_checkpoints(), 1);
    let mut node = Node::enrol(&world, &mut ledger, "gateway-c", 6);
    node.append(&mut ledger, &world, 1).unwrap();

    // Four receipts ahead of one stored is too far; the honest checkpoint is refused unstored.
    let far = node.honest_checkpoint(5, at(2));
    assert_eq!(
        ledger.submit_checkpoint(&far.signed, &world.roots, &world.km, at(2)),
        Err(LedgerError::CheckpointTooFarAhead {
            node_id: node.id.clone(),
            tree_size: 5,
            chain_len: 1,
            max_ahead: 2,
        })
    );
    assert!(ledger.checkpoints_for_instance(&node.instance).is_empty());
    node.checkpoint_seq = node.checkpoint_seq.saturating_sub(1);

    // Two ahead is within the bound and waits for its receipts.
    let near = node.honest_checkpoint(3, at(2));
    let pending = ledger
        .submit_checkpoint(&near.signed, &world.roots, &world.km, at(2))
        .unwrap();
    assert_eq!(pending.status, CheckpointStatus::PendingReceiptVerification);

    // A second checkpoint that also waits for receipts is one too many, whatever its size.
    let second = node.honest_checkpoint(3, at(3));
    assert_eq!(
        ledger.submit_checkpoint(&second.signed, &world.roots, &world.km, at(3)),
        Err(LedgerError::TooManyPendingCheckpoints {
            node_id: node.id.clone(),
            pending: 1,
        })
    );
    assert_eq!(ledger.checkpoints_for_instance(&node.instance).len(), 1);

    // Once the receipts land and the first is verified, the same checkpoint is taken.
    node.append(&mut ledger, &world, 2).unwrap();
    node.append(&mut ledger, &world, 3).unwrap();
    assert_eq!(
        ledger
            .countersign_pending_checkpoints(&world.km, at(4))
            .unwrap(),
        1
    );
    let record = ledger
        .submit_checkpoint(&second.signed, &world.roots, &world.km, at(4))
        .unwrap();
    assert!(matches!(
        record.status,
        CheckpointStatus::Countersigned { .. }
    ));
    assert_eq!(record.payload.checkpoint_seq, 2);

    // A ledger that holds no checkpoint unverified refuses every one that runs ahead and takes
    // every one it can check.
    let mut strict = AuditLedger::with_limits(
        world.ledger_id.clone(),
        limits(1 << 10, 1 << 10, 0, 1 << 16),
    );
    let mut node_d = Node::enrol(&world, &mut strict, "gateway-d", 2);
    node_d.append(&mut strict, &world, 1).unwrap();
    let ahead = node_d.honest_checkpoint(2, at(2));
    assert_eq!(
        strict.submit_checkpoint(&ahead.signed, &world.roots, &world.km, at(2)),
        Err(LedgerError::TooManyPendingCheckpoints {
            node_id: node_d.id.clone(),
            pending: 0,
        })
    );
    node_d.append(&mut strict, &world, 2).unwrap();
    assert!(matches!(
        strict
            .submit_checkpoint(&ahead.signed, &world.roots, &world.km, at(3))
            .unwrap()
            .status,
        CheckpointStatus::Countersigned { .. }
    ));
}

/// Receipts and checkpoints are counted per replica, quarantined checkpoints included, and a
/// spool recovery that would overflow the receipt capacity is refused whole with the gap open.
#[test]
fn receipts_and_checkpoints_are_capped_per_replica_and_the_cap_counts_what_was_set_aside() {
    let world = AuditTestWorld::new();
    let mut ledger = AuditLedger::with_limits(world.ledger_id.clone(), limits(3, 2, 3, 1 << 16));
    let mut node = Node::enrol(&world, &mut ledger, "gateway-e", 5);
    for seq in 1..=3 {
        node.append(&mut ledger, &world, seq).unwrap();
    }
    assert_eq!(
        node.append(&mut ledger, &world, 4),
        Err(LedgerError::ReceiptCapacityExhausted {
            node_id: node.id.clone(),
            capacity: 3,
        })
    );
    assert_eq!(ledger.chain_len_for_instance(&node.instance), 3);

    // Another replica is held to its own count and is not starved by the first.
    let other = Node::enrol(&world, &mut ledger, "gateway-f", 1);
    other.append(&mut ledger, &world, 1).unwrap();

    // Two checkpoints fill the replica's checkpoint capacity; the third is refused unstored.
    let first = node.honest_checkpoint(3, at(4));
    ledger
        .submit_checkpoint(&first.signed, &world.roots, &world.km, at(4))
        .unwrap();
    let (_, link_5) = node.truth_at(5);
    let wrong = node.checkpoint(5, sha256(b"a root receipts 1..5 never had"), link_5, at(5));
    ledger
        .submit_checkpoint(&wrong.signed, &world.roots, &world.km, at(5))
        .unwrap();
    let third = node.honest_checkpoint(3, at(6));
    assert_eq!(
        ledger.submit_checkpoint(&third.signed, &world.roots, &world.km, at(6)),
        Err(LedgerError::CheckpointCapacityExhausted {
            node_id: node.id.clone(),
            capacity: 2,
        })
    );
    // Setting the wrong one aside frees no room: the evidence is still held for the replica.
    assert_eq!(
        ledger
            .quarantine_checkpoints(&node.instance, &[2], &operator(), &world.km, at(6))
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        ledger.submit_checkpoint(&third.signed, &world.roots, &world.km, at(6)),
        Err(LedgerError::CheckpointCapacityExhausted {
            node_id: node.id.clone(),
            capacity: 2,
        })
    );
    assert_eq!(ledger.checkpoints_for_instance(&node.instance).len(), 1);
    assert_eq!(
        ledger
            .quarantined_checkpoints_for_instance(&node.instance)
            .len(),
        1
    );

    // A spool recovery is measured against the capacity before anything changes.
    let mut spooling = AuditLedger::with_limits(world.ledger_id.clone(), limits(3, 2, 3, 1 << 16));
    let node_g = Node::enrol(&world, &mut spooling, "gateway-g", 4);
    node_g.append(&mut spooling, &world, 1).unwrap();
    node_g.append(&mut spooling, &world, 2).unwrap();
    spooling
        .mark_unflushed_disconnect_instance(&node_g.instance, at(3))
        .unwrap();
    let spool: Vec<SignedReceipt> = node_g.receipts[2..4]
        .iter()
        .map(|(r, _)| r.clone())
        .collect();
    assert_eq!(
        spooling.recover_spool_gap_instance(&node_g.instance, &spool, &world.roots, at(4)),
        Err(LedgerError::ReceiptCapacityExhausted {
            node_id: node_g.id.clone(),
            capacity: 3,
        })
    );
    assert_eq!(spooling.chain_len_for_instance(&node_g.instance), 2);
    assert_eq!(
        spooling.gaps_for_instance(&node_g.instance)[0].status,
        GapStatus::Open
    );
    let closed = spooling
        .recover_spool_gap_instance(&node_g.instance, &spool[..1], &world.roots, at(5))
        .unwrap();
    assert!(matches!(
        closed.status,
        GapStatus::ClosedByVerifiedSpool {
            recovered_through_seq: 3,
            ..
        }
    ));
}

/// A pending checkpoint whose receipts have all landed waits for nothing but the next
/// countersigning pass: it does not count against the number that may await receipts, and an
/// operator cannot set it aside, because the ledger can verify it.
#[test]
fn a_checkpoint_whose_receipts_have_landed_waits_for_nothing_and_is_not_set_aside() {
    let world = AuditTestWorld::new();
    let mut ledger = AuditLedger::with_limits(
        world.ledger_id.clone(),
        limits(1 << 10, 1 << 10, 1, 1 << 16),
    );
    let mut node = Node::enrol(&world, &mut ledger, "gateway-h", 6);
    for seq in 1..=3 {
        node.append(&mut ledger, &world, seq).unwrap();
    }

    // One ahead: it waits, and it is the one checkpoint that may.
    let four = node.honest_checkpoint(4, at(4));
    assert_eq!(
        ledger
            .submit_checkpoint(&four.signed, &world.roots, &world.km, at(4))
            .unwrap()
            .status,
        CheckpointStatus::PendingReceiptVerification
    );
    // Its receipt lands and matches. The checkpoint is still recorded as pending until the next
    // countersigning pass, but it claims nothing the ledger lacks.
    node.append(&mut ledger, &world, 4).unwrap();
    assert_eq!(ledger.chain_len_for_instance(&node.instance), 4);
    assert_eq!(
        ledger.checkpoints_for_instance(&node.instance)[0].status,
        CheckpointStatus::PendingReceiptVerification
    );

    // So the next honest checkpoint that runs ahead is not one too many...
    let five = node.honest_checkpoint(5, at(5));
    assert_eq!(
        ledger
            .submit_checkpoint(&five.signed, &world.roots, &world.km, at(5))
            .unwrap()
            .status,
        CheckpointStatus::PendingReceiptVerification
    );
    // ...and the matched one cannot be set aside: the ledger verifies it instead.
    assert_eq!(
        ledger.quarantine_checkpoints(&node.instance, &[1], &operator(), &world.km, at(6)),
        Err(LedgerError::CheckpointNotQuarantinable {
            node_id: node.id.clone(),
            checkpoint_seq: 1,
            reason: QuarantineRefusal::ReceiptsHeld,
        })
    );
    assert_eq!(ledger.checkpoints_for_instance(&node.instance).len(), 2);
    assert_eq!(
        ledger
            .countersign_pending_checkpoints(&world.km, at(6))
            .unwrap(),
        1
    );
    assert!(matches!(
        ledger.checkpoints_for_instance(&node.instance)[0].status,
        CheckpointStatus::Countersigned { .. }
    ));
    node.append(&mut ledger, &world, 5).unwrap();
    assert_eq!(
        ledger
            .countersign_pending_checkpoints(&world.km, at(7))
            .unwrap(),
        1
    );
    assert!(
        ledger
            .quarantined_checkpoints_for_instance(&node.instance)
            .is_empty()
    );
}

/// An order to set checkpoints aside names them, is attributed to an operator, is signed by the
/// ledger before anything moves, and is refused whole, changing nothing, when it names a
/// checkpoint the ledger will not set aside or when the ledger cannot sign.
#[test]
fn an_order_names_its_checkpoints_and_is_refused_whole_when_one_cannot_be_set_aside() {
    let world = AuditTestWorld::new();
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    let mut node = Node::enrol(&world, &mut ledger, "gateway-i", 6);
    for seq in 1..=3 {
        node.append(&mut ledger, &world, seq).unwrap();
    }
    let verified = node.honest_checkpoint(3, at(3));
    assert!(matches!(
        ledger
            .submit_checkpoint(&verified.signed, &world.roots, &world.km, at(3))
            .unwrap()
            .status,
        CheckpointStatus::Countersigned { .. }
    ));
    let (_, link_4) = node.truth_at(4);
    let wrong = node.checkpoint(4, sha256(b"not the root"), link_4, at(4));
    ledger
        .submit_checkpoint(&wrong.signed, &world.roots, &world.km, at(4))
        .unwrap();
    let refused = |checkpoint_seq: u64, reason: QuarantineRefusal| {
        Err(LedgerError::CheckpointNotQuarantinable {
            node_id: node.id.clone(),
            checkpoint_seq,
            reason,
        })
    };

    // Nothing named, a number the replica never used, a verified checkpoint beside a pending
    // one, and an order dated before the checkpoint arrived: each is refused and moves nothing.
    assert_eq!(
        ledger.quarantine_checkpoints(&node.instance, &[], &operator(), &world.km, at(5)),
        Err(LedgerError::EmptyQuarantineOrder)
    );
    assert_eq!(
        ledger.quarantine_checkpoints(&node.instance, &[99], &operator(), &world.km, at(5)),
        refused(99, QuarantineRefusal::NotStored)
    );
    assert_eq!(
        ledger.quarantine_checkpoints(&node.instance, &[2, 1], &operator(), &world.km, at(5)),
        refused(1, QuarantineRefusal::Verified)
    );
    assert_eq!(
        ledger.quarantine_checkpoints(&node.instance, &[2], &operator(), &world.km, at(3)),
        refused(2, QuarantineRefusal::PrecedesReceipt)
    );
    // An order the ledger cannot sign does not happen.
    world.km.set_unavailable(true);
    assert_eq!(
        ledger.quarantine_checkpoints(&node.instance, &[2], &operator(), &world.km, at(5)),
        Err(LedgerError::KeyManager(KeyManagerError::Unavailable))
    );
    world.km.set_unavailable(false);
    assert_eq!(ledger.checkpoints_for_instance(&node.instance).len(), 2);
    assert!(
        ledger
            .quarantined_checkpoints_for_instance(&node.instance)
            .is_empty()
    );
    assert_eq!(
        node.append(&mut ledger, &world, 4),
        Err(LedgerError::CheckpointRootMismatch {
            node_id: node.id.clone(),
            tree_size: 4,
        })
    );

    // The order that names only the pending checkpoint is signed and taken.
    let set_aside = ledger
        .quarantine_checkpoints(&node.instance, &[2], &operator(), &world.km, at(5))
        .unwrap();
    assert_eq!(set_aside.len(), 1);
    assert_eq!(set_aside[0].checkpoint.payload.checkpoint_seq, 2);
    assert_eq!(set_aside[0].operator, operator());
    set_aside[0].verify_statement(&world.roots).unwrap();
    assert_eq!(ledger.checkpoints_for_instance(&node.instance).len(), 1);
    node.append(&mut ledger, &world, 4).unwrap();

    // The signed statement binds the record: a holder cannot move it to another operator,
    // another instant or another chain length.
    let mut forged = set_aside[0].clone();
    forged.operator = spiffe("someone-else");
    assert!(matches!(
        forged.verify_statement(&world.roots),
        Err(LedgerError::InvalidQuarantineStatement(_))
    ));
    let mut forged = set_aside[0].clone();
    forged.quarantined_at = at(9);
    assert!(matches!(
        forged.verify_statement(&world.roots),
        Err(LedgerError::InvalidQuarantineStatement(_))
    ));
    let mut forged = set_aside[0].clone();
    forged.chain_len_at_quarantine = 0;
    assert!(matches!(
        forged.verify_statement(&world.roots),
        Err(LedgerError::InvalidQuarantineStatement(_))
    ));
    let mut forged = set_aside[0].clone();
    forged.checkpoint.received_at = at(2);
    assert!(matches!(
        forged.verify_statement(&world.roots),
        Err(LedgerError::InvalidQuarantineStatement(_))
    ));
}

/// The default limits are the ones a ledger built with `new` applies; they follow the
/// checkpoint interval and lag alert, and a zero receipt or checkpoint capacity is refused.
#[test]
fn default_limits_follow_the_checkpoint_schedule_and_zero_capacities_are_refused() {
    let world = AuditTestWorld::new();
    let ledger = AuditLedger::new(world.ledger_id.clone());
    assert_eq!(ledger.limits(), ReplicaLimits::DEFAULT);
    assert_eq!(ReplicaLimits::default(), ReplicaLimits::DEFAULT);
    assert_eq!(ReplicaLimits::DEFAULT.max_receipts(), 1 << 24);
    assert_eq!(ReplicaLimits::DEFAULT.max_checkpoints(), 1 << 20);
    assert_eq!(
        u128::try_from(ReplicaLimits::DEFAULT.max_pending_checkpoints()).unwrap(),
        CHECKPOINT_LAG_ALERT.as_millis() / CHECKPOINT_INTERVAL.as_millis()
    );
    assert_eq!(ReplicaLimits::DEFAULT.max_pending_distance(), 1 << 16);

    assert_eq!(
        ReplicaLimits::new(0, 1, 0, 0),
        Err(LedgerError::InvalidReplicaLimits)
    );
    assert_eq!(
        ReplicaLimits::new(1, 0, 0, 0),
        Err(LedgerError::InvalidReplicaLimits)
    );
    assert!(ReplicaLimits::new(1, 1, 0, 0).is_ok());
}
