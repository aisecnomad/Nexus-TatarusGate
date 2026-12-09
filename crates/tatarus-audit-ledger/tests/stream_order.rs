//! A replica's receipt stream keeps its timestamps in order and its audit keys in rotation order,
//! so a retired key cannot write into the stream after its successor took over, whatever
//! timestamp it claims (`T-017`, the gap behind `AG-AUD-016`).
//!
//! A retired key verifies at the timestamp its own receipt claims. Before `T-017` nothing compared
//! that timestamp, or that key, with the receipt before it, so a leaked retired key could extend a
//! stream through spool recovery after its successor had signed, stamping each receipt inside its
//! old validity window.
//!
//! A late spooled receipt the retired key signed before its successor's first receipt is still
//! accepted, but only in time order: stamped no earlier than the receipt before it and before the
//! rotation. Once a stored receipt is stamped at or after the rotation (a node clock running ahead
//! within the live skew can do that), the retired key can sign nothing after it, and the producer
//! must sign with the successor (`producer_contract.rs`). Equal timestamps are accepted.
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
    AuditLedger, CHECKPOINT_SCHEMA, ChainGap, CheckpointPayload, CheckpointStatus, GapStatus,
    LedgerError, MerkleTree, NodeInstanceId, SignedCheckpoint, SignedReceipt,
};
use tatarus_core::{PodUid, Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::SigningKey;

/// The replica's first audit key.
const A: usize = 0;
/// The key the first rotation brings in.
const B: usize = 1;
/// The key the second rotation brings in.
const C: usize = 2;

/// When the first rotation retires `A` and activates `B`, in milliseconds after `T0`.
const ROTATE_TO_B_MS: u64 = 10_000;
/// When the second rotation retires `B` and activates `C`, in milliseconds after `T0`.
const ROTATE_TO_C_MS: u64 = 20_000;

/// `T0` plus `millis` milliseconds: every instant in this file.
fn at(millis: u64) -> UnixMillis {
    T0.plus(Duration::from_millis(millis))
}

/// One replica's stream as its node signs it: the next `seq` and the link it continues from.
/// A clone is where someone who has read the stream (spools and evidence packs are not secret)
/// starts a forgery.
#[derive(Clone)]
struct Stream {
    node: SpiffeId,
    pod: Option<PodUid>,
    next_seq: u64,
    prev: Option<Sha256Digest>,
}

impl Stream {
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
        receipt
    }
}

/// One enrolled replica: the ledger, the node's own stream, and every audit key the replica has
/// held, in rotation order.
struct Replica {
    sa: String,
    world: AuditTestWorld,
    ledger: AuditLedger,
    instance: NodeInstanceId,
    stream: Stream,
    keys: Vec<SigningKey>,
}

impl Replica {
    /// Enrols `sa` with its first audit key, `A`, at `T0`.
    fn enrol(sa: &str) -> Self {
        let world = AuditTestWorld::new();
        let pod = Some(default_pod_uid());
        let (node, key, enrolled) = world.enrol_node_pod(sa, pod.clone(), T0);
        let mut ledger = AuditLedger::new(world.ledger_id.clone());
        ledger
            .register_node_chain(enrolled.chain, &world.roots, T0)
            .unwrap();
        Self {
            sa: sa.to_owned(),
            instance: NodeInstanceId::new(node.clone(), pod.clone()),
            stream: Stream {
                node,
                pod,
                next_seq: 1,
                prev: None,
            },
            world,
            ledger,
            keys: vec![key],
        }
    }

    /// Rotates to a new audit key certified at `at`, which retires the current key at `at`.
    fn rotate(&mut self, at: UnixMillis) {
        let (_, key, enrolled) = self
            .world
            .enrol_node_pod(&self.sa, self.stream.pod.clone(), at);
        self.ledger
            .register_node_chain(enrolled.chain, &self.world.roots, at)
            .unwrap();
        self.keys.push(key);
    }

    /// The node signs its next receipt with key `index` and streams it; the ledger takes it live
    /// at the receipt's own timestamp.
    fn live(&mut self, index: usize, timestamp: UnixMillis) {
        let receipt = self.stream.sign(&self.keys[index], timestamp);
        self.ledger
            .append_receipt(&receipt, &self.world.roots, timestamp)
            .unwrap();
    }

    /// The stream drops without a flush; the ledger opens a gap.
    fn disconnect(&mut self, at: UnixMillis) {
        self.ledger
            .mark_unflushed_disconnect_instance(&self.instance, at)
            .unwrap();
    }

    /// Presents `spool` to close the open gap.
    fn recover(
        &mut self,
        spool: &[SignedReceipt],
        as_of: UnixMillis,
    ) -> Result<ChainGap, LedgerError> {
        self.ledger
            .recover_spool_gap_instance(&self.instance, spool, &self.world.roots, as_of)
    }

    /// What a refused record must leave untouched: chain length, Merkle root and gaps.
    fn snapshot(&self) -> (u64, Option<Sha256Digest>, Vec<ChainGap>) {
        (
            self.ledger.chain_len_for_instance(&self.instance),
            self.ledger.current_merkle_root_for_instance(&self.instance),
            self.ledger.gaps_for_instance(&self.instance).to_vec(),
        )
    }

    fn chain_len(&self) -> u64 {
        self.ledger.chain_len_for_instance(&self.instance)
    }

    /// The refusal of a retired key signing position `seq` after a later key.
    fn retired_after_successor(&self, seq: u64) -> LedgerError {
        LedgerError::RetiredKeyAfterSuccessor {
            node_id: self.instance.node_id.clone(),
            seq,
        }
    }

    /// The refusal of position `seq` stamped `got`, earlier than the receipt before it.
    fn regression(&self, seq: u64, previous: UnixMillis, got: UnixMillis) -> LedgerError {
        LedgerError::ReceiptTimestampRegression {
            node_id: self.instance.node_id.clone(),
            seq,
            previous,
            got,
        }
    }
}

/// Whether `result` is the refusal of a receipt stamped outside its key's validity window.
fn outside_key_window<T>(result: &Result<T, LedgerError>) -> bool {
    matches!(result, Err(LedgerError::InvalidSignature(why)) if why.contains("validity window"))
}

/// The finding's own attack. After the successor `B` has signed positions 3 and 4, a leaked
/// retired key `A` signs position 5 stamped back inside its old window. Whatever instant inside
/// that window it claims, it is refused as a retired key signing after its successor; at or after
/// its retirement the window refuses it, as before. Nothing changes, and the node's own spool
/// still closes the gap. The refusal's message states the enrolment-order rule.
#[test]
fn a_retired_key_cannot_append_after_its_successor_whatever_timestamp_it_claims() {
    let mut r = Replica::enrol("gw-t017-successor");
    r.live(A, at(1_000));
    r.live(A, at(2_000));
    r.rotate(at(ROTATE_TO_B_MS));
    r.live(B, at(11_000));
    r.live(B, at(12_000));
    r.disconnect(at(13_000));
    let before = r.snapshot();

    for claimed in [0, 1_000, 2_000, 5_000, 9_999] {
        let mut forged = r.stream.clone();
        let receipt = forged.sign(&r.keys[A], at(claimed));
        assert_eq!(
            r.recover(&[receipt], at(20_000)),
            Err(r.retired_after_successor(5)),
            "retired key A at position 5 stamped T0 + {claimed} ms"
        );
        assert_eq!(r.snapshot(), before);
    }
    for claimed in [ROTATE_TO_B_MS, 12_000, 15_000] {
        let mut forged = r.stream.clone();
        let receipt = forged.sign(&r.keys[A], at(claimed));
        let result = r.recover(&[receipt], at(20_000));
        assert!(outside_key_window(&result), "T0 + {claimed} ms: {result:?}");
        assert_eq!(r.snapshot(), before);
    }
    assert_eq!(
        r.retired_after_successor(5).to_string(),
        "receipt at `spiffe://prod.tatarus.internal/ns/tatarus-system/sa/gw-t017-successor` seq 5 \
         is signed by an audit key enrolled before the key that signed the receipt before it"
    );

    let honest = r.stream.sign(&r.keys[B], at(13_000));
    let closed = r.recover(&[honest], at(20_000)).unwrap();
    assert!(matches!(
        closed.status,
        GapStatus::ClosedByVerifiedSpool {
            recovered_through_seq: 5,
            ..
        }
    ));
}

/// The same attack inside one spool batch: the node's genuine `B` receipt for position 2, then a
/// leaked `A` receipt for position 3 stamped inside `A`'s old window. The batch is refused whole;
/// the genuine receipt alone is taken.
#[test]
fn a_retired_key_cannot_follow_its_successor_inside_one_spool_batch() {
    let mut r = Replica::enrol("gw-t017-batch");
    r.live(A, at(1_000));
    r.disconnect(at(2_000));
    r.rotate(at(ROTATE_TO_B_MS));
    let before = r.snapshot();

    let mut spool = r.stream.clone();
    let genuine_b2 = spool.sign(&r.keys[B], at(11_000));
    let forged_a3 = spool.sign(&r.keys[A], at(9_000));
    assert_eq!(
        r.recover(&[genuine_b2.clone(), forged_a3], at(20_000)),
        Err(r.retired_after_successor(3))
    );
    assert_eq!(r.snapshot(), before);

    r.recover(&[genuine_b2], at(20_000)).unwrap();
    assert_eq!(r.chain_len(), 2);
}

/// Rotation order decides, not whether a key is the active one: with `A`, `B` and `C` enrolled in
/// turn, `A` cannot follow `B` while `C` is active, and `B` cannot follow `C`.
#[test]
fn a_key_cannot_follow_any_key_enrolled_after_it() {
    let mut r = Replica::enrol("gw-t017-three");
    r.live(A, at(1_000));
    r.rotate(at(ROTATE_TO_B_MS));
    r.live(B, at(11_000));
    r.rotate(at(ROTATE_TO_C_MS));
    r.disconnect(at(21_000));
    let before = r.snapshot();

    let mut forged = r.stream.clone();
    let a3 = forged.sign(&r.keys[A], at(5_000));
    assert_eq!(
        r.recover(&[a3], at(30_000)),
        Err(r.retired_after_successor(3))
    );
    assert_eq!(r.snapshot(), before);

    let c3 = r.stream.sign(&r.keys[C], at(21_000));
    r.recover(&[c3], at(30_000)).unwrap();
    r.disconnect(at(22_000));
    let before = r.snapshot();

    let mut forged = r.stream.clone();
    let b4 = forged.sign(&r.keys[B], at(19_000));
    assert_eq!(
        r.recover(&[b4], at(30_000)),
        Err(r.retired_after_successor(4))
    );
    assert_eq!(r.snapshot(), before);
}

/// A live receipt stamped one millisecond before the receipt before it is refused and the chain
/// is unchanged; the refusal's message gives both timestamps in RFC 3339. A node whose clock
/// stepped back stamps the previous timestamp instead, and that is taken.
#[test]
fn a_live_receipt_stamped_before_the_previous_one_is_refused() {
    let mut r = Replica::enrol("gw-t017-live");
    r.live(A, at(5_000));
    let before = r.snapshot();

    let mut node = r.stream.clone();
    let earlier = node.sign(&r.keys[A], at(4_999));
    let refused = r.ledger.append_receipt(&earlier, &r.world.roots, at(6_000));
    assert_eq!(refused, Err(r.regression(2, at(5_000), at(4_999))));
    assert_eq!(
        refused.unwrap_err().to_string(),
        "receipt at `spiffe://prod.tatarus.internal/ns/tatarus-system/sa/gw-t017-live` seq 2 is \
         stamped 2027-01-15T08:00:04.999Z, earlier than the receipt before it \
         (2027-01-15T08:00:05.000Z)"
    );
    assert_eq!(r.snapshot(), before);

    let clamped = r.stream.sign(&r.keys[A], at(5_000));
    r.ledger
        .append_receipt(&clamped, &r.world.roots, at(6_000))
        .unwrap();
    assert_eq!(r.chain_len(), 2);
}

/// A spooled receipt stamped before the last stored receipt, or before the receipt ahead of it in
/// the same batch, is refused and the gap stays open.
#[test]
fn a_spooled_receipt_stamped_before_the_previous_one_is_refused() {
    let mut r = Replica::enrol("gw-t017-spool-time");
    r.live(A, at(5_000));
    r.disconnect(at(6_000));
    let before = r.snapshot();

    let mut spool = r.stream.clone();
    let behind_chain = spool.sign(&r.keys[A], at(4_000));
    assert_eq!(
        r.recover(&[behind_chain], at(10_000)),
        Err(r.regression(2, at(5_000), at(4_000)))
    );
    assert_eq!(r.snapshot(), before);

    let mut spool = r.stream.clone();
    let second = spool.sign(&r.keys[A], at(6_000));
    let third = spool.sign(&r.keys[A], at(5_500));
    assert_eq!(
        r.recover(&[second, third], at(10_000)),
        Err(r.regression(3, at(6_000), at(5_500)))
    );
    assert_eq!(r.snapshot(), before);
    assert_eq!(
        r.ledger.gaps_for_instance(&r.instance)[0].status,
        GapStatus::Open
    );
}

/// Timestamps never decrease across a rotation either. The old key's last live receipt is stamped
/// 50 s ahead of the ledger (inside `MAX_RECEIPT_CLOCK_SKEW`), and the rotation is certified
/// before that stamp. The successor's first receipt, stamped inside its own window but before the
/// old key's last receipt, is refused live and spooled; clamped, it is taken.
#[test]
fn a_successor_receipt_stamped_before_the_old_keys_last_receipt_is_refused() {
    let mut r = Replica::enrol("gw-t017-boundary");
    let a1 = r.stream.sign(&r.keys[A], at(60_000));
    r.ledger
        .append_receipt(&a1, &r.world.roots, at(10_000))
        .unwrap();
    r.rotate(at(20_000));

    let mut early = r.stream.clone();
    let b2_early = early.sign(&r.keys[B], at(30_000));
    assert_eq!(
        r.ledger
            .append_receipt(&b2_early, &r.world.roots, at(30_000)),
        Err(r.regression(2, at(60_000), at(30_000)))
    );
    r.disconnect(at(31_000));
    assert_eq!(
        r.recover(&[b2_early], at(70_000)),
        Err(r.regression(2, at(60_000), at(30_000)))
    );
    assert_eq!(r.chain_len(), 1);

    let b2 = r.stream.sign(&r.keys[B], at(60_000));
    r.recover(&[b2], at(70_000)).unwrap();
    assert_eq!(r.chain_len(), 2);
}

/// A retired key signs nothing at or after its retirement: its window is half-open and ends where
/// its successor's begins. Its receipt stamped in the last millisecond before the rotation is a
/// late spooled pre-rotation receipt and is taken.
#[test]
fn a_retired_key_signs_nothing_at_or_after_its_retirement() {
    let mut r = Replica::enrol("gw-t017-retired");
    r.live(A, at(1_000));
    r.disconnect(at(2_000));
    r.rotate(at(ROTATE_TO_B_MS));
    let before = r.snapshot();

    for claimed in [ROTATE_TO_B_MS, 10_001, 15_000] {
        let mut spool = r.stream.clone();
        let late = spool.sign(&r.keys[A], at(claimed));
        let result = r.recover(&[late], at(20_000));
        assert!(outside_key_window(&result), "T0 + {claimed} ms: {result:?}");
        assert_eq!(r.snapshot(), before);
    }

    let last_before_rotation = r.stream.sign(&r.keys[A], at(9_999));
    r.recover(&[last_before_rotation], at(20_000)).unwrap();
    assert_eq!(r.chain_len(), 2);
}

/// What historical verification is for still works (`T-017` (c)): receipts the retired key signed
/// before its successor's first receipt, in time order and stamped before the rotation, spooled
/// and recovered after the rotation, are taken, alone or in one batch with the successor's first
/// receipts, and the successor goes on live.
#[test]
fn late_spooled_pre_rotation_receipts_are_still_accepted() {
    let mut r = Replica::enrol("gw-t017-late");
    r.live(A, at(1_000));
    r.disconnect(at(2_000));
    let a2 = r.stream.sign(&r.keys[A], at(3_000));
    let a3 = r.stream.sign(&r.keys[A], at(4_000));
    r.rotate(at(ROTATE_TO_B_MS));
    let closed = r.recover(&[a2, a3], at(20_000)).unwrap();
    assert!(matches!(
        closed.status,
        GapStatus::ClosedByVerifiedSpool {
            recovered_through_seq: 3,
            ..
        }
    ));
    r.live(B, at(20_000));
    assert_eq!(r.chain_len(), 4);

    let mut r = Replica::enrol("gw-t017-late-mixed");
    r.live(A, at(1_000));
    r.disconnect(at(2_000));
    let a2 = r.stream.sign(&r.keys[A], at(3_000));
    let a3 = r.stream.sign(&r.keys[A], at(9_999));
    r.rotate(at(ROTATE_TO_B_MS));
    let b4 = r.stream.sign(&r.keys[B], at(ROTATE_TO_B_MS));
    let b5 = r.stream.sign(&r.keys[B], at(11_000));
    r.recover(&[a2, a3, b4, b5], at(20_000)).unwrap();
    r.live(B, at(20_000));
    assert_eq!(r.chain_len(), 6);
}

/// Equal timestamps are accepted (`T-017` decision): a millisecond clock gives many receipts the
/// same reading, and a node whose clock steps back stamps the previous receipt's timestamp. This
/// holds live, spooled, inside one batch, and for a successor key repeating its first instant.
#[test]
fn equal_timestamps_are_accepted_live_and_spooled() {
    let mut r = Replica::enrol("gw-t017-equal");
    for _ in 0..3 {
        r.live(A, at(1_000));
    }
    r.disconnect(at(1_000));
    let fourth = r.stream.sign(&r.keys[A], at(1_000));
    let fifth = r.stream.sign(&r.keys[A], at(1_000));
    r.recover(&[fourth, fifth], at(1_000)).unwrap();
    r.live(A, at(1_000));
    assert_eq!(r.chain_len(), 6);

    r.rotate(at(ROTATE_TO_B_MS));
    r.live(B, at(ROTATE_TO_B_MS));
    r.live(B, at(ROTATE_TO_B_MS));
    assert_eq!(r.chain_len(), 8);
}

/// Known limit (`T-017` residual): the rotation names no final position for the key it retires.
/// So while the replica has an open gap and no receipt signed by the successor is stored, a leaked
/// retired key can still extend the stream through spool recovery. Its receipts are stamped from
/// the last stored receipt's timestamp (from its own activation when nothing is stored:
/// `stream_order_index.rs`) up to its retirement. `T-017` bounds that window from below; a
/// rotation that commits to the retired key's last `(seq, link)` would close it in the ledger.
/// Until then the node can close it with a checkpoint signed by the successor (next test), but
/// only from the moment the ledger stores that checkpoint, and only while it stays stored and is
/// not set aside. It cannot help while the node is disconnected, which is when the open gap
/// exists. Once the forgery is in, the node's own next receipt no longer links, which is how it
/// surfaces. This test pins the limit and fails when the limit is fixed.
#[test]
fn known_limit_a_leaked_retired_key_can_still_append_before_its_successor_signs() {
    let mut r = Replica::enrol("gw-t017-residual");
    r.live(A, at(4_000));
    r.disconnect(at(5_000));
    r.rotate(at(ROTATE_TO_B_MS));
    let before = r.snapshot();

    let mut forged = r.stream.clone();
    let behind = forged.sign(&r.keys[A], at(3_999));
    assert_eq!(
        r.recover(&[behind], at(20_000)),
        Err(r.regression(2, at(4_000), at(3_999)))
    );
    assert_eq!(r.snapshot(), before);

    let mut forged = r.stream.clone();
    let after = forged.sign(&r.keys[A], at(ROTATE_TO_B_MS));
    assert!(outside_key_window(&r.recover(&[after], at(20_000))));
    assert_eq!(r.snapshot(), before);

    let mut forged = r.stream.clone();
    let inside = forged.sign(&r.keys[A], at(7_000));
    r.recover(&[inside], at(20_000)).unwrap();
    assert_eq!(r.chain_len(), 2);

    let honest_b2 = r.stream.sign(&r.keys[B], at(11_000));
    assert_eq!(
        r.ledger
            .append_receipt(&honest_b2, &r.world.roots, at(11_000)),
        Err(LedgerError::InvalidSequence {
            expected: 3,
            got: 2,
        })
    );
}

/// What closes the known limit with today's formats, once it is stored. Right after the rotation
/// the node signs its first receipt with the successor `B`, then a checkpoint with `B` over its
/// own stream through that receipt, and sends the checkpoint at once. The ledger holds it until
/// the receipts arrive, and spool recovery must reproduce every stored checkpoint (`OBS-067`).
/// So the leaked `A` cannot fill any position the checkpoint covers, and after `B`'s first
/// receipt the rotation order refuses it (`T-017`). The node recovers its spool through that
/// receipt in one batch.
///
/// The window stays open until the ledger stores the checkpoint, so this cannot help while the
/// node is disconnected. It also reopens if an operator sets the checkpoint aside
/// (`AuditLedger::quarantine_checkpoints`), because recovery then no longer has to match it.
#[test]
fn a_stored_successor_checkpoint_over_its_first_receipt_closes_the_known_limit() {
    let mut r = Replica::enrol("gw-t017-pinned");
    let a1 = r.stream.sign(&r.keys[A], at(4_000));
    r.ledger
        .append_receipt(&a1, &r.world.roots, at(4_000))
        .unwrap();
    r.disconnect(at(5_000));
    let fork_at_2 = r.stream.clone();
    let a2 = r.stream.sign(&r.keys[A], at(6_000));
    let fork_at_3 = r.stream.clone();
    r.rotate(at(ROTATE_TO_B_MS));
    let b3 = r.stream.sign(&r.keys[B], at(11_000));

    let mut own_tree = MerkleTree::new();
    for receipt in [&a1, &a2, &b3] {
        own_tree.push_leaf(&receipt.envelope.payload);
    }
    let checkpoint = SignedCheckpoint::sign(
        CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: r.instance.node_id.clone(),
            pod_uid: r.instance.pod_uid.clone(),
            checkpoint_seq: 1,
            tree_size: 3,
            merkle_root: own_tree.root(),
            last_receipt_link_hash: r.stream.prev,
            signed_at: at(11_000),
        },
        &r.keys[B],
    )
    .unwrap();
    let stored = r
        .ledger
        .submit_checkpoint(&checkpoint, &r.world.roots, &r.world.km, at(11_000))
        .unwrap();
    assert_eq!(stored.status, CheckpointStatus::PendingReceiptVerification);
    let before = r.snapshot();

    // The leaked key stops short of the checkpoint, fills through it, or follows the node's own
    // `A` receipt: each recovery is refused whole.
    let mut forged = fork_at_2.clone();
    let short = [forged.sign(&r.keys[A], at(7_000))];
    let mut forged = fork_at_2;
    let through = [
        forged.sign(&r.keys[A], at(7_000)),
        forged.sign(&r.keys[A], at(8_000)),
    ];
    let mut forged = fork_at_3;
    let after_own = [a2.clone(), forged.sign(&r.keys[A], at(9_000))];
    for spool in [&short[..], &through[..], &after_own[..]] {
        assert_eq!(
            r.recover(spool, at(20_000)),
            Err(LedgerError::CheckpointRootMismatch {
                node_id: r.instance.node_id.clone(),
                tree_size: 3,
            })
        );
        assert_eq!(r.snapshot(), before);
    }

    // The node's own spool closes the gap; after `B`'s first receipt, `A` signs nothing more.
    let closed = r.recover(&[a2, b3], at(20_000)).unwrap();
    assert!(matches!(
        closed.status,
        GapStatus::ClosedByVerifiedSpool {
            recovered_through_seq: 3,
            ..
        }
    ));
    r.disconnect(at(21_000));
    let mut forged = r.stream.clone();
    let late = forged.sign(&r.keys[A], at(9_500));
    assert_eq!(
        r.recover(&[late], at(30_000)),
        Err(r.retired_after_successor(4))
    );
}
