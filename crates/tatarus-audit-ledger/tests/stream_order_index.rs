//! The rotation index orders a replica's audit keys for the stream-order rules (`T-017`). Refused
//! and repeated registrations neither take nor reuse an index, indices belong to one
//! `(node_id, pod_uid)` replica, and certificates whose `not_before` disagrees with registration
//! order keep the index and the time rule consistent. On an empty stream, the known limit is
//! bounded by the retired key's validity window alone.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::time::Duration;

use common::{AuditTestWorld, T0, default_pod_uid, sample_receipt_body_for_pod};
use tatarus_audit_ledger::{AuditLedger, LedgerError, NodeInstanceId, SignedReceipt};
use tatarus_core::{PodUid, Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_trust::{NodeCertificateRequest, NodeChain, issue_node_certificate};

fn at(millis: u64) -> UnixMillis {
    T0.plus(Duration::from_millis(millis))
}

#[derive(Clone)]
struct Stream {
    node: SpiffeId,
    pod: Option<PodUid>,
    next_seq: u64,
    prev: Option<Sha256Digest>,
}

impl Stream {
    fn new(node: &SpiffeId, pod: Option<PodUid>) -> Self {
        Self {
            node: node.clone(),
            pod,
            next_seq: 1,
            prev: None,
        }
    }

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

fn retired_after_successor(node: &SpiffeId, seq: u64) -> LedgerError {
    LedgerError::RetiredKeyAfterSuccessor {
        node_id: node.clone(),
        seq,
    }
}

/// A key certificate crafted with the world's enrolment key, so `issued_at` and `not_before` can
/// disagree (the enrolment service in this crate always sets them equal; `tatarus_trust` allows
/// `not_before` up to one class lifetime after `issued_at`).
fn crafted_chain(
    world: &AuditTestWorld,
    node: &SpiffeId,
    pod: Option<PodUid>,
    issued_at: UnixMillis,
    not_before: UnixMillis,
) -> (SigningKey, NodeChain) {
    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let chain = issue_node_certificate(
        &world.enrolment_signing_key,
        &world.enrolment_cert,
        NodeCertificateRequest {
            key: key.public_key(),
            subject: node.clone(),
            pod_uid: pod,
            issued_at,
            not_before,
            not_after: issued_at.plus(Duration::from_secs(24 * 60 * 60)),
        },
    )
    .unwrap();
    (key, chain)
}

/// Refused registrations (a rotation not later than the active key, a retired key presented
/// again, the active key under another certificate) and the idempotent retry of the active chain
/// neither consume nor reuse a rotation index: after all of them, the retired keys still cannot
/// follow their successors and the honest stream still flows.
#[test]
fn failed_and_repeated_registrations_neither_consume_nor_reuse_a_rotation_index() {
    let world = AuditTestWorld::new();
    let pod = Some(default_pod_uid());
    let (node, key_a, enrolled_a) = world.enrol_node_pod("gw-t017-idx", pod.clone(), T0);
    let inst = NodeInstanceId::new(node.clone(), pod.clone());
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    ledger
        .register_node_chain(enrolled_a.chain.clone(), &world.roots, T0)
        .unwrap();
    let mut stream = Stream::new(&node, pod.clone());

    let a1 = stream.sign(&key_a, at(1_000));
    ledger.append_receipt(&a1, &world.roots, at(1_000)).unwrap();

    // A rotation certified at the active key's own instant is refused.
    let (_, _, same_instant) = world.enrol_node_pod("gw-t017-idx", pod.clone(), T0);
    assert_eq!(
        ledger.register_node_chain(same_instant.chain, &world.roots, T0),
        Err(LedgerError::InvalidKeyRotation)
    );

    let (_, key_b, enrolled_b) = world.enrol_node_pod("gw-t017-idx", pod.clone(), at(10_000));
    ledger
        .register_node_chain(enrolled_b.chain.clone(), &world.roots, at(10_000))
        .unwrap();
    // Idempotent retry of the active chain.
    ledger
        .register_node_chain(enrolled_b.chain.clone(), &world.roots, at(10_500))
        .unwrap();
    // The retired key presented again, at a later instant, is refused.
    assert_eq!(
        ledger.register_node_chain(enrolled_a.chain.clone(), &world.roots, at(10_600)),
        Err(LedgerError::InvalidKeyRotation)
    );

    let b2 = stream.sign(&key_b, at(11_000));
    ledger
        .append_receipt(&b2, &world.roots, at(11_000))
        .unwrap();

    let (_, key_c, enrolled_c) = world.enrol_node_pod("gw-t017-idx", pod.clone(), at(20_000));
    ledger
        .register_node_chain(enrolled_c.chain, &world.roots, at(20_000))
        .unwrap();
    // B presented again after its own retirement is refused too.
    assert_eq!(
        ledger.register_node_chain(enrolled_b.chain, &world.roots, at(20_100)),
        Err(LedgerError::InvalidKeyRotation)
    );
    let c3 = stream.sign(&key_c, at(21_000));
    ledger
        .append_receipt(&c3, &world.roots, at(21_000))
        .unwrap();

    ledger
        .mark_unflushed_disconnect_instance(&inst, at(22_000))
        .unwrap();
    for (key, claimed) in [(&key_a, 5_000), (&key_b, 15_000)] {
        let mut forged = stream.clone();
        let receipt = forged.sign(key, at(claimed));
        assert_eq!(
            ledger.recover_spool_gap_instance(&inst, &[receipt], &world.roots, at(30_000)),
            Err(retired_after_successor(&node, 4)),
        );
    }
    let c4 = stream.sign(&key_c, at(22_500));
    ledger
        .recover_spool_gap_instance(&inst, &[c4], &world.roots, at(30_000))
        .unwrap();
    assert_eq!(ledger.chain_len_for_instance(&inst), 4);
}

/// Rotation indices belong to one `(node_id, pod_uid)` replica. A replica that rotated twice
/// does not change what a sibling replica on the same SPIFFE ID accepts, and a key certified for
/// one replica signs nothing on the other.
#[test]
fn rotation_indices_are_per_replica() {
    let world = AuditTestWorld::new();
    let pod1 = Some(PodUid::parse("pod-00000000-0000-4000-8000-0000000000a1").unwrap());
    let pod2 = Some(PodUid::parse("pod-00000000-0000-4000-8000-0000000000a2").unwrap());
    let (node, key_a1, enrolled_a1) = world.enrol_node_pod("gw-t017-pods", pod1.clone(), T0);
    let (_, key_a2, enrolled_a2) = world.enrol_node_pod("gw-t017-pods", pod2.clone(), T0);
    let inst2 = NodeInstanceId::new(node.clone(), pod2.clone());
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    ledger
        .register_node_chain(enrolled_a1.chain, &world.roots, T0)
        .unwrap();
    ledger
        .register_node_chain(enrolled_a2.chain, &world.roots, T0)
        .unwrap();

    let mut s1 = Stream::new(&node, pod1.clone());
    let mut s2 = Stream::new(&node, pod2.clone());
    ledger
        .append_receipt(&s1.sign(&key_a1, at(1_000)), &world.roots, at(1_000))
        .unwrap();
    ledger
        .append_receipt(&s2.sign(&key_a2, at(1_000)), &world.roots, at(1_000))
        .unwrap();

    let (_, key_b1, enrolled_b1) = world.enrol_node_pod("gw-t017-pods", pod1.clone(), at(10_000));
    ledger
        .register_node_chain(enrolled_b1.chain, &world.roots, at(10_000))
        .unwrap();
    let (_, key_c1, enrolled_c1) = world.enrol_node_pod("gw-t017-pods", pod1, at(20_000));
    ledger
        .register_node_chain(enrolled_c1.chain, &world.roots, at(20_000))
        .unwrap();
    ledger
        .append_receipt(&s1.sign(&key_c1, at(21_000)), &world.roots, at(21_000))
        .unwrap();

    // Pod 2 keeps its only key, at index 0, live and through spool recovery.
    ledger
        .append_receipt(&s2.sign(&key_a2, at(21_000)), &world.roots, at(21_000))
        .unwrap();
    ledger
        .mark_unflushed_disconnect_instance(&inst2, at(22_000))
        .unwrap();
    // Pod 1's retired key cannot sign into pod 2's stream.
    let mut cross = s2.clone();
    let foreign = cross.sign(&key_b1, at(15_000));
    assert!(matches!(
        ledger.recover_spool_gap_instance(&inst2, &[foreign], &world.roots, at(30_000)),
        Err(LedgerError::InvalidSignature(_))
    ));
    let own = s2.sign(&key_a2, at(22_000));
    ledger
        .recover_spool_gap_instance(&inst2, &[own], &world.roots, at(30_000))
        .unwrap();
    assert_eq!(ledger.chain_len_for_instance(&inst2), 3);
}

/// Certificates whose `not_before` ordering disagrees with registration order. B is certified at
/// T0 + 10 s but usable only from T0 + 30 s; C is certified at T0 + 20 s and registered after B.
/// The rotation retires B at C's issue (T0 + 20 s), so B's window `[30 s, 20 s)` is empty and B's
/// receipts signed while it was active stay where they are: the rotation index and the time rule
/// still agree, and neither A nor B can sign after C's receipt.
#[test]
fn not_before_out_of_registration_order_keeps_index_and_time_consistent() {
    let world = AuditTestWorld::new();
    let pod = Some(default_pod_uid());
    let (node, key_a, enrolled_a) = world.enrol_node_pod("gw-t017-nbf", pod.clone(), T0);
    let inst = NodeInstanceId::new(node.clone(), pod.clone());
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    ledger
        .register_node_chain(enrolled_a.chain, &world.roots, T0)
        .unwrap();
    let mut stream = Stream::new(&node, pod.clone());
    ledger
        .append_receipt(&stream.sign(&key_a, at(1_000)), &world.roots, at(1_000))
        .unwrap();

    let (key_b, chain_b) = crafted_chain(&world, &node, pod.clone(), at(10_000), at(30_000));
    ledger
        .register_node_chain(chain_b, &world.roots, at(30_000))
        .unwrap();
    ledger
        .append_receipt(&stream.sign(&key_b, at(31_000)), &world.roots, at(31_000))
        .unwrap();
    ledger
        .append_receipt(&stream.sign(&key_b, at(39_000)), &world.roots, at(39_000))
        .unwrap();

    let (key_c, chain_c) = crafted_chain(&world, &node, pod.clone(), at(20_000), at(20_000));
    ledger
        .register_node_chain(chain_c, &world.roots, at(40_000))
        .unwrap();

    ledger
        .mark_unflushed_disconnect_instance(&inst, at(40_500))
        .unwrap();
    // Before C signs: B's window is now empty, A's ended at 10 s, so neither can extend.
    for (key, claimed) in [(&key_a, 9_000), (&key_b, 39_500)] {
        let mut forged = stream.clone();
        let receipt = forged.sign(key, at(claimed));
        let result = ledger.recover_spool_gap_instance(&inst, &[receipt], &world.roots, at(50_000));
        assert!(
            matches!(
                result,
                Err(LedgerError::InvalidSignature(_)
                    | LedgerError::RetiredKeyAfterSuccessor { .. }
                    | LedgerError::ReceiptTimestampRegression { .. }
                    | LedgerError::InvalidNodeChain(_))
            ),
            "{result:?}"
        );
    }
    // C's first receipt may not go back before B's last one, though C's window began at 20 s.
    let mut early = stream.clone();
    let c4_early = early.sign(&key_c, at(25_000));
    assert!(matches!(
        ledger.recover_spool_gap_instance(&inst, &[c4_early], &world.roots, at(50_000)),
        Err(LedgerError::ReceiptTimestampRegression { .. })
    ));
    let c4 = stream.sign(&key_c, at(39_000));
    ledger
        .recover_spool_gap_instance(&inst, &[c4], &world.roots, at(50_000))
        .unwrap();
    ledger
        .mark_unflushed_disconnect_instance(&inst, at(51_000))
        .unwrap();
    let mut forged = stream.clone();
    let b5 = forged.sign(&key_b, at(39_000));
    let result = ledger.recover_spool_gap_instance(&inst, &[b5], &world.roots, at(60_000));
    assert!(
        matches!(
            result,
            Err(LedgerError::RetiredKeyAfterSuccessor { .. } | LedgerError::InvalidSignature(_))
        ),
        "{result:?}"
    );
}

/// Known limit (`T-017` residual) on an empty stream: a replica that rotated before storing any
/// receipt has no stored receipt to bound a leaked retired key from below, so the key can fill
/// position 1 anywhere in its own window, back to its activation. It still cannot stamp outside
/// that window. This test pins the limit: it fails when the limit is fixed, or if it widens.
#[test]
fn known_limit_on_an_empty_stream_a_leaked_retired_key_is_bounded_only_by_its_window() {
    let world = AuditTestWorld::new();
    let pod = Some(default_pod_uid());
    let (node, key_a, enrolled_a) = world.enrol_node_pod("gw-t017-empty", pod.clone(), T0);
    let inst = NodeInstanceId::new(node.clone(), pod.clone());
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    ledger
        .register_node_chain(enrolled_a.chain, &world.roots, T0)
        .unwrap();
    let (_, _key_b, enrolled_b) = world.enrol_node_pod("gw-t017-empty", pod.clone(), at(10_000));
    ledger
        .register_node_chain(enrolled_b.chain, &world.roots, at(10_000))
        .unwrap();
    ledger
        .mark_unflushed_disconnect_instance(&inst, at(11_000))
        .unwrap();

    let mut forged = Stream::new(&node, pod.clone());
    let outside = forged.sign(&key_a, at(10_000));
    assert!(matches!(
        ledger.recover_spool_gap_instance(&inst, &[outside], &world.roots, at(20_000)),
        Err(LedgerError::InvalidSignature(_))
    ));
    let mut forged = Stream::new(&node, pod);
    let at_activation = forged.sign(&key_a, T0);
    ledger
        .recover_spool_gap_instance(&inst, &[at_activation], &world.roots, at(20_000))
        .unwrap();
    assert_eq!(ledger.chain_len_for_instance(&inst), 1);
}
