//! The ledger on disk: every acknowledged change survives a reopen, one torn trailing record is
//! repaired, any other damage is refused, and a failed write poisons the handle
//! (`tatarus_audit_ledger::store`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod common;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{AuditTestWorld, T0, sample_receipt_body, spiffe};
use tatarus_audit_ledger::store::{FramedLogOptions, PersistentLedger, default_journal_options};
use tatarus_audit_ledger::{
    CHAIN_EXPORT_SCHEMA, CHECKPOINT_SCHEMA, ChainExport, CheckpointPayload, CheckpointStatus,
    GapStatus, LedgerError, NodeInstanceId, ReplicaLimits, SignedCheckpoint, SignedReceipt,
    verify_chain_export,
};
use tatarus_core::{Sha256Digest, UnixMillis};
use tatarus_crypto::{SigningKey, sha256};
use tatarus_trust::NodeChain;
use tempfile::TempDir;

fn after(base: UnixMillis, millis: u64) -> UnixMillis {
    base.plus(Duration::from_millis(millis))
}

fn open(
    dir: &Path,
    world: &AuditTestWorld,
) -> (PersistentLedger, tatarus_audit_ledger::store::OpenReport) {
    PersistentLedger::open(
        dir,
        world.ledger_id.clone(),
        ReplicaLimits::DEFAULT,
        world.roots.clone(),
        default_journal_options(),
    )
    .unwrap()
}

fn segment_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "log"))
        .collect();
    files.sort();
    files
}

/// A replica with `count` receipts appended through the persistent ledger.
struct Replica {
    instance: NodeInstanceId,
    key: SigningKey,
    chain: NodeChain,
    prev: Option<Sha256Digest>,
    next_seq: u64,
}

impl Replica {
    fn enrol(world: &AuditTestWorld, ledger: &mut PersistentLedger, sa: &str) -> Self {
        let (node_id, key, enrolled) = world.enrol_node(sa, T0);
        let certified = ledger
            .register_node_chain(enrolled.chain.clone(), T0)
            .unwrap();
        Self {
            instance: NodeInstanceId::new(node_id, certified.pod_uid().cloned()),
            key,
            chain: enrolled.chain,
            prev: None,
            next_seq: 1,
        }
    }

    fn receipt(&mut self) -> SignedReceipt {
        let seq = self.next_seq;
        let body = sample_receipt_body(
            &self.instance.node_id,
            seq,
            after(T0, seq * 1_000),
            None,
            None,
        );
        let (signed, link) = SignedReceipt::sign(body, self.prev, &self.key).unwrap();
        self.prev = Some(link);
        self.next_seq += 1;
        signed
    }

    fn append(&mut self, ledger: &mut PersistentLedger, count: u64) {
        for _ in 0..count {
            let signed = self.receipt();
            ledger.append_receipt(&signed, after(T0, 60_000)).unwrap();
        }
    }

    fn checkpoint(
        &self,
        ledger: &PersistentLedger,
        seq: u64,
        signed_at: UnixMillis,
    ) -> SignedCheckpoint {
        let payload = CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: self.instance.node_id.clone(),
            pod_uid: self.instance.pod_uid.clone(),
            checkpoint_seq: seq,
            tree_size: ledger.ledger().chain_len_for_instance(&self.instance),
            merkle_root: ledger
                .ledger()
                .current_merkle_root_for_instance(&self.instance)
                .unwrap(),
            last_receipt_link_hash: self.prev,
            signed_at,
        };
        SignedCheckpoint::sign(payload, &self.key).unwrap()
    }

    fn checkpoint_ahead(
        &self,
        ledger: &PersistentLedger,
        seq: u64,
        ahead: u64,
        signed_at: UnixMillis,
    ) -> SignedCheckpoint {
        let payload = CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: self.instance.node_id.clone(),
            pod_uid: self.instance.pod_uid.clone(),
            checkpoint_seq: seq,
            tree_size: ledger.ledger().chain_len_for_instance(&self.instance) + ahead,
            merkle_root: sha256(b"a root the ledger cannot check yet"),
            last_receipt_link_hash: Some(sha256(b"a link the ledger cannot check yet")),
            signed_at,
        };
        SignedCheckpoint::sign(payload, &self.key).unwrap()
    }
}

#[test]
fn a_ledger_closed_cleanly_reopens_with_everything_it_acknowledged() {
    let world = AuditTestWorld::new();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ledger");
    let (instance, checkpoints, journal_len, bytes_before) = {
        let (mut ledger, report) = open(&path, &world);
        assert_eq!(report.records, 0);
        let mut replica = Replica::enrol(&world, &mut ledger, "gateway");
        replica.append(&mut ledger, 5);
        let signed = replica.checkpoint(&ledger, 1, after(T0, 5_500));
        let record = ledger
            .submit_checkpoint(&signed, &world.km, after(T0, 6_000))
            .unwrap();
        assert!(matches!(
            record.status,
            CheckpointStatus::Countersigned { .. }
        ));
        assert_eq!(
            ledger.journal_len(),
            7,
            "one chain, five receipts, one checkpoint"
        );
        let checkpoints = ledger
            .ledger()
            .checkpoints_for_instance(&replica.instance)
            .to_vec();
        let files = segment_files(&path);
        assert_eq!(files.len(), 1);
        (
            replica.instance,
            checkpoints,
            ledger.journal_len(),
            fs::read(&files[0]).unwrap(),
        )
    };

    let (mut ledger, report) = open(&path, &world);
    assert_eq!(report.records, journal_len);
    assert_eq!(report.torn_tail, None);
    assert_eq!(report.dropped_bytes, 0);
    assert_eq!(ledger.ledger().chain_len_for_instance(&instance), 5);
    assert_eq!(
        ledger.ledger().checkpoints_for_instance(&instance),
        checkpoints.as_slice()
    );
    assert_eq!(
        fs::read(&segment_files(&path)[0]).unwrap(),
        bytes_before,
        "the file was not touched"
    );
    assert!(!ledger.is_poisoned());

    // The chain goes on from where it was, and the countersignature still verifies.
    ledger
        .ledger()
        .verify_stored_checkpoint(&instance, 1, &world.roots)
        .unwrap();
    let last_link = ledger
        .ledger()
        .last_link_hash_for_instance(&instance)
        .unwrap();
    let body = sample_receipt_body(&instance.node_id, 6, after(T0, 6_000), None, None);
    let (_, key, _) = world.enrol_node("other", T0);
    let (foreign, _) = SignedReceipt::sign(body, Some(last_link), &key).unwrap();
    assert!(matches!(
        ledger.append_receipt(&foreign, after(T0, 60_000)),
        Err(LedgerError::InvalidSignature(_))
    ));
    assert_eq!(
        ledger.journal_len(),
        journal_len,
        "a refused receipt is not journaled"
    );
}

#[test]
fn a_torn_trailing_record_is_repaired_and_the_rest_is_kept() {
    let world = AuditTestWorld::new();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ledger");
    let (instance, intact_len) = {
        let (mut ledger, _) = open(&path, &world);
        let mut replica = Replica::enrol(&world, &mut ledger, "gateway");
        replica.append(&mut ledger, 3);
        let file = &segment_files(&path)[0];
        (replica.instance, fs::metadata(file).unwrap().len())
    };
    // The start of a frame for a 3,000-byte record that never finished: header, then part of
    // the body.
    let file = segment_files(&path)[0].clone();
    let mut frame = vec![0xb8, 0x0b, 0, 0, 0xde, 0xad, 0xbe, 0xef];
    frame.extend_from_slice(&[0x7b; 900]);
    OpenOptions::new()
        .append(true)
        .open(&file)
        .unwrap()
        .write_all(&frame)
        .unwrap();

    let (mut ledger, report) = open(&path, &world);
    assert_eq!(report.records, 4);
    let torn = report.torn_tail.expect("a torn tail is reported");
    assert_eq!(torn.offset, intact_len);
    assert_eq!(torn.bytes, u64::try_from(frame.len()).unwrap());
    assert_eq!(report.dropped_bytes, torn.bytes);
    assert_eq!(
        fs::metadata(&file).unwrap().len(),
        intact_len,
        "the tail was cut"
    );
    assert_eq!(ledger.ledger().chain_len_for_instance(&instance), 3);

    // The ledger continues after the last intact record.
    let last_link = ledger
        .ledger()
        .last_link_hash_for_instance(&instance)
        .unwrap();
    let (_, key, _) = world.enrol_node("gateway", T0);
    let body = sample_receipt_body(&instance.node_id, 4, after(T0, 4_000), None, None);
    let (signed, _) = SignedReceipt::sign(body, Some(last_link), &key).unwrap();
    // A key of a fresh enrolment of the same name is not the replica's key: refused, as before.
    assert!(ledger.append_receipt(&signed, after(T0, 60_000)).is_err());
    assert_eq!(ledger.journal_len(), 4);
}

#[test]
fn damage_before_a_good_record_refuses_to_open_and_leaves_the_file() {
    let world = AuditTestWorld::new();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ledger");
    {
        let (mut ledger, _) = open(&path, &world);
        let mut replica = Replica::enrol(&world, &mut ledger, "gateway");
        replica.append(&mut ledger, 3);
    }
    let file = segment_files(&path)[0].clone();
    let mut bytes = fs::read(&file).unwrap();
    // One byte inside the first record's body: its checksum fails, and good frames follow.
    bytes[64] ^= 0x01;
    fs::write(&file, &bytes).unwrap();

    let error = PersistentLedger::open(
        &path,
        world.ledger_id.clone(),
        ReplicaLimits::DEFAULT,
        world.roots.clone(),
        default_journal_options(),
    )
    .unwrap_err();
    assert!(
        matches!(error, LedgerError::Store(ref why) if why.contains("damaged")),
        "{error}"
    );
    assert_eq!(
        fs::read(&file).unwrap(),
        bytes,
        "the file was left for a person to inspect"
    );
}

#[test]
fn a_whole_record_that_does_not_replay_is_refused_by_position() {
    let world = AuditTestWorld::new();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ledger");
    {
        let (mut ledger, _) = open(&path, &world);
        let mut replica = Replica::enrol(&world, &mut ledger, "gateway");
        replica.append(&mut ledger, 2);
    }
    // The same journal under another deployment's roots: the node chain no longer verifies.
    let other = AuditTestWorld::new();
    let error = PersistentLedger::open(
        &path,
        other.ledger_id.clone(),
        ReplicaLimits::DEFAULT,
        other.roots.clone(),
        default_journal_options(),
    )
    .unwrap_err();
    assert!(
        matches!(error, LedgerError::InvalidStoredRecord(ref why) if why.starts_with("journal record 1:")),
        "{error}"
    );
}

#[test]
fn a_failed_journal_write_poisons_the_handle_and_nothing_unacknowledged_survives() {
    let world = AuditTestWorld::new();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ledger");
    let (node_id, enrolled) = {
        // A journal that cannot hold a node chain: the write fails after the ledger admitted it.
        let (mut ledger, _) = PersistentLedger::open(
            &path,
            world.ledger_id.clone(),
            ReplicaLimits::DEFAULT,
            world.roots.clone(),
            FramedLogOptions {
                max_segment_bytes: 64 * 1024,
                max_record_bytes: 512,
            },
        )
        .unwrap();
        let (node_id, _, enrolled) = world.enrol_node("gateway", T0);
        let error = ledger
            .register_node_chain(enrolled.chain.clone(), T0)
            .unwrap_err();
        assert!(matches!(error, LedgerError::Store(_)), "{error}");
        assert!(ledger.is_poisoned());
        assert_eq!(
            ledger.ledger().instances().count(),
            1,
            "the ledger in memory is ahead of the disk"
        );
        assert!(matches!(
            ledger.register_node_chain(enrolled.chain.clone(), T0),
            Err(LedgerError::StorePoisoned)
        ));
        assert!(matches!(
            ledger.close_stream_flushed_instance(&NodeInstanceId::new(node_id.clone(), None)),
            Err(LedgerError::StorePoisoned)
        ));
        (node_id, enrolled)
    };
    let (mut ledger, report) = open(&path, &world);
    assert_eq!(
        report.records, 0,
        "what was not acknowledged is not on disk"
    );
    assert_eq!(ledger.ledger().instances().count(), 0);
    assert_eq!(ledger.ledger().chain_len(&node_id), 0);
    // Opened with a journal that fits, the same chain is accepted and kept.
    ledger.register_node_chain(enrolled.chain, T0).unwrap();
    assert_eq!(ledger.journal_len(), 1);
}

#[test]
fn gaps_spool_recovery_quarantine_and_a_flushed_close_replay() {
    let world = AuditTestWorld::new();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ledger");
    let operator = spiffe("operator");
    let (replica, expected_gaps, expected_quarantine, expected_checkpoints) = {
        let (mut ledger, _) = open(&path, &world);
        let mut replica = Replica::enrol(&world, &mut ledger, "gateway");
        replica.append(&mut ledger, 2);

        // A checkpoint that runs ahead of the chain, then set aside by an operator.
        let ahead = replica.checkpoint_ahead(&ledger, 1, 5, after(T0, 2_500));
        let pending = ledger
            .submit_checkpoint(&ahead, &world.km, after(T0, 3_000))
            .unwrap();
        assert_eq!(pending.status, CheckpointStatus::PendingReceiptVerification);
        let set_aside = ledger
            .quarantine_checkpoints(
                &replica.instance,
                &[1],
                &operator,
                &world.km,
                after(T0, 4_000),
            )
            .unwrap();
        assert_eq!(set_aside.len(), 1);

        // The stream drops without a flush; the spool brings receipts 3 and 4; the stream is
        // then closed cleanly.
        let gap = ledger
            .mark_unflushed_disconnect_instance(&replica.instance, after(T0, 5_000))
            .unwrap();
        assert_eq!(gap.after_seq, 2);
        assert!(matches!(
            ledger.append_receipt(&replica.receipt(), after(T0, 60_000)),
            Err(LedgerError::OpenGapBlocksLiveAppend(_))
        ));
        // That receipt (seq 3) is what the spool holds, together with seq 4.
        let spooled = {
            let third_link = replica.prev;
            let body =
                sample_receipt_body(&replica.instance.node_id, 4, after(T0, 4_000), None, None);
            let (fourth, link) = SignedReceipt::sign(body, third_link, &replica.key).unwrap();
            replica.prev = Some(link);
            replica.next_seq = 5;
            let body3 =
                sample_receipt_body(&replica.instance.node_id, 3, after(T0, 3_000), None, None);
            let link_2 = ledger
                .ledger()
                .last_link_hash_for_instance(&replica.instance);
            let (third, _) = SignedReceipt::sign(body3, link_2, &replica.key).unwrap();
            vec![third, fourth]
        };
        let closed = ledger
            .recover_spool_gap_instance(&replica.instance, &spooled, after(T0, 60_000))
            .unwrap();
        assert!(matches!(
            closed.status,
            GapStatus::ClosedByVerifiedSpool {
                recovered_through_seq: 4,
                ..
            }
        ));
        let verified = replica.checkpoint(&ledger, 2, after(T0, 4_500));
        let record = ledger
            .submit_checkpoint(&verified, &world.km, after(T0, 5_500))
            .unwrap();
        assert!(matches!(
            record.status,
            CheckpointStatus::Countersigned { .. }
        ));
        ledger
            .close_stream_flushed_instance(&replica.instance)
            .unwrap();
        assert_eq!(ledger.journal_len(), 9);
        let state = ledger.ledger();
        let gaps = state.gaps_for_instance(&replica.instance).to_vec();
        let quarantine = state
            .quarantined_checkpoints_for_instance(&replica.instance)
            .to_vec();
        let checkpoints = state.checkpoints_for_instance(&replica.instance).to_vec();
        (replica, gaps, quarantine, checkpoints)
    };

    let (mut ledger, report) = open(&path, &world);
    assert_eq!(report.records, 9);
    let state = ledger.ledger();
    assert_eq!(state.chain_len_for_instance(&replica.instance), 4);
    assert_eq!(
        state.gaps_for_instance(&replica.instance),
        expected_gaps.as_slice()
    );
    assert_eq!(
        state.quarantined_checkpoints_for_instance(&replica.instance),
        expected_quarantine.as_slice()
    );
    assert_eq!(
        state.checkpoints_for_instance(&replica.instance),
        expected_checkpoints.as_slice()
    );
    expected_quarantine[0]
        .verify_statement(&world.roots)
        .unwrap();
    // The stream is still closed: a live receipt is refused.
    let mut replica = replica;
    let fifth = replica.receipt();
    assert!(matches!(
        ledger.append_receipt(&fifth, after(T0, 60_000)),
        Err(LedgerError::StreamClosed(_))
    ));
}

#[test]
fn a_countersignature_that_lands_later_is_journaled_and_replays() {
    let world = AuditTestWorld::new();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ledger");
    let (instance, expected) = {
        let (mut ledger, _) = open(&path, &world);
        let mut replica = Replica::enrol(&world, &mut ledger, "gateway");
        replica.append(&mut ledger, 2);
        world.km.set_unavailable(true);
        let signed = replica.checkpoint(&ledger, 1, after(T0, 2_500));
        let pending = ledger
            .submit_checkpoint(&signed, &world.km, after(T0, 3_000))
            .unwrap();
        assert_eq!(pending.status, CheckpointStatus::PendingCountersignature);
        world.km.set_unavailable(false);
        assert_eq!(
            ledger
                .countersign_pending_checkpoints(&world.km, after(T0, 20_000))
                .unwrap(),
            1
        );
        assert_eq!(
            ledger.journal_len(),
            5,
            "the advanced status is one more record"
        );
        let checkpoints = ledger
            .ledger()
            .checkpoints_for_instance(&replica.instance)
            .to_vec();
        (replica.instance, checkpoints)
    };
    assert!(matches!(
        expected[0].status,
        CheckpointStatus::Countersigned { .. }
    ));
    let (ledger, report) = open(&path, &world);
    assert_eq!(report.records, 5);
    assert_eq!(
        ledger.ledger().checkpoints_for_instance(&instance),
        expected.as_slice()
    );
}

#[test]
fn what_the_persistent_ledger_holds_exports_as_a_verifiable_chain() {
    let world = AuditTestWorld::new();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ledger");
    let (mut ledger, _) = open(&path, &world);
    let mut replica = Replica::enrol(&world, &mut ledger, "gateway");
    let mut receipts = Vec::new();
    for _ in 0..3 {
        let signed = replica.receipt();
        ledger.append_receipt(&signed, after(T0, 60_000)).unwrap();
        receipts.push(signed.envelope);
    }
    let signed = replica.checkpoint(&ledger, 1, after(T0, 3_500));
    ledger
        .submit_checkpoint(&signed, &world.km, after(T0, 4_000))
        .unwrap();
    let export = ChainExport {
        schema: CHAIN_EXPORT_SCHEMA.to_owned(),
        enrolled_at: T0,
        as_of: after(T0, 60_000),
        node_chain: replica.chain.clone(),
        receipts,
        checkpoints: ledger
            .ledger()
            .checkpoints_for_instance(&replica.instance)
            .to_vec(),
    };
    let summary = verify_chain_export(&export, &world.roots, ReplicaLimits::DEFAULT).unwrap();
    assert_eq!(summary.count, 3);
    assert_eq!(summary.checkpoints, 1);
    assert_eq!(
        Some(summary.last_link_hash),
        ledger
            .ledger()
            .last_link_hash_for_instance(&replica.instance)
    );
    assert_eq!(
        Some(summary.merkle_root),
        ledger
            .ledger()
            .current_merkle_root_for_instance(&replica.instance)
    );

    let mut without_checkpoint_receipts = export.clone();
    without_checkpoint_receipts.receipts.truncate(2);
    assert!(matches!(
        verify_chain_export(
            &without_checkpoint_receipts,
            &world.roots,
            ReplicaLimits::DEFAULT
        ),
        Err(LedgerError::InvalidStoredRecord(_))
    ));
}
