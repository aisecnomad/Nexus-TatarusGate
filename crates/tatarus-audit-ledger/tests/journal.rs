//! Fresh process views, independent storage failures and signed quorum observations.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use common::{AuditTestWorld, T0, default_pod_uid, sample_receipt_body, spiffe};
use tatarus_audit_ledger::chain::journal::{
    AuditStorageError as Error, DurableAuditLedger, JournalConfig,
};
use tatarus_audit_ledger::{
    CHECKPOINT_SCHEMA, CheckpointPayload, CheckpointStatus, GapStatus, LedgerError, MerkleTree,
    NodeInstanceId, ReplicaLimits, SignedCheckpoint, SignedReceipt,
};
use tatarus_core::{Jti, Namespace, OperationId, UnixMillis};
use tatarus_crypto::{Secret, Signer, aead::SealingKey, frame_fields, hkdf_sha256_secret, sha256};
use tempfile::TempDir;

struct Fixture {
    world: AuditTestWorld,
    data: TempDir,
    witness: TempDir,
    key: Secret<32>,
    members: BTreeSet<NodeInstanceId>,
}

impl Fixture {
    fn new() -> Self {
        let data = TempDir::new().unwrap();
        let witness = TempDir::new().unwrap();
        for dir in [&data, &witness] {
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self {
            world: AuditTestWorld::new(),
            data,
            witness,
            key: Secret::random().unwrap(),
            members: BTreeSet::from([Self::node()]),
        }
    }
    fn node() -> NodeInstanceId {
        NodeInstanceId::new(spiffe("pilot"), Some(default_pod_uid()))
    }
    fn config(&self) -> JournalConfig<'_> {
        JournalConfig {
            data_dir: self.data.path(),
            head_dir: self.witness.path(),
            identity: self.world.ledger_id.clone(),
            partition: Namespace::parse("claims").unwrap(),
            key: &self.key,
            roots: &self.world.roots,
            members: &self.members,
            limits: ReplicaLimits::DEFAULT,
        }
    }
}

fn at(s: u64) -> UnixMillis {
    T0.plus(Duration::from_secs(s))
}

fn first(signer: &dyn Signer) -> SignedReceipt {
    SignedReceipt::sign(
        sample_receipt_body(
            &spiffe("pilot"),
            1,
            T0,
            Some(OperationId::from_random([3; 16])),
            Some(Jti::from_random([7; 16])),
        ),
        None,
        signer,
    )
    .unwrap()
    .0
}

fn checkpoint(signer: &dyn Signer, seq: u64, receipt: &SignedReceipt) -> SignedCheckpoint {
    let mut tree = MerkleTree::new();
    tree.push_leaf(&receipt.envelope.payload);
    SignedCheckpoint::sign(
        CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: spiffe("pilot"),
            pod_uid: Some(default_pod_uid()),
            checkpoint_seq: seq,
            tree_size: 1,
            merkle_root: tree.root(),
            last_receipt_link_hash: Some(sha256(&receipt.envelope.payload)),
            signed_at: at(1),
        },
        signer,
    )
    .unwrap()
}

#[test]
fn receipt_identity_and_merkle_checkpoint_survive_restart_without_resigning() {
    let fixture = Fixture::new();
    let world = &fixture.world;
    let mut journal = DurableAuditLedger::create(fixture.config()).unwrap();
    let genesis = journal.head().unwrap();
    let (node, key, enrolled) = world.enrol_node("pilot", T0);
    let (_, foreign_key, foreign) = world.enrol_node_pod("pilot", None, T0);
    assert!(matches!(
        journal.register_node_chain(foreign.chain, T0),
        Err(Error::Unenrolled)
    ));
    assert_eq!(journal.head().unwrap(), genesis);
    journal.register_node_chain(enrolled.chain, T0).unwrap();
    let before = journal.head().unwrap();
    assert!(journal.append_receipt(first(&foreign_key), T0).is_err());
    assert_eq!(journal.head().unwrap(), before);
    let signed = first(&key);
    let link = journal.append_receipt(signed.clone(), T0).unwrap();
    let cp = journal
        .submit_checkpoint(checkpoint(&key, 1, &signed), &world.km, at(2))
        .unwrap();
    assert!(matches!(cp.status, CheckpointStatus::Countersigned { .. }));
    let evidence = journal.ledger().unwrap().export_evidence_pack(T0, at(3));
    let committed = journal.head().unwrap();
    drop(journal);
    let log = fs::read(fixture.data.path().join("audit.log")).unwrap();
    for field in [
        b"pilot".as_slice(),
        b"issue_refund",
        b"usr_0123456789abcdef",
        signed.envelope.payload.as_slice(),
    ] {
        assert!(!log.windows(field.len()).any(|w| w == field));
    }
    world.km.set_unavailable(true);
    let mut journal = DurableAuditLedger::open(fixture.config(), genesis).unwrap();
    let view = journal.ledger().unwrap();
    assert_eq!(view.export_evidence_pack(T0, at(3)), evidence);
    view.verify_stored_checkpoint(&Fixture::node(), 1, &world.roots)
        .unwrap();
    assert_eq!(view.checkpoints(&node), [cp]);
    assert!(
        view.recorded_operation_ids()
            .contains(&OperationId::from_random([3; 16]))
    );
    assert!(
        view.recorded_minted_jtis()
            .contains(&Jti::from_random([7; 16]))
    );
    assert!(matches!(
        journal.append_receipt(signed, T0),
        Err(Error::Rejected(LedgerError::InvalidSequence { .. }))
    ));
    assert_eq!(journal.head().unwrap(), committed);
    world.km.set_unavailable(false);
    let second = SignedReceipt::sign(
        sample_receipt_body(&node, 2, at(3), None, None),
        Some(link.1),
        &key,
    )
    .unwrap()
    .0;
    journal.append_receipt(second, at(3)).unwrap();
    journal.close_stream_flushed(&Fixture::node()).unwrap();
    drop(journal);
    let mut journal = DurableAuditLedger::open(fixture.config(), committed).unwrap();
    assert_eq!(journal.ledger().unwrap().chain_len(&node), 2);
    assert!(matches!(
        journal.append_receipt(first(&key), T0),
        Err(Error::Rejected(LedgerError::StreamClosed(_)))
    ));
}

#[test]
fn disconnected_gap_pending_key_and_operator_quarantine_are_retained() {
    let f = Fixture::new();
    let world = &f.world;
    let inst = Fixture::node();
    let (node, key, enrolled) = world.enrol_node("pilot", T0);
    let mut j = DurableAuditLedger::create(f.config()).unwrap();
    j.register_node_chain(enrolled.chain, T0).unwrap();
    let signed = first(&key);
    let ahead = j
        .submit_checkpoint(checkpoint(&key, 1, &signed), &world.km, at(2))
        .unwrap();
    assert!(matches!(
        ahead.status,
        CheckpointStatus::PendingReceiptVerification
    ));
    let quarantine = j
        .quarantine_checkpoints(&inst, &[1], &spiffe("operator"), &world.km, at(3))
        .unwrap();
    j.submit_checkpoint(checkpoint(&key, 2, &signed), &world.km, at(3))
        .unwrap();
    j.mark_unflushed_disconnect(&inst, at(4)).unwrap();
    let floor = j.head().unwrap();
    drop(j);
    let mut j = DurableAuditLedger::open(f.config(), floor).unwrap();
    assert_eq!(
        j.ledger()
            .unwrap()
            .quarantined_checkpoints_for_instance(&inst),
        quarantine
    );
    assert!(matches!(
        j.ledger().unwrap().gaps(&node)[0].status,
        GapStatus::Open
    ));
    assert!(j.append_receipt(signed.clone(), at(5)).is_err());
    j.recover_spool_gap(&inst, vec![signed], at(5)).unwrap();
    world.km.set_unavailable(true);
    assert_eq!(
        j.countersign_pending_checkpoints(&world.km, at(6)).unwrap(),
        0
    );
    drop(j);
    let mut j = DurableAuditLedger::open(f.config(), floor).unwrap();
    assert!(matches!(
        j.ledger().unwrap().gaps(&node)[0].status,
        GapStatus::ClosedByVerifiedSpool { .. }
    ));
    assert!(matches!(
        j.ledger().unwrap().checkpoints(&node)[0].status,
        CheckpointStatus::PendingCountersignature
    ));
    world.km.set_unavailable(false);
    assert_eq!(
        j.countersign_pending_checkpoints(&world.km, at(9)).unwrap(),
        1
    );
    let evidence = j.ledger().unwrap().export_evidence_pack(T0, at(10));
    drop(j);
    let j = DurableAuditLedger::open(f.config(), floor).unwrap();
    assert_eq!(
        j.ledger().unwrap().export_evidence_pack(T0, at(10)),
        evidence
    );
    j.ledger()
        .unwrap()
        .verify_stored_checkpoint(&inst, 2, &world.roots)
        .unwrap();
}

#[test]
fn genesis_uses_the_partition_binding_as_hkdf_salt() {
    let f = Fixture::new();
    let config = f.config();
    let binding = sha256(&frame_fields(&[
        b"audit-journal-v1",
        config.identity.as_str().as_bytes(),
        config.partition.as_str().as_bytes(),
    ]));
    drop(DurableAuditLedger::create(config).unwrap());
    let log = fs::read(f.data.path().join("audit.log")).unwrap();
    let aad = frame_fields(&[binding.as_bytes(), &0u64.to_be_bytes(), binding.as_bytes()]);
    let key = hkdf_sha256_secret::<32>(
        f.key.expose_secret(),
        binding.as_bytes(),
        &[b"tatarusgate/v1/derive/audit_journal", &aad],
    )
    .unwrap();
    let seal = SealingKey::new(&key).unwrap();
    // Skip the four-byte length prefix and authenticate the first frame.
    assert!(seal.open(&aad, &log[4..]).is_ok());
}

#[test]
fn changed_identity_wrong_key_forged_floor_and_missing_head_cannot_reset_a_journal() {
    let f = Fixture::new();
    let j = DurableAuditLedger::create(f.config()).unwrap();
    let mut floor = j.head().unwrap();
    assert!(DurableAuditLedger::open(f.config(), floor).is_err());
    drop(j);
    let mut wrong = f.config();
    wrong.partition = Namespace::parse("other").unwrap();
    assert!(matches!(
        DurableAuditLedger::open(wrong, floor),
        Err(Error::Authentication)
    ));
    let mut wrong = f.config();
    wrong.identity = spiffe("other");
    assert!(matches!(
        DurableAuditLedger::open(wrong, floor),
        Err(Error::Authentication)
    ));
    let wrong_key = Secret::random().unwrap();
    let mut wrong = f.config();
    wrong.key = &wrong_key;
    assert!(matches!(
        DurableAuditLedger::open(wrong, floor),
        Err(Error::Authentication)
    ));
    floor.digest = sha256(b"invalid witness");
    assert!(DurableAuditLedger::open(f.config(), floor).is_err());
    fs::remove_file(f.witness.path().join("audit-head")).unwrap();
    assert!(DurableAuditLedger::open(f.config(), floor).is_err());
    assert!(DurableAuditLedger::create(f.config()).is_err());
}

#[test]
fn corrupt_prefix_missing_acknowledged_data_or_restore_of_both_files_refuses_startup() {
    let f = Fixture::new();
    let mut j = DurableAuditLedger::create(f.config()).unwrap();
    let log = f.data.path().join("audit.log");
    let guard = f.witness.path().join("audit-head");
    let genesis = j.head().unwrap();
    let old = fs::read(&log).unwrap();
    let old_guard = fs::read(&guard).unwrap();
    let (_, key, enrolled) = f.world.enrol_node("pilot", T0);
    j.register_node_chain(enrolled.chain, T0).unwrap();
    j.append_receipt(first(&key), T0).unwrap();
    let floor = j.head().unwrap();
    drop(j);
    let mut corrupt = fs::read(&log).unwrap();
    corrupt[8] ^= 0x20;
    fs::write(&log, &corrupt).unwrap();
    assert!(matches!(
        DurableAuditLedger::open(f.config(), genesis),
        Err(Error::Authentication)
    ));
    fs::write(&log, &old).unwrap();
    assert!(DurableAuditLedger::open(f.config(), genesis).is_err());
    fs::write(&guard, old_guard).unwrap();
    assert!(DurableAuditLedger::open(f.config(), floor).is_err());
}

#[test]
fn failed_head_commit_latches_reads_and_writes_until_operator_repairs_only_uncommitted_tail() {
    let f = Fixture::new();
    let mut j = DurableAuditLedger::create(f.config()).unwrap();
    let genesis = j.head().unwrap();
    let (_, key, enrolled) = f.world.enrol_node("pilot", T0);
    j.register_node_chain(enrolled.chain, T0).unwrap();
    let floor = j.head().unwrap();
    // Make the temporary commit file uncreatable without changing the actual witness.
    let temp = f.witness.path().join("audit-head.tmp");
    fs::create_dir(&temp).unwrap();
    assert!(matches!(
        j.append_receipt(first(&key), T0),
        Err(Error::Guard(_))
    ));
    assert!(matches!(j.ledger(), Err(Error::Unavailable)));
    assert!(matches!(
        j.append_receipt(first(&key), T0),
        Err(Error::Unavailable)
    ));
    drop(j);
    fs::remove_dir(&temp).unwrap();
    assert!(matches!(
        DurableAuditLedger::open(f.config(), floor),
        Err(Error::Tail)
    ));
    assert!(DurableAuditLedger::repair_tail(f.config(), genesis).is_err());
    let mut j = DurableAuditLedger::repair_tail(f.config(), floor).unwrap();
    assert_eq!(j.ledger().unwrap().chain_len(&spiffe("pilot")), 0);
    j.append_receipt(first(&key), T0).unwrap();
    let end = j.head().unwrap();
    drop(j);
    let log = f.data.path().join("audit.log");
    fs::OpenOptions::new()
        .append(true)
        .open(&log)
        .unwrap()
        .write_all(&[0, 1])
        .unwrap();
    assert!(matches!(
        DurableAuditLedger::open(f.config(), end),
        Err(Error::Tail)
    ));
    let j = DurableAuditLedger::repair_tail(f.config(), end).unwrap();
    assert_eq!(j.ledger().unwrap().chain_len(&spiffe("pilot")), 1);
}

#[test]
fn untrusted_submit_and_quarantine_signatures_never_advance_the_durable_head() {
    for quarantine in [false, true] {
        let f = Fixture::new();
        let other = AuditTestWorld::new();
        let (node, key, enrolled) = f.world.enrol_node("pilot", T0);
        let mut j = DurableAuditLedger::create(f.config()).unwrap();
        j.register_node_chain(enrolled.chain, T0).unwrap();
        let signed = first(&key);
        if quarantine {
            j.submit_checkpoint(checkpoint(&key, 1, &signed), &f.world.km, at(2))
                .unwrap();
        } else {
            j.append_receipt(signed.clone(), T0).unwrap();
        }
        let floor = j.head().unwrap();
        if quarantine {
            assert!(
                j.quarantine_checkpoints(
                    &Fixture::node(),
                    &[1],
                    &spiffe("operator"),
                    &other.km,
                    at(3)
                )
                .is_err()
            );
        } else {
            assert!(
                j.submit_checkpoint(checkpoint(&key, 1, &signed), &other.km, at(2))
                    .is_err()
            );
        }
        assert!(matches!(j.ledger(), Err(Error::Unavailable)));
        drop(j);
        let reopened = DurableAuditLedger::open(f.config(), floor).unwrap();
        assert_eq!(reopened.head().unwrap(), floor);
        let ledger = reopened.ledger().unwrap();
        assert!(
            ledger
                .quarantined_checkpoints_for_instance(&Fixture::node())
                .is_empty()
        );
        if quarantine {
            assert_eq!(ledger.checkpoints(&node).len(), 1);
            assert_eq!(
                ledger.checkpoints(&node)[0].status,
                CheckpointStatus::PendingReceiptVerification
            );
        } else {
            assert!(ledger.checkpoints(&node).is_empty());
        }
    }
}

#[test]
fn repeated_signer_outages_do_not_append_empty_retries() {
    let f = Fixture::new();
    let (_, key, enrolled) = f.world.enrol_node("pilot", T0);
    let mut j = DurableAuditLedger::create(f.config()).unwrap();
    j.register_node_chain(enrolled.chain, T0).unwrap();
    let receipt = first(&key);
    j.append_receipt(receipt.clone(), T0).unwrap();
    f.world.km.set_unavailable(true);
    j.submit_checkpoint(checkpoint(&key, 1, &receipt), &f.world.km, at(2))
        .unwrap();
    let floor = j.head().unwrap();
    for t in 3..=6 {
        assert_eq!(
            j.countersign_pending_checkpoints(&f.world.km, at(t))
                .unwrap(),
            0
        );
        assert_eq!(j.head().unwrap(), floor);
    }
    drop(j);
    let mut j = DurableAuditLedger::open(f.config(), floor).unwrap();
    f.world.km.set_unavailable(false);
    assert_eq!(
        j.countersign_pending_checkpoints(&f.world.km, at(7))
            .unwrap(),
        1
    );
    assert!(j.head().unwrap().bytes > floor.bytes);
}

#[test]
fn wrong_signing_root_on_retry_never_commits_an_unverifiable_checkpoint() {
    let f = Fixture::new();
    let rogue = AuditTestWorld::new();
    let (node, key, enrolled) = f.world.enrol_node("pilot", T0);
    let mut j = DurableAuditLedger::create(f.config()).unwrap();
    j.register_node_chain(enrolled.chain, T0).unwrap();
    let signed = first(&key);
    j.append_receipt(signed.clone(), T0).unwrap();
    f.world.km.set_unavailable(true);
    j.submit_checkpoint(checkpoint(&key, 1, &signed), &f.world.km, at(2))
        .unwrap();
    let floor = j.head().unwrap();
    assert!(j.countersign_pending_checkpoints(&rogue.km, at(3)).is_err());
    assert!(matches!(j.ledger(), Err(Error::Unavailable)));
    drop(j);
    let mut j = DurableAuditLedger::open(f.config(), floor).unwrap();
    assert_eq!(j.head().unwrap(), floor);
    assert!(matches!(
        j.ledger().unwrap().checkpoints(&node)[0].status,
        CheckpointStatus::PendingCountersignature
    ));
    f.world.km.set_unavailable(false);
    assert_eq!(
        j.countersign_pending_checkpoints(&f.world.km, at(4))
            .unwrap(),
        1
    );
}

#[test]
fn interrupted_countersigning_recovers_the_committed_batch_and_retries_only_the_rest() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tatarus_core::{KeyCustody, SpiffeId};
    use tatarus_crypto::{DerivationMaster, KeyManager, KeyManagerError, PublicKey, RootKeyClass};

    // Return an unrelated signature on the first call of the second batch.
    struct Interrupted<'a> {
        manager: &'a dyn KeyManager,
        calls: AtomicUsize,
    }
    impl KeyManager for Interrupted<'_> {
        fn custody(&self) -> KeyCustody {
            self.manager.custody()
        }
        fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError> {
            self.manager.root_public_key(class)
        }
        fn sign_with_root(
            &self,
            class: RootKeyClass,
            caller: &SpiffeId,
            message: &[u8],
        ) -> Result<Vec<u8>, KeyManagerError> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 64 {
                return self.manager.sign_with_root(class, caller, b"unrelated");
            }
            self.manager.sign_with_root(class, caller, message)
        }
        fn derive(
            &self,
            master: DerivationMaster,
            caller: &SpiffeId,
            info: &[&[u8]],
        ) -> Result<Secret<32>, KeyManagerError> {
            self.manager.derive(master, caller, info)
        }
    }

    let f = Fixture::new();
    let (node, key, enrolled) = f.world.enrol_node("pilot", T0);
    let mut journal = DurableAuditLedger::create(f.config()).unwrap();
    journal.register_node_chain(enrolled.chain, T0).unwrap();
    let receipt = first(&key);
    journal.append_receipt(receipt.clone(), T0).unwrap();
    f.world.km.set_unavailable(true);
    for seq in 1..=65 {
        journal
            .submit_checkpoint(checkpoint(&key, seq, &receipt), &f.world.km, at(2))
            .unwrap();
    }
    let floor = journal.head().unwrap();
    f.world.km.set_unavailable(false);
    let interrupted = Interrupted {
        manager: &f.world.km,
        calls: AtomicUsize::new(0),
    };
    assert!(
        journal
            .countersign_pending_checkpoints(&interrupted, at(3))
            .is_err()
    );
    assert!(matches!(journal.ledger(), Err(Error::Unavailable)));
    drop(journal);

    let mut journal = DurableAuditLedger::open(f.config(), floor).unwrap();
    let records = journal.ledger().unwrap().checkpoints(&node);
    assert_eq!(records.len(), 65);
    assert!(records[..64].iter().all(|cp| matches!(
        cp.status,
        CheckpointStatus::Countersigned { countersigned_at, .. } if countersigned_at == at(3)
    )));
    assert_eq!(
        records[64].status,
        CheckpointStatus::PendingCountersignature
    );
    assert_eq!(
        journal
            .countersign_pending_checkpoints(&f.world.km, at(4))
            .unwrap(),
        1
    );
    let finished = journal.head().unwrap();
    drop(journal);

    f.world.km.set_unavailable(true);
    let mut journal = DurableAuditLedger::open(f.config(), finished).unwrap();
    assert!(matches!(
        journal.ledger().unwrap().checkpoints(&node)[64].status,
        CheckpointStatus::Countersigned { countersigned_at, .. } if countersigned_at == at(4)
    ));
    assert_eq!(
        journal
            .countersign_pending_checkpoints(&f.world.km, at(5))
            .unwrap(),
        0
    );
    assert_eq!(journal.head().unwrap(), finished);
}

#[test]
fn redundant_registration_and_oversized_spool_keep_the_head_and_writer_usable() {
    let f = Fixture::new();
    let mut same = f.config();
    same.head_dir = same.data_dir;
    assert!(matches!(
        DurableAuditLedger::create(same),
        Err(Error::Mismatch)
    ));
    let (_, key, enrolled) = f.world.enrol_node("pilot", T0);
    let mut j = DurableAuditLedger::create(f.config()).unwrap();
    j.register_node_chain(enrolled.chain.clone(), T0).unwrap();
    let registered = j.head().unwrap();
    assert!(j.records_active_chain(&enrolled.chain).unwrap());
    j.register_node_chain(enrolled.chain, T0).unwrap();
    assert_eq!(j.head().unwrap(), registered);
    j.mark_unflushed_disconnect(&Fixture::node(), at(1))
        .unwrap();
    let floor = j.head().unwrap();
    let signed = first(&key);
    let mut too_large = signed.clone();
    too_large.envelope.payload = vec![0; 8 * 1024 * 1024];
    assert!(matches!(
        j.recover_spool_gap(&Fixture::node(), vec![too_large], at(2)),
        Err(Error::Limit)
    ));
    assert_eq!(j.head().unwrap(), floor);
    j.recover_spool_gap(&Fixture::node(), vec![signed], at(2))
        .unwrap();
}

#[test]
fn rotation_cannot_retroactively_invalidate_a_committed_checkpoint() {
    let f = Fixture::new();
    let (node, key, enrolled) = f.world.enrol_node("pilot", T0);
    let mut j = DurableAuditLedger::create(f.config()).unwrap();
    j.register_node_chain(enrolled.chain, T0).unwrap();
    let receipt = first(&key);
    j.append_receipt(receipt.clone(), T0).unwrap();
    j.submit_checkpoint(checkpoint(&key, 1, &receipt), &f.world.km, at(2))
        .unwrap();
    let head = j.head().unwrap();
    let (_, _, stale) = f.world.enrol_node("pilot", at(1));
    assert!(matches!(
        j.register_node_chain(stale.chain, at(3)),
        Err(Error::Rejected(LedgerError::InvalidKeyRotation))
    ));
    assert_eq!(j.head().unwrap(), head);
    let (_, _, next) = f.world.enrol_node("pilot", at(4));
    j.register_node_chain(next.chain, at(4)).unwrap();
    drop(j);
    let mut j = DurableAuditLedger::open(f.config(), head).unwrap();
    j.ledger()
        .unwrap()
        .verify_stored_checkpoint(&Fixture::node(), 1, &f.world.roots)
        .unwrap();
    assert!(j.append_receipt(first(&key), at(5)).is_err());
    assert_eq!(j.ledger().unwrap().chain_len(&node), 1);
}

#[test]
fn independent_replica_progress_survives_partial_retry_and_fenced_restore() {
    let mut f = Fixture::new();
    f.members.insert(NodeInstanceId::new(
        spiffe("second"),
        Some(default_pod_uid()),
    ));
    let mut j = DurableAuditLedger::create(f.config()).unwrap();
    f.world.km.set_unavailable(true);
    for (name, received) in [("pilot", at(2)), ("second", at(6))] {
        let (node, key, enrolled) = f.world.enrol_node(name, T0);
        j.register_node_chain(enrolled.chain, T0).unwrap();
        let cp = SignedCheckpoint::sign(
            CheckpointPayload {
                schema: CHECKPOINT_SCHEMA.to_owned(),
                node_id: node,
                pod_uid: Some(default_pod_uid()),
                checkpoint_seq: 1,
                tree_size: 0,
                merkle_root: MerkleTree::new().root(),
                last_receipt_link_hash: None,
                signed_at: at(1),
            },
            &key,
        )
        .unwrap();
        j.submit_checkpoint(cp, &f.world.km, received).unwrap();
    }
    f.world.km.set_unavailable(false);
    // The retry clock predates the second replica's arrival only.
    let floor = j.head().unwrap();
    assert!(matches!(
        j.countersign_pending_checkpoints(&f.world.km, at(4)),
        Err(Error::Rejected(LedgerError::InvalidCountersignature(_)))
    ));
    let progress = j.head().unwrap();
    assert!(progress.bytes > floor.bytes);
    drop(j);
    let data = TempDir::new().unwrap();
    let head = TempDir::new().unwrap();
    fs::copy(
        f.data.path().join("audit.log"),
        data.path().join("audit.log"),
    )
    .unwrap();
    fs::copy(
        f.witness.path().join("audit-head"),
        head.path().join("audit-head"),
    )
    .unwrap();
    let config = JournalConfig {
        data_dir: data.path(),
        head_dir: head.path(),
        ..f.config()
    };
    let mut recovered = DurableAuditLedger::open(config, progress).unwrap();
    assert!(matches!(
        recovered.ledger().unwrap().checkpoints(&spiffe("pilot"))[0].status,
        CheckpointStatus::Countersigned { .. }
    ));
    assert!(matches!(
        recovered.ledger().unwrap().checkpoints(&spiffe("second"))[0].status,
        CheckpointStatus::PendingCountersignature
    ));
    assert_eq!(
        recovered
            .countersign_pending_checkpoints(&f.world.km, at(7))
            .unwrap(),
        1
    );
}

#[test]
fn clock_refusal_after_verifying_pending_receipts_is_consistent_across_replay() {
    let f = Fixture::new();
    let (node, key, enrolled) = f.world.enrol_node("pilot", T0);
    let mut j = DurableAuditLedger::create(f.config()).unwrap();
    j.register_node_chain(enrolled.chain, T0).unwrap();
    let receipt = first(&key);
    j.submit_checkpoint(checkpoint(&key, 1, &receipt), &f.world.km, at(4))
        .unwrap();
    j.append_receipt(receipt, at(5)).unwrap();
    assert!(matches!(
        j.countersign_pending_checkpoints(&f.world.km, at(3)),
        Err(Error::Rejected(LedgerError::InvalidCountersignature(_)))
    ));
    let status = j.ledger().unwrap().checkpoints(&node)[0].status.clone();
    assert!(matches!(status, CheckpointStatus::PendingCountersignature));
    let floor = j.head().unwrap();
    assert!(matches!(
        j.countersign_pending_checkpoints(&f.world.km, at(3)),
        Err(Error::Rejected(LedgerError::InvalidCountersignature(_)))
    ));
    assert_eq!(j.head().unwrap(), floor);
    drop(j);
    let mut recovered = DurableAuditLedger::open(f.config(), floor).unwrap();
    assert_eq!(
        recovered.ledger().unwrap().checkpoints(&node)[0].status,
        status
    );
    assert_eq!(
        recovered
            .countersign_pending_checkpoints(&f.world.km, at(6))
            .unwrap(),
        1
    );
}

#[test]
fn journal_refuses_symlinked_directories_parent_traversal_and_writable_modes() {
    use std::os::unix::fs::symlink;

    let f = Fixture::new();
    let j = DurableAuditLedger::create(f.config()).unwrap();
    let floor = j.head().unwrap();
    drop(j);

    let outer = TempDir::new().unwrap();
    fs::set_permissions(outer.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let data_link = outer.path().join("data-link");
    symlink(f.data.path(), &data_link).unwrap();
    let head_link = outer.path().join("head-link");
    symlink(f.witness.path(), &head_link).unwrap();

    // Symlinked data_dir or head_dir must be refused on both open and open_read_only.
    let mut cfg = f.config();
    cfg.data_dir = &data_link;
    assert!(DurableAuditLedger::open(cfg, floor).is_err());
    let mut cfg = f.config();
    cfg.data_dir = &data_link;
    assert!(DurableAuditLedger::open_read_only(cfg, floor).is_err());

    let mut cfg = f.config();
    cfg.head_dir = &head_link;
    assert!(DurableAuditLedger::open(cfg, floor).is_err());
    let mut cfg = f.config();
    cfg.head_dir = &head_link;
    assert!(DurableAuditLedger::open_read_only(cfg, floor).is_err());

    // Parent traversal (`..`), trailing `/`, and `.` segments must be refused even on symlinks.
    let data_name = f.data.path().file_name().unwrap();
    let traversal = f.data.path().join("..").join(data_name);
    let mut cfg = f.config();
    cfg.data_dir = &traversal;
    assert!(DurableAuditLedger::open(cfg, floor).is_err());
    let mut cfg = f.config();
    cfg.data_dir = &traversal;
    assert!(DurableAuditLedger::open_read_only(cfg, floor).is_err());

    let trailing = std::path::PathBuf::from(format!("{}/", data_link.display()));
    let dotted = data_link.join(".");
    for bad in [&trailing, &dotted] {
        let mut cfg = f.config();
        cfg.data_dir = bad;
        assert!(DurableAuditLedger::open(cfg, floor).is_err());
        let mut cfg = f.config();
        cfg.data_dir = bad;
        assert!(DurableAuditLedger::open_read_only(cfg, floor).is_err());
    }

    // Group-writable data_dir must be refused even in open_read_only.
    fs::set_permissions(f.data.path(), fs::Permissions::from_mode(0o770)).unwrap();
    assert!(DurableAuditLedger::open_read_only(f.config(), floor).is_err());
    fs::set_permissions(f.data.path(), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(DurableAuditLedger::open_read_only(f.config(), floor).is_ok());
}

#[test]
fn changed_journal_directories_stop_writes_and_snapshot_exports() {
    let f = Fixture::new();
    let mut journal = DurableAuditLedger::create(f.config()).unwrap();
    let floor = journal.head().unwrap();
    let snapshot = DurableAuditLedger::open_read_only(f.config(), floor).unwrap();
    let (_, _, enrolled) = f.world.enrol_node("pilot", T0);

    fs::set_permissions(f.witness.path(), fs::Permissions::from_mode(0o770)).unwrap();
    assert!(snapshot.write_receipt_stream(&mut Vec::new()).is_err());
    fs::set_permissions(f.witness.path(), fs::Permissions::from_mode(0o700)).unwrap();
    snapshot.write_receipt_stream(&mut Vec::new()).unwrap();

    // A replacement with valid permissions is still a different directory.
    let outer = TempDir::new().unwrap();
    let moved = outer.path().join("moved");
    fs::rename(f.data.path(), &moved).unwrap();
    fs::create_dir(f.data.path()).unwrap();
    fs::set_permissions(f.data.path(), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(
        snapshot.write_receipt_stream(&mut Vec::new()),
        Err(Error::Mismatch)
    ));
    assert!(matches!(
        journal.register_node_chain(enrolled.chain, T0),
        Err(Error::Mismatch)
    ));
    assert!(matches!(journal.head(), Err(Error::Unavailable)));
    assert_eq!(
        fs::metadata(moved.join("audit.log")).unwrap().len(),
        floor.bytes
    );
    assert!(!f.data.path().join("audit.log").exists());
}
