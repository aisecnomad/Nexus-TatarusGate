//! Exercise the same journal and receipt signing paths as a gateway. The
//! transport to the ledger is local and the ledger is in memory. This does
//! not test loss of the gateway's host or an independent checkpoint store.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tatarus_audit_ledger::reconcile_bridge::reconcile_verified_records;
use tatarus_audit_ledger::{AuditLedger, NodeInstanceId};
use tatarus_core::{OperationId, UnixMillis};
use tatarus_crypto::Secret;
use tatarus_crypto::aead::SealingKey;
use tatarus_crypto::dsse::Envelope;
use tatarus_dispatch_record::{DispatchRecorder, RecorderConfig};
use tatarus_extproc_server::deployment::{Deployment, TokenServiceExchange};
use tatarus_receipt_spool::{
    LedgerLink, LinkError, NoObserver, Position, Spool, SpoolConfig, Spooled,
};
use tatarus_trust::TrustRoots;
use tatarus_wal::outbox::OutcomeJournal;
use tatarus_wal::reconcile::VerifiedRecords;
use tatarus_wal::{FindingKind, Writer};
use tempfile::TempDir;

use super::{NOW, World, common, engine};

struct LocalLink {
    ledger: Arc<Mutex<AuditLedger>>,
    roots: Arc<TrustRoots>,
    checkpoints: u64,
}

impl LedgerLink for LocalLink {
    fn position(&mut self) -> Result<Position, LinkError> {
        Ok(Position {
            receipts: self.ledger.lock().unwrap().chain_len(&engine()),
            checkpoints: self.checkpoints,
        })
    }

    fn deliver(&mut self, entries: &[Spooled]) -> Result<(), LinkError> {
        let mut ledger = self.ledger.lock().unwrap();
        for entry in entries {
            match entry {
                Spooled::Receipt(receipt) => {
                    ledger
                        .append_receipt(receipt, &self.roots, NOW)
                        .map_err(|e| LinkError::Refused(e.to_string()))?;
                }
                // This pilot tests receipt signatures and the operation join,
                // not independent checkpoint signing or witnessing.
                Spooled::Checkpoint(_) => self.checkpoints = self.checkpoints.saturating_add(1),
            }
        }
        Ok(())
    }

    fn close_flushed(&mut self) -> Result<(), LinkError> {
        self.ledger
            .lock()
            .unwrap()
            .close_stream_flushed(&engine())
            .map_err(|e| LinkError::Refused(e.to_string()))
    }
}

pub(super) struct Trial {
    dir: TempDir,
    writer: Writer,
    ledger: Arc<Mutex<AuditLedger>>,
    spool: Spool,
}

impl Trial {
    pub(super) fn new(
        world: &World,
        exchange: TokenServiceExchange,
        working: Vec<Envelope>,
    ) -> (Deployment<TokenServiceExchange>, Self) {
        let dir = TempDir::new().unwrap();
        let node = world.pki.node(&engine());
        let signer = world.pki.signer(&node);
        let writer = signer.writer().clone();
        let journal = OutcomeJournal::open(
            &dir.path().join("dispatch-outcomes"),
            writer.clone(),
            (*world.pki.roots).clone(),
        )
        .unwrap();
        let recorder = DispatchRecorder::new(
            world.replicas.client(2, Duration::from_secs(1)),
            signer,
            world.clock.clone(),
            RecorderConfig::default(),
        )
        .with_outcome_journal(journal);

        let stream = NodeInstanceId {
            node_id: engine(),
            pod_uid: None,
        };
        let mut ledger = AuditLedger::new(common::spiffe("audit", "ledger"));
        ledger
            .register_node_chain(node.chain, &world.pki.roots, NOW)
            .unwrap();
        let ledger = Arc::new(Mutex::new(ledger));
        let link = LocalLink {
            ledger: ledger.clone(),
            roots: world.pki.roots.clone(),
            checkpoints: 0,
        };
        let spool = Spool::open(
            SpoolConfig::new(dir.path().join("spool"), stream.clone(), 64),
            SealingKey::new(&Secret::<32>::random().unwrap()).unwrap(),
            node.key,
            world.clock.clone(),
            Box::new(link),
            Arc::new(NoObserver),
        )
        .unwrap();
        let deployment = world
            .build_with_recorder(Some(600), exchange, working, recorder)
            .with_receipt_spool(spool.recorder(), stream, 1)
            .unwrap();
        (
            deployment,
            Self {
                dir,
                writer,
                ledger,
                spool,
            },
        )
    }

    pub(super) async fn recover(
        self,
        world: &World,
        before: usize,
        journal: &[tatarus_connector::JournalEntry],
    ) {
        let flushed = self.spool.shutdown(Duration::from_secs(5));
        assert!(
            flushed.flushed && flushed.receipts > 0 && flushed.lost == 0,
            "{flushed:?}"
        );
        let replicas = &world.replicas;
        let failed = replicas.refused_outcome().await;
        assert_eq!(replicas.holders(&failed), 0);
        replicas.end_disk_outage_after_one_request(before).await;
        let records = replicas.sorted(&world.pki.roots);
        assert_eq!(records.intents.len(), 1);
        assert_eq!(records.mints.len(), 1);
        assert_eq!(records.approval_uses.len(), 1);
        assert!(records.outcomes.is_empty());
        assert_eq!(records.intents[0].writer(), &self.writer);
        let intent = records.intents[0].statement();
        // Independently read the effect committed by the resource. One
        // receipt and one WAL intent can still refer to the wrong write.
        let [commit] = journal else {
            panic!("expected a single resource effect")
        };
        let effect = &commit.evidence;
        assert!(!commit.retracted);
        assert_eq!(
            self.ledger.lock().unwrap().recorded_operation_ids(),
            std::collections::BTreeSet::from([effect.operation.clone()])
        );
        assert_eq!(intent.operation_id, effect.operation);
        assert_eq!(intent.request_digest, effect.request_digest);
        assert_eq!(intent.approval_h, Some(effect.approval_h));
        let key = tatarus_canon::canonical_bytes_of(&commit.note.key).unwrap();
        assert_eq!(
            intent.idempotency_key_digest,
            Some(tatarus_crypto::sha256(&key))
        );
        let mint = records.mints[0].statement();
        assert_eq!(mint.operation_id.as_ref(), Some(&effect.operation));
        assert_eq!(mint.request_digest, Some(effect.request_digest));
        assert_eq!(mint.approval_h, Some(effect.approval_h));
        assert_eq!(mint.audience, intent.target);
        let used = records.approval_uses[0].statement();
        assert_eq!(used.operation_id, effect.operation);
        assert_eq!(used.h, effect.approval_h);
        // Reversible writes requiring approval use high-impact recording.
        assert!(intent.high_impact && intent.approval_h.is_some());
        // Evaluate the report past both grace periods. Do not move the
        // gateway's own clock or change any signed statement.
        let later = intent.call_deadline.plus(common::HOUR);
        let open = reconcile_verified_records(&self.ledger.lock().unwrap(), &records, &[], later);
        assert_eq!(open.wal_findings.len(), 2, "{open:?}");
        for kind in [
            FindingKind::IntentWithoutOutcome,
            FindingKind::ApprovalUseWithoutOutcome,
        ] {
            assert!(
                open.wal_findings.iter().any(
                    |f| f.kind == kind && f.operation_id.as_ref() == Some(&intent.operation_id)
                )
            );
        }

        // The gateway has stopped. A fresh journal owns the directory,
        // verifies the original writer and has no access to the connector.
        let reopen = || {
            OutcomeJournal::open(
                &self.dir.path().join("dispatch-outcomes"),
                self.writer.clone(),
                (*world.pki.roots).clone(),
            )
            .unwrap()
        };
        let wal = replicas.client(2, Duration::from_secs(1));
        assert_eq!(reopen().recover(&wal, NOW).await.unwrap(), 0);
        assert!(replicas.holders(&failed) >= 2);
        replicas.verify_recovery(2).await;
        let attempts = replicas.appends_attempted();
        assert_eq!(reopen().recover(&wal, NOW).await.unwrap(), 0);
        assert_eq!(
            replicas.appends_attempted(),
            attempts,
            "acknowledged outcome re-sent"
        );
        for durable in replicas.recovered().await {
            assert_eq!(durable.outcomes.len(), 1);
            assert_eq!(durable.outcomes[0].digest(), failed);
            assert_eq!(
                durable.outcomes[0].statement().operation_id,
                intent.operation_id
            );
            assert_eq!(durable.outcomes[0].writer(), &self.writer);
            check_reconciliation(
                &self.ledger.lock().unwrap(),
                &durable,
                &intent.operation_id,
                later,
            );
        }
    }
}

// Remove each item from a copy of the verified data. The report must name
// the operation and the missing evidence, even if all other records remain.
fn check_reconciliation(
    ledger: &AuditLedger,
    records: &VerifiedRecords,
    operation: &OperationId,
    later: UnixMillis,
) {
    let complete = reconcile_verified_records(ledger, records, &[], later);
    assert!(complete.is_clean(), "{complete:?}");
    let expect_missing = |kind, receipts: &AuditLedger, partial: &VerifiedRecords| {
        let report = reconcile_verified_records(receipts, partial, &[], later);
        assert!(
            report
                .wal_findings
                .iter()
                .any(|f| f.kind == kind && f.operation_id.as_ref() == Some(operation)),
            "expected {kind:?}, got {report:?}"
        );
    };
    let without = |kind, omit: fn(&mut VerifiedRecords)| {
        let mut partial = records.clone();
        omit(&mut partial);
        expect_missing(kind, ledger, &partial);
    };
    without(FindingKind::TaskGrantDisagreement, |r| {
        r.task_grants.clear()
    });
    without(FindingKind::MintWithoutIntent, |r| r.intents.clear());
    without(FindingKind::HighImpactWithoutMint, |r| r.mints.clear());
    without(FindingKind::ApprovedWithoutApprovalUse, |r| {
        r.approval_uses.clear()
    });
    without(FindingKind::IntentWithoutOutcome, |r| r.outcomes.clear());
    let empty = AuditLedger::new(common::spiffe("audit", "ledger"));
    expect_missing(FindingKind::CommittedWithoutReceipt, &empty, records);
}
