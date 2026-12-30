//! Reconcile signed receipts from a reopened encrypted journal against the
//! exact resource commitment and the recovered outcome. The link is local.
//! The test retains a minimum head in process and simulates checkpoint
//! acknowledgements. It cannot establish independent custody or host recovery.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tatarus_audit_ledger::chain::journal::{DurableAuditLedger, JournalConfig, JournalHead};
use tatarus_audit_ledger::reconcile_bridge::reconcile_verified_records;
use tatarus_audit_ledger::{AuditLedger, NodeInstanceId, ReplicaLimits};
use tatarus_core::{Namespace, OperationId, UnixMillis};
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

struct ReceiptJournal {
    data: TempDir,
    heads: TempDir,
    key: Secret<32>,
    roots: Arc<TrustRoots>,
    members: BTreeSet<NodeInstanceId>,
}

impl ReceiptJournal {
    fn config(&self) -> JournalConfig<'_> {
        JournalConfig {
            data_dir: self.data.path(),
            head_dir: self.heads.path(),
            identity: common::spiffe("audit", "ledger"),
            partition: Namespace::parse("pilot").unwrap(),
            key: &self.key,
            roots: &self.roots,
            members: &self.members,
            limits: ReplicaLimits::default(),
        }
    }
}

struct LocalLink {
    journal: Arc<ReceiptJournal>,
    pin: Arc<Mutex<JournalHead>>,
    stream: NodeInstanceId,
    checkpoints: u64,
}

fn refused(error: impl std::fmt::Display) -> LinkError {
    LinkError::Refused(error.to_string())
}

// Reopen on each call. Only bytes committed to disk can satisfy position()
// or the subsequent audit. The spool owns the only active writer.
impl LedgerLink for LocalLink {
    fn position(&mut self) -> Result<Position, LinkError> {
        let pin = *self.pin.lock().unwrap();
        let durable = DurableAuditLedger::open(self.journal.config(), pin).map_err(refused)?;
        let ledger = durable.ledger().map_err(refused)?;
        Ok(Position {
            receipts: ledger.chain_len_for_instance(&self.stream),
            checkpoints: self.checkpoints,
        })
    }

    fn deliver(&mut self, entries: &[Spooled]) -> Result<(), LinkError> {
        let mut pin = self.pin.lock().unwrap();
        let mut durable = DurableAuditLedger::open(self.journal.config(), *pin).map_err(refused)?;
        for entry in entries {
            match entry {
                Spooled::Receipt(receipt) => {
                    durable
                        .append_receipt(receipt.clone(), NOW)
                        .map_err(refused)?;
                    *pin = durable.head().map_err(refused)?;
                }
                // Checkpoint custody remains outside this pilot.
                Spooled::Checkpoint(_) => self.checkpoints = self.checkpoints.saturating_add(1),
            }
        }
        Ok(())
    }

    fn close_flushed(&mut self) -> Result<(), LinkError> {
        let mut pin = self.pin.lock().unwrap();
        let mut durable = DurableAuditLedger::open(self.journal.config(), *pin).map_err(refused)?;
        durable
            .close_stream_flushed(&self.stream)
            .map_err(refused)?;
        *pin = durable.head().map_err(refused)?;
        Ok(())
    }
}

pub(super) struct Trial {
    dir: TempDir,
    writer: Writer,
    receipts: Arc<ReceiptJournal>,
    pin: Arc<Mutex<JournalHead>>,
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
        let receipts = Arc::new(ReceiptJournal {
            data: super::private_dir(),
            heads: super::private_dir(),
            key: Secret::<32>::random().unwrap(),
            roots: world.pki.roots.clone(),
            members: BTreeSet::from([stream.clone()]),
        });
        let pin = {
            let mut durable = DurableAuditLedger::create(receipts.config()).unwrap();
            durable.register_node_chain(node.chain, NOW).unwrap();
            Arc::new(Mutex::new(durable.head().unwrap()))
        };
        let link = LocalLink {
            journal: receipts.clone(),
            pin: pin.clone(),
            stream: stream.clone(),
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
                receipts,
                pin,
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
        // A different externally retained head must stop replay. Then
        // recover using the exact head retained on successful delivery.
        let pin = *self.pin.lock().unwrap();
        let mut wrong = pin;
        wrong.digest = tatarus_crypto::sha256(b"another trial");
        assert!(DurableAuditLedger::open(self.receipts.config(), wrong).is_err());
        let reopened = DurableAuditLedger::open(self.receipts.config(), pin).unwrap();
        assert_eq!(reopened.head().unwrap(), pin);
        let ledger = reopened.ledger().unwrap();
        assert_eq!(ledger.chain_len(&engine()), flushed.receipts);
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
            ledger.recorded_operation_ids(),
            BTreeSet::from([effect.operation.clone()])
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
        let open = reconcile_verified_records(ledger, &records, &[], later);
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
            check_reconciliation(ledger, &durable, &intent.operation_id, later);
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

/// The gateway still sees a fresh list. Only the minting service has lost
/// its proof or learned of the transaction kill after the owner approved.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approved_write_needs_current_clearance_at_the_token_service() {
    use super::{EnvoyResponse, Harness, Pilot, submit_body};
    use tatarus_core::Clock as _;
    use tatarus_revocation_state::revocation::{Kill, Kind, Selector};

    for revoked in [false, true] {
        let pilot = Box::pin(Pilot::new()).await;
        let world = &pilot.world;
        let harness = Harness::start_gateway_as(
            pilot.deployment,
            pilot.ca,
            world.clock.clone(),
            pilot.source,
            |settings| settings,
        )
        .await;
        let mut envoy = harness.envoy().await;
        world.renew_heartbeat();
        assert!(world.mint_view.is_current());
        if revoked {
            let selector = Selector {
                tenant: "finance".to_owned(),
                kind: Kind::Transaction,
                value: pilot.root.claims.txn.as_str().to_owned(),
            };
            let mut authority = world.authority.lock().unwrap();
            let kill = Kill::operator(selector, "operator-1", "drill");
            let record = authority.kill(kill).unwrap();
            world.mint_view.apply_entry(&record).unwrap();
            assert!(!world.mint_view.is_current());
            world.clock.advance(Duration::from_millis(1));
            let tick = u64::try_from(world.clock.now().0).unwrap();
            let proof = authority.heartbeat(tick).unwrap();
            world
                .mint_view
                .apply_heartbeat(&proof, tick, std::time::Instant::now())
                .unwrap();
            assert!(world.mint_view.is_current());
        } else {
            world.mint_view.require_fresh_heartbeat();
            assert!(!world.mint_view.is_current());
        }
        let (stream, reply) =
            submit_body(&mut envoy, world, &pilot.root.compact_jws, &pilot.body).await;
        assert!(matches!(
            reply.response,
            Some(EnvoyResponse::ImmediateResponse(_))
        ));
        assert_eq!(stream.finish().await, 0);
        drop(envoy);
        harness.stop().await;
        let records = world.replicas.sorted(&world.pki.roots);
        // A gateway refusal before exchange cannot satisfy this test.
        assert_eq!(records.intents.len(), 1);
        assert!(records.mints.is_empty());
        assert!(pilot.tokens.records().is_empty());
        pilot.tokens.stop().await;
        drop(pilot.connector);
        assert!(pilot.store.stop().await.reopen().await.journal().is_empty());
    }
}
