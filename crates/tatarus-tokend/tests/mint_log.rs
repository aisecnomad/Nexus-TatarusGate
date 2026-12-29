//! The Receipt WAL as the mint log: what is signed, who signs it, and when the answer is "not
//! durable". The replicas are a scripted transport; the signing is the real node signer under a
//! real enrolment chain, since the point is what the service writes and that it refuses to
//! release a token when the write fails.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tatarus_core::{
    Clock, Jti, KeyCustody, ManualClock, Reason, ResourceUri, ScopeName, Sha256Digest, SpiffeId,
    Subject, TrustDomain, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::{
    AccessPolicy, KeyManager, RootKeyClass, SignatureAlgorithm, SigningKey, SoftwareKeyStore,
    sha256,
};
use tatarus_tokend::{MintLog, WalMintLog};
use tatarus_trust::{
    CertificateRequest, NodeCertificateRequest, NodeChain, TrustRoot, TrustRoots,
    TrustRootsDocument, WorkingKeyClass, issue_key_certificate, issue_node_certificate,
};
use tatarus_wal::client::{BoxFuture, ReplicaAck, Transport, TransportError};
use tatarus_wal::statement::{MintKind, MintRecord, Scopes};
use tatarus_wal::{
    NodeSigner, ReplicaSpec, Replication, Statement, StatementKind, WalClient, WalRecord,
};
use tempfile::TempDir;
use tokio::time::Instant;

const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const HOUR: Duration = Duration::from_secs(60 * 60);
const DOMAIN: &str = "prod.tatarus.internal";

fn spiffe(ns: &str, sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/{ns}/sa/{sa}")).unwrap()
}

/// A replica that keeps what it is sent and acknowledges it, or refuses.
struct Replica {
    received: Mutex<Vec<WalRecord>>,
    refuse: AtomicBool,
}

impl Transport for Replica {
    fn append<'a>(
        &'a self,
        replica: &'a ReplicaSpec,
        record: &'a WalRecord,
        _deadline: Instant,
    ) -> BoxFuture<'a, Result<ReplicaAck, TransportError>> {
        Box::pin(async move {
            if self.refuse.load(Ordering::SeqCst) {
                return Err(TransportError::Refused(Reason::RecordUnavailable));
            }
            self.received.lock().unwrap().push(record.clone());
            Ok(ReplicaAck {
                replica: replica.identity.clone(),
                digest: record.digest(),
                position: 1,
                access_version: 1,
                access_digest: tatarus_core::Sha256Digest::from_bytes([9; 32]),
            })
        })
    }
}

struct Rig {
    _dir: TempDir,
    clock: Arc<ManualClock>,
    roots: TrustRoots,
    chain: NodeChain,
    service: SpiffeId,
    replica: Arc<Replica>,
    log: WalMintLog,
}

impl Rig {
    /// A token service node whose audit key is certified for `HOUR` from `T0`, under roots held
    /// in evaluation custody (the only custody the software key store has).
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let service = spiffe("tatarus-system", "token-service");
        let enrolment = spiffe("tatarus-system", "enrolment");
        let manager = SoftwareKeyStore::create(
            &dir.path().join("km"),
            AccessPolicy {
                issuer: service.clone(),
                revocation: spiffe("tatarus-system", "revocation"),
                freshness: spiffe("tatarus-system", "freshness"),
                enrolment: enrolment.clone(),
                ledger_checkpoint: spiffe("tatarus-system", "audit-ledger"),
                agent_card: spiffe("tatarus-system", "registry"),
                argument_hash: spiffe("tatarus-system", "gateway-hash"),
                session_seal: spiffe("tatarus-system", "gateway-session"),
                approval_code: spiffe("tatarus-system", "approval-verifier"),
                subject_map: service.clone(),
            },
        )
        .unwrap();
        let document = TrustRootsDocument::new(
            TrustDomain::parse(DOMAIN).unwrap(),
            1,
            KeyCustody::Evaluation,
            RootKeyClass::ALL
                .into_iter()
                .map(|class| TrustRoot {
                    class,
                    key: manager.root_public_key(class).unwrap(),
                    not_before: T0,
                    not_after: T0.plus(HOUR.saturating_mul(24)),
                })
                .collect(),
            Vec::new(),
        );
        let bytes = document.to_canonical_bytes().unwrap();
        let roots = TrustRoots::load(&bytes, &sha256(&bytes)).unwrap();

        let enrolment_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let enrolment_cert = issue_key_certificate(
            &manager,
            RootKeyClass::Enrolment,
            &enrolment,
            CertificateRequest {
                class: WorkingKeyClass::EnrolmentSigning,
                key: enrolment_key.public_key(),
                subject: enrolment.clone(),
                pod_uid: None,
                issued_at: T0,
                not_before: T0,
                not_after: T0.plus(HOUR.saturating_mul(10)),
            },
        )
        .unwrap();
        let node_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let chain = issue_node_certificate(
            &enrolment_key,
            &enrolment_cert,
            NodeCertificateRequest {
                key: node_key.public_key(),
                subject: service.clone(),
                pod_uid: None,
                issued_at: T0,
                not_before: T0,
                not_after: T0.plus(HOUR),
            },
        )
        .unwrap();

        let clock = Arc::new(ManualClock::new(T0));
        let signer = Arc::new(
            NodeSigner::new(
                Arc::new(node_key),
                KeyCustody::Evaluation,
                chain.clone(),
                &roots,
                clock.now(),
            )
            .unwrap(),
        );
        let replica = Arc::new(Replica {
            received: Mutex::new(Vec::new()),
            refuse: AtomicBool::new(false),
        });
        let spec = ReplicaSpec {
            address: tatarus_net::Address::new("127.0.0.1", 7000).unwrap(),
            identity: spiffe("tatarus-system", "wal-0"),
        };
        let client = WalClient::new(Replication::single(spec), replica.clone());
        Self {
            _dir: dir,
            clock: clock.clone(),
            roots,
            chain,
            service,
            replica,
            log: WalMintLog::new(signer, client, clock),
        }
    }

    fn mint(&self) -> MintRecord {
        MintRecord {
            operation_id: None,
            jti: Jti::parse("5b1d7a20-61e8-4d1f-8c2b-7e3f1a5b0001").unwrap(),
            txn: Txn::parse("del-6c3e8b30-72f9-4e20-9d3c-8f4a2b6c0001").unwrap(),
            node: self.service.clone(),
            time: T0,
            kind: MintKind::Exchange,
            sub: Subject::User(UserHandle::from_bytes([7; 8])),
            actor: spiffe("finance", "specialist-agent"),
            audience: ResourceUri::parse("https://payments.internal/mcp").unwrap(),
            scope: Scopes::new(
                std::iter::once(ScopeName::parse("payments:refund").unwrap()).collect(),
            )
            .unwrap(),
            hops_left: 1,
            approval_h: None,
            request_digest: None,
        }
    }

    fn received(&self) -> Vec<WalRecord> {
        self.replica.received.lock().unwrap().clone()
    }
}

#[tokio::test]
async fn a_mint_record_is_signed_by_the_service_node_and_reaches_the_replica() {
    let rig = Rig::new();
    let record = rig.mint();
    rig.log.record(&record).await.unwrap();

    let received = rig.received();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].kind(), StatementKind::MintRecord);
    // What the replica holds verifies under the pinned roots as the service's own statement.
    let verified = received[0]
        .verify_with_chain(&rig.chain, &rig.roots, T0)
        .unwrap();
    assert_eq!(verified.subject(), &rig.service);
    assert_eq!(verified.statement(), &Statement::Mint(record));
}

#[tokio::test]
async fn a_replica_that_does_not_acknowledge_means_the_record_is_not_durable() {
    let rig = Rig::new();
    rig.replica.refuse.store(true, Ordering::SeqCst);
    let failure = rig.log.record(&rig.mint()).await.unwrap_err();
    assert_eq!(failure.reason(), Reason::RecordUnavailable);
    assert!(rig.received().is_empty());
}

#[tokio::test]
async fn a_record_that_names_another_node_is_not_signed() {
    // The service's key vouches for the service. A record that names another minting node is
    // not one this key may sign, however the mint came to hold it.
    let rig = Rig::new();
    let mut record = rig.mint();
    record.node = spiffe("tatarus-system", "token-service-other");
    let failure = rig.log.record(&record).await.unwrap_err();
    assert_eq!(failure.reason(), Reason::RecordUnavailable);
    assert!(rig.received().is_empty(), "nothing was sent");
}

#[tokio::test]
async fn a_node_key_that_has_expired_signs_nothing() {
    let rig = Rig::new();
    rig.clock.set(T0.plus(HOUR.saturating_mul(2)));
    let failure = rig.log.record(&rig.mint()).await.unwrap_err();
    assert_eq!(failure.reason(), Reason::RecordUnavailable);
    assert!(rig.received().is_empty());
}

#[tokio::test]
async fn a_high_impact_record_is_refused_under_evaluation_custody_and_says_why() {
    // The software key store is evaluation custody. A mint made under an approval is high-impact,
    // and an evaluation key may not sign it: the caller is told that, not that the log is down,
    // and nothing is sent to the replicas.
    let rig = Rig::new();
    let mut record = rig.mint();
    record.approval_h = Some(Sha256Digest::from_bytes([9; 32]));
    let failure = rig.log.record(&record).await.unwrap_err();
    assert_eq!(failure.reason(), Reason::EvaluationKeyCustody);
    assert!(rig.received().is_empty());
}

#[tokio::test]
async fn the_records_of_one_service_are_the_same_writer() {
    // Two mints in a row are two records, both attributed to the one node.
    let rig = Rig::new();
    let first = rig.mint();
    let mut second = rig.mint();
    second.jti = Jti::parse("5b1d7a20-61e8-4d1f-8c2b-7e3f1a5b0002").unwrap();
    rig.log.record(&first).await.unwrap();
    rig.log.record(&second).await.unwrap();
    let received = rig.received();
    assert_eq!(received.len(), 2);
    let writers: BTreeSet<_> = received
        .iter()
        .map(|record| {
            record
                .verify_with_chain(&rig.chain, &rig.roots, T0)
                .unwrap()
                .subject()
                .clone()
        })
        .collect();
    assert_eq!(writers, BTreeSet::from([rig.service.clone()]));
}

#[tokio::test]
async fn an_approved_mint_requires_matching_durable_approval_use_first() {
    use tatarus_core::{OperationId, PersonId, TicketId};
    use tatarus_wal::statement::{ApprovalUse, Approver, Approvers};

    let rig = Rig::new();
    let mut record = rig.mint();
    let used = ApprovalUse {
        ticket_id: TicketId::from_random([1; 16]),
        h: sha256(b"approved"),
        txn: record.txn.clone(),
        approvers: Approvers::new(vec![Approver {
            person: PersonId::parse("person:approver").unwrap(),
            key_id: SigningKey::generate(SignatureAlgorithm::Es256)
                .unwrap()
                .key_id(),
        }])
        .unwrap(),
        time: record.time,
        operation_id: OperationId::from_random([2; 16]),
    };
    record.approval_h = Some(used.h);
    record.request_digest = Some(sha256(b"approved request"));
    record.operation_id = Some(OperationId::from_random([3; 16]));
    for evidence in [None, Some(&used)] {
        assert_eq!(
            rig.log
                .record_mint(&record, evidence)
                .await
                .unwrap_err()
                .reason(),
            Reason::RecordUnavailable
        );
    }
    record.operation_id = Some(used.operation_id.clone());
    // Matching records still require a hardware key for the approval.
    assert_eq!(
        rig.log
            .record_mint(&record, Some(&used))
            .await
            .unwrap_err()
            .reason(),
        Reason::EvaluationKeyCustody
    );
    assert!(rig.received().is_empty());
}
