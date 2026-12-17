//! End-to-end test over loopback mutual TLS with three real `tatarus-wal`
//! replica servers writing to disk-backed `WalStore` segments.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::{
    DOMAIN, HOUR, NOW, PAYLOAD, Pki, call, dangerous_tool, digest, engine, facts, forward,
    forward_with_op, operation, spiffe, subject, token_service, txn,
};
use tatarus_core::{
    Jti, KeyCustody, ManualClock, OperationId, Outcome, Reason, ResourceUri, ScopeName,
    Sha256Digest, SpiffeId, Stage, TrustDomain,
};
use tatarus_crypto::sha256;
use tatarus_devpki::DevCa;
use tatarus_dispatch_record::{
    BackendOutcome, BackendResult, DispatchRecorder, OutcomeRecord, RecorderConfig,
};
use tatarus_net::{
    Address, Client, IdentitySource, ServerLimits, ServerTlsPolicy, ShutdownReport,
    WorkloadIdentity,
};
use tatarus_pep::{Completion, EchoedTag, ResponseAnswer, ResponseReply};
use tatarus_wal::reconcile::VerifiedRecords;
use tatarus_wal::statement::{BackendReference, MintKind, MintRecord, Scopes};
use tatarus_wal::store::default_log_options;
use tatarus_wal::{
    MtlsTransport, ReceiptSummary, ReplicaConfig, ReplicaSpec, Replication, Statement,
    StatementKind, WalAccess, WalClient, WalRecord, WalStore, reconcile, serve,
};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::Instant;

const DEADLINE: Duration = Duration::from_secs(5);
const PATIENCE: Duration = Duration::from_secs(15);

fn trust_domain() -> TrustDomain {
    TrustDomain::parse(DOMAIN).unwrap()
}

fn auditor() -> SpiffeId {
    spiffe("tatarus-system", "auditor")
}

fn replica_id(n: usize) -> SpiffeId {
    spiffe("tatarus-system", &format!("wal-{n}"))
}

fn id_source(ca: &DevCa, id: &SpiffeId, clock: Arc<ManualClock>) -> Arc<IdentitySource> {
    let issued = ca.issue_workload(id, None, HOUR, NOW).unwrap();
    let identity = WorkloadIdentity::from_pem(
        issued.cert_chain_pem().as_bytes(),
        issued.private_key_pem().as_bytes(),
        ca.bundle_pem().as_bytes(),
    )
    .unwrap();
    IdentitySource::fixed(identity, clock)
}

struct LiveReplica {
    id: SpiffeId,
    address: SocketAddr,
    dir: TempDir,
    source: Arc<IdentitySource>,
    config: ReplicaConfig,
    running: Option<(oneshot::Sender<()>, JoinHandle<ShutdownReport>)>,
}

impl LiveReplica {
    async fn start(
        ca: &DevCa,
        n: usize,
        access: WalAccess,
        pki: &Pki,
        clock: Arc<ManualClock>,
    ) -> Self {
        let id = replica_id(n);
        let config = ReplicaConfig {
            identity: id.clone(),
            access,
            roots: pki.roots.clone(),
            clock: clock.clone(),
            limits: ServerLimits {
                shutdown_grace: Duration::from_millis(200),
                ..ReplicaConfig::default_limits()
            },
            access_version: 1,
            access_digest: tatarus_core::Sha256Digest::from_bytes([9; 32]),
            access_not_before: None,
            access_not_after: None,
            publication: None,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut replica = Self {
            address: listener.local_addr().unwrap(),
            source: id_source(ca, &id, clock),
            id,
            dir: TempDir::new().unwrap(),
            config,
            running: None,
        };
        replica.run(listener);
        replica
    }

    fn run(&mut self, listener: TcpListener) {
        let (store, opened) =
            WalStore::open(&self.dir.path().join("wal"), default_log_options()).unwrap();
        let policy = ServerTlsPolicy {
            allowed_trust_domains: std::iter::once(trust_domain()).collect(),
            require_pod_uid: false,
        };
        let tls = tatarus_net::server_config(self.source.clone(), policy).unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(serve(
            listener,
            tls,
            store,
            opened,
            self.config.clone(),
            async move {
                stopped.await.ok();
            },
        ));
        self.running = Some((stop, task));
    }

    async fn stop(&mut self) {
        if let Some((stop, task)) = self.running.take() {
            stop.send(()).ok();
            tokio::time::timeout(PATIENCE, task)
                .await
                .expect("replica stops")
                .unwrap();
        }
    }

    async fn restart(&mut self) {
        let listener = TcpListener::bind(self.address).await.unwrap();
        self.run(listener);
    }

    fn spec(&self) -> ReplicaSpec {
        ReplicaSpec {
            address: Address::from(self.address),
            identity: self.id.clone(),
        }
    }
}

#[tokio::test]
async fn real_mtls_wal_quorum_enforces_intent_before_dispatch_and_fails_closed_on_quorum_loss() {
    let ca = DevCa::generate(&trust_domain()).unwrap();
    let pki = Pki::new(KeyCustody::Hardware);
    let clock = Arc::new(ManualClock::new(NOW));

    let access = WalAccess::new()
        .allow_writer(
            engine(),
            [
                StatementKind::DispatchIntent,
                StatementKind::DispatchOutcome,
            ],
        )
        .allow_writer(
            token_service(),
            [StatementKind::MintRecord, StatementKind::ApprovalUse],
        )
        .allow_reader(auditor());

    let mut replicas = Vec::new();
    for n in 0..3 {
        replicas.push(LiveReplica::start(&ca, n, access.clone(), &pki, clock.clone()).await);
    }
    let specs: Vec<ReplicaSpec> = replicas.iter().map(LiveReplica::spec).collect();

    let engine_transport = Arc::new(MtlsTransport::new(Client::new(id_source(
        &ca,
        &engine(),
        clock.clone(),
    ))));
    let wal_client = WalClient::with_deadline(
        Replication::quorum(specs.clone(), 2).unwrap(),
        engine_transport,
        DEADLINE,
    );
    let engine_node = pki.node(&engine());
    let recorder = DispatchRecorder::new(
        wal_client,
        pki.signer(&engine_node),
        clock.clone(),
        RecorderConfig::default(),
    );

    // 1. Happy path over real mTLS quorum: intent persisted before payload, outcome after.
    let req = call(dangerous_tool());
    let fwd = forward(&req, dangerous_tool(), None);
    let (payload, open) = recorder
        .dispatch(fwd, facts())
        .await
        .expect("2-of-3 mTLS quorum accepts intent")
        .into_parts();
    assert_eq!(payload.payload(), PAYLOAD);
    let intent_durable = open.intent().expect("durable intent");
    assert!(intent_durable.acks().len() >= 2);

    // Token Service writes its matching mint record and approval use to the same real mTLS WAL.
    let ts_transport = Arc::new(MtlsTransport::new(Client::new(id_source(
        &ca,
        &token_service(),
        clock.clone(),
    ))));
    let ts_wal = WalClient::with_deadline(
        Replication::quorum(specs.clone(), 2).unwrap(),
        ts_transport,
        DEADLINE,
    );
    let ts_node = pki.node(&token_service());
    let ts_signer = pki.signer(&ts_node);
    let mint_rec = ts_signer
        .sign(
            &Statement::Mint(MintRecord {
                operation_id: Some(operation()),
                jti: Jti::parse("5b1d7a20-61e8-4d1f-8c2b-7e3f1a5b0002").unwrap(),
                txn: txn(),
                node: token_service(),
                time: NOW,
                kind: MintKind::Exchange,
                sub: subject(),
                actor: spiffe("agents", "assistant"),
                audience: ResourceUri::parse("https://payments.example/v1").unwrap(),
                scope: Scopes::new(
                    std::iter::once(ScopeName::parse("payments:write").unwrap()).collect(),
                )
                .unwrap(),
                hops_left: 1,
                approval_h: Some(digest(200)),
                request_digest: Some(sha256(PAYLOAD)),
            }),
            clock.as_ref(),
        )
        .unwrap();
    ts_wal.append(&mint_rec).await.unwrap();
    let approver_key =
        tatarus_crypto::SigningKey::generate(tatarus_crypto::SignatureAlgorithm::Ed25519)
            .unwrap()
            .public_key()
            .key_id();
    let approval_rec = ts_signer
        .sign(
            &Statement::ApprovalUse(tatarus_wal::statement::ApprovalUse {
                ticket_id: tatarus_core::TicketId::parse(
                    "apr-7d4f9c40-83a0-4f31-8e4d-9a5b3c7d0001",
                )
                .unwrap(),
                h: digest(200),
                txn: txn(),
                approvers: tatarus_wal::statement::Approvers::new(vec![
                    tatarus_wal::statement::Approver {
                        person: tatarus_core::PersonId::parse("person:alice").unwrap(),
                        key_id: approver_key,
                    },
                ])
                .unwrap(),
                time: NOW,
                operation_id: operation(),
            }),
            clock.as_ref(),
        )
        .unwrap();
    ts_wal.append(&approval_rec).await.unwrap();

    // Backend answers; outcome is written durably over mTLS before delivery is returned.
    let answered = open.answered();
    let reply = Ok(ResponseReply {
        tag: EchoedTag::from_wire(answered.tag().wire()),
        operation: operation(),
        answer: ResponseAnswer::Release(b"committed".to_vec()),
    });
    let (completion, outcome_record) = answered
        .record(
            BackendResult {
                outcome: BackendOutcome::Committed,
                reference: Some(BackendReference::parse("mtls_ref_1").unwrap()),
            },
            reply,
        )
        .await
        .into_parts();
    assert!(matches!(completion, Completion::Deliver(_)));
    assert!(matches!(outcome_record, OutcomeRecord::Durable(_)));

    // Auditor reads all records back over mTLS, verifies signatures under pinned TrustRoots,
    // and confirms reconcile() reports zero findings.
    let auditor_transport =
        MtlsTransport::new(Client::new(id_source(&ca, &auditor(), clock.clone())));
    let deadline = Instant::now().checked_add(PATIENCE).unwrap();
    let mut by_digest: BTreeMap<Sha256Digest, WalRecord> = BTreeMap::new();
    for spec in &specs {
        let page = auditor_transport
            .read_page(spec, 0, 64, deadline)
            .await
            .unwrap();
        for item in page.records {
            let rec = WalRecord::from_envelope(item.envelope)
                .unwrap()
                .with_chain(Arc::new(item.node_chain));
            by_digest.insert(rec.digest(), rec);
        }
    }
    let verified: Vec<_> = by_digest
        .into_values()
        .map(|rec| {
            let chain = rec.chain().unwrap().clone();
            rec.verify_with_chain(&chain, &pki.roots, NOW).unwrap()
        })
        .collect();
    // The reader holds each record's signer to the grants the replicas apply.
    let (sorted, refused) = VerifiedRecords::from_verified(verified, &access);
    assert!(refused.is_empty(), "a writer has no grant: {refused:?}");
    assert_eq!(sorted.intents.len(), 1);
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(sorted.mints.len(), 1);
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::Committed);
    let findings = reconcile(
        &sorted.intents,
        &sorted.outcomes,
        &sorted.mints,
        &sorted.approval_uses,
        &ReceiptSummary::new([operation()]),
        &[],
        NOW.plus(HOUR),
    );
    assert!(findings.is_empty(), "reconcile must be clean: {findings:?}");

    // 2. Lose quorum (stop 2 of 3 real mTLS replicas): dispatch MUST fail closed with 503.
    replicas[0].stop().await;
    replicas[1].stop().await;
    let op2 = OperationId::parse("op-123e4567-e89b-42d3-a456-426614174002").unwrap();
    let req2 = call(dangerous_tool());
    let fwd2 = forward_with_op(&req2, dangerous_tool(), op2, None);
    let mut refused = recorder
        .dispatch(fwd2, facts())
        .await
        .expect_err("quorum loss must refuse dispatch");
    assert_eq!(refused.refusal().reason, Reason::RecordUnavailable);
    assert_eq!(refused.refusal().http_status(), 503);
    assert_eq!(refused.refusal().stage, Stage::Dispatch);
    let _debt = refused.take_debt();

    // 3. Restart one replica (2 of 3 up again): quorum returns and dispatch succeeds.
    replicas[1].restart().await;
    let op3 = OperationId::parse("op-123e4567-e89b-42d3-a456-426614174003").unwrap();
    let req3 = call(dangerous_tool());
    let fwd3 = forward_with_op(&req3, dangerous_tool(), op3, None);
    let (_, open3) = recorder
        .dispatch(fwd3, facts())
        .await
        .expect("restored quorum admits call")
        .into_parts();
    let (mut refused3, rec3) = open3.not_sent().await.into_parts();
    assert!(matches!(rec3, OutcomeRecord::Durable(_)));
    let _debt3 = refused3.take_debt();

    for replica in &mut replicas {
        replica.stop().await;
    }
}
