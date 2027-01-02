//! End to end over the loopback interface: three replica servers, real
//! mutual TLS with certificates from the development authority, and the
//! quorum client.
//!
//! Every replica is a task in the test process listening on a port the
//! operating system chose. A stopped replica closes incoming connections
//! immediately, while a hung replica accepts and never speaks. Each replica
//! keeps its port until the test drops it, including during restarts.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::Full;
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{KeyCustody, PodUid, Reason, Refusal, Sha256Digest, SpiffeId};
use tatarus_crypto::{Signer, SigningKey, dsse};
use tatarus_devpki::DevCa;
use tatarus_net::{
    Address, Client, Destination, ExpectedServer, IdentitySource, ServerLimits, ServerTlsPolicy,
    ShutdownReport, WorkloadIdentity, read_limited_within,
};
use tatarus_trust::NodeChain;
use tatarus_wal::server::{MAX_STATEMENT_SKEW, MAX_UNREAD_PAGES};
use tatarus_wal::statement::Resolution;
use tatarus_wal::store::{MAX_ENTRY_BYTES, default_log_options};
use tatarus_wal::wire::{
    AppendRequest, HEALTH_PATH, HealthReport, RECORDS_PATH, ReadResponse, WireRecord,
};
use tatarus_wal::{
    MtlsTransport, NodeSigner, ReplicaConfig, ReplicaSpec, Replication, Statement, StatementKind,
    Transport, TransportError, WalAccess, WalClient, WalError, WalProfile, WalRecord, WalStore,
    serve,
};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

use crate::common::{
    HOUR, NOW, Node, PATIENCE, Pki, clock, engine, high_impact_intent, intent, mint, outcome, pod,
    resolution, resolver, spiffe, token_service, trust_domain,
};

/// A deadline long enough for a first handshake on a busy machine. The tests
/// of failure use shorter ones and measure against them.
const DEADLINE: Duration = Duration::from_secs(5);
/// How far past its deadline a write may return. A timer on a loaded machine
/// can wake late; a write that is seconds late is a write that ignored its
/// deadline.
const MARGIN: Duration = Duration::from_millis(400);

fn auditor() -> SpiffeId {
    spiffe("tatarus-system", "auditor")
}

fn outsider() -> SpiffeId {
    spiffe("agents", "assistant")
}

fn replica_id(n: usize) -> SpiffeId {
    spiffe("tatarus-system", &format!("wal-{n}"))
}

fn soon() -> Instant {
    Instant::now().checked_add(PATIENCE).unwrap()
}

// ---- The mesh --------------------------------------------------------------

/// The development authority every workload's certificate comes from.
struct Mesh {
    ca: DevCa,
}

impl Mesh {
    fn new() -> Self {
        Self {
            ca: DevCa::generate(&trust_domain()).unwrap(),
        }
    }

    fn source(&self, id: &SpiffeId, pod: Option<&PodUid>) -> Arc<IdentitySource> {
        Self::source_from(&self.ca, &self.ca, id, pod)
    }

    /// The identity `issuer` gave `id`, trusting the bundle of `trusted`.
    fn source_from(
        issuer: &DevCa,
        trusted: &DevCa,
        id: &SpiffeId,
        pod: Option<&PodUid>,
    ) -> Arc<IdentitySource> {
        let issued = issuer.issue_workload(id, pod, HOUR, NOW).unwrap();
        let identity = WorkloadIdentity::from_pem(
            issued.cert_chain_pem().as_bytes(),
            issued.private_key_pem().as_bytes(),
            trusted.bundle_pem().as_bytes(),
        )
        .unwrap();
        IdentitySource::fixed(identity, clock())
    }
}

// ---- A replica ---------------------------------------------------------------

struct Running {
    stop: oneshot::Sender<()>,
    task: JoinHandle<ShutdownReport>,
}

struct Replica {
    id: SpiffeId,
    listener: std::net::TcpListener,
    offline: JoinSet<()>,
    dir: TempDir,
    source: Arc<IdentitySource>,
    config: ReplicaConfig,
    profile: WalProfile,
    running: Option<Running>,
}

impl Replica {
    async fn start(mesh: &Mesh, n: usize, access: WalAccess, pki: &Pki) -> Self {
        let id = replica_id(n);
        let config = ReplicaConfig {
            identity: id.clone(),
            access,
            roots: pki.roots.clone(),
            clock: clock(),
            limits: ServerLimits {
                // A stopped replica must not hold the test for the ten
                // minutes a node drains for.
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
            listener: listener.into_std().unwrap(),
            offline: JoinSet::new(),
            source: mesh.source(&id, None),
            id,
            dir: TempDir::new().unwrap(),
            config,
            profile: WalProfile::PRODUCTION,
            running: None,
        };
        replica.run();
        replica
    }

    // Give only one task at a time a nonblocking handle to the bound socket.
    fn clone_listener(&self) -> TcpListener {
        TcpListener::from_std(self.listener.try_clone().unwrap()).unwrap()
    }

    fn run(&mut self) {
        let (store, opened) = WalStore::open_for(
            &self.dir.path().join("wal"),
            default_log_options(),
            self.profile,
        )
        .unwrap();
        let policy = ServerTlsPolicy {
            allowed_trust_domains: std::iter::once(trust_domain()).collect(),
            require_pod_uid: false,
        };
        let tls = tatarus_net::server_config(self.source.clone(), policy).unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(serve(
            self.clone_listener(),
            tls,
            store,
            opened,
            self.config.clone(),
            async move {
                stopped.await.ok();
            },
        ));
        self.running = Some(Running { stop, task });
    }

    /// Close the store and reject connections without releasing the port.
    async fn stop(&mut self) {
        let running = self.running.take().expect("the replica is running");
        running.stop.send(()).ok();
        tokio::time::timeout(PATIENCE, running.task)
            .await
            .expect("the replica stops")
            .unwrap();
        let listener = self.clone_listener();
        self.offline.spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                drop(socket);
            }
        });
    }

    /// Starts the replica again on the same address with the same disk.
    async fn restart(&mut self) {
        assert!(self.running.is_none(), "the replica is stopped");
        self.offline.shutdown().await;
        self.run();
    }

    /// Answers as this stopped replica, under its identity and at its address, but with
    /// `record` as the whole log. A replica that is compromised can do this.
    async fn impersonate(&mut self, record: WireRecord) {
        self.impersonate_page(vec![record], false).await;
    }

    /// Answer from a single supplied page, optionally changing the access
    /// stamp as soon as a reader has requested that page.
    async fn impersonate_page(&mut self, records: Vec<WireRecord>, rotate: bool) {
        use std::sync::atomic::{AtomicBool, Ordering};

        assert!(self.running.is_none(), "the replica is stopped");
        self.offline.shutdown().await;
        let last_position = records.last().unwrap().position;
        let report = HealthReport {
            replica: self.id.clone(),
            last_position,
            dropped_bytes_at_open: 0,
            conflicts_refused: 0,
            access_version: self.config.access_version,
            access_digest: self.config.access_digest,
        };
        let health = canonical_bytes_of(&report).unwrap();
        let rotated = canonical_bytes_of(&HealthReport {
            access_version: 2,
            ..report
        })
        .unwrap();
        let read = Arc::new(AtomicBool::new(false));
        let page = canonical_bytes_of(&ReadResponse {
            next_after: last_position,
            last_position,
            records,
        })
        .unwrap();
        let policy = ServerTlsPolicy {
            allowed_trust_domains: std::iter::once(trust_domain()).collect(),
            require_pod_uid: false,
        };
        let tls = tatarus_net::server_config(self.source.clone(), policy).unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(tatarus_net::serve(
            self.clone_listener(),
            tls,
            self.config.limits,
            move |request, _peer| {
                let body = if request.uri().path() == HEALTH_PATH {
                    if rotate && read.load(Ordering::SeqCst) {
                        rotated.clone()
                    } else {
                        health.clone()
                    }
                } else {
                    read.store(true, Ordering::SeqCst);
                    page.clone()
                };
                async move { tatarus_net::json_response(StatusCode::OK, body) }
            },
            async move {
                stopped.await.ok();
            },
        ));
        self.running = Some(Running { stop, task });
    }

    /// Serve a long, fixed-head history in ordinary bounded pages. The real
    /// reader still performs mutual TLS and verifies each original signature.
    async fn impersonate_history(&mut self, records: Vec<WireRecord>) {
        assert!(self.running.is_none(), "the replica is stopped");
        self.offline.shutdown().await;
        let last_position = records.last().unwrap().position;
        let health = canonical_bytes_of(&HealthReport {
            replica: self.id.clone(),
            last_position,
            dropped_bytes_at_open: 0,
            conflicts_refused: 0,
            access_version: self.config.access_version,
            access_digest: self.config.access_digest,
        })
        .unwrap();
        let records = Arc::new(records);
        let policy = ServerTlsPolicy {
            allowed_trust_domains: std::iter::once(trust_domain()).collect(),
            require_pod_uid: false,
        };
        let tls = tatarus_net::server_config(self.source.clone(), policy).unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(tatarus_net::serve(
            self.clone_listener(),
            tls,
            self.config.limits,
            move |request, _peer| {
                let body = if request.uri().path() == HEALTH_PATH {
                    health.clone()
                } else {
                    let after = request
                        .uri()
                        .query()
                        .unwrap()
                        .split('&')
                        .find_map(|item| item.strip_prefix("after="))
                        .unwrap()
                        .parse::<usize>()
                        .unwrap();
                    let end = after.saturating_add(64).min(records.len());
                    canonical_bytes_of(&ReadResponse {
                        records: records[after..end].to_vec(),
                        next_after: u64::try_from(end).unwrap(),
                        last_position,
                    })
                    .unwrap()
                };
                async move { tatarus_net::json_response(StatusCode::OK, body) }
            },
            async move {
                stopped.await.ok();
            },
        ));
        self.running = Some(Running { stop, task });
    }

    fn spec(&self) -> ReplicaSpec {
        ReplicaSpec {
            address: Address::from(self.listener.local_addr().unwrap()),
            identity: self.id.clone(),
        }
    }

    fn is_running(&self) -> bool {
        self.running.is_some()
    }
}

// ---- A listener that accepts and never speaks ---------------------------------

struct Blackhole {
    address: SocketAddr,
    task: JoinHandle<()>,
}

impl Blackhole {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            // The sockets are kept open: a closed one would be a refusal.
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket);
            }
        });
        Self { address, task }
    }

    fn spec(&self, identity: SpiffeId) -> ReplicaSpec {
        ReplicaSpec {
            address: Address::from(self.address),
            identity,
        }
    }
}

impl Drop for Blackhole {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// ---- The cluster ----------------------------------------------------------------

struct Cluster {
    mesh: Mesh,
    pki: Pki,
    replicas: Vec<Replica>,
    engine: Node,
    tokens: Node,
}

/// Who may do what on every replica of the cluster.
fn default_access() -> WalAccess {
    WalAccess::new()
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
        .allow_reader(auditor())
}

impl Cluster {
    async fn new(count: usize) -> Self {
        Self::with(count, Pki::new(KeyCustody::Hardware), default_access()).await
    }

    async fn with(count: usize, pki: Pki, access: WalAccess) -> Self {
        let mesh = Mesh::new();
        let mut replicas = Vec::new();
        for n in 0..count {
            replicas.push(Replica::start(&mesh, n, access.clone(), &pki).await);
        }
        let engine = pki.node(&engine());
        let tokens = pki.node(&token_service());
        Self {
            mesh,
            pki,
            replicas,
            engine,
            tokens,
        }
    }

    fn specs(&self) -> Vec<ReplicaSpec> {
        self.replicas.iter().map(Replica::spec).collect()
    }

    fn identities(&self) -> BTreeSet<SpiffeId> {
        self.replicas.iter().map(|r| r.id.clone()).collect()
    }

    fn transport(&self, who: &SpiffeId, pod: Option<&PodUid>) -> Arc<MtlsTransport> {
        Arc::new(MtlsTransport::new(Client::new(self.mesh.source(who, pod))))
    }

    /// A client of every replica of the cluster, `quorum` of which must
    /// acknowledge.
    fn client(&self, who: &SpiffeId, deadline: Duration) -> WalClient {
        self.client_of(self.specs(), who, deadline)
    }

    fn client_of(&self, specs: Vec<ReplicaSpec>, who: &SpiffeId, deadline: Duration) -> WalClient {
        let quorum = specs.len().div_euclid(2).saturating_add(1);
        WalClient::with_deadline(
            Replication::quorum(specs, quorum).unwrap(),
            self.transport(who, None),
            deadline,
        )
    }

    // -- Records the writers sign

    fn intent(&self, n: u8) -> WalRecord {
        self.pki
            .sign(&self.engine, &Statement::Intent(intent(&engine(), n, NOW)))
    }

    fn mint(&self, token: u8, operation: u8) -> WalRecord {
        self.pki.sign(
            &self.tokens,
            &Statement::Mint(mint(&token_service(), token, Some(operation), NOW)),
        )
    }

    // -- What the replicas hold, read as an auditor

    /// The digests replica `n` holds, in log order, each verified against
    /// the cluster's roots on the way.
    async fn held(&self, n: usize) -> Vec<Sha256Digest> {
        let reader = self.transport(&auditor(), None);
        let spec = self.replicas.get(n).unwrap().spec();
        let mut after = 0;
        let mut digests = Vec::new();
        loop {
            let page = reader.read_page(&spec, after, 100, soon()).await.unwrap();
            if page.records.is_empty() {
                return digests;
            }
            for wire in page.records {
                let chain = wire.node_chain.clone();
                let stored = wire.into_stored().unwrap();
                stored
                    .record
                    .verify_with_chain(&chain, &self.pki.roots, NOW)
                    .expect("a replica returned a record that does not verify");
                digests.push(stored.record.digest());
            }
            after = page.next_after;
        }
    }

    /// Waits until every running replica holds `record`. A write returns when
    /// a quorum has it; the rest finish a moment later.
    async fn wait_until_all_hold(&self, record: &WalRecord) {
        let started = Instant::now();
        loop {
            let mut all = true;
            for (n, replica) in self.replicas.iter().enumerate() {
                if replica.is_running() && !self.held(n).await.contains(&record.digest()) {
                    all = false;
                }
            }
            if all {
                return;
            }
            assert!(
                started.elapsed() < PATIENCE,
                "a replica never received the record"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// A raw request, as a workload that does not use the client library
    /// would send it. Returns the status and the refusal in the body, if the
    /// body is one.
    async fn raw(
        &self,
        who: &SpiffeId,
        replica: usize,
        request: Request<Full<Bytes>>,
    ) -> (StatusCode, Option<Refusal>) {
        let client = Client::new(self.mesh.source(who, None));
        let spec = self.replicas.get(replica).unwrap().spec();
        let destination = Destination {
            address: spec.address,
            expected: ExpectedServer::Exact(spec.identity),
        };
        let deadline = soon();
        let response = client
            .send_until(&destination, request, deadline)
            .await
            .unwrap();
        let status = response.status();
        let body = read_limited_within(response.into_body(), 4096, deadline)
            .await
            .unwrap();
        (status, parse_as(&body, &Limits::new(4096, 4, 64)).ok())
    }
}

/// A record signed by `key` with `chain` attached, with none of the checks
/// the writer's own signer makes. This is what an attacker who holds a key
/// and a chain can build.
fn forge(statement: &Statement, key: &SigningKey, chain: &NodeChain) -> WalRecord {
    let signer: &dyn Signer = key;
    WalRecord::sign(statement, signer)
        .unwrap()
        .with_chain(Arc::new(chain.clone()))
}

fn refused(result: Result<tatarus_wal::ReplicaAck, TransportError>) -> Reason {
    match result {
        Err(TransportError::Refused(reason)) => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

// ---- A write succeeds ----------------------------------------------------------------

#[tokio::test]
async fn a_write_is_durable_on_a_quorum_and_reaches_every_replica() {
    let cluster = Cluster::new(3).await;
    let writer = cluster.client(&engine(), DEADLINE);
    let record = cluster.intent(1);

    let durable = writer.append(&record).await.unwrap();

    assert_eq!(durable.digest(), record.digest());
    assert_eq!(durable.mode().to_string(), "quorum 2 of 3");
    assert!(durable.acks().len() >= 2);
    let answered: BTreeSet<SpiffeId> = durable.acks().iter().map(|a| a.replica.clone()).collect();
    assert_eq!(
        answered.len(),
        durable.acks().len(),
        "one acknowledgement per replica"
    );
    assert!(answered.is_subset(&cluster.identities()));
    assert!(durable.acks().iter().all(|a| a.digest == record.digest()));

    cluster.wait_until_all_hold(&record).await;
    for n in 0..3 {
        assert_eq!(cluster.held(n).await, vec![record.digest()], "replica {n}");
    }
}

#[tokio::test]
async fn a_single_replica_is_a_mode_that_must_be_chosen() {
    let cluster = Cluster::new(1).await;
    let writer = WalClient::with_deadline(
        Replication::single(cluster.replicas[0].spec()),
        cluster.transport(&engine(), None),
        DEADLINE,
    );
    let record = cluster.intent(1);

    let durable = writer.append(&record).await.unwrap();

    assert_eq!(writer.mode().to_string(), "single");
    assert_eq!(durable.acks().len(), 1);
    assert_eq!(cluster.held(0).await, vec![record.digest()]);
}

#[tokio::test]
async fn every_kind_of_statement_can_be_written_by_the_workload_that_owns_it() {
    let cluster = Cluster::new(3).await;
    let engine_writer = cluster.client(&engine(), DEADLINE);
    let token_writer = cluster.client(&token_service(), DEADLINE);
    let outcome = cluster.pki.sign(
        &cluster.engine,
        &Statement::Outcome(outcome(&engine(), 1, NOW, tatarus_core::Outcome::Rejected)),
    );
    let approval = cluster.pki.sign(
        &cluster.tokens,
        &Statement::ApprovalUse(crate::common::approval_use(1, NOW, crate::common::key_id())),
    );

    engine_writer.append(&cluster.intent(1)).await.unwrap();
    engine_writer.append(&outcome).await.unwrap();
    token_writer.append(&cluster.mint(1, 1)).await.unwrap();
    token_writer.append(&approval).await.unwrap();

    cluster.wait_until_all_hold(&approval).await;
    assert_eq!(cluster.held(0).await.len(), 4);
}

// ---- Replicas stopped ------------------------------------------------------------------

#[tokio::test]
async fn a_stopped_replica_keeps_its_port_across_restarts() {
    let mut cluster = Cluster::new(1).await;
    let replica = &mut cluster.replicas[0];
    let address = replica.listener.local_addr().unwrap();
    for _ in 0..2 {
        replica.stop().await;
        let error = TcpListener::bind(address).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
        replica.restart().await;
        assert_eq!(replica.listener.local_addr().unwrap(), address);
    }
}

#[tokio::test]
async fn a_write_still_succeeds_with_one_replica_stopped() {
    let mut cluster = Cluster::new(3).await;
    cluster.replicas[2].stop().await;
    let stopped = cluster.replicas[2].id.clone();
    let writer = cluster.client(&engine(), DEADLINE);
    let record = cluster.intent(1);

    let durable = writer.append(&record).await.unwrap();

    assert_eq!(durable.acks().len(), 2);
    assert!(durable.acks().iter().all(|a| a.replica != stopped));
    cluster.wait_until_all_hold(&record).await;
    assert_eq!(cluster.held(0).await, vec![record.digest()]);
    assert_eq!(cluster.held(1).await, vec![record.digest()]);
}

#[tokio::test]
async fn with_two_replicas_stopped_a_write_fails_within_the_deadline_plus_a_margin() {
    let mut cluster = Cluster::new(3).await;
    cluster.replicas[1].stop().await;
    cluster.replicas[2].stop().await;
    let deadline = Duration::from_millis(500);
    let writer = cluster.client(&engine(), deadline);
    let record = cluster.intent(1);

    let started = Instant::now();
    let error = writer.append(&record).await.unwrap_err();
    let elapsed = started.elapsed();

    assert!(elapsed <= deadline + MARGIN, "took {elapsed:?}");
    let WalError::NoQuorum { acked, needed, .. } = error;
    assert!(acked < needed);
    assert_eq!(needed, 2);
    // The caller of the node is told the record could not be written, and
    // that is an outage.
    assert_eq!(error.reason(), Reason::RecordUnavailable);
}

#[tokio::test]
async fn with_two_replicas_not_answering_a_write_fails_at_the_deadline_and_not_before() {
    let cluster = Cluster::new(1).await;
    let hole_a = Blackhole::start().await;
    let hole_b = Blackhole::start().await;
    let specs = vec![
        cluster.replicas[0].spec(),
        hole_a.spec(replica_id(8)),
        hole_b.spec(replica_id(9)),
    ];
    let deadline = Duration::from_millis(500);
    let writer = cluster.client_of(specs, &engine(), deadline);
    let record = cluster.intent(1);

    let started = Instant::now();
    let error = writer.append(&record).await.unwrap_err();
    let elapsed = started.elapsed();

    assert!(elapsed >= deadline, "gave up early, after {elapsed:?}");
    assert!(elapsed <= deadline + MARGIN, "took {elapsed:?}");
    assert!(matches!(
        error,
        WalError::NoQuorum {
            acked: 1,
            needed: 2,
            cause: tatarus_wal::client::NoQuorumCause::Deadline
        }
    ));
    // The one replica that was reachable has the record. A failed write is
    // not an unwritten one, which is why a retry sends the same record.
    assert_eq!(cluster.held(0).await, vec![record.digest()]);
}

#[tokio::test]
async fn a_retry_after_a_failed_write_stores_the_record_once() {
    let mut cluster = Cluster::new(3).await;
    cluster.replicas[1].stop().await;
    cluster.replicas[2].stop().await;
    let writer = cluster.client(&engine(), Duration::from_millis(500));
    let record = cluster.intent(1);
    writer.append(&record).await.unwrap_err();
    // The record reaches the replica that is up, though the write failed.
    let started = Instant::now();
    while cluster.held(0).await.is_empty() {
        assert!(started.elapsed() < PATIENCE);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    cluster.replicas[1].restart().await;
    let durable = writer.append(&record).await.unwrap();

    assert_eq!(durable.digest(), record.digest());
    cluster.wait_until_all_hold(&record).await;
    assert_eq!(cluster.held(0).await, vec![record.digest()], "held once");
    assert_eq!(cluster.held(1).await, vec![record.digest()]);
}

#[tokio::test]
async fn a_replica_that_restarts_keeps_what_it_acknowledged() {
    let mut cluster = Cluster::new(3).await;
    let writer = cluster.client(&engine(), DEADLINE);
    let record = cluster.intent(1);
    let first = writer.append(&record).await.unwrap();
    cluster.wait_until_all_hold(&record).await;

    cluster.replicas[0].stop().await;
    cluster.replicas[0].restart().await;

    assert_eq!(cluster.held(0).await, vec![record.digest()]);
    let reader = cluster.transport(&auditor(), None);
    let health = reader
        .health(&cluster.replicas[0].spec(), soon())
        .await
        .unwrap();
    assert_eq!(health.replica, replica_id(0));
    assert_eq!(health.last_position, 1);
    assert_eq!(health.dropped_bytes_at_open, 0);
    // A retry is acknowledged at the position it already holds.
    let again = writer.append(&record).await.unwrap();
    assert_eq!(again.digest(), first.digest());
    for ack in again.acks() {
        assert_eq!(ack.position, 1);
    }
    assert_eq!(cluster.held(0).await, vec![record.digest()]);
}

// ---- Who may write ------------------------------------------------------------------------

#[tokio::test]
async fn a_writer_that_is_not_authorised_is_refused_and_nothing_is_stored() {
    let cluster = Cluster::new(3).await;
    let record = cluster.intent(1);
    // Every replica refuses a workload that is not a writer, whoever signed
    // the statement.
    for stranger in [outsider(), auditor()] {
        let transport = cluster.transport(&stranger, None);
        for spec in cluster.specs() {
            let reason = refused(transport.append(&spec, &record, soon()).await);
            assert_eq!(reason, Reason::RouteForbidden, "{stranger}");
        }
    }
    let client = cluster.client(&outsider(), DEADLINE);
    let error = client.append(&record).await.unwrap_err();
    assert!(matches!(
        error,
        WalError::NoQuorum {
            acked: 0,
            cause: tatarus_wal::client::NoQuorumCause::TooManyFailures,
            ..
        }
    ));
    for n in 0..3 {
        assert!(cluster.held(n).await.is_empty(), "replica {n}");
    }
}

#[tokio::test]
async fn a_writer_may_write_only_the_kinds_of_statement_it_is_granted() {
    let cluster = Cluster::new(3).await;
    let spec = cluster.replicas[0].spec();
    // Each statement is properly signed by its own writer; only the grant
    // is wrong.
    let intent_by_tokens = cluster.pki.sign(
        &cluster.tokens,
        &Statement::Intent(intent(&token_service(), 1, NOW)),
    );
    let mint_by_engine = cluster.pki.sign(
        &cluster.engine,
        &Statement::Mint(mint(&engine(), 1, Some(1), NOW)),
    );

    let tokens = cluster.transport(&token_service(), None);
    let engine_transport = cluster.transport(&engine(), None);

    assert_eq!(
        refused(tokens.append(&spec, &intent_by_tokens, soon()).await),
        Reason::RouteForbidden
    );
    assert_eq!(
        refused(
            engine_transport
                .append(&spec, &mint_by_engine, soon())
                .await
        ),
        Reason::RouteForbidden
    );
    assert!(cluster.held(0).await.is_empty());
}

#[tokio::test]
async fn a_statement_signed_by_a_key_certified_for_another_workload_is_refused() {
    let cluster = Cluster::new(3).await;
    let spec = cluster.replicas[0].spec();
    let tokens = cluster.transport(&token_service(), None);

    // The Token Service's connection carries a mint record that names the
    // Token Service as its writer, signed by the Engine's audit key under
    // the Engine's chain. The chain verifies and the signature verifies; the
    // key is not the caller's.
    let mint_statement = Statement::Mint(mint(&token_service(), 1, Some(1), NOW));
    let by_engine_key = forge(&mint_statement, &cluster.engine.key, &cluster.engine.chain);
    assert_eq!(
        refused(tokens.append(&spec, &by_engine_key, soon()).await),
        Reason::Unauthenticated
    );

    // The Engine's connection carries the Engine's chain with a statement
    // signed by another key: a stolen certificate with no key behind it.
    let attacker_key = SigningKey::generate(tatarus_crypto::SignatureAlgorithm::Ed25519).unwrap();
    let intent_statement = Statement::Intent(intent(&engine(), 1, NOW));
    let stolen_chain = forge(&intent_statement, &attacker_key, &cluster.engine.chain);
    let engine_transport = cluster.transport(&engine(), None);
    assert_eq!(
        refused(engine_transport.append(&spec, &stolen_chain, soon()).await),
        Reason::Unauthenticated
    );

    // Some statements do not name their writer: an approval use is written
    // by whoever holds the approval, and nothing in it says who. Only the
    // connection and the key's certificate attribute it. The Engine's key,
    // presented by the Token Service's connection, must not pass for the
    // Token Service's.
    let approval =
        Statement::ApprovalUse(crate::common::approval_use(1, NOW, crate::common::key_id()));
    let approval_by_engine_key = forge(&approval, &cluster.engine.key, &cluster.engine.chain);
    assert_eq!(
        refused(tokens.append(&spec, &approval_by_engine_key, soon()).await),
        Reason::Unauthenticated
    );
    // The same statement, signed by the Token Service's own key, is accepted.
    let approval_by_tokens = forge(&approval, &cluster.tokens.key, &cluster.tokens.chain);
    assert_eq!(
        tokens
            .append(&spec, &approval_by_tokens, soon())
            .await
            .unwrap()
            .digest,
        approval_by_tokens.digest()
    );

    // A key certified by another authority, for the right workload.
    let foreign = Pki::new(KeyCustody::Hardware);
    let foreign_node = foreign.node(&engine());
    let by_foreign = foreign.sign(&foreign_node, &intent_statement);
    assert_eq!(
        refused(engine_transport.append(&spec, &by_foreign, soon()).await),
        Reason::Unauthenticated
    );

    // Only the control above was stored.
    assert_eq!(cluster.held(0).await, vec![approval_by_tokens.digest()]);
}

#[tokio::test]
async fn a_key_certified_for_a_pod_is_accepted_only_over_that_pods_connection() {
    let cluster = Cluster::new(3).await;
    let spec = cluster.replicas[0].spec();
    let pinned = cluster
        .pki
        .node_with(&engine(), Some(pod(1)), NOW.minus(HOUR), NOW.plus(HOUR));
    let signer = NodeSigner::new(
        pinned.key.clone(),
        KeyCustody::Hardware,
        pinned.chain.clone(),
        &cluster.pki.roots,
        NOW,
    )
    .unwrap();
    let record = signer
        .sign(&Statement::Intent(intent(&engine(), 1, NOW)), &*clock())
        .unwrap();

    let without_pod = cluster.transport(&engine(), None);
    let other_pod = cluster.transport(&engine(), Some(&pod(2)));
    let same_pod = cluster.transport(&engine(), Some(&pod(1)));

    assert_eq!(
        refused(without_pod.append(&spec, &record, soon()).await),
        Reason::Unauthenticated
    );
    assert_eq!(
        refused(other_pod.append(&spec, &record, soon()).await),
        Reason::Unauthenticated
    );
    let ack = same_pod.append(&spec, &record, soon()).await.unwrap();
    assert_eq!(ack.digest, record.digest());
}

#[tokio::test]
async fn a_replica_refuses_the_outcome_of_an_operation_from_another_pod_of_the_deployment() {
    let cluster = Cluster::new(3).await;
    let spec = cluster.replicas[0].spec();
    let sign_as = |n: u8, statement: Statement| {
        let node = cluster
            .pki
            .node_with(&engine(), Some(pod(n)), NOW.minus(HOUR), NOW.plus(HOUR));
        NodeSigner::new(
            node.key.clone(),
            KeyCustody::Hardware,
            node.chain,
            &cluster.pki.roots,
            NOW,
        )
        .unwrap()
        .sign(&statement, &*clock())
        .unwrap()
    };
    let pod_a = cluster.transport(&engine(), Some(&pod(1)));
    let pod_b = cluster.transport(&engine(), Some(&pod(2)));

    let intent = sign_as(1, Statement::Intent(intent(&engine(), 1, NOW)));
    pod_a.append(&spec, &intent, soon()).await.unwrap();

    // Pod B is a writer of outcomes, proves its own identity and signs with
    // its own certified key. Every check on the record alone passes.
    let stolen = sign_as(
        2,
        Statement::Outcome(outcome(&engine(), 1, NOW, tatarus_core::Outcome::NotSent)),
    );
    assert_eq!(
        refused(pod_b.append(&spec, &stolen, soon()).await),
        Reason::PolicyDenied
    );

    // The outcome is still pod A's to record.
    let committed = sign_as(
        1,
        Statement::Outcome(outcome(&engine(), 1, NOW, tatarus_core::Outcome::Committed)),
    );
    let ack = pod_a.append(&spec, &committed, soon()).await.unwrap();
    assert_eq!(ack.digest, committed.digest());
    assert_eq!(
        cluster.held(0).await,
        vec![intent.digest(), committed.digest()]
    );
    let reader = cluster.transport(&auditor(), None);
    let health = reader.health(&spec, soon()).await.unwrap();
    assert_eq!(health.conflicts_refused, 1);
}

#[tokio::test]
async fn a_replica_takes_a_persons_decision_from_a_resolver_and_from_nobody_else() {
    let cluster = Cluster::with(
        3,
        Pki::new(KeyCustody::Hardware),
        default_access().allow_resolver(resolver()),
    )
    .await;
    let spec = cluster.replicas[0].spec();
    let sign = |node: &Node, statement: Statement| {
        NodeSigner::new(
            node.key.clone(),
            KeyCustody::Hardware,
            node.chain.clone(),
            &cluster.pki.roots,
            NOW,
        )
        .unwrap()
        .sign(&statement, &*clock())
        .unwrap()
    };
    let decision = |node: &SpiffeId, result| {
        Statement::Outcome(resolution(node, 1, NOW, result, Resolution::Person))
    };
    let engine_transport = cluster.transport(&engine(), None);
    let console_transport = cluster.transport(&resolver(), None);
    let console = cluster.pki.node(&resolver());

    let written = sign(
        &cluster.engine,
        Statement::Intent(intent(&engine(), 1, NOW)),
    );
    engine_transport
        .append(&spec, &written, soon())
        .await
        .unwrap();

    // The Engine is a writer of outcomes, proves its own identity and signs
    // with its own certified key. It may not say that a person decided, for
    // its own operation or any other.
    let forged = sign(
        &cluster.engine,
        decision(&engine(), tatarus_core::Outcome::NotSent),
    );
    assert_eq!(
        refused(engine_transport.append(&spec, &forged, soon()).await),
        Reason::RouteForbidden
    );

    // The resolver records the decision, and nothing else: not how a
    // dispatch ended, and not an intent.
    let decided = sign(
        &console,
        decision(&resolver(), tatarus_core::Outcome::Committed),
    );
    let ack = console_transport
        .append(&spec, &decided, soon())
        .await
        .unwrap();
    assert_eq!(ack.digest, decided.digest());
    for statement in [
        Statement::Outcome(outcome(
            &resolver(),
            2,
            NOW,
            tatarus_core::Outcome::Committed,
        )),
        Statement::Outcome(resolution(
            &resolver(),
            2,
            NOW,
            tatarus_core::Outcome::Committed,
            Resolution::Resend,
        )),
        Statement::Intent(intent(&resolver(), 2, NOW)),
    ] {
        let record = sign(&console, statement);
        assert_eq!(
            refused(console_transport.append(&spec, &record, soon()).await),
            Reason::RouteForbidden
        );
    }

    assert_eq!(
        cluster.held(0).await,
        vec![written.digest(), decided.digest()]
    );
}

#[tokio::test]
async fn a_statement_of_an_unknown_payload_type_is_refused() {
    let cluster = Cluster::new(3).await;
    let signer: &dyn Signer = &*cluster.engine.key;
    for unknown in [
        "application/vnd.tatarusgate.dispatch-intent.v2+json",
        "application/json",
        "application/vnd.tatarusgate.something-else.v1+json",
    ] {
        // The payload is a well-formed intent. Only the type is not ours.
        let payload = Statement::Intent(intent(&engine(), 1, NOW))
            .canonical_payload()
            .unwrap();
        let envelope = dsse::sign(unknown, &payload, &[signer]).unwrap();
        let body = canonical_bytes_of(&AppendRequest {
            envelope,
            node_chain: cluster.engine.chain.clone(),
        })
        .unwrap();
        let request = Request::builder()
            .method(Method::POST)
            .uri(RECORDS_PATH)
            .body(Full::new(Bytes::from(body)))
            .unwrap();

        let (status, refusal) = cluster.raw(&engine(), 0, request).await;

        assert_ne!(status, StatusCode::OK, "{unknown}");
        assert_eq!(
            refusal.map(|r| r.reason),
            Some(Reason::UnsupportedOperation),
            "{unknown}"
        );
    }
    assert!(cluster.held(0).await.is_empty());
}

#[tokio::test]
async fn a_body_that_is_not_an_append_request_is_refused() {
    let cluster = Cluster::new(3).await;
    for body in [
        Vec::new(),
        b"{}".to_vec(),
        b"not json".to_vec(),
        b"{\"envelope\":1,\"node_chain\":2}".to_vec(),
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri(RECORDS_PATH)
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let (status, refusal) = cluster.raw(&engine(), 0, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(refusal.map(|r| r.reason), Some(Reason::MalformedRequest));
    }
    let oversized = Request::builder()
        .method(Method::POST)
        .uri(RECORDS_PATH)
        .body(Full::new(Bytes::from(vec![b' '; 70 * 1024])))
        .unwrap();
    let (_, refusal) = cluster.raw(&engine(), 0, oversized).await;
    assert_eq!(refusal.map(|r| r.reason), Some(Reason::TooLarge));
    assert!(cluster.held(0).await.is_empty());
}

#[tokio::test]
async fn a_certificate_from_another_authority_cannot_connect() {
    let cluster = Cluster::new(3).await;
    let rogue = DevCa::generate(&trust_domain()).unwrap();
    // The rogue authority issues the Engine's own SPIFFE ID, and the client
    // trusts the real bundle, so the client side is happy and only the
    // replica can say no.
    let source = Mesh::source_from(&rogue, &cluster.mesh.ca, &engine(), None);
    let transport = MtlsTransport::new(Client::new(source));
    let record = cluster.intent(1);

    let result = transport
        .append(&cluster.replicas[0].spec(), &record, soon())
        .await;

    assert!(matches!(result, Err(TransportError::Send(_))), "{result:?}");
    assert!(cluster.held(0).await.is_empty());
}

#[tokio::test]
async fn a_server_that_is_not_the_replica_is_not_sent_the_record() {
    let cluster = Cluster::new(3).await;
    let transport = cluster.transport(&engine(), None);
    let record = cluster.intent(1);
    // The address is replica 0's, and the identity pinned is another.
    let wrong = ReplicaSpec {
        address: cluster.replicas[0].spec().address,
        identity: replica_id(7),
    };

    let result = transport.append(&wrong, &record, soon()).await;

    match result {
        Err(TransportError::Send(error)) => assert!(error.nothing_was_sent(), "{error}"),
        other => panic!("expected a failure to connect, got {other:?}"),
    }
    assert!(cluster.held(0).await.is_empty());
}

/// The TLS session proves who a server is. A body that names another replica
/// is a replica speaking for someone else, and its acknowledgement is not
/// taken, so one lying replica cannot fill the slot of an honest one.
#[tokio::test]
async fn an_acknowledgement_that_names_another_replica_is_not_counted() {
    let mut cluster = Cluster::new(3).await;
    cluster.replicas[0].stop().await;
    // Its certificate still says replica 0; its answers now say replica 1.
    cluster.replicas[0].config.identity = cluster.replicas[1].id.clone();
    cluster.replicas[0].restart().await;
    let transport = cluster.transport(&engine(), None);
    let record = cluster.intent(1);

    let result = transport
        .append(&cluster.replicas[0].spec(), &record, soon())
        .await;
    assert!(
        matches!(result, Err(TransportError::BadResponse)),
        "{result:?}"
    );

    // Two honest replicas are a quorum; the third's answer is a failed slot.
    let writer = cluster.client(&engine(), DEADLINE);
    let durable = writer.append(&record).await.unwrap();
    assert!(
        durable
            .acks()
            .iter()
            .all(|ack| ack.replica != cluster.replicas[0].id),
        "the replica that answered for another was counted"
    );
    assert_eq!(durable.acks().len(), 2);
}

// ---- Custody, time and contradiction ---------------------------------------------------------

#[tokio::test]
async fn test_environment_annotation_is_isolated_across_replicas_restarts_and_auditors() {
    use crate::common::{approval_use, approved_mint, digest, key_id, op};
    use tatarus_core::{
        GrantBound, GrantClause, GrantIssuer, GrantProof, GrantSelector, PersonId, SignedTaskGrant,
        TaskGrant, TicketId, ToolName,
    };
    use tatarus_wal::statement::GrantRecord;

    let grants = default_access().allow_writer(engine(), [StatementKind::TaskGrant]);
    let mut cluster = Cluster::with(3, Pki::new(KeyCustody::Evaluation), grants.clone()).await;
    let profile = WalProfile::for_deployment(&cluster.pki.roots, true).unwrap();
    let processor = cluster.pki.signer(&cluster.engine).with_profile(profile);
    let issuer = cluster.pki.signer(&cluster.tokens).with_profile(profile);
    let mut intent = high_impact_intent(&engine(), 7, NOW);
    intent.tool = ToolName::parse("annotate_record").unwrap();
    let grant = GrantRecord {
        operation_id: op(7),
        node: engine(),
        time: NOW,
        grant: SignedTaskGrant {
            subject: TaskGrant {
                txn: intent.txn.clone(),
                sub: intent.sub.clone(),
                actor: intent.actor.clone(),
                registry_digest: digest(7),
                issuer: GrantIssuer::Owner(PersonId::parse("person:alice").unwrap()),
                issued_at: NOW,
                expires_at: NOW.plus(HOUR),
                nonce: TicketId::from_random([0x22; 16]),
                clauses: vec![GrantClause {
                    selector: GrantSelector::Tool {
                        backend: intent.backend.clone(),
                        tool: intent.tool.clone(),
                    },
                    argument: "record_id".to_owned(),
                    bound: GrantBound::Equals(r#""record-1""#.to_owned()),
                }],
            },
            proof: GrantProof::Owner {
                challenge_id: [0x33; 32],
                credential_id: "cred-1".to_owned(),
                authenticator_data: vec![1; 37],
                client_data_json: b"{}".to_vec(),
                signature: vec![2; 64],
            },
        },
    };
    intent.task_grant_digest = grant.subject_digest();
    let intent = Statement::Intent(intent);
    let signed = processor.sign(&intent, clock().as_ref()).unwrap();
    let writer = cluster.transport(&engine(), None);
    let auditor = cluster.transport(&auditor(), None);
    let issuer_transport = cluster.transport(&token_service(), None);
    let records = [
        (
            &writer,
            processor
                .sign(&Statement::TaskGrant(Box::new(grant)), clock().as_ref())
                .unwrap(),
        ),
        (&writer, signed.clone()),
        (
            &issuer_transport,
            issuer
                .sign(
                    &Statement::Mint(approved_mint(&token_service(), 1, 7, NOW)),
                    clock().as_ref(),
                )
                .unwrap(),
        ),
        (
            &issuer_transport,
            issuer
                .sign(
                    &Statement::ApprovalUse(approval_use(7, NOW, key_id())),
                    clock().as_ref(),
                )
                .unwrap(),
        ),
        (
            &writer,
            processor
                .sign(
                    &Statement::Outcome(outcome(
                        &engine(),
                        7,
                        NOW,
                        tatarus_core::Outcome::Committed,
                    )),
                    clock().as_ref(),
                )
                .unwrap(),
        ),
    ];
    for replica in &mut cluster.replicas {
        let spec = replica.spec();
        assert_eq!(
            refused(writer.append(&spec, &signed, soon()).await),
            Reason::EvaluationKeyCustody
        );
        replica.stop().await;
        replica.profile = profile;
        replica.restart().await;
        for (sender, record) in &records {
            sender.append(&spec, record, soon()).await.unwrap();
        }
        replica.stop().await;
        assert!(matches!(
            WalStore::open(&replica.dir.path().join("wal"), default_log_options()),
            Err(tatarus_wal::StoreError::ProfileMismatch)
        ));
        replica.restart().await;
    }
    let strict = union_reader(&cluster, &grants)
        .read(&auditor, NOW, soon())
        .await
        .unwrap();
    assert_eq!(strict.unverified().len(), 4);
    assert!(strict.records().intents.is_empty());
    let scan = union_reader(&cluster, &grants)
        .with_profile(profile)
        .read(&auditor, NOW, soon())
        .await
        .unwrap();
    assert!(scan.unverified().is_empty());
    assert_eq!(scan.records().intents.len(), 1);
    assert_eq!(scan.records().task_grants.len(), 1);
    assert_eq!(scan.records().approval_uses.len(), 1);
    assert_eq!(scan.records().mints.len(), 1);
    let receipts = tatarus_wal::ReceiptSummary::new([op(7)]);
    assert_eq!(scan.reconcile(&receipts, NOW.plus(HOUR)), Vec::new());
}

#[tokio::test]
async fn a_key_under_evaluation_custody_cannot_write_a_high_impact_statement() {
    let cluster = Cluster::with(3, Pki::new(KeyCustody::Evaluation), default_access()).await;
    let spec = cluster.replicas[0].spec();
    let engine_transport = cluster.transport(&engine(), None);
    let token_transport = cluster.transport(&token_service(), None);

    let high_impact = forge(
        &Statement::Intent(high_impact_intent(&engine(), 1, NOW)),
        &cluster.engine.key,
        &cluster.engine.chain,
    );
    assert_eq!(
        refused(engine_transport.append(&spec, &high_impact, soon()).await),
        Reason::EvaluationKeyCustody
    );
    // A mint is high-impact when it carries an approval.
    let mut approved = mint(&token_service(), 1, Some(1), NOW);
    approved.approval_h = Some(crate::common::digest(5));
    let approved_mint = forge(
        &Statement::Mint(approved),
        &cluster.tokens.key,
        &cluster.tokens.chain,
    );
    assert_eq!(
        refused(token_transport.append(&spec, &approved_mint, soon()).await),
        Reason::EvaluationKeyCustody
    );
    assert!(cluster.held(0).await.is_empty());

    // The same keys write what is not high-impact.
    let ordinary = cluster.intent(2);
    assert_eq!(
        engine_transport
            .append(&spec, &ordinary, soon())
            .await
            .unwrap()
            .digest,
        ordinary.digest()
    );
    let plain_mint = cluster.mint(2, 2);
    assert_eq!(
        token_transport
            .append(&spec, &plain_mint, soon())
            .await
            .unwrap()
            .digest,
        plain_mint.digest()
    );
}

#[tokio::test]
async fn a_statement_far_from_the_replicas_clock_is_refused() {
    let cluster = Cluster::new(3).await;
    let spec = cluster.replicas[0].spec();
    let transport = cluster.transport(&engine(), None);
    let stamped = |time| {
        cluster.pki.sign(
            &cluster.engine,
            &Statement::Intent(intent(&engine(), 1, time)),
        )
    };

    let on_the_edge = stamped(NOW.plus(MAX_STATEMENT_SKEW));
    let past_the_edge = stamped(NOW.plus(MAX_STATEMENT_SKEW + Duration::from_millis(1)));
    let long_ago = stamped(NOW.minus(MAX_STATEMENT_SKEW + Duration::from_millis(1)));

    assert_eq!(
        refused(transport.append(&spec, &past_the_edge, soon()).await),
        Reason::MalformedRequest
    );
    assert_eq!(
        refused(transport.append(&spec, &long_ago, soon()).await),
        Reason::MalformedRequest
    );
    assert_eq!(
        transport
            .append(&spec, &on_the_edge, soon())
            .await
            .unwrap()
            .digest,
        on_the_edge.digest()
    );
    assert_eq!(cluster.held(0).await, vec![on_the_edge.digest()]);
}

/// An outcome that missed its quorum is retried from the node's journal, so
/// it reaches a replica late by as long as the log was out of reach. A
/// replica that refused it for its age would leave the intent open for good.
#[tokio::test]
async fn a_late_outcome_from_its_own_node_is_stored_up_to_the_recovery_horizon() {
    use tatarus_core::Outcome;
    use tatarus_core::limits::audit::OUTCOME_RECOVERY_HORIZON;

    let cluster = Cluster::new(3).await;
    let spec = cluster.replicas[0].spec();
    let transport = cluster.transport(&engine(), None);
    let node = &engine();
    // A key that was already in force a day ago: a statement is refused
    // when its time is outside the window of the key that signed it.
    let long_lived = cluster.pki.node_with(
        node,
        None,
        NOW.minus(OUTCOME_RECOVERY_HORIZON + HOUR),
        NOW.plus(HOUR),
    );
    let signed = |statement: Statement| cluster.pki.sign(&long_lived, &statement);
    let late = |n, age| {
        signed(Statement::Outcome(outcome(
            node,
            n,
            NOW.minus(age),
            Outcome::Committed,
        )))
    };

    let an_hour_late = late(1, Duration::from_secs(60 * 60));
    let on_the_horizon = late(2, OUTCOME_RECOVERY_HORIZON);
    let past_the_horizon = late(3, OUTCOME_RECOVERY_HORIZON + Duration::from_millis(1));
    for stored in [&an_hour_late, &on_the_horizon] {
        assert_eq!(
            transport
                .append(&spec, stored, soon())
                .await
                .unwrap()
                .digest,
            stored.digest()
        );
    }
    assert_eq!(
        refused(transport.append(&spec, &past_the_horizon, soon()).await),
        Reason::MalformedRequest
    );

    // The longer window is for the past only, and for that statement only.
    let ahead = signed(Statement::Outcome(outcome(
        node,
        4,
        NOW.plus(MAX_STATEMENT_SKEW + Duration::from_millis(1)),
        Outcome::Committed,
    )));
    let a_late_resolution = signed(Statement::Outcome(resolution(
        node,
        5,
        NOW.minus(MAX_STATEMENT_SKEW + Duration::from_millis(1)),
        Outcome::Committed,
        Resolution::Resend,
    )));
    for refused_statement in [&ahead, &a_late_resolution] {
        assert_eq!(
            refused(transport.append(&spec, refused_statement, soon()).await),
            Reason::MalformedRequest
        );
    }
    let mut held = cluster.held(0).await;
    held.sort();
    let mut expected = vec![an_hour_late.digest(), on_the_horizon.digest()];
    expected.sort();
    assert_eq!(held, expected);
}

#[tokio::test]
async fn a_statement_that_contradicts_a_stored_one_is_refused_and_a_repeat_is_not() {
    let cluster = Cluster::new(3).await;
    let writer = cluster.client(&engine(), DEADLINE);
    let first = cluster.intent(1);
    let stored = writer.append(&first).await.unwrap();
    cluster.wait_until_all_hold(&first).await;

    // The same operation, another request: a different statement for the
    // same subject.
    let mut contradicting = intent(&engine(), 1, NOW);
    contradicting.request_digest = crate::common::digest(99);
    let contradicting = cluster
        .pki
        .sign(&cluster.engine, &Statement::Intent(contradicting));
    for spec in cluster.specs() {
        let transport = cluster.transport(&engine(), None);
        assert_eq!(
            refused(transport.append(&spec, &contradicting, soon()).await),
            Reason::PolicyDenied
        );
    }
    let error = writer.append(&contradicting).await.unwrap_err();
    assert!(matches!(error, WalError::NoQuorum { acked: 0, .. }));

    // The first statement, sent again, is acknowledged where it was stored.
    let again = writer.append(&first).await.unwrap();
    assert_eq!(again.digest(), stored.digest());
    for n in 0..3 {
        assert_eq!(cluster.held(n).await, vec![first.digest()], "replica {n}");
    }
    let reader = cluster.transport(&auditor(), None);
    let health = reader
        .health(&cluster.replicas[0].spec(), soon())
        .await
        .unwrap();
    assert!(health.conflicts_refused >= 1);
}

// ---- Who may read -----------------------------------------------------------------------------

#[tokio::test]
async fn an_authorised_reader_pages_through_the_log_and_every_record_verifies() {
    let cluster = Cluster::new(3).await;
    let writer = cluster.client(&engine(), DEADLINE);
    let mut written = Vec::new();
    for n in 1..=5 {
        let record = cluster.intent(n);
        writer.append(&record).await.unwrap();
        written.push(record);
    }
    for record in &written {
        cluster.wait_until_all_hold(record).await;
    }
    let reader = cluster.transport(&auditor(), None);
    let spec = cluster.replicas[1].spec();

    let mut after = 0;
    let mut digests = Vec::new();
    let mut pages = 0;
    loop {
        let page = reader.read_page(&spec, after, 2, soon()).await.unwrap();
        assert_eq!(page.last_position, 5);
        if page.records.is_empty() {
            break;
        }
        assert!(page.records.len() <= 2);
        pages += 1;
        for wire in page.records {
            let chain = wire.node_chain.clone();
            let stored = wire.into_stored().unwrap();
            stored
                .record
                .verify_with_chain(&chain, &cluster.pki.roots, NOW)
                .unwrap();
            digests.push(stored.record.digest());
        }
        after = page.next_after;
    }

    assert_eq!(pages, 3);
    assert_eq!(
        digests,
        written.iter().map(WalRecord::digest).collect::<Vec<_>>()
    );
}

/// A replica keeps a page in memory until its reader takes it, and no timeout ends that.
#[tokio::test]
async fn a_reader_that_takes_no_page_is_refused_and_holds_up_nobody_else() {
    let access = default_access().allow_reader(token_service());
    let cluster = Cluster::with(1, Pki::new(KeyCustody::Hardware), access).await;
    let spec = cluster.replicas[0].spec();
    let writer = cluster.transport(&engine(), None);
    // Entries near the largest a replica stores, so that a page holds about a mebibyte.
    for n in 1..=17 {
        let record = cluster.intent(n);
        let chain = padded_chain(&record, 45_000);
        let large = record.with_chain(Arc::new(chain));
        writer.append(&spec, &large, soon()).await.unwrap();
    }

    let client = Client::new(cluster.mesh.source(&auditor(), None));
    let destination = Destination {
        address: spec.address.clone(),
        expected: ExpectedServer::Exact(spec.identity.clone()),
    };
    // The connection has room for a few pages that nobody reads. The replica keeps the rest.
    let mut untaken = Vec::new();
    let refusal = loop {
        let request = Request::builder()
            .method(Method::GET)
            .uri(RECORDS_PATH)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let response = client
            .send_until(&destination, request, soon())
            .await
            .unwrap();
        if response.status() != StatusCode::OK {
            break response;
        }
        untaken.push(response);
        assert!(
            untaken.len() < 40,
            "the replica keeps every page it is asked for"
        );
    };
    assert_eq!(refusal.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(untaken.len() >= MAX_UNREAD_PAGES);

    // Another reader still gets its page, and a writer its acknowledgement.
    let other = cluster.transport(&token_service(), None);
    let page = other.read_page(&spec, 0, 100, soon()).await.unwrap();
    assert_eq!(page.last_position, 17);
    writer
        .append(&spec, &cluster.intent(18), soon())
        .await
        .unwrap();

    // The reader is served again once it has given up what it did not take.
    drop((untaken, refusal));
    let reader = cluster.transport(&auditor(), None);
    let started = Instant::now();
    loop {
        match reader.read_page(&spec, 17, 1, soon()).await {
            Ok(page) => break assert_eq!(page.records.len(), 1),
            Err(TransportError::Refused(Reason::Overloaded)) => {}
            Err(error) => panic!("{error}"),
        }
        assert!(started.elapsed() < PATIENCE, "the pages are still held");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Nothing can stop a log read that has started. A reader that gives up each request at once
/// must not be able to start another read for each of them.
#[test]
fn a_read_that_its_reader_gave_up_counts_until_the_log_read_ends() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let cluster = Cluster::new(1).await;
        let spec = cluster.replicas[0].spec();
        let writer = cluster.transport(&engine(), None);
        writer
            .append(&spec, &cluster.intent(1), soon())
            .await
            .unwrap();
        let reader = cluster.transport(&auditor(), None);
        reader.read_page(&spec, 0, 1, soon()).await.unwrap();

        // The one thread that reads files is taken, so no log read ends before the gate opens.
        let (gate, closed) = std::sync::mpsc::channel::<()>();
        let taken = tokio::task::spawn_blocking(move || closed.recv());
        let mut given_up = None;
        for attempt in 0..40_usize {
            let deadline = Instant::now().checked_add(Duration::from_millis(100));
            match reader.read_page(&spec, 0, 1, deadline.unwrap()).await {
                Err(TransportError::Refused(Reason::Overloaded)) => {
                    given_up = Some(attempt);
                    break;
                }
                Err(TransportError::Refused(reason)) => panic!("{reason:?}"),
                Err(_) => {}
                Ok(_) => panic!("a page was served without reading the log"),
            }
        }
        let given_up = given_up.expect("the replica starts a read for every request");
        assert!(given_up >= MAX_UNREAD_PAGES);

        // The reads end, and the reader is served again.
        drop(gate);
        assert!(taken.await.unwrap().is_err(), "the gate was dropped");
        let started = Instant::now();
        let page = loop {
            match reader.read_page(&spec, 0, 1, soon()).await {
                Err(TransportError::Refused(Reason::Overloaded)) => {}
                answer => break answer.unwrap(),
            }
            assert!(started.elapsed() < PATIENCE, "the places are still held");
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(page.records.len(), 1);
    });
}

#[tokio::test]
async fn a_workload_that_is_not_a_reader_cannot_read_records_or_health() {
    let cluster = Cluster::new(3).await;
    let writer = cluster.client(&engine(), DEADLINE);
    writer.append(&cluster.intent(1)).await.unwrap();
    let spec = cluster.replicas[0].spec();

    // A writer is not a reader. It may see the health of the replica it
    // writes to, which holds no record.
    let as_engine = cluster.transport(&engine(), None);
    let as_stranger = cluster.transport(&outsider(), None);

    assert!(matches!(
        as_engine.read_page(&spec, 0, 10, soon()).await,
        Err(TransportError::Refused(Reason::RouteForbidden))
    ));
    assert!(matches!(
        as_stranger.read_page(&spec, 0, 10, soon()).await,
        Err(TransportError::Refused(Reason::RouteForbidden))
    ));
    assert!(as_engine.health(&spec, soon()).await.is_ok());
    assert!(matches!(
        as_stranger.health(&spec, soon()).await,
        Err(TransportError::Refused(Reason::RouteForbidden))
    ));
}

#[tokio::test]
async fn a_malformed_read_is_refused_and_not_corrected() {
    let cluster = Cluster::new(3).await;
    for query in [
        "after=-1",
        "limit=0",
        "limit=501",
        "after=1&after=2",
        "x=1",
        "after=0x1",
    ] {
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("{RECORDS_PATH}?{query}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (status, refusal) = cluster.raw(&auditor(), 0, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
        assert_eq!(
            refusal.map(|r| r.reason),
            Some(Reason::MalformedRequest),
            "{query}"
        );
    }
}

#[tokio::test]
async fn a_header_that_claims_an_identity_is_not_an_identity() {
    let cluster = Cluster::new(3).await;
    let request = |header: &str, value: String| {
        Request::builder()
            .method(Method::GET)
            .uri(RECORDS_PATH)
            .header(header, value)
            .body(Full::new(Bytes::new()))
            .unwrap()
    };
    // The caller is a stranger who says in every way a proxy would that it
    // is the auditor.
    for (header, value) in [
        ("x-tatarus-spiffe-id", auditor().to_string()),
        ("x-forwarded-client-cert", format!("URI={}", auditor())),
        ("x-client-cert", auditor().to_string()),
    ] {
        let (status, refusal) = cluster.raw(&outsider(), 0, request(header, value)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{header}");
        assert_eq!(
            refusal.map(|r| r.reason),
            Some(Reason::RouteForbidden),
            "{header}"
        );
    }
}

#[tokio::test]
async fn an_unknown_route_or_method_is_refused_as_unsupported() {
    let cluster = Cluster::new(3).await;
    for (method, path) in [
        (Method::GET, "/v1/wal/other"),
        (Method::DELETE, RECORDS_PATH),
        (Method::PUT, RECORDS_PATH),
        (Method::POST, HEALTH_PATH),
        (Method::GET, "/"),
    ] {
        let request = Request::builder()
            .method(method.clone())
            .uri(path)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (status, refusal) = cluster.raw(&engine(), 0, request).await;
        assert_ne!(status, StatusCode::OK, "{method} {path}");
        assert_eq!(
            refusal.map(|r| r.reason),
            Some(Reason::UnsupportedOperation),
            "{method} {path}"
        );
    }
}

#[tokio::test]
async fn the_health_of_a_fresh_replica_says_it_holds_nothing() {
    let cluster = Cluster::new(3).await;
    let reader = cluster.transport(&auditor(), None);
    for (n, replica) in cluster.replicas.iter().enumerate() {
        let health: HealthReport = reader.health(&replica.spec(), soon()).await.unwrap();
        assert_eq!(health.replica, replica_id(n));
        assert_eq!(health.last_position, 0);
        assert_eq!(health.dropped_bytes_at_open, 0);
        assert_eq!(health.conflicts_refused, 0);
    }
}

fn union_reader<'a>(cluster: &'a Cluster, grants: &'a WalAccess) -> tatarus_wal::UnionReader<'a> {
    tatarus_wal::UnionReader::new(
        Replication::quorum(cluster.specs(), 2).unwrap(),
        &cluster.pki.roots,
        grants,
        100,
    )
}

#[tokio::test]
async fn replica_union_verifies_each_copy_and_keeps_a_lone_intent() {
    use tatarus_wal::reconcile::FindingKind;

    let cluster = Cluster::new(3).await;
    let shared = cluster.intent(1);
    let lone = cluster.intent(2);
    let writer = cluster.transport(&engine(), None);
    for spec in cluster.specs() {
        writer.append(&spec, &shared, soon()).await.unwrap();
    }
    writer
        .append(&cluster.replicas[2].spec(), &lone, soon())
        .await
        .unwrap();
    let reader = cluster.transport(&auditor(), None);
    let result = union_reader(&cluster, &default_access())
        .read(&reader, NOW, soon())
        .await
        .unwrap();
    assert_eq!(result.heads().len(), 3);
    assert_eq!(result.heads()[&replica_id(2)].last_position, 2);
    assert_eq!(result.records().intents.len(), 2);
    assert!(result.unverified().is_empty());
    // Both intents verify. Which replicas hold each one tells them apart.
    let every: BTreeSet<_> = (0..3).map(replica_id).collect();
    assert_eq!(result.holders(&shared.digest()), Some(&every));
    assert_eq!(
        result.holders(&lone.digest()),
        Some(&BTreeSet::from([replica_id(2)]))
    );
    assert_eq!(result.holders(&cluster.intent(3).digest()), None);
    let findings = result.reconcile(&tatarus_wal::ReceiptSummary::default(), NOW.plus(HOUR));
    assert_eq!(
        findings
            .iter()
            .filter(|f| f.kind == FindingKind::IntentWithoutOutcome)
            .count(),
        2
    );
    assert!(findings.iter().any(|f| f.records == [lone.digest()]));

    // A good TLS session and a real signing key cannot replace the reader's writer grant.
    let denied = union_reader(&cluster, &WalAccess::new())
        .read(&reader, NOW, soon())
        .await
        .unwrap();
    assert!(denied.records().intents.is_empty());
    assert_eq!(denied.unverified().len(), 2);
    assert_eq!(denied.holders(&shared.digest()), None, "nothing verified");
    assert!(
        denied
            .unverified()
            .iter()
            .all(|r| *r.error() == tatarus_wal::RecordError::WriterNotGranted)
    );
    let wrong = Pki::new(KeyCustody::Hardware);
    let invalid = tatarus_wal::UnionReader::new(
        Replication::quorum(cluster.specs(), 2).unwrap(),
        &wrong.roots,
        &default_access(),
        100,
    )
    .read(&reader, NOW, soon())
    .await
    .unwrap();
    assert!(invalid.records().intents.is_empty());
    assert_eq!(invalid.unverified().len(), 2);
    assert!(
        invalid
            .reconcile(&tatarus_wal::ReceiptSummary::default(), NOW)
            .iter()
            .all(|f| f.kind == FindingKind::UnverifiedRecord)
    );
}

#[tokio::test]
async fn replica_union_requires_every_replica_and_retries_after_recovery() {
    let mut cluster = Cluster::new(3).await;
    let reader = cluster.transport(&auditor(), None);
    let outsider = cluster.transport(&outsider(), None);
    let access = default_access();
    assert!(
        union_reader(&cluster, &access)
            .read(&outsider, NOW, soon())
            .await
            .is_err()
    );
    let shared = cluster.intent(1);
    cluster
        .client(&engine(), DEADLINE)
        .append(&shared)
        .await
        .unwrap();
    cluster.wait_until_all_hold(&shared).await;
    let short = tatarus_wal::UnionReader::new(
        Replication::quorum(cluster.specs(), 2).unwrap(),
        &cluster.pki.roots,
        &access,
        2,
    );
    assert!(matches!(
        short.read(&reader, NOW, soon()).await,
        Err(tatarus_wal::UnionError::Limit)
    ));
    cluster.replicas[2].stop().await;
    assert!(
        union_reader(&cluster, &access)
            .read(&reader, NOW, soon())
            .await
            .is_err()
    );
    cluster.replicas[2].restart().await;
    let result = union_reader(&cluster, &access)
        .read(&reader, NOW, soon())
        .await
        .unwrap();
    assert_eq!(result.records().intents.len(), 1);
    assert_eq!(result.heads().len(), 3);
    assert!(
        union_reader(&cluster, &access)
            .read(&reader, NOW, Instant::now())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn an_explicit_byte_plan_reads_every_record_beyond_ten_thousand_copies() {
    use tatarus_core::OperationId;
    use tatarus_wal::{SCAN_FIXED_BYTES, UnionError, UnionReader};

    const COUNT: u64 = 10_001;
    const BUDGET: usize = 1024 * 1024 * 1024;
    let mut cluster = Cluster::new(1).await;
    let mut history = Vec::new();
    let mut expected = BTreeSet::new();
    // A real writer opens its enrolled signer once. Reusing that signer
    // avoids repeatedly verifying the fixture's own certificate chain;
    // the reader below still verifies every independently served copy.
    let signer = cluster.pki.signer(&cluster.engine);
    let signing_clock = clock();
    for position in 1..=COUNT {
        let mut statement = intent(&engine(), 1, NOW);
        statement.operation_id =
            OperationId::parse(&format!("op-00000000-0000-4000-8000-{position:012x}")).unwrap();
        let record = signer
            .sign(&Statement::Intent(statement), signing_clock.as_ref())
            .unwrap();
        expected.insert(record.digest());
        history.push(WireRecord {
            position,
            envelope: record.envelope().clone(),
            node_chain: record.chain().unwrap().as_ref().clone(),
        });
    }
    let transport = cluster.transport(&auditor(), None);
    let roots = cluster.pki.roots.clone();
    let grants = default_access();
    let replication = Replication::single(cluster.replicas[0].spec());
    cluster.replicas[0].stop().await;
    cluster.replicas[0].impersonate_history(history).await;
    // A reported head above the old count ceiling still refuses under the
    // old plan; opting in does not silently change existing configurations.
    assert!(matches!(
        UnionReader::new(replication.clone(), &roots, &grants, 10_000)
            .read(&transport, NOW, soon())
            .await,
        Err(UnionError::Limit)
    ));
    let deadline = Instant::now() + Duration::from_secs(120);
    let scan = UnionReader::new(replication, &roots, &grants, COUNT)
        .with_retained_byte_budget(BUDGET)
        .require_access_document(1, Sha256Digest::from_bytes([9; 32]))
        .read(&transport, NOW, deadline)
        .await
        .unwrap();
    let actual: BTreeSet<_> = scan
        .records()
        .intents
        .iter()
        .map(|record| record.digest())
        .collect();
    assert_eq!(
        actual, expected,
        "every signed operation remains in the full scan"
    );
    assert_eq!(scan.heads()[&replica_id(0)].last_position, COUNT);
    assert!(scan.unverified().is_empty());
    assert!(scan.retained_bytes() > SCAN_FIXED_BYTES);
    assert!(scan.retained_bytes() <= BUDGET);
    for digest in actual {
        assert_eq!(
            scan.holders(&digest),
            Some(&BTreeSet::from([replica_id(0)]))
        );
    }
}

#[tokio::test]
async fn retained_byte_plan_charges_large_copies_before_returning_a_union() {
    use tatarus_wal::{SCAN_FIXED_BYTES, UnionError, UnionReader};

    let mut cluster = Cluster::new(1).await;
    let record = cluster.intent(1);
    let wire = WireRecord {
        position: 1,
        envelope: record.envelope().clone(),
        node_chain: padded_chain(&record, 40_000),
    };
    let roots = cluster.pki.roots.clone();
    let grants = default_access();
    let transport = cluster.transport(&auditor(), None);
    let replication = Replication::single(cluster.replicas[0].spec());
    cluster.replicas[0].stop().await;
    cluster.replicas[0].impersonate(wire).await;
    let reader = || UnionReader::new(replication.clone(), &roots, &grants, 1);
    assert!(matches!(
        reader()
            .with_retained_byte_budget(SCAN_FIXED_BYTES)
            .read(&transport, NOW, soon())
            .await,
        Err(UnionError::Limit)
    ));
    let first = reader()
        .with_retained_byte_budget(64 * 1024 * 1024)
        .read(&transport, NOW, soon())
        .await
        .unwrap();
    assert_eq!(first.records().intents.len(), 1);
    let exact = first.retained_bytes();
    assert!(matches!(
        reader()
            .with_retained_byte_budget(exact.checked_sub(1).unwrap())
            .read(&transport, NOW, soon())
            .await,
        Err(UnionError::Limit)
    ));
    let accepted = reader()
        .with_retained_byte_budget(exact)
        .read(&transport, NOW, soon())
        .await
        .unwrap();
    assert_eq!(accepted.retained_bytes(), exact);
    assert_eq!(accepted.records(), first.records());
}

#[tokio::test]
async fn byte_plans_charge_the_actual_maximum_length_holder_identity() {
    use tatarus_wal::{UnionError, UnionReader};

    let mut cluster = Cluster::new(1).await;
    let record = cluster.intent(1);
    let wire = WireRecord {
        position: 1,
        envelope: record.envelope().clone(),
        node_chain: record.chain().unwrap().as_ref().clone(),
    };
    let roots = cluster.pki.roots.clone();
    let grants = default_access();
    let transport = cluster.transport(&auditor(), None);
    cluster.replicas[0].stop().await;
    cluster.replicas[0].impersonate(wire.clone()).await;
    let short = UnionReader::new(
        Replication::single(cluster.replicas[0].spec()),
        &roots,
        &grants,
        1,
    )
    .with_retained_byte_budget(64 * 1024 * 1024)
    .read(&transport, NOW, soon())
    .await
    .unwrap();
    let short_length = cluster.replicas[0].id.as_str().len();
    let prefix = format!("spiffe://{}/", trust_domain());
    let long_id = SpiffeId::parse(&format!(
        "{prefix}{}",
        "a".repeat(2048usize.checked_sub(prefix.len()).unwrap())
    ))
    .unwrap();
    cluster.replicas[0].stop().await;
    cluster.replicas[0].source = cluster.mesh.source(&long_id, None);
    cluster.replicas[0].id = long_id.clone();
    cluster.replicas[0].impersonate(wire).await;
    let replication = Replication::single(cluster.replicas[0].spec());
    assert!(matches!(
        UnionReader::new(replication.clone(), &roots, &grants, 1)
            .with_retained_byte_budget(short.retained_bytes())
            .read(&transport, NOW, soon())
            .await,
        Err(UnionError::Limit)
    ));
    let exact = short
        .retained_bytes()
        .checked_add(long_id.as_str().len().checked_sub(short_length).unwrap())
        .unwrap();
    let long = UnionReader::new(replication, &roots, &grants, 1)
        .with_retained_byte_budget(exact)
        .read(&transport, NOW, soon())
        .await
        .unwrap();
    assert_eq!(long.retained_bytes(), exact);
    assert_eq!(
        long.holders(&record.digest()),
        Some(&BTreeSet::from([long_id]))
    );
}

#[tokio::test]
async fn a_byte_planned_scan_still_reverifies_the_entire_witnessed_prefix() {
    use tatarus_crypto::{RootKeyClass, RootSigner, sha256};
    use tatarus_wal::{ReplicaCheckpoint, UnionError, UnionReader};

    let mut cluster = Cluster::new(1).await;
    let first = cluster.intent(1);
    let second = cluster.intent(2);
    let wire = |position, record: &WalRecord| WireRecord {
        position,
        envelope: record.envelope().clone(),
        node_chain: record.chain().unwrap().as_ref().clone(),
    };
    let roots = cluster.pki.roots.clone();
    let grants = default_access();
    let transport = cluster.transport(&auditor(), None);
    let replication = Replication::single(cluster.replicas[0].spec());
    cluster.replicas[0].stop().await;
    cluster.replicas[0]
        .impersonate_page(vec![wire(1, &first), wire(2, &second)], false)
        .await;
    let reader = || {
        UnionReader::new(replication.clone(), &roots, &grants, 2)
            .with_retained_byte_budget(64 * 1024 * 1024)
    };
    let initial = reader().read(&transport, NOW, soon()).await.unwrap();
    let store = cluster.pki.checkpoint_store();
    let policy = crate::common::access_policy();
    let signer = RootSigner::new(
        &store,
        RootKeyClass::LedgerCheckpoint,
        &policy.ledger_checkpoint,
    )
    .unwrap();
    let envelope = initial.sign_checkpoint(&signer).unwrap();
    let checkpoint =
        ReplicaCheckpoint::verify(&envelope, sha256(&envelope.payload), &roots, NOW).unwrap();
    cluster.replicas[0].stop().await;
    // The same valid signed statements, union, and final position cannot hide
    // a rewritten old prefix when retention is governed by a byte plan.
    cluster.replicas[0]
        .impersonate_page(vec![wire(1, &second), wire(2, &first)], false)
        .await;
    assert!(
        matches!(reader().read_after(&transport, NOW, soon(), &checkpoint).await,
        Err(UnionError::History(id)) if id == replica_id(0))
    );
}

/// The chain of `record` with a surplus signature of `bytes` bytes. It still verifies.
fn padded_chain(record: &WalRecord, bytes: usize) -> NodeChain {
    let mut chain = record.chain().unwrap().as_ref().clone();
    let stranger = SigningKey::generate(tatarus_crypto::SignatureAlgorithm::Ed25519).unwrap();
    chain
        .node_certificate
        .signatures
        .push(dsse::EnvelopeSignature {
            keyid: stranger.public_key().key_id(),
            sig: vec![0x5a; bytes],
        });
    chain
}

/// The signature of a record does not cover its certificate chain, and a chain with a
/// surplus signature still verifies. A compromised replica could therefore pad every copy
/// up to the page limit, and the reader would keep them all in memory.
#[tokio::test]
async fn replica_union_refuses_a_copy_larger_than_any_a_replica_stores() {
    let mut cluster = Cluster::new(1).await;
    let record = cluster.intent(1);
    let padded = |bytes: usize| WireRecord {
        position: 1,
        envelope: record.envelope().clone(),
        node_chain: padded_chain(&record, bytes),
    };
    // An append carries the members of a stored entry, so it has the same size.
    let stored_size = |wire: &WireRecord| {
        canonical_bytes_of(&AppendRequest {
            envelope: wire.envelope.clone(),
            node_chain: wire.node_chain.clone(),
        })
        .unwrap()
        .len()
    };
    // Base64 writes three bytes as four characters.
    let room = MAX_ENTRY_BYTES
        .checked_sub(stored_size(&padded(0)))
        .unwrap();
    let most = room.div_euclid(4).checked_mul(3).unwrap();
    let largest = padded(most);
    let too_large = padded(most.checked_add(3).unwrap());
    assert!(stored_size(&largest) <= MAX_ENTRY_BYTES);
    assert!(stored_size(&too_large) > MAX_ENTRY_BYTES);

    let access = default_access();
    let roots = cluster.pki.roots.clone();
    let transport = cluster.transport(&auditor(), None);
    let reader = tatarus_wal::UnionReader::new(
        Replication::single(cluster.replicas[0].spec()),
        &roots,
        &access,
        1,
    );
    cluster.replicas[0].stop().await;
    cluster.replicas[0].impersonate(largest).await;
    let union = reader.read(&transport, NOW, soon()).await.unwrap();
    assert_eq!(union.records().intents.len(), 1);
    assert!(union.unverified().is_empty());

    cluster.replicas[0].stop().await;
    cluster.replicas[0].impersonate(too_large).await;
    let refusal = reader.read(&transport, NOW, soon()).await;
    assert!(
        matches!(
            &refusal,
            Err(tatarus_wal::UnionError::Inconsistent(id)) if *id == cluster.replicas[0].id
        ),
        "{refusal:?}"
    );
}

#[tokio::test]
async fn pinned_union_refuses_repeated_positions_oversized_pages_and_changed_access() {
    use tatarus_wal::{UnionError, UnionReader};

    let mut cluster = Cluster::new(1).await;
    let record = cluster.intent(1);
    let wire = WireRecord {
        position: 1,
        envelope: record.envelope().clone(),
        node_chain: record.chain().unwrap().as_ref().clone(),
    };
    let access = default_access();
    let roots = cluster.pki.roots.clone();
    let transport = cluster.transport(&auditor(), None);
    let reader = UnionReader::new(
        Replication::single(cluster.replicas[0].spec()),
        &roots,
        &access,
        20,
    )
    .require_access_document(1, Sha256Digest::from_bytes([9; 32]));
    cluster.replicas[0].stop().await;
    cluster.replicas[0]
        .impersonate_page(
            vec![
                wire.clone(),
                WireRecord {
                    position: 2,
                    ..wire.clone()
                },
            ],
            false,
        )
        .await;
    let refusal = reader.read(&transport, NOW, soon()).await;
    assert!(
        matches!(refusal, Err(UnionError::Inconsistent(_))),
        "{refusal:?}"
    );

    // Each entry fits on its own, and the HTTP response is within its limit.
    // Their aggregate exceeds the byte budget a replica uses to build a page.
    let page: Vec<_> = (1..=20u8)
        .map(|n| {
            let record = cluster.intent(n);
            let wire = WireRecord {
                position: u64::from(n),
                envelope: record.envelope().clone(),
                node_chain: padded_chain(&record, 42_000),
            };
            assert!(canonical_bytes_of(&wire).unwrap().len() <= MAX_ENTRY_BYTES);
            wire
        })
        .collect();
    assert!(canonical_bytes_of(&page).unwrap().len() > tatarus_wal::store::MAX_PAGE_BYTES);
    cluster.replicas[0].stop().await;
    cluster.replicas[0].impersonate_page(page, false).await;
    let refusal = reader.read(&transport, NOW, soon()).await;
    assert!(
        matches!(refusal, Err(UnionError::Inconsistent(_))),
        "{refusal:?}"
    );

    cluster.replicas[0].stop().await;
    cluster.replicas[0].impersonate_page(vec![wire], true).await;
    let refusal = reader.read(&transport, NOW, soon()).await;
    assert!(
        matches!(
            refusal,
            Err(UnionError::Access {
                actual: 2,
                expected: 1,
                ..
            })
        ),
        "{refusal:?}"
    );
}

#[tokio::test]
async fn replica_union_rejects_lost_or_rewritten_prefixes_even_when_the_quorum_is_unchanged() {
    use tatarus_crypto::{RootKeyClass, RootSigner, sha256};
    use tatarus_wal::{ReplicaCheckpoint, UnionError};

    let mut cluster = Cluster::new(3).await;
    let reader = cluster.transport(&auditor(), None);
    let writer = cluster.transport(&engine(), None);
    let grants = default_access();
    let first = cluster.intent(7);
    for spec in cluster.specs() {
        writer.append(&spec, &first, soon()).await.unwrap();
    }
    let store = cluster.pki.checkpoint_store();
    let policy = crate::common::access_policy();
    let signer = RootSigner::new(
        &store,
        RootKeyClass::LedgerCheckpoint,
        &policy.ledger_checkpoint,
    )
    .unwrap();
    let scan = union_reader(&cluster, &grants)
        .read(&reader, NOW, soon())
        .await
        .unwrap();
    let issued = scan.sign_checkpoint(&signer).unwrap();
    let pin = sha256(&issued.payload);
    let bytes = canonical_bytes_of(&issued).unwrap();
    let envelope = parse_as(&bytes, &Limits::new(65536, 8, 128)).unwrap();
    let checkpoint = ReplicaCheckpoint::verify(&envelope, pin, &cluster.pki.roots, NOW).unwrap();
    let wrong_key = RootSigner::new(&store, RootKeyClass::Issuer, &policy.issuer).unwrap();
    assert!(scan.sign_checkpoint(&wrong_key).is_err());
    let bad = dsse::sign(&issued.payload_type, &issued.payload, &[&wrong_key]).unwrap();
    assert!(ReplicaCheckpoint::verify(&bad, pin, &cluster.pki.roots, NOW).is_err());
    let rejected = union_reader(&cluster, &WalAccess::new())
        .read(&reader, NOW, soon())
        .await
        .unwrap();
    assert!(!rejected.unverified().is_empty());
    assert!(rejected.sign_checkpoint(&signer).is_err());

    // A different reader roster cannot turn a missing replica into a clean scan.
    let reduced = tatarus_wal::UnionReader::new(
        Replication::quorum(cluster.specs()[..2].to_vec(), 2).unwrap(),
        &cluster.pki.roots,
        &grants,
        100,
    );
    assert!(matches!(
        reduced.read_after(&reader, NOW, soon(), &checkpoint).await,
        Err(UnionError::Checkpoint)
    ));

    // An independently appended record under the old head is valid even
    // when it is present only on one replica. A stale checkpoint is refused.
    let second = cluster.intent(8);
    let replica = cluster.replicas[2].spec();
    writer.append(&replica, &second, soon()).await.unwrap();
    let next = union_reader(&cluster, &grants)
        .read_after(&reader, NOW, soon(), &checkpoint)
        .await
        .unwrap();
    assert_eq!(next.records().intents.len(), 2);
    let new_checkpoint = next.sign_checkpoint(&signer).unwrap();
    let new_pin = sha256(&new_checkpoint.payload);
    assert!(ReplicaCheckpoint::verify(&envelope, new_pin, &cluster.pki.roots, NOW).is_err());
    let latest =
        ReplicaCheckpoint::verify(&new_checkpoint, new_pin, &cluster.pki.roots, NOW).unwrap();

    cluster.replicas[2].stop().await;
    let retained = std::mem::replace(&mut cluster.replicas[2].dir, TempDir::new().unwrap());
    cluster.replicas[2].restart().await;
    assert!(matches!(
        union_reader(&cluster, &grants).read_after(&reader, NOW, soon(), &latest).await,
        Err(UnionError::History(id)) if id == replica.identity
    ));
    // The same signed operations in the opposite order deduplicate to the
    // same union and the same head position, but change this replica's past.
    writer.append(&replica, &second, soon()).await.unwrap();
    writer.append(&replica, &first, soon()).await.unwrap();
    assert!(matches!(
        union_reader(&cluster, &grants).read_after(&reader, NOW, soon(), &latest).await,
        Err(UnionError::History(id)) if id == replica.identity
    ));
    cluster.replicas[2].stop().await;
    cluster.replicas[2].dir = retained;
    cluster.replicas[2].restart().await;
    let retry = union_reader(&cluster, &grants)
        .read_after(&reader, NOW, soon(), &latest)
        .await
        .unwrap();
    assert_eq!(retry.records(), next.records());
    assert_eq!(
        retry.sign_checkpoint(&signer).unwrap().payload,
        new_checkpoint.payload
    );
}
