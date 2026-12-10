//! The Token Service endpoints over real mutual TLS on a loopback socket.
//!
//! Each test starts the endpoint on `127.0.0.1`, connects as one of several workloads issued by a
//! development authority, and speaks the JSON of [`tatarus_tokend::wire`]. What is under test is
//! what the process adds to the library: who may call which endpoint, what is refused before a
//! body is read, that a token is never returned before its record is durable, and that a stale
//! revocation list stops every mint.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use serde::Serialize;
use serde_json::Value;
use tatarus_core::{
    BackendName, Clock, KeyCustody, ManualClock, Namespace, PersonId, PodUid, Reason, Refusal,
    ResourceUri, ScopeName, Sha256Digest, SpiffeId, Subject, TrustDomain, UnixMillis, UserHandle,
};
use tatarus_crypto::{
    AccessPolicy, KeyManager, RootKeyClass, SignatureAlgorithm, SigningKey, SoftwareKeyStore,
    b64_encode, sha256,
};
use tatarus_devpki::DevCa;
use tatarus_net::{
    Address, Client, Destination, ExpectedServer, IdentitySource, ServerLimits, ServerTlsPolicy,
    WorkloadIdentity, server_config,
};
use tatarus_registry::StateIsolation;
use tatarus_token_service::entry_file::MINIMAL_ENTRY_SCHEMA;
use tatarus_token_service::{
    MinimalAgentEntry, MinimalBackendEntry, MinimalEntryCatalogDoc, RevocationSelector,
    RevocationSet, SignedEntryCatalog, TokenService, sign_minimal_entry_catalog,
};
use tatarus_tokend::mintlog::BoxFuture;
use tatarus_tokend::wire::{
    ACCESS_TOKEN_TYPE, ActorBody, ConfirmationBody, EXCHANGE_PATH, ExchangeBody,
    FEDERATED_ROOT_PATH, FederatedRootBody, FlowBody, HEALTH_PATH, HealthBody, ProviderBody,
    ROOT_PATH, RootBody, SessionBody, TOKEN_EXCHANGE_GRANT, TokenResponse,
};
use tatarus_tokend::{
    EndpointParts, MintLog, MintLogUnavailable, RevocationSource, StaleRevocation, TokenEndpoint,
};
use tatarus_trust::{
    Role, TRUST_ROOTS_SCHEMA, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner,
};
use tatarus_wal::statement::MintRecord;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const DOMAIN: &str = "prod.tatarus.internal";
const PATIENCE: Duration = Duration::from_secs(10);

fn spiffe(ns: &str, sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/{ns}/sa/{sa}")).unwrap()
}

fn pod(n: u32) -> PodUid {
    PodUid::parse(&format!("pod-00000000-0000-4000-8000-{n:012}")).unwrap()
}

fn name(text: &str) -> BackendName {
    BackendName::parse(text).unwrap()
}

fn scopes(names: &[&str]) -> BTreeSet<ScopeName> {
    names
        .iter()
        .map(|text| ScopeName::parse(text).unwrap())
        .collect()
}

// ---- Test doubles for what the process is wired to ------------------------------------------

/// A revocation source whose set and freshness a test sets.
struct FixedRevocation {
    set: Mutex<RevocationSet>,
    fresh: AtomicBool,
}

impl RevocationSource for FixedRevocation {
    fn current(&self) -> Result<Arc<RevocationSet>, StaleRevocation> {
        if self.fresh.load(Ordering::SeqCst) {
            Ok(Arc::new(self.set.lock().unwrap().clone()))
        } else {
            Err(StaleRevocation)
        }
    }
}

/// A mint log that keeps what it was given, or refuses it.
#[derive(Default)]
struct RecordingLog {
    records: Mutex<Vec<MintRecord>>,
    refuse: AtomicBool,
}

impl MintLog for RecordingLog {
    fn record<'a>(
        &'a self,
        record: &'a MintRecord,
    ) -> BoxFuture<'a, Result<(), MintLogUnavailable>> {
        Box::pin(async move {
            if self.refuse.load(Ordering::SeqCst) {
                return Err(MintLogUnavailable::outage());
            }
            self.records.lock().unwrap().push(record.clone());
            Ok(())
        })
    }
}

// ---- The world --------------------------------------------------------------------------------

/// A workload that can call the endpoint: its identity, its client, its certificate.
struct Workload {
    id: SpiffeId,
    pod: PodUid,
    client: Client,
    leaf_der: Vec<u8>,
    thumbprint: Sha256Digest,
}

struct Harness {
    ca: DevCa,
    clock: Arc<ManualClock>,
    address: Address,
    server_id: SpiffeId,
    revocation: Arc<FixedRevocation>,
    log: Arc<RecordingLog>,
    stop: Option<oneshot::Sender<()>>,
    _dir: TempDir,
}

impl Harness {
    fn workload(&self, id: &SpiffeId, pod: PodUid) -> Workload {
        let issued = self
            .ca
            .issue_workload(id, Some(&pod), Duration::from_secs(3_600), T0)
            .unwrap();
        let identity = WorkloadIdentity::from_pem(
            issued.cert_chain_pem().as_bytes(),
            issued.private_key_pem().as_bytes(),
            self.ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        let thumbprint = *identity.certificate_thumbprint();
        let source = IdentitySource::fixed(identity, self.clock.clone());
        Workload {
            id: id.clone(),
            pod,
            client: Client::new(source),
            leaf_der: issued.certificate_der().to_vec(),
            thumbprint,
        }
    }

    /// One request, as `who`, with the whole answer read.
    async fn send(
        &self,
        who: &Workload,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> (StatusCode, Bytes) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let destination = Destination {
            address: self.address.clone(),
            expected: ExpectedServer::Exact(self.server_id.clone()),
        };
        let response = who
            .client
            .send(&destination, request, PATIENCE)
            .await
            .unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, body)
    }

    async fn post<T: Serialize>(
        &self,
        who: &Workload,
        path: &str,
        body: &T,
    ) -> (StatusCode, Bytes) {
        self.send(who, Method::POST, path, serde_json::to_vec(body).unwrap())
            .await
    }

    fn records(&self) -> Vec<MintRecord> {
        self.log.records.lock().unwrap().clone()
    }

    fn set_fresh(&self, fresh: bool) {
        self.revocation.fresh.store(fresh, Ordering::SeqCst);
    }

    fn revoke(&self, selector: RevocationSelector) {
        self.revocation.set.lock().unwrap().insert(selector);
    }

    async fn start() -> Self {
        let dir = TempDir::new().unwrap();
        let domain = TrustDomain::parse(DOMAIN).unwrap();
        let ca = DevCa::generate(&domain).unwrap();
        let clock = Arc::new(ManualClock::new(T0));
        let server_id = spiffe("tatarus-system", "token-service");

        // Keys and trust roots, as the deployment's signed files would hold them.
        let km = Arc::new(
            SoftwareKeyStore::create(
                &dir.path().join("km"),
                AccessPolicy {
                    issuer: server_id.clone(),
                    revocation: spiffe("tatarus-system", "revocation"),
                    freshness: spiffe("tatarus-system", "freshness"),
                    enrolment: spiffe("tatarus-system", "enrolment"),
                    ledger_checkpoint: spiffe("tatarus-system", "audit-ledger"),
                    agent_card: spiffe("tatarus-system", "registry"),
                    argument_hash: spiffe("tatarus-system", "gateway-hash"),
                    session_seal: spiffe("tatarus-system", "gateway-session"),
                    approval_code: spiffe("tatarus-system", "approval-verifier"),
                    subject_map: server_id.clone(),
                },
            )
            .unwrap(),
        );
        let lifetime = Duration::from_secs(100 * 24 * 60 * 60);
        let reviewer_a = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let reviewer_b = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let document = TrustRootsDocument {
            schema: TRUST_ROOTS_SCHEMA.to_owned(),
            version: 1,
            trust_domain: domain.clone(),
            custody: KeyCustody::Evaluation,
            roots: RootKeyClass::ALL
                .into_iter()
                .map(|class| TrustRoot {
                    class,
                    key: km.root_public_key(class).unwrap(),
                    not_before: T0,
                    not_after: T0.plus(lifetime),
                })
                .collect(),
            signers: [
                (&reviewer_a, "person:7f3a9c01"),
                (&reviewer_b, "person:7f3a9c02"),
            ]
            .into_iter()
            .map(|(key, person)| TrustSigner {
                subject: PersonId::parse(person).unwrap(),
                key: key.public_key(),
                roles: BTreeSet::from([Role::RegistryReviewer]),
                not_after: T0.plus(lifetime),
            })
            .collect(),
        };
        let bytes = tatarus_canon::canonical_bytes_of(&document).unwrap();
        let roots = Arc::new(TrustRoots::load(&bytes, &sha256(&bytes)).unwrap());

        let signers: [&dyn tatarus_crypto::Signer; 2] = [&reviewer_a, &reviewer_b];
        let signed = sign_minimal_entry_catalog(&catalog_doc(), &roots, &signers, 2, T0).unwrap();
        let catalog = SignedEntryCatalog::load_from_bytes(&signed, &roots, 2, T0).unwrap();
        let service = TokenService::new(
            server_id.clone(),
            ResourceUri::parse("https://tokens.tatarus.internal").unwrap(),
            SignatureAlgorithm::Es256,
            km.as_ref(),
            catalog,
            T0,
        )
        .unwrap();

        // The server's own identity and listener.
        let issued = ca
            .issue_workload(&server_id, None, Duration::from_secs(3_600), T0)
            .unwrap();
        let identity = IdentitySource::fixed(
            WorkloadIdentity::from_pem(
                issued.cert_chain_pem().as_bytes(),
                issued.private_key_pem().as_bytes(),
                ca.bundle_pem().as_bytes(),
            )
            .unwrap(),
            clock.clone(),
        );
        let tls = server_config(
            identity.clone(),
            ServerTlsPolicy {
                allowed_trust_domains: BTreeSet::from([domain]),
                require_pod_uid: true,
            },
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = Address::new("127.0.0.1", listener.local_addr().unwrap().port()).unwrap();

        let revocation = Arc::new(FixedRevocation {
            set: Mutex::new(RevocationSet::new()),
            fresh: AtomicBool::new(true),
        });
        let log = Arc::new(RecordingLog::default());
        let endpoint = Arc::new(TokenEndpoint::new(EndpointParts {
            service,
            roots,
            revocation: revocation.clone(),
            log: log.clone(),
            key_manager: km,
            clock: clock.clone(),
            identity,
            replay: None,
            request_timeout: Duration::from_secs(5),
        }));
        let (stop, stopped) = oneshot::channel::<()>();
        tokio::spawn(tatarus_tokend::serve(
            listener,
            tls,
            ServerLimits::default(),
            endpoint,
            async {
                stopped.await.ok();
            },
        ));
        Self {
            ca,
            clock,
            address,
            server_id,
            revocation,
            log,
            stop: Some(stop),
            _dir: dir,
        }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop.send(()).ok();
        }
    }
}

/// The entry catalog: one edge initiator, one forwarding gateway, a planner that starts trees, a
/// specialist that is called by it, and the payments backend the specialist calls.
fn catalog_doc() -> MinimalEntryCatalogDoc {
    let finance = Namespace::parse("finance").unwrap();
    let invoke = ScopeName::parse("a2a:invoke").unwrap();
    let refund = ScopeName::parse("payments:refund").unwrap();
    MinimalEntryCatalogDoc {
        schema: MINIMAL_ENTRY_SCHEMA.to_owned(),
        version: 1,
        trust_domain: TrustDomain::parse(DOMAIN).unwrap(),
        edge_initiators: BTreeSet::from([spiffe("tatarus-system", "gateway-edge")]),
        forwarding_gateways: BTreeSet::from([spiffe("tatarus-system", "gateway-egress")]),
        agents: vec![
            MinimalAgentEntry {
                name: name("planner-agent"),
                namespace: finance.clone(),
                spiffe_id: spiffe("finance", "planner-agent"),
                resource_uri: Some(ResourceUri::parse("https://planner.internal/a2a").unwrap()),
                image_digest: sha256(b"planner-image-v1"),
                state_isolation: Some(StateIsolation::PerTxnPod),
                max_hops: Some(2),
                supported_scopes: BTreeSet::new(),
                allowed_targets: BTreeMap::from([(
                    name("specialist-agent"),
                    BTreeSet::from([invoke.clone()]),
                )]),
            },
            MinimalAgentEntry {
                name: name("specialist-agent"),
                namespace: finance.clone(),
                spiffe_id: spiffe("finance", "specialist-agent"),
                resource_uri: Some(ResourceUri::parse("https://specialist.internal/a2a").unwrap()),
                image_digest: sha256(b"specialist-image-v1"),
                state_isolation: Some(StateIsolation::SingleUser),
                max_hops: Some(2),
                supported_scopes: BTreeSet::from([invoke.clone()]),
                allowed_targets: BTreeMap::from([
                    (name("payments-mcp"), BTreeSet::from([refund.clone()])),
                    // A root addressed to the agent it is bound to, the first hop of a tree.
                    (name("specialist-agent"), BTreeSet::from([invoke.clone()])),
                ]),
            },
        ],
        backends: vec![MinimalBackendEntry {
            name: name("payments-mcp"),
            namespace: finance,
            spiffe_id: spiffe("finance", "payments-mcp"),
            resource_uri: ResourceUri::parse("https://payments.internal/mcp").unwrap(),
            agentic: Some(false),
            supported_scopes: BTreeSet::from([refund]),
            cumulative_limits: BTreeMap::new(),
            high_impact_tools: BTreeSet::new(),
        }],
    }
}

// ---- Requests ---------------------------------------------------------------------------------

fn root_body(planner_cnf: Sha256Digest, planner_pod: u32) -> RootBody {
    RootBody {
        client_id: "edge-web".to_owned(),
        sub: Subject::Service(spiffe("finance", "scheduler")),
        session_started_at: None,
        session_ends_at: None,
        entry_agent: name("planner-agent"),
        agent_pod_uid: pod(planner_pod),
        agent_cnf: ConfirmationBody::X5tS256(planner_cnf),
        audience: name("specialist-agent"),
        tool: None,
        scope: scopes(&["a2a:invoke"]),
        requested_hops: Some(2),
        requested_tree_ttl_secs: None,
        high_assurance: false,
        advisory_label: None,
        session: None,
    }
}

fn exchange_body(subject_token: String, actor: Option<ActorBody>) -> ExchangeBody {
    ExchangeBody {
        grant_type: TOKEN_EXCHANGE_GRANT.to_owned(),
        subject_token,
        subject_token_type: ACCESS_TOKEN_TYPE.to_owned(),
        requested_token_type: None,
        audience: name("payments-mcp"),
        tool: None,
        scope: scopes(&["payments:refund"]),
        operation: None,
        canonical_request: None,
        actor,
    }
}

fn refusal(body: &Bytes) -> Refusal {
    serde_json::from_slice(body).unwrap_or_else(|_| panic!("not a refusal: {body:?}"))
}

/// A refusal carries a fixed set of members and nothing a caller could read free text from.
fn assert_fixed_refusal(body: &Bytes) {
    let value: Value = serde_json::from_slice(body).unwrap();
    let members: BTreeSet<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let allowed = BTreeSet::from([
        "reason",
        "stage",
        "trace_id",
        "retry_after_secs",
        "operation_id",
    ]);
    assert!(
        members.is_subset(&allowed),
        "unexpected members: {members:?}"
    );
}

struct World {
    harness: Harness,
    edge: Workload,
    egress: Workload,
    specialist: Workload,
    stranger: Workload,
}

impl World {
    async fn start() -> Self {
        let harness = Harness::start().await;
        let edge = harness.workload(&spiffe("tatarus-system", "gateway-edge"), pod(90));
        let egress = harness.workload(&spiffe("tatarus-system", "gateway-egress"), pod(91));
        let specialist = harness.workload(&spiffe("finance", "specialist-agent"), pod(2));
        let stranger = harness.workload(&spiffe("finance", "stranger"), pod(3));
        Self {
            harness,
            edge,
            egress,
            specialist,
            stranger,
        }
    }

    /// The edge starts a tree from the planner on pod 1; the answer's token is addressed to the
    /// specialist.
    async fn root(&self) -> TokenResponse {
        self.root_on(1).await
    }

    /// As [`World::root`], with the planner on pod `planner_pod`. The planner is under
    /// `PerTxnPod` isolation, so each tree needs a pod of its own.
    async fn root_on(&self, planner_pod: u32) -> TokenResponse {
        let (status, body) = self
            .harness
            .post(
                &self.edge,
                ROOT_PATH,
                &root_body(sha256(b"planner"), planner_pod),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        serde_json::from_slice(&body).unwrap()
    }

    /// The edge starts a tree whose entry agent is the specialist itself, bound to the
    /// specialist's own certificate: the first hop, the only one a forwarding gateway can vouch
    /// for.
    async fn self_root(&self) -> TokenResponse {
        let mut body = root_body(self.specialist.thumbprint, 1);
        body.entry_agent = name("specialist-agent");
        body.agent_pod_uid = self.specialist.pod.clone();
        let (status, answer) = self.harness.post(&self.edge, ROOT_PATH, &body).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&answer)
        );
        serde_json::from_slice(&answer).unwrap()
    }

    fn actor_for(&self, workload: &Workload) -> ActorBody {
        ActorBody {
            spiffe_id: workload.id.clone(),
            pod_uid: workload.pod.clone(),
            certificate_chain: vec![b64_encode(&workload.leaf_der)],
            proof: None,
        }
    }
}

// ---- Tests ------------------------------------------------------------------------------------

#[tokio::test]
async fn a_root_and_an_exchange_are_minted_and_each_is_recorded_before_it_is_returned() {
    let world = World::start().await;

    let root = world.root().await;
    assert_eq!(root.token_type, "Bearer");
    assert_eq!(root.scope, "a2a:invoke");
    assert_eq!(
        world.harness.records().len(),
        1,
        "the root's record came first"
    );

    let (status, body) = world
        .harness
        .post(
            &world.specialist,
            EXCHANGE_PATH,
            &exchange_body(root.access_token.clone(), None),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let child: TokenResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(child.scope, "payments:refund");
    assert_eq!(child.txn, root.txn, "the exchange stays in the root's tree");
    assert_ne!(child.jti, root.jti);

    let records = world.harness.records();
    assert_eq!(records.len(), 2);
    let recorded: BTreeSet<String> = records
        .iter()
        .map(|record| record.jti.as_str().to_owned())
        .collect();
    assert!(recorded.contains(root.jti.as_str()));
    assert!(recorded.contains(child.jti.as_str()));
}

#[tokio::test]
async fn the_allowlist_is_the_signed_catalog_and_a_refusal_is_a_fixed_reason() {
    let world = World::start().await;
    let root = world.root().await;
    let token = root.access_token;
    let h = &world.harness;
    let root_request = root_body(sha256(b"planner"), 1);
    let exchange = exchange_body(token, None);

    // A workload the catalog does not know gets nothing, from any endpoint.
    for path in [ROOT_PATH, EXCHANGE_PATH] {
        let (status, body) = h.post(&world.stranger, path, &root_request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(refusal(&body).reason, Reason::RouteForbidden, "{path}");
        assert_fixed_refusal(&body);
    }
    let (status, body) = h
        .send(&world.stranger, Method::GET, HEALTH_PATH, Vec::new())
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(refusal(&body).reason, Reason::RouteForbidden);
    // An edge initiator starts trees and exchanges nothing; an agent exchanges and starts nothing.
    let (status, body) = h.post(&world.edge, EXCHANGE_PATH, &exchange).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(refusal(&body).reason, Reason::RouteForbidden);
    let (status, body) = h.post(&world.specialist, ROOT_PATH, &root_request).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(refusal(&body).reason, Reason::RouteForbidden);
    // Neither refusal cost a record: nothing was minted.
    assert_eq!(h.records().len(), 1);
}

#[tokio::test]
async fn a_caller_off_the_allowlist_is_refused_before_its_body_is_read() {
    let world = World::start().await;
    // A body that is not JSON and one that is far over the limit: the refusal is the same, and it
    // is the allowlist's, not the parser's.
    for body in [b"\x00\x01 not json".to_vec(), vec![b'{'; 3 * 1024 * 1024]] {
        let (status, answer) = world
            .harness
            .send(&world.stranger, Method::POST, EXCHANGE_PATH, body)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(refusal(&answer).reason, Reason::RouteForbidden);
    }
}

#[tokio::test]
async fn a_body_that_is_not_exactly_the_wire_message_is_refused() {
    let world = World::start().await;
    let root = world.root().await;
    let h = &world.harness;
    let valid = serde_json::to_value(exchange_body(root.access_token.clone(), None)).unwrap();

    // A member the message does not have.
    let mut extra = valid.clone();
    extra["audience_override"] = Value::from("payments-mcp");
    let (status, body) = h
        .send(
            &world.specialist,
            Method::POST,
            EXCHANGE_PATH,
            serde_json::to_vec(&extra).unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refusal(&body).reason, Reason::MalformedRequest);

    // A grant this endpoint does not serve.
    let mut grant = valid.clone();
    grant["grant_type"] = Value::from("client_credentials");
    let (status, body) = h
        .send(
            &world.specialist,
            Method::POST,
            EXCHANGE_PATH,
            serde_json::to_vec(&grant).unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refusal(&body).reason, Reason::MalformedRequest);

    // A duplicate member, which a lenient parser would resolve by taking the last.
    let duplicate = format!(
        r#"{{"grant_type":"{TOKEN_EXCHANGE_GRANT}","grant_type":"{TOKEN_EXCHANGE_GRANT}"}}"#
    );
    let (status, _) = h
        .send(
            &world.specialist,
            Method::POST,
            EXCHANGE_PATH,
            duplicate.into_bytes(),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A body over the limit is refused as too large, not read to the end.
    let (status, body) = h
        .send(
            &world.specialist,
            Method::POST,
            EXCHANGE_PATH,
            vec![b' '; 3 * 1024 * 1024],
        )
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(refusal(&body).reason, Reason::TooLarge);

    // The method is part of the route.
    let (status, _) = h
        .send(&world.specialist, Method::GET, EXCHANGE_PATH, Vec::new())
        .await;
    assert!(status.is_client_error(), "{status}");

    // None of it minted anything.
    assert_eq!(h.records().len(), 1);
}

#[tokio::test]
async fn a_stale_revocation_list_stops_every_mint_and_health_says_so() {
    let world = World::start().await;
    let root = world.root().await;
    let h = &world.harness;

    let (status, body) = h
        .send(&world.edge, Method::GET, HEALTH_PATH, Vec::new())
        .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let health: HealthBody = serde_json::from_slice(&body).unwrap();
    assert!(health.revocation_current);
    assert_eq!(health.catalog_version, 1);

    h.set_fresh(false);
    let (status, body) = h
        .post(&world.edge, ROOT_PATH, &root_body(sha256(b"planner"), 1))
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refusal(&body).reason, Reason::StaleFreshness);
    let (status, body) = h
        .post(
            &world.specialist,
            EXCHANGE_PATH,
            &exchange_body(root.access_token, None),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refusal(&body).reason, Reason::StaleFreshness);
    let (status, body) = h
        .send(&world.edge, Method::GET, HEALTH_PATH, Vec::new())
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refusal(&body).reason, Reason::StaleFreshness);
    assert_eq!(h.records().len(), 1, "nothing was minted while stale");

    // The same request mints again once the list is current.
    h.set_fresh(true);
    world.root_on(4).await;
    assert_eq!(h.records().len(), 2);
}

#[tokio::test]
async fn a_revoked_subject_gets_no_token() {
    let world = World::start().await;
    world
        .harness
        .revoke(RevocationSelector::Subject(Subject::Service(spiffe(
            "finance",
            "scheduler",
        ))));
    let (status, body) = world
        .harness
        .post(&world.edge, ROOT_PATH, &root_body(sha256(b"planner"), 1))
        .await;
    assert!(status.is_client_error(), "{status}");
    assert_fixed_refusal(&body);
    assert!(world.harness.records().is_empty());
}

#[tokio::test]
async fn a_token_is_withheld_when_its_record_cannot_be_made_durable() {
    let world = World::start().await;
    world.harness.log.refuse.store(true, Ordering::SeqCst);
    let (status, body) = world
        .harness
        .post(&world.edge, ROOT_PATH, &root_body(sha256(b"planner"), 1))
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refusal(&body).reason, Reason::RecordUnavailable);
    // The answer holds no token, and no member that could carry one.
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(!text.contains("access_token"), "{text}");
    assert!(!text.contains("eyJ"), "{text}");
    assert_fixed_refusal(&body);
    assert!(world.harness.records().is_empty());
}

#[tokio::test]
async fn a_forwarded_actor_is_the_one_its_own_certificate_chain_proves() {
    let world = World::start().await;
    let root = world.self_root().await;
    let h = &world.harness;
    let token = root.access_token;

    // The gateway exchanges for the specialist and shows the specialist's chain.
    let (status, body) = h
        .post(
            &world.egress,
            EXCHANGE_PATH,
            &exchange_body(token.clone(), Some(world.actor_for(&world.specialist))),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let child: TokenResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(child.scope, "payments:refund");

    // It cannot name the specialist and show the stranger's chain.
    let mut forged = world.actor_for(&world.specialist);
    forged.certificate_chain = vec![b64_encode(&world.stranger.leaf_der)];
    let (status, body) = h
        .post(
            &world.egress,
            EXCHANGE_PATH,
            &exchange_body(token.clone(), Some(forged)),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(refusal(&body).reason, Reason::Unauthenticated);

    // It cannot name the specialist on another pod than its certificate names.
    let mut other_pod = world.actor_for(&world.specialist);
    other_pod.pod_uid = pod(77);
    let (status, body) = h
        .post(
            &world.egress,
            EXCHANGE_PATH,
            &exchange_body(token.clone(), Some(other_pod)),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(refusal(&body).reason, Reason::Unauthenticated);

    // It cannot name an actor that holds a valid certificate but is not the holder of the
    // token: the token is bound to the specialist's certificate.
    let planner = h.workload(&spiffe("finance", "planner-agent"), pod(5));
    let (status, body) = h
        .post(
            &world.egress,
            EXCHANGE_PATH,
            &exchange_body(token.clone(), Some(world.actor_for(&planner))),
        )
        .await;
    assert!(status.is_client_error(), "{status}");
    assert_fixed_refusal(&body);

    // A chain that is not a chain is a malformed request.
    let mut garbage = world.actor_for(&world.specialist);
    garbage.certificate_chain = vec!["!!not base64!!".to_owned()];
    let (status, body) = h
        .post(
            &world.egress,
            EXCHANGE_PATH,
            &exchange_body(token.clone(), Some(garbage)),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refusal(&body).reason, Reason::MalformedRequest);

    // A registered agent may not speak for another: only a forwarding gateway forwards.
    let (status, body) = h
        .post(
            &world.specialist,
            EXCHANGE_PATH,
            &exchange_body(token, Some(world.actor_for(&world.specialist))),
        )
        .await;
    assert!(status.is_client_error(), "{status}");
    assert_fixed_refusal(&body);

    // Only the root and the first exchange minted.
    assert_eq!(h.records().len(), 2);
}

#[tokio::test]
async fn a_gateway_vouches_for_the_first_hop_only() {
    // A token that already carries an actor chain is past the first hop. The gateway's word is
    // not enough there (`ADR 0006`): the agent must show its own proof, which this endpoint can
    // check only with a nonce store.
    let world = World::start().await;
    let root = world.root().await;
    let (status, body) = world
        .harness
        .post(
            &world.egress,
            EXCHANGE_PATH,
            &exchange_body(root.access_token, Some(world.actor_for(&world.specialist))),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(refusal(&body).reason, Reason::ProofRequired);
    assert_eq!(world.harness.records().len(), 1);
}

#[tokio::test]
async fn a_proof_with_no_nonce_store_is_refused_and_not_ignored() {
    // A gateway that carries the agent's proof is asking for high-assurance mode. With no store
    // to make the nonce single-use, the endpoint must refuse and not fall back to the weaker
    // mode on the strength of the chain alone.
    let world = World::start().await;
    let root = world.self_root().await;
    let mut actor = world.actor_for(&world.specialist);
    actor.proof = Some(tatarus_tokend::wire::ProofBody {
        compact_proof: "eyJhbGciOiJFUzI1NiJ9.e30.AAAA".to_owned(),
        method: "POST".to_owned(),
        body: String::new(),
    });
    let (status, body) = world
        .harness
        .post(
            &world.egress,
            EXCHANGE_PATH,
            &exchange_body(root.access_token, Some(actor)),
        )
        .await;
    assert!(
        status.is_client_error() || status.is_server_error(),
        "{status}"
    );
    assert_fixed_refusal(&body);
    assert_eq!(world.harness.records().len(), 1);
    // The clock was not moved by any of this.
    assert_eq!(world.harness.clock.now(), T0);
}

#[tokio::test]
async fn a_federated_root_is_refused_until_a_provider_is_configured_and_only_the_edge_may_ask() {
    let world = World::start().await;
    let h = &world.harness;
    let body = FederatedRootBody {
        client_id: "edge-web".to_owned(),
        provider: ProviderBody::Keycloak,
        flow: FlowBody::ThreeLegged,
        tenant: Namespace::parse("finance").unwrap(),
        credential: "eyJhbGciOiJFUzI1NiJ9.e30.c2ln".to_owned(),
        session_started_at: None,
        session_issuer: None,
        entry_agent: name("planner-agent"),
        agent_pod_uid: pod(1),
        agent_cnf: ConfirmationBody::X5tS256(sha256(b"planner")),
        audience: name("specialist-agent"),
        tool: None,
        scope: scopes(&["a2a:invoke"]),
        requested_hops: Some(2),
        requested_tree_ttl_secs: None,
        high_assurance: false,
        advisory_label: None,
    };

    // The route exists and is the edge's. A process with no federation router configured says so
    // with a fixed refusal and mints nothing: it does not fall back to some other way of
    // opening a tree.
    let (status, answer) = h.post(&world.edge, FEDERATED_ROOT_PATH, &body).await;
    assert!(status.is_client_error(), "{status}");
    assert_eq!(refusal(&answer).reason, Reason::UnsupportedOperation);
    assert_fixed_refusal(&answer);
    assert!(!String::from_utf8_lossy(&answer).contains("eyJ"));

    // An agent, a stranger, and the gateway's own workload cannot ask for one at all.
    for who in [&world.specialist, &world.stranger] {
        let (status, answer) = h.post(who, FEDERATED_ROOT_PATH, &body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(refusal(&answer).reason, Reason::RouteForbidden);
    }
    assert!(h.records().is_empty());
}

#[tokio::test]
async fn a_root_that_names_an_identity_provider_session_is_refused_while_none_is_configured() {
    let world = World::start().await;
    let h = &world.harness;
    let mut body = root_body(sha256(b"planner"), 1);
    body.sub = Subject::User(UserHandle::parse("usr_0123456789abcdef").unwrap());
    body.session_started_at = Some(T0);
    body.session_ends_at = Some(UnixMillis(T0.0 + 3_600_000));
    body.session = Some(SessionBody {
        key: "session-1".to_owned(),
        issuer: "keycloak-prod".to_owned(),
        expect_issuer: "https://idp.example/realms/prod".to_owned(),
        expect_subject: "user-1".to_owned(),
        expect_client_id: "edge-web".to_owned(),
        expect_sid: None,
        expect_jti: None,
    });

    // This process holds no session policy, so it cannot poll the provider for the session and
    // does not pretend to: the tree is not opened on the strength of a session it cannot watch.
    let (status, answer) = h.post(&world.edge, ROOT_PATH, &body).await;
    assert!(status.is_client_error(), "{status}");
    assert_eq!(refusal(&answer).reason, Reason::Unauthenticated);
    assert_fixed_refusal(&answer);
    assert!(h.records().is_empty());
}
