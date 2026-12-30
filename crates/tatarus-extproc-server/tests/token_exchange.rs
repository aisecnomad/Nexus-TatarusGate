//! The token exchange end to end. The processing server is built as the
//! binary builds it, over [`TokenServiceExchange`], and the Token Service
//! process's endpoint (`tatarus_tokend`) answers it on a loopback socket over
//! mutual TLS. Envoy is played by a gRPC client. The backend's own check is
//! made on the token the gateway sets: it verifies for a connection that
//! presents the gateway's certificate, the one Envoy's upstream TLS uses, and
//! for no other.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tatarus_connector::{
    Annotation, Authorizer, BackendFuture, BackendPort, Connector, IdempotencyKey, MemoryBackend,
    NoteText, Record, RecordId, TokenTrust,
};

use common::deployment::{
    AGENT_POD, CONNECTOR_RESOURCE, READ_TOOL, ROUTE, UNHELD_SESSION, World, agent, backend_result,
    canonical_tools_call, domain, initialize_body, issuer, mcp_headers, mint_credential,
    open_session, pod, scope, token_service_id, tools_call,
};
use common::envoy::{
    Client, GENEROUS, Harness, Stream, check_request, identity_of, request_body, request_headers,
    response_body, response_headers, tag_of,
};
use common::{DOMAIN, NOW, engine};
use tatarus_core::{Clock, Outcome, PodUid, ResourceUri, Sha256Digest, TrustDomain};
use tatarus_crypto::dsse::Envelope;
use tatarus_devpki::DevCa;
use tatarus_extproc::FactsSlot;
use tatarus_extproc_server::deployment::{
    CallExchange, Deployment, ExchangeSource, ServicePort, TokenServiceExchange, TrustState,
};
use tatarus_extproc_server::peer::read_leaf_der;
use tatarus_extproc_server::proto::{
    HttpResponse, Mutation, ProcessingResponse, Response as EnvoyResponse, response_status,
};
use tatarus_net::{
    Address, IdentityPaths, IdentitySource, ServerLimits, ServerTlsPolicy, server_config,
};
use tatarus_token::ActorChain;
use tatarus_token_service::{
    Confirmation, MintedToken, OAuthResourceServer, PeerBinding, ResourceVerifyError,
    RevocationSet, TokenService,
};
use tatarus_tokend::mintlog::BoxFuture;
use tatarus_tokend::{
    EndpointParts, MintLog, MintLogUnavailable, RevocationSource, StaleRevocation, TokenEndpoint,
};
use tatarus_wal::statement::MintRecord;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::runtime::Handle;
use tokio::sync::oneshot;

/// The pod the processing server runs in. The Token Service takes a client
/// only when its certificate names its pod.
const GATEWAY_POD: &str = "pod-00000000-0000-4000-8000-0000000000e1";

#[tokio::test]
async fn disk_replica_recovery_waits_for_a_cancelled_append() {
    use std::task::Poll;
    use tatarus_core::{KeyCustody, ManualClock, OperationId};
    use tatarus_wal::statement::{DispatchOutcome, Statement};
    use tatarus_wal::{ReplicaSpec, Transport};

    let pki = common::Pki::new(KeyCustody::Hardware);
    let node = pki.node(&engine());
    let record = pki
        .signer(&node)
        .sign(
            &Statement::Outcome(DispatchOutcome {
                operation_id: OperationId::parse("op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a0001")
                    .unwrap(),
                node: engine(),
                time: NOW,
                outcome: Outcome::NotSent,
                backend_reference: None,
                response_withheld: false,
                resolved_by: None,
            }),
            &ManualClock::new(NOW),
        )
        .unwrap();
    let replicas = common::Replicas::new(vec![common::Mode::Ack]);
    replicas.persist(&pki.roots);
    let replica = ReplicaSpec {
        address: Address::new("127.0.0.1", 7000).unwrap(),
        identity: common::spiffe("wal", "replica-0"),
    };
    let mut append = replicas.append(
        &replica,
        &record,
        tokio::time::Instant::now().checked_add(GENEROUS).unwrap(),
    );
    // The current-thread runtime cannot run the owned disk task before this
    // future is cancelled. Recovery must await that task's store ownership,
    // even though the transport never acknowledges the durable record.
    std::future::poll_fn(|cx| {
        assert!(append.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(append);
    assert_eq!(replicas.holders(&record.digest()), 0);
    let recovered = tokio::time::timeout(GENEROUS, replicas.recovered())
        .await
        .expect("the cancelled disk write completed before recovery");
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].outcomes.len(), 1);
    assert_eq!(recovered[0].outcomes[0].digest(), record.digest());
}

#[tokio::test]
async fn replica_reopen_waits_for_the_last_writer_handle() {
    use std::future::{Future, poll_fn};
    use std::task::Poll;
    use tatarus_wal::{WalStore, store::default_log_options};

    let dir = TempDir::new().unwrap();
    let (store, _) = WalStore::open(&dir.path().join("0"), default_log_options()).unwrap();
    let finishing_write = store.clone();
    drop(store);
    let mut reopen = std::pin::pin!(common::DiskReplicas::reopen(&dir, 0));
    assert!(
        poll_fn(|cx| Poll::Ready(reopen.as_mut().poll(cx)))
            .await
            .is_pending()
    );
    drop(finishing_write);
    assert_eq!(reopen.await.last_position(), 0);
}

// ---- The Token Service process, in this one --------------------------------

/// Nothing is revoked, and the list is fresh.
struct NothingRevoked;

impl RevocationSource for NothingRevoked {
    fn current(&self) -> Result<Arc<RevocationSet>, StaleRevocation> {
        Ok(Arc::new(RevocationSet::new()))
    }
}

/// Keeps every mint record the service makes durable before it answers.
struct MintRecords {
    log: tatarus_tokend::WalMintLog,
    observed: Mutex<Vec<MintRecord>>,
}

impl MintLog for MintRecords {
    fn record_approval<'a>(
        &'a self,
        usage: &'a tatarus_wal::statement::ApprovalUse,
    ) -> BoxFuture<'a, Result<(), MintLogUnavailable>> {
        self.log.record_approval(usage)
    }

    fn record<'a>(
        &'a self,
        record: &'a MintRecord,
    ) -> BoxFuture<'a, Result<(), MintLogUnavailable>> {
        Box::pin(async move {
            self.log.record(record).await?;
            self.observed.lock().unwrap().push(record.clone());
            Ok(())
        })
    }
}

/// The Token Service's endpoint on a loopback socket, as `tatarus-tokend`
/// serves it, with its own identity from the deployment's CA.
struct TokenServiceProcess {
    endpoint: Arc<TokenEndpoint>,
    address: Address,
    records: Arc<MintRecords>,
    stop: Option<oneshot::Sender<()>>,
    feed: tokio::task::JoinHandle<()>,
    /// Holds the process's pod binding journal for as long as it runs.
    _state: tempfile::TempDir,
    served: Option<tokio::task::JoinHandle<tatarus_net::ShutdownReport>>,
}

impl TokenServiceProcess {
    async fn start(mut service: TokenService, world: &World, ca: &DevCa) -> Self {
        let state = tempfile::tempdir().unwrap();
        let (bindings, _) = tatarus_tokend::PodBindingJournal::open(
            &state.path().join(tatarus_tokend::POD_BINDINGS_DIR),
            &mut service,
        )
        .unwrap();
        let replay = Some(Arc::new(tatarus_tokend::MemoryReplayStore::new(
            world.clock.clone(),
        )));
        let identity = identity_of(ca, &token_service_id(), None, &world.clock);
        let tls = server_config(
            identity.clone(),
            ServerTlsPolicy {
                allowed_trust_domains: BTreeSet::from([TrustDomain::parse(DOMAIN).unwrap()]),
                require_pod_uid: true,
            },
        )
        .unwrap();
        world.replicas.persist(&world.pki.roots);
        let signer = world.pki.signer(&world.pki.node(&token_service_id()));
        let records = Arc::new(MintRecords {
            log: tatarus_tokend::WalMintLog::new(
                Arc::new(signer),
                world.replicas.client(2, GENEROUS),
                world.clock.clone(),
            ),
            observed: Mutex::new(Vec::new()),
        });
        let endpoint = Arc::new(TokenEndpoint::new(EndpointParts {
            admission: tatarus_tokend::AdmissionLimits::default(),
            bindings,
            service,
            roots: Arc::new(world.roots.clone()),
            revocation: Arc::new(NothingRevoked),
            log: records.clone(),
            key_manager: world.km.clone(),
            clock: world.clock.clone(),
            identity,
            replay,
            request_timeout: GENEROUS,
        }));
        // The exchange and feed run independently, as in the deployed
        // endpoint. Only material actually acknowledged reaches the service.
        let replicas = world.replicas.clone();
        let reader = endpoint.clone();
        let issue_time = world.now;
        let mut intents =
            tatarus_token_service::IntentFeed::new((*world.pki.roots).clone(), common::writers());
        let feed = tokio::spawn(async move {
            loop {
                let page = replicas.quorum_page(intents.cursor());
                reader
                    .apply_intent_page(&mut intents, page, issue_time)
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = Address::new("127.0.0.1", listener.local_addr().unwrap().port()).unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let served = tokio::spawn(tatarus_tokend::serve(
            listener,
            tls,
            ServerLimits::default(),
            endpoint.clone(),
            async {
                stopped.await.ok();
            },
        ));
        Self {
            endpoint,
            address,
            records,
            stop: Some(stop),
            feed,
            _state: state,
            served: Some(served),
        }
    }

    fn records(&self) -> Vec<MintRecord> {
        self.records.observed.lock().unwrap().clone()
    }

    async fn stop(mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        let report = tokio::time::timeout(GENEROUS, self.served.take().unwrap())
            .await
            .expect("the Token Service stopped before recovery")
            .expect("the Token Service task did not panic");
        assert_eq!(report.connections_cut_off, 0);
        self.feed.abort();
        let stopped = tokio::time::timeout(GENEROUS, &mut self.feed)
            .await
            .expect("the intent feed stopped before recovery")
            .expect_err("the intent feed runs until stopped");
        assert!(stopped.is_cancelled(), "the intent feed did not panic");
    }
}

impl Drop for TokenServiceProcess {
    fn drop(&mut self) {
        self.feed.abort();
        if let Some(stop) = self.stop.take() {
            stop.send(()).ok();
        }
    }
}

/// A Token Service from the deployment's keys and catalog, and the agent's
/// credential it minted: a credential verifies against the working
/// certificate of the service that minted it, which is the one the gateway
/// exchanges at.
fn service_and_credential(world: &World) -> (TokenService, Vec<Envelope>, MintedToken) {
    let mut service = world.another_token_service();
    let working = service.published_working_certificates().to_vec();
    let minted = mint_credential(
        &mut service,
        &world.roots,
        &pod(AGENT_POD),
        world.agent_thumbprint,
    );
    (service, working, minted)
}

// ---- The gateway and the backend --------------------------------------------

/// The processing server as the binary builds it: one SVID, `source`, to
/// serve Envoy and to ask the Token Service at `tokens`.
async fn gateway(
    world: &World,
    ca: DevCa,
    source: Arc<IdentitySource>,
    tokens: &Address,
    working: Vec<Envelope>,
) -> Harness<Deployment<TokenServiceExchange>> {
    let exchange = TokenServiceExchange::new(
        source.clone(),
        tokens.clone(),
        token_service_id(),
        Handle::current(),
        GENEROUS,
        world.clock.clone(),
    );
    let deployment = world.deployment_with(Some(600), exchange, working);
    Harness::start_gateway_as(deployment, ca, world.clock.clone(), source, |settings| {
        settings
    })
    .await
}

/// The backend's resource server: it takes a token a forwarding gateway
/// presents for an agent, and only on a connection whose certificate the
/// token is bound to (ADR 0006).
fn backend() -> OAuthResourceServer {
    OAuthResourceServer::new(
        ResourceUri::parse(CONNECTOR_RESOURCE).unwrap(),
        issuer(),
        token_service_id(),
    )
    .with_forwarding_gateways([engine()])
}

/// What the backend sees of a connection: who presents it, from which pod,
/// with which certificate.
fn connection<'a>(
    who: &'a tatarus_core::SpiffeId,
    pod_uid: &'a PodUid,
    thumbprint: Sha256Digest,
) -> PeerBinding<'a> {
    PeerBinding {
        spiffe_id: who,
        pod_uid,
        cnf: Confirmation::SvidThumbprint(thumbprint),
    }
}

// ---- Envoy -------------------------------------------------------------------

/// Gates 1 to 3, then the request path of one read, as Envoy runs them.
/// Returns the stream and the reply to the request body.
async fn read_once(envoy: &mut Client, world: &World, token: &str) -> (Stream, ProcessingResponse) {
    submit(envoy, world, token, READ_TOOL).await
}

async fn submit(
    envoy: &mut Client,
    world: &World,
    token: &str,
    tool: &str,
) -> (Stream, ProcessingResponse) {
    submit_body(envoy, world, token, &tools_call(tool, "inv-2026-001", 1)).await
}

async fn submit_body(
    envoy: &mut Client,
    world: &World,
    token: &str,
    body: &[u8],
) -> (Stream, ProcessingResponse) {
    let session = open_session(envoy, &world.agent_certificate, ROUTE, token).await;
    let mut headers = World::check_headers(token);
    headers.extend(
        mcp_headers(&session)
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned())),
    );
    let refs: Vec<(&str, &str)> = headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let check = envoy
        .check(&check_request(
            Some(world.agent_certificate.clone()),
            Some(ROUTE),
            &refs,
        ))
        .await;
    assert_eq!(check.status, 0);
    let response = check.message.expect("a CheckResponse");
    assert!(
        matches!(response.http_response, Some(HttpResponse::OkResponse(_))),
        "not allowed: {response:?}"
    );
    let tag = tag_of(&response);

    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    let headers = stream.next().await.expect("a headers response");
    assert!(
        matches!(headers.response, Some(EnvoyResponse::RequestHeaders(_))),
        "{headers:?}"
    );
    stream.send(&request_body(body)).await;
    let reply = stream.next().await.expect("a body response");
    (stream, reply)
}

/// The body Envoy forwards after CONTINUE_AND_REPLACE, and the one
/// credential set on the request.
fn forwarded(response: ProcessingResponse) -> (Vec<u8>, String) {
    let Some(EnvoyResponse::RequestBody(body)) = response.response else {
        panic!("not forwarded: {response:?}");
    };
    let common = body.response.unwrap();
    assert_eq!(common.status, response_status::CONTINUE_AND_REPLACE);
    let Mutation::Body(bytes) = common.body_mutation.unwrap().mutation.unwrap() else {
        panic!("not a body replacement");
    };
    let set: Vec<String> = common
        .header_mutation
        .unwrap()
        .set_headers
        .iter()
        .filter_map(|option| {
            let header = option.header.as_ref().unwrap();
            (header.key == "authorization")
                .then(|| String::from_utf8(header.bytes().to_vec()).unwrap())
        })
        .collect();
    assert_eq!(set.len(), 1, "one credential is set");
    let token = set[0]
        .strip_prefix("Bearer ")
        .expect("a bearer credential")
        .to_owned();
    (bytes, token)
}

/// The backend answers, and the gateway releases the answer.
async fn answered(stream: Stream) {
    answer_with(stream, &backend_result(1, false)).await;
}

async fn answer_with(mut stream: Stream, result: &[u8]) {
    stream.send(&response_headers("200")).await;
    let headers = stream.next().await.expect("a response headers response");
    assert!(
        matches!(headers.response, Some(EnvoyResponse::ResponseHeaders(_))),
        "{headers:?}"
    );
    stream.send(&response_body(result)).await;
    let body = stream.next().await.expect("a response body response");
    assert!(
        matches!(body.response, Some(EnvoyResponse::ResponseBody(_))),
        "{body:?}"
    );
    assert_eq!(stream.finish().await, 0);
}

struct ObservedBackend<B> {
    data: B,
    reads: AtomicUsize,
    allow_annotations: bool,
}

impl<B: BackendPort> BackendPort for ObservedBackend<B> {
    fn read(&self, id: &RecordId) -> BackendFuture<'_, Record> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.data.read(id)
    }

    fn annotate(
        &self,
        record: &RecordId,
        note: NoteText,
        key: IdempotencyKey,
        context: &tatarus_connector::WriteContext,
    ) -> BackendFuture<'_, Annotation> {
        assert!(
            self.allow_annotations,
            "unexpected write on read-only pilot"
        );
        self.data.annotate(record, note, key, context)
    }
}

// Derive the peer from the TLS handshake, never from a header or a caller-supplied ID.
async fn gateway_peer(
    ca: &DevCa,
    world: &World,
    source: Arc<IdentitySource>,
) -> tatarus_net::PeerIdentity {
    let id = common::deployment::connector();
    let server = server_config(
        identity_of(ca, &id, None, &world.clock),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([domain()]),
            require_pod_uid: true,
        },
    )
    .unwrap();
    let client =
        tatarus_net::client_config(source, tatarus_net::ExpectedServer::Exact(id)).unwrap();
    let (outbound, inbound) = tokio::io::duplex(65_536);
    let (accepted, connected) = tokio::join!(server.accept(inbound), client.connect(outbound));
    connected.unwrap();
    accepted.unwrap().1
}

fn request(body: &[u8], token: &str) -> http::Request<Full<Bytes>> {
    // The connector keeps no sessions, so any identifier does.
    request_in(UNHELD_SESSION, body, token)
}

/// A call that names `session`. One sent to the gateway must name a session
/// the gateway issued: see [`gateway_session`].
fn request_in(session: &str, body: &[u8], token: &str) -> http::Request<Full<Bytes>> {
    let mut request = http::Request::post(CONNECTOR_RESOURCE)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"));
    for (name, value) in mcp_headers(session) {
        request = request.header(name, value);
    }
    request
        .body(Full::new(Bytes::copy_from_slice(body)))
        .unwrap()
}

fn trust(world: &World, working: Vec<Envelope>) -> TokenTrust {
    TokenTrust::new(
        world.roots.clone(),
        working,
        world.token_service.catalog(),
        decision_versions(world.registry_version),
    )
}

fn decision_versions(registry_version: u64) -> tatarus_connector::DecisionVersions {
    tatarus_connector::DecisionVersions {
        registry_version,
        policy_bundle_versions: [
            (tatarus_core::Namespace::parse("platform").unwrap(), 1),
            (tatarus_core::Namespace::parse("finance").unwrap(), 1),
        ]
        .into(),
    }
}

/// Opens a session with the gateway through the proxy, as a legacy client
/// does before its first call.
async fn gateway_session(
    client: &tatarus_net::Client,
    destination: &tatarus_net::Destination,
    token: &str,
) -> String {
    let opening = http::Request::post(CONNECTOR_RESOURCE)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(Full::new(Bytes::from(initialize_body(0))))
        .unwrap();
    let response = client.send(destination, opening, GENEROUS).await.unwrap();
    assert_eq!(response.status(), http::StatusCode::OK, "no session");
    let session = response.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    drop(response.into_body().collect().await);
    session
}

// ---- The tests ---------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_gateway_exchanges_the_agents_credential_for_one_the_backend_takes_only_from_it() {
    let mut world = World::new();
    let ca = world.take_ca();
    let gateway_pod = pod(GATEWAY_POD);
    let source = identity_of(&ca, &engine(), Some(&gateway_pod), &world.clock);
    let (service, working, minted) = service_and_credential(&world);
    let tokens = TokenServiceProcess::start(service, &world, &ca).await;
    let peer = gateway_peer(&ca, &world, source.clone()).await;
    let harness = gateway(&world, ca, source.clone(), &tokens.address, working.clone()).await;
    let mut envoy = harness.envoy().await;

    let (stream, reply) = read_once(&mut envoy, &world, &minted.compact_jws).await;
    let (body, token) = forwarded(reply);
    assert_eq!(
        body,
        canonical_tools_call(READ_TOOL, "inv-2026-001", 1),
        "the backend sees the canonical call the Engine authorised"
    );

    // On the connection Envoy opens with the gateway's certificate, the
    // backend takes the token: the agent's tree, for the agent, with the
    // read's scope.
    let gateway_thumbprint = *source.current().certificate_thumbprint();
    let verified = backend()
        .verify_access_token(
            Some(&token),
            &working,
            &world.roots,
            &connection(&engine(), &gateway_pod, gateway_thumbprint),
            Some(&scope("records:read")),
            NOW,
        )
        .expect("the backend takes the token from the gateway");
    // RC-3. Compare both ends of the actual exchange to the commissioned
    // audience mapping and to the certificate observed at the backend.
    let parent = &minted.claims;
    let claims = verified.claims();
    assert_eq!(parent.aud.as_str(), common::deployment::AGENT_RESOURCE);
    assert_eq!(parent.scope.to_claim(), common::deployment::SELF_SCOPE);
    assert_eq!(
        parent.cnf,
        Confirmation::SvidThumbprint(world.agent_thumbprint)
    );
    assert_eq!(claims.aud.as_str(), CONNECTOR_RESOURCE);
    assert_eq!(claims.scope.to_claim(), "records:read");
    assert_eq!(
        claims.cnf,
        Confirmation::SvidThumbprint(*peer.certificate_thumbprint())
    );
    assert_ne!(parent.cnf, claims.cnf);
    assert_ne!(parent.jti, claims.jti);
    assert_eq!(parent.sub, claims.sub);
    assert!(parent.iat <= claims.iat && claims.iat < claims.exp);
    assert!(claims.exp <= parent.exp);
    assert!(
        parent
            .exp
            .checked_sub(parent.iat)
            .is_some_and(|ttl| (1..=60).contains(&ttl))
    );
    assert_eq!(claims.txn, minted.claims.txn);
    assert_eq!(claims.act.as_ref().map(ActorChain::current), Some(&agent()));
    assert!(!claims.scope.contains(&scope("records:write")));

    let destination = OAuthResourceServer::new(parent.aud.clone(), issuer(), token_service_id());
    let gateway = engine();
    let presented = connection(&gateway, &gateway_pod, *peer.certificate_thumbprint());
    assert!(matches!(
        destination.verify_access_token(
            Some(&token),
            &working,
            &world.roots,
            &presented,
            None,
            NOW
        ),
        Err(ResourceVerifyError::AudienceMismatch { .. })
    ));
    assert!(matches!(
        backend().verify_access_token(
            Some(&token),
            &working,
            &world.roots,
            &presented,
            Some(&scope("records:write")),
            NOW
        ),
        Err(ResourceVerifyError::InsufficientScope(_))
    ));
    assert!(matches!(
        backend().verify_access_token(
            Some(&token),
            &working,
            &world.roots,
            &presented,
            None,
            NOW.plus(Duration::from_secs(61))
        ),
        Err(ResourceVerifyError::ExpiredOrInvalidWindow)
    ));

    // The agent itself cannot use it: the token is bound to the gateway's
    // certificate, not to the one the agent holds.
    assert!(matches!(
        backend().verify_access_token(
            Some(&token),
            &working,
            &world.roots,
            &connection(&agent(), &pod(AGENT_POD), world.agent_thumbprint),
            None,
            NOW,
        ),
        Err(ResourceVerifyError::SenderConstraintMismatch)
    ));

    // The service minted once, for the backend, and recorded it first.
    let records = tokens.records();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(
        records[0].audience,
        ResourceUri::parse(CONNECTOR_RESOURCE).unwrap()
    );
    assert_eq!(records[0].txn, minted.claims.txn);
    assert_eq!(records[0].actor, agent());

    let data = MemoryBackend::new();
    data.seed(Record {
        id: RecordId::parse("inv-2026-001").unwrap(),
        body: "Invoice 2026-001".to_owned(),
        notes: Vec::new(),
    })
    .unwrap();
    let observed = Arc::new(ObservedBackend {
        data,
        reads: AtomicUsize::new(0),
        allow_annotations: false,
    });
    let connector = Connector::new(
        Authorizer::new(backend(), trust(&world, working)),
        observed.clone(),
        world.clock.clone(),
    )
    .unwrap();
    let response = connector.handle(request(&body, &token), &peer).await;
    assert_eq!(response.status(), http::StatusCode::OK);
    let result = response.into_body().collect().await.unwrap().to_bytes();
    assert!(
        std::str::from_utf8(&result)
            .unwrap()
            .contains("Invoice 2026-001")
    );
    assert_eq!(observed.reads.load(Ordering::SeqCst), 1);
    let other = canonical_tools_call(READ_TOOL, "inv-2026-002", 1);
    let refused = connector.handle(request(&other, &token), &peer).await;
    assert!(!refused.status().is_success());
    assert_eq!(observed.reads.load(Ordering::SeqCst), 1);
    answer_with(stream, &result).await;
    let sorted = world.replicas.sorted(&world.pki.roots);
    assert_eq!(sorted.intents.len(), 1);
    let intent = sorted.intents[0].statement();
    assert_eq!(intent.request_digest, tatarus_crypto::sha256(&body));
    let envelope = claims.operation.as_ref().expect("signed operation");
    assert_eq!(envelope.operation_id, intent.operation_id);
    assert_eq!(envelope.request_digest, intent.request_digest);
    assert_eq!(envelope.intent_digest, sorted.intents[0].digest());
    assert_eq!(envelope.registry_version, intent.registry_version);
    assert_eq!(
        &envelope.policy_bundle_versions,
        intent.policy_bundle_versions.as_map()
    );
    assert_eq!(intent.txn, records[0].txn);
    assert_eq!(intent.target, records[0].audience);
    assert_eq!(
        sorted.mints.len(),
        1,
        "the WAL must attest the issued token"
    );
    let mint = sorted.mints[0].statement();
    assert_eq!(mint, &records[0]);
    // The default read uses a gateway-vouched actor (ADR 0006). Its mint
    // must identify the credential independently verified by the receiver.
    // A caller's operation assertion is not a high-assurance actor proof.
    assert_eq!(mint.jti, claims.jti);
    assert_eq!(mint.txn, intent.txn);
    assert_eq!(mint.actor, intent.actor);
    assert_eq!(mint.sub, intent.sub);
    assert_eq!(mint.audience, intent.target);
    assert_eq!(
        mint.scope.as_set(),
        &claims.scope.names().cloned().collect()
    );
    assert_eq!(mint.operation_id.as_ref(), Some(&intent.operation_id));
    assert_eq!(mint.request_digest, Some(intent.request_digest));
    assert!(
        common::envoy::eventually(|| {
            world.replicas.holders(&sorted.mints[0].digest()) == 3
                && world.replicas.holders(&sorted.outcomes[0].digest()) == 3
                && world.replicas.holders(&sorted.intents[0].digest()) == 3
        })
        .await
    );
    harness.stop().await;
    tokens.stop().await;
    let recovered = world.replicas.recovered().await;
    assert_eq!(recovered.len(), 3);
    for replica in recovered {
        assert_eq!(replica.intents.len(), 1);
        assert_eq!(replica.intents[0].digest(), sorted.intents[0].digest());
        assert_eq!(replica.mints.len(), 1);
        assert_eq!(replica.mints[0].digest(), sorted.mints[0].digest());
        assert_eq!(replica.outcomes.len(), 1);
        assert_eq!(replica.outcomes[0].digest(), sorted.outcomes[0].digest());
    }
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(
        sorted.outcomes[0].statement().operation_id,
        intent.operation_id
    );
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::Committed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_service_that_cannot_be_reached_refuses_the_call_and_it_is_recorded_not_sent() {
    let mut world = World::new();
    let ca = world.take_ca();
    let source = identity_of(&ca, &engine(), Some(&pod(GATEWAY_POD)), &world.clock);
    let (service, working, minted) = service_and_credential(&world);
    drop(service);
    // A port nobody listens on.
    let nowhere = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Address::new("127.0.0.1", listener.local_addr().unwrap().port()).unwrap()
    };
    let harness = gateway(&world, ca, source, &nowhere, working).await;
    let mut envoy = harness.envoy().await;

    let (stream, reply) = read_once(&mut envoy, &world, &minted.compact_jws).await;
    let Some(EnvoyResponse::ImmediateResponse(immediate)) = reply.response else {
        panic!("not refused: {reply:?}");
    };
    assert_eq!(immediate.status.map(|s| s.code), Some(503));
    assert_eq!(stream.finish().await, 0);

    let sorted = world.replicas.sorted(&world.pki.roots);
    assert_eq!(sorted.intents.len(), 1);
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::NotSent);
    harness.stop().await;
}

/// Writes an identity for the gateway in `pod_uid` where `paths` say.
fn write_identity(ca: &DevCa, world: &World, pod_uid: &PodUid, paths: &IdentityPaths) {
    let issued = ca
        .issue_workload(
            &engine(),
            Some(pod_uid),
            Duration::from_secs(3_600),
            world.clock.now(),
        )
        .unwrap();
    fs::write(&paths.certificate_chain, issued.cert_chain_pem()).unwrap();
    fs::write(&paths.private_key, issued.private_key_pem()).unwrap();
    fs::set_permissions(&paths.private_key, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&paths.trust_bundle, ca.bundle_pem()).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_the_gateways_certificate_is_renewed_the_next_token_is_bound_to_the_new_one() {
    let mut world = World::new();
    let ca = world.take_ca();
    let gateway_pod = pod(GATEWAY_POD);
    let dir = TempDir::new().unwrap();
    let paths = IdentityPaths {
        certificate_chain: dir.path().join("svid.crt"),
        private_key: dir.path().join("svid.key"),
        trust_bundle: dir.path().join("bundle.crt"),
    };
    write_identity(&ca, &world, &gateway_pod, &paths);
    let source = IdentitySource::from_files(paths.clone(), world.clock.clone()).unwrap();
    let first = *source.current().certificate_thumbprint();
    let (service, working, minted) = service_and_credential(&world);
    let tokens = TokenServiceProcess::start(service, &world, &ca).await;
    let harness = gateway(&world, ca, source.clone(), &tokens.address, working.clone()).await;
    let mut envoy = harness.envoy().await;

    let (stream, reply) = read_once(&mut envoy, &world, &minted.compact_jws).await;
    let (_, before) = forwarded(reply);
    answered(stream).await;

    // The certificate is renewed in place, as the SPIFFE helper does, and
    // the server reloads it, as it does every 30 seconds and on SIGHUP.
    write_identity(&harness.ca, &world, &gateway_pod, &paths);
    source.reload().unwrap();
    let renewed = *source.current().certificate_thumbprint();
    assert_ne!(renewed, first);

    let (stream, reply) = read_once(&mut envoy, &world, &minted.compact_jws).await;
    let (_, after) = forwarded(reply);
    answered(stream).await;

    let on = |thumbprint| {
        backend().verify_access_token(
            Some(&after),
            &working,
            &world.roots,
            &connection(&engine(), &gateway_pod, thumbprint),
            None,
            NOW,
        )
    };
    assert!(on(renewed).is_ok(), "bound to the renewed certificate");
    assert!(matches!(
        on(first),
        Err(ResourceVerifyError::SenderConstraintMismatch)
    ));
    // The token minted before the renewal is bound to the certificate the
    // gateway presented then.
    assert!(
        backend()
            .verify_access_token(
                Some(&before),
                &working,
                &world.roots,
                &connection(&engine(), &gateway_pod, first),
                None,
                NOW,
            )
            .is_ok()
    );
    assert_eq!(tokens.records().len(), 2);
    harness.stop().await;
}

#[tokio::test]
async fn a_call_whose_forwarded_certificate_names_no_pod_gets_no_exchange() {
    let mut world = World::new();
    let ca = world.take_ca();
    let source = identity_of(&ca, &engine(), Some(&pod(GATEWAY_POD)), &world.clock);
    let exchange = TokenServiceExchange::new(
        source.clone(),
        Address::new("127.0.0.1", 9).unwrap(),
        token_service_id(),
        Handle::current(),
        GENEROUS,
        world.clock.clone(),
    );
    // The key the token is bound to is the certificate the server presents
    // now.
    assert_eq!(
        exchange.sender_key(),
        *source.current().certificate_thumbprint()
    );

    let trust = Arc::new(TrustState {
        registry: Arc::new(world.registry(None)),
        roots: world.roots.clone(),
        working_certificates: Vec::new(),
    });
    let facts = FactsSlot::new();
    let port = |peer| {
        exchange.port(CallExchange {
            trust: &trust,
            facts: &facts,
            peer,
        })
    };
    let leaf = |pod_uid: Option<&PodUid>| {
        let issued = ca
            .issue_workload(&agent(), pod_uid, Duration::from_secs(3_600), NOW)
            .unwrap();
        read_leaf_der(issued.certificate_der(), &domain(), NOW).unwrap()
    };

    assert!(matches!(port(None), ServicePort::NoActor));
    let podless = leaf(None);
    assert!(matches!(port(Some(&podless)), ServicePort::NoActor));
    let in_pod = leaf(Some(&pod(AGENT_POD)));
    assert!(matches!(port(Some(&in_pod)), ServicePort::Ask(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_pilot_refuses_even_a_team_permitted_write_before_minting() {
    let mut world = World::new();
    let ca = world.take_ca();
    let source = identity_of(&ca, &engine(), Some(&pod(GATEWAY_POD)), &world.clock);
    let (service, working, minted) = service_and_credential(&world);
    let tokens = TokenServiceProcess::start(service, &world, &ca).await;
    let harness = gateway(&world, ca, source, &tokens.address, working).await;
    let mut envoy = harness.envoy().await;
    let (stream, reply) = submit(
        &mut envoy,
        &world,
        &minted.compact_jws,
        common::deployment::WRITE_TOOL,
    )
    .await;
    assert!(matches!(
        reply.response,
        Some(EnvoyResponse::ImmediateResponse(_))
    ));
    assert_eq!(stream.finish().await, 0);
    assert!(tokens.records().is_empty());
    let sorted = world.replicas.sorted(&world.pki.roots);
    // The task floor stops this before dispatch. No grant or approval
    // was supplied, so a team permit alone must not even open an intent.
    assert!(sorted.intents.is_empty());
    assert!(sorted.outcomes.is_empty());
    let attempts = world.replicas.appends_attempted();
    assert_eq!(attempts, 0);

    // Removing the commitment must still fail at the Registry check.
    let mut file = world.registry_file(Some(600));
    file.version = 2;
    file.backends[0] = file.backends[0].clone().without_commit_authorization();
    world.reload_registry(&harness.gateway, &file);
    let (stream, reply) = submit(
        &mut envoy,
        &world,
        &minted.compact_jws,
        common::deployment::WRITE_TOOL,
    )
    .await;
    let Some(EnvoyResponse::ImmediateResponse(denied)) = reply.response else {
        panic!("an unproven write was not refused")
    };
    assert_eq!(denied.status.map(|s| s.code), Some(403));
    assert_eq!(stream.finish().await, 0);
    assert_eq!(world.replicas.appends_attempted(), attempts);
    assert!(tokens.records().is_empty());

    // The same backend and caller can still complete an ordinary read.
    let (stream, reply) = read_once(&mut envoy, &world, &minted.compact_jws).await;
    let (body, _credential) = forwarded(reply);
    assert_eq!(body, canonical_tools_call(READ_TOOL, "inv-2026-001", 1));
    answered(stream).await;
    assert_eq!(tokens.records().len(), 1);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unavailable_intent_quorum_prevents_even_a_read_mint() {
    let mut world = World::new();
    world.replicas.set_all(common::Mode::Refuse);
    let ca = world.take_ca();
    let source = identity_of(&ca, &engine(), Some(&pod(GATEWAY_POD)), &world.clock);
    let (service, working, minted) = service_and_credential(&world);
    let tokens = TokenServiceProcess::start(service, &world, &ca).await;
    let harness = gateway(&world, ca, source, &tokens.address, working).await;
    let mut envoy = harness.envoy().await;
    let (stream, reply) = read_once(&mut envoy, &world, &minted.compact_jws).await;
    let Some(EnvoyResponse::ImmediateResponse(denied)) = reply.response else {
        panic!("a call with no durable intent was not refused")
    };
    assert_eq!(denied.status.map(|s| s.code), Some(503));
    assert_eq!(stream.finish().await, 0);
    assert!(world.replicas.appends_attempted() > 0);
    assert!(world.replicas.verified(&world.pki.roots).is_empty());
    assert!(tokens.records().is_empty());
    harness.stop().await;
}

#[test]
fn all_first_party_connector_definitions_compile_without_regex_support() {
    for tool in tatarus_connector::tools::Tool::ALL {
        let definition = tatarus_canon::from_serde_json(&tool.definition()).unwrap();
        let schema = definition.get("inputSchema").unwrap();
        tatarus_schema::compile(schema, &tatarus_schema::Limits::DEFAULT).unwrap();
    }
}

#[path = "token_exchange/floor_controls.rs"]
mod floor_controls;
#[path = "token_exchange/live.rs"]
mod live;
#[path = "token_exchange/store.rs"]
mod store;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_durable_intent_does_not_replace_the_mint_quorum() {
    let mut world = World::new();
    let ca = world.take_ca();
    let source = identity_of(&ca, &engine(), Some(&pod(GATEWAY_POD)), &world.clock);
    let (service, working, minted) = service_and_credential(&world);
    let tokens = TokenServiceProcess::start(service, &world, &ca).await;
    let harness = gateway(&world, ca, source, &tokens.address, working).await;
    let mut envoy = harness.envoy().await;
    world.replicas.refuse_mints();
    let (stream, reply) = read_once(&mut envoy, &world, &minted.compact_jws).await;
    let Some(EnvoyResponse::ImmediateResponse(denied)) = reply.response else {
        panic!("forwarded without a mint quorum")
    };
    assert_eq!(denied.status.unwrap().code, 503);
    assert_eq!(stream.finish().await, 0);
    assert!(tokens.records().is_empty());
    let sorted = world.replicas.sorted(&world.pki.roots);
    assert!(sorted.mints.is_empty());
    assert_eq!(sorted.intents.len(), 1);
    assert_eq!(sorted.outcomes.len(), 1);
    let outcome = sorted.outcomes[0].statement();
    assert_eq!(
        outcome.operation_id,
        sorted.intents[0].statement().operation_id
    );
    assert_eq!(outcome.outcome, Outcome::NotSent);
    harness.stop().await;
}
#[path = "token_exchange/approved.rs"]
mod approved;
