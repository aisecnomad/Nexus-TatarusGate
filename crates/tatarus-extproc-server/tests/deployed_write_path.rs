//! End-to-end deployed multi-service write path qualification (`QL-1`, `GR-1`, `TD4`).
//!
//! Unlike the co-hosted engineering pilot, these tests run the processor,
//! the Token Service exchange endpoint, the Token Service–hosted Approval Desk,
//! the independent notice webhook, the Approval Verifier (`RemoteDesk`), and the
//! connector + durable UDS resource backend as separate mutual-TLS services on
//! loopback. No [`tatarus_approval::Ticket`] is ever serialized across a network
//! boundary: the processor derives every holding rule and exact `policy_version`
//! from its own signed Registry and live Cedar `PolicyStore`, registers the
//! ceremony with `tokend`'s Approval Desk over pinned mTLS, and stages the write
//! only after the desk confirms WebAuthn approval and hands the opaque ticket
//! in-process to `TokenEndpoint`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

#[path = "token_exchange/store.rs"]
mod store;

#[path = "../../tatarus-approval/tests/common/mod.rs"]
mod webauthn;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tatarus_approval::{AssertionResponse, OwnerGrantTicket, RelyingParty, SignedDecision};
use tatarus_approval_verifier::wire::{
    AssertionSubmission, Decision as CeremonyDecision, OutcomeKind,
};
use tatarus_approval_verifier::{
    ApprovalHandoff, DeskApi, DeskLimits, HandoffRefused, LocalDesk, RemoteDesk, StateWire,
    TicketDesk, WebhookNotifier,
};
use tatarus_canon::{canonical_bytes_of, from_serde_json, to_canonical_string};
use tatarus_connector::tools::Tool;
use tatarus_connector::{Authorizer, Connector, Record, RecordId, TokenTrust};
use tatarus_core::{
    BackendName, Clock, GrantBound, GrantClause, GrantSelector, Namespace, Outcome, PersonId,
    ResourceUri, RuleId, Sha256Digest, SpiffeId, Subject, TicketId, ToolName, Txn, UserHandle,
};
use tatarus_crypto::{
    Secret, SignatureAlgorithm, SigningKey, b64url_decode_strict, b64url_encode, dsse, sha256,
};
use tatarus_devpki::DevCa;
use tatarus_dispatch_record::{DispatchRecorder, RecorderConfig};
use tatarus_exchange_proof::{ExchangeRequest, sign};
use tatarus_extproc_server::approval_host::annotation::AnnotationAdmission;
use tatarus_extproc_server::deployment::{
    Deployment, ExchangeSource, TokenServiceExchange, VaultBrokerExchange,
};
use tatarus_extproc_server::proto::{
    HttpResponse, Mutation, ProcessingResponse, Response as EnvoyResponse, response_status,
};
use tatarus_extproc_server::write_control::{
    CommitWriteRequest, CommitWriteResponse, DEFAULT_DESK_TIMEOUT, ErrorResponse,
    TaskGrantResponse, WriteAuthorityApi, WriteAuthorityConfig, WriteCeremonyRequest,
    WriteCeremonyResponse, WriteControlRateLimits,
};
use tatarus_net::{
    Address, Client as MtlsClient, Destination, ExpectedServer, IdentitySource, PeerIdentity,
    ServerLimits, ServerTlsPolicy, json_response, read_limited, serve, server_config,
};
use tatarus_registry::{ApproverEntry, Credential, CredentialId, Registry, RegistryFile};
use tatarus_token_service::{MintedToken, OAuthResourceServer, RevocationSet};
use tatarus_tokend::mintlog::BoxFuture;
use tatarus_tokend::{EndpointParts, MintLog, MintLogUnavailable, TokenEndpoint};
use tatarus_trust::VersionGuard;
use tatarus_vault::{ExternalVaultPort, RawVaultReply, VaultBroker, VaultError, VaultSecretRef};
use tatarus_wal::StatementKind;
use tatarus_wal::outbox::OutcomeJournal;
use tatarus_wal::statement::{ApprovalUse, MintRecord};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::runtime::Handle;
use tokio::sync::{Notify, oneshot};

use common::deployment::{
    AGENT_POD, CONNECTOR_NAME, CONNECTOR_RESOURCE, REFUND_TOOL, ROUTE, TEAM_POLICY, World, agent,
    domain, issuer, mcp_headers, open_session, pod, root_request, token_service_id,
};
use common::envoy::{
    Client as EnvoyClient, GENEROUS, Harness, Stream, check_request, identity_of, request_body,
    request_headers, response_body, response_headers, tag_of,
};
use common::{NOW, engine, spiffe};
use store::SocketStore;

const GATEWAY_POD: &str = "pod-00000000-0000-4000-8000-0000000000e1";
const VERIFIER_POD: &str = "pod-00000000-0000-4000-8000-0000000000e2";
const GRANT_ISSUER_POD: &str = "pod-00000000-0000-4000-8000-0000000000e3";
const OTHER_AGENT_POD: &str = "pod-00000000-0000-4000-8000-0000000000e4";
const RECORD: &str = "inv-2026-001";
const WRITE: Tool = Tool::AnnotateRecord;
const CEDAR_HOLD_RULE: &str = "finance::approve-annotation";

fn private_dir() -> TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn user() -> UserHandle {
    UserHandle::from_bytes([0x12; 8])
}

fn grant_issuer_id() -> SpiffeId {
    spiffe("finance", "task-grant-issuer")
}

fn verifier_id() -> SpiffeId {
    spiffe("tatarus-system", "approval-verifier")
}

fn notifier_id() -> SpiffeId {
    spiffe("tatarus-system", "approval-notifier")
}

fn other_agent_id() -> SpiffeId {
    spiffe("finance", "other-agent")
}

struct MintRecords {
    log: tatarus_tokend::WalMintLog,
    observed: Mutex<Vec<MintRecord>>,
}

impl MintLog for MintRecords {
    fn record_approval<'a>(
        &'a self,
        usage: &'a ApprovalUse,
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

struct EndpointHandoff {
    endpoint: Arc<TokenEndpoint>,
}

impl ApprovalHandoff for EndpointHandoff {
    fn accept(&self, ticket: tatarus_approval::Ticket) -> Result<(), HandoffRefused> {
        self.endpoint
            .hold_approval_ticket(ticket)
            .map_err(|_| HandoffRefused)
    }

    fn handed_off_state(
        &self,
        ticket: &TicketId,
        _now: tatarus_core::UnixMillis,
    ) -> tatarus_approval_verifier::HandoffTicketState {
        use tatarus_approval::TicketState;
        use tatarus_approval_verifier::HandoffTicketState;
        use tatarus_approval_verifier::wire::StateWire;
        match self.endpoint.approval_ticket_state(ticket) {
            Some(TicketState::Pending) => HandoffTicketState::Known(StateWire::Pending),
            Some(TicketState::Approved) => HandoffTicketState::Known(StateWire::Approved),
            Some(TicketState::Denied { .. }) => HandoffTicketState::Known(StateWire::Denied),
            Some(TicketState::Expired) => HandoffTicketState::Known(StateWire::Expired),
            Some(TicketState::Void(_)) => HandoffTicketState::Known(StateWire::Void),
            Some(TicketState::Redeemed { .. }) => HandoffTicketState::Known(StateWire::Redeemed),
            None => HandoffTicketState::EvictedOrUnavailable,
        }
    }
}

fn decision_versions(registry_version: u64) -> tatarus_connector::DecisionVersions {
    tatarus_connector::DecisionVersions {
        registry_version,
        policy_bundle_versions: BTreeMap::from([
            (Namespace::parse("platform").unwrap(), 1),
            (Namespace::parse("finance").unwrap(), 1),
        ]),
    }
}

fn annotation_grant(
    minted: &MintedToken,
    bytes: &[u8],
    gateway: Sha256Digest,
) -> Arc<tatarus_token_service::annotation::AnnotationGrant> {
    use tatarus_token_service::annotation::{AnnotationGrant, AnnotationTask, PAYLOAD_TYPE};

    let definition = from_serde_json(&Tool::AnnotateRecord.definition()).unwrap();
    let signed = AnnotationTask {
        tenant: Namespace::parse("finance").unwrap(),
        actor: agent(),
        pod: pod(AGENT_POD),
        gateway,
        subject: minted.claims.sub.clone(),
        txn: minted.claims.txn.clone(),
        audience: ResourceUri::parse(CONNECTOR_RESOURCE).unwrap(),
        pin: tatarus_registry::pin::pin_tool_definition(&definition)
            .unwrap()
            .digest,
        parent: sha256(minted.compact_jws.as_bytes()),
        request: sha256(bytes),
        issued: NOW,
        expires: NOW.plus(Duration::from_secs(60)),
    };
    let payload = canonical_bytes_of(&signed).unwrap();
    let key = || SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let (workflow, entitlement, sender) = (key(), key(), key());
    let pins = [
        workflow.public_key(),
        entitlement.public_key(),
        sender.public_key(),
    ];
    let envelope = dsse::sign(PAYLOAD_TYPE, &payload, &[&workflow, &entitlement, &sender]).unwrap();
    let encoded = canonical_bytes_of(&envelope).unwrap();
    Arc::new(AnnotationGrant::verify(&encoded, pins, NOW).unwrap())
}

fn decode_challenge_id(b64: &str) -> tatarus_approval::ChallengeId {
    let raw = b64url_decode_strict(b64).unwrap();
    let bytes: [u8; 32] = raw.try_into().unwrap();
    tatarus_approval::ChallengeId::from_bytes(bytes)
}

fn registry_file(world: &World, approver_key: &SigningKey) -> RegistryFile {
    let file = world.registry_file_at(2);
    let credential = |seed: u8, key: &SigningKey| Credential {
        credential_id: CredentialId::parse(&b64url_encode(&[seed; 16])).unwrap(),
        public_key: key.public_key(),
        rp_id: webauthn::RP_ID.to_owned(),
        enrolled_at: NOW,
    };
    file.with_approver(ApproverEntry {
        person: PersonId::parse("person:requester").unwrap(),
        user: Some(user()),
        credentials: vec![credential(1, approver_key)],
        revoked: false,
    })
    .with_approver(ApproverEntry {
        person: PersonId::parse("person:owner-1").unwrap(),
        user: None,
        credentials: vec![credential(
            2,
            &SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
        )],
        revoked: false,
    })
}

fn sign_owner_task_grant(
    registry: &Registry,
    root: &MintedToken,
    approver_key: &SigningKey,
    arguments: &tatarus_canon::Value,
    sign_count: u32,
) -> (tatarus_approval::VerifiedTaskGrant, u32) {
    let entry = registry
        .approver_by_person(&PersonId::parse("person:requester").unwrap())
        .unwrap();
    let credential = &entry.credentials[0];
    let rp = RelyingParty::new(webauthn::ORIGIN, webauthn::RP_ID).unwrap();
    let backend = BackendName::parse(CONNECTOR_NAME).unwrap();
    let tool = ToolName::parse(WRITE.name()).unwrap();
    let clauses = arguments
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, value)| GrantClause {
            selector: GrantSelector::Tool {
                backend: backend.clone(),
                tool: tool.clone(),
            },
            argument: name.to_string(),
            bound: GrantBound::Equals(to_canonical_string(value)),
        })
        .collect();
    let owner = OwnerGrantTicket::open(
        registry,
        root.claims.txn.clone(),
        root.claims.sub.clone(),
        agent(),
        NOW,
        NOW.plus(common::HOUR),
        clauses,
    )
    .unwrap();
    let (challenge, digest) = owner.challenge();
    let assertion =
        webauthn::build_es256_assertion(&rp, approver_key, &challenge, &digest, 0x05, sign_count);
    owner
        .approve(
            registry,
            &rp,
            &AssertionResponse {
                credential_id: credential.credential_id.as_str(),
                authenticator_data: &assertion.auth_data,
                client_data_json: &assertion.client_data_json,
                signature: &assertion.signature_der,
            },
            sign_count.saturating_sub(1),
            NOW,
        )
        .unwrap()
}

fn build_record_check(
    registry: &Registry,
    grant: &tatarus_approval::VerifiedTaskGrant,
    body: &[u8],
    annotation: Arc<tatarus_token_service::annotation::AnnotationGrant>,
    gateway_thumbprint: Sha256Digest,
) -> (Arc<AnnotationAdmission>, TempDir) {
    let rp = RelyingParty::new(webauthn::ORIGIN, webauthn::RP_ID).unwrap();
    let dir = private_dir();
    let grant_path = dir.path().join("grant.json");
    let req_path = dir.path().join("request.json");
    fs::write(&grant_path, canonical_bytes_of(grant.record()).unwrap()).unwrap();
    fs::write(&req_path, body).unwrap();
    fs::set_permissions(&grant_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&req_path, fs::Permissions::from_mode(0o600)).unwrap();
    let checked = Arc::new(
        AnnotationAdmission::load(
            dir.path(),
            annotation,
            &rp,
            registry,
            gateway_thumbprint,
            NOW,
        )
        .unwrap(),
    );
    (checked, dir)
}

async fn post_json(
    client: &MtlsClient,
    dest: &Destination,
    path: &str,
    payload: &[u8],
) -> (StatusCode, Vec<u8>) {
    let deadline = tokio::time::Instant::now().checked_add(GENEROUS).unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .body(Full::new(Bytes::from(payload.to_vec())))
        .unwrap();
    let resp = client.send_until(dest, req, deadline).await.unwrap();
    let status = resp.status();
    let body = read_limited(resp.into_body(), 256 * 1024).await.unwrap();
    (status, body.to_vec())
}

async fn submit_body(
    envoy: &mut EnvoyClient,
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

fn connector_request(body: &[u8], token: &str) -> Request<Full<Bytes>> {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(CONNECTOR_RESOURCE)
        .header(CONTENT_TYPE, "application/json")
        .header("authorization", format!("Bearer {token}"));
    for (name, value) in mcp_headers("deployed-write-session") {
        request = request.header(name, value);
    }
    request.body(Full::new(Bytes::from(body.to_vec()))).unwrap()
}

async fn peer_of(
    ca: &DevCa,
    source: Arc<IdentitySource>,
    clock: &Arc<tatarus_core::ManualClock>,
) -> Arc<PeerIdentity> {
    let server_id = identity_of(ca, &spiffe("finance", CONNECTOR_NAME), None, clock);
    let tls = server_config(
        server_id,
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([domain()]),
            require_pod_uid: true,
        },
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = Address::new("127.0.0.1", listener.local_addr().unwrap().port()).unwrap();
    let captured: Arc<Mutex<Option<Arc<PeerIdentity>>>> = Arc::new(Mutex::new(None));
    let capture_clone = Arc::clone(&captured);
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(serve(
        listener,
        tls,
        ServerLimits::default(),
        move |_req, peer| {
            let cap = Arc::clone(&capture_clone);
            async move {
                *cap.lock().unwrap() = Some(peer);
                json_response(StatusCode::OK, b"{}".to_vec())
            }
        },
        async move {
            stop_rx.await.ok();
        },
    ));
    let client = MtlsClient::new(source);
    let dest = Destination {
        address: addr,
        expected: ExpectedServer::Exact(spiffe("finance", CONNECTOR_NAME)),
    };
    let req = Request::builder()
        .method(Method::GET)
        .uri("/")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let _ = client
        .send_until(
            &dest,
            req,
            tokio::time::Instant::now().checked_add(GENEROUS).unwrap(),
        )
        .await
        .unwrap();
    stop_tx.send(()).ok();
    srv.await.unwrap();
    captured.lock().unwrap().take().unwrap()
}

struct MultiServiceCluster<X: ExchangeSource = TokenServiceExchange> {
    world: World,
    ca: Option<DevCa>,
    processor_id: Arc<IdentitySource>,
    tokend_id: Arc<IdentitySource>,
    agent_id: Arc<IdentitySource>,
    agent_key: SigningKey,
    agent_leaf: CertificateDer<'static>,
    agent_other_pod_id: Arc<IdentitySource>,
    other_agent_id: Arc<IdentitySource>,
    grant_issuer_id: Arc<IdentitySource>,
    verifier_id: Arc<IdentitySource>,
    approver_key: SigningKey,
    registry: Registry,
    root: MintedToken,
    grant: tatarus_approval::VerifiedTaskGrant,
    body: Vec<u8>,
    preview_digest: Sha256Digest,
    preview_summary: String,
    proof: String,
    write_api: Arc<WriteAuthorityApi<X>>,
    write_dest: Destination,
    desk: Arc<LocalDesk>,
    desk_api: Arc<DeskApi>,
    remote_desk: RemoteDesk,
    delivered_notices: Arc<Mutex<Vec<serde_json::Value>>>,
    deployment: Arc<Deployment<X>>,
    connector: Connector,
    store: SocketStore,
    mint_records: Arc<MintRecords>,
    stops: Vec<oneshot::Sender<()>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    feed: tokio::task::JoinHandle<()>,
    _dirs: Vec<TempDir>,
}

impl MultiServiceCluster {
    async fn start() -> Self {
        Self::start_with(true, |exchange, _| exchange).await
    }
}

impl<X: ExchangeSource> MultiServiceCluster<X> {
    /// The cluster whose processor asks for tokens through what `arm` makes of
    /// its Token Service exchange. That exchange holds the annotation task only
    /// when `with_task` is set. The connector holds its own copy either way.
    async fn start_with(
        with_task: bool,
        arm: impl FnOnce(TokenServiceExchange, Arc<dyn Clock>) -> X,
    ) -> Self {
        let mut world = World::new();
        world.annotation = true;
        let ca = world.take_ca();

        let processor_id = identity_of(&ca, &engine(), Some(&pod(GATEWAY_POD)), &world.clock);
        let tokend_id = identity_of(&ca, &token_service_id(), None, &world.clock);
        let verifier_src = identity_of(&ca, &verifier_id(), Some(&pod(VERIFIER_POD)), &world.clock);
        let grant_issuer_src = identity_of(
            &ca,
            &grant_issuer_id(),
            Some(&pod(GRANT_ISSUER_POD)),
            &world.clock,
        );
        let notifier_srv_id = identity_of(&ca, &notifier_id(), None, &world.clock);
        let other_agent_src = identity_of(
            &ca,
            &other_agent_id(),
            Some(&pod(OTHER_AGENT_POD)),
            &world.clock,
        );

        let issued_agent = ca
            .issue_workload(&agent(), Some(&pod(AGENT_POD)), common::HOUR, NOW)
            .unwrap();
        let agent_id = IdentitySource::fixed(
            tatarus_net::WorkloadIdentity::from_pem(
                issued_agent.cert_chain_pem().as_bytes(),
                issued_agent.private_key_pem().as_bytes(),
                ca.bundle_pem().as_bytes(),
            )
            .unwrap(),
            world.clock.clone(),
        );
        let agent_other_pod_id =
            identity_of(&ca, &agent(), Some(&pod(OTHER_AGENT_POD)), &world.clock);
        world.agent_thumbprint = sha256(issued_agent.certificate_der());
        world.agent_certificate =
            tatarus_extproc_server::peer::percent_encode(issued_agent.cert_chain_pem());

        let approver_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let file = registry_file(&world, &approver_key);
        let reg_dir = private_dir();
        let guard = VersionGuard::open(&reg_dir.path().join("versions.json")).unwrap();
        let registry =
            Registry::load(&world.signed_registry(&file), &world.roots, &guard, NOW).unwrap();
        let desk_guard = VersionGuard::open(&reg_dir.path().join("desk-versions.json")).unwrap();
        let desk_registry = Registry::load(
            &world.signed_registry(&file),
            &world.roots,
            &desk_guard,
            NOW,
        )
        .unwrap();

        // 1. Token Service (`tokend:token_port`)
        let mut service = world.another_token_service();
        let working = service.published_working_certificates().to_vec();
        let catalog = service.catalog().clone();
        let mut root_req = root_request(&pod(AGENT_POD), world.agent_thumbprint);
        root_req.sub = Subject::User(user());
        root_req.session_started_at = Some(NOW);
        let root = service
            .mint_root(root_req, &world.roots, &RevocationSet::new(), NOW)
            .unwrap();
        let tokend_reg_guard =
            VersionGuard::open(&reg_dir.path().join("tokend-versions.json")).unwrap();
        let tokend_registry = Registry::load(
            &world.signed_registry(&file),
            &world.roots,
            &tokend_reg_guard,
            NOW,
        )
        .unwrap();
        service.set_approver_registry(tokend_registry);

        let token_state = private_dir();
        let (bindings, _) = tatarus_tokend::PodBindingJournal::open(
            &token_state.path().join(tatarus_tokend::POD_BINDINGS_DIR),
            &mut service,
        )
        .unwrap();
        let replay = Some(Arc::new(tatarus_tokend::MemoryReplayStore::new(
            world.clock.clone(),
        )));
        world.replicas.persist(&world.pki.roots);
        let token_wal_signer = world.pki.signer(&world.pki.node(&token_service_id()));
        let mint_records = Arc::new(MintRecords {
            log: tatarus_tokend::WalMintLog::new(
                Arc::new(token_wal_signer),
                world.replicas.client(2, GENEROUS),
                world.clock.clone(),
            ),
            observed: Mutex::new(Vec::new()),
        });
        let token_endpoint = Arc::new(TokenEndpoint::new(EndpointParts {
            admission: tatarus_tokend::AdmissionLimits::default(),
            bindings,
            service,
            roots: Arc::new(world.roots.clone()),
            revocation: world.mint_view.clone(),
            log: mint_records.clone(),
            key_manager: world.km.clone(),
            clock: world.clock.clone(),
            identity: tokend_id.clone(),
            replay,
            request_timeout: GENEROUS,
        }));

        // Independent WAL intent feed pumping acknowledged intents to tokend.
        let feed_replicas = world.replicas.clone();
        let feed_endpoint = token_endpoint.clone();
        let feed_clock = world.clock.clone();
        let mut intents =
            tatarus_token_service::IntentFeed::new((*world.pki.roots).clone(), common::writers());
        let feed = tokio::spawn(async move {
            loop {
                let page = feed_replicas.quorum_page(intents.cursor());
                feed_endpoint
                    .apply_intent_page(&mut intents, page, feed_clock.now())
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });

        let token_tls = server_config(
            tokend_id.clone(),
            ServerTlsPolicy {
                allowed_trust_domains: BTreeSet::from([domain()]),
                require_pod_uid: true,
            },
        )
        .unwrap();
        let token_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let token_addr =
            Address::new("127.0.0.1", token_listener.local_addr().unwrap().port()).unwrap();
        let (tok_stop, tok_stopped) = oneshot::channel::<()>();
        let tok_task = tokio::spawn({
            let ep = token_endpoint.clone();
            async move {
                let _ = tatarus_tokend::serve(
                    token_listener,
                    token_tls,
                    ServerLimits::default(),
                    ep,
                    async move {
                        tok_stopped.await.ok();
                    },
                )
                .await;
            }
        });

        // 2. Independent Notice Webhook (`notifier`)
        let delivered_notices: Arc<Mutex<Vec<serde_json::Value>>> =
            Arc::new(Mutex::new(Vec::new()));
        let notifier_tls = server_config(
            notifier_srv_id,
            ServerTlsPolicy {
                allowed_trust_domains: BTreeSet::from([domain()]),
                require_pod_uid: false,
            },
        )
        .unwrap();
        let notifier_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let notifier_addr =
            Address::new("127.0.0.1", notifier_listener.local_addr().unwrap().port()).unwrap();
        let (not_stop, not_stopped) = oneshot::channel::<()>();
        let not_task = tokio::spawn({
            let notices = Arc::clone(&delivered_notices);
            async move {
                let _ = serve(
                    notifier_listener,
                    notifier_tls,
                    ServerLimits::default(),
                    move |req, _peer| {
                        let notices = Arc::clone(&notices);
                        async move {
                            let bytes = read_limited(req.into_body(), 64 * 1024).await.unwrap();
                            let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                            notices.lock().unwrap().push(parsed);
                            json_response(StatusCode::OK, b"{}".to_vec())
                        }
                    },
                    async move {
                        not_stopped.await.ok();
                    },
                )
                .await;
            }
        });

        // 3. Token Service–hosted Approval Desk (`tokend:desk_port`) with in-process handoff
        let rp = RelyingParty::new(webauthn::ORIGIN, webauthn::RP_ID).unwrap();
        let desk = Arc::new(LocalDesk::new(
            desk_registry,
            rp.clone(),
            Secret::new(&[0x5a_u8; 32]),
            world.clock.clone(),
            DeskLimits::default(),
        ));
        let webhook = Arc::new(WebhookNotifier::new(
            MtlsClient::new(tokend_id.clone()),
            Destination {
                address: notifier_addr,
                expected: ExpectedServer::Exact(notifier_id()),
            },
            "/v1/approval-notices".to_owned(),
            GENEROUS,
        ));
        let desk_api = Arc::new(DeskApi::new(
            desk.clone(),
            webhook,
            BTreeSet::from([engine()]),
            BTreeSet::from([verifier_id()]),
        ));
        assert!(desk_api.attach_handoff(Arc::new(EndpointHandoff {
            endpoint: token_endpoint.clone(),
        })));
        let desk_tls = server_config(
            tokend_id.clone(),
            ServerTlsPolicy {
                allowed_trust_domains: BTreeSet::from([domain()]),
                require_pod_uid: true,
            },
        )
        .unwrap();
        let desk_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let desk_addr =
            Address::new("127.0.0.1", desk_listener.local_addr().unwrap().port()).unwrap();
        let (desk_stop, desk_stopped) = oneshot::channel::<()>();
        let desk_task = tokio::spawn({
            let api = desk_api.clone();
            async move {
                let _ = serve(
                    desk_listener,
                    desk_tls,
                    ServerLimits::default(),
                    move |req, peer| {
                        let api = Arc::clone(&api);
                        async move { api.handle(req, &peer).await }
                    },
                    async move {
                        desk_stopped.await.ok();
                    },
                )
                .await;
            }
        });
        let remote_desk = RemoteDesk::new(
            MtlsClient::new(verifier_src.clone()),
            Destination {
                address: desk_addr.clone(),
                expected: ExpectedServer::Exact(token_service_id()),
            },
            GENEROUS,
        );

        // 4. Connector + Durable UDS Backend + Exact Request & Annotation Task
        let record = Record {
            id: RecordId::parse(RECORD).unwrap(),
            body: "Invoice".to_owned(),
            notes: Vec::new(),
        };
        let preview_digest = record.preview_digest().unwrap();
        let preview_summary = String::from_utf8(canonical_bytes_of(&record).unwrap()).unwrap();
        let (store, port) = SocketStore::start(world.clock.clone(), record);
        let args = serde_json::json!({
            "record_id": RECORD,
            "note": "approved-via-deployed-control-plane",
            "idempotency_key": "k-deployed-1",
        });
        let body = canonical_bytes_of(&serde_json::json!({
            "id": 1,
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {
                "name": WRITE.name(),
                "arguments": args,
            }
        }))
        .unwrap();
        let annotation = annotation_grant(
            &root,
            &body,
            *processor_id.current().certificate_thumbprint(),
        );
        let token_trust = TokenTrust::new(
            world.roots.clone(),
            working.clone(),
            &catalog,
            decision_versions(file.version),
        );
        let connector = Connector::new(
            Authorizer::new(
                OAuthResourceServer::new(
                    ResourceUri::parse(CONNECTOR_RESOURCE).unwrap(),
                    issuer(),
                    token_service_id(),
                )
                .with_forwarding_gateways([engine()]),
                token_trust,
            ),
            Arc::new(port),
            world.clock.clone(),
        )
        .unwrap()
        .with_annotation_task(Some(annotation.clone()));

        // Sign the owner's task grant (will be installed over mTLS POST /v1/task-grants).
        let (grant, _grant_counter) = sign_owner_task_grant(
            &registry,
            &root,
            &approver_key,
            &from_serde_json(&args).unwrap(),
            1,
        );
        let (record_check, check_dir) = build_record_check(
            &registry,
            &grant,
            &body,
            annotation.clone(),
            *processor_id.current().certificate_thumbprint(),
        );

        // 5. Processor (`Deployment` with real Cedar approval-hold rule)
        let hold_policy = format!(
            r#"{TEAM_POLICY}
@id("approve-annotation")
@effect("require_approval")
@approvers("self")
forbid (principal, action == Tatarus::Action::"tools/call", resource)
when {{ resource.name == "annotate_record" }}
unless {{ context.approved_rules.contains("{CEDAR_HOLD_RULE}") }};
"#
        );
        let grant_journal_dir = private_dir();
        let mut exchange = TokenServiceExchange::new(
            processor_id.clone(),
            token_addr,
            token_service_id(),
            Handle::current(),
            GENEROUS,
            world.clock.clone(),
        )
        .with_reversible_writes(true);
        if with_task {
            exchange = exchange.with_annotation(annotation);
        }
        let exchange = arm(exchange, world.clock.clone());

        let proc_wal_signer = world.pki.signer(&world.pki.node(&engine()));
        let outcome_dir = private_dir();
        let journal = OutcomeJournal::open(
            &outcome_dir.path().join("dispatch-outcomes"),
            proc_wal_signer.writer().clone(),
            world.pki.roots.as_ref().clone(),
        )
        .unwrap();
        let recorder = DispatchRecorder::new(
            world.replicas.client(2, GENEROUS),
            proc_wal_signer,
            world.clock.clone(),
            RecorderConfig::default(),
        )
        .with_outcome_journal(journal);

        let deployment =
            Arc::new(world.build_with_recorder(Some(600), exchange, working, recorder));
        world.reload_registry(&deployment, &file);
        let policy_store = World::policy_store_with_team(&registry, &hold_policy);
        let decision_engine = tatarus_engine::DecisionEngine::new(
            policy_store,
            tatarus_engine::BudgetLedger::new(tatarus_engine::BudgetPolicy::default()),
        )
        .with_record_check(record_check)
        .with_grant_counter(Arc::new(tatarus_engine::GrantJournal::new(
            grant_journal_dir.path(),
        )));
        deployment.replace_engine(decision_engine);

        // 6. Processor Write-Authority Control Plane (`processor:write_port`)
        let write_api = Arc::new(WriteAuthorityApi::new(
            deployment.clone(),
            processor_id.clone(),
            WriteAuthorityConfig {
                approval_desk_address: desk_addr,
                token_service: token_service_id(),
                relying_party: rp,
                task_grant_callers: BTreeSet::from([grant_issuer_id()]),
                write_ceremony_callers: BTreeSet::from([agent(), other_agent_id()]),
                desk_timeout: DEFAULT_DESK_TIMEOUT,
            },
        ));
        let write_tls = server_config(
            processor_id.clone(),
            ServerTlsPolicy {
                allowed_trust_domains: BTreeSet::from([domain()]),
                require_pod_uid: true,
            },
        )
        .unwrap();
        let write_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let write_addr =
            Address::new("127.0.0.1", write_listener.local_addr().unwrap().port()).unwrap();
        let (wa_stop, wa_stopped) = oneshot::channel::<()>();
        let wa_task = tokio::spawn({
            let api = write_api.clone();
            async move {
                let _ = serve(
                    write_listener,
                    write_tls,
                    ServerLimits::default(),
                    move |req, peer| {
                        let api = Arc::clone(&api);
                        async move { api.handle(req, &peer).await }
                    },
                    async move {
                        wa_stopped.await.ok();
                    },
                )
                .await;
            }
        });
        let write_dest = Destination {
            address: write_addr,
            expected: ExpectedServer::Exact(engine()),
        };

        // Agent's request-bound proof for Token Service Gate 7.
        let pkcs8 =
            PrivatePkcs8KeyDer::from_pem_slice(issued_agent.private_key_pem().as_bytes()).unwrap();
        let agent_key =
            SigningKey::from_pkcs8(SignatureAlgorithm::Es256, pkcs8.secret_pkcs8_der()).unwrap();
        let leaf = CertificateDer::from(issued_agent.certificate_der().to_vec());
        let target = ResourceUri::parse(CONNECTOR_RESOURCE).unwrap();
        let ex_req =
            ExchangeRequest::new(&target, &Method::POST, &body, &root.compact_jws).unwrap();
        let proof = sign(&agent_key, &leaf, &ex_req, NOW).unwrap();

        Self {
            world,
            ca: Some(ca),
            processor_id,
            tokend_id,
            agent_id,
            agent_key,
            agent_leaf: leaf,
            agent_other_pod_id,
            other_agent_id: other_agent_src,
            grant_issuer_id: grant_issuer_src,
            verifier_id: verifier_src,
            approver_key,
            registry,
            root,
            grant,
            body,
            preview_digest,
            preview_summary,
            proof,
            write_api,
            write_dest,
            desk,
            desk_api,
            remote_desk,
            delivered_notices,
            deployment,
            connector,
            store,
            mint_records,
            stops: vec![wa_stop, desk_stop, not_stop, tok_stop],
            tasks: vec![wa_task, desk_task, not_task, tok_task],
            feed,
            _dirs: vec![
                reg_dir,
                token_state,
                check_dir,
                grant_journal_dir,
                outcome_dir,
            ],
        }
    }

    async fn stop(mut self) {
        self.feed.abort();
        for stop in self.stops.drain(..) {
            stop.send(()).ok();
        }
        for task in self.tasks.drain(..) {
            drop(tokio::time::timeout(GENEROUS, task).await);
        }
        drop(self.connector);
        let _ = self.store.stop().await;
    }
}

struct NoVault;

impl ExternalVaultPort for NoVault {
    fn fetch_short_lived_credential(
        &mut self,
        _secret_ref: &VaultSecretRef,
        _deadline: Duration,
    ) -> Result<RawVaultReply, VaultError> {
        Err(VaultError::Unavailable)
    }
}

/// The exchange as `--security-adapters` builds it: behind the vault broker,
/// with no vault route for the records backend.
fn behind_the_vault_broker(
    exchange: TokenServiceExchange,
    clock: Arc<dyn Clock>,
) -> VaultBrokerExchange<TokenServiceExchange> {
    VaultBrokerExchange::new(
        exchange,
        VaultBroker::default(),
        Box::new(NoVault),
        BTreeMap::new(),
        "finance",
        clock,
    )
    .unwrap()
}

/// Installs the owner's task grant and asks to open the `annotate_record`
/// ceremony, as the agent.
async fn open_annotation_ceremony<X: ExchangeSource>(
    cluster: &MultiServiceCluster<X>,
) -> (StatusCode, Vec<u8>) {
    let issuer_client = MtlsClient::new(cluster.grant_issuer_id.clone());
    let grant_payload = canonical_bytes_of(cluster.grant.record()).unwrap();
    let (status, _) = post_json(
        &issuer_client,
        &cluster.write_dest,
        "/v1/task-grants",
        &grant_payload,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let open_req = WriteCeremonyRequest {
        route: ROUTE.to_owned(),
        subject_token: cluster.root.compact_jws.clone(),
        body: String::from_utf8(cluster.body.clone()).unwrap(),
        preview_digest: cluster.preview_digest.to_prefixed(),
        preview_summary: Some(cluster.preview_summary.clone()),
        proof: cluster.proof.clone(),
    };
    post_json(
        &MtlsClient::new(cluster.agent_id.clone()),
        &cluster.write_dest,
        "/v1/write-ceremonies",
        &serde_json::to_vec(&open_req).unwrap(),
    )
    .await
}

/// No ticket at the desk, no notice to a person, nothing pending.
async fn refused_before_anyone_is_asked<X: ExchangeSource>(cluster: MultiServiceCluster<X>) {
    let (status, body) = open_annotation_ceremony(&cluster).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let refusal: ErrorResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(refusal.error, "no_annotation_task");
    assert_eq!(cluster.desk.held(), 0, "a ticket reached the desk");
    assert!(
        cluster.delivered_notices.lock().unwrap().is_empty(),
        "a person was asked to approve"
    );
    assert_eq!(cluster.write_api.pending_count(), 0);
    Box::pin(cluster.stop()).await;
}

/// The chart passes no `--annotation-task`, so the exchange would refuse the
/// write that a person had approved.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_processor_with_no_annotation_task_opens_no_write_ceremony() {
    let cluster = MultiServiceCluster::start_with(false, |exchange, _| exchange).await;
    Box::pin(refused_before_anyone_is_asked(cluster)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_armed_processor_with_no_annotation_task_opens_no_write_ceremony() {
    let cluster = MultiServiceCluster::start_with(false, behind_the_vault_broker).await;
    Box::pin(refused_before_anyone_is_asked(cluster)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_armed_processor_with_an_annotation_task_still_opens_the_ceremony() {
    let cluster = MultiServiceCluster::start_with(true, behind_the_vault_broker).await;
    let (status, body) = open_annotation_ceremony(&cluster).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(cluster.desk.held(), 1);
    assert_eq!(cluster.delivered_notices.lock().unwrap().len(), 1);
    assert_eq!(cluster.write_api.pending_count(), 1);
    Box::pin(cluster.stop()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deployed_write_path_end_to_end_across_separate_mtls_services() {
    let mut cluster = MultiServiceCluster::start().await;

    // 1. Grant issuer installs WebAuthn-signed task grant over mTLS POST /v1/task-grants.
    let issuer_client = MtlsClient::new(cluster.grant_issuer_id.clone());
    let grant_payload = canonical_bytes_of(cluster.grant.record()).unwrap();
    let (status, resp_bytes) = post_json(
        &issuer_client,
        &cluster.write_dest,
        "/v1/task-grants",
        &grant_payload,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&resp_bytes)
    );
    let installed: TaskGrantResponse = serde_json::from_slice(&resp_bytes).unwrap();
    assert_eq!(installed.status, "installed");
    assert_eq!(installed.digest, cluster.grant.digest().to_prefixed());

    // Idempotent repeat returns 200 OK ("already_installed").
    let (status, resp_bytes) = post_json(
        &issuer_client,
        &cluster.write_dest,
        "/v1/task-grants",
        &grant_payload,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let repeat: TaskGrantResponse = serde_json::from_slice(&resp_bytes).unwrap();
    assert_eq!(repeat.status, "already_installed");

    // 2. Agent opens write ceremony over mTLS POST /v1/write-ceremonies.
    //    Processor derives Cedar hold rule ("finance::approve-annotation"),
    //    registers ticket on tokend:desk_port, verifies notice delivery, and
    //    returns ticket metadata without leaking any verification secret.
    let agent_client = MtlsClient::new(cluster.agent_id.clone());
    let open_req = WriteCeremonyRequest {
        route: ROUTE.to_owned(),
        subject_token: cluster.root.compact_jws.clone(),
        body: String::from_utf8(cluster.body.clone()).unwrap(),
        preview_digest: cluster.preview_digest.to_prefixed(),
        preview_summary: Some(cluster.preview_summary.clone()),
        proof: cluster.proof.clone(),
    };
    let (status, resp_bytes) = post_json(
        &agent_client,
        &cluster.write_dest,
        "/v1/write-ceremonies",
        &serde_json::to_vec(&open_req).unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&resp_bytes)
    );
    let opened: WriteCeremonyResponse = serde_json::from_slice(&resp_bytes).unwrap();
    assert_eq!(opened.holding_rules, vec![CEDAR_HOLD_RULE.to_owned()]);
    assert_eq!(cluster.write_api.pending_count(), 1);
    assert_eq!(cluster.desk.held(), 1);
    let opened_raw = String::from_utf8_lossy(&resp_bytes);
    assert!(!opened_raw.contains(&cluster.proof));
    assert!(!opened_raw.contains(&cluster.root.compact_jws));

    // Independent notice webhook received the ticket notice with matching H.
    {
        let notices = cluster.delivered_notices.lock().unwrap();
        assert_eq!(notices.len(), 1);
        let batch = notices[0].as_array().unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0]["recipient"], "person:requester");
        assert_eq!(batch[0]["notice"]["ticket_id"], opened.ticket_id);
        assert_eq!(batch[0]["notice"]["h"], opened.h);
    }

    // 3. Premature commit while human has not signed returns 409 and keeps ceremony live.
    let commit_path = format!("/v1/write-ceremonies/{}/commit", opened.ticket_id);
    let (status, resp_bytes) =
        post_json(&agent_client, &cluster.write_dest, &commit_path, b"").await;
    assert_eq!(status, StatusCode::CONFLICT);
    let err: ErrorResponse = serde_json::from_slice(&resp_bytes).unwrap();
    assert_eq!(err.error, "approval_pending");
    assert_eq!(cluster.write_api.pending_count(), 1);

    // 4. Approval Verifier runs WebAuthn ES256 ceremony via RemoteDesk -> tokend:desk_port.
    let ticket_id = TicketId::parse(&opened.ticket_id).unwrap();
    let rule = RuleId::parse(CEDAR_HOLD_RULE).unwrap();
    let page = cluster.remote_desk.page(&ticket_id).await.unwrap();
    assert_eq!(page.h, opened.h);
    assert_eq!(page.tool, WRITE.name());
    let challenge = cluster
        .remote_desk
        .challenge(&ticket_id, &rule, CeremonyDecision::Approve)
        .await
        .unwrap();
    let rp = RelyingParty::new(webauthn::ORIGIN, webauthn::RP_ID).unwrap();
    let expected_h = Sha256Digest::from_hex(opened.h.strip_prefix("sha256:").unwrap()).unwrap();
    let challenge_id = decode_challenge_id(&challenge.challenge_id);
    let assertion = webauthn::build_es256_assertion(
        &rp,
        &cluster.approver_key,
        &challenge_id,
        &expected_h,
        0x05,
        2,
    );
    let entry = cluster
        .registry
        .approver_by_person(&PersonId::parse("person:requester").unwrap())
        .unwrap();
    let outcome = cluster
        .remote_desk
        .submit(
            &ticket_id,
            AssertionSubmission {
                rule: rule.as_str().to_owned(),
                decision: CeremonyDecision::Approve,
                challenge_id: challenge.challenge_id,
                credential_id: entry.credentials[0].credential_id.as_str().to_owned(),
                authenticator_data: b64url_encode(&assertion.auth_data),
                client_data_json: b64url_encode(&assertion.client_data_json),
                signature: b64url_encode(&assertion.signature_der),
                entry_code: None,
                spc_used: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome.outcome, OutcomeKind::Approved);
    // Opaque Ticket moved in-process from LocalDesk into TokenEndpoint.
    assert_eq!(cluster.desk.held(), 0);

    // 5. Agent commits ceremony -> processor verifies approval against tokend:desk_port
    //    and stages ApprovedWrite into Deployment.
    let (status, resp_bytes) =
        post_json(&agent_client, &cluster.write_dest, &commit_path, b"").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&resp_bytes)
    );
    let committed: CommitWriteResponse = serde_json::from_slice(&resp_bytes).unwrap();
    assert_eq!(committed.state, "staged");
    assert_eq!(committed.h, opened.h);
    assert_eq!(cluster.write_api.pending_count(), 0);

    // Duplicate commit returns 404.
    let (status, _) = post_json(&agent_client, &cluster.write_dest, &commit_path, b"").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 6. Live MCP write dispatch through ProcessingServer -> WAL -> TokenEndpoint -> Connector -> UDS Store.
    let ca = cluster.ca.take().unwrap();
    let peer = peer_of(&ca, cluster.processor_id.clone(), &cluster.world.clock).await;
    let harness = Harness::start_gateway_as(
        cluster.deployment.clone(),
        ca,
        cluster.world.clock.clone(),
        cluster.processor_id.clone(),
        |s| s,
    )
    .await;
    let mut envoy = harness.envoy().await;
    let (stream, reply) = submit_body(
        &mut envoy,
        &cluster.world,
        &cluster.root.compact_jws,
        &cluster.body,
    )
    .await;
    let (forwarded_body, minted_token) = forwarded(reply);
    assert_eq!(forwarded_body, cluster.body);

    // Durable WAL records committed before token release:
    // TaskGrant -> DispatchIntent -> ApprovalUse -> MintRecord.
    let durable: Vec<_> = cluster
        .world
        .replicas
        .quorum_page(0)
        .records
        .into_iter()
        .map(|wire| wire.into_stored().unwrap().record.kind())
        .collect();
    assert_eq!(
        durable,
        [
            StatementKind::TaskGrant,
            StatementKind::DispatchIntent,
            StatementKind::ApprovalUse,
            StatementKind::MintRecord,
        ]
    );

    // Connector verifies the approval-bound token and commits to the durable UDS backend.
    let conn_resp = cluster
        .connector
        .handle(connector_request(&forwarded_body, &minted_token), &peer)
        .await;
    assert!(conn_resp.status().is_success(), "{conn_resp:?}");
    let conn_bytes = conn_resp.into_body().collect().await.unwrap().to_bytes();
    answer_with(stream, &conn_bytes).await;

    // 7. Single-use replay refusal: the exact same MCP write is now refused.
    let (replay_stream, replay_reply) = submit_body(
        &mut envoy,
        &cluster.world,
        &cluster.root.compact_jws,
        &cluster.body,
    )
    .await;
    assert!(
        matches!(
            replay_reply.response,
            Some(EnvoyResponse::ImmediateResponse(_))
        ),
        "replayed approved write must be refused: {replay_reply:?}"
    );
    assert_eq!(replay_stream.finish().await, 0);

    // Verify WAL chain integrity and durable backend commit evidence.
    let sorted = cluster.world.replicas.sorted(&cluster.world.pki.roots);
    assert_eq!(sorted.task_grants.len(), 1);
    assert_eq!(sorted.intents.len(), 1);
    assert_eq!(sorted.approval_uses.len(), 1);
    assert_eq!(sorted.mints.len(), 1);
    assert_eq!(sorted.outcomes.len(), 1);
    let intent = sorted.intents[0].statement();
    assert_eq!(intent.task_grant_digest, Some(cluster.grant.digest()));
    assert_eq!(intent.approval_h, Some(expected_h));
    assert_eq!(sorted.approval_uses[0].statement().h, expected_h);
    assert_eq!(sorted.mints[0].statement().approval_h, Some(expected_h));
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::Committed);
    assert_eq!(cluster.mint_records.observed.lock().unwrap().len(), 1);
    let commit = cluster.store.data.commit(&intent.operation_id).unwrap();
    assert_eq!(commit.evidence.approval_h, expected_h);
    assert_eq!(commit.evidence.request_digest, sha256(&cluster.body));

    harness.stop().await;
    Box::pin(cluster.stop()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deployed_write_path_adversarial_security_boundaries() {
    let mut cluster = MultiServiceCluster::start().await;

    let verifier_client = MtlsClient::new(cluster.verifier_id.clone());
    let issuer_client = MtlsClient::new(cluster.grant_issuer_id.clone());
    let agent_client = MtlsClient::new(cluster.agent_id.clone());
    let agent_other_pod_client = MtlsClient::new(cluster.agent_other_pod_id.clone());
    let other_agent_client = MtlsClient::new(cluster.other_agent_id.clone());

    // 1. Unauthorized SPIFFE caller (approval-verifier) cannot install grants or open ceremonies.
    let grant_payload = canonical_bytes_of(cluster.grant.record()).unwrap();
    let (status, body) = post_json(
        &verifier_client,
        &cluster.write_dest,
        "/v1/task-grants",
        &grant_payload,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        serde_json::from_slice::<ErrorResponse>(&body)
            .unwrap()
            .error,
        "caller_not_allowed"
    );

    let open_req = WriteCeremonyRequest {
        route: ROUTE.to_owned(),
        subject_token: cluster.root.compact_jws.clone(),
        body: String::from_utf8(cluster.body.clone()).unwrap(),
        preview_digest: cluster.preview_digest.to_prefixed(),
        preview_summary: Some(cluster.preview_summary.clone()),
        proof: cluster.proof.clone(),
    };
    let open_bytes = serde_json::to_vec(&open_req).unwrap();
    let (status, body) = post_json(
        &verifier_client,
        &cluster.write_dest,
        "/v1/write-ceremonies",
        &open_bytes,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        serde_json::from_slice::<ErrorResponse>(&body)
            .unwrap()
            .error,
        "caller_not_allowed"
    );

    // 2. Tampered SignedTaskGrant is refused with 403 invalid_task_grant.
    let mut tampered_grant = cluster.grant.record().clone();
    tampered_grant.subject.clauses[0].bound = GrantBound::Unbounded;
    let (status, body) = post_json(
        &issuer_client,
        &cluster.write_dest,
        "/v1/task-grants",
        &canonical_bytes_of(&tampered_grant).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        serde_json::from_slice::<ErrorResponse>(&body)
            .unwrap()
            .error,
        "invalid_task_grant"
    );

    // 2b. Non-canonical paths and query strings fail closed with 404 no_such_route.
    for bad_path in [
        "//v1/task-grants",
        "/v1//task-grants",
        "/v1/task-grants/",
        "/v1/task-grants?override=1",
    ] {
        let (status, body) = post_json(
            &issuer_client,
            &cluster.write_dest,
            bad_path,
            &grant_payload,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{bad_path}");
        assert_eq!(
            serde_json::from_slice::<ErrorResponse>(&body)
                .unwrap()
                .error,
            "no_such_route"
        );
    }

    // Install the genuine grant for subsequent checks.
    let (status, _) = post_json(
        &issuer_client,
        &cluster.write_dest,
        "/v1/task-grants",
        &grant_payload,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // 3. Stolen delegation JWT presented by another workload (or another pod of the same
    //    workload) fails sender-constraint verification (401 unauthenticated).
    let (status, body) = post_json(
        &other_agent_client,
        &cluster.write_dest,
        "/v1/write-ceremonies",
        &open_bytes,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        serde_json::from_slice::<ErrorResponse>(&body)
            .unwrap()
            .error,
        "unauthenticated"
    );
    let (status, _) = post_json(
        &agent_other_pod_client,
        &cluster.write_dest,
        "/v1/write-ceremonies",
        &open_bytes,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 4. Cedar/platform-denied call (high-impact financial tool) is refused 403 policy_denied
    //    and opens ZERO tickets on tokend:desk_port.
    let denied_body = canonical_bytes_of(&serde_json::json!({
        "id": 2,
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {
            "name": REFUND_TOOL,
            "arguments": {"id": RECORD}
        }
    }))
    .unwrap();
    let denied_req = WriteCeremonyRequest {
        route: ROUTE.to_owned(),
        subject_token: cluster.root.compact_jws.clone(),
        body: String::from_utf8(denied_body).unwrap(),
        preview_digest: cluster.preview_digest.to_prefixed(),
        preview_summary: None,
        proof: cluster.proof.clone(),
    };
    let (status, body) = post_json(
        &agent_client,
        &cluster.write_dest,
        "/v1/write-ceremonies",
        &serde_json::to_vec(&denied_req).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        serde_json::from_slice::<ErrorResponse>(&body)
            .unwrap()
            .error,
        "policy_denied"
    );
    assert_eq!(cluster.desk.held(), 0);
    assert_eq!(cluster.write_api.pending_count(), 0);

    // 5. Open a valid ceremony, probe /commit from a different pod (anti-enumeration 404),
    //    then have the human DENY via WebAuthn -> /commit returns 403 approval_denied and
    //    drops the pending ceremony cleanly.
    let (status, resp_bytes) = post_json(
        &agent_client,
        &cluster.write_dest,
        "/v1/write-ceremonies",
        &open_bytes,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let opened: WriteCeremonyResponse = serde_json::from_slice(&resp_bytes).unwrap();
    let commit_path = format!("/v1/write-ceremonies/{}/commit", opened.ticket_id);

    // Different pod of the same agent SPIFFE ID cannot probe or commit another pod's ticket.
    let (status, body) = post_json(
        &agent_other_pod_client,
        &cluster.write_dest,
        &commit_path,
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        serde_json::from_slice::<ErrorResponse>(&body)
            .unwrap()
            .error,
        "unknown_ticket"
    );

    // Human signs Decision::Deny via RemoteDesk.
    let ticket_id = TicketId::parse(&opened.ticket_id).unwrap();
    let rule = RuleId::parse(CEDAR_HOLD_RULE).unwrap();
    let challenge = cluster
        .remote_desk
        .challenge(&ticket_id, &rule, CeremonyDecision::Deny)
        .await
        .unwrap();
    let rp = RelyingParty::new(webauthn::ORIGIN, webauthn::RP_ID).unwrap();
    let expected_h = Sha256Digest::from_hex(opened.h.strip_prefix("sha256:").unwrap()).unwrap();
    let challenge_id = decode_challenge_id(&challenge.challenge_id);
    let denial = webauthn::build_es256_assertion_for(
        SignedDecision::Deny,
        &rp,
        &cluster.approver_key,
        &challenge_id,
        &expected_h,
        0x05,
        2,
    );
    let entry = cluster
        .registry
        .approver_by_person(&PersonId::parse("person:requester").unwrap())
        .unwrap();
    let outcome = cluster
        .remote_desk
        .submit(
            &ticket_id,
            AssertionSubmission {
                rule: rule.as_str().to_owned(),
                decision: CeremonyDecision::Deny,
                challenge_id: challenge.challenge_id,
                credential_id: entry.credentials[0].credential_id.as_str().to_owned(),
                authenticator_data: b64url_encode(&denial.auth_data),
                client_data_json: b64url_encode(&denial.client_data_json),
                signature: b64url_encode(&denial.signature_der),
                entry_code: None,
                spc_used: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome.outcome, OutcomeKind::Denied);

    let (status, body) = post_json(&agent_client, &cluster.write_dest, &commit_path, b"").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        serde_json::from_slice::<ErrorResponse>(&body)
            .unwrap()
            .error,
        "approval_denied"
    );
    assert_eq!(cluster.write_api.pending_count(), 0);

    // 6. Open + approve + commit a genuine ceremony, then attempt to dispatch a TAMPERED
    //    MCP body (different note text) through ProcessingServer -> refused at Gate 5!
    let (status, resp_bytes) = post_json(
        &agent_client,
        &cluster.write_dest,
        "/v1/write-ceremonies",
        &open_bytes,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let opened2: WriteCeremonyResponse = serde_json::from_slice(&resp_bytes).unwrap();
    let ticket_id2 = TicketId::parse(&opened2.ticket_id).unwrap();
    let challenge2 = cluster
        .remote_desk
        .challenge(&ticket_id2, &rule, CeremonyDecision::Approve)
        .await
        .unwrap();
    let expected_h2 = Sha256Digest::from_hex(opened2.h.strip_prefix("sha256:").unwrap()).unwrap();
    let challenge_id2 = decode_challenge_id(&challenge2.challenge_id);
    let approval2 = webauthn::build_es256_assertion(
        &rp,
        &cluster.approver_key,
        &challenge_id2,
        &expected_h2,
        0x05,
        3,
    );
    let outcome2 = cluster
        .remote_desk
        .submit(
            &ticket_id2,
            AssertionSubmission {
                rule: rule.as_str().to_owned(),
                decision: CeremonyDecision::Approve,
                challenge_id: challenge2.challenge_id,
                credential_id: entry.credentials[0].credential_id.as_str().to_owned(),
                authenticator_data: b64url_encode(&approval2.auth_data),
                client_data_json: b64url_encode(&approval2.client_data_json),
                signature: b64url_encode(&approval2.signature_der),
                entry_code: None,
                spc_used: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome2.outcome, OutcomeKind::Approved);
    let commit_path2 = format!("/v1/write-ceremonies/{}/commit", opened2.ticket_id);
    let (status, _) = post_json(&agent_client, &cluster.write_dest, &commit_path2, b"").await;
    assert_eq!(status, StatusCode::OK);

    let tampered_body = canonical_bytes_of(&serde_json::json!({
        "id": 1,
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {
            "name": WRITE.name(),
            "arguments": {
                "record_id": RECORD,
                "note": "TAMPERED-NOTE-NOT-APPROVED",
                "idempotency_key": "k-deployed-1"
            }
        }
    }))
    .unwrap();
    let ca = cluster.ca.take().unwrap();
    let harness = Harness::start_gateway_as(
        cluster.deployment.clone(),
        ca,
        cluster.world.clock.clone(),
        cluster.processor_id.clone(),
        |s| s,
    )
    .await;
    let mut envoy = harness.envoy().await;
    let (stream, reply) = submit_body(
        &mut envoy,
        &cluster.world,
        &cluster.root.compact_jws,
        &tampered_body,
    )
    .await;
    assert!(
        matches!(reply.response, Some(EnvoyResponse::ImmediateResponse(_))),
        "tampered MCP body must never match staged ApprovedWrite: {reply:?}"
    );
    assert_eq!(stream.finish().await, 0);
    assert!(cluster.mint_records.observed.lock().unwrap().is_empty());

    harness.stop().await;
    Box::pin(cluster.stop()).await;
}

async fn approve_ticket_via_remote_desk(
    cluster: &MultiServiceCluster,
    opened: &WriteCeremonyResponse,
    sign_count: u32,
) {
    let ticket_id = TicketId::parse(&opened.ticket_id).unwrap();
    let rule = RuleId::parse(CEDAR_HOLD_RULE).unwrap();
    let challenge = cluster
        .remote_desk
        .challenge(&ticket_id, &rule, CeremonyDecision::Approve)
        .await
        .unwrap();
    let rp = RelyingParty::new(webauthn::ORIGIN, webauthn::RP_ID).unwrap();
    let expected_h = Sha256Digest::from_hex(opened.h.strip_prefix("sha256:").unwrap()).unwrap();
    let challenge_id = decode_challenge_id(&challenge.challenge_id);
    let assertion = webauthn::build_es256_assertion(
        &rp,
        &cluster.approver_key,
        &challenge_id,
        &expected_h,
        0x05,
        sign_count,
    );
    let entry = cluster
        .registry
        .approver_by_person(&PersonId::parse("person:requester").unwrap())
        .unwrap();
    let outcome = cluster
        .remote_desk
        .submit(
            &ticket_id,
            AssertionSubmission {
                rule: rule.as_str().to_owned(),
                decision: CeremonyDecision::Approve,
                challenge_id: challenge.challenge_id,
                credential_id: entry.credentials[0].credential_id.as_str().to_owned(),
                authenticator_data: b64url_encode(&assertion.auth_data),
                client_data_json: b64url_encode(&assertion.client_data_json),
                signature: b64url_encode(&assertion.signature_der),
                entry_code: None,
                spc_used: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome.outcome, OutcomeKind::Approved);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delayed_approval_accepts_fresh_commit_proof_after_initial_proof_expires() {
    let mut cluster = MultiServiceCluster::start().await;

    // Install the signed task grant.
    let issuer_client = MtlsClient::new(cluster.grant_issuer_id.clone());
    let grant_payload = canonical_bytes_of(cluster.grant.record()).unwrap();
    let (status, _) = post_json(
        &issuer_client,
        &cluster.write_dest,
        "/v1/task-grants",
        &grant_payload,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let agent_client = MtlsClient::new(cluster.agent_id.clone());
    let target = ResourceUri::parse(CONNECTOR_RESOURCE).unwrap();

    // Part A: Open a ceremony with NO initial proof (deferred until commit),
    // approve via WebAuthn, verify empty commit fails closed without dropping
    // the ceremony, then supply a fresh proof at `/commit` and execute the
    // full Envoy -> Token Service Gate 7 -> Connector write.
    let open_deferred = WriteCeremonyRequest {
        route: ROUTE.to_owned(),
        subject_token: cluster.root.compact_jws.clone(),
        body: String::from_utf8(cluster.body.clone()).unwrap(),
        preview_digest: cluster.preview_digest.to_prefixed(),
        preview_summary: Some(cluster.preview_summary.clone()),
        proof: String::new(),
    };
    let (status, resp_bytes) = post_json(
        &agent_client,
        &cluster.write_dest,
        "/v1/write-ceremonies",
        &serde_json::to_vec(&open_deferred).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let opened_a: WriteCeremonyResponse = serde_json::from_slice(&resp_bytes).unwrap();
    approve_ticket_via_remote_desk(&cluster, &opened_a, 2).await;

    let commit_path_a = format!("/v1/write-ceremonies/{}/commit", opened_a.ticket_id);
    let (status, err_bytes) =
        post_json(&agent_client, &cluster.write_dest, &commit_path_a, b"").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_slice(&err_bytes).unwrap();
    assert_eq!(err.error, "invalid_proof");
    assert_eq!(
        cluster.write_api.pending_count(),
        1,
        "missing commit proof must not discard the approved ceremony"
    );

    let fresh_a = sign(
        &cluster.agent_key,
        &cluster.agent_leaf,
        &ExchangeRequest::new(
            &target,
            &Method::POST,
            &cluster.body,
            &cluster.root.compact_jws,
        )
        .unwrap(),
        cluster.world.clock.now(),
    )
    .unwrap();
    let (status, resp_bytes) = post_json(
        &agent_client,
        &cluster.write_dest,
        &commit_path_a,
        &serde_json::to_vec(&CommitWriteRequest {
            proof: Some(fresh_a),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&resp_bytes)
    );
    let committed_a: CommitWriteResponse = serde_json::from_slice(&resp_bytes).unwrap();
    assert_eq!(committed_a.state, "staged");
    assert_eq!(cluster.write_api.pending_count(), 0);

    // Execute the staged write end-to-end through Envoy -> tokend Gate 7 -> Connector.
    let ca = cluster.ca.take().unwrap();
    let peer = peer_of(&ca, cluster.processor_id.clone(), &cluster.world.clock).await;
    let harness = Harness::start_gateway_as(
        cluster.deployment.clone(),
        ca,
        cluster.world.clock.clone(),
        cluster.processor_id.clone(),
        |s| s,
    )
    .await;
    let mut envoy = harness.envoy().await;
    let (stream, reply) = submit_body(
        &mut envoy,
        &cluster.world,
        &cluster.root.compact_jws,
        &cluster.body,
    )
    .await;
    let (forwarded_body, minted_token) = forwarded(reply);
    let conn_resp = cluster
        .connector
        .handle(connector_request(&forwarded_body, &minted_token), &peer)
        .await;
    assert_eq!(conn_resp.status(), StatusCode::OK);
    let result_bytes = conn_resp.into_body().collect().await.unwrap().to_bytes();
    answer_with(stream, &result_bytes).await;
    harness.stop().await;

    // Part B: Open a ceremony with a proof signed at NOW, advance the clock by
    // 120 seconds (> 60s TOKEN_MAX_TTL, within 15-minute approval TTL), approve
    // via WebAuthn, verify committing with the stale open-time proof returns
    // `400 expired_proof` WITHOUT losing the ceremony, verify a tampered proof
    // returns `400 invalid_proof` WITHOUT losing the ceremony, and verify a
    // freshly signed commit proof succeeds cleanly.
    let open_b = WriteCeremonyRequest {
        route: ROUTE.to_owned(),
        subject_token: cluster.root.compact_jws.clone(),
        body: String::from_utf8(cluster.body.clone()).unwrap(),
        preview_digest: cluster.preview_digest.to_prefixed(),
        preview_summary: Some(cluster.preview_summary.clone()),
        proof: cluster.proof.clone(),
    };
    let (status, resp_bytes) = post_json(
        &agent_client,
        &cluster.write_dest,
        "/v1/write-ceremonies",
        &serde_json::to_vec(&open_b).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let opened_b: WriteCeremonyResponse = serde_json::from_slice(&resp_bytes).unwrap();

    // Advance clock past TOKEN_MAX_TTL (60s) while well inside the 15-min ticket TTL.
    cluster.world.clock.advance(Duration::from_secs(120));
    approve_ticket_via_remote_desk(&cluster, &opened_b, 3).await;

    let commit_path_b = format!("/v1/write-ceremonies/{}/commit", opened_b.ticket_id);
    let (status, err_bytes) =
        post_json(&agent_client, &cluster.write_dest, &commit_path_b, b"").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_slice(&err_bytes).unwrap();
    assert_eq!(err.error, "expired_proof");
    assert_eq!(
        cluster.write_api.pending_count(),
        1,
        "expired open-time proof must preserve the ceremony for retry with fresh proof"
    );

    // Proof bound to tampered body is rejected before consuming the ceremony.
    let tampered_proof = sign(
        &cluster.agent_key,
        &cluster.agent_leaf,
        &ExchangeRequest::new(
            &target,
            &Method::POST,
            b"{\"tampered\":true}",
            &cluster.root.compact_jws,
        )
        .unwrap(),
        cluster.world.clock.now(),
    )
    .unwrap();
    let (status, err_bytes) = post_json(
        &agent_client,
        &cluster.write_dest,
        &commit_path_b,
        &serde_json::to_vec(&CommitWriteRequest {
            proof: Some(tampered_proof),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ErrorResponse = serde_json::from_slice(&err_bytes).unwrap();
    assert_eq!(err.error, "invalid_proof");
    assert_eq!(cluster.write_api.pending_count(), 1);

    // Fresh proof signed at NOW + 120s commits and stages the approved write.
    let fresh_b = sign(
        &cluster.agent_key,
        &cluster.agent_leaf,
        &ExchangeRequest::new(
            &target,
            &Method::POST,
            &cluster.body,
            &cluster.root.compact_jws,
        )
        .unwrap(),
        cluster.world.clock.now(),
    )
    .unwrap();
    let (status, resp_bytes) = post_json(
        &agent_client,
        &cluster.write_dest,
        &commit_path_b,
        &serde_json::to_vec(&CommitWriteRequest {
            proof: Some(fresh_b),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&resp_bytes)
    );
    let committed_b: CommitWriteResponse = serde_json::from_slice(&resp_bytes).unwrap();
    assert_eq!(committed_b.state, "staged");
    assert_eq!(cluster.write_api.pending_count(), 0);

    Box::pin(cluster.stop()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn registry_reload_during_open_does_not_prune_newer_ceremony() {
    let cluster = MultiServiceCluster::start().await;

    // Spin up a gated stub Approval Desk that pauses the FIRST intake request
    // while allowing subsequent requests through immediately, recording the
    // orphaned ticket ID so we can verify best-effort voiding on abort.
    let first_arrived = Arc::new(Notify::new());
    let release_first = Arc::new(Notify::new());
    let call_count = Arc::new(AtomicUsize::new(0));
    let first_ticket_id: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let stub_tls = server_config(
        cluster.tokend_id.clone(),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([domain()]),
            require_pod_uid: true,
        },
    )
    .unwrap();
    let stub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stub_addr = Address::new("127.0.0.1", stub_listener.local_addr().unwrap().port()).unwrap();
    let (stub_stop, stub_stopped) = oneshot::channel::<()>();
    let stub_task = tokio::spawn({
        let arrived = Arc::clone(&first_arrived);
        let release = Arc::clone(&release_first);
        let calls = Arc::clone(&call_count);
        let recorded_id = Arc::clone(&first_ticket_id);
        let real_desk_api = Arc::clone(&cluster.desk_api);
        async move {
            let _ = serve(
                stub_listener,
                stub_tls,
                ServerLimits::default(),
                move |req, peer| {
                    let arrived = Arc::clone(&arrived);
                    let release = Arc::clone(&release);
                    let calls = Arc::clone(&calls);
                    let recorded_id = Arc::clone(&recorded_id);
                    let real_desk_api = Arc::clone(&real_desk_api);
                    async move {
                        let idx = calls.fetch_add(1, Ordering::SeqCst);
                        if idx == 0 {
                            let (parts, body) = req.into_parts();
                            let bytes = read_limited(body, 256 * 1024).await.unwrap();
                            let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                            *recorded_id.lock().unwrap() =
                                parsed["ticket_id"].as_str().map(str::to_owned);
                            arrived.notify_one();
                            release.notified().await;
                            let rebuilt = Request::from_parts(parts, Full::new(bytes));
                            return real_desk_api.handle(rebuilt, &peer).await;
                        }
                        real_desk_api.handle(req, &peer).await
                    }
                },
                async move {
                    stub_stopped.await.ok();
                },
            )
            .await;
        }
    });

    let rp = RelyingParty::new(webauthn::ORIGIN, webauthn::RP_ID).unwrap();
    let gated_api = Arc::new(WriteAuthorityApi::new(
        cluster.deployment.clone(),
        cluster.processor_id.clone(),
        WriteAuthorityConfig {
            approval_desk_address: stub_addr,
            token_service: token_service_id(),
            relying_party: rp,
            task_grant_callers: BTreeSet::from([grant_issuer_id()]),
            write_ceremony_callers: BTreeSet::from([agent()]),
            desk_timeout: DEFAULT_DESK_TIMEOUT,
        },
    ));
    let gated_tls = server_config(
        cluster.processor_id.clone(),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([domain()]),
            require_pod_uid: true,
        },
    )
    .unwrap();
    let gated_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gated_addr =
        Address::new("127.0.0.1", gated_listener.local_addr().unwrap().port()).unwrap();
    let (gated_stop, gated_stopped) = oneshot::channel::<()>();
    let gated_task = tokio::spawn({
        let api = Arc::clone(&gated_api);
        async move {
            let _ = serve(
                gated_listener,
                gated_tls,
                ServerLimits::default(),
                move |req, peer| {
                    let api = Arc::clone(&api);
                    async move { api.handle(req, &peer).await }
                },
                async move {
                    gated_stopped.await.ok();
                },
            )
            .await;
        }
    });
    let gated_dest = Destination {
        address: gated_addr,
        expected: ExpectedServer::Exact(engine()),
    };

    let open_payload = serde_json::to_vec(&WriteCeremonyRequest {
        route: ROUTE.to_owned(),
        subject_token: cluster.root.compact_jws.clone(),
        body: String::from_utf8(cluster.body.clone()).unwrap(),
        preview_digest: cluster.preview_digest.to_prefixed(),
        preview_summary: Some(cluster.preview_summary.clone()),
        proof: cluster.proof.clone(),
    })
    .unwrap();

    // 1. Start open request A (assessed against Registry v2) and wait until it
    //    is paused inside the Approval Desk call.
    let agent_client_a = MtlsClient::new(cluster.agent_id.clone());
    let dest_a = gated_dest.clone();
    let payload_a = open_payload.clone();
    let req_a = tokio::spawn(async move {
        post_json(&agent_client_a, &dest_a, "/v1/write-ceremonies", &payload_a).await
    });
    first_arrived.notified().await;
    assert_eq!(
        gated_api.pending_count(),
        1,
        "capacity slot must be reserved before desk intake completes"
    );

    // 2. Reload the live Registry to v3 while request A is in flight.
    let mut file_v3 = cluster.world.registry_file_at(3);
    let entry = cluster
        .registry
        .approver_by_person(&PersonId::parse("person:requester").unwrap())
        .unwrap();
    file_v3 = file_v3.with_approver(entry.clone());
    cluster.world.reload_registry(&cluster.deployment, &file_v3);

    // 3. Open request B against the newer Registry v3 and confirm it succeeds.
    let agent_client_b = MtlsClient::new(cluster.agent_id.clone());
    let (status_b, body_b) = post_json(
        &agent_client_b,
        &gated_dest,
        "/v1/write-ceremonies",
        &open_payload,
    )
    .await;
    assert_eq!(
        status_b,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body_b)
    );
    let opened_b: WriteCeremonyResponse = serde_json::from_slice(&body_b).unwrap();
    let ticket_b = TicketId::parse(&opened_b.ticket_id).unwrap();
    assert_eq!(gated_api.pending_count(), 1);

    // 4. Release request A. It MUST fail closed with 409 `stale_registry`,
    //    void its orphaned pending ticket on tokend, and MUST NOT prune
    //    ceremony B opened under Registry v3.
    release_first.notify_one();
    let (status_a, body_a) = req_a.await.unwrap();
    assert_eq!(status_a, StatusCode::CONFLICT);
    let err_a: ErrorResponse = serde_json::from_slice(&body_a).unwrap();
    assert_eq!(err_a.error, "stale_registry");
    assert_eq!(
        gated_api.pending_count(),
        1,
        "stale pre-reload request must never prune ceremonies under the newer Registry"
    );
    let ticket_a = TicketId::parse(
        first_ticket_id
            .lock()
            .unwrap()
            .as_deref()
            .expect("first intake ticket_id"),
    )
    .unwrap();
    assert_eq!(
        cluster.desk.status(&ticket_a).unwrap().state,
        StateWire::Void,
        "orphaned pre-reload ticket must be voided on the Approval Desk"
    );
    assert_eq!(
        cluster.desk.status(&ticket_b).unwrap().state,
        StateWire::Pending,
        "newer ceremony ticket must stay pending"
    );

    gated_stop.send(()).ok();
    stub_stop.send(()).ok();
    drop(tokio::time::timeout(GENEROUS, gated_task).await);
    drop(tokio::time::timeout(GENEROUS, stub_task).await);
    Box::pin(cluster.stop()).await;
}

#[tokio::test(flavor = "current_thread")]
async fn pending_capacity_reservation_releases_on_desk_error_and_cancellation() {
    let cluster = MultiServiceCluster::start().await;

    // Stub Approval Desk: first call returns 503; second call blocks until cancelled.
    let second_arrived = Arc::new(Notify::new());
    let call_count = Arc::new(AtomicUsize::new(0));
    let stub_tls = server_config(
        cluster.tokend_id.clone(),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([domain()]),
            require_pod_uid: true,
        },
    )
    .unwrap();
    let stub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stub_addr = Address::new("127.0.0.1", stub_listener.local_addr().unwrap().port()).unwrap();
    let (stub_stop, stub_stopped) = oneshot::channel::<()>();
    let stub_task = tokio::spawn({
        let arrived = Arc::clone(&second_arrived);
        let calls = Arc::clone(&call_count);
        async move {
            let _ = serve(
                stub_listener,
                stub_tls,
                ServerLimits::default(),
                move |_req, _peer| {
                    let arrived = Arc::clone(&arrived);
                    let calls = Arc::clone(&calls);
                    async move {
                        let idx = calls.fetch_add(1, Ordering::SeqCst);
                        if idx == 0 {
                            return json_response(
                                StatusCode::SERVICE_UNAVAILABLE,
                                b"{\"error\":\"down\"}".to_vec(),
                            );
                        }
                        arrived.notify_one();
                        std::future::pending::<http::Response<Full<Bytes>>>().await
                    }
                },
                async move {
                    stub_stopped.await.ok();
                },
            )
            .await;
        }
    });

    let rp = RelyingParty::new(webauthn::ORIGIN, webauthn::RP_ID).unwrap();
    let api = Arc::new(WriteAuthorityApi::new(
        cluster.deployment.clone(),
        cluster.processor_id.clone(),
        WriteAuthorityConfig {
            approval_desk_address: stub_addr,
            token_service: token_service_id(),
            relying_party: rp,
            task_grant_callers: BTreeSet::from([grant_issuer_id()]),
            write_ceremony_callers: BTreeSet::from([agent()]),
            desk_timeout: DEFAULT_DESK_TIMEOUT,
        },
    ));
    let agent_peer = peer_of(
        cluster.ca.as_ref().unwrap(),
        cluster.agent_id.clone(),
        &cluster.world.clock,
    )
    .await;
    let payload = serde_json::to_vec(&WriteCeremonyRequest {
        route: ROUTE.to_owned(),
        subject_token: cluster.root.compact_jws.clone(),
        body: String::from_utf8(cluster.body.clone()).unwrap(),
        preview_digest: cluster.preview_digest.to_prefixed(),
        preview_summary: Some(cluster.preview_summary.clone()),
        proof: cluster.proof.clone(),
    })
    .unwrap();
    let build_req = |body_bytes: Vec<u8>| {
        Request::builder()
            .method(Method::POST)
            .uri("/v1/write-ceremonies")
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .body(Full::new(Bytes::from(body_bytes)))
            .unwrap()
    };

    // 1. Desk 503 releases the RAII reservation cleanly (running on current_thread
    //    runtime also proves synchronous assessment executes off the Tokio worker).
    let resp = api.handle(build_req(payload.clone()), &agent_peer).await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(api.pending_count(), 0);

    // 2. Cancelling an in-flight open request while awaiting the Approval Desk
    //    releases the RAII reservation on Drop.
    let api_in_flight = Arc::clone(&api);
    let peer_in_flight = Arc::clone(&agent_peer);
    let req_in_flight = build_req(payload);
    let handle =
        tokio::spawn(async move { api_in_flight.handle(req_in_flight, &peer_in_flight).await });
    second_arrived.notified().await;
    assert_eq!(api.pending_count(), 1);
    handle.abort();
    drop(handle.await);
    assert_eq!(
        api.pending_count(),
        0,
        "cancelling an in-flight ceremony open must drop its capacity reservation"
    );

    stub_stop.send(()).ok();
    drop(tokio::time::timeout(GENEROUS, stub_task).await);
    Box::pin(cluster.stop()).await;
}

fn make_forged_jwk_proof(
    attacker_key: &SigningKey,
    victim_leaf: &CertificateDer<'_>,
    target: &ResourceUri,
    body: &[u8],
    presented_token: &str,
    now: tatarus_core::UnixMillis,
) -> String {
    let jwk: serde_json::Value = serde_json::from_str(&attacker_key.public_key().to_jwk()).unwrap();
    let leaf_thumbprint = sha256(victim_leaf.as_ref());
    let header = serde_json::to_vec(&serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": jwk,
        "x5t#S256": b64url_encode(leaf_thumbprint.as_bytes()),
    }))
    .unwrap();
    let payload = serde_json::to_vec(&serde_json::json!({
        "htu": target.as_str(),
        "htm": "POST",
        "ath": b64url_encode(sha256(presented_token.as_bytes()).as_bytes()),
        "body_hash": b64url_encode(sha256(body).as_bytes()),
        "iat": now.as_secs(),
        "jti": tatarus_core::Jti::from_random([0x7a; 16]),
    }))
    .unwrap();
    tatarus_crypto::jws::sign_compact(&header, &payload, attacker_key).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ceremony_quotas_forged_jwk_pinning_and_nondestructive_staging_rollback() {
    let mut cluster = MultiServiceCluster::start().await;

    let issuer_client = MtlsClient::new(cluster.grant_issuer_id.clone());
    let grant_payload = canonical_bytes_of(cluster.grant.record()).unwrap();
    let (status, _) = post_json(
        &issuer_client,
        &cluster.write_dest,
        "/v1/task-grants",
        &grant_payload,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let agent_client = MtlsClient::new(cluster.agent_id.clone());
    let target = ResourceUri::parse(CONNECTOR_RESOURCE).unwrap();
    let attacker_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();

    // 1. Forged-JWK proof at open (signed by an ephemeral attacker key with
    //    `x5t#S256` claiming the agent's leaf SVID thumbprint) MUST be rejected
    //    400 invalid_proof BEFORE registering a ticket on tokend:8444.
    let forged_open_proof = make_forged_jwk_proof(
        &attacker_key,
        &cluster.agent_leaf,
        &target,
        &cluster.body,
        &cluster.root.compact_jws,
        cluster.world.clock.now(),
    );
    let bad_open = WriteCeremonyRequest {
        route: ROUTE.to_owned(),
        subject_token: cluster.root.compact_jws.clone(),
        body: String::from_utf8(cluster.body.clone()).unwrap(),
        preview_digest: cluster.preview_digest.to_prefixed(),
        preview_summary: Some(cluster.preview_summary.clone()),
        proof: forged_open_proof,
    };
    let (status, err_bytes) = post_json(
        &agent_client,
        &cluster.write_dest,
        "/v1/write-ceremonies",
        &serde_json::to_vec(&bad_open).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<ErrorResponse>(&err_bytes)
            .unwrap()
            .error,
        "invalid_proof"
    );
    assert_eq!(cluster.desk.held(), 0);
    assert!(cluster.delivered_notices.lock().unwrap().is_empty());

    // 2. Open genuine ceremony 1, then verify a duplicate open for the identical
    //    `(txn, actor, body)` is suppressed with 409 ceremony_already_pending
    //    without sending a second notification.
    let valid_open = WriteCeremonyRequest {
        route: ROUTE.to_owned(),
        subject_token: cluster.root.compact_jws.clone(),
        body: String::from_utf8(cluster.body.clone()).unwrap(),
        preview_digest: cluster.preview_digest.to_prefixed(),
        preview_summary: Some(cluster.preview_summary.clone()),
        proof: String::new(),
    };
    let open_bytes = serde_json::to_vec(&valid_open).unwrap();
    let (status, resp_bytes) = post_json(
        &agent_client,
        &cluster.write_dest,
        "/v1/write-ceremonies",
        &open_bytes,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let opened_1: WriteCeremonyResponse = serde_json::from_slice(&resp_bytes).unwrap();
    assert_eq!(cluster.delivered_notices.lock().unwrap().len(), 1);

    let (dup_status, dup_bytes) = post_json(
        &agent_client,
        &cluster.write_dest,
        "/v1/write-ceremonies",
        &open_bytes,
    )
    .await;
    assert_eq!(dup_status, StatusCode::CONFLICT);
    assert_eq!(
        serde_json::from_slice::<ErrorResponse>(&dup_bytes)
            .unwrap()
            .error,
        "ceremony_already_pending"
    );
    assert_eq!(
        cluster.delivered_notices.lock().unwrap().len(),
        1,
        "duplicate pending ceremony must not flood human approvers"
    );

    // 3. Approve ceremony 1 via WebAuthn, then attempt `/commit` with a
    //    forged-JWK proof: MUST fail closed 400 invalid_proof WITHOUT consuming
    //    the approved pending ceremony!
    approve_ticket_via_remote_desk(&cluster, &opened_1, 2).await;
    let commit_1 = format!("/v1/write-ceremonies/{}/commit", opened_1.ticket_id);
    let forged_commit_proof = make_forged_jwk_proof(
        &attacker_key,
        &cluster.agent_leaf,
        &target,
        &cluster.body,
        &cluster.root.compact_jws,
        cluster.world.clock.now(),
    );
    let (status, err_bytes) = post_json(
        &agent_client,
        &cluster.write_dest,
        &commit_1,
        &serde_json::to_vec(&CommitWriteRequest {
            proof: Some(forged_commit_proof),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<ErrorResponse>(&err_bytes)
            .unwrap()
            .error,
        "invalid_proof"
    );
    assert_eq!(
        cluster.write_api.pending_count(),
        1,
        "forged-JWK proof must never burn an approved ceremony"
    );

    // Genuine SVID-signed proof commits ceremony 1 (`Authority.writes` now holds
    // `(txn, actor, sha256(body))`).
    let genuine_proof_1 = sign(
        &cluster.agent_key,
        &cluster.agent_leaf,
        &ExchangeRequest::new(
            &target,
            &Method::POST,
            &cluster.body,
            &cluster.root.compact_jws,
        )
        .unwrap(),
        cluster.world.clock.now(),
    )
    .unwrap();
    let (status, _) = post_json(
        &agent_client,
        &cluster.write_dest,
        &commit_1,
        &serde_json::to_vec(&CommitWriteRequest {
            proof: Some(genuine_proof_1),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cluster.write_api.pending_count(), 0);

    // 4. Non-destructive staging rollback: open + WebAuthn-approve ceremony 2
    //    for the same `(txn, actor, body)` while ceremony 1's staged write is
    //    still unconsumed in `Authority.writes`. `/commit` returns 409
    //    staging_refused AND preserves ceremony 2 in `pending` so the human
    //    approval is not lost; once ceremony 1 dispatches, retrying `/commit`
    //    on ceremony 2 succeeds!
    let (status, resp_bytes) = post_json(
        &agent_client,
        &cluster.write_dest,
        "/v1/write-ceremonies",
        &open_bytes,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let opened_2: WriteCeremonyResponse = serde_json::from_slice(&resp_bytes).unwrap();
    approve_ticket_via_remote_desk(&cluster, &opened_2, 3).await;

    let commit_2 = format!("/v1/write-ceremonies/{}/commit", opened_2.ticket_id);
    let genuine_proof_2 = sign(
        &cluster.agent_key,
        &cluster.agent_leaf,
        &ExchangeRequest::new(
            &target,
            &Method::POST,
            &cluster.body,
            &cluster.root.compact_jws,
        )
        .unwrap(),
        cluster.world.clock.now(),
    )
    .unwrap();
    let (status, err_bytes) = post_json(
        &agent_client,
        &cluster.write_dest,
        &commit_2,
        &serde_json::to_vec(&CommitWriteRequest {
            proof: Some(genuine_proof_2),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        serde_json::from_slice::<ErrorResponse>(&err_bytes)
            .unwrap()
            .error,
        "staging_refused"
    );
    assert_eq!(
        cluster.write_api.pending_count(),
        1,
        "duplicate-key staging refusal must preserve the approved ceremony for retry"
    );

    // Consume ceremony 1's staged write via Envoy -> tokend -> Connector.
    let ca = cluster.ca.take().unwrap();
    let peer = peer_of(&ca, cluster.processor_id.clone(), &cluster.world.clock).await;
    let harness = Harness::start_gateway_as(
        cluster.deployment.clone(),
        ca,
        cluster.world.clock.clone(),
        cluster.processor_id.clone(),
        |s| s,
    )
    .await;
    let mut envoy = harness.envoy().await;
    let (stream, reply) = submit_body(
        &mut envoy,
        &cluster.world,
        &cluster.root.compact_jws,
        &cluster.body,
    )
    .await;
    let (forwarded_body, minted_token) = forwarded(reply);
    let conn_resp = cluster
        .connector
        .handle(connector_request(&forwarded_body, &minted_token), &peer)
        .await;
    assert_eq!(conn_resp.status(), StatusCode::OK);
    let conn_bytes = conn_resp.into_body().collect().await.unwrap().to_bytes();
    answer_with(stream, &conn_bytes).await;
    harness.stop().await;

    // Retrying `/commit` on ceremony 2 (using the preserved `effective_proof`)
    // now succeeds cleanly!
    let (status, ok_bytes) = post_json(&agent_client, &cluster.write_dest, &commit_2, b"").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&ok_bytes)
    );
    assert_eq!(cluster.write_api.pending_count(), 0);

    // 5. Per-`txn` pending ceremony quota (`tatarus_core::limits::approval::PENDING_PER_TREE`):
    //    install a Cedar hold engine without the single-request annotation pin,
    //    open `PENDING_PER_TREE` distinct write ceremonies on the same `txn`, and confirm
    //    the next one is rate-limited with 429 caller_ceremony_quota_exceeded.
    let hold_policy = format!(
        r#"{TEAM_POLICY}
@id("approve-annotation")
@effect("require_approval")
@approvers("self")
forbid (principal, action == Tatarus::Action::"tools/call", resource)
when {{ resource.name == "annotate_record" }}
unless {{ context.approved_rules.contains("{CEDAR_HOLD_RULE}") }};
"#
    );
    let store = World::policy_store_with_team(&cluster.registry, &hold_policy);
    cluster
        .deployment
        .replace_engine(tatarus_engine::DecisionEngine::new(
            store,
            tatarus_engine::BudgetLedger::new(tatarus_engine::BudgetPolicy::default()),
        ));
    let notices_before = cluster.delivered_notices.lock().unwrap().len();
    let per_tree_limit = usize::try_from(tatarus_core::limits::approval::PENDING_PER_TREE).unwrap();
    for idx in 0..per_tree_limit {
        let distinct_body = canonical_bytes_of(&serde_json::json!({
            "id": 10 + idx,
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {
                "name": WRITE.name(),
                "arguments": {
                    "record_id": RECORD,
                    "note": format!("quota-note-{idx}"),
                    "idempotency_key": format!("k-quota-{idx}"),
                }
            }
        }))
        .unwrap();
        let req_n = WriteCeremonyRequest {
            route: ROUTE.to_owned(),
            subject_token: cluster.root.compact_jws.clone(),
            body: String::from_utf8(distinct_body).unwrap(),
            preview_digest: cluster.preview_digest.to_prefixed(),
            preview_summary: None,
            proof: String::new(),
        };
        let (st, _) = post_json(
            &agent_client,
            &cluster.write_dest,
            "/v1/write-ceremonies",
            &serde_json::to_vec(&req_n).unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
    }
    assert_eq!(cluster.write_api.pending_count(), per_tree_limit);

    let over_quota_body = canonical_bytes_of(&serde_json::json!({
        "id": 99,
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {
            "name": WRITE.name(),
            "arguments": {
                "record_id": RECORD,
                "note": "quota-note-over",
                "idempotency_key": "k-quota-over",
            }
        }
    }))
    .unwrap();
    let req_over = WriteCeremonyRequest {
        route: ROUTE.to_owned(),
        subject_token: cluster.root.compact_jws.clone(),
        body: String::from_utf8(over_quota_body).unwrap(),
        preview_digest: cluster.preview_digest.to_prefixed(),
        preview_summary: None,
        proof: String::new(),
    };
    let (st_over, bytes_over) = post_json(
        &agent_client,
        &cluster.write_dest,
        "/v1/write-ceremonies",
        &serde_json::to_vec(&req_over).unwrap(),
    )
    .await;
    assert_eq!(st_over, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        serde_json::from_slice::<ErrorResponse>(&bytes_over)
            .unwrap()
            .error,
        "caller_ceremony_quota_exceeded"
    );
    assert_eq!(cluster.write_api.pending_count(), per_tree_limit);
    assert_eq!(
        cluster.delivered_notices.lock().unwrap().len(),
        notices_before + per_tree_limit,
        "ceremony over per-txn quota must never register or notify on tokend:8444"
    );

    Box::pin(cluster.stop()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_rule_sod_and_case_folding_enforced_at_commit() {
    let cluster = MultiServiceCluster::start().await;

    // Enroll two independent group approvers (`person:bob`, `person:carol`) plus
    // requester (`person:requester`) and agent owner (`person:owner-1`), and
    // configure two distinct group-approval Cedar rules on `annotate_record`.
    let bob_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let carol_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let cred = |seed: u8, key: &SigningKey| Credential {
        credential_id: CredentialId::parse(&b64url_encode(&[seed; 16])).unwrap(),
        public_key: key.public_key(),
        rp_id: webauthn::RP_ID.to_owned(),
        enrolled_at: NOW,
    };
    let group_name = tatarus_core::GroupName::parse("finance-approvers").unwrap();
    let rota_name = tatarus_core::GroupName::parse("finance-oncall").unwrap();
    let bob = PersonId::parse("person:bob").unwrap();
    let carol = PersonId::parse("person:carol").unwrap();
    let requester = PersonId::parse("person:requester").unwrap();
    let owner = PersonId::parse("person:owner-1").unwrap();

    let mut file = registry_file(&cluster.world, &cluster.approver_key)
        .with_approver(ApproverEntry {
            person: bob.clone(),
            user: Some(UserHandle::from_bytes([0x21; 8])),
            credentials: vec![cred(11, &bob_key)],
            revoked: false,
        })
        .with_approver(ApproverEntry {
            person: carol.clone(),
            user: Some(UserHandle::from_bytes([0x22; 8])),
            credentials: vec![cred(12, &carol_key)],
            revoked: false,
        })
        .with_group(tatarus_registry::GroupEntry {
            name: group_name.clone(),
            members: vec![requester.clone(), owner.clone(), bob.clone(), carol.clone()],
        })
        .with_rota(tatarus_registry::RotaEntry {
            name: rota_name.clone(),
            schedule: tatarus_registry::RotaSchedule::AlwaysOn(vec![
                requester.clone(),
                owner.clone(),
                bob.clone(),
                carol.clone(),
            ]),
        });
    file.version = 3;
    cluster.world.reload_registry(&cluster.deployment, &file);
    let reg_dir = private_dir();
    let guard = VersionGuard::open(&reg_dir.path().join("v.json")).unwrap();
    let updated_reg = Registry::load(
        &cluster.world.signed_registry(&file),
        &cluster.world.roots,
        &guard,
        NOW,
    )
    .unwrap();

    let rule_1 = "finance::group-hold-a";
    let rule_2 = "finance::group-hold-b";
    let two_rule_policy = format!(
        r#"{TEAM_POLICY}
@id("group-hold-a")
@effect("require_approval")
@approvers("group:finance-approvers")
@rota("finance-oncall")
forbid (principal, action == Tatarus::Action::"tools/call", resource)
when {{ resource.name == "annotate_record" }}
unless {{ context.approved_rules.contains("{rule_1}") }};

@id("group-hold-b")
@effect("require_approval")
@approvers("group:finance-approvers")
@rota("finance-oncall")
forbid (principal, action == Tatarus::Action::"tools/call", resource)
when {{ resource.name == "annotate_record" }}
unless {{ context.approved_rules.contains("{rule_2}") }};
"#
    );
    let grant_dir = private_dir();
    cluster.deployment.replace_engine(
        tatarus_engine::DecisionEngine::new(
            World::policy_store_with_team(&updated_reg, &two_rule_policy),
            tatarus_engine::BudgetLedger::new(tatarus_engine::BudgetPolicy::default()),
        )
        .with_grant_counter(Arc::new(tatarus_engine::GrantJournal::new(
            grant_dir.path(),
        ))),
    );

    // Stub Approval Desk delegates `POST /v1/tickets` to `LocalDesk` so exact
    // `H` is computed with the generated `ticket_nonce`, while allowing
    // `GET /v1/tickets/{id}` to simulate a faulty/compromised desk returning
    // SoD-violating approvals.
    let desk_approvals: Arc<Mutex<Vec<tatarus_approval_verifier::wire::ApprovalWire>>> =
        Arc::new(Mutex::new(Vec::new()));
    let rp = RelyingParty::new(webauthn::ORIGIN, webauthn::RP_ID).unwrap();
    let (grant_v3, _) = sign_owner_task_grant(
        &updated_reg,
        &cluster.root,
        &cluster.approver_key,
        &from_serde_json(&serde_json::json!({
            "record_id": RECORD,
            "note": "approved-via-deployed-control-plane",
            "idempotency_key": "k-deployed-1",
        }))
        .unwrap(),
        1,
    );
    let local_for_intake = Arc::new(LocalDesk::new(
        updated_reg,
        rp.clone(),
        Secret::new(&[0x5a_u8; 32]),
        cluster.world.clock.clone(),
        DeskLimits::default(),
    ));
    struct OkNotifier;
    impl tatarus_approval_verifier::Notifier for OkNotifier {
        fn notify(
            &self,
            _notices: &[tatarus_approval_verifier::Notice],
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<(), tatarus_approval_verifier::NotifyError>>
                    + Send
                    + '_,
            >,
        > {
            Box::pin(async { Ok(()) })
        }
    }
    let real_intake_api = Arc::new(DeskApi::new(
        local_for_intake.clone(),
        Arc::new(OkNotifier),
        BTreeSet::from([engine()]),
        BTreeSet::from([verifier_id()]),
    ));
    let stub_tls = server_config(
        cluster.tokend_id.clone(),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([domain()]),
            require_pod_uid: true,
        },
    )
    .unwrap();
    let stub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stub_addr = Address::new("127.0.0.1", stub_listener.local_addr().unwrap().port()).unwrap();
    let (stub_stop, stub_stopped) = oneshot::channel::<()>();
    let stub_task = tokio::spawn({
        let approvals_ref = Arc::clone(&desk_approvals);
        let intake_api = Arc::clone(&real_intake_api);
        let local_ref = Arc::clone(&local_for_intake);
        async move {
            let _ = serve(
                stub_listener,
                stub_tls,
                ServerLimits::default(),
                move |req, peer| {
                    let approvals_ref = Arc::clone(&approvals_ref);
                    let intake_api = Arc::clone(&intake_api);
                    let local_ref = Arc::clone(&local_ref);
                    async move {
                        if req.method() == Method::POST {
                            return intake_api.handle(req, &peer).await;
                        }
                        let tid_str = req.uri().path().rsplit('/').next().unwrap().to_owned();
                        let tid = TicketId::parse(&tid_str).unwrap();
                        let real_status = local_ref.status(&tid).unwrap();
                        let forged_status = tatarus_approval_verifier::wire::TicketStatus {
                            ticket_id: tid_str,
                            state: tatarus_approval_verifier::wire::StateWire::Approved,
                            h: real_status.h,
                            approvals: approvals_ref.lock().unwrap().clone(),
                            wrong_code_attempts: real_status.wrong_code_attempts,
                            spc_used: real_status.spc_used,
                        };
                        json_response(StatusCode::OK, serde_json::to_vec(&forged_status).unwrap())
                    }
                },
                async move {
                    stub_stopped.await.ok();
                },
            )
            .await;
        }
    });

    let api = Arc::new(WriteAuthorityApi::new(
        cluster.deployment.clone(),
        cluster.processor_id.clone(),
        WriteAuthorityConfig {
            approval_desk_address: stub_addr,
            token_service: token_service_id(),
            relying_party: rp,
            task_grant_callers: BTreeSet::from([grant_issuer_id()]),
            write_ceremony_callers: BTreeSet::from([agent()]),
            desk_timeout: DEFAULT_DESK_TIMEOUT,
        },
    ));
    let issuer_peer = peer_of(
        cluster.ca.as_ref().unwrap(),
        cluster.grant_issuer_id.clone(),
        &cluster.world.clock,
    )
    .await;
    let grant_resp = api
        .handle(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/task-grants")
                .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
                .body(Full::new(Bytes::from(
                    canonical_bytes_of(grant_v3.record()).unwrap(),
                )))
                .unwrap(),
            &issuer_peer,
        )
        .await;
    assert_eq!(grant_resp.status(), StatusCode::CREATED);

    let agent_peer = peer_of(
        cluster.ca.as_ref().unwrap(),
        cluster.agent_id.clone(),
        &cluster.world.clock,
    )
    .await;

    let open_payload = serde_json::to_vec(&WriteCeremonyRequest {
        route: ROUTE.to_owned(),
        subject_token: cluster.root.compact_jws.clone(),
        body: String::from_utf8(cluster.body.clone()).unwrap(),
        preview_digest: cluster.preview_digest.to_prefixed(),
        preview_summary: None,
        proof: cluster.proof.clone(),
    })
    .unwrap();
    let open_resp = api
        .handle(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/write-ceremonies")
                .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
                .body(Full::new(Bytes::from(open_payload)))
                .unwrap(),
            &agent_peer,
        )
        .await;
    assert_eq!(open_resp.status(), StatusCode::CREATED);
    let open_bytes = open_resp.into_body().collect().await.unwrap().to_bytes();
    let opened: WriteCeremonyResponse = serde_json::from_slice(&open_bytes).unwrap();
    let self_rule = "platform::outside-task-needs-approval";
    assert_eq!(
        opened.holding_rules,
        vec![rule_1.to_owned(), rule_2.to_owned(), self_rule.to_owned()]
    );

    let aw = |rule: &str, person: &str| tatarus_approval_verifier::wire::ApprovalWire {
        rule: rule.to_owned(),
        person: person.to_owned(),
        credential_id: "cred".to_owned(),
        approved_at: NOW,
        fast_decision: false,
    };
    let commit_uri = format!("/v1/write-ceremonies/{}/commit", opened.ticket_id);
    let try_commit = |records: Vec<tatarus_approval_verifier::wire::ApprovalWire>| {
        *desk_approvals.lock().unwrap() = records;
        let api_ref = Arc::clone(&api);
        let peer_ref = Arc::clone(&agent_peer);
        let uri = commit_uri.clone();
        async move {
            api_ref
                .handle(
                    Request::builder()
                        .method(Method::POST)
                        .uri(&uri)
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                    &peer_ref,
                )
                .await
                .status()
        }
    };

    // (a) Same person (`person:bob`) across two distinct rules violates
    //     `distinct_person_across_rules: true` -> 502 BAD_GATEWAY!
    assert_eq!(
        try_commit(vec![
            aw(rule_1, "person:bob"),
            aw(rule_2, "person:bob"),
            aw(self_rule, "person:requester"),
        ])
        .await,
        StatusCode::BAD_GATEWAY
    );
    // (b) Case-folded alias (`person:bob` + `person:BOB`) across rules -> 502!
    assert_eq!(
        try_commit(vec![
            aw(rule_1, "person:bob"),
            aw(rule_2, "person:BOB"),
            aw(self_rule, "person:requester"),
        ])
        .await,
        StatusCode::BAD_GATEWAY
    );
    // (c) Requester (`person:requester`, linked to `sub`) on group hold -> 502!
    assert_eq!(
        try_commit(vec![
            aw(rule_1, "person:requester"),
            aw(rule_2, "person:bob"),
            aw(self_rule, "person:requester"),
        ])
        .await,
        StatusCode::BAD_GATEWAY
    );
    // (d) Agent owner (`person:owner-1`, owner of `actor_chain`) on group hold -> 502!
    assert_eq!(
        try_commit(vec![
            aw(rule_1, "person:owner-1"),
            aw(rule_2, "person:bob"),
            aw(self_rule, "person:requester"),
        ])
        .await,
        StatusCode::BAD_GATEWAY
    );
    // (e) Non-requester (`person:bob`) on `SelfUser` hold -> 502!
    assert_eq!(
        try_commit(vec![
            aw(rule_1, "person:bob"),
            aw(rule_2, "person:carol"),
            aw(self_rule, "person:bob"),
        ])
        .await,
        StatusCode::BAD_GATEWAY
    );
    // (f) Unexpected rule in desk approvals fails closed -> 502!
    assert_eq!(
        try_commit(vec![
            aw(rule_1, "person:bob"),
            aw(rule_2, "person:carol"),
            aw(self_rule, "person:requester"),
            aw("finance::unexpected", "person:bob"),
        ])
        .await,
        StatusCode::BAD_GATEWAY
    );
    // (g) Three distinct eligible people (`person:bob`, `person:carol`, `person:requester`) -> 200 OK!
    assert_eq!(
        try_commit(vec![
            aw(rule_1, "person:bob"),
            aw(rule_2, "person:carol"),
            aw(self_rule, "person:requester"),
        ])
        .await,
        StatusCode::OK
    );

    stub_stop.send(()).ok();
    drop(tokio::time::timeout(GENEROUS, stub_task).await);
    Box::pin(cluster.stop()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn write_control_enforces_per_caller_rate_limits_and_per_tree_pending_cap() {
    let cluster = MultiServiceCluster::start().await;

    // Spin up a write-control API instance with tight per-caller grant rate
    // limit (2/min) and two distinct allowed grant callers to verify isolation.
    let rp = RelyingParty::new(webauthn::ORIGIN, webauthn::RP_ID).unwrap();
    let desk_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let desk_addr = Address::new("127.0.0.1", desk_listener.local_addr().unwrap().port()).unwrap();
    let desk_tls = server_config(
        cluster.tokend_id.clone(),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([domain()]),
            require_pod_uid: true,
        },
    )
    .unwrap();
    let (desk_stop, desk_stopped) = oneshot::channel::<()>();
    let desk_task = tokio::spawn({
        let api = Arc::clone(&cluster.desk_api);
        async move {
            let _ = serve(
                desk_listener,
                desk_tls,
                ServerLimits::default(),
                move |req, peer| {
                    let api = Arc::clone(&api);
                    async move { api.handle(req, &peer).await }
                },
                async move {
                    desk_stopped.await.ok();
                },
            )
            .await;
        }
    });

    let limited_api = Arc::new(
        WriteAuthorityApi::new(
            cluster.deployment.clone(),
            cluster.processor_id.clone(),
            WriteAuthorityConfig {
                approval_desk_address: desk_addr,
                token_service: token_service_id(),
                relying_party: rp,
                task_grant_callers: BTreeSet::from([grant_issuer_id(), verifier_id()]),
                write_ceremony_callers: BTreeSet::from([agent()]),
                desk_timeout: DEFAULT_DESK_TIMEOUT,
            },
        )
        .with_rate_limits(WriteControlRateLimits {
            task_grants_per_minute: 2,
            open_ceremonies_per_minute: 20,
            commits_per_minute: 20,
        }),
    );
    let limited_tls = server_config(
        cluster.processor_id.clone(),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([domain()]),
            require_pod_uid: true,
        },
    )
    .unwrap();
    let limited_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let limited_addr =
        Address::new("127.0.0.1", limited_listener.local_addr().unwrap().port()).unwrap();
    let (limited_stop, limited_stopped) = oneshot::channel::<()>();
    let limited_task = tokio::spawn({
        let api = Arc::clone(&limited_api);
        async move {
            let _ = serve(
                limited_listener,
                limited_tls,
                ServerLimits::default(),
                move |req, peer| {
                    let api = Arc::clone(&api);
                    async move { api.handle(req, &peer).await }
                },
                async move {
                    limited_stopped.await.ok();
                },
            )
            .await;
        }
    });
    let limited_dest = Destination {
        address: limited_addr,
        expected: ExpectedServer::Exact(engine()),
    };

    let issuer_client = MtlsClient::new(cluster.grant_issuer_id.clone());
    let second_issuer_client = MtlsClient::new(cluster.verifier_id.clone());
    let agent_client = MtlsClient::new(cluster.agent_id.clone());
    let grant_payload = canonical_bytes_of(cluster.grant.record()).unwrap();

    // 1. First two grant calls from `grant_issuer_id` succeed (201, then idempotent 200).
    let (status, _) = post_json(
        &issuer_client,
        &limited_dest,
        "/v1/task-grants",
        &grant_payload,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = post_json(
        &issuer_client,
        &limited_dest,
        "/v1/task-grants",
        &grant_payload,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Third call within the same minute returns 429 rate_limited + Retry-After header.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/task-grants")
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .body(Full::new(Bytes::from(grant_payload.clone())))
        .unwrap();
    let resp = issuer_client
        .send_until(
            &limited_dest,
            req,
            tokio::time::Instant::now().checked_add(GENEROUS).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry_after: u64 = resp
        .headers()
        .get(http::header::RETRY_AFTER)
        .expect("Retry-After header")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(retry_after >= 1);
    let err_bytes = read_limited(resp.into_body(), 64 * 1024).await.unwrap();
    let err: ErrorResponse = serde_json::from_slice(&err_bytes).unwrap();
    assert_eq!(err.error, "rate_limited");

    // Distinct allowed caller has an isolated quota and succeeds immediately.
    let (status, _) = post_json(
        &second_issuer_client,
        &limited_dest,
        "/v1/task-grants",
        &grant_payload,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 2. Identical pending ceremony open is suppressed with 409
    //    ceremony_already_pending without consuming a second pending slot
    //    (distinct-body `PENDING_PER_TREE` = 3 quota is enforced in
    //    `ceremony_quotas_forged_jwk_pinning_and_nondestructive_staging_rollback`).
    let open_payload = serde_json::to_vec(&WriteCeremonyRequest {
        route: ROUTE.to_owned(),
        subject_token: cluster.root.compact_jws.clone(),
        body: String::from_utf8(cluster.body.clone()).unwrap(),
        preview_digest: cluster.preview_digest.to_prefixed(),
        preview_summary: Some(cluster.preview_summary.clone()),
        proof: cluster.proof.clone(),
    })
    .unwrap();
    let (status, _) = post_json(
        &agent_client,
        &limited_dest,
        "/v1/write-ceremonies",
        &open_payload,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, err_bytes) = post_json(
        &agent_client,
        &limited_dest,
        "/v1/write-ceremonies",
        &open_payload,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let err: ErrorResponse = serde_json::from_slice(&err_bytes).unwrap();
    assert_eq!(err.error, "ceremony_already_pending");
    assert_eq!(limited_api.pending_count(), 1);

    limited_stop.send(()).ok();
    desk_stop.send(()).ok();
    drop(tokio::time::timeout(GENEROUS, limited_task).await);
    drop(tokio::time::timeout(GENEROUS, desk_task).await);
    Box::pin(cluster.stop()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authority_enforces_per_actor_task_grant_quota_without_starving_peers() {
    let cluster = MultiServiceCluster::start().await;

    // Register a second agent in Registry v3 so we can verify one noisy actor
    // hitting `MAX_GRANTS_PER_ACTOR` (256) never starves another actor.
    let mut file_v3 = registry_file(&cluster.world, &cluster.approver_key);
    file_v3.version = 3;
    let mut peer_agent = file_v3.agents[0].clone();
    peer_agent.name = BackendName::parse("other-agent").unwrap();
    peer_agent.spiffe_id = other_agent_id();
    peer_agent.resource = ResourceUri::parse("https://agents.eval.example/other-agent").unwrap();
    file_v3 = file_v3.with_agent(peer_agent);
    let reg_dir = private_dir();
    let guard = VersionGuard::open(&reg_dir.path().join("v3-versions.json")).unwrap();
    let reg_v3 = Registry::load(
        &cluster.world.signed_registry(&file_v3),
        &cluster.world.roots,
        &guard,
        NOW,
    )
    .unwrap();
    cluster.world.reload_registry(&cluster.deployment, &file_v3);

    let entry = reg_v3
        .approver_by_person(&PersonId::parse("person:requester").unwrap())
        .unwrap();
    let credential_id = entry.credentials[0].credential_id.as_str();
    let rp = RelyingParty::new(webauthn::ORIGIN, webauthn::RP_ID).unwrap();
    let backend = BackendName::parse(CONNECTOR_NAME).unwrap();
    let tool = ToolName::parse(WRITE.name()).unwrap();
    let clause = vec![GrantClause {
        selector: GrantSelector::Tool { backend, tool },
        argument: "record_id".to_owned(),
        bound: GrantBound::Equals(format!("\"{RECORD}\"")),
    }];

    let mint_grant = |actor: SpiffeId, idx: u32| {
        let mut raw_txn = [0_u8; 16];
        raw_txn[12..16].copy_from_slice(&idx.to_be_bytes());
        let txn = Txn::from_random(raw_txn);
        let owner = OwnerGrantTicket::open(
            &reg_v3,
            txn,
            cluster.root.claims.sub.clone(),
            actor,
            NOW,
            NOW.plus(common::HOUR),
            clause.clone(),
        )
        .unwrap();
        let (challenge, digest) = owner.challenge();
        let assertion = webauthn::build_es256_assertion(
            &rp,
            &cluster.approver_key,
            &challenge,
            &digest,
            0x05,
            idx,
        );
        owner
            .approve(
                &reg_v3,
                &rp,
                &AssertionResponse {
                    credential_id,
                    authenticator_data: &assertion.auth_data,
                    client_data_json: &assertion.client_data_json,
                    signature: &assertion.signature_der,
                },
                idx.saturating_sub(1),
                NOW,
            )
            .unwrap()
            .0
    };

    for idx in 1..=256_u32 {
        assert!(
            cluster
                .deployment
                .install_task_grant(mint_grant(agent(), idx)),
            "grant {idx} for primary agent should succeed within per-actor quota"
        );
    }
    assert!(
        !cluster
            .deployment
            .install_task_grant(mint_grant(agent(), 257)),
        "257th live grant for the same actor must be refused"
    );
    assert!(
        cluster
            .deployment
            .install_task_grant(mint_grant(other_agent_id(), 258)),
        "peer actor must still be able to install grants when another actor hits its quota"
    );

    Box::pin(cluster.stop()).await;
}

async fn stage_approved_write(cluster: &MultiServiceCluster) {
    let issuer_client = MtlsClient::new(cluster.grant_issuer_id.clone());
    let (status, _) = post_json(
        &issuer_client,
        &cluster.write_dest,
        "/v1/task-grants",
        &canonical_bytes_of(cluster.grant.record()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let agent_client = MtlsClient::new(cluster.agent_id.clone());
    let open_req = WriteCeremonyRequest {
        route: ROUTE.to_owned(),
        subject_token: cluster.root.compact_jws.clone(),
        body: String::from_utf8(cluster.body.clone()).unwrap(),
        preview_digest: cluster.preview_digest.to_prefixed(),
        preview_summary: Some(cluster.preview_summary.clone()),
        proof: cluster.proof.clone(),
    };
    let (status, resp_bytes) = post_json(
        &agent_client,
        &cluster.write_dest,
        "/v1/write-ceremonies",
        &serde_json::to_vec(&open_req).unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&resp_bytes)
    );
    let opened: WriteCeremonyResponse = serde_json::from_slice(&resp_bytes).unwrap();
    let ticket_id = TicketId::parse(&opened.ticket_id).unwrap();
    let rule = RuleId::parse(CEDAR_HOLD_RULE).unwrap();
    let challenge = cluster
        .remote_desk
        .challenge(&ticket_id, &rule, CeremonyDecision::Approve)
        .await
        .unwrap();
    let rp = RelyingParty::new(webauthn::ORIGIN, webauthn::RP_ID).unwrap();
    let expected_h = Sha256Digest::from_hex(opened.h.strip_prefix("sha256:").unwrap()).unwrap();
    let assertion = webauthn::build_es256_assertion(
        &rp,
        &cluster.approver_key,
        &decode_challenge_id(&challenge.challenge_id),
        &expected_h,
        0x05,
        2,
    );
    let entry = cluster
        .registry
        .approver_by_person(&PersonId::parse("person:requester").unwrap())
        .unwrap();
    cluster
        .remote_desk
        .submit(
            &ticket_id,
            AssertionSubmission {
                rule: rule.as_str().to_owned(),
                decision: CeremonyDecision::Approve,
                challenge_id: challenge.challenge_id,
                credential_id: entry.credentials[0].credential_id.as_str().to_owned(),
                authenticator_data: b64url_encode(&assertion.auth_data),
                client_data_json: b64url_encode(&assertion.client_data_json),
                signature: b64url_encode(&assertion.signature_der),
                entry_code: None,
                spc_used: false,
            },
        )
        .await
        .unwrap();
    let (status, resp_bytes) = post_json(
        &agent_client,
        &cluster.write_dest,
        &format!("/v1/write-ceremonies/{}/commit", opened.ticket_id),
        b"",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&resp_bytes)
    );
}

fn hold_engine(registry: &Registry) -> tatarus_engine::DecisionEngine {
    let hold_policy = format!(
        r#"{TEAM_POLICY}
@id("approve-annotation")
@effect("require_approval")
@approvers("self")
forbid (principal, action == Tatarus::Action::"tools/call", resource)
when {{ resource.name == "annotate_record" }}
unless {{ context.approved_rules.contains("{CEDAR_HOLD_RULE}") }};
"#
    );
    tatarus_engine::DecisionEngine::new(
        World::policy_store_with_team(registry, &hold_policy),
        tatarus_engine::BudgetLedger::new(tatarus_engine::BudgetPolicy::default()),
    )
}

fn deny_engine(registry: &Registry) -> tatarus_engine::DecisionEngine {
    let deny_policy = format!(
        r#"{TEAM_POLICY}
@id("deny-annotation")
forbid (principal, action == Tatarus::Action::"tools/call", resource)
when {{ resource.name == "annotate_record" }};
"#
    );
    tatarus_engine::DecisionEngine::new(
        World::policy_store_with_team(registry, &deny_policy),
        tatarus_engine::BudgetLedger::new(tatarus_engine::BudgetPolicy::default()),
    )
}

async fn dispatch_refusal_body(
    envoy: &mut EnvoyClient,
    world: &World,
    token: &str,
    body: &[u8],
) -> serde_json::Value {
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
    assert_eq!(
        check.status, 0,
        "ext_authz check must succeed before ext_proc refusal"
    );
    let response = check.message.expect("ext_authz response");
    assert!(
        matches!(response.http_response, Some(HttpResponse::OkResponse(_))),
        "expected OkResponse from ext_authz"
    );
    let tag = tag_of(&response);
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    let _headers = stream.next().await.expect("a headers response");
    stream.send(&request_body(body)).await;
    let reply = stream.next().await.expect("a body response");
    let Some(EnvoyResponse::ImmediateResponse(imm)) = reply.response else {
        panic!(
            "expected ImmediateResponse refusal from ext_proc, got {:?}",
            reply.response
        );
    };
    let body: serde_json::Value = serde_json::from_slice(&imm.body).unwrap();
    assert_eq!(body["error"]["code"], tatarus_core::JSONRPC_REFUSAL);
    assert_eq!(body["error"]["data"]["stage"], "gate5");
    body
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_denied_dispatch_does_not_restore_the_staged_approval() {
    let mut cluster = MultiServiceCluster::start().await;
    stage_approved_write(&cluster).await;
    cluster
        .deployment
        .replace_engine(deny_engine(&cluster.registry));
    let ca = cluster.ca.take().unwrap();
    let harness = Harness::start_gateway_as(
        cluster.deployment.clone(),
        ca,
        cluster.world.clock.clone(),
        cluster.processor_id.clone(),
        |s| s,
    )
    .await;
    let mut envoy = harness.envoy().await;
    let first_body = dispatch_refusal_body(
        &mut envoy,
        &cluster.world,
        &cluster.root.compact_jws,
        &cluster.body,
    )
    .await;
    assert_eq!(first_body["error"]["data"]["reason"], "policy_denied");
    cluster
        .deployment
        .replace_engine(hold_engine(&cluster.registry));
    let second_body = dispatch_refusal_body(
        &mut envoy,
        &cluster.world,
        &cluster.root.compact_jws,
        &cluster.body,
    )
    .await;
    // The gateway supplies no hold ticket. A fresh hold must fail closed
    // as PolicyError at authorization (EvaluationOutput::into_pep_reply).
    assert_eq!(
        second_body["error"]["data"]["reason"], "policy_error",
        "a denied dispatch must leave the staged approval spent"
    );
    harness.stop().await;
    Box::pin(cluster.stop()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_caller_cannot_spend_a_staged_approval() {
    let mut cluster = MultiServiceCluster::start().await;
    stage_approved_write(&cluster).await;
    let ca = cluster.ca.as_ref().unwrap();
    let other = ca
        .issue_workload(
            &other_agent_id(),
            Some(&pod(OTHER_AGENT_POD)),
            common::HOUR,
            NOW,
        )
        .unwrap();
    let other_certificate = tatarus_extproc_server::peer::percent_encode(other.cert_chain_pem());
    let gateway_ca = cluster.ca.take().unwrap();
    let harness = Harness::start_gateway_as(
        cluster.deployment.clone(),
        gateway_ca,
        cluster.world.clock.clone(),
        cluster.processor_id.clone(),
        |s| s,
    )
    .await;
    let mut envoy = harness.envoy().await;
    let headers = World::check_headers(&cluster.root.compact_jws);
    let refs: Vec<(&str, &str)> = headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let check = envoy
        .check(&check_request(Some(other_certificate), Some(ROUTE), &refs))
        .await;
    let refused = check.status != 0
        || !matches!(
            check.message.and_then(|message| message.http_response),
            Some(HttpResponse::OkResponse(_))
        );
    assert!(refused, "another caller must be refused before selection");
    let (stream, reply) = submit_body(
        &mut envoy,
        &cluster.world,
        &cluster.root.compact_jws,
        &cluster.body,
    )
    .await;
    let (forwarded_body, _) = forwarded(reply);
    assert_eq!(forwarded_body, cluster.body);
    drop(stream);
    harness.stop().await;
    Box::pin(cluster.stop()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_rechecks_policy_version_after_approval_desk_roundtrip() {
    let cluster = MultiServiceCluster::start().await;

    let issuer_client = MtlsClient::new(cluster.grant_issuer_id.clone());
    let grant_payload = canonical_bytes_of(cluster.grant.record()).unwrap();
    let (status, _) = post_json(
        &issuer_client,
        &cluster.write_dest,
        "/v1/task-grants",
        &grant_payload,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Stub Approval Desk forwarding directly on the first call (`open`) and
    // pausing the second call (`GET /v1/tickets/{id}` inside `/commit`).
    let status_arrived = Arc::new(Notify::new());
    let status_release = Arc::new(Notify::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let stub_tls = server_config(
        cluster.tokend_id.clone(),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([domain()]),
            require_pod_uid: true,
        },
    )
    .unwrap();
    let stub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stub_addr = Address::new("127.0.0.1", stub_listener.local_addr().unwrap().port()).unwrap();
    let (stub_stop, stub_stopped) = oneshot::channel::<()>();
    let stub_task = tokio::spawn({
        let arrived = Arc::clone(&status_arrived);
        let release = Arc::clone(&status_release);
        let calls = Arc::clone(&calls);
        let real_desk_api = Arc::clone(&cluster.desk_api);
        async move {
            let _ = serve(
                stub_listener,
                stub_tls,
                ServerLimits::default(),
                move |req, peer| {
                    let arrived = Arc::clone(&arrived);
                    let release = Arc::clone(&release);
                    let calls = Arc::clone(&calls);
                    let real_desk_api = Arc::clone(&real_desk_api);
                    async move {
                        let idx = calls.fetch_add(1, Ordering::SeqCst);
                        if idx == 1 {
                            arrived.notify_one();
                            release.notified().await;
                        }
                        real_desk_api.handle(req, &peer).await
                    }
                },
                async move {
                    stub_stopped.await.ok();
                },
            )
            .await;
        }
    });

    let rp = RelyingParty::new(webauthn::ORIGIN, webauthn::RP_ID).unwrap();
    let gated_api = Arc::new(WriteAuthorityApi::new(
        cluster.deployment.clone(),
        cluster.processor_id.clone(),
        WriteAuthorityConfig {
            approval_desk_address: stub_addr,
            token_service: token_service_id(),
            relying_party: rp.clone(),
            task_grant_callers: BTreeSet::from([grant_issuer_id()]),
            write_ceremony_callers: BTreeSet::from([agent()]),
            desk_timeout: DEFAULT_DESK_TIMEOUT,
        },
    ));
    let gated_tls = server_config(
        cluster.processor_id.clone(),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([domain()]),
            require_pod_uid: true,
        },
    )
    .unwrap();
    let gated_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gated_addr =
        Address::new("127.0.0.1", gated_listener.local_addr().unwrap().port()).unwrap();
    let (gated_stop, gated_stopped) = oneshot::channel::<()>();
    let gated_task = tokio::spawn({
        let api = Arc::clone(&gated_api);
        async move {
            let _ = serve(
                gated_listener,
                gated_tls,
                ServerLimits::default(),
                move |req, peer| {
                    let api = Arc::clone(&api);
                    async move { api.handle(req, &peer).await }
                },
                async move {
                    gated_stopped.await.ok();
                },
            )
            .await;
        }
    });
    let gated_dest = Destination {
        address: gated_addr,
        expected: ExpectedServer::Exact(engine()),
    };

    let agent_client = MtlsClient::new(cluster.agent_id.clone());
    let open_bytes = serde_json::to_vec(&WriteCeremonyRequest {
        route: ROUTE.to_owned(),
        subject_token: cluster.root.compact_jws.clone(),
        body: String::from_utf8(cluster.body.clone()).unwrap(),
        preview_digest: cluster.preview_digest.to_prefixed(),
        preview_summary: Some(cluster.preview_summary.clone()),
        proof: cluster.proof.clone(),
    })
    .unwrap();
    let (status, resp_bytes) = post_json(
        &agent_client,
        &gated_dest,
        "/v1/write-ceremonies",
        &open_bytes,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let opened: WriteCeremonyResponse = serde_json::from_slice(&resp_bytes).unwrap();
    let tid = TicketId::parse(&opened.ticket_id).unwrap();

    // Approve the ticket on the desk before committing.
    let rule = RuleId::parse(CEDAR_HOLD_RULE).unwrap();
    let entry = cluster
        .registry
        .approver_by_person(&PersonId::parse("person:requester").unwrap())
        .unwrap()
        .clone();
    let challenge = cluster
        .remote_desk
        .challenge(&tid, &rule, CeremonyDecision::Approve)
        .await
        .unwrap();
    let expected_h = Sha256Digest::from_hex(opened.h.strip_prefix("sha256:").unwrap()).unwrap();
    let assertion = webauthn::build_es256_assertion(
        &rp,
        &cluster.approver_key,
        &decode_challenge_id(&challenge.challenge_id),
        &expected_h,
        0x05,
        2,
    );
    let outcome = cluster
        .remote_desk
        .submit(
            &tid,
            AssertionSubmission {
                rule: rule.as_str().to_owned(),
                decision: CeremonyDecision::Approve,
                challenge_id: challenge.challenge_id,
                credential_id: entry.credentials[0].credential_id.as_str().to_owned(),
                authenticator_data: b64url_encode(&assertion.auth_data),
                client_data_json: b64url_encode(&assertion.client_data_json),
                signature: b64url_encode(&assertion.signature_der),
                entry_code: None,
                spc_used: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome.outcome, OutcomeKind::Approved);

    // Start `/commit` and pause it inside the Approval Desk status poll.
    let commit_path = format!("/v1/write-ceremonies/{}/commit", opened.ticket_id);
    let commit_client = MtlsClient::new(cluster.agent_id.clone());
    let commit_dest = gated_dest.clone();
    let commit_req =
        tokio::spawn(
            async move { post_json(&commit_client, &commit_dest, &commit_path, b"").await },
        );
    status_arrived.notified().await;

    // Bump the active policy store to v2 while `/commit` is waiting on the desk.
    let hold_policy_v2 = format!(
        r#"{TEAM_POLICY}
@id("approve-annotation")
@effect("require_approval")
@approvers("self")
forbid (principal, action == Tatarus::Action::"tools/call", resource)
when {{ resource.name == "annotate_record" }}
unless {{ context.approved_rules.contains("{CEDAR_HOLD_RULE}") }};
"#
    );
    let updated_store =
        World::policy_store_with_team_at_version(&cluster.registry, &hold_policy_v2, 2);
    cluster
        .deployment
        .replace_engine(tatarus_engine::DecisionEngine::new(
            updated_store,
            tatarus_engine::BudgetLedger::new(tatarus_engine::BudgetPolicy::default()),
        ));

    status_release.notify_one();
    let (status, resp_bytes) = commit_req.await.unwrap();
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "{}",
        String::from_utf8_lossy(&resp_bytes)
    );
    let err: ErrorResponse = serde_json::from_slice(&resp_bytes).unwrap();
    assert_eq!(err.error, "stale_policy");
    assert_eq!(gated_api.pending_count(), 0);

    gated_stop.send(()).ok();
    stub_stop.send(()).ok();
    drop(tokio::time::timeout(GENEROUS, gated_task).await);
    drop(tokio::time::timeout(GENEROUS, stub_task).await);
    Box::pin(cluster.stop()).await;
}
