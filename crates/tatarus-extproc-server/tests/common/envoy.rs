//! The server under test, a scripted gateway behind it and a gRPC client
//! that plays Envoy's two filters.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderMap, Request};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use tatarus_core::{
    ActionClass, ActionClasses, BackendName, Clock, Effect, KeyCustody, ManualClock, Namespace,
    OperationId, PodUid, ResourceUri, RouteId, Sha256Digest, SpiffeId, Subject, ToolName,
    TrustDomain, Txn, UnixMillis,
};
use tatarus_devpki::DevCa;
use tatarus_dispatch_record::{
    BackendOutcome, BackendResult, DispatchRecorder, IntentFacts, OutcomeRecord, RecorderConfig,
};
use tatarus_envoy::{
    ExchangeBinding, ExchangedCredential, RouteAudiencePort, TokenExchangePort,
    TokenExchangeRequest,
};
use tatarus_extproc::{FactsSlot, WalIntentPort};
use tatarus_extproc_server::grpc::{
    CONTENT_TYPE_GRPC, GRPC_STATUS, GrpcBody, GrpcLimits, MessageReader, MessageSender,
    streaming_response,
};
use tatarus_extproc_server::proto::{
    AttributeContext, AttributeRequest, CHECK_PATH, CheckRequest, CheckResponse,
    HeaderMap as EnvoyHeaderMap, HeaderValue, HeaderValueOption, HttpBody, HttpHeaders,
    HttpRequest, HttpTrailers, PROCESS_PATH, Peer, ProcessingRequest, ProcessingResponse,
    ProtocolConfiguration, Request as EnvoyRequest, body_send_mode,
};
use tatarus_extproc_server::{
    BackendResponse, CallParts, Gateway, PresentedPeer, ProcessingServer, RequestSink,
    ResponseHooks, RouteSettings, ServerSettings,
};
use tatarus_net::{
    ClientTls, ExpectedServer, IdentitySource, ServerLimits, ServerTlsPolicy, WorkloadIdentity,
    client_config, serve, server_config,
};
use tatarus_pep::{
    AdmissionAnswer, Admitted, Allowed, Call, CallTag, EchoedTag, EngineAnswer, EngineReply,
    Orphan, Port, PortFailure, Ports, Reservation, ResponseAnswer, ResponseReply, RevocationView,
    RouteRules, Target, TargetKind, TokenAnswer, TokenFacts,
};
use tatarus_revocation::Freshness;
use tatarus_wal::statement::BundleVersions;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use super::{DOMAIN, Mode, NOW, Pki, Replicas, engine, spiffe};

/// What the Engine authorises, and so what the server tells Envoy to
/// forward.
pub const CANONICAL_BODY: &[u8] = br#"{"jsonrpc":"2.0","method":"tools/call","id":1}"#;
/// What the caller sends: the same call, spaced differently.
pub const CALLER_BODY: &[u8] = br#"{ "jsonrpc": "2.0", "method": "tools/call", "id": 1 }"#;
/// What the backend answers.
pub const BACKEND_BODY: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#;

pub const ROUTE: &str = "payments-v1";
pub const GENEROUS: Duration = Duration::from_secs(5);

pub fn route() -> RouteId {
    RouteId::parse(ROUTE).unwrap()
}

pub fn agent() -> SpiffeId {
    spiffe("payments", "agent")
}

pub fn envoy() -> SpiffeId {
    spiffe("gateway", "envoy")
}

pub fn server_id() -> SpiffeId {
    engine()
}

pub fn audience() -> ResourceUri {
    ResourceUri::parse("https://payments.tools.corp.example/mcp").unwrap()
}

fn operation() -> OperationId {
    OperationId::from_random([0x33; 16])
}

fn txn() -> Txn {
    Txn::from_random([0x22; 16])
}

fn subject() -> Subject {
    Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap()
}

fn digest(n: u8) -> Sha256Digest {
    Sha256Digest::from_bytes([n; 32])
}

fn refund_tool() -> Target {
    Target {
        audience: Some(audience()),
        kind: TargetKind::Tool,
        classes: ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction])),
        effect: Effect::Destructive,
    }
}

fn facts() -> IntentFacts {
    let platform = Namespace::parse("platform").unwrap();
    IntentFacts {
        txn: txn(),
        sub: subject(),
        actor: agent(),
        backend: BackendName::parse("payments").unwrap(),
        tool: ToolName::parse("pay.refund").unwrap(),
        target: audience(),
        idempotency_key_digest: Some(digest(9)),
        tool_pin: digest(50),
        registry_version: 3,
        task_grant: None,
        policy_bundle_versions: BundleVersions::new(std::iter::once((platform, 4)).collect())
            .unwrap(),
        revocation_seq: 12,
        call_deadline: NOW.plus(Duration::from_secs(60)),
        approval_h: Some(digest(200)),
    }
}

// ---- The scripted gateway -------------------------------------------------

/// What the script makes the gates do.
#[derive(Debug, Clone, Default)]
pub struct Script {
    /// Test-only WAL deadline for ordering the append and stream timeouts.
    pub wal_deadline: Option<Duration>,
    /// The Engine refuses instead of allowing.
    pub engine_refuses: bool,
    /// The Token Service is down.
    pub exchange_down: bool,
    /// The reply does not prove whether the backend acted.
    pub missing_commit_evidence: bool,
    /// Abort the reporting task after it has handed off the record.
    pub fail_notification: bool,
    /// Gate 8 withholds the response.
    pub withhold_response: bool,
    /// Gate 8 releases this body instead of the backend's.
    pub release_body: Option<Vec<u8>>,
    /// How Envoy is configured for the route, when not the conformant
    /// buffered settings.
    pub route_settings: Option<RouteSettings>,
    /// The headers the ports name for the forwarded request.
    pub upstream_headers: Vec<(String, String)>,
}

/// What the gateway saw.
#[derive(Debug, Default)]
pub struct Seen {
    /// Bodies the ports were given, in order.
    pub bodies: Vec<Vec<u8>>,
    /// The headers the ports were given with each body, in order.
    pub request_headers: Vec<Vec<(String, Vec<u8>)>>,
    /// Reservations handed back to settle.
    pub settled: Vec<Orphan>,
    /// Outcome records handed back.
    pub records: Vec<OutcomeRecord>,
    /// How many times the Token Service was asked.
    pub exchanges: usize,
    /// Backend responses the hooks classified.
    pub responses: Vec<BackendResponse>,
    /// Operations whose response was delivered, with the reservation settled.
    pub delivered: Vec<(OperationId, Reservation)>,
}

pub struct ScriptedGateway {
    pub script: Script,
    pub seen: Arc<Mutex<Seen>>,
    pub replicas: Arc<Replicas>,
    pub pki: Pki,
    pub clock: Arc<ManualClock>,
    recorder: DispatchRecorder,
    runtime: tokio::runtime::Handle,
    trust_domain: TrustDomain,
}

impl ScriptedGateway {
    pub fn new(script: Script, runtime: tokio::runtime::Handle) -> Self {
        let pki = Pki::new(KeyCustody::Hardware);
        let node = pki.node(&engine());
        let replicas = Replicas::new(vec![Mode::Ack, Mode::Ack, Mode::Ack]);
        let clock = Arc::new(ManualClock::new(NOW));
        let recorder = DispatchRecorder::new(
            replicas.client(2, script.wal_deadline.unwrap_or(Duration::from_secs(1))),
            pki.signer(&node),
            clock.clone(),
            RecorderConfig::default(),
        );
        Self {
            script,
            seen: Arc::new(Mutex::new(Seen::default())),
            replicas,
            pki,
            clock,
            recorder,
            runtime,
            trust_domain: TrustDomain::parse(DOMAIN).unwrap(),
        }
    }

    pub fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.seen.lock().unwrap()
    }
}

pub struct Gates {
    slot: FactsSlot,
    seen: Arc<Mutex<Seen>>,
    refuses: bool,
    body: Vec<u8>,
    upstream: Vec<(String, String)>,
}

fn fresh() -> Port<RevocationView> {
    Ok(RevocationView {
        listed: false,
        freshness: Freshness::Fresh,
        tree_predates_heartbeat: true,
    })
}

impl RequestSink for Gates {
    fn request_arrived(&mut self, headers: &[(String, Vec<u8>)], body: &[u8]) {
        self.body = body.to_vec();
        let mut seen = self.seen.lock().unwrap();
        seen.bodies.push(body.to_vec());
        seen.request_headers.push(headers.to_vec());
    }

    fn upstream_headers(&mut self) -> Vec<(String, String)> {
        std::mem::take(&mut self.upstream)
    }
}

impl Ports<Vec<u8>> for Gates {
    fn verify_token(&mut self, call: &Call<'_>) -> Port<TokenAnswer> {
        // A credential is required; what it says is scripted.
        Ok(match call.token {
            Some(_) => TokenAnswer::Valid(TokenFacts::new(txn(), subject())),
            None => TokenAnswer::Invalid,
        })
    }

    fn revocation(
        &mut self,
        _call: &Call<'_>,
        _token: Option<&TokenFacts>,
    ) -> Port<RevocationView> {
        fresh()
    }

    fn admit(&mut self, _call: &Call<'_>, _token: Option<&TokenFacts>) -> Port<AdmissionAnswer> {
        Ok(AdmissionAnswer::Admitted(Reservation(7)))
    }

    fn route_rules(&mut self, call: &Call<'_>) -> Port<RouteRules> {
        Ok(if call.route == route() {
            RouteRules::Pass
        } else {
            RouteRules::Fail
        })
    }

    fn engine(&mut self, _call: &Call<'_>, admitted: &Admitted<'_>) -> Port<EngineReply<Vec<u8>>> {
        if self.refuses {
            return Ok(EngineReply {
                tag: EchoedTag::from_wire(admitted.tag().wire()),
                answer: EngineAnswer::Refuse(tatarus_core::Refusal::new(
                    tatarus_core::Reason::PolicyDenied,
                    tatarus_core::Stage::Authorize,
                )),
            });
        }
        self.slot.put(operation(), facts()).unwrap();
        Ok(EngineReply {
            tag: EchoedTag::from_wire(admitted.tag().wire()),
            answer: EngineAnswer::Allow(Allowed {
                request_digest: tatarus_crypto::sha256(CANONICAL_BODY),
                policy_version: facts().policy_bundle_versions.digest().unwrap(),
                registry_version: facts().registry_version,
                operation: operation(),
                target: refund_tool(),
                payload: CANONICAL_BODY.to_vec(),
            }),
        })
    }

    fn revocation_at_dispatch(
        &mut self,
        _call: &Call<'_>,
        _token: Option<&TokenFacts>,
        _operation: &OperationId,
        _target: &Target,
    ) -> Port<RevocationView> {
        fresh()
    }
}

impl RouteAudiencePort for Gates {
    fn route_audience(&mut self, route_id: &RouteId) -> Option<ResourceUri> {
        (*route_id == route()).then(audience)
    }
}

pub struct Exchange {
    down: bool,
    seen: Arc<Mutex<Seen>>,
}

impl TokenExchangePort for Exchange {
    fn exchange(&mut self, request: &TokenExchangeRequest<'_>) -> Port<ExchangedCredential> {
        let mut seen = self.seen.lock().unwrap();
        seen.exchanges = seen.exchanges.saturating_add(1);
        drop(seen);
        if self.down {
            return Err(PortFailure::Unavailable);
        }
        Ok(ExchangedCredential::bound(
            "short-lived-backend-jwt-001",
            request.audience.clone(),
            request.token.map(|facts| facts.txn.clone()),
            *request.sender_cnf_thumbprint,
        )
        .unwrap())
    }
}

pub struct Hooks {
    missing_commit_evidence: bool,
    withhold: bool,
    release_body: Option<Vec<u8>>,
    seen: Arc<Mutex<Seen>>,
}

impl ResponseHooks for Hooks {
    fn backend_result(&mut self, response: &BackendResponse) -> Option<BackendResult> {
        self.seen.lock().unwrap().responses.push(response.clone());
        if self.missing_commit_evidence {
            return None;
        }
        Some(BackendResult {
            outcome: if (200..300).contains(&response.status) {
                BackendOutcome::Committed
            } else {
                BackendOutcome::Rejected
            },
            reference: None,
        })
    }

    fn response_reply(
        &mut self,
        tag: CallTag,
        operation: &OperationId,
        response: BackendResponse,
    ) -> Port<ResponseReply<Vec<u8>>> {
        Ok(ResponseReply {
            tag: EchoedTag::from_wire(tag.wire()),
            operation: operation.clone(),
            answer: if self.withhold {
                ResponseAnswer::Withhold
            } else {
                ResponseAnswer::Release(self.release_body.clone().unwrap_or(response.body))
            },
        })
    }
}

impl Gateway for ScriptedGateway {
    type Ports = Gates;
    type Exchange = Exchange;
    type Response = Hooks;

    fn trust_domain(&self) -> &TrustDomain {
        &self.trust_domain
    }

    fn now(&self) -> UnixMillis {
        self.clock.now()
    }

    fn begin(&self, route_id: &RouteId, _peer: Option<&PresentedPeer>) -> CallParts<Self> {
        let slot = FactsSlot::new();
        let known = *route_id == route();
        CallParts {
            ports: Gates {
                slot: slot.clone(),
                seen: self.seen.clone(),
                refuses: self.script.engine_refuses,
                body: Vec::new(),
                upstream: self.script.upstream_headers.clone(),
            },
            exchange: Exchange {
                down: self.script.exchange_down,
                seen: self.seen.clone(),
            },
            intent: WalIntentPort::new(
                self.recorder.clone(),
                self.runtime.clone(),
                Duration::from_secs(2),
                slot,
            ),
            response: Hooks {
                missing_commit_evidence: self.script.missing_commit_evidence,
                withhold: self.script.withhold_response,
                release_body: self.script.release_body.clone(),
                seen: self.seen.clone(),
            },
            target: if known {
                refund_tool()
            } else {
                Target::unknown()
            },
            binding: known.then(|| ExchangeBinding {
                audience: audience(),
                sender_cnf_thumbprint: digest(0xEE),
                hops_left: 2,
            }),
            route: self
                .script
                .route_settings
                .clone()
                .unwrap_or_else(|| RouteSettings::conformant(Duration::from_millis(1_600))),
        }
    }

    fn settle(&self, orphan: Orphan) {
        self.seen.lock().unwrap().settled.push(orphan);
    }

    fn delivered(&self, operation: &OperationId, settled: Reservation) {
        self.seen
            .lock()
            .unwrap()
            .delivered
            .push((operation.clone(), settled));
    }

    fn outcome_recorded(&self, record: OutcomeRecord) {
        self.seen.lock().unwrap().records.push(record);
        assert!(
            !self.script.fail_notification,
            "simulated reporting failure"
        );
    }
}

// ---- The server and its client --------------------------------------------

pub struct Harness<G: Gateway = ScriptedGateway> {
    pub gateway: Arc<G>,
    pub server: ProcessingServer<G>,
    pub ca: DevCa,
    pub addr: SocketAddr,
    pub clock: Arc<ManualClock>,
    shutdown: Option<oneshot::Sender<()>>,
    served: Option<tokio::task::JoinHandle<()>>,
}

impl<G: Gateway> Harness<G> {
    /// Serves `gateway` on a loopback port with an identity from `ca`.
    pub async fn start_gateway(
        gateway: Arc<G>,
        ca: DevCa,
        clock: Arc<ManualClock>,
        adjust: impl FnOnce(ServerSettings) -> ServerSettings,
    ) -> Self {
        let source = identity_of(&ca, &server_id(), None, &clock);
        Self::start_gateway_as(gateway, ca, clock, source, adjust).await
    }

    /// Serves `gateway` on a loopback port as `source`, which must be an
    /// identity for [`server_id`] from `ca`. The binary serves Envoy and
    /// calls the Token Service with one SVID, and a test of the exchange
    /// does the same.
    pub async fn start_gateway_as(
        gateway: Arc<G>,
        ca: DevCa,
        clock: Arc<ManualClock>,
        source: Arc<IdentitySource>,
        adjust: impl FnOnce(ServerSettings) -> ServerSettings,
    ) -> Self {
        let tls = server_config(
            source,
            ServerTlsPolicy {
                allowed_trust_domains: BTreeSet::from([TrustDomain::parse(DOMAIN).unwrap()]),
                require_pod_uid: false,
            },
        )
        .unwrap();
        let settings = adjust(ServerSettings::for_clients(BTreeSet::from([envoy()])));
        let server = ProcessingServer::new(gateway.clone(), settings);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown, stop) = oneshot::channel();
        let handler = server.clone().handler();
        let served = tokio::spawn(async move {
            serve(listener, tls, ServerLimits::default(), handler, async {
                let _stopped = stop.await;
            })
            .await;
        });
        Self {
            gateway,
            server,
            ca,
            addr,
            clock,
            shutdown: Some(shutdown),
            served: Some(served),
        }
    }

    /// A client connected as Envoy.
    pub async fn envoy(&self) -> Client {
        self.client_as(&envoy()).await
    }

    /// A client connected as `id`.
    pub async fn client_as(&self, id: &SpiffeId) -> Client {
        let identity = issue(&self.ca, id, None, self.clock.now());
        let source = IdentitySource::fixed(identity, self.clock.clone());
        connect(self.addr, source, &server_id()).await.unwrap()
    }

    /// The caller's certificate, as Envoy forwards it.
    pub fn caller_certificate(&self) -> String {
        self.certificate_of(&agent(), None)
    }

    /// The certificate of `id` in `pod`, as Envoy forwards it.
    pub fn certificate_of(&self, id: &SpiffeId, pod: Option<&PodUid>) -> String {
        let issued = self
            .ca
            .issue_workload(id, pod, Duration::from_secs(3600), self.clock.now())
            .unwrap();
        tatarus_extproc_server::peer::percent_encode(issued.cert_chain_pem())
    }

    pub async fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _sent = shutdown.send(());
        }
        if let Some(served) = self.served.take() {
            tokio::time::timeout(GENEROUS, served)
                .await
                .expect("the processing server stopped before recovery")
                .expect("the processing server task did not panic");
        }
    }
}

impl Harness<ScriptedGateway> {
    pub async fn start(script: Script) -> Self {
        Self::start_with(script, |settings| settings).await
    }

    pub async fn start_with(
        script: Script,
        adjust: impl FnOnce(ServerSettings) -> ServerSettings,
    ) -> Self {
        let gateway = Arc::new(ScriptedGateway::new(
            script,
            tokio::runtime::Handle::current(),
        ));
        let clock = gateway.clock.clone();
        let ca = DevCa::generate(&TrustDomain::parse(DOMAIN).unwrap()).unwrap();
        Self::start_gateway(gateway, ca, clock, adjust).await
    }
}

/// An identity for `id` in `pod` from `ca`, judged by `clock`.
pub fn identity_of(
    ca: &DevCa,
    id: &SpiffeId,
    pod: Option<&PodUid>,
    clock: &Arc<ManualClock>,
) -> Arc<IdentitySource> {
    IdentitySource::fixed(issue(ca, id, pod, clock.now()), clock.clone())
}

fn issue(ca: &DevCa, id: &SpiffeId, pod: Option<&PodUid>, now: UnixMillis) -> WorkloadIdentity {
    let issued = ca
        .issue_workload(id, pod, Duration::from_secs(3600), now)
        .unwrap();
    WorkloadIdentity::from_pem(
        issued.cert_chain_pem().as_bytes(),
        issued.private_key_pem().as_bytes(),
        ca.bundle_pem().as_bytes(),
    )
    .unwrap()
}

/// Connects to `addr` as the holder of `identity`, and expects the server
/// to prove `server`.
///
/// # Errors
/// Says where TLS or HTTP/2 refused the connection.
pub async fn connect(
    addr: SocketAddr,
    identity: Arc<IdentitySource>,
    server: &SpiffeId,
) -> Result<Client, String> {
    let tls: ClientTls = client_config(identity, ExpectedServer::Exact(server.clone()))
        .map_err(|error| format!("client TLS: {error}"))?;
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|error| format!("connect: {error}"))?;
    // A unary call is two small writes, the headers and then the message.
    // With Nagle's algorithm on, the second waits for the acknowledgement of
    // the first, which the server's kernel delays by some 40 ms because it
    // has nothing to send yet. That is a wait in this client and not in the
    // gateway, and it would be most of every Check a test times.
    tcp.set_nodelay(true)
        .map_err(|error| format!("TCP_NODELAY: {error}"))?;
    let (stream, _server) = tls
        .connect(tcp)
        .await
        .map_err(|error| format!("TLS: {error}"))?;
    let (send, connection) = http2::Builder::new(TokioExecutor::new())
        .handshake::<_, GrpcBody>(TokioIo::new(stream))
        .await
        .map_err(|error| format!("HTTP/2: {error}"))?;
    tokio::spawn(async move {
        let _closed = connection.await;
    });
    Ok(Client { send })
}

pub struct Client {
    send: http2::SendRequest<GrpcBody>,
}

/// A unary reply: the message, if any, and the status trailers or headers.
pub struct Unary<M> {
    pub message: Option<M>,
    pub status: i32,
    pub http_status: u16,
}

impl Client {
    /// One `Check`.
    pub async fn check(&mut self, request: &CheckRequest) -> Unary<CheckResponse> {
        self.unary(CHECK_PATH, request).await
    }

    /// One `Check`, or why no answer came.
    pub async fn try_check(
        &mut self,
        request: &CheckRequest,
    ) -> Result<Unary<CheckResponse>, String> {
        self.try_unary(CHECK_PATH, request).await
    }

    /// One unary call on `path`.
    pub async fn unary<Req: Message, Resp: Message + Default>(
        &mut self,
        path: &str,
        request: &Req,
    ) -> Unary<Resp> {
        self.try_unary(path, request).await.unwrap()
    }

    /// One unary call on `path`, or why no answer came.
    pub async fn try_unary<Req: Message, Resp: Message + Default>(
        &mut self,
        path: &str,
        request: &Req,
    ) -> Result<Unary<Resp>, String> {
        // The message goes into the body's channel before the request is
        // sent: a unary server reads the body before it answers.
        let (sender, body) = client_body();
        sender
            .send(request)
            .await
            .map_err(|error| format!("request body: {error:?}"))?;
        drop(sender);
        let response = tokio::time::timeout(GENEROUS, self.send.send_request(post(path, body)))
            .await
            .map_err(|_elapsed| "no answer in time".to_owned())?
            .map_err(|error| format!("request: {error}"))?;
        let http_status = response.status().as_u16();
        let header_status = grpc_status(response.headers());
        let mut reader = MessageReader::new(response.into_body(), GrpcLimits::default());
        let unreadable = |error| format!("response: {error:?}");
        let message = reader.next::<Resp>().await.map_err(unreadable)?;
        while reader.next::<Resp>().await.map_err(unreadable)?.is_some() {}
        let status = reader
            .trailers()
            .and_then(grpc_status)
            .or(header_status)
            .unwrap_or(-1);
        Ok(Unary {
            message,
            status,
            http_status,
        })
    }

    /// Sends raw bytes as the body of a call on `path` and returns the
    /// gRPC status.
    pub async fn raw(&mut self, path: &str, bytes: Bytes) -> (u16, i32) {
        let (sender, body) = client_body();
        sender.send_raw(bytes).await.unwrap();
        drop(sender);
        let response = self.start(path, body).await;
        let http_status = response.status().as_u16();
        let header_status = grpc_status(response.headers());
        let mut reader = MessageReader::new(response.into_body(), GrpcLimits::default());
        // Read to the end of the body: the status is in its trailers, after
        // any message the server answered with.
        let unreadable = loop {
            match reader.next::<CheckResponse>().await {
                Ok(Some(_)) => {}
                Ok(None) => break false,
                Err(_) => break true,
            }
        };
        let status = reader
            .trailers()
            .and_then(grpc_status)
            .or(header_status)
            .unwrap_or(if unreadable { -2 } else { -1 });
        (http_status, status)
    }

    /// Opens a `Process` stream.
    pub async fn process(&mut self) -> Stream {
        let (sender, body) = client_body();
        let response = self.start(PROCESS_PATH, body).await;
        assert_eq!(response.status(), 200, "stream opens");
        let reader = MessageReader::new(response.into_body(), GrpcLimits::default());
        Stream {
            sender: Some(sender),
            reader,
        }
    }

    /// Sends any request on the connection.
    pub async fn send_request(
        &mut self,
        request: Request<GrpcBody>,
    ) -> http::Response<hyper::body::Incoming> {
        tokio::time::timeout(GENEROUS, self.send.send_request(request))
            .await
            .expect("the server answers")
            .unwrap()
    }

    async fn start(&mut self, path: &str, body: GrpcBody) -> http::Response<hyper::body::Incoming> {
        tokio::time::timeout(GENEROUS, self.send.send_request(post(path, body)))
            .await
            .expect("the server answers")
            .unwrap()
    }
}

/// A gRPC request on `path` with `body`.
fn post(path: &str, body: GrpcBody) -> Request<GrpcBody> {
    Request::post(format!("https://processing{path}"))
        .header(CONTENT_TYPE, CONTENT_TYPE_GRPC)
        .header("te", "trailers")
        .body(body)
        .unwrap()
}

fn client_body() -> (MessageSender, GrpcBody) {
    let (response, sender) = streaming_response(8);
    (sender, response.into_body())
}

pub fn grpc_status(headers: &HeaderMap) -> Option<i32> {
    headers.get(GRPC_STATUS)?.to_str().ok()?.parse().ok()
}

/// One `Process` stream, from the client's side.
pub struct Stream {
    sender: Option<MessageSender>,
    reader: MessageReader,
}

impl Stream {
    pub async fn send(&mut self, message: &ProcessingRequest) {
        self.sender.as_ref().unwrap().send(message).await.unwrap();
    }

    /// Sends bytes as they are: for messages framed by the test, such as
    /// two messages in one DATA frame.
    pub async fn send_raw(&mut self, bytes: Bytes) {
        self.sender.as_ref().unwrap().send_raw(bytes).await.unwrap();
    }

    /// The next response, or `None` when the server ended the stream.
    pub async fn next(&mut self) -> Option<ProcessingResponse> {
        tokio::time::timeout(GENEROUS, self.reader.next())
            .await
            .expect("the server answers the stream")
            .unwrap()
    }

    /// Ends the request side of the stream.
    pub fn close(&mut self) {
        drop(self.sender.take());
    }

    /// Reads to the end and returns the gRPC status.
    pub async fn finish(mut self) -> i32 {
        self.close();
        while self.next().await.is_some() {}
        self.reader.trailers().and_then(grpc_status).unwrap_or(-1)
    }
}

// ---- Messages Envoy sends ---------------------------------------------------

/// A `Check` as Envoy sends it with `encode_raw_headers: true`: the
/// headers in `header_map`, the pseudo-headers among them, repeats kept.
pub fn check_request(
    certificate: Option<String>,
    route_name: Option<&str>,
    headers: &[(&str, &str)],
) -> CheckRequest {
    let bytes: Vec<(&str, &[u8])> = headers.iter().map(|(k, v)| (*k, v.as_bytes())).collect();
    check_request_bytes(certificate, route_name, &bytes)
}

/// `check_request` for a request with another method or path than the
/// governed `POST /mcp`.
pub fn check_request_to(
    certificate: Option<String>,
    route_name: Option<&str>,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> CheckRequest {
    let mut raw = vec![
        HeaderValue::raw(":method", method.as_bytes()),
        HeaderValue::raw(":path", path.as_bytes()),
    ];
    raw.extend(
        headers
            .iter()
            .map(|(k, v)| HeaderValue::raw(k, v.as_bytes())),
    );
    check_request_with(
        certificate,
        route_name,
        HttpRequest {
            header_map: Some(EnvoyHeaderMap { headers: raw }),
            ..http_request()
        },
    )
}

/// `check_request` with header values that need not be UTF-8, as the raw
/// form carries whatever bytes the caller sent.
pub fn check_request_bytes(
    certificate: Option<String>,
    route_name: Option<&str>,
    headers: &[(&str, &[u8])],
) -> CheckRequest {
    let mut raw = vec![
        HeaderValue::raw(":method", b"POST"),
        HeaderValue::raw(":path", b"/mcp"),
    ];
    raw.extend(headers.iter().map(|(k, v)| HeaderValue::raw(k, v)));
    check_request_with(
        certificate,
        route_name,
        HttpRequest {
            header_map: Some(EnvoyHeaderMap { headers: raw }),
            ..http_request()
        },
    )
}

/// A `Check` as Envoy sends it without `encode_raw_headers`: the headers
/// in the map, a repeated one joined with a comma.
pub fn check_request_as_map(
    certificate: Option<String>,
    route_name: Option<&str>,
    headers: &[(&str, &str)],
) -> CheckRequest {
    let mut map = std::collections::BTreeMap::<String, String>::new();
    for (k, v) in headers {
        map.entry((*k).to_owned())
            .and_modify(|joined| {
                joined.push(',');
                joined.push_str(v);
            })
            .or_insert_with(|| (*v).to_owned());
    }
    check_request_with(
        certificate,
        route_name,
        HttpRequest {
            headers: map,
            ..http_request()
        },
    )
}

fn http_request() -> HttpRequest {
    HttpRequest {
        id: "req-1".to_owned(),
        method: "POST".to_owned(),
        headers: std::collections::BTreeMap::new(),
        path: "/mcp".to_owned(),
        host: "gateway".to_owned(),
        scheme: "https".to_owned(),
        protocol: "HTTP/2".to_owned(),
        header_map: None,
    }
}

fn check_request_with(
    certificate: Option<String>,
    route_name: Option<&str>,
    http: HttpRequest,
) -> CheckRequest {
    CheckRequest {
        attributes: Some(AttributeContext {
            source: certificate.map(|certificate| Peer {
                principal: String::new(),
                certificate,
            }),
            request: Some(AttributeRequest { http: Some(http) }),
            context_extensions: route_name
                .map(|name| ("tatarus.route".to_owned(), name.to_owned()))
                .into_iter()
                .collect(),
        }),
    }
}

pub fn caller_headers() -> Vec<(&'static str, &'static str)> {
    vec![
        (":authority", "gateway"),
        (":scheme", "https"),
        ("content-type", "application/json"),
        ("authorization", "Bearer delegation-token.for-tests"),
        ("x-request-id", "req-1"),
    ]
}

pub fn headers_message(pairs: &[(&str, &str)], end_of_stream: bool) -> HttpHeaders {
    let bytes: Vec<(&str, &[u8])> = pairs.iter().map(|(k, v)| (*k, v.as_bytes())).collect();
    headers_message_bytes(&bytes, end_of_stream)
}

/// `headers_message` with values that need not be UTF-8.
pub fn headers_message_bytes(pairs: &[(&str, &[u8])], end_of_stream: bool) -> HttpHeaders {
    HttpHeaders {
        headers: Some(EnvoyHeaderMap {
            headers: pairs.iter().map(|(k, v)| HeaderValue::raw(k, v)).collect(),
        }),
        end_of_stream,
    }
}

pub fn buffered() -> ProtocolConfiguration {
    ProtocolConfiguration {
        request_body_mode: body_send_mode::BUFFERED,
        response_body_mode: body_send_mode::BUFFERED,
        send_body_without_waiting_for_header_response: false,
    }
}

pub fn request_headers(tag: &str, path: &str) -> ProcessingRequest {
    request_headers_with(tag, path, &[])
}

/// The request headers with `extra` headers after the usual ones.
pub fn request_headers_with(tag: &str, path: &str, extra: &[(&str, &str)]) -> ProcessingRequest {
    let bytes: Vec<(&str, &[u8])> = extra.iter().map(|(k, v)| (*k, v.as_bytes())).collect();
    request_headers_with_bytes(tag, path, &bytes)
}

/// `request_headers_with` with extra values that need not be UTF-8.
pub fn request_headers_with_bytes(
    tag: &str,
    path: &str,
    extra: &[(&str, &[u8])],
) -> ProcessingRequest {
    let mut pairs: Vec<(&str, &[u8])> = vec![
        (":method", b"POST".as_slice()),
        (":path", path.as_bytes()),
        (":authority", b"gateway".as_slice()),
        (":scheme", b"https".as_slice()),
        ("content-type", b"application/json".as_slice()),
        ("x-request-id", b"req-1".as_slice()),
        ("x-tatarus-call", tag.as_bytes()),
    ];
    pairs.extend_from_slice(extra);
    ProcessingRequest {
        request: Some(EnvoyRequest::RequestHeaders(headers_message_bytes(
            &pairs, false,
        ))),
        observability_mode: false,
        protocol_config: Some(buffered()),
    }
}

pub fn request_body(body: &[u8]) -> ProcessingRequest {
    ProcessingRequest {
        request: Some(EnvoyRequest::RequestBody(HttpBody {
            body: body.to_vec(),
            end_of_stream: true,
        })),
        observability_mode: false,
        protocol_config: None,
    }
}

pub fn response_headers(status: &str) -> ProcessingRequest {
    ProcessingRequest {
        request: Some(EnvoyRequest::ResponseHeaders(headers_message(
            &[(":status", status), ("content-type", "application/json")],
            false,
        ))),
        observability_mode: false,
        protocol_config: None,
    }
}

pub fn response_headers_entries(status: &str, headers: &[(&str, &str)]) -> ProcessingRequest {
    let mut pairs = Vec::with_capacity(headers.len().saturating_add(1));
    pairs.push((":status", status));
    pairs.extend_from_slice(headers);
    ProcessingRequest {
        request: Some(EnvoyRequest::ResponseHeaders(headers_message(
            &pairs, false,
        ))),
        observability_mode: false,
        protocol_config: None,
    }
}

pub fn response_body(body: &[u8]) -> ProcessingRequest {
    ProcessingRequest {
        request: Some(EnvoyRequest::ResponseBody(HttpBody {
            body: body.to_vec(),
            end_of_stream: true,
        })),
        observability_mode: false,
        protocol_config: None,
    }
}

/// The value Envoy's `ext_authz` gRPC client takes from a header the
/// server sets: the string `value` field alone. The client copies
/// `header().value()` and never reads `raw_value`, so a header the server
/// sends only in `raw_value` reaches the request empty.
pub fn ext_authz_value(option: &HeaderValueOption) -> &str {
    option.header.as_ref().map_or("", |h| h.value.as_str())
}

/// The tag `Check` set, from its response, as Envoy reads it.
pub fn tag_of(response: &CheckResponse) -> String {
    let Some(tatarus_extproc_server::proto::HttpResponse::OkResponse(ok)) = &response.http_response
    else {
        panic!("not allowed: {response:?}");
    };
    let option = ok
        .headers
        .iter()
        .find(|option| {
            option
                .header
                .as_ref()
                .is_some_and(|h| h.key == "x-tatarus-call")
        })
        .expect("the tag header");
    ext_authz_value(option).to_owned()
}

/// The mark `Check` set on a denial, as Envoy reads it, if there is one.
pub fn denial_mark_of(response: &CheckResponse) -> Option<String> {
    let Some(tatarus_extproc_server::proto::HttpResponse::DeniedResponse(denied)) =
        &response.http_response
    else {
        panic!("not denied: {response:?}");
    };
    denied
        .headers
        .iter()
        .find(|option| {
            option
                .header
                .as_ref()
                .is_some_and(|h| h.key == "x-tatarus-denial")
        })
        .map(|option| ext_authz_value(option).to_owned())
}

/// The headers of a reply Envoy made itself, such as `ext_authz`'s denial,
/// as the `ext_proc` filter sends them: the first message of a stream with
/// no request.
pub fn local_reply_headers(
    status: &str,
    extra: &[(&str, &str)],
    end_of_stream: bool,
) -> ProcessingRequest {
    let mut pairs = vec![(":status", status)];
    pairs.extend_from_slice(extra);
    ProcessingRequest {
        request: Some(EnvoyRequest::ResponseHeaders(headers_message(
            &pairs,
            end_of_stream,
        ))),
        observability_mode: false,
        protocol_config: None,
    }
}

/// A request body message with `end_of_stream` as given. In BUFFERED mode
/// Envoy sends the whole body in one message, and `end_of_stream` is false
/// when trailers follow it.
pub fn request_body_with(body: &[u8], end_of_stream: bool) -> ProcessingRequest {
    ProcessingRequest {
        request: Some(EnvoyRequest::RequestBody(HttpBody {
            body: body.to_vec(),
            end_of_stream,
        })),
        observability_mode: false,
        protocol_config: None,
    }
}

/// A response body message with `end_of_stream` as given.
pub fn response_body_with(body: &[u8], end_of_stream: bool) -> ProcessingRequest {
    ProcessingRequest {
        request: Some(EnvoyRequest::ResponseBody(HttpBody {
            body: body.to_vec(),
            end_of_stream,
        })),
        observability_mode: false,
        protocol_config: None,
    }
}

/// Response headers with `end_of_stream` as given: true for a response
/// with no body, such as a 204.
pub fn response_headers_with(status: &str, end_of_stream: bool) -> ProcessingRequest {
    ProcessingRequest {
        request: Some(EnvoyRequest::ResponseHeaders(headers_message(
            &[(":status", status), ("content-type", "application/json")],
            end_of_stream,
        ))),
        observability_mode: false,
        protocol_config: None,
    }
}

/// Request trailers.
pub fn request_trailers(pairs: &[(&str, &str)]) -> ProcessingRequest {
    ProcessingRequest {
        request: Some(EnvoyRequest::RequestTrailers(HttpTrailers {
            trailers: Some(EnvoyHeaderMap {
                headers: pairs
                    .iter()
                    .map(|(k, v)| HeaderValue::raw(k, v.as_bytes()))
                    .collect(),
            }),
        })),
        observability_mode: false,
        protocol_config: None,
    }
}

/// Response trailers.
pub fn response_trailers(pairs: &[(&str, &str)]) -> ProcessingRequest {
    ProcessingRequest {
        request: Some(EnvoyRequest::ResponseTrailers(HttpTrailers {
            trailers: Some(EnvoyHeaderMap {
                headers: pairs
                    .iter()
                    .map(|(k, v)| HeaderValue::raw(k, v.as_bytes()))
                    .collect(),
            }),
        })),
        observability_mode: false,
        protocol_config: None,
    }
}

/// Polls `condition` until it holds or `GENEROUS` passes.
pub async fn eventually(mut condition: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now().checked_add(GENEROUS).unwrap();
    while tokio::time::Instant::now() < deadline {
        if condition() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    condition()
}
