//! Shared harness for the gateway's loopback tests: a development PKI, the
//! gateway on a loopback listener, a gRPC client over `hyper` HTTP/2 and
//! `tokio-rustls` that plays Envoy, and scripted backends.
//!
//! The caller is always verified: every check names it by a certificate
//! Envoy would forward, and the scripted backends verify that certificate
//! with the gateway's own adapter, against the authority of [`callers`].

#![allow(
    dead_code,
    unreachable_pub,
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::let_underscore_must_use
)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, Request};
use http_body_util::BodyExt;
use hyper::body::{Frame, Incoming};
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tatarus_core::{
    ActionClass, ActionClasses, BackendName, Effect, Namespace, OperationId, Outcome, PodUid,
    Reason, Refusal, ResourceUri, RouteId, ScopeName, Sha256Digest, SpiffeId, Stage, Subject,
    SystemClock, ToolName, TrustDomain, Txn, UnixMillis,
};
use tatarus_crypto::sha256;
use tatarus_envoy::{ExchangedCredential, StreamSettings, config::ProcessingMode};
use tatarus_gateway::adapters::caller::ForwardedChainVerifier;
use tatarus_gateway::grpc::{self, Decoder, GrpcBody};
use tatarus_gateway::proto;
use tatarus_gateway::{
    Admission, Backends, Catalog, CredentialExchange, Decision, DecisionRequest, ExchangeContext,
    ForwardClientCert, Gateway, GatewaySettings, IntentLog, IntentRecord, PolicyEngine,
    RevocationQuery, RevocationSource, RouteFacts, ServeCounters, ServeOptions, TokenCheck,
    TokenVerifier, ToolFacts, VerifiedToken,
};
use tatarus_net::{
    ExpectedServer, IdentitySource, ServerTlsPolicy, WorkloadIdentity, client_config, server_config,
};
use tatarus_pep::{IntentSeq, Port, PortFailure, Target, TargetKind, TokenAnswer, TokenFacts};
use tatarus_revocation::{Freshness, RevocationView};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

pub mod tokens;
pub mod wal;
pub mod world;

pub const DOMAIN: &str = "corp.example";
pub const ROUTE: &str = "payments-mcp";
pub const TOOL: &str = "issue_refund";
pub const AUDIENCE: &str = "https://payments.internal/mcp";
pub const GOOD_TOKEN: &str = "caller.token.good";
pub const EXCHANGED: &str = "exchanged.credential.xyz";
pub const TXN: &str = "del-00000000-0000-4000-8000-000000000001";
pub const PROTOCOL: &str = "2025-11-25";

pub fn spiffe(path: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/{path}")).unwrap()
}

pub fn now() -> UnixMillis {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();
    UnixMillis(i64::try_from(ms).unwrap())
}

pub fn gateway_id() -> SpiffeId {
    spiffe("ns/tatarus-system/sa/gateway")
}

pub fn envoy_id() -> SpiffeId {
    spiffe("ns/tatarus-system/sa/envoy")
}

pub fn caller_id() -> SpiffeId {
    spiffe("ns/finance/sa/billing-agent")
}

/// The pod the caller runs in.
pub fn caller_pod() -> PodUid {
    PodUid::parse("8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c01").unwrap()
}

/// The pod the gateway runs in.
pub fn gateway_pod() -> PodUid {
    PodUid::parse("8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c02").unwrap()
}

/// A development certificate authority for the test's trust domain.
pub struct Pki {
    pub ca: tatarus_devpki::DevCa,
}

impl Pki {
    pub fn new() -> Self {
        Self {
            ca: tatarus_devpki::DevCa::generate(&TrustDomain::parse(DOMAIN).unwrap()).unwrap(),
        }
    }

    /// A certificate for `id`, on `pod` when given, valid for an hour.
    pub fn issue(&self, id: &SpiffeId, pod: Option<&PodUid>) -> tatarus_devpki::IssuedIdentity {
        self.ca
            .issue_workload(
                id,
                pod,
                Duration::from_secs(3_600),
                now().minus(Duration::from_secs(60)),
            )
            .unwrap()
    }

    /// The identity source of a workload holding `issued`.
    pub fn source_of(&self, issued: &tatarus_devpki::IssuedIdentity) -> Arc<IdentitySource> {
        let identity = WorkloadIdentity::from_pem(
            issued.cert_chain_pem().as_bytes(),
            issued.private_key_pem().as_bytes(),
            self.ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        IdentitySource::fixed(identity, Arc::new(SystemClock))
    }

    pub fn source(&self, id: &SpiffeId) -> Arc<IdentitySource> {
        self.source_of(&self.issue(id, None))
    }
}

/// The caller every scripted test sends, and what verifies it.
pub struct Callers {
    /// The authority that issued the caller's certificate.
    pub pki: Pki,
    /// The caller's certificate: `caller_id()` on `caller_pod()`.
    pub leaf: tatarus_devpki::IssuedIdentity,
    /// The identity source the scripted backends verify callers against:
    /// a gateway identity from the same authority.
    pub source: Arc<IdentitySource>,
}

/// One caller fixture for the whole test binary. Nothing may put its
/// certificate on the deny list: a test that does builds its own source.
pub fn callers() -> &'static Callers {
    static CALLERS: OnceLock<Callers> = OnceLock::new();
    CALLERS.get_or_init(|| {
        let pki = Pki::new();
        let leaf = pki.issue(&caller_id(), Some(&caller_pod()));
        let source = pki.source_of(&pki.issue(&gateway_id(), Some(&gateway_pod())));
        Callers { pki, leaf, source }
    })
}

/// URL-encodes `text` as Envoy does for `source.certificate` and the XFCC
/// `Cert` and `Chain` values: every byte but the unreserved ones.
pub fn url_encode(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// The `x-forwarded-client-cert` element Envoy 1.40 writes under
/// `SANITIZE_SET` with `chain: true` for a caller whose leaf is `leaf` and
/// whose presented chain is `chain_pem`.
pub fn xfcc_element(leaf: &tatarus_devpki::IssuedIdentity, chain_pem: &str) -> String {
    format!(
        "By={};Hash={};Chain=\"{}\"",
        spiffe("ns/tatarus-system/sa/envoy").as_str(),
        sha256(leaf.certificate_der()).to_hex(),
        url_encode(chain_pem)
    )
}

/// Backends whose answers the test controls.
#[derive(Default)]
pub struct Scripted {
    pub revoked: Mutex<BTreeSet<Txn>>,
    pub wal_down: AtomicBool,
    pub engine_delay: Mutex<Duration>,
    pub verify_delay: Mutex<Duration>,
    pub intents: Mutex<Vec<(OperationId, Sha256Digest, u64)>>,
    pub exchanges: AtomicU64,
    pub decisions: AtomicU64,
    pub closed: Mutex<Vec<(OperationId, Outcome)>>,
    next_op: AtomicU64,
}

pub fn route_facts() -> RouteFacts {
    RouteFacts {
        route: RouteId::parse(ROUTE).unwrap(),
        namespace: Namespace::parse("finance").unwrap(),
        backend: BackendName::parse("payments-mcp").unwrap(),
        audience: ResourceUri::parse(AUDIENCE).unwrap(),
    }
}

pub fn refund_target() -> Target {
    Target {
        kind: TargetKind::Tool,
        classes: ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction])),
        effect: Effect::Additive,
    }
}

impl Catalog for Scripted {
    fn route(&self, route: &RouteId) -> Option<RouteFacts> {
        (route.as_str() == ROUTE).then(route_facts)
    }

    fn tool(&self, _route: &RouteFacts, tool: &ToolName) -> Option<ToolFacts> {
        (tool.as_str() == TOOL).then(|| ToolFacts {
            name: tool.clone(),
            target: refund_target(),
            scope: ScopeName::parse("payments:write").unwrap(),
            pin: sha256(b"issue_refund definition"),
        })
    }
}

impl TokenVerifier for Scripted {
    fn verify(
        &self,
        presented: &str,
        _caller: Option<&tatarus_pep::Caller>,
        _certificate: Option<&Sha256Digest>,
    ) -> Port<TokenCheck> {
        let delay = *self.verify_delay.lock().unwrap();
        if !delay.is_zero() {
            std::thread::sleep(delay);
        }
        if presented == GOOD_TOKEN {
            let facts = TokenFacts::new(
                Txn::parse(TXN).unwrap(),
                Subject::parse("usr_7f3a9c01b2d4e6f8")
                    .unwrap_or_else(|_| Subject::Service(spiffe("ns/finance/sa/scheduler"))),
            );
            Ok(TokenCheck::Valid(VerifiedToken {
                facts,
                hops_left: 2,
                scope: BTreeSet::from([ScopeName::parse("payments:write").unwrap()]),
            }))
        } else {
            Ok(TokenCheck::Refused(TokenAnswer::Invalid))
        }
    }
}

impl RevocationSource for Scripted {
    fn view(&self, query: &RevocationQuery<'_>) -> Port<RevocationView> {
        let listed = query
            .token
            .is_some_and(|t| self.revoked.lock().unwrap().contains(&t.txn));
        Ok(RevocationView {
            listed,
            freshness: Freshness::Fresh,
            tree_predates_heartbeat: true,
        })
    }
}

impl PolicyEngine for Scripted {
    fn decide(&self, request: &DecisionRequest<'_>) -> Port<Decision> {
        self.decisions.fetch_add(1, Ordering::Relaxed);
        let delay = *self.engine_delay.lock().unwrap();
        if !delay.is_zero() {
            std::thread::sleep(delay);
        }
        let args: serde_json::Value =
            serde_json::from_slice(request.arguments_json).map_err(|_| PortFailure::Malformed)?;
        let amount = args
            .get("amount_usd")
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(0.0);
        if amount > 1_000.0 {
            return Ok(Decision::Refuse(
                Refusal::new(Reason::PolicyDenied, Stage::Authorize)
                    .with_trace(request.trace_id.clone()),
            ));
        }
        let n = self.next_op.fetch_add(1, Ordering::Relaxed);
        let operation = OperationId::parse(&format!("op-00000000-0000-4000-8000-{n:012}")).unwrap();
        Ok(Decision::Allow { operation })
    }

    fn close(&self, operation: &OperationId, outcome: Outcome) {
        self.closed
            .lock()
            .unwrap()
            .push((operation.clone(), outcome));
    }
}

impl IntentLog for Scripted {
    fn record(&self, intent: &IntentRecord<'_>) -> Port<IntentSeq> {
        if self.wal_down.load(Ordering::Relaxed) {
            return Err(PortFailure::Unavailable);
        }
        let mut intents = self.intents.lock().unwrap();
        let seq = u64::try_from(intents.len()).unwrap() + 1;
        intents.push((intent.operation.clone(), *intent.body_digest, seq));
        Ok(IntentSeq(seq))
    }
}

impl CredentialExchange for Scripted {
    fn exchange(&self, context: &ExchangeContext<'_>) -> Port<ExchangedCredential> {
        self.exchanges.fetch_add(1, Ordering::Relaxed);
        ExchangedCredential::bound(
            EXCHANGED,
            context.request.audience.clone(),
            context.request.token.map(|t| t.txn.clone()),
            *context.request.sender_cnf_thumbprint,
        )
        .map_err(|_| PortFailure::Malformed)
    }
}

pub fn scripted_backends(scripted: &Arc<Scripted>) -> Backends {
    Backends {
        callers: Arc::new(ForwardedChainVerifier::new(callers().source.clone())),
        catalog: scripted.clone(),
        tokens: scripted.clone(),
        revocation: scripted.clone(),
        engine: scripted.clone(),
        intents: scripted.clone(),
        exchange: scripted.clone(),
        admission: Arc::new(Admission::new(64)),
    }
}

pub fn sender_cnf() -> Sha256Digest {
    sha256(b"envoy-egress-certificate")
}

pub fn stream_settings() -> StreamSettings {
    StreamSettings {
        processing_mode: ProcessingMode::buffered(),
        observability_mode: false,
        allow_mode_override: false,
        failure_mode_allow: false,
        message_timeout: Some(Duration::from_secs(2)),
        route_uses_inline_deep_path: false,
        route_uses_hold_mode: false,
        inbound_authorization_stripped: true,
        route_bypass_detected: false,
    }
}

pub fn settings() -> GatewaySettings {
    GatewaySettings {
        max_message_bytes: 64 * 1024,
        check_deadline: Duration::from_millis(500),
        decision_deadline: Duration::from_millis(500),
        handle_ttl: Duration::from_secs(10),
        max_handles: 1_024,
        stream: stream_settings(),
        sender_cnf_thumbprint: sender_cnf(),
        forward_client_cert: ForwardClientCert::Sanitize,
    }
}

/// The gateway on a loopback listener.
pub struct Harness {
    pub addr: SocketAddr,
    pub pki: Arc<Pki>,
    pub counters: Arc<ServeCounters>,
    pub gateway: Arc<Gateway>,
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Harness {
    pub async fn start(backends: Backends, settings: GatewaySettings) -> Self {
        Self::start_with_pki(backends, settings, Arc::new(Pki::new())).await
    }

    pub async fn start_with_pki(
        backends: Backends,
        settings: GatewaySettings,
        pki: Arc<Pki>,
    ) -> Self {
        let source = pki.source(&gateway_id());
        Self::start_with_source(backends, settings, pki, source).await
    }

    /// The gateway serving with `source`, its own identity, whose
    /// authority is `pki`'s.
    pub async fn start_with_source(
        backends: Backends,
        settings: GatewaySettings,
        pki: Arc<Pki>,
        source: Arc<IdentitySource>,
    ) -> Self {
        let tls = server_config(
            source,
            ServerTlsPolicy {
                allowed_trust_domains: BTreeSet::from([TrustDomain::parse(DOMAIN).unwrap()]),
                require_pod_uid: false,
            },
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let gateway = Arc::new(Gateway::new(backends, settings));
        let counters = Arc::new(ServeCounters::default());
        let (shutdown, stop) = oneshot::channel::<()>();
        let options = ServeOptions {
            envoy_identity: envoy_id(),
            handshake_timeout: Duration::from_secs(2),
            max_connections: 32,
            max_concurrent_streams: 128,
            max_header_list_size: 16 * 1024,
            drain_timeout: Duration::from_secs(2),
        };
        let task = tokio::spawn(tatarus_gateway::serve(
            listener,
            Arc::new(tls),
            gateway.clone(),
            options,
            counters.clone(),
            async move {
                let _ = stop.await;
            },
        ));
        Self {
            addr,
            pki,
            counters,
            gateway,
            shutdown: Some(shutdown),
            task: Some(task),
        }
    }

    /// Connects as `id` and completes the HTTP/2 handshake.
    pub async fn connect_as(&self, id: &SpiffeId) -> Result<SendRequest<GrpcBody>, String> {
        let client = client_config(self.pki.source(id), ExpectedServer::Exact(gateway_id()))
            .map_err(|e| e.to_string())?;
        let tcp = TcpStream::connect(self.addr)
            .await
            .map_err(|e| e.to_string())?;
        // As Envoy does on its gRPC connections: without it, a request's
        // HEADERS and DATA frames wait on the peer's delayed ACK.
        tcp.set_nodelay(true).map_err(|e| e.to_string())?;
        let (tls, _peer) = client
            .connect_with_alpn(tcp, b"h2")
            .await
            .map_err(|e| e.to_string())?;
        let (sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(sender)
    }

    pub async fn envoy(&self) -> SendRequest<GrpcBody> {
        self.connect_as(&envoy_id()).await.unwrap()
    }

    pub async fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        }
    }
}

/// A request body the test writes frames into.
pub fn body_channel() -> (mpsc::Sender<Frame<Bytes>>, GrpcBody) {
    let (tx, rx) = mpsc::channel(16);
    (tx, GrpcBody::streaming(rx))
}

pub fn grpc_request(path: &str, body: GrpcBody, timeout: Option<&str>) -> Request<GrpcBody> {
    let mut builder = Request::post(format!("https://gateway{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers");
    if let Some(timeout) = timeout {
        builder = builder.header("grpc-timeout", timeout);
    }
    builder.body(body).unwrap()
}

/// The status of a finished gRPC reply: from the trailers, or from the
/// headers of a trailers-only reply.
pub fn grpc_status(headers: &HeaderMap, trailers: Option<&HeaderMap>) -> Option<u8> {
    trailers
        .and_then(|t| t.get("grpc-status"))
        .or_else(|| headers.get("grpc-status"))
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
}

/// A unary call with raw request bytes.
pub async fn unary_raw(
    sender: &mut SendRequest<GrpcBody>,
    path: &str,
    frames: Vec<Bytes>,
    timeout: Option<&str>,
) -> (Option<u8>, Vec<Bytes>) {
    let (tx, body) = body_channel();
    let response = {
        let request = sender.send_request(grpc_request(path, body, timeout));
        for frame in frames {
            tx.send(Frame::data(frame)).await.unwrap();
        }
        drop(tx);
        request.await.unwrap()
    };
    let (parts, body) = response.into_parts();
    let collected = body.collect().await.unwrap();
    let trailers = collected.trailers().cloned();
    let bytes = collected.to_bytes();
    let mut decoder = Decoder::new(1 << 20);
    decoder.push(&bytes).unwrap();
    let mut messages = Vec::new();
    while let Some(message) = decoder.next_message().unwrap() {
        messages.push(message);
    }
    (grpc_status(&parts.headers, trailers.as_ref()), messages)
}

pub async fn check(
    sender: &mut SendRequest<GrpcBody>,
    request: &proto::CheckRequest,
) -> (Option<u8>, Option<proto::CheckResponse>) {
    let (status, messages) = unary_raw(
        sender,
        tatarus_gateway::CHECK_PATH,
        vec![grpc::encode(request).unwrap()],
        None,
    )
    .await;
    let response = messages
        .into_iter()
        .next()
        .map(|m| grpc::decode::<proto::CheckResponse>(m).unwrap());
    (status, response)
}

/// A check for the [`callers`] caller, as Envoy configured with
/// `SANITIZE` sends it.
pub fn check_request(token: Option<&str>, route: &str) -> proto::CheckRequest {
    check_request_from(token, route, callers().leaf.cert_chain_pem(), None)
}

/// A check for the caller whose leaf certificate is `leaf_pem`, with
/// `x-forwarded-client-cert: xfcc` when given.
pub fn check_request_from(
    token: Option<&str>,
    route: &str,
    leaf_pem: &str,
    xfcc: Option<&str>,
) -> proto::CheckRequest {
    let mut headers = BTreeMap::new();
    if let Some(xfcc) = xfcc {
        headers.insert("x-forwarded-client-cert".to_owned(), xfcc.to_owned());
    }
    headers.insert(":method".to_owned(), "POST".to_owned());
    headers.insert(":path".to_owned(), "/mcp".to_owned());
    headers.insert(":authority".to_owned(), "payments.internal".to_owned());
    headers.insert("content-type".to_owned(), "application/json".to_owned());
    headers.insert("x-forwarded-for".to_owned(), "203.0.113.7".to_owned());
    headers.insert("mcp-protocol-version".to_owned(), PROTOCOL.to_owned());
    headers.insert(
        "mcp-session-id".to_owned(),
        "sess-7f3a9c01b2d4e6f8".to_owned(),
    );
    if let Some(token) = token {
        headers.insert("authorization".to_owned(), format!("Bearer {token}"));
    }
    let mut extensions = BTreeMap::new();
    extensions.insert(
        tatarus_gateway::ROUTE_EXTENSION.to_owned(),
        route.to_owned(),
    );
    proto::CheckRequest {
        attributes: Some(proto::AttributeContext {
            source: Some(proto::Peer {
                service: String::new(),
                principal: caller_id().as_str().to_owned(),
                certificate: url_encode(leaf_pem),
            }),
            destination: None,
            request: Some(proto::AttributeRequest {
                http: Some(proto::AttributeHttpRequest {
                    id: "1".to_owned(),
                    method: "POST".to_owned(),
                    headers,
                    path: "/mcp".to_owned(),
                    host: "payments.internal".to_owned(),
                    scheme: "https".to_owned(),
                    size: 0,
                    protocol: "HTTP/2".to_owned(),
                    header_map: None,
                }),
            }),
            context_extensions: extensions,
            metadata_context: None,
        }),
    }
}

/// The handle an allowed check returned.
pub fn handle_of(response: &proto::CheckResponse) -> String {
    response
        .dynamic_metadata
        .as_ref()
        .and_then(|m| m.string(tatarus_gateway::HANDLE_FIELD))
        .unwrap()
        .to_owned()
}

/// One `ext_proc` stream, driven as Envoy drives it.
pub struct ProcStream {
    tx: Option<mpsc::Sender<Frame<Bytes>>>,
    body: Incoming,
    decoder: Decoder,
    pub status: Option<u8>,
    pub ended: bool,
}

impl ProcStream {
    pub async fn open(sender: &mut SendRequest<GrpcBody>, timeout: Option<&str>) -> Self {
        let (tx, body) = body_channel();
        let response = sender
            .send_request(grpc_request(tatarus_gateway::PROCESS_PATH, body, timeout))
            .await
            .unwrap();
        let status = grpc_status(response.headers(), None);
        Self {
            tx: Some(tx),
            body: response.into_body(),
            decoder: Decoder::new(1 << 20),
            status,
            ended: status.is_some(),
        }
    }

    pub async fn send_raw(&mut self, bytes: Bytes) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(Frame::data(bytes)).await;
        }
    }

    pub async fn send(&mut self, request: &proto::ProcessingRequest) {
        self.send_raw(grpc::encode(request).unwrap()).await;
    }

    pub fn close_send(&mut self) {
        self.tx = None;
    }

    /// The next reply, or `None` once the stream has ended (see `status`).
    pub async fn recv(&mut self) -> Option<proto::ProcessingResponse> {
        loop {
            if let Some(message) = self.decoder.next_message().unwrap() {
                return Some(grpc::decode(message).unwrap());
            }
            if self.ended {
                return None;
            }
            match tokio::time::timeout(Duration::from_secs(5), self.body.frame())
                .await
                .expect("ext_proc reply in time")
            {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => self.decoder.push(&data).unwrap(),
                    Err(frame) => {
                        if let Ok(trailers) = frame.into_trailers() {
                            self.status = grpc_status(&trailers, None);
                        }
                        self.ended = true;
                    }
                },
                Some(Err(_)) | None => self.ended = true,
            }
        }
    }
}

pub fn metadata_with_handle(handle: &str) -> proto::Metadata {
    let mut filter_metadata = BTreeMap::new();
    filter_metadata.insert(
        tatarus_gateway::AUTHZ_NAMESPACE.to_owned(),
        proto::Struct::with_string(tatarus_gateway::HANDLE_FIELD, handle.to_owned()),
    );
    proto::Metadata { filter_metadata }
}

pub fn header(key: &str, value: &str) -> proto::HeaderValue {
    proto::HeaderValue {
        key: key.to_owned(),
        value: String::new(),
        raw_value: value.as_bytes().to_vec(),
    }
}

pub fn request_headers(handle: Option<&str>, body_len: usize) -> proto::ProcessingRequest {
    proto::ProcessingRequest {
        request: Some(proto::processing_request::Request::RequestHeaders(
            proto::HttpHeaders {
                headers: Some(proto::HeaderMap {
                    headers: vec![
                        header(":method", "POST"),
                        header(":path", "/mcp"),
                        header(":authority", "payments.internal"),
                        header("content-type", "application/json"),
                        header("accept", "application/json, text/event-stream"),
                        header("mcp-protocol-version", PROTOCOL),
                        header("mcp-session-id", "sess-7f3a9c01b2d4e6f8"),
                        header("content-length", &body_len.to_string()),
                        header("x-forwarded-for", "203.0.113.7"),
                    ],
                }),
                end_of_stream: false,
            },
        )),
        metadata_context: handle.map(metadata_with_handle),
        observability_mode: false,
        protocol_config: Some(proto::ProtocolConfiguration {
            request_body_mode: proto::BODY_SEND_MODE_BUFFERED,
            response_body_mode: proto::BODY_SEND_MODE_BUFFERED,
            send_body_without_waiting_for_header_response: false,
        }),
    }
}

pub fn request_body(body: &[u8], end_of_stream: bool) -> proto::ProcessingRequest {
    proto::ProcessingRequest {
        request: Some(proto::processing_request::Request::RequestBody(
            proto::HttpBody {
                body: Bytes::copy_from_slice(body),
                end_of_stream,
            },
        )),
        ..Default::default()
    }
}

pub fn response_headers(content_type: &str) -> proto::ProcessingRequest {
    proto::ProcessingRequest {
        request: Some(proto::processing_request::Request::ResponseHeaders(
            proto::HttpHeaders {
                headers: Some(proto::HeaderMap {
                    headers: vec![
                        header(":status", "200"),
                        header("content-type", content_type),
                    ],
                }),
                end_of_stream: false,
            },
        )),
        ..Default::default()
    }
}

pub fn response_body(body: &[u8]) -> proto::ProcessingRequest {
    proto::ProcessingRequest {
        request: Some(proto::processing_request::Request::ResponseBody(
            proto::HttpBody {
                body: Bytes::copy_from_slice(body),
                end_of_stream: true,
            },
        )),
        ..Default::default()
    }
}

pub fn tools_call(amount: u32) -> Vec<u8> {
    format!(
        r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"{TOOL}","arguments":{{"amount_usd":{amount}}}}}}}"#
    )
    .into_bytes()
}

/// The immediate response in `reply`, if it is one.
pub fn immediate(reply: &proto::ProcessingResponse) -> Option<&proto::ImmediateResponse> {
    match &reply.response {
        Some(proto::processing_response::Response::ImmediateResponse(i)) => Some(i),
        _ => None,
    }
}

/// The common response of a request-body reply, if it is one.
pub fn request_body_reply(reply: &proto::ProcessingResponse) -> Option<&proto::CommonResponse> {
    match &reply.response {
        Some(proto::processing_response::Response::RequestBody(b)) => b.response.as_ref(),
        _ => None,
    }
}

pub fn set_header<'a>(mutation: &'a proto::HeaderMutation, name: &str) -> Option<&'a [u8]> {
    mutation
        .set_headers
        .iter()
        .filter_map(|o| o.header.as_ref())
        .find(|h| h.key == name)
        .map(proto::HeaderValue::bytes)
}
