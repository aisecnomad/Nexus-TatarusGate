//! The server over real mutual TLS and HTTP/2, with Envoy played by a gRPC
//! client.
//!
//! The tests above play one stream message by message. These run the whole
//! stack: `tatarus_net::serve` (TLS 1.3, the SPIFFE identity of the peer,
//! HTTP/2), the shell (allowlist, claims, caps), the framing, and the
//! enforcement over the same scripted assembly. What they add is the
//! transport: who the peer is comes from its certificate and from nothing it
//! says, a claim is bound to the connection it was given to, and every cap is
//! met by real bytes on a real stream.

use std::net::SocketAddr;
use std::pin::Pin;

use bytes::{Buf, Bytes, BytesMut};
use http::{Request as HttpRequestHead, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use tatarus_core::{ManualClock, PodUid, TrustDomain, UnixMillis};
use tatarus_devpki::DevCa;
use tatarus_net::{
    BoxError, ClientTls, ExpectedServer, IdentitySource, ServerLimits, ServerTlsPolicy,
    ShutdownReport, WorkloadIdentity, serve,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use super::*;
use crate::claims::Holder;
use crate::grpc::{self, CHECK_PATH, PROCESS_PATH};
use crate::proto::{CheckResponse, Metadata, check_response};
use crate::shell::{Enforcement, Lane, Shell, ShellConfig};
use crate::stream::RequestBody;
use crate::testing::ChannelBody;
use crate::translate::{self, CLAIM_KEY};

/// The time every certificate is issued at: the clock of both ends.
const NOW: UnixMillis = UnixMillis(1_795_478_400_000);
const HOUR: Duration = Duration::from_secs(60 * 60);
/// How long any wait may take. A test that reaches it has hung.
const PATIENCE: Duration = Duration::from_secs(20);

/// The allowed Envoy, and the server it calls.
const ENVOY: &str = "ns/edge/sa/envoy";
const GATE: &str = "ns/tatarus/sa/gate";
/// The pod the server runs as. Its instance is in the certificate as a DNS name, which is what a
/// client that checks host names (grpc-go does) verifies the server by.
const GATE_POD: u8 = 99;

/// The gRPC status codes these tests expect.
const INVALID_ARGUMENT: i32 = 3;
const DEADLINE_EXCEEDED: i32 = 4;
const PERMISSION_DENIED: i32 = 7;
const RESOURCE_EXHAUSTED: i32 = 8;
const FAILED_PRECONDITION: i32 = 9;
const UNIMPLEMENTED: i32 = 12;

fn spiffe(path: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://corp.example/{path}")).unwrap()
}

fn pod(n: u8) -> PodUid {
    PodUid::parse(&format!("8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c{n:02}")).unwrap()
}

// ---- The authority and the server ---------------------------------------------------------

/// A development authority and the clock its certificates are judged by.
struct Pki {
    ca: DevCa,
    clock: Arc<ManualClock>,
    /// The instant certificates are issued at, and the clock reads.
    now: UnixMillis,
}

impl Pki {
    /// An authority at the fixed instant the tests use.
    fn new() -> Self {
        Self::at(NOW)
    }

    /// An authority at `now`. A client with a clock of its own (Envoy, grpc-go
    /// when it is not told one) needs certificates that are valid by it.
    fn at(now: UnixMillis) -> Self {
        Self {
            ca: DevCa::generate(&TrustDomain::parse("corp.example").unwrap()).unwrap(),
            clock: Arc::new(ManualClock::new(now)),
            now,
        }
    }

    fn source(&self, id: &SpiffeId, pod: Option<&PodUid>) -> Arc<IdentitySource> {
        let issued = self.ca.issue_workload(id, pod, HOUR, self.now).unwrap();
        let identity = WorkloadIdentity::from_pem(
            issued.cert_chain_pem().as_bytes(),
            issued.private_key_pem().as_bytes(),
            self.ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        IdentitySource::fixed(identity, self.clock.clone())
    }
}

/// The shell, served over mutual TLS on a loopback port.
struct Server<E: Enforcement = EnvoyPath<Scenario>> {
    addr: SocketAddr,
    pki: Pki,
    /// What the scripted assembly recorded. Empty for any other enforcement.
    log: Log,
    shell: Shell<E>,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<ShutdownReport>,
}

impl Server {
    async fn start(scenario: Scenario) -> Self {
        Self::tuned(scenario, |_| {}).await
    }

    /// The server over an authority of the caller's, for a client that has to be able to verify
    /// it by its own clock, and with a shell the caller configures.
    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "x86_64")),
        allow(dead_code, reason = "only the tests that run Envoy use it")
    )]
    async fn start_tuned(
        pki: Pki,
        scenario: Scenario,
        tune: impl FnOnce(&mut ShellConfig),
    ) -> Self {
        let log = Arc::clone(&scenario.log);
        Self::around_with(pki, EnvoyPath::new(scenario), log, tune).await
    }

    async fn tuned(scenario: Scenario, tune: impl FnOnce(&mut ShellConfig)) -> Self {
        let log = Arc::clone(&scenario.log);
        Self::around(EnvoyPath::new(scenario), log, tune).await
    }
}

impl<E: Enforcement> Server<E> {
    async fn around(enforcement: E, log: Log, tune: impl FnOnce(&mut ShellConfig)) -> Self {
        Self::around_with(Pki::new(), enforcement, log, tune).await
    }

    async fn around_with(
        pki: Pki,
        enforcement: E,
        log: Log,
        tune: impl FnOnce(&mut ShellConfig),
    ) -> Self {
        let mut config = ShellConfig::new(vec![spiffe(ENVOY)]);
        tune(&mut config);
        let shell = Shell::new(config, enforcement).unwrap();
        // Callers must carry a pod instance, as Envoy's workload certificates
        // do: the claim is bound to it.
        let policy = ServerTlsPolicy {
            allowed_trust_domains: std::iter::once(TrustDomain::parse("corp.example").unwrap())
                .collect(),
            require_pod_uid: true,
        };
        let tls =
            tatarus_net::server_config(pki.source(&spiffe(GATE), Some(&pod(GATE_POD))), policy)
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(serve(
            listener,
            tls,
            ServerLimits::default(),
            shell.handler(),
            async move {
                stopped.await.ok();
            },
        ));
        Self {
            addr,
            pki,
            log,
            shell,
            stop: Some(stop),
            task,
        }
    }

    /// Stops the server, and waits until it has ended: its port is closed when this returns.
    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "x86_64")),
        allow(dead_code, reason = "only the tests that run Envoy use it")
    )]
    async fn stop(&mut self) -> ShutdownReport {
        if let Some(stop) = self.stop.take() {
            stop.send(()).ok();
        }
        timeout(PATIENCE, &mut self.task)
            .await
            .expect("the server did not end")
            .unwrap()
    }

    /// The TLS identity of a workload with this SPIFFE ID and pod instance.
    fn identity(&self, path: &str, pod_n: u8) -> ClientTls {
        let source = self.pki.source(&spiffe(path), Some(&pod(pod_n)));
        tatarus_net::client_config(source, ExpectedServer::Exact(spiffe(GATE))).unwrap()
    }

    /// The allowed Envoy, as the pod with this number.
    fn envoy(&self, pod_n: u8) -> ClientTls {
        self.identity(ENVOY, pod_n)
    }

    async fn link(&self, tls: &ClientTls) -> Link {
        Link::connect(self.addr, tls).await
    }

    /// Waits until the log satisfies `condition`.
    async fn eventually(&self, what: &str, condition: impl Fn(&Record) -> bool) {
        let deadline = tokio::time::Instant::now().checked_add(PATIENCE).unwrap();
        loop {
            if condition(&self.log.lock().unwrap()) {
                return;
            }
            assert!(tokio::time::Instant::now() < deadline, "never: {what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

impl<E: Enforcement> Drop for Server<E> {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            // The server may already have ended.
            stop.send(()).ok();
        }
    }
}

// ---- The client --------------------------------------------------------------------------

/// One HTTP/2 connection to the server.
struct Link {
    sender: SendRequest<RequestBody>,
}

impl Link {
    async fn connect(addr: SocketAddr, tls: &ClientTls) -> Self {
        let tcp = TcpStream::connect(addr).await.unwrap();
        // The handshake fails unless the server answers with h2 and proves
        // the identity this client expects.
        let (secured, _server) = tls.connect_with_alpn(tcp, b"h2").await.unwrap();
        let (sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(secured))
                .await
                .unwrap();
        tokio::spawn(async move {
            connection.await.ok();
        });
        Self { sender }
    }

    /// Starts a call. `first` is sent at once and the request stays open for
    /// more until [`Call::half_close`].
    async fn open(&mut self, path: &str, extra: &[(&str, &str)], first: Option<Bytes>) -> Call {
        self.open_as(path, "application/grpc", "POST", extra, first, false)
            .await
    }

    /// Starts a call whose request ends with `first`. A server that waits for
    /// the rest of a message does not answer until it sees the end, so the
    /// end must be sent before the answer is waited for.
    async fn open_closed(&mut self, path: &str, first: Bytes) -> Call {
        self.open_as(path, "application/grpc", "POST", &[], Some(first), true)
            .await
    }

    async fn open_as(
        &mut self,
        path: &str,
        content_type: &str,
        method: &str,
        extra: &[(&str, &str)],
        first: Option<Bytes>,
        close: bool,
    ) -> Call {
        let (feed, body) = ChannelBody::open();
        if let Some(first) = first {
            feed.send(Ok(first)).unwrap();
        }
        let feed = (!close).then_some(feed);
        let mut head = HttpRequestHead::builder()
            .method(method)
            .uri(format!("https://gate.example{path}"))
            .header("content-type", content_type)
            .header("te", "trailers");
        for (name, value) in extra {
            head = head.header(*name, *value);
        }
        let response = timeout(PATIENCE, self.sender.send_request(head.body(body).unwrap()))
            .await
            .expect("the server answered in time")
            .expect("the call was answered");
        let (head, body) = response.into_parts();
        Call {
            feed,
            status: head.status,
            headers: head.headers,
            body: Box::pin(body),
            buffer: BytesMut::new(),
            trailers: None,
            ended: false,
        }
    }

    /// A Check: one message, and the answer to it.
    async fn check(&mut self, request: &CheckRequest) -> Checked {
        let mut call = self.open_closed(CHECK_PATH, framed(request)).await;
        let answer = call.message::<CheckResponse>().await;
        let status = call.status().await;
        Checked { answer, status }
    }

    /// A Check that is allowed, and the claim it gives.
    async fn admitted(&mut self) -> String {
        let checked = self.check(&check_wire_with(&[])).await;
        let answer = checked.answer.expect("a check answer");
        assert_eq!(answer.status.unwrap().code, 0, "the check was refused");
        answer
            .dynamic_metadata
            .as_ref()
            .and_then(|metadata| metadata.string(CLAIM_KEY))
            .expect("a claim")
            .to_owned()
    }

    /// Opens a stream for `claim`, with the sample request's headers first.
    async fn process(&mut self, claim: &str) -> Call {
        self.process_first(&first_with(claim)).await
    }

    async fn process_first(&mut self, first: &ProcessingRequest) -> Call {
        self.open(PROCESS_PATH, &[], Some(framed(first))).await
    }
}

/// What a Check was answered with.
struct Checked {
    /// The message, if the call had one.
    answer: Option<CheckResponse>,
    /// The gRPC status the call ended with.
    status: Option<i32>,
}

impl Checked {
    /// The HTTP status of a refusal.
    fn denied_with(&self) -> Option<i32> {
        match self.answer.as_ref()?.http_response.as_ref()? {
            check_response::HttpResponse::DeniedResponse(denied) => {
                Some(denied.status.as_ref()?.code)
            }
            check_response::HttpResponse::OkResponse(_) => None,
        }
    }
}

/// One call, as the client sees it.
struct Call {
    feed: Option<mpsc::UnboundedSender<Result<Bytes, BoxError>>>,
    status: StatusCode,
    headers: http::HeaderMap,
    body: Pin<Box<Incoming>>,
    buffer: BytesMut,
    trailers: Option<http::HeaderMap>,
    ended: bool,
}

impl Call {
    fn send(&self, message: &impl Message) {
        self.send_bytes(framed(message));
    }

    fn send_bytes(&self, bytes: Bytes) {
        if let Some(feed) = &self.feed {
            // A call the server has already ended does not read it.
            feed.send(Ok(bytes)).ok();
        }
    }

    /// Ends the request: Envoy has nothing more to send.
    fn half_close(&mut self) {
        self.feed = None;
    }

    /// Reads one more frame of the response into the buffer. `false` at the end.
    async fn fill(&mut self) -> bool {
        if self.ended {
            return false;
        }
        let frame = timeout(PATIENCE, self.body.frame())
            .await
            .expect("the server kept to its deadlines");
        match frame {
            Some(Ok(frame)) => match frame.into_data() {
                Ok(data) => self.buffer.extend_from_slice(&data),
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        self.trailers = Some(trailers);
                    }
                }
            },
            // Reset by the server: there is no status.
            Some(Err(_)) | None => self.ended = true,
        }
        true
    }

    fn pop(&mut self) -> Option<Bytes> {
        let prefix = self.buffer.get(..5)?;
        assert_eq!(prefix[0], 0, "the server never compresses");
        let length = usize::try_from(u32::from_be_bytes([
            prefix[1], prefix[2], prefix[3], prefix[4],
        ]))
        .unwrap();
        let total = length.saturating_add(5);
        if self.buffer.len() < total {
            return None;
        }
        let mut message = self.buffer.split_to(total);
        message.advance(5);
        Some(message.freeze())
    }

    /// The next message, or `None` at the end of the call.
    async fn message<M: Message + Default>(&mut self) -> Option<M> {
        loop {
            if let Some(payload) = self.pop() {
                return Some(M::decode(payload).expect("the server sends well-formed messages"));
            }
            if !self.fill().await {
                return None;
            }
        }
    }

    /// Reads to the end, and returns the gRPC status the call ended with.
    async fn status(&mut self) -> Option<i32> {
        while self.fill().await {}
        // A call that ends before any message carries its status in the
        // headers (gRPC's "trailers-only" form).
        self.trailers
            .as_ref()
            .and_then(|trailers| trailers.get("grpc-status"))
            .or_else(|| self.headers.get("grpc-status"))
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse().ok())
    }
}

fn framed(message: &impl Message) -> Bytes {
    grpc::encode_message(message).unwrap()
}

/// The first message of a stream, naming the claim as Envoy forwards it.
fn first_with(claim: &str) -> ProcessingRequest {
    ProcessingRequest {
        metadata_context: Some(Metadata::with_string(
            ShellConfig::AUTHZ_NAMESPACE,
            CLAIM_KEY,
            claim,
        )),
        ..first()
    }
}

/// A claim that is well formed and was never given to anyone.
fn unissued_claim() -> String {
    "0123456789abcdef0123456789abcdef".to_owned()
}

/// A request that nobody enforced: no gate was asked, nothing is owed or
/// pending.
fn untouched<E: Enforcement>(server: &Server<E>) {
    let record = server.log.lock().unwrap();
    assert!(record.order.is_empty(), "{:?}", record.order);
    assert!(record.settled.is_empty(), "{:?}", record.settled);
    assert_eq!(server.shell.pending(), 0);
}

// ---- A governed call ----------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_governed_call_runs_the_whole_exchange_over_mutual_tls() {
    let server = Server::start(Scenario::new()).await;
    let mut link = server.link(&server.envoy(1)).await;

    // The Check: allowed, with the headers to remove and the claim.
    let checked = link.check(&check_wire_with(&[])).await;
    assert_eq!(checked.status, Some(0));
    let answer = checked.answer.unwrap();
    assert_eq!(answer.status.as_ref().unwrap().code, 0);
    let Some(check_response::HttpResponse::OkResponse(ok)) = &answer.http_response else {
        panic!("not an allow: {answer:?}");
    };
    assert!(
        ok.headers_to_remove
            .iter()
            .any(|name| name == "authorization")
    );
    let claim = answer
        .dynamic_metadata
        .as_ref()
        .and_then(|metadata| metadata.string(CLAIM_KEY))
        .unwrap()
        .to_owned();
    assert_eq!(claim.len(), 32);
    assert_eq!(server.shell.pending(), 1);

    // The stream: headers, the released body with its credential, the
    // response, the delivered body.
    let mut call = link.process(&claim).await;
    assert_eq!(call.status, StatusCode::OK);
    let answer: ProcessingResponse = call.message().await.unwrap();
    assert_eq!(kind(&answer), "request_headers");
    call.send(&request_body(CLIENT_BODY, true));
    let release: ProcessingResponse = call.message().await.unwrap();
    assert_eq!(kind(&release), "request_body");
    assert_eq!(replacement(common(&release)), Some(CANONICAL_BODY));
    assert_eq!(
        set(common(&release), "authorization"),
        Some(format!("Bearer {MINTED}").as_bytes())
    );
    call.send(&response_headers("200", false));
    let answer: ProcessingResponse = call.message().await.unwrap();
    assert_eq!(kind(&answer), "response_headers");
    call.send(&response_body(BACKEND_BODY, true));
    let delivered: ProcessingResponse = call.message().await.unwrap();
    assert_eq!(kind(&delivered), "response_body");
    assert_eq!(replacement(common(&delivered)), Some(RELEASED_BODY));
    assert_eq!(call.status().await, Some(0));

    let record = server.log.lock().unwrap();
    assert_eq!(record.order, ["engine", "intent", "exchange", "inspect"]);
    assert_eq!(record.inspections, [(200, BACKEND_BODY.to_vec())]);
    assert!(record.settled.is_empty(), "a clean call owes nothing");
    drop(record);
    assert_eq!(server.shell.pending(), 0);
}

// ---- Who may speak ------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_workload_that_is_not_an_allowed_envoy_is_answered_by_neither_method() {
    let server = Server::start(Scenario::new()).await;
    let intruder = server.identity("ns/edge/sa/intruder", 1);
    let mut link = server.link(&intruder).await;

    let checked = link.check(&check_wire_with(&[])).await;
    assert!(checked.answer.is_none());
    assert_eq!(checked.status, Some(PERMISSION_DENIED));

    let mut call = link.process(&unissued_claim()).await;
    assert_eq!(call.status().await, Some(PERMISSION_DENIED));
    // Not even the method is learned: an unknown one gets the same answer.
    let mut call = link.open("/no.such.Service/Method", &[], None).await;
    assert_eq!(call.status().await, Some(PERMISSION_DENIED));
    untouched(&server);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_workload_that_is_not_an_allowed_envoy_cannot_burn_anothers_claim() {
    let server = Server::start(Scenario::new()).await;
    let mut envoy = server.link(&server.envoy(1)).await;
    let claim = envoy.admitted().await;

    let mut intruder = server
        .link(&server.identity("ns/edge/sa/intruder", 1))
        .await;
    let mut call = intruder.process(&claim).await;
    assert_eq!(call.status().await, Some(PERMISSION_DENIED));

    // It was refused before the claim was looked at: the Envoy's is intact.
    assert_eq!(server.shell.pending(), 1);
    let mut call = envoy.process(&claim).await;
    let answer: ProcessingResponse = call.message().await.unwrap();
    assert_eq!(kind(&answer), "request_headers");
}

// ---- The claim ----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claim_is_good_for_one_stream() {
    let server = Server::start(Scenario::new()).await;
    let mut link = server.link(&server.envoy(1)).await;
    let claim = link.admitted().await;

    let mut first = link.process(&claim).await;
    let answer: ProcessingResponse = first.message().await.unwrap();
    assert_eq!(kind(&answer), "request_headers");

    // Replayed, on the same connection or another, it is not good again.
    let mut replay = link.process(&claim).await;
    assert_eq!(replay.status().await, Some(PERMISSION_DENIED));
    let mut other = server.link(&server.envoy(1)).await;
    let mut replay = other.process(&claim).await;
    assert_eq!(replay.status().await, Some(PERMISSION_DENIED));

    // The stream it did open is undisturbed.
    first.send(&request_body(CLIENT_BODY, true));
    let release: ProcessingResponse = first.message().await.unwrap();
    assert_eq!(kind(&release), "request_body");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claim_is_bound_to_the_pod_that_was_checked() {
    let server = Server::start(Scenario::new()).await;
    let mut checked_by = server.link(&server.envoy(1)).await;
    let claim = checked_by.admitted().await;

    // Another replica of the same service: the same SPIFFE ID, another pod.
    let mut sibling = server.link(&server.envoy(2)).await;
    let mut call = sibling.process(&claim).await;
    assert_eq!(call.status().await, Some(PERMISSION_DENIED));

    // A claim shown by the wrong holder is destroyed, so the right one cannot
    // be made to wait on it, and what the request reserved goes back.
    let mut call = checked_by.process(&claim).await;
    assert_eq!(call.status().await, Some(PERMISSION_DENIED));
    server
        .eventually("the reservation was given back", |record| {
            record.settled.len() == 1
        })
        .await;
    assert_eq!(
        settled_once(&server.log).budget,
        Budget::Release(Reservation(7))
    );
    assert_eq!(server.shell.pending(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claim_that_was_never_issued_or_is_malformed_opens_nothing() {
    let server = Server::start(Scenario::new()).await;
    let mut link = server.link(&server.envoy(1)).await;
    let real = link.admitted().await;

    let wrong = [
        unissued_claim(),
        String::new(),
        "z".repeat(32),
        real.to_uppercase(),
        format!("{real}00"),
        real[..31].to_owned(),
        format!(" {real}"),
    ];
    for claim in &wrong {
        let mut call = link.process(claim).await;
        assert_eq!(
            call.status().await,
            Some(PERMISSION_DENIED),
            "{claim:?} was accepted"
        );
    }
    // None of that touched the real claim.
    assert_eq!(server.shell.pending(), 1);
    let mut call = link.process(&real).await;
    let answer: ProcessingResponse = call.message().await.unwrap();
    assert_eq!(kind(&answer), "request_headers");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_that_does_not_carry_the_claim_where_envoy_puts_it_is_refused() {
    let server = Server::start(Scenario::new()).await;
    let mut link = server.link(&server.envoy(1)).await;
    let claim = link.admitted().await;

    let elsewhere = [
        // No metadata at all.
        first(),
        // The right key in a namespace that is not the ext_authz filter's.
        ProcessingRequest {
            metadata_context: Some(Metadata::with_string(
                "envoy.filters.http.other",
                CLAIM_KEY,
                &claim,
            )),
            ..first()
        },
        // The right namespace and another key.
        ProcessingRequest {
            metadata_context: Some(Metadata::with_string(
                ShellConfig::AUTHZ_NAMESPACE,
                "claim",
                &claim,
            )),
            ..first()
        },
    ];
    for message in &elsewhere {
        let mut call = link.process_first(message).await;
        assert_eq!(call.status().await, Some(PERMISSION_DENIED));
    }
    assert_eq!(server.shell.pending(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claim_that_is_not_redeemed_in_time_gives_the_reservation_back() {
    let server = Server::tuned(Scenario::new(), |config| {
        config.claim_ttl = Duration::from_millis(150);
    })
    .await;
    let mut link = server.link(&server.envoy(1)).await;
    let claim = link.admitted().await;

    server
        .eventually("the reservation was given back", |record| {
            record.settled.len() == 1
        })
        .await;
    assert_eq!(
        settled_once(&server.log).budget,
        Budget::Release(Reservation(7))
    );
    // Too late: the claim is gone.
    let mut call = link.process(&claim).await;
    assert_eq!(call.status().await, Some(PERMISSION_DENIED));
}

// ---- What the server will carry -----------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_over_its_cap_is_refused_before_it_is_read() {
    let server = Server::tuned(Scenario::new(), |config| {
        config.max_check_bytes = 1024;
        config.max_stream_message_bytes = 2048;
    })
    .await;
    let mut link = server.link(&server.envoy(1)).await;

    // A frame that declares more than the cap allows, with none of it sent.
    let declares = |length: u32| {
        let mut prefix = vec![0];
        prefix.extend_from_slice(&length.to_be_bytes());
        Bytes::from(prefix)
    };
    let mut call = link.open(CHECK_PATH, &[], Some(declares(4096))).await;
    assert_eq!(call.status().await, Some(RESOURCE_EXHAUSTED));
    let mut call = link.open(PROCESS_PATH, &[], Some(declares(4096))).await;
    assert_eq!(call.status().await, Some(RESOURCE_EXHAUSTED));

    // And one that really is that big.
    let bulky = check_wire_with(&[("x-bulk", &"a".repeat(4096))]);
    let checked = link.check(&bulky).await;
    assert_eq!(checked.status, Some(RESOURCE_EXHAUSTED));
    untouched(&server);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_that_is_compressed_truncated_or_garbled_is_refused() {
    let server = Server::start(Scenario::new()).await;
    let mut link = server.link(&server.envoy(1)).await;
    let cases: [(&str, Bytes, i32); 4] = [
        // No message at all.
        ("empty", Bytes::new(), INVALID_ARGUMENT),
        // The compressed flag: nothing here decompresses.
        (
            "compressed",
            Bytes::from_static(&[1, 0, 0, 0, 0]),
            UNIMPLEMENTED,
        ),
        // Nine bytes declared, two sent, then the end.
        (
            "truncated",
            Bytes::from_static(&[0, 0, 0, 0, 9, 1, 2]),
            INVALID_ARGUMENT,
        ),
        // A whole frame that is not a protobuf message.
        (
            "garbled",
            Bytes::from_static(&[0, 0, 0, 0, 3, 0xff, 0xff, 0xff]),
            INVALID_ARGUMENT,
        ),
    ];
    for path in [CHECK_PATH, PROCESS_PATH] {
        for (label, bytes, status) in &cases {
            let mut call = link.open_closed(path, bytes.clone()).await;
            assert_eq!(call.status().await, Some(*status), "{path}: {label}");
        }
    }
    untouched(&server);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_that_is_not_grpc_is_refused_with_an_http_status() {
    let server = Server::start(Scenario::new()).await;
    let mut link = server.link(&server.envoy(1)).await;

    let call = link
        .open_as(CHECK_PATH, "application/json", "POST", &[], None, false)
        .await;
    assert_eq!(call.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let call = link
        .open_as(CHECK_PATH, "application/grpc", "GET", &[], None, false)
        .await;
    assert_eq!(call.status, StatusCode::METHOD_NOT_ALLOWED);
    // A method this server does not have is a gRPC status, not a guess.
    let mut call = link.open("/no.such.Service/Method", &[], None).await;
    assert_eq!(call.status().await, Some(UNIMPLEMENTED));
    // A compression the server does not offer.
    let mut call = link
        .open(CHECK_PATH, &[("grpc-encoding", "gzip")], None)
        .await;
    assert_eq!(call.status().await, Some(UNIMPLEMENTED));
    untouched(&server);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_at_capacity_sheds_a_check_and_recovers() {
    let server = Server::tuned(Scenario::new(), |config| {
        config.max_in_flight = 1;
        config.claim_ttl = Duration::from_millis(300);
    })
    .await;
    let mut link = server.link(&server.envoy(1)).await;

    // The first is admitted and holds the only place until its stream comes
    // or its claim lapses.
    let _held = link.admitted().await;

    // A Check over capacity is turned away before its message is read: one
    // that never finishes its message does not make the server wait for it.
    let partial = Bytes::from_static(&[0, 0, 0, 0, 9, 1, 2]);
    let mut call = timeout(
        Duration::from_secs(2),
        link.open(CHECK_PATH, &[], Some(partial)),
    )
    .await
    .expect("the server did not wait for the message");
    let shed = call.message::<CheckResponse>().await.unwrap();
    assert!(matches!(
        shed.http_response,
        Some(check_response::HttpResponse::DeniedResponse(_))
    ));

    let checked = link.check(&check_wire_with(&[])).await;
    assert_eq!(checked.denied_with(), Some(429));
    let answer = checked.answer.unwrap();
    assert_ne!(
        answer.status.unwrap().code,
        0,
        "a shed Check must not read as OK"
    );
    let Some(check_response::HttpResponse::DeniedResponse(denied)) = &answer.http_response else {
        panic!("not a refusal");
    };
    assert!(
        denied
            .headers
            .iter()
            .filter_map(|option| option.header.as_ref())
            .any(|header| header.key == "retry-after")
    );

    // When the place is free again, the next Check is admitted.
    let deadline = tokio::time::Instant::now().checked_add(PATIENCE).unwrap();
    loop {
        let checked = link.check(&check_wire_with(&[])).await;
        if checked.denied_with().is_none() {
            assert_eq!(checked.answer.unwrap().status.unwrap().code, 0);
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "never recovered");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_that_does_not_begin_with_the_request_headers_is_refused() {
    let server = Server::start(Scenario::new()).await;
    let mut link = server.link(&server.envoy(1)).await;
    let claim = link.admitted().await;
    let wrong_first = ProcessingRequest {
        metadata_context: first_with(&claim).metadata_context,
        ..request_body(CLIENT_BODY, true)
    };
    let mut call = link.process_first(&wrong_first).await;
    // A stream that opens on a body names no request whose headers could be
    // cross-checked; it is refused before the claim is spent.
    assert_eq!(call.status().await, Some(FAILED_PRECONDITION));
    assert_eq!(server.shell.pending(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_claim_travels_under_the_configured_namespace_and_key() {
    let server = Server::tuned(Scenario::new(), |config| {
        config.authz_namespace = "tatarus.edge".to_owned();
        config.claim_key = "gate.claim".to_owned();
    })
    .await;
    let mut link = server.link(&server.envoy(1)).await;
    let checked = link.check(&check_wire_with(&[])).await;
    let metadata = checked.answer.unwrap().dynamic_metadata.unwrap();
    // The default key is not used.
    assert!(metadata.string(CLAIM_KEY).is_none());
    let claim = metadata.string("gate.claim").unwrap().to_owned();

    let under = |namespace: &str, key: &str| ProcessingRequest {
        metadata_context: Some(Metadata::with_string(namespace, key, &claim)),
        ..first()
    };
    for (namespace, key) in [
        (ShellConfig::AUTHZ_NAMESPACE, CLAIM_KEY),
        (ShellConfig::AUTHZ_NAMESPACE, "gate.claim"),
        ("tatarus.edge", CLAIM_KEY),
    ] {
        let mut call = link.process_first(&under(namespace, key)).await;
        assert_eq!(
            call.status().await,
            Some(PERMISSION_DENIED),
            "{namespace}/{key}"
        );
    }
    let mut call = link
        .process_first(&under("tatarus.edge", "gate.claim"))
        .await;
    let answer: ProcessingResponse = call.message().await.unwrap();
    assert_eq!(kind(&answer), "request_headers");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_check_deadline_caps_the_deadline_envoy_sends() {
    let server = Server::tuned(Scenario::new(), |config| {
        config.check_deadline = Duration::from_millis(200);
    })
    .await;
    let mut link = server.link(&server.envoy(1)).await;
    // Envoy offers an hour, and the message never finishes.
    let partial = Bytes::from_static(&[0, 0, 0, 0, 9, 1, 2]);
    let mut call = link
        .open(CHECK_PATH, &[("grpc-timeout", "1H")], Some(partial))
        .await;
    let status = timeout(Duration::from_secs(5), call.status())
        .await
        .expect("the server stopped waiting at its own deadline");
    assert_eq!(status, Some(DEADLINE_EXCEEDED));
    untouched(&server);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_that_never_sends_its_first_message_is_ended() {
    let server = Server::tuned(Scenario::new(), |config| {
        config.claim_ttl = Duration::from_millis(200);
    })
    .await;
    let mut link = server.link(&server.envoy(1)).await;
    // Opened, and then silent.
    let mut call = timeout(Duration::from_secs(5), link.open(PROCESS_PATH, &[], None))
        .await
        .expect("the server stopped waiting");
    assert_eq!(call.status().await, Some(DEADLINE_EXCEEDED));
    untouched(&server);
}

// ---- What the Check is answered with ------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_check_the_gates_refuse_is_answered_with_their_status_and_reason() {
    let mut scenario = Scenario::new();
    scenario.route_rules = RouteRules::Fail;
    let server = Server::start(scenario).await;
    let mut link = server.link(&server.envoy(1)).await;
    let checked = link.check(&check_wire_with(&[])).await;
    assert_eq!(checked.denied_with(), Some(403));
    let answer = checked.answer.as_ref().unwrap();
    // `OK` is how Envoy reads an allow: a refusal must never carry it.
    assert_ne!(answer.status.as_ref().unwrap().code, 0);
    let Some(check_response::HttpResponse::DeniedResponse(denied)) = &answer.http_response else {
        panic!("not a refusal");
    };
    let body: serde_json::Value = serde_json::from_str(&denied.body).unwrap();
    assert_eq!(body["reason"], "route_forbidden");
    // Gate 3 had reserved before the rules refused: it goes back.
    server
        .eventually("the reservation was given back", |record| {
            record.settled.len() == 1
        })
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_check_that_describes_no_request_is_refused_as_malformed() {
    let server = Server::start(Scenario::new()).await;
    let mut link = server.link(&server.envoy(1)).await;
    let checked = link.check(&CheckRequest::default()).await;
    assert_eq!(checked.denied_with(), Some(400));
    untouched(&server);
}

/// What an enforcement that decides nothing does with a Check.
#[derive(Clone)]
enum Conduct {
    /// Ends without giving a verdict.
    Vanish,
    /// Waits past the Check's deadline, then tries to allow, and records
    /// whether it was told that nobody was waiting.
    Late(Arc<Mutex<Option<bool>>>),
}

struct Scripted(Conduct);

impl Enforcement for Scripted {
    async fn run(&self, _request: AuthzRequest, mut lane: Lane) {
        match &self.0 {
            Conduct::Vanish => drop(lane),
            Conduct::Late(told) => {
                tokio::time::sleep(Duration::from_millis(500)).await;
                let refused = lane.allow(Vec::new()).is_err();
                *told.lock().unwrap() = Some(refused);
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_check_whose_enforcement_ends_without_a_verdict_is_refused() {
    let server = Server::around(Scripted(Conduct::Vanish), Log::default(), |_| {}).await;
    let mut link = server.link(&server.envoy(1)).await;
    let checked = link.check(&check_wire_with(&[])).await;
    // Nothing admitted it, and nothing is allowed by default.
    assert_eq!(checked.denied_with(), Some(503));
    assert_ne!(checked.answer.unwrap().status.unwrap().code, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_verdict_that_comes_after_its_check_was_answered_is_refused_to_the_enforcement() {
    let told = Arc::new(Mutex::new(None));
    let server = Server::around(
        Scripted(Conduct::Late(Arc::clone(&told))),
        Log::default(),
        |config| config.check_deadline = Duration::from_millis(150),
    )
    .await;
    let mut link = server.link(&server.envoy(1)).await;
    let checked = link.check(&check_wire_with(&[])).await;
    assert_eq!(checked.denied_with(), Some(503));

    // The enforcement is told that nobody is waiting, so that it gives the
    // request up instead of going on to a stream that will not come.
    let deadline = tokio::time::Instant::now().checked_add(PATIENCE).unwrap();
    loop {
        let learned = *told.lock().unwrap();
        if let Some(refused) = learned {
            assert!(refused, "a late verdict was taken");
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "never tried to allow"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // The request's claim went with it.
    while server.shell.pending() != 0 {
        assert!(tokio::time::Instant::now() < deadline, "the claim stayed");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// ---- The echo of a refusal ----------------------------------------------------------------

impl Checked {
    /// The token a refusal carries, so that it can come back through `Process`.
    fn token(&self) -> String {
        self.answer
            .as_ref()
            .and_then(|answer| answer.dynamic_metadata.as_ref())
            .and_then(|metadata| metadata.string(CLAIM_KEY))
            .expect("a refusal carries a token")
            .to_owned()
    }

    /// The status and the body Envoy makes its local reply from.
    fn local_reply(&self) -> (String, Vec<u8>) {
        let Some(check_response::HttpResponse::DeniedResponse(denied)) = self
            .answer
            .as_ref()
            .and_then(|answer| answer.http_response.as_ref())
        else {
            panic!("not a refusal");
        };
        (
            denied.status.as_ref().unwrap().code.to_string(),
            denied.body.clone().into_bytes(),
        )
    }
}

/// The first message of a stream for a refusal coming back: the headers of Envoy's local reply,
/// with the token where Envoy forwards the metadata of the call.
fn echo_first(token: &str, status: &str, end_of_stream: bool) -> ProcessingRequest {
    ProcessingRequest {
        metadata_context: Some(Metadata::with_string(
            ShellConfig::AUTHZ_NAMESPACE,
            CLAIM_KEY,
            token,
        )),
        protocol_config: Some(buffered_both()),
        ..response_headers(status, end_of_stream)
    }
}

/// A scenario whose route rules refuse every request.
fn refusing() -> Scenario {
    let mut scenario = Scenario::new();
    scenario.route_rules = RouteRules::Fail;
    scenario
}

/// How the server answered a refusal's stream.
struct Echoed {
    answers: Vec<ProcessingResponse>,
    /// The gRPC status the stream ended with.
    status: Option<i32>,
}

impl Echoed {
    fn kinds(&self) -> Vec<&'static str> {
        self.answers.iter().map(kind).collect()
    }
}

/// Plays Envoy's side of a local reply: its headers, then, once they are answered, its body,
/// then, if they are given, bytes more, then the end of its side. It stops at the first answer
/// the server does not give.
async fn echoed(
    link: &mut Link,
    first: &ProcessingRequest,
    body: &ProcessingRequest,
    after: Option<Bytes>,
) -> Echoed {
    let mut call = link.process_first(first).await;
    let mut answers = Vec::new();
    'play: {
        let Some(answer) = call.message::<ProcessingResponse>().await else {
            break 'play;
        };
        answers.push(answer);
        call.send(body);
        let Some(answer) = call.message::<ProcessingResponse>().await else {
            break 'play;
        };
        answers.push(answer);
        if let Some(after) = after {
            call.send_bytes(after);
        }
        call.half_close();
    }
    let status = call.status().await;
    Echoed { answers, status }
}

/// What the server must say to a stream it passes: the headers and the body, each as they are.
fn passed() -> [ProcessingResponse; 2] {
    [
        translate::continue_response_headers(),
        translate::continue_response_body(),
    ]
}

/// Asserts that the refusal in `checked` comes back through `Process` as Envoy plays it, and
/// returns its HTTP status.
async fn comes_back<E: Enforcement>(server: &Server<E>, checked: &Checked) -> String {
    let (status, body) = checked.local_reply();
    let mut envoy = server.link(&server.envoy(1)).await;
    let played = echoed(
        &mut envoy,
        &echo_first(&checked.token(), &status, false),
        &response_body(&body, true),
        None,
    )
    .await;
    assert_eq!(played.answers, passed(), "the {status} did not come back");
    assert_eq!(played.status, Some(0), "the {status} did not end cleanly");
    status
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_the_server_made_comes_back_through_process_as_it_left() {
    let server = Server::start(refusing()).await;
    let mut link = server.link(&server.envoy(1)).await;
    let checked = link.check(&check_wire_with(&[])).await;
    assert_eq!(checked.denied_with(), Some(403));
    let (status, body) = checked.local_reply();

    // Envoy makes a local reply of the refusal and runs it through `ext_proc`, on a connection
    // of its own, as the workload that was refused.
    let mut envoy = server.link(&server.envoy(1)).await;
    let played = echoed(
        &mut envoy,
        &echo_first(&checked.token(), &status, false),
        &response_body(&body, true),
        None,
    )
    .await;
    // Passed on as it is: nothing added, removed or replaced.
    assert_eq!(played.answers, passed());
    assert_eq!(played.status, Some(0));
    assert_eq!(server.shell.pending(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_kind_of_refusal_a_check_can_give_comes_back() {
    // Refused by a gate.
    let server = Server::start(refusing()).await;
    let mut link = server.link(&server.envoy(1)).await;
    let checked = link.check(&check_wire_with(&[])).await;
    assert_eq!(comes_back(&server, &checked).await, "403");

    // Refused as no request at all.
    let checked = link.check(&CheckRequest::default()).await;
    assert_eq!(comes_back(&server, &checked).await, "400");

    // Refused because the enforcement ended without a verdict.
    let server = Server::around(Scripted(Conduct::Vanish), Log::default(), |_| {}).await;
    let mut link = server.link(&server.envoy(1)).await;
    let checked = link.check(&check_wire_with(&[])).await;
    assert_eq!(comes_back(&server, &checked).await, "503");

    // Refused before anything was read, because the server was full.
    let server = Server::tuned(Scenario::new(), |config| config.max_in_flight = 1).await;
    let mut link = server.link(&server.envoy(1)).await;
    let _held = link.admitted().await;
    let checked = link.check(&check_wire_with(&[])).await;
    assert_eq!(checked.denied_with(), Some(429));
    assert_eq!(comes_back(&server, &checked).await, "429");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_comes_back_only_for_the_workload_that_was_refused() {
    let server = Server::start(refusing()).await;
    let mut refused = server.link(&server.envoy(1)).await;
    let checked = refused.check(&check_wire_with(&[])).await;
    let (status, body) = checked.local_reply();
    let first = echo_first(&checked.token(), &status, false);
    let second = response_body(&body, true);

    // Another replica of the same service.
    let mut sibling = server.link(&server.envoy(2)).await;
    let played = echoed(&mut sibling, &first, &second, None).await;
    // The headers cannot be judged until the body is seen, so they are answered. The body is
    // what is refused, and Envoy, failing closed, replaces what it held.
    assert_eq!(played.kinds(), ["response_headers"]);
    assert_eq!(played.status, Some(PERMISSION_DENIED));

    // Nothing was spent by the attempt: the workload it was made for still gets its refusal.
    let mut again = server.link(&server.envoy(1)).await;
    let played = echoed(&mut again, &first, &second, None).await;
    assert_eq!(played.answers, passed());
    assert_eq!(played.status, Some(0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_but_the_refusal_itself_comes_back() {
    let server = Server::start(refusing()).await;
    let mut link = server.link(&server.envoy(1)).await;
    let checked = link.check(&check_wire_with(&[])).await;
    let (status, body) = checked.local_reply();
    let token = checked.token();

    let mut longer = body.clone();
    longer.push(b' ');
    let mut other = body.clone();
    other.reverse();
    // What a backend's response, or a refusal changed on its way, would look like.
    let cases: [(&str, String, Vec<u8>); 6] = [
        (
            "a backend's response",
            status.clone(),
            BACKEND_BODY.to_vec(),
        ),
        ("another status", "200".to_owned(), body.clone()),
        ("a longer body", status.clone(), longer),
        ("another body of the same length", status.clone(), other),
        ("no body", status.clone(), Vec::new()),
        (
            "a status that is not a number",
            "abc".to_owned(),
            body.clone(),
        ),
    ];
    for (what, shown, sent) in cases {
        let played = echoed(
            &mut link,
            &echo_first(&token, &shown, false),
            &response_body(&sent, true),
            None,
        )
        .await;
        assert_eq!(played.status, Some(PERMISSION_DENIED), "{what}");
        assert!(
            !played.kinds().contains(&"response_body"),
            "{what} was passed: {:?}",
            played.kinds()
        );
    }

    // A reply that is only headers is not the refusal, which had a body.
    let played = echoed(
        &mut link,
        &echo_first(&token, &status, true),
        &response_body(&[], true),
        None,
    )
    .await;
    assert!(played.answers.is_empty());
    assert_eq!(played.status, Some(PERMISSION_DENIED));

    // And the refusal is still good for what it was made for.
    let played = echoed(
        &mut link,
        &echo_first(&token, &status, false),
        &response_body(&body, true),
        None,
    )
    .await;
    assert_eq!(played.answers, passed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_response_with_no_token_of_this_servers_is_not_passed() {
    let server = Server::start(Scenario::new()).await;
    let mut link = server.link(&server.envoy(1)).await;
    let body = response_body(BACKEND_BODY, true);

    // What a backend's response looks like on a stream that has no claim.
    let bare = ProcessingRequest {
        protocol_config: Some(buffered_both()),
        ..response_headers("200", false)
    };
    let played = echoed(&mut link, &bare, &body, None).await;
    assert!(played.answers.is_empty());
    assert_eq!(played.status, Some(PERMISSION_DENIED));

    // Strings in the token's place that are not a token.
    for text in [
        "",
        "e1.",
        "e1.zz.zz",
        "0123456789abcdef0123456789abcdef",
        "e1.0000000000000000.0000000000000000000000000000000000000000000000000000000000000000",
    ] {
        let played = echoed(&mut link, &echo_first(text, "200", false), &body, None).await;
        assert!(played.answers.is_empty(), "{text}");
        assert_eq!(played.status, Some(PERMISSION_DENIED), "{text}");
    }

    // A token made by another server, for a refusal it did make.
    let other = Server::start(refusing()).await;
    let mut theirs = other.link(&other.envoy(1)).await;
    let checked = theirs.check(&check_wire_with(&[])).await;
    let (status, refusal) = checked.local_reply();
    let played = echoed(
        &mut link,
        &echo_first(&checked.token(), &status, false),
        &response_body(&refusal, true),
        None,
    )
    .await;
    // Its expiry may fall in this server's window by chance, so its form can be read, but it
    // covers nothing here: the body is what is refused.
    assert!(
        !played.kinds().contains(&"response_body"),
        "{:?}",
        played.kinds()
    );
    assert_eq!(played.status, Some(PERMISSION_DENIED));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claim_shown_on_a_response_is_refused_and_not_spent() {
    let server = Server::start(Scenario::new()).await;
    let mut link = server.link(&server.envoy(1)).await;
    let claim = link.admitted().await;

    let played = echoed(
        &mut link,
        &echo_first(&claim, "200", false),
        &response_body(BACKEND_BODY, true),
        None,
    )
    .await;
    assert!(played.answers.is_empty());
    assert_eq!(played.status, Some(PERMISSION_DENIED));

    // The request the claim was given for has lost nothing: its stream opens.
    let mut call = link.process(&claim).await;
    let answer: ProcessingResponse = call.message().await.unwrap();
    assert_eq!(kind(&answer), "request_headers");
    call.half_close();
    server
        .eventually("the reservation was given back", |record| {
            record.settled.len() == 1
        })
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_that_waited_too_long_does_not_come_back() {
    let server = Server::tuned(refusing(), |config| {
        config.claim_ttl = Duration::from_millis(200);
    })
    .await;
    let mut link = server.link(&server.envoy(1)).await;
    let checked = link.check(&check_wire_with(&[])).await;
    let (status, body) = checked.local_reply();
    tokio::time::sleep(Duration::from_millis(400)).await;
    let played = echoed(
        &mut link,
        &echo_first(&checked.token(), &status, false),
        &response_body(&body, true),
        None,
    )
    .await;
    assert!(played.answers.is_empty());
    assert_eq!(played.status, Some(PERMISSION_DENIED));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_for_a_refusal_carries_that_refusal_and_nothing_more() {
    let server = Server::start(refusing()).await;
    let mut link = server.link(&server.envoy(1)).await;
    let checked = link.check(&check_wire_with(&[])).await;
    let (status, body) = checked.local_reply();
    let first = echo_first(&checked.token(), &status, false);
    let second = response_body(&body, true);

    // A second body, trailers, and a frame that is not a message: none is part of a refusal.
    let more = framed(&response_body(b"more", true));
    let trailers = framed(&trailers_of(Part::ResponseTrailers));
    let garbled = Bytes::from_static(&[1, 0, 0, 0, 0]);
    for after in [more, trailers, garbled] {
        let played = echoed(&mut link, &first, &second, Some(after)).await;
        assert_eq!(played.kinds(), ["response_headers", "response_body"]);
        assert_eq!(played.status, Some(PERMISSION_DENIED));
    }

    // A body that is not the last one is not a whole refusal, whatever it holds.
    let part = response_body(&body, false);
    let played = echoed(&mut link, &first, &part, None).await;
    assert_eq!(played.kinds(), ["response_headers"]);
    assert_eq!(played.status, Some(PERMISSION_DENIED));

    // A body over the cap a refusal is read under is refused before it is read, even when it is
    // the very body a token covers. (The server gives no such refusal, so the tokens are made
    // for the test.)
    let holder = Holder::named(spiffe(ENVOY), Some(pod(1)));
    let big = vec![b'x'; 20 * 1024];
    let token = server.shell.echo_token(&holder, 403, &big);
    let played = echoed(
        &mut link,
        &echo_first(&token, "403", false),
        &response_body(&big, true),
        None,
    )
    .await;
    assert_eq!(played.kinds(), ["response_headers"]);
    assert_eq!(played.status, Some(PERMISSION_DENIED));
    // One that fits under it is passed.
    let fits = vec![b'x'; 15 * 1024];
    let token = server.shell.echo_token(&holder, 403, &fits);
    let played = echoed(
        &mut link,
        &echo_first(&token, "403", false),
        &response_body(&fits, true),
        None,
    )
    .await;
    assert_eq!(played.answers, passed());
    assert_eq!(played.status, Some(0));

    // A filter in observability mode is not enforcing anything, and nothing passes for it.
    let observing = ProcessingRequest {
        observability_mode: true,
        ..first.clone()
    };
    let played = echoed(&mut link, &observing, &second, None).await;
    assert!(played.answers.is_empty());
    assert_eq!(played.status, Some(PERMISSION_DENIED));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_for_a_refusal_that_stops_is_ended_at_the_deadline() {
    let server = Server::tuned(refusing(), |config| {
        config.check_deadline = Duration::from_millis(300);
    })
    .await;
    let mut link = server.link(&server.envoy(1)).await;
    let checked = link.check(&check_wire_with(&[])).await;
    let (status, _body) = checked.local_reply();

    // Envoy asks for an hour, and the server's own deadline is what holds. Its headers are
    // answered, and its body never comes.
    let first = echo_first(&checked.token(), &status, false);
    let mut call = link
        .open(
            PROCESS_PATH,
            &[("grpc-timeout", "3600S")],
            Some(framed(&first)),
        )
        .await;
    let answer: ProcessingResponse = call.message().await.unwrap();
    assert_eq!(kind(&answer), "response_headers");
    let started = tokio::time::Instant::now();
    assert_eq!(call.status().await, Some(PERMISSION_DENIED));
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refusals_coming_back_are_capped_apart_from_checks() {
    let server = Server::tuned(Scenario::new(), |config| config.max_in_flight = 1).await;
    let mut link = server.link(&server.envoy(1)).await;
    // Two refusals of requests that were no request: nothing reserved, nothing left held.
    let one = link.check(&CheckRequest::default()).await;
    let two = link.check(&CheckRequest::default()).await;
    let (status, body) = one.local_reply();

    // The only place for a refusal to come back is held by a stream whose body has not come.
    let mut held = link
        .process_first(&echo_first(&one.token(), &status, false))
        .await;
    let answer: ProcessingResponse = held.message().await.unwrap();
    assert_eq!(kind(&answer), "response_headers");
    let mut shed = link
        .process_first(&echo_first(&two.token(), &status, false))
        .await;
    assert_eq!(shed.status().await, Some(RESOURCE_EXHAUSTED));

    // Checks have places of their own: a flood of refusals does not shut real calls out.
    let checked = link.check(&check_wire_with(&[])).await;
    assert_eq!(checked.denied_with(), None);

    // When the held stream is done, its place is free.
    held.send(&response_body(&body, true));
    let answer: ProcessingResponse = held.message().await.unwrap();
    assert_eq!(kind(&answer), "response_body");
    held.half_close();
    assert_eq!(held.status().await, Some(0));
    let deadline = tokio::time::Instant::now().checked_add(PATIENCE).unwrap();
    loop {
        let mut retry = link
            .process_first(&echo_first(&two.token(), &status, false))
            .await;
        if let Some(answer) = retry.message::<ProcessingResponse>().await {
            assert_eq!(kind(&answer), "response_headers");
            break;
        }
        assert_eq!(retry.status().await, Some(RESOURCE_EXHAUSTED));
        assert!(tokio::time::Instant::now() < deadline, "never recovered");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_with_no_body_comes_back_on_its_headers_alone() {
    let server = Server::start(Scenario::new()).await;
    // The server never gives such a refusal, so one is made for the test.
    let holder = Holder::named(spiffe(ENVOY), Some(pod(1)));
    let token = server.shell.echo_token(&holder, 403, b"");
    let mut link = server.link(&server.envoy(1)).await;

    let mut call = link.process_first(&echo_first(&token, "403", true)).await;
    let answer: ProcessingResponse = call.message().await.unwrap();
    assert_eq!(answer, translate::continue_response_headers());
    call.half_close();
    assert_eq!(call.status().await, Some(0));

    // The same token does not pass a reply that has a body.
    let played = echoed(
        &mut link,
        &echo_first(&token, "403", false),
        &response_body(b"{}", true),
        None,
    )
    .await;
    assert_eq!(played.status, Some(PERMISSION_DENIED));
}

// ---- Streams that end early ---------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_envoy_that_leaves_before_the_body_gives_the_reservation_back() {
    let server = Server::start(Scenario::new()).await;
    let mut link = server.link(&server.envoy(1)).await;
    let claim = link.admitted().await;
    let mut call = link.process(&claim).await;
    let answer: ProcessingResponse = call.message().await.unwrap();
    assert_eq!(kind(&answer), "request_headers");
    // The client gives up: the stream is reset.
    drop(call);

    server
        .eventually("the reservation was given back", |record| {
            record.settled.len() == 1
        })
        .await;
    let owed = settled_once(&server.log);
    assert_eq!(owed.budget, Budget::Release(Reservation(7)));
    assert_eq!(owed.outcome, Some(Outcome::NotSent));
    assert!(server.log.lock().unwrap().engine_bodies.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_envoy_that_ends_its_side_after_the_release_leaves_a_call_that_may_have_been_sent() {
    let mut scenario = Scenario::new();
    scenario.high_impact = true;
    let server = Server::start(scenario).await;
    let mut link = server.link(&server.envoy(1)).await;
    let claim = link.admitted().await;
    let mut call = link.process(&claim).await;
    let _headers: ProcessingResponse = call.message().await.unwrap();
    call.send(&request_body(CLIENT_BODY, true));
    let release: ProcessingResponse = call.message().await.unwrap();
    assert_eq!(kind(&release), "request_body");
    // Envoy ends its side of the stream without waiting for a response, and
    // can still be told what became of the call.
    call.half_close();
    let answer: ProcessingResponse = call.message().await.unwrap();
    assert_eq!(reason_of(&answer), "outcome_unknown");
    assert_eq!(refusal_of(&answer).0, 504);
    server
        .eventually("the debt was taken", |record| record.settled.len() == 1)
        .await;
    let owed = settled_once(&server.log);
    // Never given back early: the backend may have done the work.
    assert_eq!(owed.budget, Budget::Hold(Reservation(7)));
    assert_eq!(owed.outcome, Some(Outcome::Unknown));
    assert!(owed.has_operation);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_deadline_envoy_sends_is_kept_and_the_servers_own_is_a_cap() {
    // Envoy asks for 300 ms and the server would allow a minute.
    let server = Server::start(Scenario::new()).await;
    let mut link = server.link(&server.envoy(1)).await;
    let claim = link.admitted().await;
    let mut call = link
        .open(
            PROCESS_PATH,
            &[("grpc-timeout", "300m")],
            Some(framed(&first_with(&claim))),
        )
        .await;
    let _headers: ProcessingResponse = call.message().await.unwrap();
    call.send(&request_body(CLIENT_BODY, true));
    let release: ProcessingResponse = call.message().await.unwrap();
    assert_eq!(kind(&release), "request_body");
    // No response comes. The server gives up at Envoy's deadline, and the
    // call, which may have been sent, is accounted so.
    let answer: ProcessingResponse = call.message().await.unwrap();
    assert_eq!(reason_of(&answer), "backend_unavailable");
    server
        .eventually("the debt was taken", |record| record.settled.len() == 1)
        .await;
    assert_eq!(
        settled_once(&server.log).budget,
        Budget::Hold(Reservation(7))
    );

    // Envoy asks for an hour and the server allows 300 ms.
    let server = Server::tuned(Scenario::new(), |config| {
        config.stream_deadline = Duration::from_millis(300);
    })
    .await;
    let mut link = server.link(&server.envoy(1)).await;
    let claim = link.admitted().await;
    let mut call = link
        .open(
            PROCESS_PATH,
            &[("grpc-timeout", "1H")],
            Some(framed(&first_with(&claim))),
        )
        .await;
    let _headers: ProcessingResponse = call.message().await.unwrap();
    call.send(&request_body(CLIENT_BODY, true));
    let _release: ProcessingResponse = call.message().await.unwrap();
    let answer: ProcessingResponse = call.message().await.unwrap();
    assert_eq!(reason_of(&answer), "backend_unavailable");
}

mod interop;

// The stock Envoy executable the tests run is for Linux on x86-64.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod envoy_live;
