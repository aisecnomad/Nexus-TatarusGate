//! What the adapter needs around it, made for a test: a workload
//! certificate authority, a client identity, and a stand-in for an OpenFGA
//! server behind a listener that speaks mutual TLS.
//!
//! The stand-in answers batch checks from a set of tuples in the shape a
//! real OpenFGA 1.23.0 answers in (read from one by hand), and a test can
//! queue an answer of its own for the next request. Like OpenFGA's TLS
//! listener, it speaks HTTP/1.1 and negotiates no ALPN, unless a test asks
//! for HTTP/2.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeSet, VecDeque};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use tatarus_core::{Clock, SpiffeId, Subject, SystemClock, TrustDomain, UserHandle};
use tatarus_devpki::DevCa;
use tatarus_net::ServerTls;
use tatarus_net::{
    Address, Client, Destination, ExpectedServer, IdentitySource, PeerIdentity, ServerLimits,
    ServerTlsPolicy, WorkloadIdentity, json_response, read_limited, serve, server_config,
};
use tatarus_relationship::{
    RELATIONSHIP_DEADLINE, RecordRef, Relation, RelationshipStorePort, StoreCheckReply, StoreError,
    StoreId, TaskId,
};
use tatarus_relationship_openfga::{Mapping, ModelId, OpenFgaConfig, OpenFgaStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

pub(crate) const DOMAIN: &str = "dev.example";
pub(crate) const STORE: &str = "01M9MSQ4B71XJGJ63AEMMV57YH";
pub(crate) const MODEL: &str = "01M9MSQ4CP1ESCJFZ3RQET91XX";
pub(crate) const OTHER_MODEL: &str = "01M9MSQ4CP1ESCJFZ3RQET91XY";
const HOUR: Duration = Duration::from_secs(60 * 60);

pub(crate) fn spiffe(account: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/tatarus-system/sa/{account}")).unwrap()
}

/// The identity the listener in front of OpenFGA proves.
pub(crate) fn store_id() -> SpiffeId {
    spiffe("openfga")
}

pub(crate) fn person() -> Subject {
    Subject::User(UserHandle::parse("usr_3f9a1c2b7d4e5f60").unwrap())
}

pub(crate) fn service() -> Subject {
    Subject::Service(SpiffeId::parse("spiffe://prod.example/ns/finance/sa/refund-bot").unwrap())
}

pub(crate) fn viewer() -> Relation {
    Relation::parse("viewer").unwrap()
}

pub(crate) fn customer() -> RecordRef {
    RecordRef::parse("customer:cust_42").unwrap()
}

pub(crate) fn task() -> TaskId {
    TaskId::parse("t-1").unwrap()
}

/// A certificate authority and a runtime for the servers of one test.
pub(crate) struct World {
    pub(crate) ca: DevCa,
    runtime: tokio::runtime::Runtime,
}

impl World {
    pub(crate) fn new() -> Self {
        Self {
            ca: DevCa::generate(&TrustDomain::parse(DOMAIN).unwrap()).unwrap(),
            runtime: tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap(),
        }
    }

    fn identity(&self, id: &SpiffeId) -> Arc<IdentitySource> {
        let issued = self
            .ca
            .issue_workload(id, None, HOUR, SystemClock.now())
            .unwrap();
        let identity = WorkloadIdentity::from_pem(
            issued.cert_chain_pem().as_bytes(),
            issued.private_key_pem().as_bytes(),
            self.ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        IdentitySource::fixed(identity, Arc::new(SystemClock))
    }

    /// Runs `future` on the runtime of the test's servers.
    pub(crate) fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.runtime.block_on(future)
    }

    /// A client that presents `id`'s certificate.
    pub(crate) fn client(&self, id: &SpiffeId) -> Client {
        Client::new(self.identity(id))
    }

    /// An adapter for the store at `address`, as the Engine.
    pub(crate) fn store_at(&self, address: SocketAddr) -> OpenFgaStore {
        OpenFgaStore::start(config(address), self.client(&spiffe("engine"))).unwrap()
    }
}

pub(crate) fn config(address: SocketAddr) -> OpenFgaConfig {
    OpenFgaConfig {
        server: Destination {
            address: Address::from(address),
            expected: ExpectedServer::Exact(store_id()),
        },
        store_id: StoreId::parse(STORE).unwrap(),
        model_id: ModelId::parse(MODEL).unwrap(),
        mapping: Mapping::standard().unwrap(),
    }
}

/// One check of the person's relationship to the customer, inside `deadline`.
///
/// An answer that reached the caller after the store's deadline is read as
/// the Gate 5 adapter reads it: as late.
pub(crate) fn ask_within(
    store: &mut OpenFgaStore,
    deadline: Duration,
) -> Result<(bool, bool), StoreError> {
    let StoreCheckReply {
        user_has_relationship,
        record_in_task_scope,
        elapsed,
    } = store.check(&person(), &viewer(), &customer(), &task(), deadline)?;
    if elapsed > RELATIONSHIP_DEADLINE {
        return Err(StoreError::Timeout);
    }
    Ok((user_has_relationship, record_in_task_scope))
}

/// The check of [`ask_within`] at the store's own deadline.
///
/// When the answer is a timeout the question is asked again, a few times.
/// The tests that use this are about what an answer means, and the deadline
/// is 50 ms, which a busy machine can miss. A test about the deadline
/// itself does not use it.
pub(crate) fn ask(store: &mut OpenFgaStore) -> Result<(bool, bool), StoreError> {
    let mut last = Err(StoreError::Timeout);
    for _ in 0..8 {
        last = ask_within(store, RELATIONSHIP_DEADLINE);
        if last != Err(StoreError::Timeout) {
            break;
        }
    }
    last
}

/// [`ask`], with every request answered by `script` while it is asked.
pub(crate) fn answer_to(
    fake: &FakeOpenFga,
    store: &mut OpenFgaStore,
    script: Script,
) -> Result<(bool, bool), StoreError> {
    fake.hold(script);
    let answer = ask(store);
    fake.release();
    answer
}

/// What the stand-in does with a request in place of answering it from its
/// tuples.
#[derive(Clone)]
pub(crate) enum Script {
    /// This status and body, under this model header.
    Answer {
        status: u16,
        body: Vec<u8>,
        models: Vec<&'static str>,
    },
    /// Nothing for this long, and then the answer from the tuples.
    Silence(Duration),
    /// Withhold both responses until both requests have reached the server.
    Rendezvous(Arc<tokio::sync::Barrier>),
}

impl Script {
    /// A `200` with `body`, said to be evaluated under the pinned model.
    pub(crate) fn ok(body: &str) -> Self {
        Self::status(200, body)
    }

    pub(crate) fn status(status: u16, body: &str) -> Self {
        Self::Answer {
            status,
            body: body.as_bytes().to_vec(),
            models: vec![MODEL],
        }
    }
}

/// One request as the stand-in received it.
#[derive(Debug, Clone)]
pub(crate) struct Seen {
    pub(crate) method: Method,
    pub(crate) path: String,
    pub(crate) content_type: Option<String>,
    pub(crate) has_test_bearer: bool,
    pub(crate) body: Vec<u8>,
    pub(crate) caller: SpiffeId,
}

#[derive(Default)]
struct State {
    tuples: Mutex<BTreeSet<(String, String, String)>>,
    scripts: Mutex<VecDeque<Script>>,
    held: Mutex<Option<Script>>,
    seen: Mutex<Vec<Seen>>,
}

/// A stand-in for OpenFGA behind a mutual TLS listener.
pub(crate) struct FakeOpenFga {
    pub(crate) address: SocketAddr,
    state: Arc<State>,
    stop: Option<oneshot::Sender<()>>,
}

/// The HTTP version a stand-in speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wire {
    /// What OpenFGA's TLS listener speaks: HTTP/1.1, with no ALPN.
    Http11,
    /// HTTP/2, which a proxy in front of OpenFGA may speak.
    H2,
}

impl FakeOpenFga {
    /// Starts a stand-in that proves the store's identity and speaks
    /// HTTP/1.1, as OpenFGA does.
    pub(crate) fn start(world: &World) -> Self {
        Self::start_on(world, Wire::Http11)
    }

    /// Starts a stand-in that proves the store's identity and speaks `wire`.
    pub(crate) fn start_on(world: &World, wire: Wire) -> Self {
        Self::start_as_on(world, &world.ca, &store_id(), wire)
    }

    /// Starts a stand-in that proves `id` with a certificate from `ca`, and
    /// accepts clients of `world`.
    pub(crate) fn start_as(world: &World, ca: &DevCa, id: &SpiffeId) -> Self {
        Self::start_as_on(world, ca, id, Wire::Http11)
    }

    fn start_as_on(world: &World, ca: &DevCa, id: &SpiffeId, wire: Wire) -> Self {
        let tls = server_tls(world, ca, id);
        let state = Arc::new(State::default());
        let (stop, stopped) = oneshot::channel::<()>();
        let handler_state = state.clone();
        let address = world.runtime.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            match wire {
                Wire::H2 => {
                    let handler = move |request: Request<Incoming>, peer: Arc<PeerIdentity>| {
                        answer(handler_state.clone(), request, peer.spiffe_id().clone())
                    };
                    tokio::spawn(serve(
                        listener,
                        tls,
                        ServerLimits::default(),
                        handler,
                        async move {
                            drop(stopped.await);
                        },
                    ));
                }
                Wire::Http11 => {
                    tokio::spawn(serve_http11(listener, tls, handler_state, stopped));
                }
            }
            address
        });
        Self {
            address,
            state,
            stop: Some(stop),
        }
    }

    /// Writes a tuple.
    pub(crate) fn grant(&self, user: &str, relation: &str, object: &str) {
        self.state.tuples.lock().unwrap().insert((
            user.to_owned(),
            relation.to_owned(),
            object.to_owned(),
        ));
    }

    /// Deletes a tuple.
    pub(crate) fn remove(&self, user: &str, relation: &str, object: &str) {
        assert!(self.state.tuples.lock().unwrap().remove(&(
            user.to_owned(),
            relation.to_owned(),
            object.to_owned(),
        )));
    }

    /// The person may view the customer, and the customer is in the task.
    pub(crate) fn grant_both(&self) {
        self.grant("user:usr_3f9a1c2b7d4e5f60", "viewer", "customer:cust_42");
        self.grant("customer:cust_42", "record", "task:t-1");
    }

    /// Queues what happens to the next request.
    pub(crate) fn next(&self, script: Script) {
        self.state.scripts.lock().unwrap().push_back(script);
    }

    /// Makes `script` what happens to every request that has none queued,
    /// until [`FakeOpenFga::release`]. A question that is asked again after
    /// a timeout then gets the same answer, and so does the request of the
    /// attempt that timed out, if it arrives late.
    pub(crate) fn hold(&self, script: Script) {
        *self.state.held.lock().unwrap() = Some(script);
    }

    /// Ends [`FakeOpenFga::hold`].
    pub(crate) fn release(&self) {
        *self.state.held.lock().unwrap() = None;
    }

    /// The requests received so far.
    pub(crate) fn seen(&self) -> Vec<Seen> {
        self.state.seen.lock().unwrap().clone()
    }

    /// Stops listening. Connections that are open are closed.
    pub(crate) fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop.send(()).ok();
        }
    }
}

impl Drop for FakeOpenFga {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The TLS side of a listener that proves `id` with a certificate from `ca`
/// and accepts clients of `world`.
fn server_tls(world: &World, ca: &DevCa, id: &SpiffeId) -> ServerTls {
    let issued = ca
        .issue_workload(id, None, HOUR, SystemClock.now())
        .unwrap();
    // The listener trusts the clients of `world` whichever authority issued
    // its own certificate.
    let identity = WorkloadIdentity::from_pem(
        issued.cert_chain_pem().as_bytes(),
        issued.private_key_pem().as_bytes(),
        world.ca.bundle_pem().as_bytes(),
    )
    .unwrap();
    server_config(
        IdentitySource::fixed(identity, Arc::new(SystemClock)),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([TrustDomain::parse(DOMAIN).unwrap()]),
            require_pod_uid: false,
        },
    )
    .unwrap()
}

/// Starts a listener that proves the store's identity, agrees to speak
/// `protocol` (`http/1.1` or `h2`), reads what the client sends first, and
/// then writes `bytes` and closes, for every connection.
pub(crate) fn raw_server(
    world: &World,
    protocol: &'static str,
    bytes: &'static [u8],
) -> SocketAddr {
    let mut config = (*server_tls(world, &world.ca, &store_id()).rustls_config()).clone();
    config.alpn_protocols = vec![protocol.as_bytes().to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    world.runtime.block_on(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(socket).await else {
                        return;
                    };
                    let mut request = [0_u8; 4096];
                    if stream.read(&mut request).await.is_ok() {
                        stream.write_all(bytes).await.ok();
                        stream.shutdown().await.ok();
                    }
                });
            }
        });
        address
    })
}

/// Serves the stand-in over HTTP/1.1 behind TLS that offers no ALPN, as
/// OpenFGA's TLS listener does, until `stopped`; then every connection is
/// closed. The handshake requires a client certificate of `world`'s trust
/// domain, as `tls` does.
async fn serve_http11(
    listener: TcpListener,
    tls: ServerTls,
    state: Arc<State>,
    stopped: oneshot::Receiver<()>,
) {
    let mut config = (*tls.rustls_config()).clone();
    config.alpn_protocols = Vec::new();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let mut connections = JoinSet::new();
    tokio::pin!(stopped);
    loop {
        tokio::select! {
            _ = &mut stopped => break,
            accepted = listener.accept() => {
                let Ok((socket, _)) = accepted else {
                    continue;
                };
                let acceptor = acceptor.clone();
                let state = state.clone();
                connections.spawn(async move {
                    let Ok(stream) = acceptor.accept(socket).await else {
                        return;
                    };
                    assert_eq!(stream.get_ref().1.alpn_protocol(), None);
                    let caller = caller_of(&stream);
                    let service = hyper::service::service_fn(move |request| {
                        let state = state.clone();
                        let caller = caller.clone();
                        async move { Ok::<_, Infallible>(answer(state, request, caller).await) }
                    });
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await
                        .ok();
                });
            }
        }
    }
    connections.abort_all();
}

/// The SPIFFE ID in the client's certificate: the URI subject alternative
/// name, which DER writes as the tag `0x86`, a one-byte length and the text.
fn caller_of<IO>(stream: &tokio_rustls::server::TlsStream<IO>) -> SpiffeId {
    let certificates = stream.get_ref().1.peer_certificates().unwrap();
    let der = certificates.first().unwrap().as_ref();
    let at = der
        .windows(b"spiffe://".len())
        .position(|window| window == b"spiffe://")
        .unwrap();
    assert_eq!(der.get(at.checked_sub(2).unwrap()), Some(&0x86));
    let length = usize::from(*der.get(at.checked_sub(1).unwrap()).unwrap());
    let uri = der.get(at..at.checked_add(length).unwrap()).unwrap();
    SpiffeId::parse(std::str::from_utf8(uri).unwrap()).unwrap()
}

/// Waits until the stand-in has received no request for 200 ms, and returns
/// how many it has received. A question that was given up on may still be
/// on its way when its caller returns.
pub(crate) fn quiet(fake: &FakeOpenFga) -> usize {
    let give_up = Instant::now().checked_add(Duration::from_secs(10)).unwrap();
    let mut count = fake.seen().len();
    loop {
        std::thread::sleep(Duration::from_millis(200));
        let now = fake.seen().len();
        if now == count {
            return count;
        }
        assert!(Instant::now() < give_up, "requests kept arriving");
        count = now;
    }
}

/// How long the store may take for its answer to count as the store's
/// answer in a test about what the store said: under the 50 ms deadline by
/// a margin, because the Gate 5 adapter measures from a moment before the
/// store is asked to a moment after.
pub(crate) const IN_TIME: Duration = Duration::from_millis(40);

/// The store as the Gate 5 adapter sees it, noting whether the store itself
/// was too slow: a timeout, or an answer that took longer than [`IN_TIME`].
pub(crate) struct Watched<'a> {
    store: &'a mut OpenFgaStore,
    slow: bool,
}

impl RelationshipStorePort for Watched<'_> {
    fn check(
        &mut self,
        subject: &Subject,
        relation: &Relation,
        record: &RecordRef,
        task_id: &TaskId,
        deadline: Duration,
    ) -> Result<StoreCheckReply, StoreError> {
        let started = Instant::now();
        let reply = self
            .store
            .check(subject, relation, record, task_id, deadline);
        self.slow = match &reply {
            Ok(reply) => reply.elapsed.max(started.elapsed()) > IN_TIME,
            Err(error) => *error == StoreError::Timeout,
        };
        reply
    }
}

/// Makes `call` with the store watched, again while the store itself was
/// too slow, eight times at most.
///
/// Whether the store was slow is seen at the store and not read from the
/// outcome. So an outcome that ignores what the store said in time, such as
/// an answer served from the Gate 5 adapter's cache after the store said
/// "no", is returned to the test and fails it rather than being asked again.
pub(crate) fn until_answered<T: std::fmt::Debug>(
    store: &mut OpenFgaStore,
    mut call: impl FnMut(&mut dyn RelationshipStorePort) -> T,
) -> T {
    let mut last = None;
    for _ in 0..8 {
        let mut watched = Watched {
            store: &mut *store,
            slow: false,
        };
        let outcome = call(&mut watched);
        if !watched.slow {
            return outcome;
        }
        last = Some(outcome);
    }
    panic!("the store was too slow eight times; the last outcome was {last:?}");
}

fn with_models(mut response: Response<Full<Bytes>>, models: &[&str]) -> Response<Full<Bytes>> {
    for model in models {
        response.headers_mut().append(
            "openfga-authorization-model-id",
            HeaderValue::from_str(model).unwrap(),
        );
    }
    response
}

async fn answer(
    state: Arc<State>,
    request: Request<Incoming>,
    caller: SpiffeId,
) -> Response<Full<Bytes>> {
    let (head, body) = request.into_parts();
    let body = read_limited(body, 1 << 16).await.unwrap().to_vec();
    state.seen.lock().unwrap().push(Seen {
        method: head.method.clone(),
        path: head.uri.path().to_owned(),
        content_type: head
            .headers
            .get(http::header::CONTENT_TYPE)
            .map(|value| value.to_str().unwrap().to_owned()),
        has_test_bearer: head
            .headers
            .get(http::header::AUTHORIZATION)
            .is_some_and(|value| value == "Bearer test-only"),
        body: body.clone(),
        caller,
    });
    let queued = state.scripts.lock().unwrap().pop_front();
    let script = queued.or_else(|| state.held.lock().unwrap().clone());
    match script {
        Some(Script::Answer {
            status,
            body,
            models,
        }) => {
            return with_models(
                json_response(StatusCode::from_u16(status).unwrap(), body),
                &models,
            );
        }
        Some(Script::Silence(pause)) => tokio::time::sleep(pause).await,
        Some(Script::Rendezvous(barrier)) => {
            barrier.wait().await;
        }
        None => {}
    }
    let not_found = |what: &str| {
        json_response(
            StatusCode::BAD_REQUEST,
            format!(r#"{{"code":"authorization_model_not_found","message":"{what} not found"}}"#),
        )
    };
    if head.method == Method::GET
        && head.uri.path() == format!("/stores/{STORE}/authorization-models/{MODEL}")
    {
        return json_response(
            StatusCode::OK,
            format!(
                r#"{{"authorization_model":{{"id":"{MODEL}", "schema_version":"1.1", "type_definitions":[]}}}}"#
            ),
        );
    }
    if head.method != Method::POST || head.uri.path() != format!("/stores/{STORE}/batch-check") {
        return not_found("Authorization Model");
    }
    let asked: serde_json::Value = serde_json::from_slice(&body).unwrap();
    if asked["authorization_model_id"] != MODEL {
        return not_found("Authorization Model");
    }
    let tuples = state.tuples.lock().unwrap();
    let results: Vec<String> = asked["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|check| {
            let key = &check["tuple_key"];
            let field = |name: &str| key[name].as_str().unwrap().to_owned();
            let allowed = tuples.contains(&(field("user"), field("relation"), field("object")));
            format!(
                r#""{}":{{"allowed":{allowed}}}"#,
                check["correlation_id"].as_str().unwrap()
            )
        })
        .collect();
    // The separator is a comma and a space, as OpenFGA writes it.
    with_models(
        json_response(
            StatusCode::OK,
            format!(r#"{{"result":{{{}}}}}"#, results.join(", ")),
        ),
        &[MODEL],
    )
}
