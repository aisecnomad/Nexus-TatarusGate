//! What the exporter needs around it, made for a test: a workload
//! certificate authority, a client identity, and a stand-in for an
//! OpenTelemetry Collector's OTLP/HTTP receiver behind mutual TLS.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use tatarus_core::{Clock, SpiffeId, SystemClock, TrustDomain};
use tatarus_devpki::DevCa;
use tatarus_net::{
    Address, Client, Destination, ExpectedServer, IdentitySource, PeerIdentity, ServerLimits,
    ServerTlsPolicy, WorkloadIdentity, json_response, read_limited, serve, server_config,
};
use tatarus_trace::{ExportStats, ExporterConfig, ServiceName, SpanSink};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

pub(crate) const DOMAIN: &str = "dev.example";
const HOUR: Duration = Duration::from_secs(60 * 60);

pub(crate) fn spiffe(account: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/tatarus-system/sa/{account}")).unwrap()
}

/// The identity the collector's listener proves.
pub(crate) fn collector_id() -> SpiffeId {
    spiffe("otel-collector")
}

/// A certificate authority and a runtime for the servers and tasks of one
/// test.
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

    pub(crate) fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.runtime.block_on(future)
    }

    pub(crate) fn spawn<F>(&self, future: F) -> tokio::task::JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.runtime.spawn(future)
    }

    fn identity(&self, ca: &DevCa, id: &SpiffeId) -> Arc<IdentitySource> {
        let issued = ca
            .issue_workload(id, None, HOUR, SystemClock.now())
            .unwrap();
        // A listener trusts the clients of this world whichever authority
        // issued its own certificate.
        let identity = WorkloadIdentity::from_pem(
            issued.cert_chain_pem().as_bytes(),
            issued.private_key_pem().as_bytes(),
            self.ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        IdentitySource::fixed(identity, Arc::new(SystemClock))
    }

    /// A client that presents the gateway's certificate.
    pub(crate) fn client(&self) -> Client {
        Client::new(self.identity(&self.ca, &spiffe("gateway")))
    }
}

/// A configuration for the collector at `address`, with short times so that
/// a test does not wait.
pub(crate) fn config(address: SocketAddr) -> ExporterConfig {
    ExporterConfig {
        batch_interval: Duration::from_millis(50),
        export_deadline: Duration::from_millis(500),
        ..ExporterConfig::new(
            Destination {
                address: Address::from(address),
                expected: ExpectedServer::Exact(collector_id()),
            },
            ServiceName::parse("tatarus-gateway").unwrap(),
        )
    }
}

/// What the stand-in does with the next export in place of accepting it.
pub(crate) enum Script {
    /// This status and body.
    Answer(u16, &'static str),
    /// Nothing for this long, and then acceptance.
    Silence(Duration),
}

/// One export as the stand-in received it.
#[derive(Debug, Clone)]
pub(crate) struct Export {
    pub(crate) method: Method,
    pub(crate) path: String,
    pub(crate) content_type: Option<String>,
    pub(crate) body: serde_json::Value,
    pub(crate) raw: Vec<u8>,
    pub(crate) caller: SpiffeId,
}

impl Export {
    /// The spans of this export.
    pub(crate) fn spans(&self) -> Vec<serde_json::Value> {
        self.body["resourceSpans"][0]["scopeSpans"][0]["spans"]
            .as_array()
            .unwrap()
            .clone()
    }
}

#[derive(Default)]
struct State {
    scripts: Mutex<VecDeque<Script>>,
    exports: Mutex<Vec<Export>>,
}

/// A stand-in for a collector behind a mutual TLS listener.
pub(crate) struct FakeCollector {
    pub(crate) address: SocketAddr,
    state: Arc<State>,
    stop: Option<oneshot::Sender<()>>,
}

impl FakeCollector {
    /// Starts a stand-in that proves the collector's identity.
    pub(crate) fn start(world: &World) -> Self {
        Self::start_as(world, &world.ca, &collector_id())
    }

    /// Starts a stand-in that proves `id` with a certificate from `ca`.
    pub(crate) fn start_as(world: &World, ca: &DevCa, id: &SpiffeId) -> Self {
        let tls = server_config(
            world.identity(ca, id),
            ServerTlsPolicy {
                allowed_trust_domains: BTreeSet::from([TrustDomain::parse(DOMAIN).unwrap()]),
                require_pod_uid: false,
            },
        )
        .unwrap();
        let state = Arc::new(State::default());
        let (stop, stopped) = oneshot::channel::<()>();
        let handler_state = state.clone();
        let address = world.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let handler = move |request: Request<Incoming>, peer: Arc<PeerIdentity>| {
                answer(handler_state.clone(), request, peer)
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
            address
        });
        Self {
            address,
            state,
            stop: Some(stop),
        }
    }

    /// Queues what happens to the next export.
    pub(crate) fn next(&self, script: Script) {
        self.state.scripts.lock().unwrap().push_back(script);
    }

    /// The exports received so far.
    pub(crate) fn exports(&self) -> Vec<Export> {
        self.state.exports.lock().unwrap().clone()
    }

    /// Every span received so far, in order.
    pub(crate) fn spans(&self) -> Vec<serde_json::Value> {
        self.exports().iter().flat_map(Export::spans).collect()
    }

    /// Stops listening.
    pub(crate) fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop.send(()).ok();
        }
    }
}

impl Drop for FakeCollector {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn answer(
    state: Arc<State>,
    request: Request<Incoming>,
    peer: Arc<PeerIdentity>,
) -> Response<Full<Bytes>> {
    let (head, body) = request.into_parts();
    let raw = read_limited(body, 1 << 20).await.unwrap().to_vec();
    state.exports.lock().unwrap().push(Export {
        method: head.method.clone(),
        path: head.uri.path().to_owned(),
        content_type: head
            .headers
            .get(http::header::CONTENT_TYPE)
            .map(|value| value.to_str().unwrap().to_owned()),
        body: serde_json::from_slice(&raw).unwrap_or(serde_json::Value::Null),
        raw,
        caller: peer.spiffe_id().clone(),
    });
    let script = state.scripts.lock().unwrap().pop_front();
    match script {
        Some(Script::Answer(status, body)) => {
            return json_response(StatusCode::from_u16(status).unwrap(), body);
        }
        Some(Script::Silence(pause)) => tokio::time::sleep(pause).await,
        None => {}
    }
    // What a collector answers when it accepted every span.
    json_response(StatusCode::OK, r#"{"partialSuccess":{}}"#)
}

/// Waits until `done` says the counts are what the test expects, and
/// returns them. The exporter works beside the test, so a count is read
/// when it has settled and never after a fixed sleep.
pub(crate) fn settled(sink: &SpanSink, done: impl Fn(&ExportStats) -> bool) -> ExportStats {
    let give_up = Instant::now().checked_add(Duration::from_secs(20)).unwrap();
    loop {
        let stats = sink.stats();
        if done(&stats) {
            return stats;
        }
        assert!(
            Instant::now() < give_up,
            "the counts never settled: {stats:?}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}
