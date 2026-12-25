//! Gateway measurements: what each gate adds to a call, how soon a
//! revocation stops one, what a failing receipt log does to one, and how
//! many benign calls are refused.
//!
//! The gateway measured is the one `deployment_path.rs` tests: the real
//! processing server and deployment adapter over a signed Registry, a Token
//! Service credential, a revocation replica, the decision engine on the
//! Release 1a floor and a team policy, and a receipt log of three scripted
//! replicas with a quorum of two. A gRPC client plays Envoy's two filters
//! over loopback mutual TLS. The Token Service's wire client is a stub and
//! there is no backend: the test answers for it.
//!
//! Nothing in the enforcement path is changed to take the measurements. The
//! server reaches the deployment through the [`Gateway`] trait, and
//! [`Timed`] is a `Gateway` that hands every call on to the real one and
//! reads a clock on each side.
//!
//! The four measurements are `#[ignore]`d: they take minutes, their numbers
//! mean something only from a release build on a quiet machine, and each
//! writes a report that must not exist yet. `tools/ci/gateway_benchmark.py`
//! runs them and adds the commit and the machine. The tests that are not
//! ignored hold the harness itself to account in every CI run.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::deployment::{
    AGENT_POD, READ_TOOL, ROUTE, StubExchange, World, backend_result, mcp_headers, open_session,
    pod,
};
use common::envoy::{
    Client, Harness, check_request, eventually, request_body, request_headers, response_body,
    response_headers, tag_of,
};
use common::{Mode, engine};
use serde_json::{Value, json};
use tatarus_core::limits::audit::WAL_WRITE_DEADLINE;
use tatarus_core::limits::freshness::HEARTBEAT_INTERVAL;
use tatarus_core::{OperationId, Refusal, ResourceUri, RouteId, TrustDomain, UnixMillis};
use tatarus_dispatch_record::{DispatchRecorder, RecorderConfig};
use tatarus_envoy::{
    ExchangedCredential, RouteAudiencePort, TokenExchangePort, TokenExchangeRequest,
};
use tatarus_extproc::{BackendResult, OutcomeRecord};
use tatarus_extproc_server::deployment::Deployment;
use tatarus_extproc_server::proto::{HttpResponse, ProcessingResponse, Response as EnvoyResponse};
use tatarus_extproc_server::{
    BackendResponse, CallParts, Gateway, LocalAnswer, PresentedPeer, RequestSink, ResponseHooks,
};
use tatarus_pep::{
    AdmissionAnswer, Admitted, Call, CallTag, EngineReply, Orphan, Port, Ports, Reservation,
    ResponseReply, RevocationView, RouteRules, Target, TokenAnswer, TokenFacts,
};
use tatarus_revocation_state::revocation::{Authority, Kill, Kind, Replica, Selector};

// ---- The clock around each port ---------------------------------------------

/// The ports the pipeline calls, in the order it calls them, with the gate
/// each belongs to in the specification's request lifecycle. Gate 1 has no
/// port: the pipeline checks the peer the transport proved before it calls
/// any. Gates 4 to 7 are one port, because the enforcement point asks the
/// Engine once.
const PORTS: [(&str, &str); 10] = [
    (
        "call_setup",
        "before gate 1: resolve the route and make the call's parts",
    ),
    ("gate2_verify_token", "gate 2: verify the delegation token"),
    (
        "gate2_revocation",
        "gate 2: look the call up in the revocation copy",
    ),
    (
        "gate3_admission",
        "gate 3: bulkheads, rate limits, budget reservation",
    ),
    ("gate3_route_rules", "gate 3: the route's require rules"),
    (
        "gates4to7_engine",
        "gates 4 to 7: validate, authorize, inspect, decide dispatch (one Engine call)",
    ),
    (
        "gate7_dispatch_revocation",
        "gate 7: the revocation copy again, before the send",
    ),
    (
        "gate7_token_exchange_stub",
        "gate 7: the backend credential (stub: no Token Service is called)",
    ),
    ("gate8_backend_result", "gate 8: read the backend's result"),
    (
        "gate8_response_reply",
        "gate 8: inspect the response and decide its release",
    ),
];

/// Nanosecond samples by port name.
#[derive(Default)]
struct Samples(Mutex<BTreeMap<&'static str, Vec<u64>>>);

impl Samples {
    fn record(&self, port: &'static str, started: Instant) {
        let elapsed = u64::try_from(started.elapsed().as_nanos()).unwrap();
        self.0
            .lock()
            .unwrap()
            .entry(port)
            .or_default()
            .push(elapsed);
    }

    fn clear(&self) {
        self.0.lock().unwrap().clear();
    }

    fn take(&self) -> BTreeMap<&'static str, Vec<u64>> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

/// A gateway that hands every call to `inner` and times it.
struct Timed<G> {
    inner: Arc<G>,
    samples: Arc<Samples>,
}

struct TimedPorts<P> {
    inner: P,
    samples: Arc<Samples>,
}

struct TimedExchange<E> {
    inner: E,
    samples: Arc<Samples>,
}

struct TimedResponse<R> {
    inner: R,
    samples: Arc<Samples>,
}

impl<G: Gateway> Gateway for Timed<G> {
    type Ports = TimedPorts<G::Ports>;
    type Exchange = TimedExchange<G::Exchange>;
    type Response = TimedResponse<G::Response>;

    fn trust_domain(&self) -> &TrustDomain {
        self.inner.trust_domain()
    }

    fn now(&self) -> UnixMillis {
        self.inner.now()
    }

    fn begin(&self, route: &RouteId, peer: Option<&PresentedPeer>) -> CallParts<Self> {
        let started = Instant::now();
        let parts = self.inner.begin(route, peer);
        self.samples.record("call_setup", started);
        CallParts {
            ports: TimedPorts {
                inner: parts.ports,
                samples: self.samples.clone(),
            },
            exchange: TimedExchange {
                inner: parts.exchange,
                samples: self.samples.clone(),
            },
            intent: parts.intent,
            response: TimedResponse {
                inner: parts.response,
                samples: self.samples.clone(),
            },
            target: parts.target,
            binding: parts.binding,
            route: parts.route,
        }
    }

    fn delivered(&self, operation: &OperationId, settled: Reservation) {
        self.inner.delivered(operation, settled);
    }

    fn settle(&self, orphan: Orphan) {
        self.inner.settle(orphan);
    }

    fn settle_with_receipt(&self, orphan: Orphan) -> bool {
        self.inner.settle_with_receipt(orphan)
    }

    fn outcome_recorded(&self, record: OutcomeRecord) {
        self.inner.outcome_recorded(record);
    }
}

impl<P: Ports<Vec<u8>>> Ports<Vec<u8>> for TimedPorts<P> {
    fn verify_token(&mut self, call: &Call<'_>) -> Port<TokenAnswer> {
        let started = Instant::now();
        let answer = self.inner.verify_token(call);
        self.samples.record("gate2_verify_token", started);
        answer
    }

    fn revocation(&mut self, call: &Call<'_>, token: Option<&TokenFacts>) -> Port<RevocationView> {
        let started = Instant::now();
        let answer = self.inner.revocation(call, token);
        self.samples.record("gate2_revocation", started);
        answer
    }

    fn admit(&mut self, call: &Call<'_>, token: Option<&TokenFacts>) -> Port<AdmissionAnswer> {
        let started = Instant::now();
        let answer = self.inner.admit(call, token);
        self.samples.record("gate3_admission", started);
        answer
    }

    fn route_rules(&mut self, call: &Call<'_>) -> Port<RouteRules> {
        let started = Instant::now();
        let answer = self.inner.route_rules(call);
        self.samples.record("gate3_route_rules", started);
        answer
    }

    fn engine(&mut self, call: &Call<'_>, admitted: &Admitted<'_>) -> Port<EngineReply<Vec<u8>>> {
        let started = Instant::now();
        let answer = self.inner.engine(call, admitted);
        self.samples.record("gates4to7_engine", started);
        answer
    }

    fn revocation_at_dispatch(
        &mut self,
        call: &Call<'_>,
        token: Option<&TokenFacts>,
        operation: &OperationId,
        target: &Target,
    ) -> Port<RevocationView> {
        let started = Instant::now();
        let answer = self
            .inner
            .revocation_at_dispatch(call, token, operation, target);
        self.samples.record("gate7_dispatch_revocation", started);
        answer
    }
}

// The two below are bookkeeping the server asks of the ports, not gates:
// they are passed through untimed.
impl<P: RouteAudiencePort> RouteAudiencePort for TimedPorts<P> {
    fn route_audience(&mut self, route: &RouteId) -> Option<ResourceUri> {
        self.inner.route_audience(route)
    }
}

impl<P: RequestSink> RequestSink for TimedPorts<P> {
    fn request_arrived(&mut self, headers: &[(String, Vec<u8>)], body: &[u8]) {
        self.inner.request_arrived(headers, body);
    }

    fn upstream_headers(&mut self) -> Vec<(String, String)> {
        self.inner.upstream_headers()
    }

    fn local_answer(&mut self, call: &Call<'_>, admitted: &Admitted<'_>) -> Option<LocalAnswer> {
        self.inner.local_answer(call, admitted)
    }

    fn answer_leaving(&mut self, call: &Call<'_>) -> Result<(), Refusal> {
        self.inner.answer_leaving(call)
    }
}

impl<E: TokenExchangePort> TokenExchangePort for TimedExchange<E> {
    fn exchange(&mut self, request: &TokenExchangeRequest<'_>) -> Port<ExchangedCredential> {
        let started = Instant::now();
        let answer = self.inner.exchange(request);
        self.samples.record("gate7_token_exchange_stub", started);
        answer
    }
}

impl<R: ResponseHooks> ResponseHooks for TimedResponse<R> {
    fn backend_result(&mut self, response: &BackendResponse) -> Option<BackendResult> {
        let started = Instant::now();
        let answer = self.inner.backend_result(response);
        self.samples.record("gate8_backend_result", started);
        answer
    }

    fn response_reply(
        &mut self,
        tag: CallTag,
        operation: &OperationId,
        response: BackendResponse,
    ) -> Port<ResponseReply<Vec<u8>>> {
        let started = Instant::now();
        let answer = self.inner.response_reply(tag, operation, response);
        self.samples.record("gate8_response_reply", started);
        answer
    }

    fn receipt_unrecorded(&self) -> bool {
        self.inner.receipt_unrecorded()
    }
}

// ---- One call, as Envoy would make it ---------------------------------------

/// Where a call ended. A refusal carries its HTTP status and the reason
/// and stage the gateway gave the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ended {
    /// The backend's result reached the caller.
    Released,
    /// The backend's result reached the caller with the header that says
    /// the receipt log does not hold its outcome. The backend has acted by
    /// then, so the gateway does not answer with an error a client retries.
    ReleasedUnrecorded,
    /// `ext_authz` refused it: gates 1 to 3.
    RefusedAtCheck(i32, String),
    /// `ext_proc` refused it on the request: gates 4 to 7. Nothing was
    /// forwarded.
    RefusedAtRequest(i32, String),
    /// The request was forwarded and the response was withheld: gate 8.
    WithheldAtResponse(i32, String),
}

impl Ended {
    fn label(&self) -> String {
        match self {
            Self::Released => "released".to_owned(),
            Self::ReleasedUnrecorded => "released, marked unrecorded".to_owned(),
            Self::RefusedAtCheck(status, why) => refusal("refused at check", *status, why),
            Self::RefusedAtRequest(status, why) => refusal("refused at request", *status, why),
            Self::WithheldAtResponse(status, why) => refusal("withheld at response", *status, why),
        }
    }

    fn forwarded(&self) -> bool {
        matches!(
            self,
            Self::Released | Self::ReleasedUnrecorded | Self::WithheldAtResponse(..)
        )
    }

    /// How the reply to the response body ended the call.
    fn at_response(reply: &ProcessingResponse) -> Self {
        match &reply.response {
            Some(EnvoyResponse::ResponseBody(body)) => {
                let unrecorded = body
                    .response
                    .as_ref()
                    .and_then(|common| common.header_mutation.as_ref())
                    .into_iter()
                    .flat_map(|mutation| &mutation.set_headers)
                    .filter_map(|option| option.header.as_ref())
                    .any(|header| header.key == RECORD_HEADER && header.bytes() == b"unrecorded");
                if unrecorded {
                    Self::ReleasedUnrecorded
                } else {
                    Self::Released
                }
            }
            Some(EnvoyResponse::ImmediateResponse(refusal)) => {
                let (status, reason) = immediate(refusal);
                Self::WithheldAtResponse(status, reason)
            }
            other => panic!("neither released nor withheld: {other:?}"),
        }
    }
}

/// The header a response carries when the receipt log does not hold its
/// outcome (`RECORD_HEADER` of `service.rs`).
const RECORD_HEADER: &str = "x-tatarus-outcome-record";

fn refusal(place: &str, status: i32, why: &str) -> String {
    if why.is_empty() {
        format!("{place}: {status}")
    } else {
        format!("{place}: {status} {why}")
    }
}

/// The reason and stage in a refusal's JSON-RPC error body, as
/// `reason/stage`, or nothing when the body does not carry them.
fn why(body: &[u8]) -> String {
    let Ok(parsed) = serde_json::from_slice::<Value>(body) else {
        return String::new();
    };
    let data = &parsed["error"]["data"];
    match (data["reason"].as_str(), data["stage"].as_str()) {
        (Some(reason), Some(stage)) => format!("{reason}/{stage}"),
        (Some(reason), None) => reason.to_owned(),
        _ => parsed["error"].as_str().unwrap_or_default().to_owned(),
    }
}

fn immediate(response: &tatarus_extproc_server::proto::ImmediateResponse) -> (i32, String) {
    (response.status.map_or(0, |s| s.code), why(&response.body))
}

/// What the client playing Envoy saw of one call.
struct Driven {
    ended: Ended,
    /// The `Check` round trip: gates 1 to 3.
    check_ns: u64,
    /// Opening the stream, request headers and body: gates 4 to 7, the
    /// dispatch intent and the credential.
    request_ns: Option<u64>,
    /// Response headers and body: gate 8 and the outcome record.
    response_ns: Option<u64>,
}

impl Driven {
    fn total_ns(&self) -> u64 {
        self.check_ns + self.request_ns.unwrap_or(0) + self.response_ns.unwrap_or(0)
    }
}

fn nanos(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_nanos()).unwrap()
}

fn check_headers(token: &str, session: &str) -> Vec<(String, String)> {
    let mut headers = World::check_headers(token);
    headers.extend(
        mcp_headers(session)
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned())),
    );
    headers
}

/// A `tools/call` for `tool` with `arguments`, as a caller would write it.
fn call_body(tool: &str, arguments: &Value, request_id: u64) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }))
    .unwrap()
}

fn read_body(record: &str, request_id: u64) -> Vec<u8> {
    call_body(READ_TOOL, &json!({"record_id": record}), request_id)
}

/// Drives one call. `between` runs after `Check` allowed the call and
/// before its body is sent: where a revocation or an outage arrives for a
/// call already in flight.
async fn drive(
    envoy: &mut Client,
    certificate: &str,
    token: &str,
    session: &str,
    body: &[u8],
    request_id: u64,
    between: impl FnOnce(),
) -> Driven {
    let headers = check_headers(token, session);
    let refs: Vec<(&str, &str)> = headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let request = check_request(Some(certificate.to_owned()), Some(ROUTE), &refs);
    let started = Instant::now();
    let check = envoy.check(&request).await;
    let check_ns = nanos(started);
    assert_eq!(check.status, 0, "Check answers");
    let response = check.message.expect("a CheckResponse");
    let tag = match &response.http_response {
        Some(HttpResponse::OkResponse(_)) => tag_of(&response),
        Some(HttpResponse::DeniedResponse(denied)) => {
            return Driven {
                ended: Ended::RefusedAtCheck(
                    denied.status.map_or(0, |s| s.code),
                    why(denied.body.as_bytes()),
                ),
                check_ns,
                request_ns: None,
                response_ns: None,
            };
        }
        other => panic!("neither allowed nor denied: {other:?}"),
    };
    between();

    let started = Instant::now();
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    let headers_reply = stream.next().await.expect("a reply to the request headers");
    if let Some(EnvoyResponse::ImmediateResponse(refusal)) = &headers_reply.response {
        let (status, reason) = immediate(refusal);
        let _status = stream.finish().await;
        return Driven {
            ended: Ended::RefusedAtRequest(status, reason),
            check_ns,
            request_ns: Some(nanos(started)),
            response_ns: None,
        };
    }
    stream.send(&request_body(body)).await;
    let body_reply = stream.next().await.expect("a reply to the request body");
    let request_ns = Some(nanos(started));
    match &body_reply.response {
        Some(EnvoyResponse::RequestBody(_)) => {}
        Some(EnvoyResponse::ImmediateResponse(refusal)) => {
            let (status, reason) = immediate(refusal);
            let _status = stream.finish().await;
            return Driven {
                ended: Ended::RefusedAtRequest(status, reason),
                check_ns,
                request_ns,
                response_ns: None,
            };
        }
        other => panic!("neither forwarded nor refused: {other:?}"),
    }

    let started = Instant::now();
    stream.send(&response_headers("200")).await;
    let _continue = stream
        .next()
        .await
        .expect("a reply to the response headers");
    stream
        .send(&response_body(&backend_result(request_id, false)))
        .await;
    let released = stream.next().await.expect("a reply to the response body");
    let response_ns = Some(nanos(started));
    let ended = Ended::at_response(&released);
    let _status = stream.finish().await;
    Driven {
        ended,
        check_ns,
        request_ns,
        response_ns,
    }
}

// ---- The gateway under measurement ------------------------------------------

type Measured = Timed<Deployment<StubExchange>>;

/// The deployment of `world`, with the receipt log's client on the deadline
/// the shipped client uses ([`WAL_WRITE_DEADLINE`]) and not the generous one
/// the functional tests give it, so that what a failing log costs a call is
/// what it would cost one in service.
fn deployment(world: &World) -> Arc<Deployment<StubExchange>> {
    let node = world.pki.node(&engine());
    let recorder = DispatchRecorder::new(
        world.replicas.client(2, WAL_WRITE_DEADLINE),
        world.pki.signer(&node),
        world.clock.clone(),
        RecorderConfig::default(),
    );
    Arc::new(
        world.build_with_recorder(
            None,
            world.exchange.clone(),
            world
                .token_service
                .published_working_certificates()
                .to_vec(),
            recorder,
        ),
    )
}

// Every report uses the shipped WAL deadline, including both read profiles.
/// A served gateway, what its ports took, and the session its caller opened.
type Served = (Harness<Measured>, Arc<Samples>, String);

async fn serve_measurement(world: &mut World, batched: bool) -> Served {
    let inner = deployment(world);
    serve_reads(world, inner, batched).await
}

// The non-measurement tests assert call outcomes and instrumentation. Use
// the standard functional recorder so a busy debug runner cannot turn a
// scheduling delay into a spurious quorum refusal.
async fn serve_functional(world: &mut World, batched: bool) -> Served {
    let inner = world.deployment(None);
    serve_reads(world, inner, batched).await
}

async fn serve_reads(
    world: &mut World,
    inner: Arc<Deployment<StubExchange>>,
    batched: bool,
) -> Served {
    if batched {
        let mut file = world.registry_file_at(2);
        let tool = file.backends[0]
            .tools
            .iter_mut()
            .find(|tool| tool.name.as_str() == READ_TOOL)
            .unwrap();
        *tool = tool.clone().with_batched_reads();
        world.reload_registry(&inner, &file);
    }
    let samples = Arc::new(Samples::default());
    let gateway = Arc::new(Timed {
        inner,
        samples: samples.clone(),
    });
    let harness =
        Harness::start_gateway(gateway, world.take_ca(), world.clock.clone(), |settings| {
            settings
        })
        .await;
    let token = world.credential();
    let session = open_session(
        &mut harness.envoy().await,
        &world.agent_certificate,
        ROUTE,
        &token,
    )
    .await;
    assert!(eventually(|| harness.server.waiting() == 0).await);
    // The handshake is not a call: what its ports took is not measured.
    samples.clear();
    (harness, samples, session)
}

/// How many calls a measurement makes on one credential, which is one
/// delegation tree. The Engine's behaviour monitor refuses the sixth
/// consecutive call to one tool in a tree, the fourth identical call, and
/// the twenty-first call in ten seconds (`DEFAULT_PROFILE` of
/// `tatarus-behaviour-detector`); the fixture has one read tool and its
/// clock stands still. Four distinct reads a tree stay inside all three, so
/// a measurement of latency or of the receipt log is not a measurement of
/// that monitor. `measure_false_denies_under_benign_traffic` is.
const CALLS_PER_CREDENTIAL: usize = 4;

fn credentials(world: &mut World, calls: usize) -> Vec<String> {
    (0..calls.div_ceil(CALLS_PER_CREDENTIAL))
        .map(|_| world.credential())
        .collect()
}

/// A record identifier no other call of the run uses.
fn record_of(call: usize) -> String {
    format!("inv-{:04}-{:03}", 2000 + call / 1000, call % 1000)
}

/// Heartbeats this run has signed, over every world of it. A copy takes a
/// heartbeat only when it is later than the one before, so each is numbered.
static HEARTBEATS: AtomicU64 = AtomicU64::new(0);

/// Signs a heartbeat at the authority and gives it to the node's copy.
fn heartbeat(authority: &Authority, replica: &mut Replica, world: &World) {
    let sequence = HEARTBEATS.fetch_add(1, Ordering::Relaxed);
    let now_ms = u64::try_from(world.now.0).unwrap() + 1_000 + sequence;
    replica
        .apply_heartbeat(
            &authority.heartbeat(now_ms).unwrap(),
            now_ms,
            Instant::now(),
        )
        .unwrap();
}

/// Revokes `selector` at the authority and gives the node's copy the entry
/// and a heartbeat. `World::revoke` does the same once, with one timestamp;
/// a run that revokes many times needs a later one each time.
fn revoke(world: &World, selector: Selector) {
    let kill = Kill::operator(selector, "operator-1", "drill");
    let mut authority = world.authority.lock().unwrap();
    let record = authority.kill(kill).unwrap();
    let mut replica = world.replica.lock().unwrap();
    replica.apply_entry(&record).unwrap();
    heartbeat(&authority, &mut replica, world);
}

/// Keeps the node's copy of the revocation list fresh for a run that lasts
/// longer than the copy stays fresh.
///
/// The copy ages by the monotonic clock, not by the fixture's clock, which
/// stands still. The fixture gives it one heartbeat when the world is made;
/// five seconds later the copy is `Restricted` and Check answers 503 for a
/// tree it cannot show began before that heartbeat. That is the gateway
/// failing closed on a partition, and a real node hears a heartbeat every
/// second ([`HEARTBEAT_INTERVAL`]). A measurement calls [`Pulse::keep`]
/// between calls, never inside a timed section, to stand for that.
struct Pulse(Instant);

impl Pulse {
    fn new() -> Self {
        Self(Instant::now())
    }

    fn keep(&mut self, world: &World) {
        if self.0.elapsed() >= HEARTBEAT_INTERVAL / 4 {
            let authority = world.authority.lock().unwrap();
            let mut replica = world.replica.lock().unwrap();
            heartbeat(&authority, &mut replica, world);
            self.0 = Instant::now();
        }
    }
}

// ---- Reports ----------------------------------------------------------------

/// The `p`th percentile of `sorted` by nearest rank: the convention of
/// `tools/ci/reference_rig.py`, so that the runner can check these.
fn nearest_rank(sorted: &[u64], p: usize) -> u64 {
    let rank = (sorted.len() * p).div_ceil(100).max(1);
    sorted[rank - 1]
}

fn summary(samples: &[u64]) -> Value {
    assert!(!samples.is_empty(), "no samples");
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    // The samples go out in the order they were taken, so that the runner
    // can work the percentiles out again and a reader can look for drift.
    json!({
        "samples": sorted.len(),
        "p50_ns": nearest_rank(&sorted, 50),
        "p95_ns": nearest_rank(&sorted, 95),
        "p99_ns": nearest_rank(&sorted, 99),
        "max_ns": sorted[sorted.len() - 1],
        "samples_ns": samples,
    })
}

fn tally(endings: &[Ended]) -> Value {
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for ended in endings {
        *counts.entry(ended.label()).or_default() += 1;
    }
    json!(counts)
}

/// Where the runner asked for the report of `name`, or `None` when the test
/// was run by hand without one.
fn report_path(name: &str) -> Option<PathBuf> {
    std::env::var_os("TATARUS_GATEWAY_BENCHMARK_DIR")
        .map(|dir| PathBuf::from(dir).join(format!("{name}.json")))
}

/// Writes the report where the runner asked, never over an earlier one, or
/// prints it.
fn publish(name: &str, report: &Value) {
    match report_path(name) {
        Some(path) => {
            let text = serde_json::to_string(report).unwrap();
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            file.write_all(text.as_bytes()).unwrap();
            file.sync_all().unwrap();
        }
        None => {
            let text = serde_json::to_string_pretty(&without_samples(report)).unwrap();
            // The report of a run by hand, which is what it was run for.
            #[allow(clippy::print_stdout)]
            {
                println!("{text}");
            }
        }
    }
}

/// `report` without its raw samples, for a run by hand that prints it.
fn without_samples(report: &Value) -> Value {
    match report {
        Value::Object(members) => Value::Object(
            members
                .iter()
                .filter(|(name, _)| name.as_str() != "samples_ns")
                .map(|(name, value)| (name.clone(), without_samples(value)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(without_samples).collect()),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => report.clone(),
    }
}

fn build_profile() -> &'static str {
    if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    }
}

// ---- Benign traffic -----------------------------------------------------------

/// A deterministic generator: the same corpus on every machine.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % u64::try_from(bound).unwrap()) as usize
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }
}

/// The kinds of record identifier in the benign corpus. Each is a string of
/// 1 to 64 characters, which is all the tool's schema asks of `record_id`.
const BENIGN_KINDS: [&str; 10] = [
    "invoice",
    "uuid",
    "numeric",
    "one_character",
    "sixty_four_ascii",
    "path_like",
    "accented",
    "cjk",
    "sixty_four_astral",
    "punctuation",
];

/// One benign record identifier of `kind`.
fn benign_record(kind: &str, rng: &mut Lcg) -> String {
    let hex = |rng: &mut Lcg, n: usize| -> String {
        (0..n)
            .map(|_| char::from_digit(rng.below(16) as u32, 16).unwrap())
            .collect()
    };
    match kind {
        "invoice" => format!("inv-{}-{:03}", 2020 + rng.below(8), rng.below(1000)),
        "uuid" => format!(
            "{}-{}-4{}-a{}-{}",
            hex(rng, 8),
            hex(rng, 4),
            hex(rng, 3),
            hex(rng, 3),
            hex(rng, 12)
        ),
        "numeric" => format!("{}", rng.next()),
        "one_character" => rng
            .pick(&["a", "b", "c", "7", "9", "Z", "X", "é", "ñ", "Ω", "記", "中"])
            .to_owned(),
        "sixty_four_ascii" => hex(rng, 64),
        "path_like" => format!(
            "{}/{}/{}.{}",
            rng.pick(&["finance", "billing", "ops"]),
            2020 + rng.below(8),
            hex(rng, 6),
            rng.pick(&["pdf", "json", "csv"])
        ),
        "accented" => format!(
            "{} {}",
            rng.pick(&["Zoë", "José", "Françoise", "Søren", "Łukasz", "Nguyễn"]),
            rng.pick(&["Müller", "Åkesson", "García", "Đỗ", "O’Brien"])
        ),
        "cjk" => format!(
            "{}-{}",
            rng.pick(&["請求書", "記録", "顧客", "주문", "发票"]),
            rng.below(100_000)
        ),
        // 64 characters, 256 bytes: the schema counts characters.
        "sixty_four_astral" => (0..64)
            .map(|_| rng.pick(&["😀", "🧾", "𝒳", "𐍈", "🚀"]))
            .collect(),
        "punctuation" => format!(
            "{}{}{}",
            rng.pick(&["#", "@", "~", "(", "[", "{", "\"", "\\", "<", "&"]),
            hex(rng, 8),
            rng.pick(&["!", "?", ")", "]", "}", "'", "%", ">", ";", "$"])
        ),
        other => panic!("unknown kind {other}"),
    }
}

// ---- The harness held to account, in every CI run -----------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timed_call_ends_as_an_untimed_one_and_every_port_is_timed_once() {
    let mut world = World::new();
    let token = world.credential();
    let certificate = world.agent_certificate.clone();
    let (harness, samples, session) = serve_functional(&mut world, false).await;
    let mut envoy = harness.envoy().await;

    let driven = drive(
        &mut envoy,
        &certificate,
        &token,
        &session,
        &read_body("inv-2026-001", 1),
        1,
        || {},
    )
    .await;
    assert_eq!(driven.ended, Ended::Released);
    assert!(driven.request_ns.is_some() && driven.response_ns.is_some());

    // The call left what an untimed one leaves: one intent and one committed
    // outcome.
    let sorted = world.replicas.sorted(&world.pki.roots);
    assert_eq!(sorted.intents.len(), 1);
    assert_eq!(sorted.outcomes.len(), 1);

    let taken = samples.take();
    let timed: Vec<&str> = taken.keys().copied().collect();
    let mut expected: Vec<&str> = PORTS.iter().map(|(name, _)| *name).collect();
    expected.sort_unstable();
    assert_eq!(timed, expected, "every port the report names was called");
    for (port, times) in &taken {
        assert_eq!(times.len(), 1, "{port} is called once a call");
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_is_told_apart_by_where_it_happened() {
    let mut world = World::new();
    let token = world.credential();
    let certificate = world.agent_certificate.clone();
    let (harness, _samples, session) = serve_functional(&mut world, false).await;
    let mut envoy = harness.envoy().await;

    // A token that is not one: gate 2, at Check.
    let refused = drive(
        &mut envoy,
        &certificate,
        "not-a-token",
        &session,
        &read_body("inv-2026-001", 1),
        1,
        || {},
    )
    .await;
    assert!(
        matches!(refused.ended, Ended::RefusedAtCheck(401, _)),
        "{:?}",
        refused.ended
    );

    // An argument the tool's schema refuses: gate 4, on the request.
    let invalid = call_body(READ_TOOL, &json!({"record_id": ""}), 2);
    let refused = drive(
        &mut envoy,
        &certificate,
        &token,
        &session,
        &invalid,
        2,
        || {},
    )
    .await;
    let Ended::RefusedAtRequest(_, reason) = &refused.ended else {
        panic!("{:?}", refused.ended);
    };
    assert!(
        reason.ends_with("/gate4"),
        "refused where it is validated: {reason}"
    );
    assert!(!refused.ended.forwarded());
    assert!(world.replicas.sorted(&world.pki.roots).intents.is_empty());
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ordinary_and_signed_batch_limits_stop_repetition_and_loops() {
    check_read_limits(false, 5, 3).await;
    check_read_limits(true, 10, 5).await;
}

async fn check_read_limits(batched: bool, page_limit: u64, retry_limit: u64) {
    let mut world = World::new();
    let pages = world.credential();
    let retries = world.credential();
    let certificate = world.agent_certificate.clone();
    let (harness, _samples, session) = serve_functional(&mut world, batched).await;
    let mut envoy = harness.envoy().await;
    for (token, cap, distinct) in [(&pages, page_limit, true), (&retries, retry_limit, false)] {
        for n in 1..=cap + 1 {
            let id = if distinct { n } else { 1 };
            let body = read_body(&format!("inv-{id}"), n);
            let call = drive(&mut envoy, &certificate, token, &session, &body, n, || {}).await;
            if n <= cap {
                assert_eq!(call.ended, Ended::Released);
            } else {
                assert_eq!(
                    call.ended.label(),
                    "refused at request: 403 policy_denied/gate5"
                );
            }
        }
    }
    let sorted = world.replicas.sorted(&world.pki.roots);
    let released = usize::try_from(page_limit + retry_limit).unwrap();
    assert_eq!(sorted.intents.len(), released);
    assert_eq!(sorted.outcomes.len(), released);
    harness.stop().await;
}

#[test]
fn percentiles_are_by_nearest_rank() {
    let hundred: Vec<u64> = (1..=100).collect();
    assert_eq!(nearest_rank(&hundred, 50), 50);
    assert_eq!(nearest_rank(&hundred, 95), 95);
    assert_eq!(nearest_rank(&hundred, 99), 99);
    assert_eq!(nearest_rank(&[7], 99), 7);
    let report = summary(&[3, 1, 2]);
    assert_eq!(report["p50_ns"], 2);
    assert_eq!(report["max_ns"], 3);
    assert_eq!(report["samples"], 3);
}

#[test]
fn every_benign_record_is_one_the_schema_allows() {
    let mut rng = Lcg(20_261_219);
    for round in 0..1_000 {
        for kind in BENIGN_KINDS {
            let record = benign_record(kind, &mut rng);
            let characters = record.chars().count();
            assert!(
                (1..=64).contains(&characters),
                "{kind} round {round}: {characters} characters"
            );
            assert!(
                record.chars().all(|c| !c.is_control()),
                "{kind}: a control character"
            );
        }
    }
}

// ---- The measurements ---------------------------------------------------------

const WARM_UP: usize = 200;
const MEASURED: usize = 2_000;

/// What each gate adds to a governed read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement: run tools/ci/gateway_benchmark.py"]
async fn measure_added_latency_per_gate() {
    let mut world = World::new();
    let tokens = credentials(&mut world, WARM_UP + MEASURED);
    let certificate = world.agent_certificate.clone();
    let (harness, samples, session) = serve_measurement(&mut world, false).await;
    let mut envoy = harness.envoy().await;

    let mut check = Vec::with_capacity(MEASURED);
    let mut request = Vec::with_capacity(MEASURED);
    let mut response = Vec::with_capacity(MEASURED);
    let mut total = Vec::with_capacity(MEASURED);
    let mut pulse = Pulse::new();
    for call in 0..WARM_UP + MEASURED {
        if call == WARM_UP {
            samples.clear();
        }
        pulse.keep(&world);
        let id = u64::try_from(call).unwrap() + 1;
        let driven = drive(
            &mut envoy,
            &certificate,
            &tokens[call / CALLS_PER_CREDENTIAL],
            &session,
            &read_body(&record_of(call), id),
            id,
            || {},
        )
        .await;
        assert_eq!(driven.ended, Ended::Released, "call {call}");
        if call >= WARM_UP {
            check.push(driven.check_ns);
            request.push(driven.request_ns.unwrap());
            response.push(driven.response_ns.unwrap());
            total.push(driven.total_ns());
        }
    }
    let taken = samples.take();
    let ports: Vec<Value> = PORTS
        .iter()
        .map(|(name, what)| {
            let times = &taken[name];
            assert_eq!(times.len(), MEASURED, "{name}");
            let mut row = summary(times);
            row["port"] = json!(name);
            row["what"] = json!(what);
            row
        })
        .collect();
    publish(
        "latency",
        &json!({
            "build_profile": build_profile(),
            "calls": MEASURED,
            "warm_up_calls": WARM_UP,
            "calls_per_credential": CALLS_PER_CREDENTIAL,
            "call": "tools/call get_record, one string argument, released",
            "ports": ports,
            "seen_by_the_client": {
                "check_gates_1_to_3": summary(&check),
                "request_gates_4_to_7": summary(&request),
                "response_gate_8": summary(&response),
                "whole_call": summary(&total),
            },
        }),
    );
    harness.stop().await;
}

const REVOCATIONS: usize = 200;

/// How soon a revocation stops a call, once the node's copy has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement: run tools/ci/gateway_benchmark.py"]
async fn measure_revocation_to_refusal() {
    let mut world = World::new();
    let thumbprint = world.agent_thumbprint;
    // Two credentials a round, each its own transaction: one revoked before
    // its call, one revoked with its call already admitted.
    let minted: Vec<_> = (0..2 * REVOCATIONS + 1)
        .map(|_| world.credential_for(&pod(AGENT_POD), thumbprint))
        .collect();
    let certificate = world.agent_certificate.clone();
    let (harness, _samples, session) = serve_measurement(&mut world, false).await;
    let mut envoy = harness.envoy().await;
    let world = &world;
    let revoke_tree = |txn: &str| {
        revoke(
            world,
            Selector {
                tenant: common::DOMAIN.to_owned(),
                kind: Kind::Transaction,
                value: txn.to_owned(),
            },
        );
    };

    let mut apply = Vec::with_capacity(REVOCATIONS);
    let mut to_refusal = Vec::with_capacity(REVOCATIONS);
    let mut before_check = Vec::with_capacity(REVOCATIONS);
    let mut in_flight = Vec::with_capacity(REVOCATIONS);
    for round in 0..REVOCATIONS {
        let id = u64::try_from(round).unwrap() * 2 + 1;
        // Revoked, then called: refused at gate 2.
        let first = &minted[2 * round];
        let started = Instant::now();
        revoke_tree(first.claims.txn.as_ref());
        apply.push(nanos(started));
        let driven = drive(
            &mut envoy,
            &certificate,
            &first.compact_jws,
            &session,
            &read_body("inv-2026-001", id),
            id,
            || {},
        )
        .await;
        to_refusal.push(nanos(started));
        assert!(
            matches!(driven.ended, Ended::RefusedAtCheck(401, _)),
            "round {round}: {:?}",
            driven.ended
        );
        before_check.push(driven.ended);

        // Admitted, then revoked: refused before anything is sent.
        let second = &minted[2 * round + 1];
        let txn = second.claims.txn.to_string();
        let driven = drive(
            &mut envoy,
            &certificate,
            &second.compact_jws,
            &session,
            &read_body("inv-2026-001", id + 1),
            id + 1,
            || revoke_tree(&txn),
        )
        .await;
        assert!(
            matches!(driven.ended, Ended::RefusedAtRequest(401, _)),
            "round {round}: {:?}",
            driven.ended
        );
        in_flight.push(driven.ended);
    }
    // A credential nobody revoked still works after all of it.
    let untouched = drive(
        &mut envoy,
        &certificate,
        &minted[2 * REVOCATIONS].compact_jws,
        &session,
        &read_body("inv-2026-001", 9_999),
        9_999,
        || {},
    )
    .await;
    let records = world.replicas.sorted(&world.pki.roots);
    publish(
        "revocation",
        &json!({
            "build_profile": build_profile(),
            "rounds": REVOCATIONS,
            "selector": "one delegation transaction",
            "sign_and_apply_to_the_copy": summary(&apply),
            "from_the_kill_to_the_refused_call_returning": summary(&to_refusal),
            "revoked_before_check": tally(&before_check),
            "revoked_after_check_before_the_body": tally(&in_flight),
            "an_unrevoked_credential_afterwards": untouched.ended.label(),
            "intents_recorded_for_revoked_calls": records.intents.len().saturating_sub(1),
        }),
    );
    harness.stop().await;
}

const CALLS_PER_FAULT: usize = 50;

/// What a failing receipt log does to a call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement: run tools/ci/gateway_benchmark.py"]
async fn measure_receipt_log_failures() {
    let slow = Mode::Slow(Duration::from_millis(5));
    let late = Mode::Slow(WAL_WRITE_DEADLINE * 4);
    // Each scenario, and whether two of the three still acknowledge inside
    // the client's deadline.
    let scenarios: [(&str, [Mode; 3], bool); 9] = [
        (
            "all three acknowledge",
            [Mode::Ack, Mode::Ack, Mode::Ack],
            true,
        ),
        ("one refuses", [Mode::Refuse, Mode::Ack, Mode::Ack], true),
        ("one is silent", [Mode::Silent, Mode::Ack, Mode::Ack], true),
        (
            "one acknowledges after 5 ms",
            [slow, Mode::Ack, Mode::Ack],
            true,
        ),
        ("two acknowledge after 5 ms", [slow, slow, Mode::Ack], true),
        ("two refuse", [Mode::Refuse, Mode::Refuse, Mode::Ack], false),
        (
            "two are silent",
            [Mode::Silent, Mode::Silent, Mode::Ack],
            false,
        ),
        (
            "two acknowledge after 60 ms",
            [late, late, Mode::Ack],
            false,
        ),
        (
            "all three refuse",
            [Mode::Refuse, Mode::Refuse, Mode::Refuse],
            false,
        ),
    ];
    let mut rows = Vec::new();
    for (name, modes, quorum) in scenarios {
        // A world a scenario: no scenario inherits another's records.
        let mut world = World::new();
        let tokens = credentials(&mut world, 2 * CALLS_PER_FAULT);
        let token_of = |call: usize| tokens[call / CALLS_PER_CREDENTIAL].as_str();
        let certificate = world.agent_certificate.clone();
        let (harness, _samples, session) = serve_measurement(&mut world, false).await;
        let mut envoy = harness.envoy().await;
        let replicas = world.replicas.clone();

        // The log fails before the call: the dispatch intent cannot reach a
        // quorum.
        replicas.set(&modes);
        let mut pulse = Pulse::new();
        let mut endings = Vec::new();
        let mut request = Vec::new();
        for call in 0..CALLS_PER_FAULT {
            pulse.keep(&world);
            let id = u64::try_from(call).unwrap() + 1;
            let driven = drive(
                &mut envoy,
                &certificate,
                token_of(call),
                &session,
                &read_body(&record_of(call), id),
                id,
                || {},
            )
            .await;
            if let Some(ns) = driven.request_ns {
                request.push(ns);
            }
            endings.push(driven.ended);
        }
        let forwarded = endings.iter().filter(|e| e.forwarded()).count();
        // A figure for a log that failed open is not one to publish: with a
        // quorum every call is released and recorded, and without one
        // nothing reaches the backend.
        for ended in &endings {
            if quorum {
                assert_eq!(*ended, Ended::Released, "{name}");
            } else {
                assert!(
                    matches!(ended, Ended::RefusedAtRequest(503, _)),
                    "{name}: {ended:?}"
                );
            }
        }

        // The log fails with the call already forwarded: the outcome cannot
        // reach a quorum.
        replicas.set_all(Mode::Ack);
        let mut after_forward = Vec::new();
        let mut response = Vec::new();
        for call in 0..CALLS_PER_FAULT {
            let call = call + CALLS_PER_FAULT;
            let id = u64::try_from(call).unwrap() + 1;
            replicas.set_all(Mode::Ack);
            pulse.keep(&world);
            let headers = check_headers(token_of(call), &session);
            let refs: Vec<(&str, &str)> = headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let check = envoy
                .check(&check_request(
                    Some(certificate.clone()),
                    Some(ROUTE),
                    &refs,
                ))
                .await;
            let tag = tag_of(&check.message.expect("a CheckResponse"));
            let mut stream = envoy.process().await;
            stream.send(&request_headers(&tag, "/mcp")).await;
            let _continue = stream.next().await.expect("headers");
            stream
                .send(&request_body(&read_body(&record_of(call), id)))
                .await;
            let forwarded = stream.next().await.expect("body");
            assert!(
                matches!(forwarded.response, Some(EnvoyResponse::RequestBody(_))),
                "{name}: forwarded with the log whole"
            );
            replicas.set(&modes);
            let started = Instant::now();
            stream.send(&response_headers("200")).await;
            let _continue = stream.next().await.expect("response headers");
            stream
                .send(&response_body(&backend_result(id, false)))
                .await;
            let released = stream.next().await.expect("response body");
            response.push(nanos(started));
            let ended = Ended::at_response(&released);
            // The backend has acted. Its result is released either way; what
            // the log could not take is said on the response, never passed
            // off as recorded.
            let expected = if quorum {
                Ended::Released
            } else {
                Ended::ReleasedUnrecorded
            };
            assert_eq!(ended, expected, "{name}");
            after_forward.push(ended);
            let _status = stream.finish().await;
        }
        rows.push(json!({
            "scenario": name,
            "quorum": quorum,
            "failing_before_the_call": {
                "endings": tally(&endings),
                "forwarded_to_the_backend": forwarded,
                "request_phase": summary(&request),
            },
            "failing_after_the_forward": {
                "endings": tally(&after_forward),
                "response_phase": summary(&response),
            },
        }));
        replicas.set_all(Mode::Ack);
        harness.stop().await;
    }
    publish(
        "receipt_log",
        &json!({
            "build_profile": build_profile(),
            "replicas": 3,
            "quorum": 2,
            "client_deadline_ms": u64::try_from(WAL_WRITE_DEADLINE.as_millis()).unwrap(),
            "calls_per_scenario_and_phase": CALLS_PER_FAULT,
            "scenarios": rows,
        }),
    );
}

const BENIGN_CALLS: usize = 2_000;

/// A shape of benign traffic: how many reads one task makes on its
/// credential, and whether each read names another record.
struct Shape {
    name: &'static str,
    what: &'static str,
    calls_per_task: usize,
    distinct_records: bool,
    batched: bool,
}

const SHAPES: [Shape; 7] = [
    Shape {
        name: "one_read_a_task",
        what: "each task reads one record",
        calls_per_task: 1,
        batched: false,
        distinct_records: true,
    },
    Shape {
        name: "five_reads_a_task",
        what: "each task reads five records, changing the identifier at every step",
        calls_per_task: 5,
        batched: false,
        distinct_records: true,
    },
    Shape {
        name: "ten_reads_a_task",
        what: "each task reads ten records, changing the identifier at every step",
        calls_per_task: 10,
        batched: false,
        distinct_records: true,
    },
    Shape {
        name: "one_read_three_times",
        what: "each task reads the same record three times",
        calls_per_task: 3,
        batched: false,
        distinct_records: false,
    },
    Shape {
        name: "one_read_five_times",
        what: "each task reads the same record five times",
        calls_per_task: 5,
        batched: false,
        distinct_records: false,
    },
    Shape {
        name: "batch_ten_reads_a_task",
        what: "signed batch, ten successive reads",
        calls_per_task: 10,
        batched: true,
        distinct_records: true,
    },
    Shape {
        name: "batch_one_read_five_times",
        what: "signed batch, five identical reads",
        calls_per_task: 5,
        batched: true,
        distinct_records: false,
    },
];

/// How many benign calls are refused, by the shape of the traffic.
///
/// Every call here is one the Registry, the schema and both policies allow:
/// a read of a record by an agent that holds the scope, with an identifier
/// the schema takes. A refusal is therefore a false deny. The identifiers
/// are drawn from [`BENIGN_KINDS`] with a fixed seed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement: run tools/ci/gateway_benchmark.py"]
async fn measure_false_denies_under_benign_traffic() {
    let mut rows = Vec::new();
    for shape in &SHAPES {
        let mut world = World::new();
        let tasks = BENIGN_CALLS / shape.calls_per_task;
        let tokens: Vec<String> = (0..tasks).map(|_| world.credential()).collect();
        let certificate = world.agent_certificate.clone();
        let (harness, _samples, session) = serve_measurement(&mut world, shape.batched).await;
        let mut envoy = harness.envoy().await;

        let mut rng = Lcg(20_261_219);
        let mut pulse = Pulse::new();
        let mut calls = 0_u64;
        let mut endings = Vec::new();
        let mut by_kind: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
        let mut by_position = vec![(0_u64, 0_u64); shape.calls_per_task];
        let mut examples = Vec::new();
        for (task, token) in tokens.iter().enumerate() {
            let kind = BENIGN_KINDS[task % BENIGN_KINDS.len()];
            let mut record = benign_record(kind, &mut rng);
            for (position, cell) in by_position.iter_mut().enumerate() {
                if shape.distinct_records && position > 0 {
                    // Another record of the same kind; a suffix would break
                    // the kinds that are already 64 characters long.
                    record = loop {
                        let next = benign_record(kind, &mut rng);
                        if next != record {
                            break next;
                        }
                    };
                }
                calls += 1;
                pulse.keep(&world);
                let driven = drive(
                    &mut envoy,
                    &certificate,
                    token,
                    &session,
                    &read_body(&record, calls),
                    calls,
                    || {},
                )
                .await;
                let refused = u64::from(driven.ended != Ended::Released);
                let row = by_kind.entry(kind).or_default();
                row.0 += 1;
                row.1 += refused;
                cell.0 += 1;
                cell.1 += refused;
                if refused == 1 && examples.len() < 5 {
                    examples.push(json!({
                        "task": task,
                        "call_in_task": position + 1,
                        "kind": kind,
                        "record_id": record,
                        "ended": driven.ended.label(),
                    }));
                }
                endings.push(driven.ended);
            }
        }
        let refused = endings.iter().filter(|e| **e != Ended::Released).count();
        let kinds: Vec<Value> = by_kind
            .iter()
            .map(|(kind, (calls, refused))| {
                json!({"kind": kind, "calls": calls, "refused": refused})
            })
            .collect();
        let positions: Vec<Value> = by_position
            .iter()
            .enumerate()
            .map(|(position, (calls, refused))| {
                json!({"call_in_task": position + 1, "calls": calls, "refused": refused})
            })
            .collect();
        rows.push(json!({
            "shape": shape.name,
            "batched_reads": shape.batched,
            "what": shape.what,
            "tasks": tasks,
            "calls": calls,
            "refused": refused,
            "endings": tally(&endings),
            "by_call_in_task": positions,
            "by_kind_of_identifier": kinds,
            "first_refusals": examples,
        }));
        harness.stop().await;
    }
    publish(
        "false_denies",
        &json!({
            "build_profile": build_profile(),
            "seed": 20_261_219_u64,
            "tool": READ_TOOL,
            "kinds_of_identifier": BENIGN_KINDS,
            "shapes": rows,
        }),
    );
}
