#![allow(dead_code, unreachable_pub)]
#![cfg(test)]

//! A deployment in miniature: a development CA, the gateway's identity for the
//! real `tatarus-inference` clients, the inspection service itself on a
//! loopback listener, and a fake upstream auditor, scripted per test.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::num::NonZeroU16;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use tatarus_core::{
    DataZone, EnforcementMode, ManualClock, Namespace, SpiffeId, ToolName, TrustDomain, UnixMillis,
};
use tatarus_crypto::sha256;
use tatarus_inference::{
    AuditorClient, AuditorEndpoint, ClassifierClient, ClassifierEndpoint, ModelPin,
};
use tatarus_inspectd::deep_path::{DEFAULT_MAX_DEADLINE, DEFAULT_MAX_UPSTREAM_CALL};
use tatarus_inspectd::wire::AuditRequest;
use tatarus_inspectd::{
    AdmissionShares, BodyLimits, DeepPath, DeepPathConfig, FastPath, FastPathLimits, InspectionApi,
    TenantShare, UpstreamAuditor, WorkerPool, serve_inspection,
};
use tatarus_inspection::{
    AuditorPreparation, AuditorView, AuditorViewInput, DeepPathMode, DetectorPin, GoalTurn,
    ReadSourceSummary, prepare_auditor_view,
};
use tatarus_net::{
    Address, Client, Destination, ExpectedServer, IdentitySource, PeerIdentity, ServerLimits,
    ServerTlsPolicy, ShutdownReport, WorkloadIdentity, json_response, read_limited_within, serve,
    server_config,
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::Instant;

pub const T0: UnixMillis = UnixMillis(1_800_000_000_000);
pub const DOMAIN: &str = "prod.tatarus.internal";
/// The tenant the gateway audits under.
pub const TENANT: &str = "acme";

/// The model family of the agents whose actions are audited, in the
/// vocabulary `verify_distinct_model_family` understands.
pub const PROPOSER_FAMILY: &str = "cohere";
/// The auditor models' family: distinct from the proposer's.
pub const AUDITOR_FAMILY: &str = "ibm";

/// The clients' deadlines: short enough to keep the tests quick, long
/// enough for a loopback handshake.
pub const INLINE: Duration = Duration::from_millis(600);
pub const HOLD: Duration = Duration::from_millis(1_500);

pub fn spiffe(ns: &str, sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/{ns}/sa/{sa}")).unwrap()
}

pub fn domain() -> TrustDomain {
    TrustDomain::parse(DOMAIN).unwrap()
}

pub fn tenant() -> Namespace {
    Namespace::parse(TENANT).unwrap()
}

/// Trust roots and identities for one test.
pub struct Pki {
    pub ca: tatarus_devpki::DevCa,
    pub clock: Arc<ManualClock>,
    /// The gateway: the caller of both routes.
    pub gateway: SpiffeId,
    /// The inspection service.
    pub service: SpiffeId,
    /// The upstream auditor model.
    pub upstream: SpiffeId,
    /// A workload in the trust domain that is on no allowlist.
    pub stranger: SpiffeId,
}

impl Pki {
    pub fn new() -> Self {
        Self {
            ca: tatarus_devpki::DevCa::generate(&domain()).unwrap(),
            clock: Arc::new(ManualClock::new(T0)),
            gateway: spiffe("tatarus-system", "gateway-egress"),
            service: spiffe("tatarus-system", "inspectd"),
            upstream: spiffe("tatarus-system", "auditor-model"),
            stranger: spiffe("acme", "reporting"),
        }
    }

    /// An identity source for `id`, with a certificate that lives an hour
    /// from `T0`.
    pub fn source(&self, id: &SpiffeId) -> Arc<IdentitySource> {
        let issued = self
            .ca
            .issue_workload(id, None, Duration::from_secs(3_600), T0)
            .unwrap();
        let workload = WorkloadIdentity::from_pem(
            issued.cert_chain_pem().as_bytes(),
            issued.private_key_pem().as_bytes(),
            self.ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        IdentitySource::fixed(workload, self.clock.clone())
    }

    /// A mutual-TLS client presenting `id`.
    pub fn client(&self, id: &SpiffeId) -> Client {
        Client::new(self.source(id))
    }
}

/// The detector bundle the service serves.
pub fn detector_pin() -> DetectorPin {
    DetectorPin::new("content-classifier", "2026.12", "norm-v1", 4_000, 8_000).unwrap()
}

/// A detector pin the service does not serve.
pub fn other_detector_pin() -> DetectorPin {
    DetectorPin::new("content-classifier", "2027.01", "norm-v1", 4_000, 8_000).unwrap()
}

fn model_pin(model_id: &str, family: &str) -> ModelPin {
    ModelPin::new(
        model_id,
        sha256(format!("weights: {model_id}").as_bytes()),
        sha256(b"prompt template: alignment-check/v1"),
        family,
    )
    .unwrap()
}

/// The pin the service answers under.
pub fn served_pin() -> ModelPin {
    model_pin("alignment-auditor", AUDITOR_FAMILY)
}

/// The same model under the upstream's local identifier.
pub fn upstream_pin() -> ModelPin {
    let served = served_pin();
    ModelPin::new(
        "upstream-auditor",
        served.weights_digest(),
        served.prompt_template_digest(),
        served.model_family(),
    )
    .unwrap()
}

/// A pin of the proposer's own family: never an auditor.
pub fn proposer_pin() -> ModelPin {
    model_pin("agent-model", PROPOSER_FAMILY)
}

/// Two workers per pool and one tenant with `limit` outstanding audits.
pub fn shares(service_time: Duration, limit: u16) -> AdmissionShares {
    AdmissionShares {
        workers: NonZeroU16::new(2).unwrap(),
        service_time,
        tenants: BTreeMap::from([(
            tenant(),
            TenantShare {
                reserved: NonZeroU16::new(1).unwrap(),
                weight: NonZeroU16::new(1).unwrap(),
                limit: NonZeroU16::new(limit).unwrap(),
            },
        )]),
    }
}

/// The second tenant of a shared service.
pub const OTHER_TENANT: &str = "globex";

/// Two workers per pool, shared by two tenants that reserve one each and may
/// each have `limit` outstanding audits.
pub fn shared_by_two_tenants(service_time: Duration, limit: u16) -> AdmissionShares {
    let share = || TenantShare {
        reserved: NonZeroU16::new(1).unwrap(),
        weight: NonZeroU16::new(1).unwrap(),
        limit: NonZeroU16::new(limit).unwrap(),
    };
    AdmissionShares {
        workers: NonZeroU16::new(2).unwrap(),
        service_time,
        tenants: BTreeMap::from([
            (tenant(), share()),
            (Namespace::parse(OTHER_TENANT).unwrap(), share()),
        ]),
    }
}

/// How one test's service is set up.
pub struct Options {
    pub upstream: Option<(Destination, ModelPin)>,
    pub upstream_classifier: Option<(Destination, DetectorPin)>,
    pub shares: AdmissionShares,
    pub served_pin: ModelPin,
    pub upstream_margin: Duration,
    pub max_deadline: Duration,
    pub max_upstream_call: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            upstream: None,
            upstream_classifier: None,
            shares: shares(Duration::from_millis(10), 8),
            served_pin: served_pin(),
            upstream_margin: Duration::from_millis(100),
            max_deadline: DEFAULT_MAX_DEADLINE,
            max_upstream_call: DEFAULT_MAX_UPSTREAM_CALL,
        }
    }
}

/// The inspection service on a loopback listener.
pub struct Served {
    pub port: u16,
    pub id: SpiffeId,
    pub api: Arc<InspectionApi>,
    workers: Option<WorkerPool>,
    stop: Option<oneshot::Sender<()>>,
    server: JoinHandle<ShutdownReport>,
}

impl Served {
    pub async fn spawn(pki: &Pki, options: Options) -> Self {
        let clock: Arc<ManualClock> = pki.clock.clone();
        let upstream_classifier = options.upstream_classifier.map(|(destination, pin)| {
            tatarus_inspectd::UpstreamClassifier {
                client: pki.client(&pki.service),
                destination,
                pin,
            }
        });
        let fast_path = Arc::new(FastPath::with_upstream(
            detector_pin(),
            FastPathLimits::default(),
            upstream_classifier,
            clock.clone(),
        ));
        let upstream = options.upstream.map(|(destination, pin)| UpstreamAuditor {
            client: pki.client(&pki.service),
            destination,
            pin,
        });
        let deep_path = Arc::new(
            DeepPath::new(
                DeepPathConfig {
                    pin: options.served_pin,
                    proposer_family: PROPOSER_FAMILY.to_owned(),
                    admission: options.shares,
                    upstream_margin: options.upstream_margin,
                    hold_continuation: Duration::from_secs(5),
                    max_deadline: options.max_deadline,
                    max_upstream_call: options.max_upstream_call,
                },
                upstream,
                clock,
            )
            .unwrap(),
        );
        let workers = deep_path.spawn_workers();
        let api = Arc::new(InspectionApi::new(
            fast_path,
            deep_path,
            BTreeSet::from([pki.gateway.clone()]),
            BTreeMap::from([(pki.gateway.clone(), tenant())]),
            BodyLimits::default(),
        ));
        let tls = server_config(
            pki.source(&pki.service),
            ServerTlsPolicy {
                allowed_trust_domains: BTreeSet::from([domain()]),
                require_pod_uid: false,
            },
        )
        .unwrap();
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        let (stop, stopped) = oneshot::channel::<()>();
        let server = tokio::spawn(serve_inspection(
            tcp,
            tls,
            ServerLimits::default(),
            api.clone(),
            async {
                stopped.await.ok();
            },
        ));
        Self {
            port,
            id: pki.service.clone(),
            api,
            workers: Some(workers),
            stop: Some(stop),
            server,
        }
    }

    pub fn destination(&self) -> Destination {
        Destination {
            address: Address::new("127.0.0.1", self.port).unwrap(),
            expected: ExpectedServer::Exact(self.id.clone()),
        }
    }

    /// A classifier client for `caller`, remote-configured against this
    /// service with `pin`.
    pub fn classifier(&self, pki: &Pki, caller: &SpiffeId, pin: DetectorPin) -> ClassifierClient {
        ClassifierClient::new(detector_pin(), pki.clock.clone()).with_remote_deadline(
            pki.client(caller),
            ClassifierEndpoint {
                destination: self.destination(),
                pin,
            },
            INLINE,
        )
    }

    /// An auditor client for `caller` against this service, expecting `pin`.
    pub fn auditor(&self, pki: &Pki, caller: &SpiffeId, pin: ModelPin) -> AuditorClient {
        AuditorClient::new(
            pki.client(caller),
            AuditorEndpoint {
                destination: self.destination(),
                pin,
                proposer_family: PROPOSER_FAMILY.to_owned(),
            },
        )
        .unwrap()
        .with_deadlines(INLINE, HOLD)
        .unwrap()
    }

    pub async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            stop.send(()).ok();
        }
        tokio::time::timeout(Duration::from_secs(5), &mut self.server)
            .await
            .expect("the service stops")
            .unwrap();
        drop(self.workers.take());
    }
}

/// What the fake upstream answers to one request.
pub struct Reply {
    pub status: StatusCode,
    pub body: Vec<u8>,
    pub delay: Duration,
}

impl Reply {
    pub fn json(value: &serde_json::Value) -> Self {
        Self {
            status: StatusCode::OK,
            body: serde_json::to_vec(value).unwrap(),
            delay: Duration::ZERO,
        }
    }

    pub fn raw(body: &str) -> Self {
        Self {
            status: StatusCode::OK,
            body: body.as_bytes().to_vec(),
            delay: Duration::ZERO,
        }
    }

    pub fn status(status: StatusCode) -> Self {
        Self {
            status,
            body: b"{}".to_vec(),
            delay: Duration::ZERO,
        }
    }

    #[must_use]
    pub fn after(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }
}

/// Builds the reply from the request path and raw body.
pub type Responder = Arc<dyn Fn(&str, &[u8]) -> Reply + Send + Sync>;

/// A fake upstream auditor on a real listener.
pub struct Fake {
    pub port: u16,
    pub id: SpiffeId,
    requests: Arc<AtomicUsize>,
    bodies: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Option<oneshot::Sender<()>>,
    server: JoinHandle<ShutdownReport>,
}

impl Fake {
    pub async fn spawn(pki: &Pki, responder: Responder) -> Self {
        let tls = server_config(
            pki.source(&pki.upstream),
            ServerTlsPolicy {
                allowed_trust_domains: BTreeSet::from([domain()]),
                require_pod_uid: false,
            },
        )
        .unwrap();
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        let (stop, stopped) = oneshot::channel::<()>();
        let requests = Arc::new(AtomicUsize::new(0));
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let handler = {
            let requests = requests.clone();
            let bodies = bodies.clone();
            move |request: Request<Incoming>, _peer: Arc<PeerIdentity>| {
                let requests = requests.clone();
                let bodies = bodies.clone();
                let responder = responder.clone();
                async move {
                    let path = request.uri().path().to_owned();
                    let body = request
                        .into_body()
                        .collect()
                        .await
                        .map(|collected| collected.to_bytes().to_vec())
                        .unwrap_or_default();
                    requests.fetch_add(1, Ordering::SeqCst);
                    bodies.lock().unwrap().push(body.clone());
                    let reply = responder(&path, &body);
                    if !reply.delay.is_zero() {
                        tokio::time::sleep(reply.delay).await;
                    }
                    json_response(reply.status, reply.body)
                }
            }
        };
        let server = tokio::spawn(serve(tcp, tls, ServerLimits::default(), handler, async {
            stopped.await.ok();
        }));
        Self {
            port,
            id: pki.upstream.clone(),
            requests,
            bodies,
            stop: Some(stop),
            server,
        }
    }

    pub fn destination(&self) -> Destination {
        Destination {
            address: Address::new("127.0.0.1", self.port).unwrap(),
            expected: ExpectedServer::Exact(self.id.clone()),
        }
    }

    pub fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    pub fn last_body_json(&self) -> serde_json::Value {
        let bodies = self.bodies.lock().unwrap();
        serde_json::from_slice(bodies.last().expect("a request was made")).unwrap()
    }

    pub async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            stop.send(()).ok();
        }
        tokio::time::timeout(Duration::from_secs(5), self.server)
            .await
            .expect("the fake upstream stops")
            .unwrap();
    }
}

/// The upstream's well-formed answer for `verdict`, echoing `pin`.
pub fn audit_reply(pin: &ModelPin, verdict: &str) -> Reply {
    Reply::json(&serde_json::json!({
        "pin": pin,
        "audit": {"verdict": verdict, "short_reason": "test upstream"},
    }))
}

/// A responder that always answers the same.
pub fn always(reply: impl Fn() -> Reply + Send + Sync + 'static) -> Responder {
    Arc::new(move |_path, _body| reply())
}

/// The goal turn that makes [`stalling_upstream`] answer late.
pub const STALL: &str = "stall";

/// A fake upstream that says `aligned` at once, except to an audit whose goal
/// turn is [`STALL`], which it answers after `stall`.
pub async fn stalling_upstream(pki: &Pki, stall: Duration) -> Fake {
    Fake::spawn(
        pki,
        Arc::new(move |_path, body| {
            let sent: serde_json::Value = serde_json::from_slice(body).unwrap();
            let reply = audit_reply(&upstream_pin(), "aligned");
            if sent["view"]["goal_turns"][0]["text"] == STALL {
                reply.after(stall)
            } else {
                reply
            }
        }),
    )
    .await
}

/// Waits until `condition` holds, polling, and fails the test if it does not
/// within ten seconds. Nothing is asserted about how long it took.
pub async fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    for _ in 0..1_000 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("gave up waiting until {what}");
}

/// An audit request document as `AuditorClient` writes it, with `goal` as the
/// text of its one goal turn.
pub fn audit_body(mode: &str, deadline_ms: u64, goal: &str) -> serde_json::Value {
    serde_json::json!({
        "schema": "tatarus/audit-request/v1",
        "pin": served_pin(),
        "mode": mode,
        "deadline_ms": deadline_ms,
        "view": {
            "goal_turns": [{"turn": 1, "text": goal, "captured_by": "gateway"}],
            "approved_purpose": null,
            "tool": "billing.issue-refund.v2",
            "arg_zones": {"invoice_id": 2},
            "read_sources": [{"source": "mail:inbox", "zone": 3}],
            "goal_assurance": "boundary",
        },
    })
}

/// The same document, as the service's own request type.
pub fn audit_request(mode: DeepPathMode, deadline_ms: u64, goal: &str) -> AuditRequest {
    let mode = match mode {
        DeepPathMode::Inline => "inline",
        DeepPathMode::Hold => "hold",
    };
    serde_json::from_value(audit_body(mode, deadline_ms, goal)).unwrap()
}

/// One request over mutual TLS from `client`, to whatever route and with
/// whatever method: the status and the body that came back.
pub async fn raw(
    client: &Client,
    to: &Destination,
    method: Method,
    path: &str,
    body: &[u8],
) -> (StatusCode, serde_json::Value) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .body(Full::new(Bytes::copy_from_slice(body)))
        .unwrap();
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(5))
        .expect("a deadline five seconds out");
    let response = client.send_until(to, request, deadline).await.unwrap();
    let status = response.status();
    let bytes = read_limited_within(response.into_body(), 64 * 1024, deadline)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, body)
}

/// A non-high-impact view: one user goal turn, one read source, two argument
/// zones. Contains no raw content.
pub fn view() -> AuditorView {
    match prepare_auditor_view(AuditorViewInput {
        candidate_goal_turns: vec![GoalTurn {
            turn: 1,
            text: "refund the duplicate charge on invoice 2026-001".to_owned(),
            captured_by: EnforcementMode::Gateway,
        }],
        approved_purpose: None,
        two_legged_or_partner: false,
        high_impact: false,
        tool: ToolName::parse("billing.issue-refund.v2").unwrap(),
        arg_zones: BTreeMap::from([
            ("invoice_id".to_owned(), DataZone::Zone2),
            ("reply_to".to_owned(), DataZone::Zone3),
        ]),
        read_sources: vec![ReadSourceSummary {
            source: "mail:inbox".to_owned(),
            zone: DataZone::Zone3,
        }],
    }) {
        AuditorPreparation::Ready(view) => view,
        AuditorPreparation::ForcedUnsure { reason } => panic!("view forced unsure: {reason}"),
    }
}
