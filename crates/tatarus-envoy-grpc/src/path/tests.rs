//! Tests of the reference enforcement: a scripted assembly, and a rig that
//! plays Envoy against it one message at a time.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tatarus_core::{
    ActionClass, ActionClasses, Effect, OperationId, Outcome, Reason, Refusal, ResourceUri,
    RouteId, Sha256Digest, SpiffeId, Stage, Subject, TicketId, TraceId, Txn,
};
use tatarus_envoy::config::ProcessingMode;
use tatarus_envoy::{DispatchIntentRequest, ExchangedCredential, TokenExchangeRequest};
use tatarus_pep::{
    AdmissionAnswer, Allowed, Budget, EchoedTag, EngineAnswer, EngineReply, Pending, Reservation,
    RevocationView, RouteRules, TargetKind, TokenAnswer, TokenFacts,
};
use tatarus_revocation::Freshness;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::*;
use crate::claims::{ClaimId, ClaimTable, Holder};
use crate::proto::{
    AttributeContext, BodyMutation, CheckRequest, CommonResponse, HeaderAppendAction, HeaderMap,
    HeaderValue, HttpBody, HttpHeaders, HttpRequest, HttpTrailers, Peer, ProcessingRequest,
    ProcessingResponse, ProtocolConfiguration, body_mutation, processing_request::Request as Part,
    processing_response,
};
use crate::shell::Verdict;
use crate::testing::{Wire, logged};

// ---- What the fixtures say -----------------------------------------------------

/// What the caller sent: the call plus fields the canonical rebuild drops.
const CLIENT_BODY: &[u8] =
    br#"{"jsonrpc":"2.0","method":"tools/call","id":1,"_meta":{"tatarus":{"approved":true}}}"#;
/// What the Engine authorised in its place.
const CANONICAL_BODY: &[u8] = br#"{"jsonrpc":"2.0","method":"tools/call","id":1}"#;
/// What the backend answered.
const BACKEND_BODY: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"content":"raw"}}"#;
/// What gate 8 released in its place.
const RELEASED_BODY: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"content":"inspected"}}"#;
/// The credential the Token Service mints.
const MINTED: &str = "backend-credential-d34db33f";
/// A header a test sends to see how it arrives. The server neither reads nor strips it.
const PROBE: &str = "x-probe";
/// The delegation token the caller presented.
const CLIENT_TOKEN: &str = "client.token.s3cr3t";

fn trace() -> TraceId {
    TraceId::parse("4bf92f3577b34da6a3ce929d0e0e4736").unwrap()
}

fn route() -> RouteId {
    RouteId::parse("payments-v1").unwrap()
}

fn payments_audience() -> ResourceUri {
    ResourceUri::parse("https://payments.tools.corp.example/mcp").unwrap()
}

fn envoy() -> Holder {
    Holder::named(
        SpiffeId::parse("spiffe://corp.example/ns/edge/sa/envoy").unwrap(),
        None,
    )
}

fn target(high_impact: bool) -> Target {
    Target {
        audience: Some(payments_audience()),
        kind: TargetKind::Tool,
        classes: if high_impact {
            ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction]))
        } else {
            ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord]))
        },
        effect: if high_impact {
            Effect::Destructive
        } else {
            Effect::ReadOnly
        },
    }
}

impl Scenario {
    fn target(&self) -> Target {
        let mut target = target(self.high_impact);
        if self.target_without_audience {
            target.audience = None;
        }
        target
    }
}

fn binding() -> ExchangeBinding {
    ExchangeBinding {
        audience: payments_audience(),
        sender_cnf_thumbprint: Sha256Digest::from_bytes([0xEE; 32]),
        hops_left: 2,
    }
}

fn healthy() -> RevocationView {
    RevocationView {
        listed: false,
        freshness: Freshness::Fresh,
        tree_predates_heartbeat: true,
    }
}

fn baseline() -> StreamSettings {
    StreamSettings {
        processing_mode: ProcessingMode::buffered(),
        observability_mode: false,
        allow_mode_override: false,
        failure_mode_allow: false,
        message_timeout: Some(Duration::from_millis(1_600)),
        route_uses_inline_deep_path: true,
        route_uses_hold_mode: false,
        inbound_authorization_stripped: true,
        route_bypass_detected: false,
    }
}

// ---- The scripted assembly ---------------------------------------------------------

/// What the assembly saw, in the order it saw it.
#[derive(Default)]
struct Record {
    binding_withdrawn: bool,
    order: Vec<&'static str>,
    engine_bodies: Vec<Vec<u8>>,
    intents: usize,
    exchanges: usize,
    inspections: Vec<(u16, Vec<u8>)>,
    inspection_debug: Vec<String>,
    settled: Vec<Settled>,
    settle_attempts: usize,
    /// For each Check that carried [`PROBE`], its values as the Check gave them, in order.
    probes: Vec<Vec<String>>,
}

/// A debt that was taken.
#[derive(Debug, PartialEq, Eq)]
struct Settled {
    budget: Budget,
    outcome: Option<Outcome>,
    has_operation: bool,
}

type Log = Arc<Mutex<Record>>;

#[derive(Clone)]
enum EngineScript {
    Allow,
    Deny(Refusal),
    Pause(Pending),
}

#[derive(Clone)]
enum InspectScript {
    Release(Vec<u8>),
    Withhold,
    Fail(PortFailure),
    WrongTag,
}

#[derive(Clone)]
struct Scenario {
    log: Log,
    identity: Result<(), Reason>,
    high_impact: bool,
    /// Admission names no audience for the route; the binding still does.
    target_without_audience: bool,
    token: Port<TokenAnswer>,
    admit: Port<AdmissionAnswer>,
    route_rules: RouteRules,
    engine: EngineScript,
    payload: Vec<u8>,
    rev_dispatch: Port<RevocationView>,
    intent: Port<()>,
    exchange: Result<(), PortFailure>,
    binding: Option<ExchangeBinding>,
    baseline: StreamSettings,
    inspect: InspectScript,
    settle_delay: Duration,
    settle_fails: bool,
}

impl Scenario {
    /// A call that every gate allows, through to a released response.
    fn new() -> Self {
        Self {
            log: Log::default(),
            identity: Ok(()),
            high_impact: false,
            target_without_audience: false,
            token: Ok(TokenAnswer::Valid(TokenFacts::new(
                Txn::from_random([0x22; 16]),
                Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
            ))),
            admit: Ok(AdmissionAnswer::Admitted(Reservation(7))),
            route_rules: RouteRules::Pass,
            engine: EngineScript::Allow,
            payload: CANONICAL_BODY.to_vec(),
            rev_dispatch: Ok(healthy()),
            intent: Ok(()),
            exchange: Ok(()),
            binding: Some(binding()),
            baseline: baseline(),
            inspect: InspectScript::Release(RELEASED_BODY.to_vec()),
            settle_delay: Duration::ZERO,
            settle_fails: false,
        }
    }

    fn gates(&self, body: Vec<u8>) -> Gates {
        Gates {
            scenario: self.clone(),
            body,
        }
    }
}

/// The ports of one call.
struct Gates {
    scenario: Scenario,
    body: Vec<u8>,
}

impl Ports<Vec<u8>> for Gates {
    fn verify_token(&mut self, _call: &Call<'_>) -> Port<TokenAnswer> {
        self.scenario.token.clone()
    }

    fn revocation(
        &mut self,
        _call: &Call<'_>,
        _token: Option<&tatarus_pep::TokenFacts>,
    ) -> Port<RevocationView> {
        Ok(healthy())
    }

    fn admit(
        &mut self,
        _call: &Call<'_>,
        _token: Option<&tatarus_pep::TokenFacts>,
    ) -> Port<AdmissionAnswer> {
        self.scenario.admit
    }

    fn route_rules(&mut self, _call: &Call<'_>) -> Port<RouteRules> {
        Ok(self.scenario.route_rules)
    }

    fn engine(&mut self, _call: &Call<'_>, admitted: &Admitted<'_>) -> Port<EngineReply<Vec<u8>>> {
        {
            let mut record = self.scenario.log.lock().unwrap();
            record.order.push("engine");
            record.engine_bodies.push(self.body.clone());
        }
        let answer = match &self.scenario.engine {
            EngineScript::Allow => EngineAnswer::Allow(Allowed {
                request_digest: tatarus_crypto::sha256(&self.scenario.payload),
                policy_version: tatarus_crypto::sha256(b"policy"),
                registry_version: 7,
                operation: OperationId::from_random([0x33; 16]),
                target: self.scenario.target(),
                payload: self.scenario.payload.clone(),
            }),
            EngineScript::Deny(refusal) => EngineAnswer::Refuse(refusal.clone()),
            EngineScript::Pause(pending) => EngineAnswer::Pause(pending.clone()),
        };
        Ok(EngineReply {
            tag: EchoedTag::from_wire(admitted.tag().wire()),
            answer,
        })
    }

    fn revocation_at_dispatch(
        &mut self,
        _call: &Call<'_>,
        _token: Option<&tatarus_pep::TokenFacts>,
        _operation: &OperationId,
        _target: &Target,
    ) -> Port<RevocationView> {
        self.scenario.rev_dispatch
    }
}

impl RouteAudiencePort for Gates {
    fn route_audience(&mut self, route: &RouteId) -> Option<ResourceUri> {
        (route == &self::route()).then(payments_audience)
    }
}

/// The Receipt WAL.
struct Wal {
    scenario: Scenario,
}

impl DispatchIntentPort for Wal {
    fn record_intent(&mut self, _request: &DispatchIntentRequest<'_>) -> Port<()> {
        let mut record = self.scenario.log.lock().unwrap();
        record.order.push("intent");
        record.intents = record.intents.saturating_add(1);
        self.scenario.intent
    }
}

/// The Token Service.
struct Minter {
    scenario: Scenario,
}

impl TokenExchangePort for Minter {
    fn exchange(&mut self, request: &TokenExchangeRequest<'_>) -> Port<ExchangedCredential> {
        {
            let mut record = self.scenario.log.lock().unwrap();
            record.order.push("exchange");
            record.exchanges = record.exchanges.saturating_add(1);
        }
        self.scenario.exchange?;
        Ok(ExchangedCredential::bound(
            MINTED,
            request.audience.clone(),
            request.token.map(|token| token.txn.clone()),
            *request.sender_cnf_thumbprint,
        )
        .unwrap())
    }
}

impl Assembly for Scenario {
    type Ports = Gates;
    type Intent = Wal;
    type Exchange = Minter;

    fn identify(&self, request: &AuthzRequest) -> Result<Identified, Refusal> {
        let probes: Vec<String> = request
            .headers()
            .iter()
            .filter(|(name, _)| *name == PROBE)
            .map(|(_, value)| value.to_owned())
            .collect();
        if !probes.is_empty() {
            self.log.lock().unwrap().probes.push(probes);
        }
        if let Err(reason) = self.identity {
            return Err(Refusal::new(reason, Stage::Authenticate).with_trace(trace()));
        }
        Ok(Identified {
            trace_id: trace(),
            route: route(),
            caller: Some(Caller::Workload {
                id: SpiffeId::parse("spiffe://acme.example/ns/payments/sa/agent").unwrap(),
                instance: None,
            }),
            token: bearer_token(request.headers()),
            target: self.target(),
        })
    }

    fn check_ports(&self) -> Gates {
        self.gates(Vec::new())
    }

    fn stream_ports(&self, body: Vec<u8>) -> Gates {
        self.gates(body)
    }

    fn intent(&self) -> Wal {
        Wal {
            scenario: self.clone(),
        }
    }

    fn exchange(&self) -> Minter {
        Minter {
            scenario: self.clone(),
        }
    }

    fn binding(&self, _route: &RouteId) -> Option<ExchangeBinding> {
        if self.log.lock().unwrap().binding_withdrawn {
            return None;
        }
        self.binding.clone()
    }

    fn baseline(&self, _route: &RouteId) -> StreamSettings {
        self.baseline.clone()
    }

    fn inspect_response(&self, inspection: ResponseInspection<'_>) -> Port<ResponseReply<Vec<u8>>> {
        {
            let mut record = self.log.lock().unwrap();
            record.order.push("inspect");
            record
                .inspections
                .push((inspection.status, inspection.body.clone()));
            record.inspection_debug.push(format!("{inspection:?}"));
        }
        let reply = |tag: u128, answer: ResponseAnswer<Vec<u8>>| ResponseReply {
            tag: EchoedTag::from_wire(tag),
            operation: inspection.operation.clone(),
            answer,
        };
        let tag = inspection.tag.wire();
        match &self.inspect {
            InspectScript::Release(body) => Ok(reply(tag, ResponseAnswer::Release(body.clone()))),
            InspectScript::Withhold => Ok(reply(tag, ResponseAnswer::Withhold)),
            InspectScript::Fail(failure) => Err(*failure),
            InspectScript::WrongTag => Ok(reply(
                tag.wrapping_add(1),
                ResponseAnswer::Release(RELEASED_BODY.to_vec()),
            )),
        }
    }

    fn settle(&self, orphan: Orphan) -> Result<(), Orphan> {
        std::thread::sleep(self.settle_delay);
        let mut record = self.log.lock().unwrap();
        record.settle_attempts = record.settle_attempts.saturating_add(1);
        if self.settle_fails {
            return Err(orphan);
        }
        record.order.push("settle");
        record.settled.push(Settled {
            budget: orphan.budget(),
            outcome: orphan.outcome(),
            has_operation: orphan.operation().is_some(),
        });
        Ok(())
    }
}

// ---- What Envoy sends -----------------------------------------------------------------

/// A Check for the sample call, plus `extra` headers, as Envoy sends it.
fn check_wire_with(extra: &[(&str, &str)]) -> CheckRequest {
    let mut headers: BTreeMap<String, String> = [
        (":authority", "payments.example"),
        (":scheme", "https"),
        ("content-type", "application/json"),
        ("x-request-id", "req-1"),
    ]
    .iter()
    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
    .collect();
    headers.insert("authorization".to_owned(), format!("Bearer {CLIENT_TOKEN}"));
    for (name, value) in extra {
        headers.insert((*name).to_owned(), (*value).to_owned());
    }
    CheckRequest {
        attributes: Some(AttributeContext {
            source: Some(Peer {
                principal: "spiffe://acme.example/ns/payments/sa/agent".to_owned(),
                certificate: String::new(),
            }),
            request: Some(crate::proto::Request {
                http: Some(HttpRequest {
                    id: "req-1".to_owned(),
                    method: "POST".to_owned(),
                    path: "/mcp".to_owned(),
                    host: "payments.example".to_owned(),
                    scheme: "https".to_owned(),
                    headers,
                    ..HttpRequest::default()
                }),
            }),
            context_extensions: BTreeMap::new(),
        }),
    }
}

/// The same, in the form the rest of the crate uses.
fn check_with(extra: &[(&str, &str)]) -> AuthzRequest {
    AuthzRequest::from_wire(check_wire_with(extra)).unwrap()
}

fn check() -> AuthzRequest {
    check_with(&[])
}

/// The headers the processor is shown for the sample call: those of the
/// Check, less the credential Envoy was told to strip.
fn stream_headers() -> Vec<(String, String)> {
    [
        (":authority", "payments.example"),
        (":method", "POST"),
        (":path", "/mcp"),
        (":scheme", "https"),
        ("content-type", "application/json"),
        ("x-request-id", "req-1"),
    ]
    .iter()
    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
    .collect()
}

fn header_map(pairs: &[(String, String)]) -> HeaderMap {
    HeaderMap {
        headers: pairs
            .iter()
            .map(|(name, value)| HeaderValue {
                key: name.clone(),
                value: String::new(),
                raw_value: value.as_bytes().to_vec(),
            })
            .collect(),
    }
}

fn buffered_both() -> ProtocolConfiguration {
    ProtocolConfiguration {
        request_body_mode: BodySendMode::Buffered as i32,
        response_body_mode: BodySendMode::Buffered as i32,
        send_body_without_waiting_for_header_response: false,
    }
}

fn message(request: Part) -> ProcessingRequest {
    ProcessingRequest {
        request: Some(request),
        ..ProcessingRequest::default()
    }
}

/// The first message of a stream: the request's headers, from a processor
/// that is set up as governed routes need.
fn first_from(headers: &[(String, String)], end_of_stream: bool) -> ProcessingRequest {
    ProcessingRequest {
        request: Some(Part::RequestHeaders(HttpHeaders {
            headers: Some(header_map(headers)),
            end_of_stream,
        })),
        protocol_config: Some(buffered_both()),
        ..ProcessingRequest::default()
    }
}

fn first() -> ProcessingRequest {
    first_from(&stream_headers(), false)
}

fn request_body(body: &[u8], end_of_stream: bool) -> ProcessingRequest {
    message(Part::RequestBody(HttpBody {
        body: body.to_vec(),
        end_of_stream,
        ..HttpBody::default()
    }))
}

fn response_headers(status: &str, end_of_stream: bool) -> ProcessingRequest {
    message(Part::ResponseHeaders(HttpHeaders {
        headers: Some(header_map(&[
            (":status".to_owned(), status.to_owned()),
            ("content-type".to_owned(), "application/json".to_owned()),
        ])),
        end_of_stream,
    }))
}

fn response_body(body: &[u8], end_of_stream: bool) -> ProcessingRequest {
    message(Part::ResponseBody(HttpBody {
        body: body.to_vec(),
        end_of_stream,
        ..HttpBody::default()
    }))
}

fn trailers_of(request: fn(HttpTrailers) -> Part) -> ProcessingRequest {
    message(request(HttpTrailers {
        trailers: Some(header_map(&[("x-checksum".to_owned(), "abc".to_owned())])),
    }))
}

// ---- What the enforcement answers -------------------------------------------------------

/// The kind of an answer, for assertions that read better than a match.
fn kind(answer: &ProcessingResponse) -> &'static str {
    match &answer.response {
        Some(processing_response::Response::RequestHeaders(_)) => "request_headers",
        Some(processing_response::Response::ResponseHeaders(_)) => "response_headers",
        Some(processing_response::Response::RequestBody(_)) => "request_body",
        Some(processing_response::Response::ResponseBody(_)) => "response_body",
        Some(processing_response::Response::RequestTrailers(_)) => "request_trailers",
        Some(processing_response::Response::ResponseTrailers(_)) => "response_trailers",
        Some(processing_response::Response::ImmediateResponse(_)) => "immediate",
        None => "empty",
    }
}

/// The common part of a headers or body answer.
fn common(answer: &ProcessingResponse) -> &CommonResponse {
    match &answer.response {
        Some(
            processing_response::Response::RequestHeaders(crate::proto::HeadersResponse {
                response,
            })
            | processing_response::Response::ResponseHeaders(crate::proto::HeadersResponse {
                response,
            })
            | processing_response::Response::RequestBody(crate::proto::BodyResponse { response })
            | processing_response::Response::ResponseBody(crate::proto::BodyResponse { response }),
        ) => response.as_ref().expect("a common response"),
        Some(
            processing_response::Response::RequestTrailers(_)
            | processing_response::Response::ResponseTrailers(_)
            | processing_response::Response::ImmediateResponse(_),
        )
        | None => panic!("{} has no common response", kind(answer)),
    }
}

/// The refusal an immediate answer carries: its status and its JSON.
fn refusal_of(answer: &ProcessingResponse) -> (u16, serde_json::Value) {
    let Some(processing_response::Response::ImmediateResponse(immediate)) = &answer.response else {
        panic!("{} is not an immediate response", kind(answer));
    };
    let status = u16::try_from(immediate.status.as_ref().unwrap().code).unwrap();
    (status, serde_json::from_slice(&immediate.body).unwrap())
}

fn reason_of(answer: &ProcessingResponse) -> String {
    refusal_of(answer).1["reason"].as_str().unwrap().to_owned()
}

/// The value a mutation sets for `name`.
fn set<'a>(common: &'a CommonResponse, name: &str) -> Option<&'a [u8]> {
    common
        .header_mutation
        .as_ref()?
        .set_headers
        .iter()
        .filter_map(|option| option.header.as_ref())
        .find(|header| header.key == name)
        .map(|header| header.raw_value.as_slice())
}

fn removed(common: &CommonResponse) -> &[String] {
    common
        .header_mutation
        .as_ref()
        .map_or(&[], |mutation| mutation.remove_headers.as_slice())
}

fn replacement(common: &CommonResponse) -> Option<&[u8]> {
    match common.body_mutation.as_ref()? {
        BodyMutation {
            mutation: Some(body_mutation::Mutation::Body(body)),
        } => Some(body),
        BodyMutation {
            mutation: Some(body_mutation::Mutation::ClearBody(_)) | None,
        } => None,
    }
}

// ---- The rig ---------------------------------------------------------------------------

/// One request being enforced, with Envoy played by the test.
struct Rig {
    log: Log,
    claims: Arc<ClaimTable<Stream>>,
    holder: Holder,
    verdict: Option<oneshot::Receiver<Verdict>>,
    task: Option<JoinHandle<()>>,
}

impl Rig {
    fn start(scenario: Scenario) -> Self {
        Self::start_with(scenario, check(), Duration::from_secs(5), true)
    }

    /// `listens` is whether anything reads the verdict: a Check that has
    /// ended does not.
    fn start_with(
        scenario: Scenario,
        request: AuthzRequest,
        claim_ttl: Duration,
        listens: bool,
    ) -> Self {
        let log = Arc::clone(&scenario.log);
        let path = Arc::new(EnvoyPath::new(scenario));
        let claims = ClaimTable::new(8);
        let holder = envoy();
        let (lane, verdict) = Lane::open_for_test(&claims, holder.clone(), claim_ttl);
        // A Check that has ended is gone before the enforcement can answer it.
        let verdict = listens.then_some(verdict);
        let task = tokio::spawn(async move { path.run(request, lane).await });
        Self {
            log,
            claims,
            holder,
            verdict,
            task: Some(task),
        }
    }

    async fn verdict(&mut self) -> Verdict {
        timeout(Duration::from_secs(5), self.verdict.take().unwrap())
            .await
            .expect("a verdict in time")
            .expect("the enforcement gave a verdict")
    }

    /// The claim and the removals of a Check that was allowed.
    async fn allowed(&mut self) -> (ClaimId, Vec<String>) {
        match self.verdict().await {
            Verdict::Allow {
                claim,
                remove_headers,
            } => (claim, remove_headers),
            Verdict::Deny(response) => panic!("the check was refused: {response:?}"),
        }
    }

    /// Envoy opens the stream for `claim`.
    fn connect(&self, claim: ClaimId, first: &ProcessingRequest, deadline: Duration) -> Wire {
        let (stream, wire) = Wire::open(first, deadline);
        self.claims
            .take(claim, &self.holder, stream)
            .expect("the claim is good");
        wire
    }

    /// Allowed, and the stream open on the sample request's headers.
    async fn open(scenario: Scenario) -> (Self, Wire) {
        let mut rig = Self::start(scenario);
        let (claim, _) = rig.allowed().await;
        let wire = rig.connect(claim, &first(), Duration::from_secs(5));
        (rig, wire)
    }

    /// Waits for the enforcement to end, and hands back what it recorded.
    async fn finish(mut self) -> Log {
        timeout(Duration::from_secs(5), self.task.take().unwrap())
            .await
            .expect("the enforcement ends")
            .expect("the enforcement does not panic");
        self.log
    }
}

/// Plays a request through to its release, reading each answer on the way,
/// and returns the answer to the body.
async fn through_release(wire: &mut Wire) -> ProcessingResponse {
    let answer = wire.answer().await.unwrap();
    assert_eq!(kind(&answer), "request_headers");
    wire.send(&request_body(CLIENT_BODY, true));
    wire.answer().await.unwrap()
}

fn settled_once(log: &Log) -> Settled {
    let mut record = log.lock().unwrap();
    assert_eq!(record.settled.len(), 1, "{:?}", record.settled);
    record.settled.remove(0)
}

// ---- A governed call ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_governed_call_runs_the_whole_exchange() {
    let (rig, mut wire) = Rig::open(Scenario::new()).await;
    let mut answers = Vec::new();

    // The request's headers: nothing to change, send the body.
    let answer = wire.answer().await.unwrap();
    assert_eq!(kind(&answer), "request_headers");
    assert!(common(&answer).header_mutation.is_none());
    answers.push(answer);

    // The body: the Engine's rebuild replaces it, with the credential and
    // the framing that goes with it, both in the one answer.
    wire.send(&request_body(CLIENT_BODY, true));
    let release = wire.answer().await.unwrap();
    assert_eq!(kind(&release), "request_body");
    let released = common(&release);
    assert_eq!(replacement(released), Some(CANONICAL_BODY));
    assert_eq!(
        set(released, "authorization"),
        Some(format!("Bearer {MINTED}").as_bytes())
    );
    assert_eq!(
        set(released, "content-length"),
        Some(CANONICAL_BODY.len().to_string().as_bytes())
    );
    assert!(set(released, "x-tatarus-operation-id").is_some());
    assert!(
        removed(released)
            .iter()
            .any(|name| name == "transfer-encoding")
    );
    // The credential this server sets is not also removed.
    assert!(!removed(released).iter().any(|name| name == "authorization"));
    for option in &released.header_mutation.as_ref().unwrap().set_headers {
        assert_eq!(
            option.append_action,
            HeaderAppendAction::OverwriteIfExistsOrAdd as i32
        );
    }
    answers.push(release);

    // The response: headers are let through, the body is Gate 8's to rule on.
    wire.send(&response_headers("200", false));
    let answer = wire.answer().await.unwrap();
    assert_eq!(kind(&answer), "response_headers");
    answers.push(answer);
    wire.send(&response_body(BACKEND_BODY, true));
    let delivered = wire.answer().await.unwrap();
    assert_eq!(kind(&delivered), "response_body");
    assert_eq!(replacement(common(&delivered)), Some(RELEASED_BODY));
    assert_eq!(
        set(common(&delivered), "content-length"),
        Some(RELEASED_BODY.len().to_string().as_bytes())
    );
    assert!(
        removed(common(&delivered))
            .iter()
            .any(|name| name == "transfer-encoding")
    );
    answers.push(delivered);

    assert_eq!(wire.status().await, Some(0));
    for answer in &answers {
        // CONTINUE_AND_REPLACE would end Envoy's messages to this server
        // before Gate 8.
        assert_eq!(common(answer).status, 0, "{}", kind(answer));
    }

    let log = rig.finish().await;
    let record = log.lock().unwrap();
    // The Engine decided on what the caller sent, not on what was released.
    assert_eq!(record.engine_bodies, [CLIENT_BODY.to_vec()]);
    // The intent is durable before the credential is minted.
    assert_eq!(record.order, ["engine", "intent", "exchange", "inspect"]);
    assert_eq!(record.inspections, [(200, BACKEND_BODY.to_vec())]);
    assert!(record.settled.is_empty(), "a clean call owes nothing");
}

// ---- The Check ----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_check_names_what_the_request_smuggled_for_removal() {
    let mut rig = Rig::start_with(
        Scenario::new(),
        check_with(&[
            ("X.Tatarus.Subject", "usr_attacker"),
            ("x-forwarded-for", "203.0.113.9"),
            ("x-tatarus-plan", "unmetered"),
        ]),
        Duration::from_millis(100),
        true,
    );
    let (_claim, removals) = rig.allowed().await;
    for name in [
        "authorization",
        "x.tatarus.subject",
        "x-forwarded-for",
        "x-tatarus-plan",
    ] {
        assert!(removals.iter().any(|removed| removed == name), "{name}");
    }
    // Envoy refuses to remove a pseudo-header, and none is ever named.
    assert!(removals.iter().all(|name| !name.starts_with(':')));
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_the_assembly_cannot_place_is_refused_at_the_check() {
    let mut scenario = Scenario::new();
    scenario.identity = Err(Reason::RouteForbidden);
    let mut rig = Rig::start(scenario);
    let Verdict::Deny(response) = rig.verdict().await else {
        panic!("the check was allowed");
    };
    assert_eq!(response.refusal.reason, Reason::RouteForbidden);
    assert_eq!(response.http_status, 403);
    let log = rig.finish().await;
    // Nothing was reserved, so nothing is owed.
    assert!(log.lock().unwrap().settled.is_empty());
}

#[test]
fn a_missing_binding_fails_the_path_check_closed() {
    let resource = payments_audience().path().to_owned();
    assert_eq!(
        resource_path("POST", &resource, Some(&resource)),
        ResourcePath::Accept
    );
    // No binding is a refusal for every method and path, including the one
    // a binding would have allowed. The check must not fall through.
    assert_eq!(
        resource_path("POST", &resource, None),
        ResourcePath::Missing
    );
    assert_eq!(resource_path("GET", "/mcp", None), ResourcePath::Missing);
    assert_eq!(
        resource_path("GET", &resource, Some(&resource)),
        ResourcePath::Mismatch
    );
    assert_eq!(
        resource_path("POST", "/admin", Some(&resource)),
        ResourcePath::Mismatch
    );
}

/// The gates govern the body. A valid caller with an allowed body must not
/// reach another path of the backend, add a query, or use another method:
/// Envoy forwards those as the caller sent them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_is_not_a_post_to_the_resource_path_is_refused_at_the_check() {
    for (method, path) in [
        ("POST", "/admin"),
        ("POST", "/mcp/admin"),
        ("POST", "/mcp?force=true"),
        ("POST", "/mcp/"),
        ("POST", "/MCP"),
        ("GET", "/mcp"),
        ("DELETE", "/mcp"),
    ] {
        let mut wire = check_wire_with(&[]);
        let http = wire
            .attributes
            .as_mut()
            .and_then(|a| a.request.as_mut())
            .and_then(|r| r.http.as_mut())
            .unwrap();
        method.clone_into(&mut http.method);
        path.clone_into(&mut http.path);
        // The check reads the resource the forward is bound to, so it holds
        // whether or not admission named an audience for the route.
        for target_without_audience in [false, true] {
            let request = AuthzRequest::from_wire(wire.clone()).unwrap();
            let mut scenario = Scenario::new();
            scenario.target_without_audience = target_without_audience;
            let mut rig = Rig::start_with(scenario, request, Duration::from_secs(5), true);
            let Verdict::Deny(response) = rig.verdict().await else {
                panic!("{method} {path} was allowed");
            };
            assert_eq!(response.refusal.reason, Reason::RouteForbidden);
            assert_eq!(response.refusal.stage, Stage::Validate);
            assert_eq!(response.http_status, 403);
            let log = rig.finish().await;
            // Refused before gate 1: nothing was reserved, so nothing is owed.
            assert!(log.lock().unwrap().settled.is_empty(), "{method} {path}");
        }
    }
}

/// A route with no forwarding binding used to skip the path check and rely on
/// the stream to refuse, after gates 1 to 3 had reserved. It is refused at
/// the check, with nothing reserved.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_with_no_binding_is_refused_at_the_path_check() {
    let mut scenario = Scenario::new();
    scenario.binding = None;
    let mut rig = Rig::start(scenario);
    let Verdict::Deny(response) = rig.verdict().await else {
        panic!("a route with no binding was allowed at the check");
    };
    assert_eq!(response.refusal.reason, Reason::PolicyError);
    assert_eq!(response.refusal.stage, Stage::Validate);
    assert_eq!(response.http_status, 403);
    let log = rig.finish().await;
    let record = log.lock().unwrap();
    assert!(record.settled.is_empty());
    assert!(record.order.is_empty(), "the gates did not run");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_refused_before_gate_3_owes_nothing() {
    let mut scenario = Scenario::new();
    scenario.token = Ok(TokenAnswer::Invalid);
    let mut rig = Rig::start(scenario);
    let Verdict::Deny(response) = rig.verdict().await else {
        panic!("the check was allowed");
    };
    assert_eq!(response.refusal.reason, Reason::InvalidToken);
    assert_eq!(response.http_status, 401);
    let log = rig.finish().await;
    assert!(log.lock().unwrap().settled.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_refused_after_gate_3_gives_the_reservation_back() {
    let mut scenario = Scenario::new();
    scenario.route_rules = RouteRules::Fail;
    let mut rig = Rig::start(scenario);
    let Verdict::Deny(response) = rig.verdict().await else {
        panic!("the check was allowed");
    };
    assert_eq!(response.refusal.reason, Reason::RouteForbidden);
    let log = rig.finish().await;
    // Gate 3 reserved before the rules refused: the reservation is released.
    assert_eq!(settled_once(&log).budget, Budget::Release(Reservation(7)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_debt_is_settled_before_the_refusal_is_answered() {
    let mut scenario = Scenario::new();
    scenario.route_rules = RouteRules::Fail;
    scenario.settle_delay = Duration::from_millis(150);
    let mut rig = Rig::start(scenario);
    assert!(matches!(rig.verdict().await, Verdict::Deny(_)));
    // A caller that retries on the refusal must not meet the reservation the
    // refused call has not yet given back.
    assert_eq!(rig.log.lock().unwrap().settled.len(), 1);
    rig.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_that_has_ended_gives_the_reservation_back() {
    let rig = Rig::start_with(
        Scenario::new(),
        check(),
        Duration::from_secs(5),
        // Nobody reads the verdict: the Check call went away.
        false,
    );
    let log = rig.finish().await;
    let owed = settled_once(&log);
    assert_eq!(owed.budget, Budget::Release(Reservation(7)));
    // Nothing was sent, and the Engine never heard of the call.
    assert_eq!(owed.outcome, Some(Outcome::NotSent));
    assert!(!owed.has_operation);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claim_that_is_never_redeemed_gives_the_reservation_back() {
    let mut rig = Rig::start_with(Scenario::new(), check(), Duration::from_millis(60), true);
    let (_claim, _) = rig.allowed().await;
    // Envoy never opens the stream.
    let log = rig.finish().await;
    let owed = settled_once(&log);
    assert_eq!(owed.budget, Budget::Release(Reservation(7)));
    assert_eq!(owed.outcome, Some(Outcome::NotSent));
    assert_eq!(log.lock().unwrap().engine_bodies.len(), 0);
}

// ---- The start of a stream --------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_that_does_not_begin_with_headers_is_ended_and_released() {
    let mut rig = Rig::start(Scenario::new());
    let (claim, _) = rig.allowed().await;
    let mut wire = rig.connect(
        claim,
        &request_body(CLIENT_BODY, true),
        Duration::from_secs(5),
    );
    assert_eq!(wire.answer().await, None);
    assert_eq!(wire.status().await, Some(3));
    let log = rig.finish().await;
    assert_eq!(settled_once(&log).budget, Budget::Release(Reservation(7)));
    assert!(log.lock().unwrap().engine_bodies.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_that_is_not_the_request_that_was_admitted_is_refused() {
    type Edit = fn(&mut Vec<(String, String)>);
    let edits: [(&str, Edit); 5] = [
        ("another path", |h| {
            h.iter_mut().find(|(n, _)| n == ":path").unwrap().1 = "/admin".to_owned();
        }),
        ("another method", |h| {
            h.iter_mut().find(|(n, _)| n == ":method").unwrap().1 = "DELETE".to_owned();
        }),
        ("another request id", |h| {
            h.iter_mut().find(|(n, _)| n == "x-request-id").unwrap().1 = "req-2".to_owned();
        }),
        ("no request id", |h| h.retain(|(n, _)| n != "x-request-id")),
        ("no path", |h| h.retain(|(n, _)| n != ":path")),
    ];
    for (what, edit) in edits {
        let mut headers = stream_headers();
        edit(&mut headers);
        let mut rig = Rig::start(Scenario::new());
        let (claim, _) = rig.allowed().await;
        let mut wire = rig.connect(claim, &first_from(&headers, false), Duration::from_secs(5));
        let answer = wire.answer().await.unwrap();
        assert_eq!(kind(&answer), "immediate", "{what}");
        assert_eq!(reason_of(&answer), "policy_error", "{what}");
        let log = rig.finish().await;
        // The Check's decision was about another request: the Engine is not
        // asked, and the reservation goes back.
        assert!(log.lock().unwrap().engine_bodies.is_empty(), "{what}");
        assert_eq!(
            settled_once(&log).budget,
            Budget::Release(Reservation(7)),
            "{what}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_with_trailers_is_refused_before_anything_is_decided() {
    // The body is marked incomplete: trailers follow it.
    let (rig, mut wire) = Rig::open(Scenario::new()).await;
    let answer = wire.answer().await.unwrap();
    assert_eq!(kind(&answer), "request_headers");
    wire.send(&request_body(CLIENT_BODY, false));
    let answer = wire.answer().await.unwrap();
    assert_eq!(kind(&answer), "immediate");
    assert_eq!(reason_of(&answer), "malformed_request");
    assert_eq!(refusal_of(&answer).0, 400);
    let log = rig.finish().await;
    assert!(log.lock().unwrap().engine_bodies.is_empty());
    assert_eq!(settled_once(&log).budget, Budget::Release(Reservation(7)));

    // The trailers themselves arrive where the body should have.
    let (rig, mut wire) = Rig::open(Scenario::new()).await;
    wire.answer().await.unwrap();
    wire.send(&trailers_of(Part::RequestTrailers));
    let answer = wire.answer().await.unwrap();
    assert_eq!(reason_of(&answer), "malformed_request");
    let log = rig.finish().await;
    assert!(log.lock().unwrap().engine_bodies.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn messages_out_of_order_end_the_stream() {
    type Send = fn() -> ProcessingRequest;
    let cases: [(&str, Send); 3] = [
        ("headers twice", first),
        ("a response before the request is whole", || {
            response_headers("200", false)
        }),
        ("response trailers before a body", || {
            trailers_of(Part::ResponseTrailers)
        }),
    ];
    for (what, send) in cases {
        let (rig, mut wire) = Rig::open(Scenario::new()).await;
        wire.answer().await.unwrap();
        wire.send(&send());
        assert_eq!(wire.answer().await, None, "{what}");
        assert_eq!(wire.status().await, Some(3), "{what}");
        let log = rig.finish().await;
        assert!(log.lock().unwrap().engine_bodies.is_empty(), "{what}");
        assert_eq!(settled_once(&log).budget, Budget::Release(Reservation(7)));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envoy_leaving_before_the_body_gives_the_reservation_back() {
    let (rig, mut wire) = Rig::open(Scenario::new()).await;
    wire.answer().await.unwrap();
    wire.half_close();
    let log = rig.finish().await;
    assert_eq!(settled_once(&log).budget, Budget::Release(Reservation(7)));
    assert!(log.lock().unwrap().engine_bodies.is_empty());
}

// ---- What Envoy says it is doing ---------------------------------------------------------

/// Plays a request whose first message is `first` up to the body, and returns
/// what it was answered with, which for a refused stream is the refusal.
async fn refused_stream(
    scenario: Scenario,
    first: &ProcessingRequest,
) -> (ProcessingResponse, Log) {
    let mut rig = Rig::start(scenario);
    let (claim, _) = rig.allowed().await;
    refused_after_check(rig, claim, first).await
}

async fn refused_after_check(
    rig: Rig,
    claim: ClaimId,
    first: &ProcessingRequest,
) -> (ProcessingResponse, Log) {
    let mut wire = rig.connect(claim, first, Duration::from_secs(5));
    let answer = wire.answer().await.unwrap();
    // The first answer lets the body come, unless the headers alone refuse.
    let answer = if kind(&answer) == "request_headers" {
        wire.send(&request_body(CLIENT_BODY, true));
        wire.answer().await.unwrap()
    } else {
        answer
    };
    (answer, rig.finish().await)
}

/// A stream refused at its request headers, before any `CONTINUE`: nothing
/// is sent after the headers, as Envoy in `NONE` mode sends nothing more and
/// in `STREAMED` mode does not wait for the reply.
async fn refused_at_headers(first: &ProcessingRequest) -> (ProcessingResponse, Log) {
    let mut rig = Rig::start(Scenario::new());
    let (claim, _) = rig.allowed().await;
    let mut wire = rig.connect(claim, first, Duration::from_secs(5));
    let answer = wire.answer().await.unwrap();
    assert_ne!(
        kind(&answer),
        "request_headers",
        "the request headers were answered CONTINUE: {answer:?}"
    );
    (answer, rig.finish().await)
}

fn asked_nobody(log: &Log) {
    let record = log.lock().unwrap();
    assert!(record.engine_bodies.is_empty(), "the Engine was asked");
    assert_eq!(record.intents, 0, "an intent was written");
    assert_eq!(record.exchanges, 0, "a credential was minted");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_filter_in_observability_mode_is_refused_before_anything_is_decided() {
    let mut message = first();
    message.observability_mode = true;
    let (answer, log) = refused_stream(Scenario::new(), &message).await;
    assert_eq!(reason_of(&answer), "policy_error");
    asked_nobody(&log);
    assert_eq!(settled_once(&log).budget, Budget::Release(Reservation(7)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_mode_that_is_not_buffered_is_refused() {
    let modes = [
        BodySendMode::None,
        BodySendMode::Streamed,
        BodySendMode::BufferedPartial,
        BodySendMode::FullDuplexStreamed,
        BodySendMode::Grpc,
    ];
    for mode in modes {
        // Either direction, each on its own.
        for (request_mode, response_mode) in [
            (mode, BodySendMode::Buffered),
            (BodySendMode::Buffered, mode),
        ] {
            let mut message = first();
            message.protocol_config = Some(ProtocolConfiguration {
                request_body_mode: request_mode as i32,
                response_body_mode: response_mode as i32,
                send_body_without_waiting_for_header_response: false,
            });
            let (answer, log) = refused_at_headers(&message).await;
            assert_eq!(
                reason_of(&answer),
                "policy_error",
                "{request_mode:?}/{response_mode:?}"
            );
            asked_nobody(&log);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_that_does_not_report_its_modes_is_refused() {
    for config in [
        None,
        // A mode this server does not know.
        Some(ProtocolConfiguration {
            request_body_mode: 99,
            response_body_mode: BodySendMode::Buffered as i32,
            send_body_without_waiting_for_header_response: false,
        }),
    ] {
        let mut message = first();
        message.protocol_config = config;
        let (answer, log) = refused_at_headers(&message).await;
        assert_eq!(reason_of(&answer), "policy_error", "{config:?}");
        asked_nobody(&log);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_credential_that_reached_the_processor_is_not_trusted_to_be_stripped() {
    for name in [
        "authorization",
        "Authorization",
        "proxy-authorization",
        "Authoriza_tion",
        "HTTP_AUTHORIZATION",
    ] {
        let mut headers = stream_headers();
        headers.push((name.to_owned(), "Bearer leaked".to_owned()));
        let (answer, log) = refused_stream(Scenario::new(), &first_from(&headers, false)).await;
        assert_eq!(reason_of(&answer), "policy_error", "{name}");
        asked_nobody(&log);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_the_operator_attests_still_counts() {
    type Edit = fn(&mut StreamSettings);
    let edits: [(&str, Edit); 5] = [
        ("fails open", |s| s.failure_mode_allow = true),
        ("allows mode override", |s| s.allow_mode_override = true),
        ("route bypass", |s| s.route_bypass_detected = true),
        ("authorization not stripped", |s| {
            s.inbound_authorization_stripped = false;
        }),
        ("timeout under the floor", |s| {
            s.message_timeout = Some(Duration::from_millis(10));
        }),
    ];
    for (what, edit) in edits {
        let mut scenario = Scenario::new();
        edit(&mut scenario.baseline);
        let (answer, log) = refused_stream(scenario, &first()).await;
        assert_eq!(reason_of(&answer), "policy_error", "{what}");
        asked_nobody(&log);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn observability_mode_turned_on_part_way_ends_the_stream() {
    let (rig, mut wire) = Rig::open(Scenario::new()).await;
    wire.answer().await.unwrap();
    let mut body = request_body(CLIENT_BODY, true);
    body.observability_mode = true;
    wire.send(&body);
    assert_eq!(wire.answer().await, None);
    assert_eq!(wire.status().await, Some(9));
    let log = rig.finish().await;
    asked_nobody(&log);
    assert_eq!(settled_once(&log).budget, Budget::Release(Reservation(7)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_with_no_binding_is_refused_before_the_engine() {
    // This case exercises a withdrawal after reservation. An initially
    // missing binding is already refused by the Check, with no reservation.
    let mut rig = Rig::start(Scenario::new());
    let (claim, _) = rig.allowed().await;
    rig.log.lock().unwrap().binding_withdrawn = true;
    let (answer, log) = refused_after_check(rig, claim, &first()).await;
    assert_eq!(reason_of(&answer), "policy_error");
    asked_nobody(&log);
    assert_eq!(settled_once(&log).budget, Budget::Release(Reservation(7)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stream_names_what_it_shows_and_not_what_the_check_had_removed() {
    // One name only the Check saw, which Envoy removed on the Check's answer, and
    // one only the processor is shown, which a filter between the two added.
    let mut rig = Rig::start_with(
        Scenario::new(),
        check_with(&[("x-tatarus-plan", "unmetered")]),
        Duration::from_secs(5),
        true,
    );
    let (claim, check_removals) = rig.allowed().await;
    assert!(
        check_removals.iter().any(|name| name == "x-tatarus-plan"),
        "{check_removals:?}"
    );
    let mut headers = stream_headers();
    headers.push(("x-tatarus-injected".to_owned(), "by-a-filter".to_owned()));
    let mut wire = rig.connect(claim, &first_from(&headers, false), Duration::from_secs(5));
    wire.answer().await.unwrap();
    wire.send(&request_body(CLIENT_BODY, true));
    let release = wire.answer().await.unwrap();
    let names = removed(common(&release));
    assert!(
        names.iter().any(|name| name == "x-tatarus-injected"),
        "{names:?}"
    );
    // Envoy refuses to remove some names whether or not the header is there, and
    // a refusal fails the whole call, so a name the Check's answer already had
    // removed is not asked for again.
    assert!(
        !names.iter().any(|name| name == "x-tatarus-plan"),
        "{names:?}"
    );
    wire.hang_up();
    rig.finish().await;
}

// ---- Gates 4 to 7 -------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_engine_refusal_is_answered_as_it_was_decided() {
    let mut scenario = Scenario::new();
    scenario.engine = EngineScript::Deny(
        Refusal::new(Reason::PolicyDenied, Stage::Authorize).with_trace(trace()),
    );
    let (answer, log) = refused_stream(scenario, &first()).await;
    assert_eq!(refusal_of(&answer).0, 403);
    assert_eq!(reason_of(&answer), "policy_denied");
    {
        let record = log.lock().unwrap();
        assert_eq!(record.engine_bodies, [CLIENT_BODY.to_vec()]);
        assert_eq!((record.intents, record.exchanges), (0, 0));
    }
    // The Engine refused, so the reservation made at gate 3 goes back.
    assert_eq!(settled_once(&log).budget, Budget::Release(Reservation(7)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_held_for_approval_is_answered_as_held_and_released() {
    let mut scenario = Scenario::new();
    scenario.engine = EngineScript::Pause(Pending {
        refusal: Refusal::new(Reason::ApprovalRequired, Stage::Authorize).with_trace(trace()),
        ticket: TicketId::from_random([0x55; 16]),
    });
    let (answer, log) = refused_stream(scenario, &first()).await;
    assert_eq!(reason_of(&answer), "approval_required");
    asked_nobody_but_the_engine(&log);
    assert_eq!(settled_once(&log).budget, Budget::Release(Reservation(7)));
}

fn asked_nobody_but_the_engine(log: &Log) {
    let record = log.lock().unwrap();
    assert_eq!(record.engine_bodies.len(), 1);
    assert_eq!((record.intents, record.exchanges), (0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revocation_at_dispatch_stops_the_call_before_the_intent() {
    let mut scenario = Scenario::new();
    scenario.rev_dispatch = Ok(RevocationView {
        listed: true,
        ..healthy()
    });
    let (answer, log) = refused_stream(scenario, &first()).await;
    assert_eq!(reason_of(&answer), "revoked");
    assert_eq!(refusal_of(&answer).0, 401);
    asked_nobody_but_the_engine(&log);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_intent_that_cannot_be_written_stops_the_call_before_the_credential() {
    let mut scenario = Scenario::new();
    scenario.intent = Err(PortFailure::Unavailable);
    let (answer, log) = refused_stream(scenario, &first()).await;
    assert_eq!(reason_of(&answer), "record_unavailable");
    assert_eq!(refusal_of(&answer).0, 503);
    {
        let record = log.lock().unwrap();
        assert_eq!((record.intents, record.exchanges), (1, 0));
    }
    // The Engine opened an operation, and it is closed as not sent.
    let owed = settled_once(&log);
    assert_eq!(owed.outcome, Some(Outcome::NotSent));
    assert!(owed.has_operation);
    assert_eq!(owed.budget, Budget::Release(Reservation(7)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_exchange_that_fails_is_a_refusal_and_not_a_release() {
    let mut scenario = Scenario::new();
    scenario.exchange = Err(PortFailure::Unavailable);
    let (answer, log) = refused_stream(scenario, &first()).await;
    assert_eq!(reason_of(&answer), "dependency_unavailable");
    assert_eq!(refusal_of(&answer).0, 503);
    {
        let record = log.lock().unwrap();
        assert_eq!((record.intents, record.exchanges), (1, 1));
        assert_eq!(record.order, ["engine", "intent", "exchange", "settle"]);
    }
    let owed = settled_once(&log);
    assert_eq!(owed.outcome, Some(Outcome::NotSent));
    assert_eq!(owed.budget, Budget::Release(Reservation(7)));
}

// ---- Settling comes first ---------------------------------------------------------------------

/// What a case plays to reach its refusal.
#[derive(Clone, Copy, Debug)]
enum Play {
    /// The request's headers and its body.
    Request,
    /// The request, released, and then a response.
    Response,
    /// The request, released, and then Envoy leaves.
    Leaves,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_refusal_is_answered_before_its_debt_is_settled() {
    type Edit = fn(&mut Scenario);
    let cases: [(&str, Play, Edit); 7] = [
        ("an Engine refusal", Play::Request, |scenario| {
            scenario.engine = EngineScript::Deny(
                Refusal::new(Reason::PolicyDenied, Stage::Authorize).with_trace(trace()),
            );
        }),
        ("a call held for approval", Play::Request, |scenario| {
            scenario.engine = EngineScript::Pause(Pending {
                refusal: Refusal::new(Reason::ApprovalRequired, Stage::Authorize)
                    .with_trace(trace()),
                ticket: TicketId::from_random([0x55; 16]),
            });
        }),
        ("a revocation at dispatch", Play::Request, |scenario| {
            scenario.rev_dispatch = Ok(RevocationView {
                listed: true,
                ..healthy()
            });
        }),
        (
            "an intent that cannot be written",
            Play::Request,
            |scenario| {
                scenario.intent = Err(PortFailure::Unavailable);
            },
        ),
        ("a token exchange that fails", Play::Request, |scenario| {
            scenario.exchange = Err(PortFailure::Unavailable);
        }),
        ("an inspection that fails", Play::Response, |scenario| {
            scenario.inspect = InspectScript::Fail(PortFailure::Unavailable);
        }),
        ("Envoy leaving after the release", Play::Leaves, |_| {}),
    ];
    for (label, play, edit) in cases {
        let mut scenario = Scenario::new();
        // Slow enough that an answer sent first would be read first.
        scenario.settle_delay = Duration::from_millis(150);
        edit(&mut scenario);
        let (rig, mut wire) = Rig::open(scenario).await;
        let answer = match play {
            Play::Request => through_release(&mut wire).await,
            Play::Response => {
                assert_eq!(kind(&through_release(&mut wire).await), "request_body");
                wire.send(&response_headers("200", false));
                assert_eq!(kind(&wire.answer().await.unwrap()), "response_headers");
                wire.send(&response_body(BACKEND_BODY, true));
                wire.answer().await.unwrap()
            }
            Play::Leaves => {
                assert_eq!(kind(&through_release(&mut wire).await), "request_body");
                wire.half_close();
                wire.answer().await.unwrap()
            }
        };
        assert_eq!(kind(&answer), "immediate", "{label}");
        // A caller that retries on this refusal must not meet the
        // reservation the refused call has not yet given back.
        let settled = rig.log.lock().unwrap().settled.len();
        assert_eq!(settled, 1, "{label}: answered before it was settled");
        rig.finish().await;
    }
}

// ---- The release --------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_with_no_body_is_released_by_its_headers() {
    let mut scenario = Scenario::new();
    // What the Engine authorises for a request that had no body is none, and
    // what gate 8 releases for a response that had none is none.
    scenario.payload = Vec::new();
    scenario.inspect = InspectScript::Release(Vec::new());
    let mut rig = Rig::start(scenario);
    let (claim, _) = rig.allowed().await;
    let mut wire = rig.connect(
        claim,
        &first_from(&stream_headers(), true),
        Duration::from_secs(5),
    );
    // The headers are all there is: the decision is made on them.
    let release = wire.answer().await.unwrap();
    assert_eq!(kind(&release), "request_headers");
    let released = common(&release);
    assert_eq!(released.status, 0);
    assert_eq!(
        set(released, "authorization"),
        Some(format!("Bearer {MINTED}").as_bytes())
    );
    assert_eq!(set(released, "content-length"), Some(b"0".as_slice()));
    // A body can be replaced only in reply to a body message.
    assert!(released.body_mutation.is_none());

    // The response may be as bare.
    wire.send(&response_headers("204", true));
    let delivered = wire.answer().await.unwrap();
    assert_eq!(kind(&delivered), "response_headers");
    assert!(common(&delivered).body_mutation.is_none());
    assert_eq!(wire.status().await, Some(0));
    let log = rig.finish().await;
    let record = log.lock().unwrap();
    assert_eq!(record.engine_bodies, [Vec::<u8>::new()]);
    assert_eq!(record.inspections, [(204, Vec::<u8>::new())]);
    assert!(record.settled.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_with_no_body_cannot_be_given_one() {
    // The Engine authorised a body, and there is no message to put it in.
    let mut rig = Rig::start(Scenario::new());
    let (claim, _) = rig.allowed().await;
    let mut wire = rig.connect(
        claim,
        &first_from(&stream_headers(), true),
        Duration::from_secs(5),
    );
    let answer = wire.answer().await.unwrap();
    assert_eq!(kind(&answer), "immediate");
    assert_eq!(reason_of(&answer), "backend_unavailable");
    assert_eq!(refusal_of(&answer).0, 503);
    let log = rig.finish().await;
    // The credential was minted and never sent; the call is closed as not
    // sent and the reservation goes back.
    assert_eq!(log.lock().unwrap().exchanges, 1);
    let owed = settled_once(&log);
    assert_eq!(owed.outcome, Some(Outcome::NotSent));
    assert_eq!(owed.budget, Budget::Release(Reservation(7)));
    assert!(owed.has_operation);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_that_cannot_be_delivered_was_not_sent() {
    let (rig, mut wire) = Rig::open(Scenario::new()).await;
    wire.answer().await.unwrap();
    // Envoy stops reading before the body arrives, so the release has
    // nowhere to go.
    wire.stop_reading();
    wire.send(&request_body(CLIENT_BODY, true));
    let log = rig.finish().await;
    {
        let record = log.lock().unwrap();
        assert_eq!((record.intents, record.exchanges), (1, 1));
    }
    let owed = settled_once(&log);
    assert_eq!(owed.outcome, Some(Outcome::NotSent));
    assert_eq!(owed.budget, Budget::Release(Reservation(7)));
    assert!(owed.has_operation);
}

// ---- Gate 8 ------------------------------------------------------------------------------------

/// A call played through its release, with the stream open for the response.
async fn released(scenario: Scenario) -> (Rig, Wire) {
    let (rig, mut wire) = Rig::open(scenario).await;
    let release = through_release(&mut wire).await;
    assert_eq!(kind(&release), "request_body");
    (rig, wire)
}

/// Plays a response, and returns what it was answered with. The first answer
/// is the one to the headers unless they alone ended the exchange.
async fn answered_response(
    scenario: Scenario,
    headers: &ProcessingRequest,
    body: Option<&ProcessingRequest>,
) -> (ProcessingResponse, Log) {
    let (rig, mut wire) = released(scenario).await;
    wire.send(headers);
    let mut answer = wire.answer().await.unwrap();
    if let Some(body) = body {
        assert_eq!(kind(&answer), "response_headers");
        wire.send(body);
        answer = wire.answer().await.unwrap();
    }
    (answer, rig.finish().await)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_that_ends_after_the_release_is_a_call_that_may_have_been_sent() {
    for (high_impact, reason, status) in [
        (false, "backend_unavailable", 503),
        // A call that can change state is not retried: its operation is
        // named so that the caller can resolve it.
        (true, "outcome_unknown", 504),
    ] {
        let mut scenario = Scenario::new();
        scenario.high_impact = high_impact;
        let (rig, mut wire) = released(scenario).await;
        wire.half_close();
        let answer = wire.answer().await.unwrap();
        assert_eq!(reason_of(&answer), reason);
        assert_eq!(refusal_of(&answer).0, status);
        assert_eq!(
            refusal_of(&answer).1["operation_id"].is_string(),
            high_impact
        );
        let log = rig.finish().await;
        let owed = settled_once(&log);
        // Never given back early: the backend may have done the work.
        assert_eq!(owed.budget, Budget::Hold(Reservation(7)));
        assert_eq!(owed.outcome, Some(Outcome::Unknown));
        assert!(owed.has_operation);
        assert!(log.lock().unwrap().inspections.is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backend_that_outlasts_the_stream_is_accounted_the_same() {
    let mut rig = Rig::start(Scenario::new());
    let (claim, _) = rig.allowed().await;
    let mut wire = rig.connect(claim, &first(), Duration::from_millis(400));
    let release = through_release(&mut wire).await;
    assert_eq!(kind(&release), "request_body");
    // No response comes before the deadline.
    let answer = wire.answer().await.unwrap();
    assert_eq!(reason_of(&answer), "backend_unavailable");
    let log = rig.finish().await;
    assert_eq!(settled_once(&log).budget, Budget::Hold(Reservation(7)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_response_out_of_order_is_accounted_as_a_call_that_may_have_been_sent() {
    let (rig, mut wire) = released(Scenario::new()).await;
    wire.send(&response_body(BACKEND_BODY, true));
    let answer = wire.answer().await.unwrap();
    assert_eq!(reason_of(&answer), "backend_unavailable");
    let log = rig.finish().await;
    assert_eq!(settled_once(&log).budget, Budget::Hold(Reservation(7)));
    assert!(log.lock().unwrap().inspections.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_response_with_trailers_is_withheld_unread() {
    let cases = [
        (
            "a body that is not whole",
            response_body(BACKEND_BODY, false),
        ),
        (
            "trailers where the body should be",
            trailers_of(Part::ResponseTrailers),
        ),
    ];
    for (what, second) in cases {
        let (answer, log) = answered_response(
            Scenario::new(),
            &response_headers("200", false),
            Some(&second),
        )
        .await;
        assert_eq!(kind(&answer), "immediate", "{what}");
        assert_eq!(reason_of(&answer), "response_withheld", "{what}");
        assert_eq!(refusal_of(&answer).0, 403, "{what}");
        // Gate 8 reads headers and a whole body, and nothing was read.
        assert!(log.lock().unwrap().inspections.is_empty(), "{what}");
        assert_eq!(settled_once(&log).budget, Budget::Hold(Reservation(7)));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_response_without_a_usable_status_is_withheld_unread() {
    for status in ["", "abc", "99", "600", "20x", "-1", "65536"] {
        let (answer, log) = answered_response(
            Scenario::new(),
            &response_headers(status, false),
            Some(&response_body(BACKEND_BODY, true)),
        )
        .await;
        assert_eq!(reason_of(&answer), "response_withheld", "{status:?}");
        assert!(log.lock().unwrap().inspections.is_empty(), "{status:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_response_gate_8_withholds_is_not_passed_on() {
    let mut scenario = Scenario::new();
    scenario.inspect = InspectScript::Withhold;
    let (answer, log) = answered_response(
        scenario,
        &response_headers("200", false),
        Some(&response_body(BACKEND_BODY, true)),
    )
    .await;
    assert_eq!(kind(&answer), "immediate");
    assert_eq!(reason_of(&answer), "response_withheld");
    let Some(processing_response::Response::ImmediateResponse(immediate)) = &answer.response else {
        panic!("not an immediate response");
    };
    // The refusal says why, in the closed vocabulary, and nothing of what the
    // backend answered.
    assert!(!String::from_utf8_lossy(&immediate.body).contains("raw"));
    let record = log.lock().unwrap();
    assert_eq!(record.inspections, [(200, BACKEND_BODY.to_vec())]);
    // The Engine settled the reservation when it withheld: nothing is owed.
    assert!(record.settled.is_empty(), "{:?}", record.settled);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_inspection_that_cannot_be_done_withholds_the_response() {
    for (high_impact, reason, status) in [
        (false, "dependency_unavailable", 503),
        (true, "outcome_unknown", 504),
    ] {
        let mut scenario = Scenario::new();
        scenario.high_impact = high_impact;
        scenario.inspect = InspectScript::Fail(PortFailure::Unavailable);
        let (answer, log) = answered_response(
            scenario,
            &response_headers("200", false),
            Some(&response_body(BACKEND_BODY, true)),
        )
        .await;
        assert_eq!(reason_of(&answer), reason);
        assert_eq!(refusal_of(&answer).0, status);
        // The call ran and its cost is not known: the reservation is held.
        assert_eq!(settled_once(&log).budget, Budget::Hold(Reservation(7)));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_inspection_that_answers_for_another_call_withholds_the_response() {
    let mut scenario = Scenario::new();
    scenario.inspect = InspectScript::WrongTag;
    let (answer, log) = answered_response(
        scenario,
        &response_headers("200", false),
        Some(&response_body(BACKEND_BODY, true)),
    )
    .await;
    assert_eq!(kind(&answer), "immediate");
    assert_eq!(reason_of(&answer), "response_withheld");
    assert_eq!(settled_once(&log).budget, Budget::Hold(Reservation(7)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_response_with_no_body_cannot_be_given_one() {
    // Gate 8 released a body, and the exchange has no message to put it in.
    let (answer, log) =
        answered_response(Scenario::new(), &response_headers("200", true), None).await;
    assert_eq!(kind(&answer), "immediate");
    assert_eq!(reason_of(&answer), "response_withheld");
    assert_eq!(log.lock().unwrap().inspections, [(200, Vec::<u8>::new())]);
}

// ---- What is left owing ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_debt_the_assembly_cannot_take_is_counted_and_not_retried() {
    let before = unsettled();
    let mut scenario = Scenario::new();
    scenario.route_rules = RouteRules::Fail;
    scenario.settle_fails = true;
    let mut rig = Rig::start(scenario);
    // The caller is still refused.
    let Verdict::Deny(response) = rig.verdict().await else {
        panic!("the check was allowed");
    };
    assert_eq!(response.refusal.reason, Reason::RouteForbidden);
    let log = rig.finish().await;
    assert_eq!(log.lock().unwrap().settle_attempts, 1);
    // Other tests may count too, so this is a lower bound.
    assert!(unsettled() > before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_a_caller_or_a_backend_said_is_ever_logged() {
    logged();
    // A path through every kind of exit that logs: a clean call, an engine
    // refusal, a stream the filter's settings refuse, a debt that cannot be
    // settled.
    let (rig, mut wire) = Rig::open(Scenario::new()).await;
    through_release(&mut wire).await;
    wire.send(&response_headers("200", false));
    wire.answer().await.unwrap();
    wire.send(&response_body(BACKEND_BODY, true));
    wire.answer().await.unwrap();
    rig.finish().await;

    let mut scenario = Scenario::new();
    scenario.baseline.failure_mode_allow = true;
    refused_stream(scenario, &first()).await;

    let mut scenario = Scenario::new();
    scenario.route_rules = RouteRules::Fail;
    scenario.settle_fails = true;
    let mut rig = Rig::start(scenario);
    rig.verdict().await;
    rig.finish().await;

    let lines = logged();
    assert!(
        lines
            .iter()
            .any(|line| line.contains("could not be settled")),
        "the capture sees the events"
    );
    for line in &lines {
        for secret in [
            CLIENT_TOKEN,
            MINTED,
            "tools/call",
            "inspected",
            "\"content\"",
            "usr_7c1f3a9e5b2d4f08",
        ] {
            assert!(!line.contains(secret), "log contains protected data");
        }
    }
}

#[test]
fn what_the_assembly_is_handed_does_not_show_its_secrets() {
    let identified = Identified {
        trace_id: trace(),
        route: route(),
        caller: None,
        token: Some(Zeroizing::new(CLIENT_TOKEN.to_owned())),
        target: target(false),
    };
    let shown = format!("{identified:?}");
    assert!(
        !shown.contains(CLIENT_TOKEN) && shown.contains("redacted"),
        "unexpected diagnostic output"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_gate_8_is_handed_does_not_show_the_response() {
    let (rig, mut wire) = Rig::open(Scenario::new()).await;
    through_release(&mut wire).await;
    wire.send(&response_headers("200", false));
    wire.answer().await.unwrap();
    wire.send(&response_body(BACKEND_BODY, true));
    wire.answer().await.unwrap();
    let log = rig.finish().await;
    let record = log.lock().unwrap();
    let [shown] = record.inspection_debug.as_slice() else {
        panic!("one inspection");
    };
    // The header names are shown, and the body is only counted.
    assert!(
        !shown.contains("jsonrpc") && !shown.contains("result") && !shown.contains(CLIENT_TOKEN),
        "unexpected diagnostic output"
    );
    assert!(
        shown.contains("body_len") && shown.contains("status: 200"),
        "unexpected diagnostic output"
    );
}

// ---- The parts that are pure -------------------------------------------------------------

fn list(pairs: &[(&str, &str)]) -> HeaderList {
    let owned: Vec<(String, String)> = pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    HeaderList::from_map(&mut header_map(&owned)).unwrap()
}

#[test]
fn only_a_well_formed_bearer_credential_is_a_token() {
    let token = |value: &str| bearer_token(&list(&[("authorization", value)]));
    let accepted = [
        ("Bearer abc.def.ghi", "abc.def.ghi"),
        ("bearer abc.def.ghi", "abc.def.ghi"),
        ("BEARER a-b_c~d+e/f==", "a-b_c~d+e/f=="),
    ];
    for (header, expected) in accepted {
        assert_eq!(
            token(header).as_deref().map(String::as_str),
            Some(expected),
            "{header}"
        );
    }
    for header in [
        "",
        "Bearer",
        "Bearer ",
        "Bearer  two-spaces",
        "Bearer a b",
        "Bearer =",
        "Bearer a=b",
        "Bearer \u{e9}",
        "Bearer a\tb",
        "Basic dXNlcjpwYXNz",
        "Token abc",
        "Bearerabc",
        " Bearer abc",
    ] {
        assert!(token(header).is_none(), "{header:?}");
    }
}

#[test]
fn a_credential_is_read_from_one_header_and_never_from_an_alias() {
    // None at all.
    assert!(bearer_token(&list(&[("x-request-id", "r")])).is_none());
    // Two of them: which would the backend honour?
    let twice = list(&[
        ("authorization", "Bearer one"),
        ("authorization", "Bearer two"),
    ]);
    assert!(bearer_token(&twice).is_none());
    // Aliases are stripped, never trusted.
    for name in [
        "proxy-authorization",
        "authoriza_tion",
        "http_authorization",
    ] {
        assert!(
            bearer_token(&list(&[(name, "Bearer abc")])).is_none(),
            "{name}"
        );
    }
}

#[test]
fn the_overlay_trusts_what_envoy_reports_over_what_the_operator_says() {
    let headers = list(&[(":method", "POST"), (":path", "/mcp")]);
    let buffered = Observed {
        observability_mode: false,
        request_body_mode: Some(BodySendMode::Buffered),
        response_body_mode: Some(BodySendMode::Buffered),
    };
    // A filter that is as the operator says changes nothing.
    assert_eq!(overlay(baseline(), buffered, &headers), baseline());

    // The body modes are the observed ones, whatever the baseline says.
    let mut attested = baseline();
    attested.processing_mode.request_body_mode = ExtProcBodyMode::Streamed;
    let settings = overlay(attested, buffered, &headers);
    assert_eq!(
        settings.processing_mode.request_body_mode,
        ExtProcBodyMode::Buffered
    );
    let streamed = Observed {
        request_body_mode: Some(BodySendMode::Streamed),
        ..buffered
    };
    assert_eq!(
        overlay(baseline(), streamed, &headers)
            .processing_mode
            .request_body_mode,
        ExtProcBodyMode::Streamed
    );

    // Observability is on if either side says so.
    let watching = Observed {
        observability_mode: true,
        ..buffered
    };
    assert!(overlay(baseline(), watching, &headers).observability_mode);
    let mut attested = baseline();
    attested.observability_mode = true;
    assert!(overlay(attested, buffered, &headers).observability_mode);

    // A credential that reached the processor was not stripped; one that
    // did not is as the operator attests.
    let leaked = list(&[("authorization", "Bearer x")]);
    assert!(!overlay(baseline(), buffered, &leaked).inbound_authorization_stripped);
    let mut attested = baseline();
    attested.inbound_authorization_stripped = false;
    assert!(!overlay(attested, buffered, &headers).inbound_authorization_stripped);
}

#[test]
fn every_body_mode_envoy_can_report_maps_to_one_the_gates_judge() {
    use ExtProcBodyMode as Mode;
    let cases = [
        (Some(BodySendMode::Buffered), Mode::Buffered, true),
        (
            Some(BodySendMode::BufferedPartial),
            Mode::BufferedPartial,
            false,
        ),
        (Some(BodySendMode::Streamed), Mode::Streamed, false),
        (Some(BodySendMode::Grpc), Mode::Streamed, false),
        (Some(BodySendMode::None), Mode::None, false),
        (None, Mode::None, false),
        (
            // The duplex mode is permitted only when the server holds the
            // body, which this server does not.
            Some(BodySendMode::FullDuplexStreamed),
            Mode::FullDuplexStreamed {
                server_holds_body_until_checked: false,
            },
            false,
        ),
    ];
    for (reported, expected, permitted) in cases {
        assert_eq!(body_mode(reported), expected, "{reported:?}");
        assert_eq!(
            body_mode(reported).is_permitted(),
            permitted,
            "{reported:?}"
        );
    }
}

#[test]
fn a_stream_agrees_with_its_check_on_the_request_line_and_id() {
    let request = check();
    let same = list(&[
        (":method", "POST"),
        (":path", "/mcp"),
        ("x-request-id", "req-1"),
    ]);
    assert!(agrees(&request, &same));
    for different in [
        list(&[
            (":method", "GET"),
            (":path", "/mcp"),
            ("x-request-id", "req-1"),
        ]),
        list(&[
            (":method", "POST"),
            (":path", "/mcp?a=1"),
            ("x-request-id", "req-1"),
        ]),
        list(&[
            (":method", "POST"),
            (":path", "/mcp"),
            ("x-request-id", "req-2"),
        ]),
        list(&[(":method", "POST"), (":path", "/mcp")]),
        list(&[(":path", "/mcp"), ("x-request-id", "req-1")]),
        list(&[(":method", "POST"), ("x-request-id", "req-1")]),
    ] {
        assert!(!agrees(&request, &different));
    }
}

#[test]
fn a_fault_ends_the_stream_with_the_status_that_names_it() {
    use crate::grpc::ReadError;
    let cases = [
        (Fault::Read(ReadError::TooLarge), Code::ResourceExhausted),
        (Fault::Read(ReadError::Compressed), Code::Unimplemented),
        (Fault::Malformed, Code::InvalidArgument),
        (Fault::Observability, Code::FailedPrecondition),
        (Fault::Deadline, Code::DeadlineExceeded),
        (Fault::Closed, Code::Unavailable),
        (Fault::Encode, Code::Internal),
    ];
    for (fault, code) in cases {
        assert_eq!(status_of(fault).code(), code, "{fault:?}");
    }
}

mod wire;
