//! The Envoy `ext_proc` request path with its dispatch intent on the signed
//! Receipt WAL: what the signed record says about a call that is forwarded,
//! and what is written, and not written, for one that is stopped.
//!
//! The gates run for real (`tatarus_envoy`, `tatarus_pep`). The node key, its
//! certificate chain and the signed records are real. The WAL replicas, the
//! Engine and the Token Service are scripted.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Event, HOUR, Mode, NOW, Pki, Replicas, engine, spiffe};
use tatarus_core::{
    ActionClass, ActionClasses, BackendName, Effect, KeyCustody, ManualClock, Namespace,
    OperationId, Outcome, Reason, ResourceUri, RouteId, Sha256Digest, SpiffeId, Subject, ToolName,
    TraceId, Txn,
};
use tatarus_dispatch_record::{
    BackendOutcome, BackendResult, DispatchRecorder, IntentFacts, OutcomeRecord, RecordPolicy,
    RecorderConfig, RetryError, UnrecordedCause,
};
use tatarus_envoy::config::ProcessingMode;
use tatarus_envoy::{
    EnvoyImmediateResponse, ExchangeBinding, ExchangedCredential, ExtAuthzOutcome,
    ExtProcRequestOutcome, ExtProcResponseOutcome, InboundHeaderNames, RouteAudiencePort,
    StreamSettings, TokenExchangePort, TokenExchangeRequest, check_ext_authz,
};
use tatarus_extproc::{
    AnsweredCall, FactsSlot, IntentFailure, RequestOutcome, SentCall, Stopped, WalIntentPort,
    process_request,
};
use tatarus_pep::{
    AdmissionAnswer, Admitted, Allowed, Call, Caller, EchoedTag, EngineAnswer, EngineReply, Port,
    PortFailure, Ports, PresentedToken, Refused, Reservation, ResponseAnswer, ResponseReply,
    RevocationView, RouteRules, Target, TargetKind, TokenAnswer, TokenFacts,
};
use tatarus_revocation::Freshness;
use tatarus_wal::statement::BundleVersions;
use tatarus_wal::{FindingKind, ReceiptSummary, reconcile};

/// What the Engine authorised, and so what stock Envoy forwards: 46 bytes.
const CANONICAL_BODY: &[u8] = br#"{"jsonrpc":"2.0","method":"tools/call","id":1}"#;

/// `sha256sum` of those 46 bytes, taken outside this repository's code.
const CANONICAL_BODY_SHA256: &str =
    "3f3dca55529983621da877754735bb77fbab7a9862c9f1a0fc2f2bc4854089b1";

const GENEROUS: Duration = Duration::from_secs(2);

fn operation() -> OperationId {
    OperationId::from_random([0x33; 16])
}

fn txn() -> Txn {
    Txn::from_random([0x22; 16])
}

fn subject() -> Subject {
    Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap()
}

fn agent() -> SpiffeId {
    spiffe("payments", "agent")
}

fn audience() -> ResourceUri {
    ResourceUri::parse("https://payments.tools.corp.example/mcp").unwrap()
}

fn refund_tool() -> Target {
    Target {
        audience: Some(audience()),
        kind: TargetKind::Tool,
        classes: ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction])),
        effect: Effect::Destructive,
    }
}

/// A read with no high-impact class: the one kind of call that
/// `RecordPolicy::StateChangingOrHighImpact` leaves unrecorded.
fn lookup_tool() -> Target {
    Target {
        audience: Some(audience()),
        kind: TargetKind::Tool,
        classes: ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
        effect: Effect::ReadOnly,
    }
}

fn digest(n: u8) -> Sha256Digest {
    Sha256Digest::from_bytes([n; 32])
}

/// What the Engine knows of the call and the adapter does not.
fn facts() -> IntentFacts {
    let platform = Namespace::parse("platform").unwrap();
    IntentFacts {
        txn: txn(),
        sub: subject(),
        actor: agent(),
        backend: BackendName::parse("payments").unwrap(),
        tool: ToolName::parse("pay.refund").unwrap(),
        target: ResourceUri::parse("https://payments.tools.corp.example/mcp").unwrap(),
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

fn call(target: Target) -> Call<'static> {
    Call {
        trace_id: TraceId::parse("4bf92f3577b34da6a3ce929d0e0e4736").unwrap(),
        route: RouteId::parse("payments-v1").unwrap(),
        caller: Some(Caller::Workload {
            id: agent(),
            instance: None,
        }),
        token: Some(PresentedToken::new("delegation-token.for-tests")),
        target,
    }
}

fn binding() -> ExchangeBinding {
    ExchangeBinding {
        audience: audience(),
        sender_cnf_thumbprint: Sha256Digest::from_bytes([0xEE; 32]),
        hops_left: 2,
    }
}

fn inbound_headers() -> InboundHeaderNames {
    InboundHeaderNames::new([
        ":authority",
        ":method",
        ":path",
        ":scheme",
        "content-type",
        "authorization",
        "x-request-id",
    ])
    .unwrap()
}

fn stream() -> StreamSettings {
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

fn fresh() -> Port<RevocationView> {
    Ok(RevocationView {
        listed: false,
        freshness: Freshness::Fresh,
        tree_predates_heartbeat: true,
    })
}

/// What the scripted Engine leaves in the call's slot when it allows.
#[derive(Clone)]
enum Deposit {
    /// The facts of the operation it allowed.
    Facts(IntentFacts),
    /// Facts filed under another operation than the one it allowed.
    UnderAnotherOperation(IntentFacts),
    OtherBody,
    OtherTarget,
    /// Nothing.
    Nothing,
}

/// Gates 1 to 6 scripted to pass, with an Engine that allows the canonical
/// body and leaves its facts in the call's slot.
struct Gates {
    slot: FactsSlot,
    deposit: Deposit,
    target: Target,
}

impl Ports<Vec<u8>> for Gates {
    fn verify_token(&mut self, _call: &Call<'_>) -> Port<TokenAnswer> {
        Ok(TokenAnswer::Valid(TokenFacts::new(txn(), subject())))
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

    fn route_rules(&mut self, _call: &Call<'_>) -> Port<RouteRules> {
        Ok(RouteRules::Pass)
    }

    fn engine(&mut self, _call: &Call<'_>, admitted: &Admitted<'_>) -> Port<EngineReply<Vec<u8>>> {
        match self.deposit.clone() {
            Deposit::Facts(facts) => self
                .slot
                .put_bound(operation(), facts, &self.target, CANONICAL_BODY)
                .unwrap(),
            Deposit::OtherBody => self
                .slot
                .put_bound(operation(), facts(), &self.target, b"another request")
                .unwrap(),
            Deposit::OtherTarget => self
                .slot
                .put_bound(operation(), facts(), &Target::unknown(), CANONICAL_BODY)
                .unwrap(),
            Deposit::UnderAnotherOperation(facts) => self
                .slot
                .put(OperationId::from_random([0x44; 16]), facts)
                .unwrap(),
            Deposit::Nothing => {}
        }
        Ok(EngineReply {
            tag: EchoedTag::from_wire(admitted.tag().wire()),
            answer: EngineAnswer::Allow(Allowed {
                request_digest: tatarus_crypto::sha256(CANONICAL_BODY),
                policy_version: facts().policy_bundle_versions.digest().unwrap(),
                registry_version: facts().registry_version,
                operation: operation(),
                target: self.target.clone(),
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
    fn route_audience(&mut self, route: &RouteId) -> Option<ResourceUri> {
        (*route == RouteId::parse("payments-v1").unwrap()).then(audience)
    }
}

/// A Token Service that mints a credential bound as asked, or is down. It
/// notes what the replicas had acknowledged when it was asked.
struct Exchange {
    down: bool,
    /// Whether the WAL loses its replicas while the Token Service is asked,
    /// which is after the intent and before any close.
    wal_fails_when_asked: bool,
    calls: usize,
    replicas: Arc<Replicas>,
    acknowledged_when_asked: Vec<usize>,
    digests: Vec<Sha256Digest>,
}

impl Exchange {
    fn new(replicas: &Arc<Replicas>, down: bool) -> Self {
        Self {
            down,
            wal_fails_when_asked: false,
            calls: 0,
            replicas: Arc::clone(replicas),
            acknowledged_when_asked: Vec::new(),
            digests: Vec::new(),
        }
    }
}

impl TokenExchangePort for Exchange {
    fn exchange(&mut self, request: &TokenExchangeRequest<'_>) -> Port<ExchangedCredential> {
        self.calls = self.calls.saturating_add(1);
        let acknowledged = self
            .replicas
            .timeline
            .lock()
            .unwrap()
            .iter()
            .filter(|event| matches!(event, Event::Acked { .. }))
            .count();
        self.acknowledged_when_asked.push(acknowledged);
        self.digests.push(*request.request_digest);
        if self.wal_fails_when_asked {
            self.replicas.set_all(Mode::Refuse);
        }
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

/// A node, its recorder, three replicas and a runtime for the appends.
struct Rig {
    pki: Pki,
    replicas: Arc<Replicas>,
    recorder: DispatchRecorder,
    clock: Arc<ManualClock>,
    runtime: tokio::runtime::Runtime,
}

fn rig(custody: KeyCustody, modes: Vec<Mode>, wal_deadline: Duration) -> Rig {
    rig_with(custody, modes, wal_deadline, RecorderConfig::default())
}

fn rig_with(
    custody: KeyCustody,
    modes: Vec<Mode>,
    wal_deadline: Duration,
    config: RecorderConfig,
) -> Rig {
    let pki = Pki::new(custody);
    let node = pki.node(&engine());
    let replicas = Replicas::new(modes);
    let clock = Arc::new(ManualClock::new(NOW));
    let recorder = DispatchRecorder::new(
        replicas.client(2, wal_deadline),
        pki.signer(&node),
        clock.clone(),
        config,
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    Rig {
        pki,
        replicas,
        recorder,
        clock,
        runtime,
    }
}

/// Runs both filters for the sample call, as the test's own thread: it is
/// not a runtime thread, so it may block.
fn run(rig: &Rig, deposit: Deposit, wait: Duration, exchange: &mut Exchange) -> RequestOutcome {
    run_to(rig, refund_tool(), deposit, wait, exchange)
}

/// [`run`] for a call to `target`.
fn run_to(
    rig: &Rig,
    target: Target,
    deposit: Deposit,
    wait: Duration,
    exchange: &mut Exchange,
) -> RequestOutcome {
    let slot = FactsSlot::new();
    let mut gates = Gates {
        slot: slot.clone(),
        deposit,
        target: target.clone(),
    };
    let call = call(target);
    let headers = inbound_headers();
    let ExtAuthzOutcome::Allow { admitted, .. } = check_ext_authz(&call, &headers, &mut gates)
    else {
        panic!("gates 1 to 3 pass for the sample call");
    };
    let intent = WalIntentPort::new(
        rig.recorder.clone(),
        rig.runtime.handle().clone(),
        wait,
        slot,
    );
    process_request(
        &call,
        admitted,
        &headers,
        &stream(),
        &binding(),
        &mut gates,
        intent,
        exchange,
    )
}

fn stopped(outcome: RequestOutcome) -> Stopped {
    match outcome {
        RequestOutcome::Stopped(stopped) => *stopped,
        RequestOutcome::Forward(forward) => panic!("forwarded: {forward:?}"),
    }
}

/// The status and reason Envoy is told for a call stopped at gate 7.
fn told(stopped: &Stopped) -> (u16, Reason) {
    match stopped.outcome() {
        ExtProcRequestOutcome::TokenExchangeFailed { response, .. } => {
            (response.http_status, response.refusal.reason)
        }
        other @ (ExtProcRequestOutcome::Forward(_)
        | ExtProcRequestOutcome::Pause { .. }
        | ExtProcRequestOutcome::Deny { .. }
        | ExtProcRequestOutcome::MisconfiguredStream { .. }) => {
            panic!("not stopped at gate 7: {other:?}")
        }
    }
}

/// Settles what a stopped call still owes, as an adapter would.
fn settle(stopped: Stopped) {
    match stopped.into_outcome() {
        ExtProcRequestOutcome::TokenExchangeFailed {
            mut exchange_refusal,
            ..
        } => drop(exchange_refusal.take_debt()),
        other @ (ExtProcRequestOutcome::Forward(_)
        | ExtProcRequestOutcome::Pause { .. }
        | ExtProcRequestOutcome::Deny { .. }
        | ExtProcRequestOutcome::MisconfiguredStream { .. }) => {
            panic!("not stopped at gate 7: {other:?}")
        }
    }
}

/// The sample call forwarded with every replica up: Envoy has the reply
/// that releases it, and the adapter holds the sent call.
fn forwarded(rig: &Rig) -> SentCall {
    let mut exchange = Exchange::new(&rig.replicas, false);
    let outcome = run(rig, Deposit::Facts(facts()), GENEROUS, &mut exchange);
    let RequestOutcome::Forward(recorded) = outcome else {
        panic!("the sample call is forwarded: {outcome:?}");
    };
    let (reply, sent) = recorded.dispatch();
    assert_eq!(reply.body_replacement(), CANONICAL_BODY);
    assert_eq!(sent.operation(), &operation());
    sent
}

const BACKEND_RESPONSE: &[u8] = b"{\"status\":\"ok\"}";

fn committed() -> BackendResult {
    BackendResult {
        outcome: BackendOutcome::Committed,
        reference: None,
    }
}

/// The Engine's reply on the response of `answered`, with `answer`.
fn engine_says(
    answered: &AnsweredCall,
    answer: ResponseAnswer<Vec<u8>>,
) -> Port<ResponseReply<Vec<u8>>> {
    Ok(ResponseReply {
        tag: EchoedTag::from_wire(answered.tag().wire()),
        operation: operation(),
        answer,
    })
}

/// The status and reason Envoy is told for a refusal, with its debt settled.
fn told_for(mut refused: Refused) -> (u16, Reason) {
    let response = EnvoyImmediateResponse::from_pep_refused(&refused);
    drop(refused.take_debt());
    (response.http_status, response.refusal.reason)
}

/// What reconciliation reports for the records on the replicas, an hour on.
fn findings(rig: &Rig) -> Vec<FindingKind> {
    let sorted = rig.replicas.sorted(&rig.pki.roots);
    reconcile(
        &sorted.intents,
        &sorted.outcomes,
        &[],
        &[],
        &ReceiptSummary::new([]),
        &[],
        NOW.plus(HOUR),
    )
    .into_iter()
    .map(|finding| finding.kind)
    .collect()
}

#[test]
fn the_signed_intent_names_the_bytes_envoy_forwards_and_is_durable_before_the_credential() {
    let rig = rig(KeyCustody::Hardware, vec![Mode::Ack; 3], GENEROUS);
    let mut exchange = Exchange::new(&rig.replicas, false);

    let outcome = run(&rig, Deposit::Facts(facts()), GENEROUS, &mut exchange);
    let RequestOutcome::Forward(recorded) = outcome else {
        panic!("the sample call is forwarded: {outcome:?}");
    };
    assert_eq!(recorded.forward().operation(), &operation());
    assert_eq!(recorded.intent().operation(), &operation());
    let (reply, call) = recorded.dispatch();
    let sent = reply.body_replacement().to_vec();
    assert_eq!(sent, CANONICAL_BODY);

    // The record on the replicas, verified under the trust roots.
    let expected = Sha256Digest::from_hex(CANONICAL_BODY_SHA256).unwrap();
    let sorted = rig.replicas.sorted(&rig.pki.roots);
    assert_eq!(sorted.intents.len(), 1);
    let signed = sorted.intents[0].statement();
    assert_eq!(signed.request_digest, expected, "the bytes that are sent");
    assert_eq!(signed.request_digest, tatarus_crypto::sha256(&sent));
    assert_eq!(signed.operation_id, operation());
    assert_eq!(signed.node, engine());
    assert!(signed.high_impact, "a financial, destructive tool");
    assert_eq!(signed.txn, txn());
    assert_eq!(signed.sub, subject());
    assert_eq!(signed.actor, agent());
    assert_eq!(signed.tool_pin, digest(50));
    assert_eq!(signed.approval_h, Some(digest(200)));

    // The Token Service was asked once, for the same bytes, and only after
    // a quorum of two had acknowledged the intent.
    assert_eq!(exchange.calls, 1);
    assert_eq!(exchange.digests, vec![expected]);
    assert!(
        exchange.acknowledged_when_asked[0] >= 2,
        "acknowledgements before the exchange: {:?}",
        exchange.acknowledged_when_asked
    );

    // The adapter ends the call: the backend committed and gate 8 released
    // the response. The outcome is on the replicas when the response is
    // handed back.
    let answered = call.answered();
    let reply = engine_says(
        &answered,
        ResponseAnswer::Release(BACKEND_RESPONSE.to_vec()),
    );
    let ended = rig.runtime.block_on(answered.record(committed(), reply));
    let sorted = rig.replicas.sorted(&rig.pki.roots);
    assert_eq!(sorted.outcomes.len(), 1);
    let outcome = sorted.outcomes[0].statement();
    assert_eq!(outcome.operation_id, operation());
    assert_eq!(outcome.outcome, Outcome::Committed);
    assert!(!outcome.response_withheld);
    let (response, record) = ended.into_parts();
    assert!(matches!(record, OutcomeRecord::Durable(_)), "{record:?}");
    let ExtProcResponseOutcome::Deliver(delivery) = response else {
        panic!("gate 8 releases the response: {response:?}");
    };
    assert_eq!(delivery.into_response(), BACKEND_RESPONSE);

    // The intent has its outcome. What reconciliation still reports for
    // this approved, high-impact, committed call is the rest of the path,
    // which is scripted here: no Token Service wrote a mint record, nothing
    // recorded the approval's use, and no receipt was written.
    assert_eq!(
        findings(&rig),
        vec![
            FindingKind::HighImpactWithoutMint,
            FindingKind::ApprovedWithoutApprovalUse,
            FindingKind::CommittedWithoutReceipt,
        ]
    );
    for answer in rig
        .runtime
        .block_on(rig.replicas.stored_by_a_real_replica(&rig.pki.roots))
    {
        answer.expect("a real replica stores both records");
    }
}

#[test]
fn a_wal_without_quorum_stops_the_call_and_no_credential_is_asked_for() {
    let rig = rig(
        KeyCustody::Hardware,
        vec![Mode::Ack, Mode::Refuse, Mode::Refuse],
        GENEROUS,
    );
    let mut exchange = Exchange::new(&rig.replicas, false);

    let mut stopped = stopped(run(&rig, Deposit::Facts(facts()), GENEROUS, &mut exchange));
    assert_eq!(told(&stopped), (503, Reason::RecordUnavailable));
    assert_eq!(exchange.calls, 0, "no credential without a durable intent");
    assert!(stopped.closed().is_none(), "no intent was durable");

    // One replica holds the intent. The signed close clears it once the WAL
    // is back, so the log does not report an unknown outcome.
    let Some(IntentFailure::Refused(refused)) = stopped.intent_failure() else {
        panic!("the recorder refused");
    };
    assert_eq!(refused.reason(), Reason::RecordUnavailable);
    let close = refused.take_close().expect("a signed not_sent outcome");
    rig.replicas.set_all(Mode::Ack);
    rig.runtime
        .block_on(rig.recorder.retry(&close))
        .expect("the WAL is back");
    let sorted = rig.replicas.sorted(&rig.pki.roots);
    let findings = reconcile(
        &sorted.intents,
        &sorted.outcomes,
        &[],
        &[],
        &ReceiptSummary::new([]),
        &[],
        NOW.plus(HOUR),
    );
    assert!(findings.is_empty(), "{findings:?}");
    settle(stopped);
}

#[test]
fn a_token_service_outage_after_the_intent_closes_the_intent_as_not_sent() {
    let rig = rig(KeyCustody::Hardware, vec![Mode::Ack; 3], GENEROUS);
    let mut exchange = Exchange::new(&rig.replicas, true);

    let mut stopped = stopped(run(&rig, Deposit::Facts(facts()), GENEROUS, &mut exchange));
    assert_eq!(told(&stopped), (503, Reason::DependencyUnavailable));
    assert_eq!(exchange.calls, 1);
    assert!(
        stopped.intent_failure().is_none(),
        "the intent was recorded"
    );
    assert!(
        matches!(stopped.closed(), Some(OutcomeRecord::Durable(_))),
        "{:?}",
        stopped.closed()
    );

    let sorted = rig.replicas.sorted(&rig.pki.roots);
    assert_eq!(sorted.intents.len(), 1);
    assert_eq!(sorted.outcomes.len(), 1);
    let outcome = sorted.outcomes[0].statement();
    assert_eq!(outcome.operation_id, operation());
    assert_eq!(outcome.outcome, Outcome::NotSent);
    let findings = reconcile(
        &sorted.intents,
        &sorted.outcomes,
        &[],
        &[],
        &ReceiptSummary::new([]),
        &[],
        NOW.plus(HOUR),
    );
    assert!(
        !findings
            .iter()
            .any(|finding| finding.kind == FindingKind::IntentWithoutOutcome),
        "{findings:?}"
    );
    settle(stopped);
}

#[test]
fn replicas_that_never_answer_stop_the_call_at_the_wal_deadline() {
    let rig = rig(
        KeyCustody::Hardware,
        vec![Mode::Silent; 3],
        Duration::from_millis(40),
    );
    let mut exchange = Exchange::new(&rig.replicas, false);
    let mut stopped = stopped(run(&rig, Deposit::Facts(facts()), GENEROUS, &mut exchange));
    assert_eq!(told(&stopped), (503, Reason::RecordUnavailable));
    assert_eq!(exchange.calls, 0);
    assert!(matches!(
        stopped.intent_failure(),
        Some(IntentFailure::Refused(_))
    ));
    settle(stopped);
}

#[test]
fn an_intent_that_becomes_durable_after_the_port_gave_up_is_closed_not_sent() {
    // The replicas acknowledge after 150 ms. The port waits 30 ms.
    let rig = rig(
        KeyCustody::Hardware,
        vec![Mode::Slow(Duration::from_millis(150)); 3],
        GENEROUS,
    );
    let mut exchange = Exchange::new(&rig.replicas, false);
    let mut stopped = stopped(run(
        &rig,
        Deposit::Facts(facts()),
        Duration::from_millis(30),
        &mut exchange,
    ));
    assert_eq!(told(&stopped), (503, Reason::RecordUnavailable));
    assert_eq!(
        exchange.calls, 0,
        "the call was refused before any credential"
    );
    assert!(matches!(
        stopped.intent_failure(),
        Some(IntentFailure::NoAnswer)
    ));
    settle(stopped);

    // The append finishes on the runtime. Nobody will send the call, so the
    // task that wrote the intent writes its `not_sent` outcome.
    let until = Instant::now() + Duration::from_secs(10);
    let sorted = loop {
        let sorted = rig.replicas.sorted(&rig.pki.roots);
        if !sorted.outcomes.is_empty() {
            break sorted;
        }
        assert!(Instant::now() < until, "the late intent was never closed");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(sorted.intents.len(), 1);
    assert_eq!(sorted.outcomes.len(), 1);
    let outcome = sorted.outcomes[0].statement();
    assert_eq!(outcome.operation_id, operation());
    assert_eq!(outcome.outcome, Outcome::NotSent);
}

#[test]
fn facts_that_are_missing_or_describe_another_call_write_nothing() {
    let another_tree = IntentFacts {
        txn: Txn::from_random([0x99; 16]),
        ..facts()
    };
    let another_subject = IntentFacts {
        sub: Subject::parse("usr_0000000000000001").unwrap(),
        ..facts()
    };
    let another_actor = IntentFacts {
        actor: spiffe("payments", "someone-else"),
        ..facts()
    };
    // Everything names this call except where it goes. The credential and
    // the request go to the route's audience, so a record naming any other
    // destination would be signed for a call that was never made there.
    let another_destination = IntentFacts {
        target: ResourceUri::parse("https://ledger.tools.corp.example/mcp").unwrap(),
        ..facts()
    };
    let another_registry = IntentFacts {
        registry_version: 93,
        ..facts()
    };
    let another_policy = IntentFacts {
        policy_bundle_versions: BundleVersions::new(std::collections::BTreeMap::from([(
            Namespace::parse("platform").unwrap(),
            17,
        )]))
        .unwrap(),
        ..facts()
    };
    type Check = fn(Option<&mut IntentFailure>) -> bool;
    let mismatch: Check = |failure| matches!(failure, Some(IntentFailure::FactsMismatch));
    let no_facts: Check = |failure| matches!(failure, Some(IntentFailure::NoFacts));
    for (name, deposit, expected) in [
        (
            "different pre-authorised bytes",
            Deposit::OtherBody,
            mismatch,
        ),
        (
            "different pre-authorised target",
            Deposit::OtherTarget,
            mismatch,
        ),
        ("another tree", Deposit::Facts(another_tree), mismatch),
        ("another subject", Deposit::Facts(another_subject), mismatch),
        ("another actor", Deposit::Facts(another_actor), mismatch),
        (
            "another Registry version",
            Deposit::Facts(another_registry),
            mismatch,
        ),
        (
            "another policy version",
            Deposit::Facts(another_policy),
            mismatch,
        ),
        (
            "another destination",
            Deposit::Facts(another_destination),
            mismatch,
        ),
        (
            "another operation",
            Deposit::UnderAnotherOperation(facts()),
            no_facts,
        ),
        ("no facts", Deposit::Nothing, no_facts),
    ] {
        let rig = rig(KeyCustody::Hardware, vec![Mode::Ack; 3], GENEROUS);
        let mut exchange = Exchange::new(&rig.replicas, false);
        let mut stopped = stopped(run(&rig, deposit, GENEROUS, &mut exchange));
        assert_eq!(told(&stopped), (403, Reason::PolicyError), "{name}");
        assert!(expected(stopped.intent_failure()), "{name}");
        assert_eq!(rig.replicas.appends_attempted(), 0, "{name}");
        assert_eq!(exchange.calls, 0, "{name}");
        settle(stopped);
    }
}

#[test]
fn a_call_the_recorder_policy_would_leave_unrecorded_is_not_forwarded() {
    let policy = RecorderConfig::new(RecordPolicy::StateChangingOrHighImpact, HOUR).unwrap();

    // Every replica is down and the policy does not record a harmless read.
    // The recorder answers `Ok` with nothing written. The call still stops:
    // nothing is forwarded on this path without an acknowledged intent.
    let rig = rig_with(
        KeyCustody::Hardware,
        vec![Mode::Refuse; 3],
        GENEROUS,
        policy,
    );
    let mut exchange = Exchange::new(&rig.replicas, false);
    let mut with_wal_down = stopped(run_to(
        &rig,
        lookup_tool(),
        Deposit::Facts(IntentFacts {
            approval_h: None,
            ..facts()
        }),
        GENEROUS,
        &mut exchange,
    ));
    assert_eq!(told(&with_wal_down), (503, Reason::RecordUnavailable));
    assert!(
        matches!(
            with_wal_down.intent_failure(),
            Some(IntentFailure::NotRecorded)
        ),
        "{:?}",
        with_wal_down.intent_failure()
    );
    assert_eq!(exchange.calls, 0, "no credential without a record");
    assert_eq!(rig.replicas.appends_attempted(), 0);
    assert!(
        with_wal_down.closed().is_none(),
        "there is no intent to close"
    );
    settle(with_wal_down);

    // The same holds with the WAL up: the refusal is for the missing record,
    // not for the outage.
    let rig = rig_with(KeyCustody::Hardware, vec![Mode::Ack; 3], GENEROUS, policy);
    let mut exchange = Exchange::new(&rig.replicas, false);
    let mut with_wal_up = stopped(run_to(
        &rig,
        lookup_tool(),
        Deposit::Facts(IntentFacts {
            approval_h: None,
            ..facts()
        }),
        GENEROUS,
        &mut exchange,
    ));
    assert!(matches!(
        with_wal_up.intent_failure(),
        Some(IntentFailure::NotRecorded)
    ));
    assert_eq!(exchange.calls, 0);
    assert_eq!(rig.replicas.appends_attempted(), 0);
    settle(with_wal_up);

    // A call the policy does record is forwarded under it, with its intent.
    let rig = rig_with(KeyCustody::Hardware, vec![Mode::Ack; 3], GENEROUS, policy);
    let mut exchange = Exchange::new(&rig.replicas, false);
    let outcome = run(&rig, Deposit::Facts(facts()), GENEROUS, &mut exchange);
    let RequestOutcome::Forward(recorded) = outcome else {
        panic!("a recorded call is forwarded: {outcome:?}");
    };
    assert!(recorded.intent().intent().is_some());
    assert_eq!(rig.replicas.sorted(&rig.pki.roots).intents.len(), 1);
    let (_reply, call) = recorded.dispatch();
    let (refused, record) = rig.runtime.block_on(call.not_sent()).into_parts();
    // Nothing left the node, so the caller may retry.
    assert_eq!(told_for(refused), (503, Reason::BackendUnavailable));
    assert!(matches!(record, OutcomeRecord::Durable(_)), "{record:?}");
}

#[test]
fn a_close_that_lost_its_quorum_is_handed_over_whole_with_the_refusal() {
    // The intent is acknowledged. Then the WAL loses its replicas and the
    // Token Service is down, so the `not_sent` close finds no quorum.
    let rig = rig(KeyCustody::Hardware, vec![Mode::Ack; 3], GENEROUS);
    let mut exchange = Exchange::new(&rig.replicas, true);
    exchange.wal_fails_when_asked = true;

    let mut stopped = stopped(run(&rig, Deposit::Facts(facts()), GENEROUS, &mut exchange));
    assert_eq!(told(&stopped), (503, Reason::DependencyUnavailable));
    assert!(
        stopped.intent_failure().is_none(),
        "the intent was recorded"
    );

    // The adapter keeps the signed close and, separately, settles the
    // refusal. Neither obligation costs it the other.
    let Some(OutcomeRecord::Unrecorded(pending)) = stopped.take_closed() else {
        panic!("the close found no quorum");
    };
    assert!(stopped.closed().is_none(), "taken once");
    settle(stopped);

    let sorted = rig.replicas.sorted(&rig.pki.roots);
    assert_eq!(sorted.intents.len(), 1);
    assert!(sorted.outcomes.is_empty(), "the close is not durable yet");

    // A retry worker makes it durable once the WAL is back, and the log
    // reports nothing for the call.
    rig.replicas.set_all(Mode::Ack);
    rig.runtime
        .block_on(rig.recorder.retry(&pending))
        .expect("the WAL is back");
    let sorted = rig.replicas.sorted(&rig.pki.roots);
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::NotSent);
    let findings = reconcile(
        &sorted.intents,
        &sorted.outcomes,
        &[],
        &[],
        &ReceiptSummary::new([]),
        &[],
        NOW.plus(HOUR),
    );
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn a_committed_action_whose_response_gate_8_withholds_is_recorded_as_both() {
    let rig = rig(KeyCustody::Hardware, vec![Mode::Ack; 3], GENEROUS);
    let answered = forwarded(&rig).answered();
    let reply = engine_says(&answered, ResponseAnswer::Withhold);
    let ended = rig.runtime.block_on(answered.record(committed(), reply));

    let (response, record) = ended.into_parts();
    assert!(matches!(record, OutcomeRecord::Durable(_)), "{record:?}");
    let ExtProcResponseOutcome::Withhold { response, refused } = response else {
        panic!("gate 8 withholds the response: {response:?}");
    };
    assert_eq!(response.refusal.reason, Reason::ResponseWithheld);
    assert_eq!(told_for(refused).1, Reason::ResponseWithheld);

    // The backend did the work and the caller was not shown the answer. The
    // record says both, so a later reader does not take the refund as undone.
    let sorted = rig.replicas.sorted(&rig.pki.roots);
    assert_eq!(sorted.outcomes.len(), 1);
    let outcome = sorted.outcomes[0].statement();
    assert_eq!(outcome.outcome, Outcome::Committed);
    assert!(outcome.response_withheld);
}

#[test]
fn a_call_that_gets_no_answer_is_recorded_unknown_and_the_caller_must_not_retry() {
    let rig = rig(KeyCustody::Hardware, vec![Mode::Ack; 3], GENEROUS);
    let ended = rig.runtime.block_on(forwarded(&rig).no_answer());
    let (refused, record) = ended.into_parts();
    assert!(matches!(record, OutcomeRecord::Durable(_)), "{record:?}");
    // A destructive, financial call: the backend may have acted.
    assert_eq!(told_for(refused).1, Reason::OutcomeUnknown);

    let sorted = rig.replicas.sorted(&rig.pki.roots);
    assert_eq!(sorted.outcomes.len(), 1);
    let outcome = sorted.outcomes[0].statement();
    assert_eq!(outcome.operation_id, operation());
    assert_eq!(outcome.outcome, Outcome::Unknown);
}

#[test]
fn a_reply_that_never_reached_envoy_is_recorded_not_sent() {
    let rig = rig(KeyCustody::Hardware, vec![Mode::Ack; 3], GENEROUS);
    let ended = rig.runtime.block_on(forwarded(&rig).not_sent());
    let (refused, record) = ended.into_parts();
    assert!(matches!(record, OutcomeRecord::Durable(_)), "{record:?}");
    // Nothing left the node, so the caller may retry.
    assert_eq!(told_for(refused), (503, Reason::BackendUnavailable));

    let sorted = rig.replicas.sorted(&rig.pki.roots);
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::NotSent);
    assert!(findings(&rig).is_empty(), "{:?}", findings(&rig));
}

#[test]
fn a_response_is_delivered_when_the_wal_is_lost_and_the_outcome_is_kept_to_retry() {
    let rig = rig(KeyCustody::Hardware, vec![Mode::Ack; 3], GENEROUS);
    let answered = forwarded(&rig).answered();
    // The backend has acted. Then the WAL loses its replicas.
    rig.replicas.set_all(Mode::Refuse);
    let reply = engine_says(
        &answered,
        ResponseAnswer::Release(BACKEND_RESPONSE.to_vec()),
    );
    let ended = rig.runtime.block_on(answered.record(committed(), reply));
    let (response, record) = ended.into_parts();

    // Withholding the answer would not undo the refund, so it is delivered.
    let ExtProcResponseOutcome::Deliver(delivery) = response else {
        panic!("gate 8 releases the response: {response:?}");
    };
    assert_eq!(delivery.into_response(), BACKEND_RESPONSE);

    // The outcome is not durable, and the log says so until it is.
    let OutcomeRecord::Unrecorded(pending) = record else {
        panic!("no quorum acknowledged the outcome: {record:?}");
    };
    assert!(rig.replicas.sorted(&rig.pki.roots).outcomes.is_empty());
    assert!(
        findings(&rig).contains(&FindingKind::IntentWithoutOutcome),
        "{:?}",
        findings(&rig)
    );

    rig.replicas.set_all(Mode::Ack);
    rig.runtime
        .block_on(rig.recorder.retry(&pending))
        .expect("the WAL is back");
    let sorted = rig.replicas.sorted(&rig.pki.roots);
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::Committed);
    assert!(
        !findings(&rig).contains(&FindingKind::IntentWithoutOutcome),
        "{:?}",
        findings(&rig)
    );
}

#[test]
fn an_outcome_the_node_key_will_not_sign_is_reported_and_is_not_retryable() {
    let rig = rig(KeyCustody::Hardware, vec![Mode::Ack; 3], GENEROUS);
    let answered = forwarded(&rig).answered();
    // The node's certificate runs for nine hours. The call is still open
    // when it ends, so nothing on this node can sign the outcome.
    rig.clock.advance(HOUR.saturating_mul(10));
    let reply = engine_says(
        &answered,
        ResponseAnswer::Release(BACKEND_RESPONSE.to_vec()),
    );
    let ended = rig.runtime.block_on(answered.record(committed(), reply));
    let (response, record) = ended.into_parts();

    // The backend acted, so its answer is still delivered.
    assert!(
        matches!(response, ExtProcResponseOutcome::Deliver(_)),
        "{response:?}"
    );

    // There is no signed outcome to send, now or later.
    let OutcomeRecord::Unrecorded(pending) = record else {
        panic!("an outcome was recorded under a key not in force: {record:?}");
    };
    assert!(
        matches!(pending.cause(), UnrecordedCause::Signing(_)),
        "{:?}",
        pending.cause()
    );
    assert!(!pending.is_retryable());
    assert!(matches!(
        rig.runtime.block_on(rig.recorder.retry(&pending)),
        Err(RetryError::NotSigned)
    ));
    let sorted = rig.replicas.sorted(&rig.pki.roots);
    assert_eq!(sorted.intents.len(), 1);
    assert!(sorted.outcomes.is_empty(), "only the intent was written");
}

#[test]
fn a_sent_call_that_is_dropped_leaves_its_intent_for_reconciliation_to_report() {
    let rig = rig(KeyCustody::Hardware, vec![Mode::Ack; 3], GENEROUS);
    drop(forwarded(&rig));
    let sorted = rig.replicas.sorted(&rig.pki.roots);
    assert_eq!(sorted.intents.len(), 1);
    assert!(sorted.outcomes.is_empty());
    assert_eq!(findings(&rig), vec![FindingKind::IntentWithoutOutcome]);
}

#[test]
fn an_evaluation_key_stops_a_high_impact_call_and_the_reason_is_kept() {
    let rig = rig(KeyCustody::Evaluation, vec![Mode::Ack; 3], GENEROUS);
    let mut exchange = Exchange::new(&rig.replicas, false);
    let mut stopped = stopped(run(&rig, Deposit::Facts(facts()), GENEROUS, &mut exchange));
    // The Envoy intent port cannot carry the reason, so the caller is told
    // 503. The call is refused and the true reason is kept for the adapter.
    assert_eq!(told(&stopped), (503, Reason::RecordUnavailable));
    let Some(IntentFailure::Refused(refused)) = stopped.intent_failure() else {
        panic!("the recorder refused");
    };
    assert_eq!(refused.reason(), Reason::EvaluationKeyCustody);
    assert_eq!(rig.replicas.appends_attempted(), 0);
    assert_eq!(exchange.calls, 0);
    settle(stopped);
}

#[test]
fn a_slot_given_facts_twice_is_emptied_and_the_call_has_none() {
    let slot = FactsSlot::new();
    slot.put(operation(), facts()).unwrap();
    assert!(slot.put(operation(), facts()).is_err());
    // Emptied: a third deposit is the first again.
    slot.put(operation(), facts()).unwrap();
}
