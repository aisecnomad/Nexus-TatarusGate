//! Cross-data-plane differential replay and supported data-plane conformance matrix
//! (`RMP-054`, `RMP-056`, `RMP-064`).

use std::fmt;

use serde::{Deserialize, Serialize};
use tatarus_core::RouteId;
use tatarus_core::{OperationId, Outcome, Reason, Refusal, Sha256Digest, Stage, TicketId, TraceId};
use tatarus_crypto::sha256;
use tatarus_pep::AdmissionAnswer;
use tatarus_pep::{
    Admitted, Allowed, Budget, Call, Caller, Completion, EchoedTag, EngineAnswer, EngineReply,
    Forward, Pending, Port, PortFailure, Ports, PresentedToken, Refused, ResponseAnswer,
    ResponseReply, RevocationView, RouteRules, Ruling, Target, TokenAnswer, TokenFacts, Verdict,
    authenticate, decide,
};

/// Minimum Envoy major/minor version supported for the plain-Envoy data plane (`1.40+`).
pub const MIN_ENVOY_MAJOR: u16 = 1;
/// Minimum Envoy minor version when `major == 1`.
pub const MIN_ENVOY_MINOR: u16 = 40;

/// Data planes declared as supported at Phase 2 (`RMP-064`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportedDataPlane {
    /// Thin `agentgateway` fork invoking `tatarus-pep` in-process across Gates 1–8.
    AgentgatewayFork,
    /// Unmodified Envoy 1.40+ invoking `ext_authz` (Gates 1–3) + `ext_proc` (Gates 4–8, token exchange at Gate 7).
    PlainEnvoy,
}

impl SupportedDataPlane {
    /// Canonical snake_case identifier of this data plane.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AgentgatewayFork => "agentgateway_fork",
            Self::PlainEnvoy => "plain_envoy",
        }
    }
}

/// Every data plane listed as supported in Phase 2 (`RMP-064`).
pub const SUPPORTED_DATA_PLANES: [SupportedDataPlane; 2] = [
    SupportedDataPlane::AgentgatewayFork,
    SupportedDataPlane::PlainEnvoy,
];

/// Wire protocol family represented by a recorded traffic vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficProtocol {
    /// MCP `tools/list` JSON-RPC request.
    McpToolsList,
    /// MCP `tools/call` JSON-RPC request.
    McpToolsCall,
    /// Agent-to-Agent (`A2A`) task invocation.
    A2aTask,
    /// LLM model inference request.
    ModelInference,
}

/// Scripted Engine decision for Gates 4–7 inside a [`RecordedTrafficVector`].
#[derive(Clone, PartialEq, Eq)]
pub enum RecordedEngineDecision {
    /// Engine allows the call with resolved target, operation ID, and canonical request bytes.
    Allow {
        /// Opened operation identifier.
        operation: OperationId,
        /// Engine-resolved target classification.
        resolved_target: Target,
        /// Canonicalized outbound request body bytes.
        canonical_payload: Vec<u8>,
        /// Whether the Engine echoes a mismatched `CallTag` (adversarial correlation test).
        corrupt_echoed_tag: bool,
    },
    /// Engine refuses the call with `Refusal`.
    Refuse {
        /// Engine refusal payload.
        refusal: Refusal,
        /// Whether the Engine echoes a mismatched `CallTag`.
        corrupt_echoed_tag: bool,
    },
    /// Engine pauses the call for human approval with `Pending`.
    Pause {
        /// Pending hold details + ticket.
        pending: Pending,
        /// Whether the Engine echoes a mismatched `CallTag`.
        corrupt_echoed_tag: bool,
    },
    /// Engine port fails (`Unavailable`, `DeadlineExceeded`, or `Malformed`).
    PortError(PortFailure),
}

impl fmt::Debug for RecordedEngineDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allow { .. } => f.write_str("Allow { .. }"),
            Self::Refuse { refusal, .. } => f.debug_tuple("Refuse").field(&refusal.reason).finish(),
            Self::Pause { .. } => f.write_str("Pause { .. }"),
            Self::PortError(error) => f.debug_tuple("PortError").field(error).finish(),
        }
    }
}

/// Scripted backend transport outcome at Gate 7 once [`Forward::dispatch`] hands over the payload.
#[derive(Clone, PartialEq, Eq)]
pub enum RecordedBackendOutcome {
    /// Backend connection failed before any request bytes left the node (`503 BackendUnavailable`).
    NotReached,
    /// Request was sent and backend timed out / dropped without answering (`504` on high-impact/state-changing, `503` otherwise).
    NoAnswer,
    /// Backend returned raw response bytes for Gate 8 inspection.
    Answered {
        /// Raw backend response bytes.
        raw_response: Vec<u8>,
    },
}

impl fmt::Debug for RecordedBackendOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotReached => "NotReached",
            Self::NoAnswer => "NoAnswer",
            Self::Answered { .. } => "Answered { .. }",
        })
    }
}

/// Scripted Gate 8 Engine response decision.
#[derive(Clone, PartialEq, Eq)]
pub enum RecordedGate8Decision {
    /// Engine releases sanitized response bytes with matching `(tag, operation)`.
    Release {
        /// Released response bytes.
        sanitized_response: Vec<u8>,
        /// Corrupt echoed `CallTag` for adversarial testing.
        corrupt_tag: bool,
        /// Corrupt `OperationId` for adversarial testing.
        wrong_operation: Option<OperationId>,
    },
    /// Engine withholds response (`403 ResponseWithheld`).
    Withhold {
        /// Corrupt echoed `CallTag` for adversarial testing.
        corrupt_tag: bool,
    },
    /// Engine response port fails (`Unavailable`, `DeadlineExceeded`, `Malformed`).
    PortError(PortFailure),
}

impl fmt::Debug for RecordedGate8Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Release { .. } => f.write_str("Release { .. }"),
            Self::Withhold { .. } => f.write_str("Withhold { .. }"),
            Self::PortError(error) => f.debug_tuple("PortError").field(error).finish(),
        }
    }
}

/// One scripted request/response scenario replayed through both in-process models (`RMP-056`).
#[derive(Clone, PartialEq, Eq)]
pub struct RecordedTrafficVector {
    /// Unique human-readable scenario identifier.
    pub id: String,
    /// Protocol family under test.
    pub protocol: TrafficProtocol,
    /// W3C trace identifier on the inbound request.
    pub trace_id: TraceId,
    /// Matched gateway route ID.
    pub route: RouteId,
    /// Transport-authenticated caller (`None` for unauthenticated peer).
    pub caller: Option<Caller>,
    /// Raw inbound bearer token string (`None` when absent).
    pub inbound_bearer: Option<String>,
    /// Pre-validation target classification from route metadata.
    pub initial_target: Target,
    /// Gate 2 token verifier result (asked iff workload caller presented a token).
    pub token_answer: Option<Port<TokenAnswer>>,
    /// Gate 2 revocation + freshness snapshot.
    pub gate2_revocation: Port<RevocationView>,
    /// Gate 3 admission / reservation answer.
    pub admission: Port<AdmissionAnswer>,
    /// Gate 3 route `require` rules answer.
    pub route_rules: Port<RouteRules>,
    /// Gates 4–7 Engine decision.
    pub engine_decision: RecordedEngineDecision,
    /// Gate 7 post-Engine revocation + freshness re-check.
    pub gate7_revocation: Port<RevocationView>,
    /// Gate 7 Token Service exchange result returning the short-lived backend bearer token (`RMP-054`).
    pub gate7_token_exchange: Port<String>,
    /// Backend transport outcome if Gate 7 forwards.
    pub backend_outcome: RecordedBackendOutcome,
    /// Gate 8 response inspection outcome if backend answered.
    pub gate8_decision: RecordedGate8Decision,
}

impl fmt::Debug for RecordedTrafficVector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordedTrafficVector")
            .field("id", &self.id)
            .field("protocol", &self.protocol)
            .field("trace_id", &self.trace_id)
            .field(
                "inbound_bearer",
                &self.inbound_bearer.as_deref().map(PresentedToken::new),
            )
            .field("engine_decision", &self.engine_decision)
            .field(
                "gate7_token_exchange",
                &self
                    .gate7_token_exchange
                    .as_ref()
                    .map(|token| PresentedToken::new(token)),
            )
            .field("backend_outcome", &self.backend_outcome)
            .field("gate8_decision", &self.gate8_decision)
            .finish_non_exhaustive()
    }
}

/// Envoy `ext_proc` body processing mode audited before allowing plain-Envoy traffic (`MODE-079..084`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvoyBodyMode {
    /// Full body buffered before decision (`BUFFERED` — safe).
    Buffered,
    /// Full-duplex streamed with server holding body until checked (safe).
    FullDuplexHeldUntilChecked,
    /// Unheld streaming or partial buffering (forbidden — fails closed!).
    ForbiddenUnheldStream,
}

/// Plain-Envoy `ext_authz` + `ext_proc` filter configuration audited on every stream (`CC-SWARM-004`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvoyFilterSettings {
    /// Running Envoy major version.
    pub envoy_major: u16,
    /// Running Envoy minor version.
    pub envoy_minor: u16,
    /// Must be `false` on both `ext_authz` and `ext_proc`.
    pub failure_mode_allow: bool,
    /// Must be `false` on `ext_proc`.
    pub observability_mode: bool,
    /// Must be `false` on `ext_proc`.
    pub allow_mode_override: bool,
    /// Must be `false` (no per-route bypass or processing_mode override).
    pub route_bypass_detected: bool,
    /// Request header mode sends headers to `ext_proc` (`true` required).
    pub request_headers_sent: bool,
    /// Request body mode.
    pub body_mode: EnvoyBodyMode,
    /// Response header mode sends headers to `ext_proc` (`true` required for Gate 8).
    pub response_headers_sent: bool,
    /// Response body mode (`Buffered` or `FullDuplexHeldUntilChecked` required for Gate 8).
    pub response_body_mode: EnvoyBodyMode,
    /// Route can wait for the inline deep inspection deadline.
    pub use_inline_deep_path: bool,
    /// Route can wait for the hold-mode auditor before returning a pending ticket.
    pub use_hold_path: bool,
    /// Configured buffered `ext_proc` message timeout, in milliseconds.
    /// Held full-duplex mode in both directions has no per-message timeout.
    pub message_timeout_ms: u32,
    /// Whether Envoy strips untrusted inbound `Authorization` before upstream.
    pub strips_inbound_authorization: bool,
}

impl EnvoyFilterSettings {
    /// Hardened Phase 2 plain-Envoy 1.40 reference configuration.
    #[must_use]
    pub const fn hardened_default() -> Self {
        Self {
            envoy_major: MIN_ENVOY_MAJOR,
            envoy_minor: MIN_ENVOY_MINOR,
            failure_mode_allow: false,
            observability_mode: false,
            allow_mode_override: false,
            route_bypass_detected: false,
            request_headers_sent: true,
            body_mode: EnvoyBodyMode::Buffered,
            response_headers_sent: true,
            response_body_mode: EnvoyBodyMode::Buffered,
            use_inline_deep_path: true,
            use_hold_path: false,
            message_timeout_ms: 2_000,
            strips_inbound_authorization: true,
        }
    }

    /// Returns `true` iff every mandatory Envoy filter invariant holds.
    #[must_use]
    pub const fn is_compliant(&self) -> bool {
        let version_ok = self.envoy_major > MIN_ENVOY_MAJOR
            || (self.envoy_major == MIN_ENVOY_MAJOR && self.envoy_minor >= MIN_ENVOY_MINOR);
        let modes_permitted = !matches!(self.body_mode, EnvoyBodyMode::ForbiddenUnheldStream)
            && !matches!(
                self.response_body_mode,
                EnvoyBodyMode::ForbiddenUnheldStream
            );
        let both_full_duplex = matches!(self.body_mode, EnvoyBodyMode::FullDuplexHeldUntilChecked)
            && matches!(
                self.response_body_mode,
                EnvoyBodyMode::FullDuplexHeldUntilChecked
            );
        let timeout_ok = if both_full_duplex {
            true
        } else {
            use tatarus_core::limits::deadline;
            let mut floor = deadline::ENGINE
                .saturating_add(deadline::FAST_PATH)
                .saturating_add(deadline::TOKEN_SERVICE);
            if self.use_inline_deep_path {
                floor = floor.saturating_add(deadline::DEEP_PATH_INLINE);
            }
            if self.use_hold_path {
                floor = floor.saturating_add(deadline::DEEP_PATH_HOLD);
            }
            (self.message_timeout_ms as u128) > floor.as_millis()
        };
        version_ok
            && !self.failure_mode_allow
            && !self.observability_mode
            && !self.allow_mode_override
            && !self.route_bypass_detected
            && self.request_headers_sent
            && self.response_headers_sent
            && modes_permitted
            && timeout_ok
            && self.strips_inbound_authorization
    }
}

/// Optional deliberate fault injection into the plain-Envoy plane to prove `RMP-056` ("a
/// deliberately introduced difference in one data plane makes the job fail").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PlainEnvoyFaultInjection {
    /// Normal compliant execution (zero faults injected).
    #[default]
    None,
    /// Fault 1: Skip Gate 7 revocation re-check on `ext_proc`!
    SkipGate7RevocationRecheck,
    /// Fault 2: Forward caller's unexchanged inbound token instead of exchanging at Gate 7!
    ForwardUnexchangedCallerToken,
    /// Fault 3: Map an outage (`503`) to `403` in `ext_authz`!
    MisclassifyOutageStatusAs403,
    /// Fault 4: Misconfigure Envoy stream (`failure_mode_allow: true` or `Streamed` body mode)!
    MisconfiguredEnvoyStream,
}

/// High-level verdict category observed at the end of a data-plane execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservedVerdictKind {
    /// Call was forwarded and Gate 8 released the response to the caller (`HTTP 200`).
    Delivered,
    /// Call was held for human approval with an approval ticket (`HTTP 202`).
    Paused,
    /// Call or response was refused (`4xx`, `429`, `503`, or `504`).
    Refused,
}

/// Normalized Gate 3 budget obligation state at the end of a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservedBudgetOutcome {
    /// Gate 3 never reserved budget.
    Untouched,
    /// Reservation was released back to the pool because the call was not sent.
    Released,
    /// Reservation remains held because the call may have executed with an unknown outcome.
    HeldForUnknown,
    /// Reservation was settled against actual cost at Gate 8.
    Settled,
}

/// Complete normalized observable outcome of replaying one [`RecordedTrafficVector`] through a data plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataPlaneObservation {
    /// Terminal verdict kind (`Delivered`, `Paused`, `Refused`).
    pub verdict_kind: ObservedVerdictKind,
    /// HTTP status code returned to the caller.
    pub http_status: u16,
    /// Refusal/hold `Reason`, when `verdict_kind != Delivered`.
    pub reason: Option<Reason>,
    /// Deciding `Stage`, when `verdict_kind != Delivered`.
    pub stage: Option<Stage>,
    /// `Retry-After` seconds, when present on `429` / `503`.
    pub retry_after_secs: Option<u32>,
    /// `OperationId` surfaced to the caller on `504 OutcomeUnknown` (or recorded on delivery).
    pub caller_operation_id: Option<OperationId>,
    /// Approval `TicketId` surfaced to the caller when `Paused`.
    pub ticket_id: Option<TicketId>,
    /// SHA-256 of the canonical request payload handed to upstream, if dispatched.
    pub dispatched_payload_digest: Option<Sha256Digest>,
    /// SHA-256 of the Gate 8 response delivered to the caller, if `Delivered`.
    pub delivered_response_digest: Option<Sha256Digest>,
    /// True iff upstream received a freshly exchanged Gate 7 token distinct from any inbound caller token (`RMP-054`).
    pub upstream_received_exchanged_token: bool,
    /// Final disposition of the Gate 3 budget reservation.
    pub budget_outcome: ObservedBudgetOutcome,
    /// Outcome reported back to the Engine debt sink (`NotSent` or `Unknown`), if any.
    pub reported_debt_outcome: Option<Outcome>,
}

/// Exact field of [`DataPlaneObservation`] where `agentgateway_fork` and `plain_envoy` disagreed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DivergenceField {
    /// `verdict_kind` differed.
    VerdictKind,
    /// `http_status` differed.
    HttpStatus,
    /// `reason` differed.
    Reason,
    /// `stage` differed.
    Stage,
    /// `retry_after_secs` differed.
    RetryAfterSecs,
    /// `caller_operation_id` differed.
    CallerOperationId,
    /// `ticket_id` differed.
    TicketId,
    /// `dispatched_payload_digest` differed.
    DispatchedPayloadDigest,
    /// `delivered_response_digest` differed.
    DeliveredResponseDigest,
    /// `upstream_received_exchanged_token` differed.
    UpstreamReceivedExchangedToken,
    /// `budget_outcome` differed.
    BudgetOutcome,
    /// `reported_debt_outcome` differed.
    ReportedDebtOutcome,
}

/// Structured report of a single vector where the fork and plain Envoy disagreed (`RMP-056`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionDivergence {
    /// Scenario ID that diverged.
    pub vector_id: String,
    /// Protocol of the scenario.
    pub protocol: TrafficProtocol,
    /// Every field that differed between the two data planes.
    pub differing_fields: Vec<DivergenceField>,
    /// Observation from `agentgateway_fork`.
    pub fork: DataPlaneObservation,
    /// Observation from `plain_envoy`.
    pub plain_envoy: DataPlaneObservation,
}

/// Conformance matrix row for one [`SupportedDataPlane`] (`RMP-064`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataPlaneRow {
    /// Data plane identifier.
    pub data_plane: SupportedDataPlane,
    /// Number of vectors executed on this data plane.
    pub vectors_run: usize,
    /// Number of vectors that passed all conformance & equivalence invariants.
    pub vectors_passed: usize,
    /// `true` iff `vectors_run > 0 && vectors_passed == vectors_run`.
    pub row_passed: bool,
}

/// Passing conformance report across all [`SUPPORTED_DATA_PLANES`] (`RMP-056`, `RMP-064`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformanceMatrixReport {
    /// Total vectors replayed.
    pub total_vectors: usize,
    /// Conformance rows, one per [`SupportedDataPlane`].
    pub rows: Vec<DataPlaneRow>,
}

/// Failure returned when differential replay detects any divergence or a supported data plane lacks a passing row.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DifferentialFailure {
    /// Corpus had zero vectors, so no data plane could earn a passing row (`RMP-064`).
    #[error(
        "conformance corpus is empty; every supported data plane requires at least one passing vector"
    )]
    EmptyCorpus,
    /// One or more decisions differed between `agentgateway_fork` and `plain_envoy` (`RMP-056`).
    #[error("differential replay detected {count} diverging vector(s) between fork and plain Envoy", count = .divergences.len())]
    DivergenceDetected {
        /// Complete list of diverging decisions.
        divergences: Vec<DecisionDivergence>,
        /// Matrix rows showing failure counts.
        rows: Vec<DataPlaneRow>,
    },
    /// A data plane listed as supported in `claimed_supported` had no passing conformance row (`RMP-064`).
    #[error("supported data plane `{0:?}` has no passing conformance row")]
    UnsupportedWithoutPassingRow(SupportedDataPlane),
}

fn is_valid_exchanged_bearer(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'\r' | b'\n' | b' '))
}

fn build_engine_reply(
    decision: &RecordedEngineDecision,
    minted_wire_tag: u128,
) -> Port<EngineReply<Vec<u8>>> {
    let make_tag = |corrupt: bool| {
        if corrupt {
            EchoedTag::from_wire(minted_wire_tag ^ 1)
        } else {
            EchoedTag::from_wire(minted_wire_tag)
        }
    };
    match decision {
        RecordedEngineDecision::Allow {
            operation,
            resolved_target,
            canonical_payload,
            corrupt_echoed_tag,
        } => Ok(EngineReply {
            tag: make_tag(*corrupt_echoed_tag),
            answer: EngineAnswer::Allow(Allowed {
                operation: operation.clone(),
                target: resolved_target.clone(),
                payload: canonical_payload.clone(),
            }),
        }),
        RecordedEngineDecision::Refuse {
            refusal,
            corrupt_echoed_tag,
        } => Ok(EngineReply {
            tag: make_tag(*corrupt_echoed_tag),
            answer: EngineAnswer::Refuse(refusal.clone()),
        }),
        RecordedEngineDecision::Pause {
            pending,
            corrupt_echoed_tag,
        } => Ok(EngineReply {
            tag: make_tag(*corrupt_echoed_tag),
            answer: EngineAnswer::Pause(pending.clone()),
        }),
        RecordedEngineDecision::PortError(err) => Err(*err),
    }
}

fn observe_refused(mut refused: Refused) -> DataPlaneObservation {
    let budget_outcome = match refused.budget() {
        Budget::Untouched => ObservedBudgetOutcome::Untouched,
        Budget::Release(_) => ObservedBudgetOutcome::Released,
        Budget::Hold(_) => ObservedBudgetOutcome::HeldForUnknown,
        Budget::Settled(_) => ObservedBudgetOutcome::Settled,
    };
    let debt = refused.take_debt();
    let reported_debt_outcome = debt.as_ref().and_then(tatarus_pep::Orphan::outcome);
    let r = refused.refusal();
    DataPlaneObservation {
        verdict_kind: ObservedVerdictKind::Refused,
        http_status: r.reason.http_status(),
        reason: Some(r.reason),
        stage: Some(r.stage),
        retry_after_secs: r.retry_after_secs,
        caller_operation_id: r.operation_id.clone(),
        ticket_id: None,
        dispatched_payload_digest: None,
        delivered_response_digest: None,
        upstream_received_exchanged_token: false,
        budget_outcome,
        reported_debt_outcome,
    }
}

fn observe_paused(mut paused: tatarus_pep::Paused) -> DataPlaneObservation {
    let _debt = paused.take_debt();
    let r = paused.refusal();
    DataPlaneObservation {
        verdict_kind: ObservedVerdictKind::Paused,
        http_status: r.reason.http_status(),
        reason: Some(r.reason),
        stage: Some(r.stage),
        retry_after_secs: r.retry_after_secs,
        caller_operation_id: None,
        ticket_id: Some(paused.ticket().clone()),
        dispatched_payload_digest: None,
        delivered_response_digest: None,
        upstream_received_exchanged_token: false,
        budget_outcome: ObservedBudgetOutcome::Released,
        reported_debt_outcome: None,
    }
}

fn finish_gate7_and_gate8(
    forward: Forward<Vec<u8>>,
    vector: &RecordedTrafficVector,
    exchanged_token_result: &Port<String>,
    forward_unexchanged_fault: bool,
) -> DataPlaneObservation {
    // Gate 7 credential exchange BEFORE sending anything to the upstream backend (`RMP-054`).
    let dispatched_token = if forward_unexchanged_fault {
        vector.inbound_bearer.as_ref()
    } else {
        match exchanged_token_result {
            Ok(tok) if is_valid_exchanged_bearer(tok) => Some(tok),
            Ok(_) | Err(_) => {
                // Token Service failed or returned malformed/CRLF header bytes: do NOT reach backend!
                // Close the dispatched step via `not_sent` and surface `503 DependencyUnavailable` at `Stage::Dispatch`.
                let (_unused_payload, dispatched) = forward.dispatch();
                let mut closed = dispatched.not_sent();
                let debt = closed.take_debt();
                let reported_debt_outcome = debt.as_ref().and_then(tatarus_pep::Orphan::outcome);
                let refusal = Refusal::new(Reason::DependencyUnavailable, Stage::Dispatch)
                    .with_trace(vector.trace_id.clone())
                    .with_retry_after_secs(1);
                return DataPlaneObservation {
                    verdict_kind: ObservedVerdictKind::Refused,
                    http_status: refusal.reason.http_status(),
                    reason: Some(refusal.reason),
                    stage: Some(refusal.stage),
                    retry_after_secs: refusal.retry_after_secs,
                    caller_operation_id: None,
                    ticket_id: None,
                    dispatched_payload_digest: None,
                    delivered_response_digest: None,
                    upstream_received_exchanged_token: false,
                    budget_outcome: ObservedBudgetOutcome::Released,
                    reported_debt_outcome,
                };
            }
        }
    };

    let upstream_received_exchanged_token = dispatched_token.is_some()
        && dispatched_token == exchanged_token_result.as_ref().ok()
        && dispatched_token != vector.inbound_bearer.as_ref();
    let (payload, dispatched) = forward.dispatch();
    let payload_digest = sha256(&payload);

    match &vector.backend_outcome {
        RecordedBackendOutcome::NotReached => {
            let mut obs = observe_refused(dispatched.not_sent());
            obs.dispatched_payload_digest = None;
            obs
        }
        RecordedBackendOutcome::NoAnswer => {
            let mut obs = observe_refused(dispatched.no_answer());
            obs.dispatched_payload_digest = Some(payload_digest);
            obs.upstream_received_exchanged_token = upstream_received_exchanged_token;
            obs
        }
        RecordedBackendOutcome::Answered { raw_response } => {
            let _ = raw_response;
            let answered = dispatched.answered();
            let wire_tag = answered.tag().wire();
            let op_id = answered.operation().clone();

            let gate8_port: Port<ResponseReply<Vec<u8>>> = match &vector.gate8_decision {
                RecordedGate8Decision::Release {
                    sanitized_response,
                    corrupt_tag,
                    wrong_operation,
                } => Ok(ResponseReply {
                    tag: EchoedTag::from_wire(if *corrupt_tag { wire_tag ^ 1 } else { wire_tag }),
                    operation: wrong_operation.clone().unwrap_or(op_id),
                    answer: ResponseAnswer::Release(sanitized_response.clone()),
                }),
                RecordedGate8Decision::Withhold { corrupt_tag } => Ok(ResponseReply {
                    tag: EchoedTag::from_wire(if *corrupt_tag { wire_tag ^ 1 } else { wire_tag }),
                    operation: op_id,
                    answer: ResponseAnswer::Withhold,
                }),
                RecordedGate8Decision::PortError(err) => Err(*err),
            };

            match answered.record(gate8_port) {
                Completion::Deliver(delivery) => {
                    let op = delivery.operation().clone();
                    let body = delivery.into_response();
                    DataPlaneObservation {
                        verdict_kind: ObservedVerdictKind::Delivered,
                        http_status: 200,
                        reason: None,
                        stage: None,
                        retry_after_secs: None,
                        caller_operation_id: Some(op),
                        ticket_id: None,
                        dispatched_payload_digest: Some(payload_digest),
                        delivered_response_digest: Some(sha256(&body)),
                        upstream_received_exchanged_token,
                        budget_outcome: ObservedBudgetOutcome::Settled,
                        reported_debt_outcome: None,
                    }
                }
                Completion::Withhold(refused) => {
                    let mut obs = observe_refused(refused);
                    obs.dispatched_payload_digest = Some(payload_digest);
                    obs.upstream_received_exchanged_token = upstream_received_exchanged_token;
                    obs
                }
            }
        }
    }
}

struct ForkPorts<'a> {
    vector: &'a RecordedTrafficVector,
}

impl Ports<Vec<u8>> for ForkPorts<'_> {
    fn verify_token(&mut self, _call: &Call<'_>) -> Port<TokenAnswer> {
        self.vector
            .token_answer
            .clone()
            .unwrap_or(Ok(TokenAnswer::Invalid))
    }

    fn revocation(
        &mut self,
        _call: &Call<'_>,
        _token: Option<&TokenFacts>,
    ) -> Port<RevocationView> {
        self.vector.gate2_revocation
    }

    fn admit(&mut self, _call: &Call<'_>, _token: Option<&TokenFacts>) -> Port<AdmissionAnswer> {
        self.vector.admission
    }

    fn route_rules(&mut self, _call: &Call<'_>) -> Port<RouteRules> {
        self.vector.route_rules
    }

    fn engine(&mut self, _call: &Call<'_>, admitted: &Admitted<'_>) -> Port<EngineReply<Vec<u8>>> {
        build_engine_reply(&self.vector.engine_decision, admitted.tag().wire())
    }

    fn revocation_at_dispatch(
        &mut self,
        _call: &Call<'_>,
        _token: Option<&TokenFacts>,
        _operation: &OperationId,
        _target: &Target,
    ) -> Port<RevocationView> {
        self.vector.gate7_revocation
    }
}

/// Exercises the fork hook's shared PEP ([`tatarus_pep::decide`]) with the scripted ports in `vector`.
#[must_use]
pub fn run_fork_dataplane(vector: &RecordedTrafficVector) -> DataPlaneObservation {
    let call = Call {
        trace_id: vector.trace_id.clone(),
        route: vector.route.clone(),
        caller: vector.caller.clone(),
        token: vector.inbound_bearer.as_deref().map(PresentedToken::new),
        target: vector.initial_target.clone(),
    };
    let mut ports = ForkPorts { vector };
    match decide(&call, &mut ports) {
        Verdict::Refuse(refused) => observe_refused(refused),
        Verdict::Pause(paused) => observe_paused(paused),
        Verdict::Forward(forward) => {
            finish_gate7_and_gate8(forward, vector, &vector.gate7_token_exchange, false)
        }
    }
}

/// Models Envoy's `ext_authz` and `ext_proc` decision sequence with the shared PEP and scripted
/// ports, checking `settings` before replaying Engine and Token Service results (`RMP-054`).
#[must_use]
pub fn run_plain_envoy_dataplane(
    vector: &RecordedTrafficVector,
    settings: &EnvoyFilterSettings,
    fault: PlainEnvoyFaultInjection,
) -> DataPlaneObservation {
    let effective_settings = if fault == PlainEnvoyFaultInjection::MisconfiguredEnvoyStream {
        EnvoyFilterSettings {
            failure_mode_allow: true,
            body_mode: EnvoyBodyMode::ForbiddenUnheldStream,
            ..*settings
        }
    } else {
        *settings
    };

    // Audit Envoy filter invariants BEFORE invoking Engine or Token Service (`MODE-084`).
    if !effective_settings.is_compliant() {
        let refusal =
            Refusal::new(Reason::PolicyError, Stage::Validate).with_trace(vector.trace_id.clone());
        return DataPlaneObservation {
            verdict_kind: ObservedVerdictKind::Refused,
            http_status: refusal.reason.http_status(),
            reason: Some(refusal.reason),
            stage: Some(refusal.stage),
            retry_after_secs: None,
            caller_operation_id: None,
            ticket_id: None,
            dispatched_payload_digest: None,
            delivered_response_digest: None,
            upstream_received_exchanged_token: false,
            budget_outcome: ObservedBudgetOutcome::Untouched,
            reported_debt_outcome: None,
        };
    }

    let call = Call {
        trace_id: vector.trace_id.clone(),
        route: vector.route.clone(),
        caller: vector.caller.clone(),
        token: vector.inbound_bearer.as_deref().map(PresentedToken::new),
        target: vector.initial_target.clone(),
    };

    // Phase A: Envoy `ext_authz` filter executes Gates 1–3 step-by-step.
    let map_ext_authz_refusal = |refused: Refused| {
        let mut obs = observe_refused(refused);
        if fault == PlainEnvoyFaultInjection::MisclassifyOutageStatusAs403 && obs.http_status == 503
        {
            obs.http_status = 403;
        }
        obs
    };

    let authed = match authenticate(&call) {
        Ok(s) => s,
        Err(r) => return map_ext_authz_refusal(r),
    };
    let tok_ans = authed.needs_token_verification().then(|| {
        vector
            .token_answer
            .clone()
            .unwrap_or(Ok(TokenAnswer::Invalid))
    });
    let tok_checked = match authed.token(tok_ans) {
        Ok(s) => s,
        Err(r) => return map_ext_authz_refusal(r),
    };
    let verified = match tok_checked.revocation(vector.gate2_revocation) {
        Ok(s) => s,
        Err(r) => return map_ext_authz_refusal(r),
    };
    let reserved = match verified.admit(vector.admission) {
        Ok(s) => s,
        Err(r) => return map_ext_authz_refusal(r),
    };
    let admitted = match reserved.route_rules(vector.route_rules) {
        Ok(s) => s,
        Err(r) => return map_ext_authz_refusal(r),
    };

    // Phase B: Envoy `ext_proc` request filter executes Gates 4–7 (`Admitted::engine` -> `Cleared::revocation` -> Gate 7 Token Exchange).
    let engine_reply = build_engine_reply(&vector.engine_decision, admitted.tag().wire());
    let cleared = match admitted.engine(engine_reply) {
        Ruling::Allow(c) => c,
        Ruling::Refuse(r) => return observe_refused(r),
        Ruling::Pause(p) => return observe_paused(p),
    };

    let dispatch_rev = if fault == PlainEnvoyFaultInjection::SkipGate7RevocationRecheck {
        Ok(RevocationView {
            listed: false,
            freshness: tatarus_pep::Freshness::Fresh,
            tree_predates_heartbeat: true,
        })
    } else {
        vector.gate7_revocation
    };

    let forward = match cleared.revocation(dispatch_rev) {
        Ok(f) => f,
        Err(r) => return observe_refused(r),
    };

    // Phase C: Gate 7 token exchange + upstream dispatch + `ext_proc` Gate 8 response filter.
    finish_gate7_and_gate8(
        forward,
        vector,
        &vector.gate7_token_exchange,
        fault == PlainEnvoyFaultInjection::ForwardUnexchangedCallerToken,
    )
}

fn diff_observations(
    fork: &DataPlaneObservation,
    envoy: &DataPlaneObservation,
) -> Vec<DivergenceField> {
    let mut fields = Vec::new();
    if fork.verdict_kind != envoy.verdict_kind {
        fields.push(DivergenceField::VerdictKind);
    }
    if fork.http_status != envoy.http_status {
        fields.push(DivergenceField::HttpStatus);
    }
    if fork.reason != envoy.reason {
        fields.push(DivergenceField::Reason);
    }
    if fork.stage != envoy.stage {
        fields.push(DivergenceField::Stage);
    }
    if fork.retry_after_secs != envoy.retry_after_secs {
        fields.push(DivergenceField::RetryAfterSecs);
    }
    if fork.caller_operation_id != envoy.caller_operation_id {
        fields.push(DivergenceField::CallerOperationId);
    }
    if fork.ticket_id != envoy.ticket_id {
        fields.push(DivergenceField::TicketId);
    }
    if fork.dispatched_payload_digest != envoy.dispatched_payload_digest {
        fields.push(DivergenceField::DispatchedPayloadDigest);
    }
    if fork.delivered_response_digest != envoy.delivered_response_digest {
        fields.push(DivergenceField::DeliveredResponseDigest);
    }
    if fork.upstream_received_exchanged_token != envoy.upstream_received_exchanged_token {
        fields.push(DivergenceField::UpstreamReceivedExchangedToken);
    }
    if fork.budget_outcome != envoy.budget_outcome {
        fields.push(DivergenceField::BudgetOutcome);
    }
    if fork.reported_debt_outcome != envoy.reported_debt_outcome {
        fields.push(DivergenceField::ReportedDebtOutcome);
    }
    fields
}

/// Replays `corpus` across both `agentgateway_fork` and `plain_envoy`, reporting every decision
/// that differs and failing if any divergence occurs (`RMP-056`, `RMP-064`).
///
/// # Errors
/// Returns [`DifferentialFailure`] when `corpus` is empty or any vector diverges.
pub fn run_differential_replay(
    corpus: &[RecordedTrafficVector],
    envoy_settings: &EnvoyFilterSettings,
    envoy_fault: PlainEnvoyFaultInjection,
) -> Result<ConformanceMatrixReport, DifferentialFailure> {
    evaluate_conformance_matrix(corpus, envoy_settings, envoy_fault, &SUPPORTED_DATA_PLANES)
}

/// Evaluates the full conformance matrix across `claimed_supported` data planes (`RMP-064`).
///
/// Fails if `corpus` is empty, if any vector diverges between the fork and plain Envoy, or if any
/// data plane listed in `claimed_supported` lacks a passing conformance row.
///
/// # Errors
/// Returns [`DifferentialFailure`] on empty corpus, any decision divergence, or any unsupported row.
pub fn evaluate_conformance_matrix(
    corpus: &[RecordedTrafficVector],
    envoy_settings: &EnvoyFilterSettings,
    envoy_fault: PlainEnvoyFaultInjection,
    claimed_supported: &[SupportedDataPlane],
) -> Result<ConformanceMatrixReport, DifferentialFailure> {
    if corpus.is_empty() {
        return Err(DifferentialFailure::EmptyCorpus);
    }

    let mut divergences = Vec::new();
    let mut fork_passed = 0usize;
    let mut envoy_passed = 0usize;

    for vector in corpus {
        let fork_obs = run_fork_dataplane(vector);
        let envoy_obs = run_plain_envoy_dataplane(vector, envoy_settings, envoy_fault);

        // On any forwarded request where backend was reached/answered, upstream MUST receive an exchanged token (`RMP-054`).
        let fork_token_invariant_ok = fork_obs.dispatched_payload_digest.is_none()
            || fork_obs.upstream_received_exchanged_token;
        let envoy_token_invariant_ok = envoy_obs.dispatched_payload_digest.is_none()
            || envoy_obs.upstream_received_exchanged_token;

        let mut differing_fields = diff_observations(&fork_obs, &envoy_obs);
        if !envoy_token_invariant_ok
            && !differing_fields.contains(&DivergenceField::UpstreamReceivedExchangedToken)
        {
            differing_fields.push(DivergenceField::UpstreamReceivedExchangedToken);
        }

        if differing_fields.is_empty() && fork_token_invariant_ok && envoy_token_invariant_ok {
            fork_passed = fork_passed.saturating_add(1);
            envoy_passed = envoy_passed.saturating_add(1);
        } else {
            if fork_token_invariant_ok {
                fork_passed = fork_passed.saturating_add(1);
            }
            divergences.push(DecisionDivergence {
                vector_id: vector.id.clone(),
                protocol: vector.protocol,
                differing_fields,
                fork: fork_obs,
                plain_envoy: envoy_obs,
            });
        }
    }

    let total = corpus.len();
    let rows = vec![
        DataPlaneRow {
            data_plane: SupportedDataPlane::AgentgatewayFork,
            vectors_run: total,
            vectors_passed: fork_passed,
            row_passed: fork_passed == total,
        },
        DataPlaneRow {
            data_plane: SupportedDataPlane::PlainEnvoy,
            vectors_run: total,
            vectors_passed: envoy_passed,
            row_passed: envoy_passed == total && divergences.is_empty(),
        },
    ];

    if !divergences.is_empty() {
        return Err(DifferentialFailure::DivergenceDetected { divergences, rows });
    }

    for &plane in claimed_supported {
        let has_passing = rows
            .iter()
            .any(|r| r.data_plane == plane && r.row_passed && r.vectors_run > 0);
        if !has_passing {
            return Err(DifferentialFailure::UnsupportedWithoutPassingRow(plane));
        }
    }

    Ok(ConformanceMatrixReport {
        total_vectors: total,
        rows,
    })
}
