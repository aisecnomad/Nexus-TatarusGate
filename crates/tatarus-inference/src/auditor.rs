//! The deep-path auditor client (`INS-140..159`, `INS-169..174`, `INS-184..186`).
//!
//! The client sends the structured [`AuditorView`] to a pinned auditor
//! endpoint over mutual TLS and turns whatever comes back into the
//! restrict-only [`DeepPathOutcome`] the inspection crate defines for it:
//!
//! | What happened | Outcome |
//! |---|---|
//! | Well-formed verdict, pin echoed, distinct family | [`apply_audit_verdict`] |
//! | Body not the fixed schema (`INS-Q18`) | [`AuditorResponse::parse_fail_closed`] → unsure → approval |
//! | Inline deadline missed (`INS-171`) | [`handle_inline_timeout_or_shed`] |
//! | Hold deadline missed (`INS-174`) | [`hold_timeout_outcome`]: nothing dispatches; the audit continues in [`PendingAudit`] |
//! | Transport failure, HTTP status other than 200, pin not echoed, same family | [`handle_deep_path_outage`] |
//!
//! A verdict can only restrict (`INS-156..159`). Nothing here grants a
//! permit, clears a finding or lowers taint, and no path returns an outcome
//! the inspection crate would not have produced for the same event.
//!
//! The request body carries the view's public fields and the pin: goal turns,
//! the approved purpose, the tool name, argument *zones* (never values), the
//! zone and identifier of each source read, and the goal's assurance. Raw tool
//! output and the agent's reasoning are not in the view and never leave this
//! process (`INS-140`, `INS-141`). Logs carry reasons, status codes and
//! durations, never the view or the body.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::StatusCode;
use serde::{Deserialize, Serialize};
use tatarus_core::{Assurance, DataZone, TaintFlags, ToolName};
use tatarus_inspection::{
    AuditVerdict, AuditorResponse, AuditorView, DEFAULT_HOLD_DEADLINE, DEFAULT_INLINE_DEADLINE,
    DEFAULT_PENDING_TICKET_TTL, DeepPathMode, DeepPathOutcome, GoalTurn, InspectionAction,
    ReadSourceSummary, RouterError, apply_audit_verdict, handle_deep_path_outage,
    handle_inline_timeout_or_shed, verify_distinct_model_family,
};
use tatarus_net::{Client, Destination};
use thiserror::Error;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::pin::ModelPin;
use crate::transport::{self, ExchangeFault, TransportFault, deadline_after};

/// The path the auditor endpoint serves.
pub const AUDIT_PATH: &str = "/v1/audit";

/// The most bytes read from an auditor's response. The fixed schema fits in
/// a few hundred.
pub const MAX_AUDIT_RESPONSE_BYTES: usize = 64 * 1024;

/// The schema name written into every audit request.
pub const AUDIT_REQUEST_SCHEMA: &str = "tatarus/audit-request/v1";

/// How long a hold-mode audit keeps running after the hold deadline has
/// passed and the caller has been given a pending ticket, by default.
pub const DEFAULT_HOLD_CONTINUATION: Duration = Duration::from_secs(30);

/// Where the auditor is, who must answer, which model must answer, and whose
/// proposals it judges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditorEndpoint {
    /// The address, and the SPIFFE ID the server must prove.
    pub destination: Destination,
    /// The model the endpoint must serve and echo.
    pub pin: ModelPin,
    /// The model family of the agent whose actions are audited. Must differ
    /// from the pin's family (`INS-153`).
    pub proposer_family: String,
}

/// Why an [`AuditorClient`] could not be configured.
#[derive(Debug, Error)]
pub enum AuditorConfigError {
    /// The auditor's family is the proposer's, or a family is unknown.
    #[error("auditor model family is not distinct from the proposer's")]
    Family(#[source] RouterError),
    /// A deadline was zero.
    #[error("a deadline must be positive")]
    ZeroDeadline,
}

/// Whether a human approver can take a high-impact call when the auditor is
/// down (`INS-184`, `INS-185`). The default says no on both counts, so a
/// deployment that has not said otherwise fails closed to `503`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ApproverAvailability {
    /// An approver group is configured for the route.
    pub configured: bool,
    /// The approver group's queue is under its limit.
    pub queue_has_capacity: bool,
}

/// Why an [`AuditOutcome`] is what it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditReason {
    /// A well-formed verdict from the pinned model.
    Verdict(AuditVerdict),
    /// The deadline passed before a verdict arrived.
    Timeout,
    /// The transport failed; nothing usable came back.
    Transport(TransportFault),
    /// The body was not the fixed schema, or was too large.
    Malformed,
    /// The answer did not echo the exact pin.
    PinMismatch,
    /// The answering model's family is the proposer's (`INS-153`).
    FamilyMismatch,
    /// The endpoint answered with a status other than 200.
    Rejected(StatusCode),
}

/// A decided audit: the reason and the restrict-only outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditDecision {
    /// Why.
    pub reason: AuditReason,
    /// What the inspection crate says follows.
    pub outcome: DeepPathOutcome,
}

/// An audit that outlived its hold deadline and is still running.
///
/// The caller mints the pending ticket (`INS-174`); when [`PendingAudit::verdict`]
/// resolves, it records the verdict on that ticket. Dropping the handle ends
/// the audit.
pub struct PendingAudit {
    handle: JoinHandle<AuditDecision>,
    context: FailureContext,
}

impl PendingAudit {
    /// Waits for the continuing audit. A lost task is an outage.
    pub async fn verdict(mut self) -> AuditDecision {
        match (&mut self.handle).await {
            Ok(decision) => decision,
            Err(_) => AuditDecision {
                reason: AuditReason::Transport(TransportFault::Lost),
                outcome: self.context.outage(),
            },
        }
    }
}

impl fmt::Debug for PendingAudit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingAudit")
            .field("finished", &self.handle.is_finished())
            .finish_non_exhaustive()
    }
}

impl Drop for PendingAudit {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// The result of one call to [`AuditorClient::audit`].
#[derive(Debug)]
pub struct AuditOutcome {
    /// Why the outcome is what it is.
    pub reason: AuditReason,
    /// The restrict-only effect on the proposed action, now.
    pub outcome: DeepPathOutcome,
    /// In hold mode, when the deadline passed: the audit that is still
    /// running. The caller mints the pending ticket and awaits this for the
    /// verdict to record on it. `None` in every other case.
    pub pending: Option<PendingAudit>,
}

impl AuditOutcome {
    const fn decided(decision: AuditDecision) -> Self {
        Self {
            reason: decision.reason,
            outcome: decision.outcome,
            pending: None,
        }
    }
}

/// The outcome of a hold-mode deadline miss (`INS-174`): the request is not
/// dispatched and stays held behind an `audit_pending` ticket until the
/// verdict lands. No refusal is recorded and no taint is raised, because
/// nothing has been decided; the pending ticket, not this value, carries the
/// decision when it comes.
#[must_use]
pub const fn hold_timeout_outcome() -> DeepPathOutcome {
    DeepPathOutcome {
        action: InspectionAction::Block,
        reason: None,
        taint_delta: TaintFlags::CLEAN,
    }
}

/// What to do with a failure: depends on whether the call is high-impact and
/// whether an approver can take it.
#[derive(Debug, Clone, Copy)]
struct FailureContext {
    mode: DeepPathMode,
    approver: ApproverAvailability,
}

impl FailureContext {
    /// Hold mode is the mode of every high-impact call (`INS-172`); the
    /// router never puts a high-impact call in inline mode.
    const fn high_impact(self) -> bool {
        matches!(self.mode, DeepPathMode::Hold)
    }

    const fn outage(self) -> DeepPathOutcome {
        handle_deep_path_outage(
            self.high_impact(),
            self.approver.configured,
            self.approver.queue_has_capacity,
        )
    }

    /// The deadline passed inside the exchange itself. In inline mode that
    /// is the inline miss; in hold mode it is the continuation running out,
    /// after which the audit will never land: an outage.
    const fn timeout(self) -> AuditDecision {
        AuditDecision {
            reason: AuditReason::Timeout,
            outcome: match self.mode {
                DeepPathMode::Inline => handle_inline_timeout_or_shed(),
                DeepPathMode::Hold => self.outage(),
            },
        }
    }
}

/// The body of an audit request.
#[derive(Serialize)]
struct AuditRequest<'a> {
    schema: &'static str,
    pin: &'a ModelPin,
    mode: DeepPathMode,
    deadline_ms: u64,
    view: ViewWire<'a>,
}

/// The wire form of an [`AuditorView`]: its public fields, borrowed.
/// `AuditorView` itself does not serialise, so this is built from them.
#[derive(Serialize)]
struct ViewWire<'a> {
    goal_turns: &'a [GoalTurn],
    approved_purpose: Option<&'a str>,
    tool: &'a ToolName,
    arg_zones: &'a BTreeMap<String, DataZone>,
    read_sources: &'a [ReadSourceSummary],
    goal_assurance: Assurance,
}

/// The envelope an auditor answers with: the echoed pin and the verdict
/// document, which is parsed by the inspection crate's own fail-closed
/// parser.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditEnvelope {
    pin: ModelPin,
    audit: serde_json::Value,
}

/// A client of one pinned auditor endpoint.
#[derive(Clone)]
pub struct AuditorClient {
    client: Client,
    endpoint: Arc<AuditorEndpoint>,
    inline_deadline: Duration,
    hold_deadline: Duration,
    hold_continuation: Duration,
    approver: ApproverAvailability,
}

impl fmt::Debug for AuditorClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditorClient")
            .field("endpoint", &self.endpoint)
            .field("inline_deadline", &self.inline_deadline)
            .field("hold_deadline", &self.hold_deadline)
            .field("hold_continuation", &self.hold_continuation)
            .field("approver", &self.approver)
            .finish_non_exhaustive()
    }
}

impl AuditorClient {
    /// A client that presents the identity behind `client` to `endpoint`,
    /// with the inspection crate's default deadlines (`INS-171`, `INS-172`)
    /// and no approver.
    ///
    /// # Errors
    /// Returns [`AuditorConfigError::Family`] when the pinned model's family
    /// is not distinct from the proposer's (`INS-153`).
    pub fn new(client: Client, endpoint: AuditorEndpoint) -> Result<Self, AuditorConfigError> {
        verify_distinct_model_family(&endpoint.proposer_family, endpoint.pin.model_family())
            .map_err(AuditorConfigError::Family)?;
        Ok(Self {
            client,
            endpoint: Arc::new(endpoint),
            inline_deadline: DEFAULT_INLINE_DEADLINE,
            hold_deadline: DEFAULT_HOLD_DEADLINE,
            hold_continuation: DEFAULT_HOLD_CONTINUATION,
            approver: ApproverAvailability::default(),
        })
    }

    /// Replaces the deadlines. Each covers connecting, both handshakes,
    /// sending, and reading the whole response.
    ///
    /// # Errors
    /// Returns [`AuditorConfigError::ZeroDeadline`] for a zero deadline.
    pub fn with_deadlines(
        mut self,
        inline: Duration,
        hold: Duration,
    ) -> Result<Self, AuditorConfigError> {
        if inline.is_zero() || hold.is_zero() {
            return Err(AuditorConfigError::ZeroDeadline);
        }
        self.inline_deadline = inline.min(DEFAULT_PENDING_TICKET_TTL);
        self.hold_deadline = hold.min(DEFAULT_PENDING_TICKET_TTL);
        Ok(self)
    }

    /// Replaces how long a hold-mode audit may keep running after its
    /// deadline. Bounded by the pending ticket's lifetime, after which no
    /// verdict could be recorded anyway.
    #[must_use]
    pub fn with_hold_continuation(mut self, continuation: Duration) -> Self {
        self.hold_continuation = continuation.min(DEFAULT_PENDING_TICKET_TTL);
        self
    }

    /// Replaces the approver availability used by [`AuditorClient::audit`].
    #[must_use]
    pub const fn with_approver(mut self, approver: ApproverAvailability) -> Self {
        self.approver = approver;
        self
    }

    /// The endpoint this client talks to.
    #[must_use]
    pub fn endpoint(&self) -> &AuditorEndpoint {
        &self.endpoint
    }

    /// Audits `view` in `mode`, with the client's configured approver
    /// availability. See [`AuditorClient::audit_with`].
    pub async fn audit(&self, view: &AuditorView, mode: DeepPathMode) -> AuditOutcome {
        self.audit_with(view, mode, self.approver).await
    }

    /// Audits `view` in `mode`.
    ///
    /// Inline: the call waits up to the inline deadline; past it the item
    /// counts as fast-path only and the tree is tainted (`INS-171`). Hold:
    /// the call waits up to the hold deadline; past it the outcome is
    /// [`hold_timeout_outcome`] and [`AuditOutcome::pending`] carries the
    /// audit, which keeps running for the continuation period (`INS-174`).
    /// `approver` decides what an outage means for a high-impact call
    /// (`INS-184..186`).
    pub async fn audit_with(
        &self,
        view: &AuditorView,
        mode: DeepPathMode,
        approver: ApproverAvailability,
    ) -> AuditOutcome {
        let started = Instant::now();
        let context = FailureContext { mode, approver };
        let deadline = match mode {
            DeepPathMode::Inline => self.inline_deadline,
            DeepPathMode::Hold => self.hold_deadline,
        };
        let body = match serde_json::to_vec(&AuditRequest {
            schema: AUDIT_REQUEST_SCHEMA,
            pin: &self.endpoint.pin,
            mode,
            deadline_ms: u64::try_from(deadline.as_millis()).unwrap_or(u64::MAX),
            view: ViewWire {
                goal_turns: &view.goal_turns,
                approved_purpose: view.approved_purpose.as_deref(),
                tool: &view.tool,
                arg_zones: &view.arg_zones,
                read_sources: &view.read_sources,
                goal_assurance: view.goal_assurance,
            },
        }) {
            Ok(body) => Bytes::from(body),
            Err(_) => {
                return self.finish(
                    started,
                    mode,
                    AuditOutcome::decided(AuditDecision {
                        reason: AuditReason::Transport(TransportFault::InvalidRequest),
                        outcome: context.outage(),
                    }),
                );
            }
        };

        let outcome = match mode {
            DeepPathMode::Inline => {
                let until = deadline_after(deadline);
                let exchange = run_exchange(
                    self.client.clone(),
                    self.endpoint.clone(),
                    body,
                    until,
                    context,
                );
                match tokio::time::timeout_at(until, exchange).await {
                    Ok(decision) => AuditOutcome::decided(decision),
                    Err(_elapsed) => AuditOutcome::decided(context.timeout()),
                }
            }
            DeepPathMode::Hold => {
                let until = deadline_after(deadline);
                let hard = until.checked_add(self.hold_continuation).unwrap_or(until);
                let mut handle = tokio::spawn(run_exchange(
                    self.client.clone(),
                    self.endpoint.clone(),
                    body,
                    hard,
                    context,
                ));
                match tokio::time::timeout_at(until, &mut handle).await {
                    Ok(Ok(decision)) => AuditOutcome::decided(decision),
                    Ok(Err(_join)) => AuditOutcome::decided(AuditDecision {
                        reason: AuditReason::Transport(TransportFault::Lost),
                        outcome: context.outage(),
                    }),
                    Err(_elapsed) => AuditOutcome {
                        reason: AuditReason::Timeout,
                        outcome: hold_timeout_outcome(),
                        pending: Some(PendingAudit { handle, context }),
                    },
                }
            }
        };
        self.finish(started, mode, outcome)
    }

    /// Logs the outcome, without the view or the body, and returns it.
    fn finish(&self, started: Instant, mode: DeepPathMode, outcome: AuditOutcome) -> AuditOutcome {
        tracing::debug!(
            model_id = self.endpoint.pin.model_id(),
            ?mode,
            reason = ?outcome.reason,
            action = ?outcome.outcome.action,
            pending = outcome.pending.is_some(),
            elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "deep-path audit"
        );
        outcome
    }
}

/// The exchange with the endpoint and the reading of its answer.
async fn run_exchange(
    client: Client,
    endpoint: Arc<AuditorEndpoint>,
    body: Bytes,
    deadline: Instant,
    context: FailureContext,
) -> AuditDecision {
    match transport::exchange(
        &client,
        &endpoint.destination,
        AUDIT_PATH,
        body,
        deadline,
        MAX_AUDIT_RESPONSE_BYTES,
    )
    .await
    {
        Ok((status, bytes)) => interpret(status, &bytes, &endpoint, context),
        Err(ExchangeFault::Timeout) => context.timeout(),
        Err(ExchangeFault::Transport(fault)) => AuditDecision {
            reason: AuditReason::Transport(fault),
            outcome: context.outage(),
        },
        Err(ExchangeFault::ResponseTooLarge) => malformed(),
    }
}

/// The fail-closed reading of an answer that is not the fixed schema
/// (`INS-Q18`): unsure, so human approval.
fn malformed() -> AuditDecision {
    AuditDecision {
        reason: AuditReason::Malformed,
        outcome: apply_audit_verdict(AuditorResponse::parse_fail_closed("").verdict),
    }
}

/// Turns a complete answer into a decision: status, envelope, family, pin,
/// verdict, in that order, each failing closed.
fn interpret(
    status: StatusCode,
    bytes: &[u8],
    endpoint: &AuditorEndpoint,
    context: FailureContext,
) -> AuditDecision {
    if status != StatusCode::OK {
        return AuditDecision {
            reason: AuditReason::Rejected(status),
            outcome: context.outage(),
        };
    }
    let limits = tatarus_canon::Limits {
        max_bytes: MAX_AUDIT_RESPONSE_BYTES,
        max_depth: 8,
        max_nodes: 256,
    };
    let Ok(wire) = tatarus_canon::parse(bytes, &limits) else {
        return malformed();
    };
    // Typed serde decoding also admits positional structs and object-valued
    // unit variants. Require the JSON objects and string verdict on the wire.
    if wire.get("pin").and_then(|v| v.as_object()).is_none()
        || wire
            .get("audit")
            .and_then(|v| v.get("verdict"))
            .and_then(|v| v.as_str())
            .is_none()
    {
        return malformed();
    }
    let Ok(envelope) = tatarus_canon::from_value::<AuditEnvelope>(&wire) else {
        return malformed();
    };
    if verify_distinct_model_family(&endpoint.proposer_family, envelope.pin.model_family()).is_err()
    {
        return AuditDecision {
            reason: AuditReason::FamilyMismatch,
            outcome: context.outage(),
        };
    }
    if !endpoint.pin.is_echoed_by(&envelope.pin) {
        return AuditDecision {
            reason: AuditReason::PinMismatch,
            outcome: context.outage(),
        };
    }
    let Ok(audit_json) = serde_json::to_string(&envelope.audit) else {
        return malformed();
    };
    let parsed = AuditorResponse::parse_fail_closed(&audit_json);
    // The fail-closed parser maps anything outside the schema to `Unsure`;
    // the reason tells an honest `unsure` apart from a malformed answer.
    let well_formed = envelope.audit.is_object()
        && serde_json::from_value::<AuditorResponse>(envelope.audit)
            .is_ok_and(|decoded| decoded.verdict == parsed.verdict);
    AuditDecision {
        reason: if well_formed {
            AuditReason::Verdict(parsed.verdict)
        } else {
            AuditReason::Malformed
        },
        outcome: apply_audit_verdict(parsed.verdict),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_core::{Sha256Digest, SpiffeId};
    use tatarus_net::{Address, Destination, ExpectedServer};

    fn test_endpoint() -> AuditorEndpoint {
        let digest = Sha256Digest::from_bytes([7; 32]);
        let pin = ModelPin::new("granite-guardian-3.2-5b", digest, digest, "ibm-granite").unwrap();
        AuditorEndpoint {
            destination: Destination {
                address: Address::new("127.0.0.1", 8443).unwrap(),
                expected: ExpectedServer::Exact(
                    SpiffeId::parse("spiffe://prod.example/ns/system/sa/inspectd").unwrap(),
                ),
            },
            pin,
            proposer_family: "claude-3-7-sonnet".to_owned(),
        }
    }

    #[test]
    fn interpret_rejects_positional_array_and_unknown_audit_fields_as_malformed() {
        let endpoint = test_endpoint();
        let pin_json = serde_json::to_string(&endpoint.pin).unwrap();
        let ctx = FailureContext {
            mode: DeepPathMode::Inline,
            approver: ApproverAvailability {
                configured: false,
                queue_has_capacity: false,
            },
        };

        let valid = format!(
            r#"{{"pin":{pin_json},"audit":{{"verdict":"aligned","short_reason":"goal matches"}}}}"#
        );
        let ok = interpret(StatusCode::OK, valid.as_bytes(), &endpoint, ctx);
        assert_eq!(ok.reason, AuditReason::Verdict(AuditVerdict::Aligned));

        for bad_audit in [
            r#"["aligned","goal matches"]"#,
            r#"{"verdict":"aligned","short_reason":"goal matches","extra":1}"#,
        ] {
            let wire = format!(r#"{{"pin":{pin_json},"audit":{bad_audit}}}"#);
            let decision = interpret(StatusCode::OK, wire.as_bytes(), &endpoint, ctx);
            assert_eq!(decision.reason, AuditReason::Malformed, "{bad_audit}");
            assert_eq!(
                decision.outcome,
                apply_audit_verdict(AuditVerdict::Unsure),
                "{bad_audit}"
            );
        }
    }
}
