//! The deep path: `/v1/audit`, served through the admission queue of
//! `tatarus-inspection` and, when one is configured, a pinned upstream
//! auditor model.
//!
//! # Admission
//!
//! Every request is submitted to one [`AuditQueue`] under the caller's tenant,
//! with a ticket minted for it and the shares the configuration gives the
//! tenant ([`AdmissionShares`]). Hold-mode requests, the mode of every
//! high-impact call, are admitted in the high-impact pool; inline requests in
//! the other pool. The tainted pool is configured because the queue requires
//! it, and stays idle: the request does not carry the tree's taint, so this
//! service cannot honestly place anything in it. The queue sheds an inline
//! request whose answer would miss its deadline and refuses a tenant over its
//! limit; both are `503`.
//!
//! A worker takes a private [`Assignment`] from its pool, resolves the
//! retained request by the ticket the assignment names, asks the upstream, and
//! hands the raw verdict back through [`AuditQueue::finish`], which records it
//! on the ticket and judges an inline answer that arrived after its deadline
//! as late. A late answer is `504`, never a verdict. Nothing here redeems a
//! ticket: this service dispatches nothing.
//!
//! # What the upstream's answer becomes
//!
//! The two endpoints may name the same auditor differently. Their pins must
//! agree on the weights, prompt template and family, and each hop checks
//! the full pin including its local identifier.
//!
//! | Upstream | Answer to the caller |
//! |---|---|
//! | `200`, the envelope, a family distinct from the proposer's, the upstream's pin echoed | The verdict, under the served pin |
//! | `200`, a body outside the fixed schema (`INS-Q18`) | `unsure`, under the served pin, so the caller takes the approval path |
//! | Any other status, a transport failure, a pin not echoed, the proposer's family | `502` |
//! | No answer before the budget ran out | `504` |
//!
//! With no upstream configured every admitted request is answered `unsure`:
//! never `aligned`, which only a model of a distinct family may say.
//!
//! The upstream is given the caller's deadline less a safety margin, and in
//! hold mode the continuation the client keeps the exchange open for as well,
//! bounded by the pending ticket's lifetime.
//!
//! # What bounds a worker
//!
//! The queue never preempts: a worker that has taken an assignment keeps its
//! slot until it hands the answer back, and a tenant's reserved share is only
//! as good as how soon a slot comes free. Two ceilings, both configured, keep
//! that time short whatever a caller asks for:
//!
//! - [`DeepPathConfig::max_deadline`] refuses a request whose `deadline_ms`
//!   is longer, as `bad_deadline`, before it is admitted. Without it a caller
//!   could ask for the whole lifetime of a pending ticket and make every
//!   worker wait that long on a stalled upstream.
//! - [`DeepPathConfig::max_upstream_call`] caps one exchange with the
//!   upstream, whatever deadline the request carried and however long its
//!   ticket lives. It is the bound on the time a worker is held.
//!
//! # What is retained, and until when
//!
//! The parsed request waits in a map until a worker takes it. The handler
//! that put it there removes it when it ends, however it ends, including when
//! the framework drops the handler while the job is still queued, so a request
//! nobody is waiting for is never kept for a worker that may never come.
//!
//! Logs carry the tenant, the mode, the reason and durations. Never the view
//! or the upstream's body.

use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU16;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http::header::{ACCEPT, CONTENT_TYPE};
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::Full;
use tatarus_core::{
    ActionClass, ActionClasses, Clock, Namespace, TaintFlags, TaintView, TicketId, Txn,
};
use tatarus_crypto::random::random_array;
use tatarus_inference::{AUDIT_PATH, AUDIT_REQUEST_SCHEMA, MAX_AUDIT_RESPONSE_BYTES, ModelPin};
use tatarus_inspection::admission::{
    Admission, Assignment, AuditQueue, Capacity, Pool, Share, Unavailable,
};
use tatarus_inspection::{
    AuditVerdict, AuditorResponse, DEFAULT_PENDING_TICKET_TTL, DeepPathMode, DeepPathOutcome,
    PendingAuditTicket, RouteInspectionConfig, RouterError, RouterMode, RoutingInput,
    apply_audit_verdict, verify_distinct_model_family,
};
use tatarus_net::{
    AfterSendError, BodyError, Client, ClientError, Destination, read_limited_within,
};
use thiserror::Error;
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::wire::{AuditRequest, UpstreamEnvelope, UpstreamRequest};

/// The default safety margin taken off the caller's deadline before the
/// upstream is asked, so that the answer is back before the caller gives up.
pub const DEFAULT_UPSTREAM_MARGIN: Duration = Duration::from_millis(100);

/// How long, by default, a hold-mode audit may keep running after the
/// caller's hold deadline: the client's own default continuation.
pub const DEFAULT_HOLD_CONTINUATION: Duration = tatarus_inference::DEFAULT_HOLD_CONTINUATION;

/// The default ceiling on the `deadline_ms` a request may carry. The client's
/// own defaults are 1 and 2 seconds.
pub const DEFAULT_MAX_DEADLINE: Duration = Duration::from_secs(10);

/// The default ceiling on one exchange with the upstream auditor, whatever the
/// request's deadline.
pub const DEFAULT_MAX_UPSTREAM_CALL: Duration = Duration::from_secs(10);

/// The short reason of the `unsure` answered when no upstream is configured.
pub const NO_UPSTREAM_REASON: &str = "no auditor model is configured";

/// How often an idle worker looks at its pool without being woken.
const WORKER_POLL: Duration = Duration::from_millis(25);

/// One tenant's share of a pool, as `tatarus_inspection::admission::Share`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantShare {
    /// Concurrent audits guaranteed when the tenant has work ready.
    pub reserved: NonZeroU16,
    /// Relative weight for surplus worker time.
    pub weight: NonZeroU16,
    /// Most outstanding audits, queued and running.
    pub limit: NonZeroU16,
}

/// The capacity of each pool and the tenants' shares in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionShares {
    /// Workers per pool.
    pub workers: NonZeroU16,
    /// A conservative estimate of one audit end to end: inference,
    /// serialisation and transport. The queue sheds from it.
    pub service_time: Duration,
    /// The tenants and their shares. Every audit caller's tenant must be here.
    pub tenants: BTreeMap<Namespace, TenantShare>,
}

impl AdmissionShares {
    /// Whether the queue accepts these shares: non-empty, a positive service
    /// time, reservations within the workers, limits at or above reservations,
    /// and the limits together within the pending-ticket capacity.
    ///
    /// # Errors
    /// Returns [`Unavailable`] when the queue would.
    pub fn validate(&self) -> Result<(), Unavailable> {
        AuditQueue::new(pools(self)).map(|_queue| ())
    }
}

/// What the deep path serves and how it admits.
#[derive(Debug, Clone)]
pub struct DeepPathConfig {
    /// The pin this service answers under.
    pub pin: ModelPin,
    /// The model family of the agents whose actions are audited. Must be
    /// distinct from the served pin's and the upstream's (`INS-153`).
    pub proposer_family: String,
    /// Admission capacity and shares.
    pub admission: AdmissionShares,
    /// The safety margin taken off the caller's deadline for the upstream.
    pub upstream_margin: Duration,
    /// How long a hold-mode audit may run past the caller's hold deadline.
    pub hold_continuation: Duration,
    /// The longest `deadline_ms` a request may carry. A longer one is refused
    /// as `bad_deadline` before it is admitted, and so is one longer than a
    /// pending ticket lives, whatever this says. Zero refuses every request.
    pub max_deadline: Duration,
    /// The longest one exchange with the upstream may run, whatever deadline
    /// the request carried and however long its ticket lives. This is what
    /// bounds the time a worker is held. Zero ends every exchange before it
    /// starts.
    pub max_upstream_call: Duration,
}

/// The upstream auditor model: where it is, who must answer, which model.
pub struct UpstreamAuditor {
    /// The mutual-TLS client, presenting this service's identity.
    pub client: Client,
    /// The address, and the SPIFFE ID the upstream must prove.
    pub destination: Destination,
    /// The pin the upstream must echo.
    pub pin: ModelPin,
}

impl fmt::Debug for UpstreamAuditor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamAuditor")
            .field("destination", &self.destination)
            .field("pin", &self.pin)
            .finish_non_exhaustive()
    }
}

/// Why the deep path could not be configured.
#[derive(Debug, Error)]
pub enum DeepPathError {
    /// The served pin's family is the proposer's, or unknown.
    #[error("the served auditor's model family is not distinct from the proposer's")]
    ServedFamily(#[source] RouterError),
    /// The upstream pin's family is the proposer's, or unknown.
    #[error("the upstream auditor's model family is not distinct from the proposer's")]
    UpstreamFamily(#[source] RouterError),
    /// The upstream runs a different model from the one the caller selected.
    #[error("upstream_auditor.pin must match model_pin in weights, prompt template and family")]
    UpstreamModelMismatch,
    /// The shares cannot be served: no tenant, a zero service time, a
    /// reservation over the workers, a limit under its reservation, or the
    /// limits together over the pending-ticket capacity.
    #[error("the admission shares cannot be served")]
    Admission(#[source] Unavailable),
}

/// Only the deployment's local name for the auditor may differ between hops.
pub(crate) fn check_upstream_model(
    served: &ModelPin,
    upstream: &ModelPin,
) -> Result<(), DeepPathError> {
    if served.weights_digest() != upstream.weights_digest()
        || served.prompt_template_digest() != upstream.prompt_template_digest()
        || served.model_family() != upstream.model_family()
    {
        return Err(DeepPathError::UpstreamModelMismatch);
    }
    Ok(())
}

/// Why an audit request got no verdict. The client reads every one of these
/// as an outage and applies the deep-path outage rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AuditRefusal {
    /// The schema name is not the audit request's.
    #[error("the request is not an audit-request document")]
    WrongSchema,
    /// The pin in the request is not the one this service serves.
    #[error("the request names a model pin this service does not serve")]
    PinMismatch,
    /// The deadline is zero, longer than the service allows, or longer than a
    /// pending ticket lives.
    #[error("the deadline is zero or longer than this service allows")]
    BadDeadline,
    /// The queue shed the request: the tenant's lane is full or the answer
    /// would miss the deadline.
    #[error("the audit was shed at admission")]
    Shed,
    /// The queue refused, or the worker could not complete the assignment.
    #[error("the audit could not be admitted or completed")]
    Unavailable,
    /// No answer before the deadline.
    #[error("the audit did not complete before the deadline")]
    Timeout,
    /// The upstream answered with another status, another pin, the
    /// proposer's family, or not at all.
    #[error("the upstream auditor gave no usable answer")]
    UpstreamOutage,
}

impl AuditRefusal {
    /// The status the refusal is answered with.
    #[must_use]
    pub const fn status(self) -> StatusCode {
        match self {
            Self::WrongSchema | Self::BadDeadline => StatusCode::BAD_REQUEST,
            Self::PinMismatch => StatusCode::CONFLICT,
            Self::Shed | Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::Timeout => StatusCode::GATEWAY_TIMEOUT,
            Self::UpstreamOutage => StatusCode::BAD_GATEWAY,
        }
    }

    /// The fixed code written into the error body.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::WrongSchema => "wrong_schema",
            Self::PinMismatch => "pin_mismatch",
            Self::BadDeadline => "bad_deadline",
            Self::Shed => "shed",
            Self::Unavailable => "unavailable",
            Self::Timeout => "deadline",
            Self::UpstreamOutage => "upstream_outage",
        }
    }
}

/// An admitted request waiting for a worker: the request, the point past
/// which nobody waits for it, and the caller's reply channel.
struct Pending {
    request: AuditRequest,
    hard_deadline: Instant,
    reply: oneshot::Sender<Result<AuditorResponse, AuditRefusal>>,
}

/// A cancelled handler cannot rely on a worker to collect its request:
/// the queue can expire a ticket before assigning it to anyone.
struct PendingGuard<'a> {
    pending: &'a Mutex<BTreeMap<TicketId, Pending>>,
    ticket_id: TicketId,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        // A worker that already took the request owns it until completion.
        lock(self.pending).remove(&self.ticket_id);
    }
}

/// The deep-path auditor: the queue, its workers' wake-ups, and the upstream.
pub struct DeepPath {
    clock: Arc<dyn Clock>,
    pin: ModelPin,
    proposer_family: String,
    upstream: Option<UpstreamAuditor>,
    upstream_margin: Duration,
    hold_continuation: Duration,
    max_deadline: Duration,
    max_upstream_call: Duration,
    workers: NonZeroU16,
    queue: Mutex<AuditQueue>,
    pending: Mutex<BTreeMap<TicketId, Pending>>,
    wake_high_impact: Notify,
    wake_other: Notify,
}

impl fmt::Debug for DeepPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeepPath")
            .field("pin", &self.pin)
            .field("proposer_family", &self.proposer_family)
            .field("upstream", &self.upstream)
            .field("workers", &self.workers)
            .finish_non_exhaustive()
    }
}

/// The workers of a [`DeepPath`]. Dropping it stops them.
#[derive(Debug)]
pub struct WorkerPool {
    handles: Vec<JoinHandle<()>>,
}

impl Drop for WorkerPool {
    fn drop(&mut self) {
        for handle in &self.handles {
            handle.abort();
        }
    }
}

impl DeepPath {
    /// A deep path that serves `config.pin`, admits by `config.admission`
    /// and asks `upstream` when one is given.
    ///
    /// # Errors
    /// Returns [`DeepPathError`] when the served or the upstream pin's family
    /// is not distinct from the proposer's (`INS-153`), the pins identify
    /// different auditor models, or the shares cannot be served.
    pub fn new(
        config: DeepPathConfig,
        upstream: Option<UpstreamAuditor>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, DeepPathError> {
        verify_distinct_model_family(&config.proposer_family, config.pin.model_family())
            .map_err(DeepPathError::ServedFamily)?;
        if let Some(upstream) = &upstream {
            verify_distinct_model_family(&config.proposer_family, upstream.pin.model_family())
                .map_err(DeepPathError::UpstreamFamily)?;
            check_upstream_model(&config.pin, &upstream.pin)?;
        }
        let queue = AuditQueue::new(pools(&config.admission)).map_err(DeepPathError::Admission)?;
        Ok(Self {
            clock,
            pin: config.pin,
            proposer_family: config.proposer_family,
            upstream,
            upstream_margin: config.upstream_margin,
            hold_continuation: config.hold_continuation,
            max_deadline: config.max_deadline.min(DEFAULT_PENDING_TICKET_TTL),
            max_upstream_call: config.max_upstream_call,
            workers: config.admission.workers,
            queue: Mutex::new(queue),
            pending: Mutex::new(BTreeMap::new()),
            wake_high_impact: Notify::new(),
            wake_other: Notify::new(),
        })
    }

    /// The served model pin.
    #[must_use]
    pub const fn pin(&self) -> &ModelPin {
        &self.pin
    }

    /// Whether an upstream auditor is configured.
    #[must_use]
    pub const fn has_upstream(&self) -> bool {
        self.upstream.is_some()
    }

    /// How many admitted requests are held in memory for a worker. A request
    /// leaves when a worker takes it and when the handler that admitted it
    /// ends, however it ends, so no request waits here for a handler that is
    /// gone.
    #[must_use]
    pub fn waiting_requests(&self) -> usize {
        lock(&self.pending).len()
    }

    /// Starts the workers of the high-impact and the other pool, as many per
    /// pool as the shares say. Must be called inside a Tokio runtime.
    #[must_use]
    pub fn spawn_workers(self: &Arc<Self>) -> WorkerPool {
        let mut handles = Vec::new();
        for pool in [Pool::HighImpact, Pool::Other] {
            for _ in 0..self.workers.get() {
                handles.push(tokio::spawn(Arc::clone(self).work(pool)));
            }
        }
        WorkerPool { handles }
    }

    /// Audits `request` for `tenant`: admission, a worker, the upstream or
    /// `unsure`, and the queue's own judgement of the answer.
    ///
    /// # Errors
    /// Returns [`AuditRefusal`] for everything that is not a verdict.
    pub async fn audit(
        &self,
        tenant: &Namespace,
        request: AuditRequest,
    ) -> Result<AuditorResponse, AuditRefusal> {
        let started = Instant::now();
        let mode = request.mode;
        let outcome = self.admit_and_wait(tenant, request).await;
        tracing::debug!(
            tenant = tenant.as_str(),
            ?mode,
            outcome = ?outcome.as_ref().map(|audit| audit.verdict),
            elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "deep-path audit served"
        );
        outcome
    }

    async fn admit_and_wait(
        &self,
        tenant: &Namespace,
        request: AuditRequest,
    ) -> Result<AuditorResponse, AuditRefusal> {
        if request.schema != AUDIT_REQUEST_SCHEMA {
            return Err(AuditRefusal::WrongSchema);
        }
        if !self.pin.is_echoed_by(&request.pin) {
            return Err(AuditRefusal::PinMismatch);
        }
        // The caller chooses the deadline and the deadline decides how long a
        // worker may be held and how long the job may queue, so it is bounded
        // here, before anything is retained for it.
        let deadline = Duration::from_millis(request.deadline_ms);
        if deadline.is_zero() || deadline > self.max_deadline {
            return Err(AuditRefusal::BadDeadline);
        }
        let mode = request.mode;
        let ttl = match mode {
            DeepPathMode::Inline => deadline,
            DeepPathMode::Hold => deadline
                .saturating_add(self.hold_continuation)
                .min(DEFAULT_PENDING_TICKET_TTL),
        };
        let ticket_id =
            TicketId::from_random(random_array().map_err(|_| AuditRefusal::Unavailable)?);
        let txn = Txn::from_random(random_array().map_err(|_| AuditRefusal::Unavailable)?);
        // The ticket retains no bytes. The handler owns the pending entry
        // until a worker takes it, even if the transport cancels the handler.
        let ticket =
            PendingAuditTicket::mint(ticket_id.clone(), txn, Vec::new(), self.clock.now(), ttl)
                .map_err(|_| AuditRefusal::Unavailable)?;
        let config = route_config(mode, deadline)?;
        let input = routing_input(mode);
        let now = Instant::now();
        let hard_deadline = now.checked_add(ttl).unwrap_or(now);
        let (reply, answer) = oneshot::channel();
        lock(&self.pending).insert(
            ticket_id.clone(),
            Pending {
                request,
                hard_deadline,
                reply,
            },
        );
        let _guard = PendingGuard {
            pending: &self.pending,
            ticket_id,
        };
        let admission =
            lock(&self.queue).submit(self.clock.as_ref(), tenant, &config, &input, ticket);
        let refusal = match admission {
            Ok(Admission::Wait(_, _) | Admission::Pending) => None,
            Ok(Admission::Shed(_)) => Some(AuditRefusal::Shed),
            Ok(Admission::FastPath) | Err(Unavailable) => Some(AuditRefusal::Unavailable),
        };
        if let Some(refusal) = refusal {
            return Err(refusal);
        }
        self.wake(pool_for(mode)).notify_one();
        match tokio::time::timeout_at(hard_deadline, answer).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_dropped)) => Err(AuditRefusal::Unavailable),
            Err(_elapsed) => Err(AuditRefusal::Timeout),
        }
    }

    /// One worker: takes assignments from `pool` until aborted.
    async fn work(self: Arc<Self>, pool: Pool) {
        loop {
            let taken = lock(&self.queue).take(self.clock.as_ref(), pool);
            match taken {
                Ok(Some(job)) => self.run(job).await,
                Ok(None) => self.idle(pool).await,
                Err(Unavailable) => {
                    tracing::debug!(?pool, "the audit queue handed out no work; retrying");
                    self.idle(pool).await;
                }
            }
        }
    }

    async fn idle(&self, pool: Pool) {
        tokio::select! {
            () = self.wake(pool).notified() => {}
            () = tokio::time::sleep(WORKER_POLL) => {}
        }
    }

    const fn wake(&self, pool: Pool) -> &Notify {
        match pool {
            Pool::HighImpact | Pool::Tainted => &self.wake_high_impact,
            Pool::Other => &self.wake_other,
        }
    }

    /// Serves one assignment and releases it, whatever happens.
    async fn run(&self, job: Assignment) {
        let ticket_id = job.binding().1.clone();
        let Some(pending) = lock(&self.pending).remove(&ticket_id) else {
            // The caller gave up before a worker got here. Release the slot;
            // the ticket records `unsure`, never an answer nobody gave.
            if self.finish(job, None).is_err() {
                tracing::debug!("an abandoned assignment could not be finished");
            }
            return;
        };
        if pending.reply.is_closed() {
            if self.finish(job, None).is_err() {
                tracing::debug!("an abandoned assignment could not be finished");
            }
            return;
        }
        let answer = match &self.upstream {
            None => Ok(AuditorResponse {
                verdict: AuditVerdict::Unsure,
                short_reason: NO_UPSTREAM_REASON.to_owned(),
            }),
            Some(upstream) => self.ask_upstream(upstream, &pending).await,
        };
        let recorded = self.finish(job, answer.as_ref().ok());
        let outcome = match (answer, recorded) {
            (Ok(audit), Ok(outcome)) if outcome == apply_audit_verdict(audit.verdict) => Ok(audit),
            // The queue judged an inline answer late: it is not a verdict.
            (Ok(_), Ok(_)) => Err(AuditRefusal::Timeout),
            (Ok(_), Err(Unavailable)) => Err(AuditRefusal::Unavailable),
            (Err(refusal), Ok(_) | Err(Unavailable)) => Err(refusal),
        };
        if pending.reply.send(outcome).is_err() {
            tracing::debug!("the caller of an audit went away before the answer");
        }
    }

    /// Hands the assignment back to the queue with the raw verdict document,
    /// or with nothing, which the queue reads as `unsure`.
    fn finish(
        &self,
        job: Assignment,
        audit: Option<&AuditorResponse>,
    ) -> Result<DeepPathOutcome, Unavailable> {
        let text = audit
            .and_then(|audit| serde_json::to_string(audit).ok())
            .unwrap_or_default();
        lock(&self.queue).finish(self.clock.as_ref(), job, &text)
    }

    /// Asks the upstream within what is left of the budget, less the margin,
    /// and never for longer than `max_upstream_call`.
    async fn ask_upstream(
        &self,
        upstream: &UpstreamAuditor,
        pending: &Pending,
    ) -> Result<AuditorResponse, AuditRefusal> {
        let now = Instant::now();
        let budget = pending
            .hard_deadline
            .saturating_duration_since(now)
            .saturating_sub(self.upstream_margin)
            .min(self.max_upstream_call);
        if budget.is_zero() {
            return Err(AuditRefusal::Timeout);
        }
        let deadline = now.checked_add(budget).unwrap_or(now);
        let body = serde_json::to_vec(&UpstreamRequest {
            schema: AUDIT_REQUEST_SCHEMA,
            pin: &upstream.pin,
            mode: pending.request.mode,
            deadline_ms: u64::try_from(budget.as_millis()).unwrap_or(u64::MAX),
            view: &pending.request.view,
        })
        .map_err(|_| AuditRefusal::UpstreamOutage)?;
        match exchange(
            &upstream.client,
            &upstream.destination,
            Bytes::from(body),
            deadline,
        )
        .await
        {
            Ok((status, bytes)) => self.interpret(upstream, status, &bytes),
            Err(Fault::Timeout) => Err(AuditRefusal::Timeout),
            Err(Fault::Transport) => {
                tracing::warn!(
                    model_id = upstream.pin.model_id(),
                    "upstream auditor transport failed"
                );
                Err(AuditRefusal::UpstreamOutage)
            }
            Err(Fault::ResponseTooLarge) => Ok(unsure_malformed()),
        }
    }

    /// Reads the upstream's answer as the client would: status, envelope,
    /// family, pin, verdict, in that order, each failing closed.
    fn interpret(
        &self,
        upstream: &UpstreamAuditor,
        status: StatusCode,
        bytes: &[u8],
    ) -> Result<AuditorResponse, AuditRefusal> {
        if status != StatusCode::OK {
            tracing::warn!(
                model_id = upstream.pin.model_id(),
                status = status.as_u16(),
                "upstream auditor answered with a status other than 200"
            );
            return Err(AuditRefusal::UpstreamOutage);
        }
        let limits = tatarus_canon::Limits {
            max_bytes: MAX_AUDIT_RESPONSE_BYTES,
            max_depth: 8,
            max_nodes: 256,
        };
        // Read as the client reads this service: the pin must be an object
        // and the verdict a string on the wire, so that a positional struct
        // or an object-valued unit variant is never taken for a verdict.
        let Ok(wire) = tatarus_canon::parse(bytes, &limits) else {
            tracing::info!(
                model_id = upstream.pin.model_id(),
                "upstream auditor answer is not JSON within the limits; read as unsure"
            );
            return Ok(unsure_malformed());
        };
        let shaped = wire.get("pin").and_then(|v| v.as_object()).is_some()
            && wire
                .get("audit")
                .and_then(|v| v.get("verdict"))
                .and_then(|v| v.as_str())
                .is_some();
        let envelope = if shaped {
            tatarus_canon::from_value::<UpstreamEnvelope>(&wire).ok()
        } else {
            None
        };
        let Some(envelope) = envelope else {
            tracing::info!(
                model_id = upstream.pin.model_id(),
                "upstream auditor answer is not the envelope; read as unsure"
            );
            return Ok(unsure_malformed());
        };
        if verify_distinct_model_family(&self.proposer_family, envelope.pin.model_family()).is_err()
        {
            tracing::warn!(
                model_id = upstream.pin.model_id(),
                "upstream auditor answered as the proposer's model family"
            );
            return Err(AuditRefusal::UpstreamOutage);
        }
        if !upstream.pin.is_echoed_by(&envelope.pin) {
            tracing::warn!(
                model_id = upstream.pin.model_id(),
                "upstream auditor did not echo its pin"
            );
            return Err(AuditRefusal::UpstreamOutage);
        }
        let Ok(audit) = serde_json::to_string(&envelope.audit) else {
            return Ok(unsure_malformed());
        };
        Ok(AuditorResponse::parse_fail_closed(&audit))
    }
}

/// The fail-closed reading of an answer outside the fixed schema (`INS-Q18`).
fn unsure_malformed() -> AuditorResponse {
    AuditorResponse::parse_fail_closed("")
}

/// The pool a request is admitted in, by its mode.
const fn pool_for(mode: DeepPathMode) -> Pool {
    match mode {
        DeepPathMode::Inline => Pool::Other,
        DeepPathMode::Hold => Pool::HighImpact,
    }
}

/// The action classes that make the router place a request in its pool:
/// every high-impact class for hold mode, an ordinary record otherwise.
fn classes_for(mode: DeepPathMode) -> ActionClasses {
    match mode {
        DeepPathMode::Inline => ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
        DeepPathMode::Hold => ActionClasses::most_dangerous(),
    }
}

/// A route that always escalates, in the request's mode, with the request's
/// deadline.
fn route_config(
    mode: DeepPathMode,
    deadline: Duration,
) -> Result<RouteInspectionConfig, AuditRefusal> {
    let mut config =
        RouteInspectionConfig::new(RouterMode::DeepAlways, Some(mode), classes_for(mode))
            .map_err(|_| AuditRefusal::Unavailable)?;
    config.inline_deadline = deadline;
    config.hold_deadline = deadline;
    Ok(config)
}

/// The routing input of an audit the caller has already decided on: the
/// caller asked, the tree is not known to be tainted here.
fn routing_input(mode: DeepPathMode) -> RoutingInput {
    RoutingInput {
        tool_classes: classes_for(mode),
        tree_taint: TaintView::Known(TaintFlags::CLEAN),
        uncertain_fast_path_score: false,
        policy_requested_audit: true,
    }
}

/// The three pools the queue requires, each with the configured shares.
fn pools(shares: &AdmissionShares) -> BTreeMap<Pool, Capacity> {
    let capacity = || Capacity {
        workers: shares.workers,
        service_time: shares.service_time,
        tenants: shares
            .tenants
            .iter()
            .map(|(tenant, share)| {
                (
                    tenant.clone(),
                    Share {
                        reserved: share.reserved,
                        weight: share.weight,
                        limit: share.limit,
                    },
                )
            })
            .collect(),
    };
    BTreeMap::from([
        (Pool::HighImpact, capacity()),
        (Pool::Tainted, capacity()),
        (Pool::Other, capacity()),
    ])
}

/// Why an exchange with the upstream produced no `(status, body)` pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    Timeout,
    Transport,
    ResponseTooLarge,
}

/// One bounded JSON `POST` to the upstream's audit route. Read the body
/// before `deadline` only for replies that can carry a verdict.
async fn exchange(
    client: &Client,
    destination: &Destination,
    body: Bytes,
    deadline: Instant,
) -> Result<(StatusCode, Bytes), Fault> {
    let request = Request::builder()
        .method(Method::POST)
        .uri(AUDIT_PATH)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .header(ACCEPT, HeaderValue::from_static("application/json"))
        .body(Full::new(body))
        .map_err(|_| Fault::Transport)?;
    let response = client
        .send_until(destination, request, deadline)
        .await
        .map_err(|error| match error {
            ClientError::DeadlineBeforeSend | ClientError::AfterSend(AfterSendError::Deadline) => {
                Fault::Timeout
            }
            ClientError::InvalidRequest(_)
            | ClientError::AddressDenied { .. }
            | ClientError::Connect(_)
            | ClientError::Handshake(_)
            | ClientError::IdentityMismatch(_)
            | ClientError::PeerCredentials
            | ClientError::ClosedBeforeSend(_)
            | ClientError::AfterSend(AfterSendError::Transport(_)) => {
                tracing::debug!(%error, "upstream auditor exchange failed");
                Fault::Transport
            }
        })?;
    let status = response.status();
    if status != StatusCode::OK {
        // A diagnostic body cannot turn an upstream outage into an unsure verdict.
        return Ok((status, Bytes::new()));
    }
    let bytes = read_limited_within(response.into_body(), MAX_AUDIT_RESPONSE_BYTES, deadline)
        .await
        .map_err(|error| match error {
            BodyError::TooLarge { .. } => Fault::ResponseTooLarge,
            BodyError::Read(_) => Fault::Transport,
            BodyError::DeadlineExceeded => Fault::Timeout,
        })?;
    Ok((status, bytes))
}

/// Takes a lock, recovering a poisoned one: the queue and the pending map
/// hold identifiers and channels, and a panic elsewhere must not stop audits.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelling_a_queued_audit_releases_its_view_before_ticket_expiry() {
        use std::task::{Context, Waker};

        use tatarus_core::{Assurance, ManualClock, ToolName, UnixMillis};
        use tatarus_crypto::sha256;

        use crate::wire::ViewWire;

        let clock = Arc::new(ManualClock::new(UnixMillis(1_800_000_000_000)));
        let tenant = Namespace::parse("acme").unwrap();
        let share = TenantShare {
            reserved: NonZeroU16::MIN,
            weight: NonZeroU16::MIN,
            limit: NonZeroU16::MIN,
        };
        let config = DeepPathConfig {
            pin: ModelPin::new("auditor", sha256(b"weights"), sha256(b"prompt"), "ibm").unwrap(),
            proposer_family: "cohere".to_owned(),
            admission: AdmissionShares {
                workers: NonZeroU16::MIN,
                service_time: Duration::from_millis(10),
                tenants: BTreeMap::from([(tenant.clone(), share)]),
            },
            upstream_margin: DEFAULT_UPSTREAM_MARGIN,
            hold_continuation: DEFAULT_HOLD_CONTINUATION,
            max_deadline: DEFAULT_MAX_DEADLINE,
            max_upstream_call: DEFAULT_MAX_UPSTREAM_CALL,
        };
        let path = DeepPath::new(config, None, clock.clone()).unwrap();
        let request = AuditRequest {
            schema: AUDIT_REQUEST_SCHEMA.to_owned(),
            pin: path.pin().clone(),
            mode: DeepPathMode::Inline,
            deadline_ms: 1_000,
            view: ViewWire {
                goal_turns: Vec::new(),
                approved_purpose: Some("Review billing".to_owned()),
                tool: ToolName::parse("billing.issue-refund.v2").unwrap(),
                arg_zones: BTreeMap::new(),
                read_sources: Vec::new(),
                goal_assurance: Assurance::Boundary,
            },
        };
        // Leave workers stopped. Poll once to enqueue, then cancel the handler
        // as the transport would on a disconnect or an outer timeout.
        let mut audit = Box::pin(path.audit(&tenant, request));
        let mut context = Context::from_waker(Waker::noop());
        assert!(audit.as_mut().poll(&mut context).is_pending());
        assert_eq!(lock(&path.pending).len(), 1);
        drop(audit);
        assert!(lock(&path.pending).is_empty());

        // Once the queue expires the ticket, no worker can ever claim it.
        clock.advance(Duration::from_secs(1));
        assert!(
            lock(&path.queue)
                .take(clock.as_ref(), Pool::Other)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn every_refusal_is_a_status_the_client_reads_as_an_outage() {
        for refusal in [
            AuditRefusal::WrongSchema,
            AuditRefusal::PinMismatch,
            AuditRefusal::BadDeadline,
            AuditRefusal::Shed,
            AuditRefusal::Unavailable,
            AuditRefusal::Timeout,
            AuditRefusal::UpstreamOutage,
        ] {
            assert_ne!(refusal.status(), StatusCode::OK);
            assert!(!refusal.code().is_empty());
        }
        assert_eq!(AuditRefusal::PinMismatch.status(), StatusCode::CONFLICT);
        assert_eq!(AuditRefusal::Shed.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(AuditRefusal::Timeout.status(), StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(
            AuditRefusal::UpstreamOutage.status(),
            StatusCode::BAD_GATEWAY
        );
    }

    #[test]
    fn hold_requests_take_the_high_impact_pool_and_inline_requests_the_other() {
        assert_eq!(pool_for(DeepPathMode::Hold), Pool::HighImpact);
        assert_eq!(pool_for(DeepPathMode::Inline), Pool::Other);
        assert!(classes_for(DeepPathMode::Hold).is_high_impact());
        assert!(!classes_for(DeepPathMode::Inline).is_high_impact());
        let config = route_config(DeepPathMode::Inline, Duration::from_millis(150)).unwrap();
        assert_eq!(config.inline_deadline, Duration::from_millis(150));
        assert_eq!(config.deep_path_mode, DeepPathMode::Inline);
    }

    #[test]
    fn an_answer_outside_the_schema_reads_as_unsure() {
        assert_eq!(unsure_malformed().verdict, AuditVerdict::Unsure);
    }
}
