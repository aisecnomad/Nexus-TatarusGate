//! The desk behind mutual TLS: intake for the Engine and the Token Service,
//! and the ceremony for the Verifier's page.
//!
//! Who may do what is decided by SPIFFE ID, which the handshake proved:
//! intake callers may register tickets, plain or payment
//! (`POST /v1/payment-tickets`, `APR-077`), and read their state; ceremony
//! callers may read a page model, ask for a challenge and submit an assertion.
//! Nobody else gets past `403`, and the two sets are configured apart so that
//! the page's identity can never register a ticket (`APR-012`). When an
//! [`EnrolmentApi`] is attached, its routes under `/v1/enrolments` are served
//! here too, for its own allowlist of callers (`APR-017`). That list is kept
//! apart from the other two as well: an identity that sits on more than one
//! of the three lists is refused on every route, whatever the start-up
//! checks let through.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, OnceLock};

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Body;
use serde::de::DeserializeOwned;
use tatarus_approval::Ticket;
use tatarus_core::{RuleId, SpiffeId, TicketId, UnixMillis};
use tatarus_net::{PeerIdentity, json_response, read_limited, strip_untrusted_headers};

use crate::desk::{DeskError, TicketDesk};
use crate::enrol_api::EnrolmentApi;
use crate::local::{IntakeError, LocalDesk, PendingIntake};
use crate::notify::Notifier;
use crate::wire::{
    AssertionSubmission, ChallengeRequest, ErrorWire, OutcomeKind, PaymentTicketIntake,
    TicketIntake, TicketStatus,
};

/// The largest intake document: 64 arguments of a few kilobytes each.
const MAX_INTAKE_BYTES: usize = 256 * 1024;
/// The largest ceremony document.
const MAX_CEREMONY_BYTES: usize = 32 * 1024;

/// Failure to hand an approved [`Ticket`] off to the embedding Token Service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("approved ticket handoff refused")]
pub struct HandoffRefused;

/// In-process recipient for a fully approved [`Ticket`] hosted inside the
/// Token Service (`APR-007`, `APR-009`). Approved tickets never cross a network
/// serialization boundary.
pub trait ApprovalHandoff: Send + Sync {
    /// Transfers ownership of an approved [`Ticket`] to the Token Service for
    /// redemption at `/v1/token/exchange`.
    ///
    /// # Errors
    /// Returns [`HandoffRefused`] when the Token Service cannot hold the ticket.
    fn accept(&self, ticket: Ticket) -> Result<(), HandoffRefused>;
}

/// The desk's API.
pub struct DeskApi {
    desk: Arc<LocalDesk>,
    notifier: Arc<dyn Notifier>,
    intake_callers: BTreeSet<SpiffeId>,
    ceremony_callers: BTreeSet<SpiffeId>,
    /// The enrolment routes, attached once at start-up when the Verifier
    /// enrols authenticators.
    enrolment: OnceLock<Arc<EnrolmentApi>>,
    /// Optional in-process handoff to the embedding Token Service.
    handoff: OnceLock<Arc<dyn ApprovalHandoff>>,
    /// Read-only status cache for unexpired tickets already moved to the Token
    /// Service, so intake callers still see `approved` while ceremony callers
    /// see `unknown_ticket`.
    handed_off: Mutex<BTreeMap<TicketId, (TicketStatus, UnixMillis)>>,
}

impl std::fmt::Debug for DeskApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeskApi")
            .field("intake_callers", &self.intake_callers)
            .field("ceremony_callers", &self.ceremony_callers)
            .field("enrolment", &self.enrolment.get())
            .field("handoff", &self.handoff.get().is_some())
            .finish_non_exhaustive()
    }
}

impl DeskApi {
    /// An API over `desk` that sends notices through `notifier`, lets
    /// `intake_callers` register tickets and `ceremony_callers` run the
    /// ceremony.
    #[must_use]
    pub fn new(
        desk: Arc<LocalDesk>,
        notifier: Arc<dyn Notifier>,
        intake_callers: BTreeSet<SpiffeId>,
        ceremony_callers: BTreeSet<SpiffeId>,
    ) -> Self {
        Self {
            desk,
            notifier,
            intake_callers,
            ceremony_callers,
            enrolment: OnceLock::new(),
            handoff: OnceLock::new(),
            handed_off: Mutex::new(BTreeMap::new()),
        }
    }

    /// The desk this API serves.
    #[must_use]
    pub fn desk(&self) -> &Arc<LocalDesk> {
        &self.desk
    }

    /// Serves `enrolment`'s routes under `/v1/enrolments` too (`APR-017`).
    /// An API takes one enrolment API; a second call changes nothing and
    /// returns `false`.
    pub fn attach_enrolment(&self, enrolment: Arc<EnrolmentApi>) -> bool {
        self.enrolment.set(enrolment).is_ok()
    }

    /// Attaches an in-process [`ApprovalHandoff`] that receives each approved
    /// [`Ticket`] as soon as all rules are satisfied. Attach once at start-up;
    /// a second call changes nothing and returns `false`.
    pub fn attach_handoff(&self, handoff: Arc<dyn ApprovalHandoff>) -> bool {
        self.handoff.set(handoff).is_ok()
    }

    /// The enrolment API attached to this one, when there is one.
    #[must_use]
    pub fn enrolment(&self) -> Option<&Arc<EnrolmentApi>> {
        self.enrolment.get()
    }

    /// Answers one request from `peer`.
    pub async fn handle<B>(&self, request: Request<B>, peer: &PeerIdentity) -> Response<Full<Bytes>>
    where
        B: Body<Data = Bytes>,
    {
        let (mut parts, body) = request.into_parts();
        strip_untrusted_headers(&mut parts.headers, &[]);
        let path = parts.uri.path().to_owned();
        let segments: Vec<&str> = path
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect();
        let caller = peer.spiffe_id();
        if self.holds_two_roles(caller) {
            return error(StatusCode::FORBIDDEN, "caller_not_allowed");
        }
        match (parts.method.clone(), segments.as_slice()) {
            (Method::POST, ["v1", "tickets"]) => {
                if !self.intake_callers.contains(caller) {
                    return error(StatusCode::FORBIDDEN, "caller_not_allowed");
                }
                let intake: TicketIntake = match read_json(body, MAX_INTAKE_BYTES).await {
                    Ok(intake) => intake,
                    Err(response) => return response,
                };
                self.intake(intake).await
            }
            (Method::GET, ["v1", "tickets", id]) => {
                if !self.intake_callers.contains(caller) {
                    return error(StatusCode::FORBIDDEN, "caller_not_allowed");
                }
                let Ok(ticket) = TicketId::parse(id) else {
                    return error(StatusCode::NOT_FOUND, "unknown_ticket");
                };
                if let Some(status) = self.desk.status(&ticket) {
                    return json(StatusCode::OK, &status);
                }
                match self.handed_off_status(&ticket) {
                    Some(status) => json(StatusCode::OK, &status),
                    None => error(StatusCode::NOT_FOUND, "unknown_ticket"),
                }
            }
            (Method::GET, ["v1", "tickets", id, "page"]) => {
                if !self.ceremony_callers.contains(caller) {
                    return error(StatusCode::FORBIDDEN, "caller_not_allowed");
                }
                let Ok(ticket) = TicketId::parse(id) else {
                    return error(StatusCode::NOT_FOUND, "unknown_ticket");
                };
                desk_result(self.desk.page(&ticket).await, StatusCode::OK)
            }
            (Method::POST, ["v1", "tickets", id, "challenge"]) => {
                if !self.ceremony_callers.contains(caller) {
                    return error(StatusCode::FORBIDDEN, "caller_not_allowed");
                }
                let Ok(ticket) = TicketId::parse(id) else {
                    return error(StatusCode::NOT_FOUND, "unknown_ticket");
                };
                let request: ChallengeRequest = match read_json(body, MAX_CEREMONY_BYTES).await {
                    Ok(request) => request,
                    Err(response) => return response,
                };
                let Ok(rule) = RuleId::parse(&request.rule) else {
                    return error(StatusCode::BAD_REQUEST, "malformed");
                };
                desk_result(
                    self.desk.challenge(&ticket, &rule, request.decision).await,
                    StatusCode::CREATED,
                )
            }
            (Method::POST, ["v1", "tickets", id, "assertions"]) => {
                if !self.ceremony_callers.contains(caller) {
                    return error(StatusCode::FORBIDDEN, "caller_not_allowed");
                }
                let Ok(ticket) = TicketId::parse(id) else {
                    return error(StatusCode::NOT_FOUND, "unknown_ticket");
                };
                let submission: AssertionSubmission =
                    match read_json(body, MAX_CEREMONY_BYTES).await {
                        Ok(submission) => submission,
                        Err(response) => return response,
                    };
                let result = self.desk.submit(&ticket, submission).await;
                let Ok(outcome) = result else {
                    return desk_result(result, StatusCode::OK);
                };
                if outcome.outcome == OutcomeKind::Approved
                    && let Some(handoff) = self.handoff.get()
                {
                    let status = self.desk.status(&ticket);
                    let expires_at = self
                        .desk
                        .with_ticket(&ticket, |held| held.subject().expires_at);
                    let Some(approved_ticket) = self.desk.take(&ticket) else {
                        return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
                    };
                    if handoff.accept(approved_ticket).is_err() {
                        tracing::warn!("approved ticket handoff to token service refused");
                        return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
                    }
                    if let (Some(status), Some(expires_at)) = (status, expires_at) {
                        self.record_handed_off(ticket, status, expires_at);
                    }
                }
                json(StatusCode::OK, &outcome)
            }
            (Method::POST, ["v1", "payment-tickets"]) => {
                if !self.intake_callers.contains(caller) {
                    return error(StatusCode::FORBIDDEN, "caller_not_allowed");
                }
                let intake: PaymentTicketIntake = match read_json(body, MAX_INTAKE_BYTES).await {
                    Ok(intake) => intake,
                    Err(response) => return response,
                };
                self.intake_payment(intake).await
            }
            (Method::POST, ["v1", "enrolments"]) | (Method::GET, ["v1", "enrolments", _]) => {
                match self.enrolment.get() {
                    Some(enrolment) => {
                        enrolment
                            .route(&parts.method, &segments, body, caller)
                            .await
                    }
                    None => error(StatusCode::NOT_FOUND, "no_such_route"),
                }
            }
            _ => error(StatusCode::NOT_FOUND, "no_such_route"),
        }
    }

    /// Whether `caller` is listed for more than one of intake, ceremony and
    /// enrolment. Such an identity is served in none of them.
    fn holds_two_roles(&self, caller: &SpiffeId) -> bool {
        let intake = self.intake_callers.contains(caller);
        let ceremony = self.ceremony_callers.contains(caller);
        let enrolment = self
            .enrolment
            .get()
            .is_some_and(|enrolment| enrolment.allows(caller));
        (intake && ceremony) || (intake && enrolment) || (ceremony && enrolment)
    }

    fn handed_off_status(&self, ticket: &TicketId) -> Option<TicketStatus> {
        let now = self.desk.now();
        let mut cache = self
            .handed_off
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.retain(|_, (_, expires_at)| *expires_at > now);
        cache.get(ticket).map(|(status, _)| status.clone())
    }

    fn is_handed_off(&self, ticket_id: &str) -> bool {
        let Ok(ticket) = TicketId::parse(ticket_id) else {
            return false;
        };
        let now = self.desk.now();
        let mut cache = self
            .handed_off
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.retain(|_, (_, expires_at)| *expires_at > now);
        cache.contains_key(&ticket)
    }

    fn record_handed_off(&self, ticket: TicketId, status: TicketStatus, expires_at: UnixMillis) {
        let now = self.desk.now();
        let limit = self.desk.limits().max_tickets.max(1);
        let mut cache = self
            .handed_off
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.retain(|_, (_, exp)| *exp > now);
        if cache.len() >= limit
            && let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, (_, exp))| *exp)
                .map(|(id, _)| id.clone())
        {
            cache.remove(&oldest);
        }
        cache.insert(ticket, (status, expires_at));
    }

    async fn intake(&self, intake: TicketIntake) -> Response<Full<Bytes>> {
        if self.is_handed_off(&intake.ticket_id) {
            return error(StatusCode::CONFLICT, "duplicate_ticket");
        }
        let pending = match self.desk.prepare(intake) {
            Ok(pending) => pending,
            Err(refusal) => {
                tracing::info!(code = refusal.code(), %refusal, "ticket not taken in");
                return error(refusal.status(), refusal.code());
            }
        };
        self.notify_then_publish(pending).await
    }

    /// Takes in a payment ticket as [`DeskApi::intake`] takes in a plain one:
    /// the notice goes out first, and a ticket nobody was told about is never
    /// published.
    async fn intake_payment(&self, intake: PaymentTicketIntake) -> Response<Full<Bytes>> {
        if self.is_handed_off(&intake.ticket.ticket_id) {
            return error(StatusCode::CONFLICT, "duplicate_ticket");
        }
        let pending = match self.desk.prepare_payment(intake.ticket, intake.payment) {
            Ok(pending) => pending,
            Err(refusal) => {
                tracing::info!(code = refusal.code(), %refusal, "payment ticket not taken in");
                return error(refusal.status(), refusal.code());
            }
        };
        self.notify_then_publish(pending).await
    }

    async fn notify_then_publish(&self, pending: PendingIntake<'_>) -> Response<Full<Bytes>> {
        if let Err(failure) = self.notifier.notify(&pending.notices).await {
            tracing::warn!(%failure, "notice not delivered, ticket discarded");
            return error(StatusCode::SERVICE_UNAVAILABLE, "notice_failed");
        }
        let (mut receipt, _) = match pending.publish() {
            Ok(result) => result,
            Err(refusal) => return error(refusal.status(), refusal.code()),
        };
        receipt.notified = true;
        json(StatusCode::CREATED, &receipt)
    }
}

impl From<&IntakeError> for StatusCode {
    fn from(error: &IntakeError) -> Self {
        error.status()
    }
}

fn desk_result<T: serde::Serialize>(
    result: Result<T, DeskError>,
    success: StatusCode,
) -> Response<Full<Bytes>> {
    match result {
        Ok(value) => json(success, &value),
        Err(refusal) => {
            tracing::info!(code = refusal.code(), %refusal, "ceremony step refused");
            error(refusal.status(), refusal.code())
        }
    }
}

async fn read_json<B, T>(body: B, max_bytes: usize) -> Result<T, Response<Full<Bytes>>>
where
    B: Body<Data = Bytes>,
    T: DeserializeOwned,
{
    let bytes = read_limited(body, max_bytes)
        .await
        .map_err(|failure| match failure {
            tatarus_net::BodyError::TooLarge { .. } => {
                error(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large")
            }
            tatarus_net::BodyError::Read(_) | tatarus_net::BodyError::DeadlineExceeded => {
                error(StatusCode::BAD_REQUEST, "body_unreadable")
            }
        })?;
    serde_json::from_slice(&bytes).map_err(|_| error(StatusCode::BAD_REQUEST, "malformed"))
}

/// A JSON answer.
pub(crate) fn json<T: serde::Serialize>(status: StatusCode, value: &T) -> Response<Full<Bytes>> {
    match serde_json::to_vec(value) {
        Ok(body) => json_response(status, body),
        Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "unserialisable"),
    }
}

/// An error answer: the code and nothing else.
pub(crate) fn error(status: StatusCode, code: &str) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(&ErrorWire {
        error: code.to_owned(),
    })
    .unwrap_or_default();
    let mut response = json_response(status, body);
    response.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    response
}
