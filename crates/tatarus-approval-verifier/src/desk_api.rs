//! The desk behind mutual TLS: intake for the Engine and the Token Service,
//! and the ceremony for the Verifier's page.
//!
//! Who may do what is decided by SPIFFE ID, which the handshake proved:
//! intake callers may register tickets, plain or payment
//! (`POST /v1/payment-tickets`, `APR-077`), and read or void their own tickets. Ceremony
//! callers may read a page model, ask for a challenge and submit an assertion.
//! Nobody else gets past `403`, and the two sets are configured apart so that
//! the page's identity can never register a ticket (`APR-012`). When an
//! [`EnrolmentApi`] is attached, its routes under `/v1/enrolments` are served
//! here too, for its own allowlist of callers (`APR-017`). That list is kept
//! apart from the other two as well: an identity that sits on more than one
//! of the three lists is refused on every route, whatever the start-up
//! checks let through.

use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock};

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
    AssertionSubmission, ChallengeRequest, ErrorWire, PaymentTicketIntake, StateWire, TicketIntake,
};

/// The largest intake document: 64 arguments of a few kilobytes each.
const MAX_INTAKE_BYTES: usize = 256 * 1024;
/// The largest ceremony document.
const MAX_CEREMONY_BYTES: usize = 32 * 1024;

/// Failure to hand an approved [`Ticket`] off to the embedding Token Service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("approved ticket handoff refused")]
pub struct HandoffRefused;

/// Post-handoff lifecycle state reported by an [`ApprovalHandoff`] recipient.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffTicketState {
    /// The recipient does not track post-handoff lifecycle transitions; the
    /// desk may return its cached post-handoff status until ticket expiry.
    Unsupported,
    /// The recipient still holds the ticket in this exact lifecycle state.
    Known(StateWire),
    /// The recipient tracks post-handoff tickets, but this ticket was evicted
    /// (for example after terminal redemption/voiding under capacity pressure)
    /// or the recipient state lock is unavailable. Callers must fail closed.
    EvictedOrUnavailable,
}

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

    /// Reports the current lifecycle state of a previously handed-off ticket
    /// when the recipient tracks post-handoff transitions such as redemption or
    /// voiding.
    fn handed_off_state(&self, _ticket: &TicketId, _now: UnixMillis) -> HandoffTicketState {
        HandoffTicketState::Unsupported
    }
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
}

impl std::fmt::Debug for DeskApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeskApi")
            .field("intake_callers", &self.intake_callers)
            .field("ceremony_callers", &self.ceremony_callers)
            .field("enrolment", &self.enrolment.get())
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
        self.desk.attach_handoff(handoff)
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
        let Some(segments) = parse_path_segments(&parts.uri) else {
            return error(StatusCode::NOT_FOUND, "no_such_route");
        };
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
                self.intake(intake, caller).await
            }
            (Method::GET, ["v1", "tickets", id]) => {
                if !self.intake_callers.contains(caller) {
                    return error(StatusCode::FORBIDDEN, "caller_not_allowed");
                }
                if let Err(response) = reject_non_empty_body(body).await {
                    return response;
                }
                let Ok(ticket) = TicketId::parse(id) else {
                    return error(StatusCode::NOT_FOUND, "unknown_ticket");
                };
                match self.desk.intake_status(&ticket, Some(caller)) {
                    Ok(Some(status)) => json(StatusCode::OK, &status),
                    Ok(None) => error(StatusCode::NOT_FOUND, "unknown_ticket"),
                    Err(_) => error(StatusCode::SERVICE_UNAVAILABLE, "desk_unavailable"),
                }
            }
            (Method::POST, ["v1", "tickets", id, "void"]) => {
                if !self.intake_callers.contains(caller) {
                    return error(StatusCode::FORBIDDEN, "caller_not_allowed");
                }
                if let Err(response) = reject_non_empty_body(body).await {
                    return response;
                }
                let Ok(ticket) = TicketId::parse(id) else {
                    return error(StatusCode::NOT_FOUND, "unknown_ticket");
                };
                match self.desk.void_pending_for(&ticket, Some(caller)) {
                    Ok(status) => json(StatusCode::OK, &status),
                    Err(refusal) => error(refusal.status(), refusal.code()),
                }
            }
            (Method::GET, ["v1", "tickets", id, "page"]) => {
                if !self.ceremony_callers.contains(caller) {
                    return error(StatusCode::FORBIDDEN, "caller_not_allowed");
                }
                if let Err(response) = reject_non_empty_body(body).await {
                    return response;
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
                desk_result(self.desk.submit(&ticket, submission).await, StatusCode::OK)
            }
            (Method::POST, ["v1", "payment-tickets"]) => {
                if !self.intake_callers.contains(caller) {
                    return error(StatusCode::FORBIDDEN, "caller_not_allowed");
                }
                let intake: PaymentTicketIntake = match read_json(body, MAX_INTAKE_BYTES).await {
                    Ok(intake) => intake,
                    Err(response) => return response,
                };
                self.intake_payment(intake, caller).await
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

    async fn intake(&self, intake: TicketIntake, caller: &SpiffeId) -> Response<Full<Bytes>> {
        let pending = match self.desk.prepare(intake) {
            Ok(pending) => pending,
            Err(refusal) => {
                tracing::info!(code = refusal.code(), %refusal, "ticket not taken in");
                return error(refusal.status(), refusal.code());
            }
        };
        self.notify_then_publish(pending, caller).await
    }

    /// Takes in a payment ticket as [`DeskApi::intake`] takes in a plain one:
    /// the notice goes out first, and a ticket nobody was told about is never
    /// published.
    async fn intake_payment(
        &self,
        intake: PaymentTicketIntake,
        caller: &SpiffeId,
    ) -> Response<Full<Bytes>> {
        let pending = match self.desk.prepare_payment(intake.ticket, intake.payment) {
            Ok(pending) => pending,
            Err(refusal) => {
                tracing::info!(code = refusal.code(), %refusal, "payment ticket not taken in");
                return error(refusal.status(), refusal.code());
            }
        };
        self.notify_then_publish(pending, caller).await
    }

    async fn notify_then_publish(
        &self,
        mut pending: PendingIntake<'_>,
        caller: &SpiffeId,
    ) -> Response<Full<Bytes>> {
        pending.set_creator(caller.clone());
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

/// Refuses any non-empty request body on bodyless endpoints (`GET` or empty
/// `POST` control routes) to close request-body smuggling vectors.
pub(crate) async fn reject_non_empty_body<B>(body: B) -> Result<(), Response<Full<Bytes>>>
where
    B: Body<Data = Bytes>,
{
    match read_limited(body, 0).await {
        Ok(_) => Ok(()),
        Err(tatarus_net::BodyError::TooLarge { .. }) => {
            Err(error(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large"))
        }
        Err(tatarus_net::BodyError::Read(_) | tatarus_net::BodyError::DeadlineExceeded) => {
            Err(error(StatusCode::BAD_REQUEST, "body_unreadable"))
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
    parse_json_object(&bytes).map_err(|()| error(StatusCode::BAD_REQUEST, "malformed"))
}

/// Splits a request URI path into exact non-empty segments, rejecting query
/// strings, missing leading slashes, double slashes (`//`), and trailing
/// slashes.
pub(crate) fn parse_path_segments(uri: &http::Uri) -> Option<Vec<&str>> {
    if uri
        .scheme()
        .is_some_and(|scheme| *scheme != http::uri::Scheme::HTTPS)
        || uri.query().is_some()
    {
        return None;
    }
    let path = uri.path();
    let stripped = path.strip_prefix('/')?;
    if stripped.is_empty() {
        return None;
    }
    let segments: Vec<&str> = stripped.split('/').collect();
    if segments.iter().any(|segment| segment.is_empty()) {
        return None;
    }
    Some(segments)
}

/// Reads `bytes` as one JSON object into `T`, refusing positional JSON arrays,
/// non-object roots, and trailing bytes.
fn parse_json_object<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ()> {
    struct ObjectOnly<T>(std::marker::PhantomData<T>);

    impl<'de, T: serde::Deserialize<'de>> serde::de::Visitor<'de> for ObjectOnly<T> {
        type Value = T;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }

    use serde::Deserializer as _;

    let mut de = serde_json::Deserializer::from_slice(bytes);
    let value = de
        .deserialize_map(ObjectOnly(std::marker::PhantomData))
        .map_err(|_| ())?;
    de.end().map_err(|_| ())?;
    Ok(value)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_path_segments_accepts_canonical_paths_and_rejects_anomalies() {
        let valid = "/v1/tickets/apr-00000000-0000-4000-8000-000000000001/page"
            .parse::<http::Uri>()
            .unwrap();
        assert_eq!(
            parse_path_segments(&valid),
            Some(vec![
                "v1",
                "tickets",
                "apr-00000000-0000-4000-8000-000000000001",
                "page"
            ])
        );
        let valid_h2 =
            "https://127.0.0.1:8444/v1/tickets/apr-00000000-0000-4000-8000-000000000001/page"
                .parse::<http::Uri>()
                .unwrap();
        assert_eq!(
            parse_path_segments(&valid_h2),
            Some(vec![
                "v1",
                "tickets",
                "apr-00000000-0000-4000-8000-000000000001",
                "page"
            ])
        );
        for bad in [
            "/",
            "/v1//tickets",
            "/v1/tickets/",
            "/v1/tickets?extra=1",
            "/v1/enrolments?",
            "http://127.0.0.1:8444/v1/tickets",
        ] {
            let uri = bad.parse::<http::Uri>().unwrap();
            assert_eq!(parse_path_segments(&uri), None, "must reject {bad}");
        }
        assert!("v1/tickets".parse::<http::Uri>().is_err());
    }

    #[test]
    fn parse_json_object_rejects_arrays_primitives_and_trailing_tokens() {
        let ok: ChallengeRequest =
            parse_json_object(br#"{"rule":"platform::a","decision":"approve"}"#).unwrap();
        assert_eq!(ok.rule, "platform::a");
        for bad in [
            br#"["platform::a","approve"]"#.as_slice(),
            br#"{"rule":"platform::a","decision":"approve"} trailing"#.as_slice(),
            br#"{"rule":"platform::a","decision":"approve"}{}"#.as_slice(),
            br#""just-a-string""#.as_slice(),
            br#"null"#.as_slice(),
            br#"123"#.as_slice(),
        ] {
            assert!(
                parse_json_object::<ChallengeRequest>(bad).is_err(),
                "must reject malformed root/trailing input"
            );
        }
    }
}
