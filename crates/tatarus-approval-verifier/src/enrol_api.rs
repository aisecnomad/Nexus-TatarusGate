//! The enrolment desk's API behind mutual TLS (`APR-017`).
//!
//! Two routes, for the callers on the enrolment allowlist alone:
//! `POST /v1/enrolments` takes a signed [`crate::enrol::EnrolmentGrant`]
//! envelope and opens a session, answering `201` with the session identifier
//! and the page URL; `GET /v1/enrolments/{session}` answers the session's
//! state and, once attested, the [`crate::enrol::ApproverEnrolment`] for the
//! Registry signers. The routes are served by [`crate::DeskApi`] when it has
//! this API attached, or on their own by a Verifier whose tickets live in a
//! remote desk.

use std::collections::BTreeSet;
use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Body;
use tatarus_core::SpiffeId;
use tatarus_net::{PeerIdentity, read_limited, strip_untrusted_headers};

use crate::desk_api::{canonical_segments, error, json, reject_non_empty_body};
use crate::enrol::{EnrolError, EnrolmentDesk, is_session_token};

/// The largest grant envelope the API reads.
const MAX_GRANT_BYTES: usize = 16 * 1024;

/// The enrolment routes and who may call them.
pub struct EnrolmentApi {
    desk: Arc<EnrolmentDesk>,
    callers: BTreeSet<SpiffeId>,
}

impl std::fmt::Debug for EnrolmentApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrolmentApi")
            .field("callers", &self.callers)
            .finish_non_exhaustive()
    }
}

impl EnrolmentApi {
    /// An API over `desk` that lets `callers` open enrolment sessions and
    /// read them.
    #[must_use]
    pub fn new(desk: Arc<EnrolmentDesk>, callers: BTreeSet<SpiffeId>) -> Self {
        Self { desk, callers }
    }

    /// The desk this API serves.
    #[must_use]
    pub fn desk(&self) -> &Arc<EnrolmentDesk> {
        &self.desk
    }

    /// Whether `caller` is on the enrolment allowlist. [`crate::DeskApi`]
    /// asks it, so that an identity listed to enrol is never also served as
    /// an intake or ceremony caller (`APR-017`).
    pub(crate) fn allows(&self, caller: &SpiffeId) -> bool {
        self.callers.contains(caller)
    }

    /// Answers one request from `peer`.
    pub async fn handle<B>(&self, request: Request<B>, peer: &PeerIdentity) -> Response<Full<Bytes>>
    where
        B: Body<Data = Bytes>,
    {
        let (mut parts, body) = request.into_parts();
        strip_untrusted_headers(&mut parts.headers, &[]);
        if parts.uri.query().is_some() {
            return error(StatusCode::NOT_FOUND, "no_such_route");
        }
        let path = parts.uri.path().to_owned();
        let Some(segments) = canonical_segments(&path) else {
            return error(StatusCode::NOT_FOUND, "no_such_route");
        };
        self.route(&parts.method, &segments, body, peer.spiffe_id())
            .await
    }

    /// Answers one request already split into its method and path segments.
    pub(crate) async fn route<B>(
        &self,
        method: &Method,
        segments: &[&str],
        body: B,
        caller: &SpiffeId,
    ) -> Response<Full<Bytes>>
    where
        B: Body<Data = Bytes>,
    {
        if !self.callers.contains(caller) {
            return error(StatusCode::FORBIDDEN, "caller_not_allowed");
        }
        match (method, segments) {
            (&Method::POST, ["v1", "enrolments"]) => {
                let envelope = match read_limited(body, MAX_GRANT_BYTES).await {
                    Ok(envelope) => envelope,
                    Err(tatarus_net::BodyError::TooLarge { .. }) => {
                        return error(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large");
                    }
                    Err(
                        tatarus_net::BodyError::Read(_) | tatarus_net::BodyError::DeadlineExceeded,
                    ) => {
                        return error(StatusCode::BAD_REQUEST, "body_unreadable");
                    }
                };
                enrol_result(self.desk.open(&envelope), StatusCode::CREATED)
            }
            (&Method::GET, ["v1", "enrolments", session]) => {
                if let Err(response) = reject_non_empty_body(body).await {
                    return response;
                }
                if !is_session_token(session) {
                    return error(StatusCode::NOT_FOUND, "unknown_session");
                }
                enrol_result(self.desk.status(session), StatusCode::OK)
            }
            _ => error(StatusCode::NOT_FOUND, "no_such_route"),
        }
    }
}

/// A step's result as a response: the value, or the refusal's status and
/// code.
pub(crate) fn enrol_result<T: serde::Serialize>(
    result: Result<T, EnrolError>,
    success: StatusCode,
) -> Response<Full<Bytes>> {
    match result {
        Ok(value) => json(success, &value),
        Err(refusal) => {
            tracing::info!(code = refusal.code(), %refusal, "enrolment step refused");
            error(refusal.status(), refusal.code())
        }
    }
}
