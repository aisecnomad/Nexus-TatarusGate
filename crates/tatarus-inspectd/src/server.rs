//! The two routes behind mutual TLS.
//!
//! Who may do what is decided by SPIFFE ID, which the handshake proved:
//! classify callers may post to `/v1/classify`, audit callers to `/v1/audit`,
//! each under the tenant the configuration maps them to. A caller on neither
//! list gets `403` for every method and every path, before the route is looked
//! at and before a byte of the body is read, so it learns nothing about which
//! routes exist. A caller on one list only gets `403` on the other route. A
//! listed caller that asks for a route that does not exist gets `404`.
//! A fixed list of forwarding, client-address and client-certificate headers
//! is dropped on arrival, and nothing here reads an identity from a header or
//! a body, so nothing in a request names the caller.
//!
//! Bodies are read to a bound, within a time bound, and parsed strictly (no
//! duplicate members, no unknown members in the request types of this crate,
//! bounded depth and node count). A body outside the size bound is `413`; one
//! that does not arrive in time, or fails, or is outside the schema is `400`.
//! Every answer is JSON with a fixed `content-type`, `cache-control: no-store`
//! and `nosniff`.
//!
//! Refusals are logged at a limited rate: see the `refusals` module. The first
//! of a kind is written at once and the rest are counted.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::{Body, Incoming};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tatarus_core::{Namespace, SpiffeId};
use tatarus_inference::{AUDIT_PATH, CLASSIFY_PATH};
use tatarus_net::{
    BodyError, PeerIdentity, ServerLimits, ServerTls, ShutdownReport, json_response,
    read_limited_within, serve, strip_untrusted_headers,
};
use tokio::net::TcpListener;
use tokio::time::Instant;

use crate::deep_path::DeepPath;
use crate::fast_path::FastPath;
use crate::refusals::{REFUSAL_LOG_INTERVAL, Refusals, Refused};
use crate::wire::{AuditEnvelope, AuditRequest, ClassifyEnvelope, ClassifyRequest, ErrorWire};

/// How long, by default, a request body may take to arrive once its head has.
pub const DEFAULT_BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// How large a request body may be, per route, and how long it may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyLimits {
    /// The largest encoded classification request. The default 1 MiB cap
    /// can reject a batch of otherwise valid windows with `413`.
    pub max_classify_body_bytes: usize,
    /// The largest audit request: goal turns, zones and sources, never
    /// values.
    pub max_audit_body_bytes: usize,
    /// How long a body may take to arrive once the request head has. A caller
    /// that is allowed on a route and then sends its body slowly is answered
    /// `400` when this passes, and does not hold the handler until the
    /// listener's own request timeout. Zero refuses every body that is not
    /// already complete.
    pub read_timeout: Duration,
}

impl Default for BodyLimits {
    fn default() -> Self {
        Self {
            max_classify_body_bytes: 1024 * 1024,
            max_audit_body_bytes: 256 * 1024,
            read_timeout: DEFAULT_BODY_READ_TIMEOUT,
        }
    }
}

/// The code of a refusal that the caller is not on the route's list.
const CALLER_NOT_ALLOWED: &str = "caller_not_allowed";
/// What the log calls a request for no route this service has.
const OTHER_ROUTE: &str = "other";

/// A request body that was not taken: the status and the fixed code.
type BodyRefusal = (StatusCode, &'static str);

/// The route a request is for, by method and exact path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    Classify,
    Audit,
    Other,
}

impl Route {
    fn of(method: &Method, path: &str) -> Self {
        match (method, path) {
            (&Method::POST, CLASSIFY_PATH) => Self::Classify,
            (&Method::POST, AUDIT_PATH) => Self::Audit,
            _ => Self::Other,
        }
    }

    /// The route as the log names it. A fixed string, never what the peer
    /// wrote in its request line.
    const fn label(self) -> &'static str {
        match self {
            Self::Classify => CLASSIFY_PATH,
            Self::Audit => AUDIT_PATH,
            Self::Other => OTHER_ROUTE,
        }
    }
}

/// The deepest JSON the routes accept: a request is three or four levels.
const MAX_JSON_DEPTH: usize = 8;
/// The most nodes an audit request may hold.
const MAX_AUDIT_NODES: usize = 65_536;
/// Nodes per window in a classify request: the object, two members and
/// their two values.
const NODES_PER_WINDOW: usize = 5;
/// Nodes outside the windows in a classify request: the envelope and the
/// pin.
const CLASSIFY_ENVELOPE_NODES: usize = 64;

/// The inspection API: both routes, their callers and their bounds.
pub struct InspectionApi {
    fast_path: Arc<FastPath>,
    deep_path: Arc<DeepPath>,
    classify_callers: BTreeSet<SpiffeId>,
    audit_callers: BTreeMap<SpiffeId, Namespace>,
    limits: BodyLimits,
    refusals: Refusals,
}

impl fmt::Debug for InspectionApi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InspectionApi")
            .field("classify_callers", &self.classify_callers)
            .field("audit_callers", &self.audit_callers)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl InspectionApi {
    /// An API that lets `classify_callers` classify and each key of
    /// `audit_callers` audit under the tenant it maps to.
    #[must_use]
    pub fn new(
        fast_path: Arc<FastPath>,
        deep_path: Arc<DeepPath>,
        classify_callers: BTreeSet<SpiffeId>,
        audit_callers: BTreeMap<SpiffeId, Namespace>,
        limits: BodyLimits,
    ) -> Self {
        Self {
            fast_path,
            deep_path,
            classify_callers,
            audit_callers,
            limits,
            refusals: Refusals::new(),
        }
    }

    /// The fast path this API serves.
    #[must_use]
    pub const fn fast_path(&self) -> &Arc<FastPath> {
        &self.fast_path
    }

    /// The deep path this API serves.
    #[must_use]
    pub const fn deep_path(&self) -> &Arc<DeepPath> {
        &self.deep_path
    }

    /// Answers one request from `peer`.
    pub async fn handle<B>(&self, request: Request<B>, peer: &PeerIdentity) -> Response<Full<Bytes>>
    where
        B: Body<Data = Bytes>,
    {
        let (mut parts, body) = request.into_parts();
        strip_untrusted_headers(&mut parts.headers, &[]);
        let caller = peer.spiffe_id();
        let route = Route::of(&parts.method, parts.uri.path());
        // A caller on neither list is refused whatever it asks for, so that it
        // cannot tell the routes that exist from the ones that do not.
        if !self.classify_callers.contains(caller) && !self.audit_callers.contains_key(caller) {
            return self.refuse(
                caller,
                None,
                route.label(),
                StatusCode::FORBIDDEN,
                CALLER_NOT_ALLOWED,
            );
        }
        match route {
            Route::Classify => self.classify(caller, body).await,
            Route::Audit => self.audit(caller, body).await,
            Route::Other => self.refuse(
                caller,
                None,
                route.label(),
                StatusCode::NOT_FOUND,
                "no_such_route",
            ),
        }
    }

    /// Counts a refusal, writes it to the log if its kind is due a line, and
    /// answers it.
    fn refuse(
        &self,
        caller: &SpiffeId,
        tenant: Option<&str>,
        route: &'static str,
        status: StatusCode,
        code: &'static str,
    ) -> Response<Full<Bytes>> {
        self.refusals.note(&Refused {
            caller,
            tenant,
            route,
            status: status.as_u16(),
            code,
        });
        error(status, code)
    }

    async fn classify<B>(&self, caller: &SpiffeId, body: B) -> Response<Full<Bytes>>
    where
        B: Body<Data = Bytes>,
    {
        if !self.classify_callers.contains(caller) {
            return self.refuse(
                caller,
                None,
                CLASSIFY_PATH,
                StatusCode::FORBIDDEN,
                CALLER_NOT_ALLOWED,
            );
        }
        let started = Instant::now();
        let max_nodes = self
            .fast_path
            .limits()
            .max_windows
            .saturating_mul(NODES_PER_WINDOW)
            .saturating_add(CLASSIFY_ENVELOPE_NODES);
        let request: ClassifyRequest = match read_json(
            body,
            self.limits.max_classify_body_bytes,
            max_nodes,
            self.limits.read_timeout,
        )
        .await
        {
            Ok(request) => request,
            Err((status, code)) => {
                return self.refuse(caller, None, CLASSIFY_PATH, status, code);
            }
        };
        match self
            .fast_path
            .classify_since(caller, &request, started)
            .await
        {
            Ok(verdicts) => json(
                StatusCode::OK,
                &ClassifyEnvelope {
                    pin: self.fast_path.pin(),
                    verdicts,
                },
            ),
            Err(refusal) => self.refuse(
                caller,
                None,
                CLASSIFY_PATH,
                refusal.status(),
                refusal.code(),
            ),
        }
    }

    async fn audit<B>(&self, caller: &SpiffeId, body: B) -> Response<Full<Bytes>>
    where
        B: Body<Data = Bytes>,
    {
        let Some(tenant) = self.audit_callers.get(caller) else {
            return self.refuse(
                caller,
                None,
                AUDIT_PATH,
                StatusCode::FORBIDDEN,
                CALLER_NOT_ALLOWED,
            );
        };
        let tenant_name = Some(tenant.as_str());
        let request: AuditRequest = match read_json(
            body,
            self.limits.max_audit_body_bytes,
            MAX_AUDIT_NODES,
            self.limits.read_timeout,
        )
        .await
        {
            Ok(request) => request,
            Err((status, code)) => {
                return self.refuse(caller, tenant_name, AUDIT_PATH, status, code);
            }
        };
        match self.deep_path.audit(tenant, request).await {
            Ok(audit) => json(
                StatusCode::OK,
                &AuditEnvelope {
                    pin: self.deep_path.pin(),
                    audit: &audit,
                },
            ),
            Err(refusal) => self.refuse(
                caller,
                tenant_name,
                AUDIT_PATH,
                refusal.status(),
                refusal.code(),
            ),
        }
    }
}

/// Serves `api` on `listener` behind `tls` until `shutdown` completes.
///
/// Refusals that were counted and not logged one by one are written every
/// ten seconds and when the service stops.
pub async fn serve_inspection<S>(
    listener: TcpListener,
    tls: ServerTls,
    limits: ServerLimits,
    api: Arc<InspectionApi>,
    shutdown: S,
) -> ShutdownReport
where
    S: Future<Output = ()>,
{
    let handler = {
        let api = Arc::clone(&api);
        move |request: Request<Incoming>, peer: Arc<PeerIdentity>| {
            let api = Arc::clone(&api);
            async move { api.handle(request, &peer).await }
        }
    };
    let report = tokio::select! {
        report = serve(listener, tls, limits, handler, shutdown) => report,
        never = write_refusal_counts(&api.refusals) => match never {},
    };
    api.refusals.flush();
    report
}

/// Writes the refusal counts that no line has carried, every interval, for as
/// long as it is polled.
async fn write_refusal_counts(refusals: &Refusals) -> Infallible {
    let mut every = tokio::time::interval(REFUSAL_LOG_INTERVAL);
    loop {
        every.tick().await;
        refusals.flush();
    }
}

/// Reads a JSON body within `max_bytes` and `read_timeout`, and parses it
/// strictly.
///
/// The listener's own request timeout would end a body that trickles in, but
/// only after a minute by default, with an empty `503`. This ends it sooner,
/// with the fixed refusal the clients read as an outage. A timeout too long to
/// add to the clock leaves no time, which refuses the body.
async fn read_json<B, T>(
    body: B,
    max_bytes: usize,
    max_nodes: usize,
    read_timeout: Duration,
) -> Result<T, BodyRefusal>
where
    B: Body<Data = Bytes>,
    T: DeserializeOwned,
{
    let now = Instant::now();
    let deadline = now.checked_add(read_timeout).unwrap_or(now);
    let bytes = read_limited_within(body, max_bytes, deadline)
        .await
        .map_err(|err| match err {
            BodyError::TooLarge { .. } => (StatusCode::PAYLOAD_TOO_LARGE, "body_too_large"),
            BodyError::Read(_) | BodyError::DeadlineExceeded => {
                (StatusCode::BAD_REQUEST, "body_unreadable")
            }
        })?;
    let limits = tatarus_canon::Limits {
        max_bytes,
        max_depth: MAX_JSON_DEPTH,
        max_nodes,
    };
    tatarus_canon::parse_as::<T>(&bytes, &limits)
        .map_err(|_| (StatusCode::BAD_REQUEST, "malformed"))
}

/// A JSON answer, or `500` if the value cannot be written, which no value
/// here can fail to be.
fn json<T: Serialize>(status: StatusCode, value: &T) -> Response<Full<Bytes>> {
    match serde_json::to_vec(value) {
        Ok(bytes) => json_response(status, bytes),
        Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "unserialisable"),
    }
}

/// An error answer: `{"error": code}`.
fn error(status: StatusCode, code: &'static str) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(&ErrorWire { error: code }).unwrap_or_default();
    json_response(status, body)
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use hyper::body::Frame;

    use super::*;

    /// A body that sends the start of a document and then nothing, ever.
    struct Stalled {
        sent: bool,
    }

    impl Body for Stalled {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            if self.sent {
                return Poll::Pending;
            }
            self.sent = true;
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"{\"schema\":")))))
        }
    }

    async fn read(body: &'static [u8], max_bytes: usize) -> Result<serde_json::Value, BodyRefusal> {
        read_json(
            Full::new(Bytes::from_static(body)),
            max_bytes,
            64,
            Duration::from_secs(5),
        )
        .await
    }

    #[tokio::test]
    async fn a_body_that_stops_arriving_is_refused_at_the_read_timeout() {
        // The outer limit is far past the read timeout and far under the
        // listener's own request timeout: a read that waits for the listener
        // would not end inside it.
        let outcome = tokio::time::timeout(
            Duration::from_secs(10),
            read_json::<_, serde_json::Value>(
                Stalled { sent: false },
                1024,
                64,
                Duration::from_millis(50),
            ),
        )
        .await
        .expect("the read ends at its own deadline");
        assert_eq!(
            outcome.unwrap_err(),
            (StatusCode::BAD_REQUEST, "body_unreadable")
        );
    }

    #[tokio::test]
    async fn a_body_that_is_not_taken_is_refused_with_the_code_that_says_why() {
        assert_eq!(
            read(br#"{"a":1}"#, 1024).await.unwrap(),
            serde_json::json!({"a": 1})
        );
        assert_eq!(
            read(&[b'x'; 2048], 1024).await.unwrap_err(),
            (StatusCode::PAYLOAD_TOO_LARGE, "body_too_large")
        );
        assert_eq!(
            read(b"not json", 1024).await.unwrap_err(),
            (StatusCode::BAD_REQUEST, "malformed")
        );
        // A repeated member is not a document.
        assert_eq!(
            read(br#"{"a":1,"a":2}"#, 1024).await.unwrap_err(),
            (StatusCode::BAD_REQUEST, "malformed")
        );
    }

    #[test]
    fn a_route_is_a_post_to_its_exact_path() {
        assert_eq!(Route::of(&Method::POST, CLASSIFY_PATH), Route::Classify);
        assert_eq!(Route::of(&Method::POST, AUDIT_PATH), Route::Audit);
        for (method, path) in [
            (Method::GET, AUDIT_PATH),
            (Method::PUT, CLASSIFY_PATH),
            (Method::POST, "/v1/audit/"),
            (Method::POST, "/v1/Audit"),
            (Method::POST, ""),
        ] {
            assert_eq!(Route::of(&method, path), Route::Other, "{method} {path}");
        }
        // What the log says about a route is fixed text, not the request line.
        assert_eq!(Route::Other.label(), "other");
        assert_eq!(Route::Audit.label(), AUDIT_PATH);
    }

    #[test]
    fn an_error_answer_is_json_with_the_code_alone() {
        let response = error(StatusCode::FORBIDDEN, "caller_not_allowed");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response.headers().get(http::header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
    }

    #[test]
    fn default_body_limits_hold_a_client_default_request() {
        let limits = BodyLimits::default();
        assert!(limits.max_classify_body_bytes >= 1024 * 1024);
        assert!(limits.max_audit_body_bytes >= 64 * 1024);
    }
}
