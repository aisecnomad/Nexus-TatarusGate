//! The two routes behind mutual TLS.
//!
//! Who may do what is decided by SPIFFE ID, which the handshake proved:
//! classify callers may post to `/v1/classify`, audit callers to `/v1/audit`,
//! each under the tenant the configuration maps them to. Nobody else gets
//! past `403`, and the refusal comes before a byte of the body is read.
//! Headers that claim an identity or a forwarding chain are dropped on
//! arrival: nothing in a request names the caller.
//!
//! Bodies are read to a bound and parsed strictly (no duplicate members, no
//! unknown members, bounded depth and node count). A body outside the bound
//! is `413`; one outside the schema is `400`. Every answer is JSON with a
//! fixed `content-type`, `cache-control: no-store` and `nosniff`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::{Body, Incoming};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tatarus_core::{Namespace, SpiffeId};
use tatarus_inference::{AUDIT_PATH, CLASSIFY_PATH};
use tatarus_net::{
    BodyError, PeerIdentity, ServerLimits, ServerTls, ShutdownReport, json_response, read_limited,
    serve, strip_untrusted_headers,
};
use tokio::net::TcpListener;

use crate::deep_path::DeepPath;
use crate::fast_path::FastPath;
use crate::wire::{AuditEnvelope, AuditRequest, ClassifyEnvelope, ClassifyRequest, ErrorWire};

/// How large a request body may be, per route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyLimits {
    /// The largest classification request. The default holds the client's
    /// default windows (4,096 windows of 2 KiB would not fit; a client that
    /// sends that many is refused with `413`, as the fast path's own bound
    /// would refuse it).
    pub max_classify_body_bytes: usize,
    /// The largest audit request: goal turns, zones and sources, never
    /// values.
    pub max_audit_body_bytes: usize,
}

impl Default for BodyLimits {
    fn default() -> Self {
        Self {
            max_classify_body_bytes: 1024 * 1024,
            max_audit_body_bytes: 256 * 1024,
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
        match (parts.method, parts.uri.path()) {
            (Method::POST, CLASSIFY_PATH) => self.classify(caller, body).await,
            (Method::POST, AUDIT_PATH) => self.audit(caller, body).await,
            _ => error(StatusCode::NOT_FOUND, "no_such_route"),
        }
    }

    async fn classify<B>(&self, caller: &SpiffeId, body: B) -> Response<Full<Bytes>>
    where
        B: Body<Data = Bytes>,
    {
        if !self.classify_callers.contains(caller) {
            tracing::info!(caller = %caller, route = CLASSIFY_PATH, "caller not allowed");
            return error(StatusCode::FORBIDDEN, "caller_not_allowed");
        }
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
        )
        .await
        {
            Ok(request) => request,
            Err(response) => {
                tracing::info!(caller = %caller, route = CLASSIFY_PATH, status = response.status().as_u16(), "request body refused");
                return response;
            }
        };
        match self.fast_path.classify(caller, &request) {
            Ok(verdicts) => json(
                StatusCode::OK,
                &ClassifyEnvelope {
                    pin: self.fast_path.pin(),
                    verdicts,
                },
            ),
            Err(refusal) => {
                tracing::info!(
                    caller = %caller,
                    route = CLASSIFY_PATH,
                    status = refusal.status().as_u16(),
                    code = refusal.code(),
                    "classification refused"
                );
                error(refusal.status(), refusal.code())
            }
        }
    }

    async fn audit<B>(&self, caller: &SpiffeId, body: B) -> Response<Full<Bytes>>
    where
        B: Body<Data = Bytes>,
    {
        let Some(tenant) = self.audit_callers.get(caller) else {
            tracing::info!(caller = %caller, route = AUDIT_PATH, "caller not allowed");
            return error(StatusCode::FORBIDDEN, "caller_not_allowed");
        };
        let request: AuditRequest = match read_json(
            body,
            self.limits.max_audit_body_bytes,
            MAX_AUDIT_NODES,
        )
        .await
        {
            Ok(request) => request,
            Err(response) => {
                tracing::info!(caller = %caller, route = AUDIT_PATH, status = response.status().as_u16(), "request body refused");
                return response;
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
            Err(refusal) => {
                tracing::info!(
                    caller = %caller,
                    tenant = tenant.as_str(),
                    route = AUDIT_PATH,
                    status = refusal.status().as_u16(),
                    code = refusal.code(),
                    "audit refused"
                );
                error(refusal.status(), refusal.code())
            }
        }
    }
}

/// Serves `api` on `listener` behind `tls` until `shutdown` completes.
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
    let handler = move |request: Request<Incoming>, peer: Arc<PeerIdentity>| {
        let api = Arc::clone(&api);
        async move { api.handle(request, &peer).await }
    };
    serve(listener, tls, limits, handler, shutdown).await
}

/// Reads a JSON body within `max_bytes` and parses it strictly.
async fn read_json<B, T>(
    body: B,
    max_bytes: usize,
    max_nodes: usize,
) -> Result<T, Response<Full<Bytes>>>
where
    B: Body<Data = Bytes>,
    T: DeserializeOwned,
{
    let bytes = read_limited(body, max_bytes)
        .await
        .map_err(|err| match err {
            BodyError::TooLarge { .. } => error(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large"),
            BodyError::Read(_) | BodyError::DeadlineExceeded => {
                error(StatusCode::BAD_REQUEST, "body_unreadable")
            }
        })?;
    let limits = tatarus_canon::Limits {
        max_bytes,
        max_depth: MAX_JSON_DEPTH,
        max_nodes,
    };
    tatarus_canon::parse_as::<T>(&bytes, &limits)
        .map_err(|_| error(StatusCode::BAD_REQUEST, "malformed"))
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
    use super::*;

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
