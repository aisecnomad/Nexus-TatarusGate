//! Authenticated security event intake on a dedicated listener. Only a signed
//! policy can select the relay and the Token Service mapping endpoint. The
//! latter independently verifies the original SET. Neither endpoint accepts
//! a caller-supplied tenant, user handle, cutoff or signing algorithm.

mod policy;
pub use policy::{EventPolicy, PolicyError};

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderValue, RETRY_AFTER};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{Clock, Namespace, Sha256Digest, SpiffeId, UnixMillis, UserHandle};
use tatarus_idp_events::{
    EventResolver, EventSubject, MappingError, MemoryReplayStore, Receiver, RevocationSink,
    SubjectResolver, Unavailable, UserRevocation, VerifiedEvent, push, verify_event,
};
use tatarus_net::{
    Address, BodyError, Client, Destination, ExpectedServer, PeerIdentity, ServerLimits, ServerTls,
    ShutdownReport, read_limited_within, strip_untrusted_headers,
};
use tatarus_revocation_state::revocation::{Authority, Kill, Kind, Selector};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::time::{Instant, timeout_at};

/// Private endpoint on the subject-map workload. It accepts a signed SET only.
pub const MAP_PATH: &str = "/v1/subjects/resolve-event";
const MAP_LIMITS: Limits = Limits::new(push::MAX_TOKEN_LEN + 256, 4, 16);
const REPLY_LIMITS: Limits = Limits::new(2048, 4, 16);
const TIMEOUT: Duration = Duration::from_secs(3);
const MAX_IN_FLIGHT: usize = 16;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    policy: Sha256Digest,
    event: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    policy: Sha256Digest,
    event: Sha256Digest,
    tenant: Namespace,
    result: Mapping,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Mapping {
    User(UserHandle),
    NotEnrolled,
    WrongIssuer,
}

struct Remote {
    client: Client,
    target: Destination,
    digest: Sha256Digest,
}

impl Remote {
    async fn lookup(&self, token: &[u8]) -> Result<Answer, MappingError> {
        let unavailable = MappingError::Unavailable;
        let query = Query {
            policy: self.digest,
            event: std::str::from_utf8(token)
                .map_err(|_| unavailable)?
                .to_owned(),
        };
        let bytes = canonical_bytes_of(&query).map_err(|_| unavailable)?;
        let request = Request::post(MAP_PATH)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(bytes)))
            .map_err(|_| unavailable)?;
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(1))
            .ok_or(unavailable)?;
        let reply = self
            .client
            .send_until(&self.target, request, deadline)
            .await
            .map_err(|_| unavailable)?;
        if reply.status() != StatusCode::OK || !is_json(reply.headers()) {
            return Err(unavailable);
        }
        let bytes = read_limited_within(reply.into_body(), REPLY_LIMITS.max_bytes, deadline)
            .await
            .map_err(|_| unavailable)?;
        parse_as(&bytes, &REPLY_LIMITS).map_err(|_| unavailable)
    }
}

impl EventResolver for Remote {
    fn resolve_event(
        &self,
        event: &VerifiedEvent<'_, EventSubject>,
        token: &[u8],
    ) -> Result<UserHandle, MappingError> {
        // Called only from the bounded blocking worker below. No journal lock
        // is held over the network or while checking the SET.
        let answer = tokio::runtime::Handle::current().block_on(self.lookup(token))?;
        if answer.policy != self.digest
            || answer.event != event.signed_digest()
            || &answer.tenant != event.issuer().tenant()
        {
            return Err(MappingError::Unavailable);
        }
        match answer.result {
            Mapping::User(user) => Ok(user),
            Mapping::NotEnrolled => Err(MappingError::NotEnrolled),
            Mapping::WrongIssuer => Err(MappingError::WrongIssuer),
        }
    }
}

struct Journal {
    authority: Arc<Mutex<Authority>>,
    updates: watch::Sender<()>,
    clock: Arc<dyn Clock>,
    expires_at: UnixMillis,
}

impl RevocationSink for Journal {
    fn revoke_user(&self, notice: &UserRevocation) -> Result<(), Unavailable> {
        let tenant = notice.tenant.as_str();
        let user = notice.user.as_str();
        let owner = format!("idp:{}", notice.issuer);
        let reason = notice.cause.reason_code();
        let kill = match notice.issued_before {
            Some(time) => Kill::session_cutoff(
                tenant,
                user,
                owner,
                reason,
                u64::try_from(time.as_millis()).map_err(|_| Unavailable)?,
            ),
            None => Kill::automated(
                Selector {
                    tenant: tenant.into(),
                    kind: Kind::User,
                    value: user.into(),
                },
                owner,
                reason,
            ),
        };
        {
            let mut writer = self.authority.lock().map_err(|_| Unavailable)?;
            if self.clock.now() >= self.expires_at {
                return Err(Unavailable);
            }
            writer.kill(kill).map_err(|_| Unavailable)?;
        }
        self.updates.send_replace(());
        Ok(())
    }
}

/// Trusted resources for the revocation writer, separate from reader permissions.
pub struct EventWriter {
    /// The same durable authority used by operator kills and journal distribution.
    pub authority: Arc<Mutex<Authority>>,
    /// Wake the distribution stream after sync.
    pub updates: watch::Sender<()>,
    /// Outbound client with this authority's SVID.
    pub client: Client,
    /// Where to reach the mapper. Its identity comes from the signed policy.
    pub mapper: Address,
    /// Authenticated deployment time.
    pub clock: Arc<dyn Clock>,
}

/// Serve RFC 8935 pushes from the signed relay. Each policy activation starts
/// with an empty replay cache. The journal remains authoritative across restarts.
pub async fn serve_events(
    listener: TcpListener,
    tls: ServerTls,
    policy: EventPolicy,
    writer: EventWriter,
    shutdown: impl Future<Output = ()>,
) -> ShutdownReport {
    let remote = Remote {
        client: writer.client,
        target: Destination {
            address: writer.mapper,
            expected: ExpectedServer::Exact(policy.mapper),
        },
        digest: policy.digest,
    };
    let journal = Journal {
        authority: writer.authority,
        updates: writer.updates,
        clock: writer.clock.clone(),
        expires_at: policy.expires_at,
    };
    let receiver = Receiver::new(policy.config, remote, journal, MemoryReplayStore::default());
    let relay = policy.relay.clone();
    let route = Route {
        peer: policy.relay,
        clock: writer.clock,
        expires_at: policy.expires_at,
        path: push::PATH,
        limit: push::MAX_TOKEN_LEN,
    };
    route
        .serve(
            listener,
            tls,
            move |peer, request, now| {
                push::handle(
                    &receiver,
                    &request,
                    now,
                    push::TransportPrincipal::authenticated(peer.as_str()),
                    relay.as_str(),
                )
                .0
            },
            shutdown,
        )
        .await
}

/// Serve the private endpoint at the Token Service with its existing tenant
/// mapping and enrollment directory. The mapper accepts only this authority's
/// pod-bound SVID and independently checks the whole event with the same policy.
pub async fn serve_event_mapper(
    listener: TcpListener,
    tls: ServerTls,
    policy: EventPolicy,
    resolver: impl SubjectResolver + 'static,
    clock: Arc<dyn Clock>,
    shutdown: impl Future<Output = ()>,
) -> ShutdownReport {
    let route = Route {
        peer: policy.authority,
        clock,
        expires_at: policy.expires_at,
        path: MAP_PATH,
        limit: MAP_LIMITS.max_bytes,
    };
    route
        .serve(
            listener,
            tls,
            move |_peer, request, now| {
                if !is_json(request.headers()) {
                    return empty(StatusCode::BAD_REQUEST);
                }
                let Ok(query) = parse_as::<Query>(request.body(), &MAP_LIMITS) else {
                    return empty(StatusCode::BAD_REQUEST);
                };
                if policy.digest != query.policy {
                    return retry();
                }
                let token = query.event.as_bytes();
                let Ok(event) = verify_event(token, &policy.config, now) else {
                    return empty(StatusCode::FORBIDDEN);
                };
                let result = match resolver.resolve_event(&event, token) {
                    Ok(user) => Mapping::User(user),
                    Err(MappingError::NotEnrolled) => Mapping::NotEnrolled,
                    Err(MappingError::WrongIssuer) => Mapping::WrongIssuer,
                    Err(MappingError::Unavailable) => return retry(),
                };
                let answer = Answer {
                    policy: policy.digest,
                    event: event.signed_digest(),
                    tenant: event.issuer().tenant().clone(),
                    result,
                };
                let Ok(bytes) = canonical_bytes_of(&answer) else {
                    return retry();
                };
                let mut response = Response::new(Bytes::from(bytes));
                response
                    .headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                response
            },
            shutdown,
        )
        .await
}

fn is_json(headers: &http::HeaderMap) -> bool {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    values
        .next()
        .is_some_and(|value| value == "application/json")
        && values.next().is_none()
}

struct Route {
    peer: SpiffeId,
    clock: Arc<dyn Clock>,
    expires_at: UnixMillis,
    path: &'static str,
    limit: usize,
}

impl Route {
    async fn serve<F>(
        self,
        listener: TcpListener,
        tls: ServerTls,
        process: F,
        shutdown: impl Future<Output = ()>,
    ) -> ShutdownReport
    where
        F: Fn(&SpiffeId, Request<Bytes>, UnixMillis) -> Response<Bytes> + Send + Sync + 'static,
    {
        let slots = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
        let process = Arc::new(process);
        let route = Arc::new(self);
        let handler = move |mut req: Request<Incoming>, peer: Arc<PeerIdentity>| {
            let (route, process, slots) = (route.clone(), process.clone(), slots.clone());
            async move {
                let response = async {
                    if peer.spiffe_id() != &route.peer || peer.pod_uid().is_none() {
                        return empty(StatusCode::FORBIDDEN);
                    }
                    if req.uri().path() != route.path || req.uri().query().is_some() {
                        return empty(StatusCode::NOT_FOUND);
                    }
                    if req.method() != Method::POST {
                        let mut res = empty(StatusCode::METHOD_NOT_ALLOWED);
                        res.headers_mut()
                            .insert(http::header::ALLOW, HeaderValue::from_static("POST"));
                        return res;
                    }
                    strip_untrusted_headers(req.headers_mut(), &[]);
                    let Ok(permit) = slots.try_acquire_owned() else {
                        return retry();
                    };
                    let Some(deadline) = Instant::now().checked_add(TIMEOUT) else {
                        return retry();
                    };
                    let (parts, stream) = req.into_parts();
                    let body = match read_limited_within(stream, route.limit, deadline).await {
                        Ok(body) => body,
                        Err(BodyError::TooLarge { .. }) => {
                            return empty(StatusCode::PAYLOAD_TOO_LARGE);
                        }
                        Err(BodyError::Read(_)) => return empty(StatusCode::BAD_REQUEST),
                        Err(BodyError::DeadlineExceeded) => return retry(),
                    };
                    let work = tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        let now = route.clock.now();
                        if now >= route.expires_at || Instant::now() >= deadline {
                            return retry();
                        }
                        process(peer.spiffe_id(), Request::from_parts(parts, body), now)
                    });
                    match timeout_at(deadline, work).await {
                        Ok(Ok(reply)) => reply,
                        _ => retry(),
                    }
                }
                .await;
                let mut response = response.map(Full::new);
                response
                    .headers_mut()
                    .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                response
            }
        };
        let limits = ServerLimits {
            request_timeout: Duration::from_secs(4),
            ..ServerLimits::default()
        };
        tatarus_net::serve(listener, tls, limits, handler, shutdown).await
    }
}

fn empty(code: StatusCode) -> Response<Bytes> {
    let mut response = Response::new(Bytes::new());
    *response.status_mut() = code;
    response
}

fn retry() -> Response<Bytes> {
    let mut response = empty(StatusCode::SERVICE_UNAVAILABLE);
    response
        .headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(push::RETRY_AFTER_SECS));
    response
}
