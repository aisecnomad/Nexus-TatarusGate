//! The two gRPC services, over one handler for `tatarus_net::serve`.
//!
//! `Check` is unary: one `CheckRequest` in, one `CheckResponse` out. The
//! handler reads the request, hands it to a call thread
//! ([`crate::path`]) and answers with what the thread sends back.
//!
//! `Process` is a bidirectional stream. The handler answers at once with a
//! streaming body and moves the request body to a task that reads Envoy's
//! messages and writes the responses: request headers (the tag is looked
//! up), request body (the call thread runs the request path), response
//! headers and body (the response is recorded and released or withheld).
//! The stream is bounded in time and in bytes; what it leaves unfinished
//! is settled when it ends.

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::{Request, Response};
use hyper::body::Incoming;
use tatarus_core::{OperationId, Reason, Refusal, RouteId, SpiffeId, Stage};
use tatarus_dispatch_record::OutcomeRecord;
use tatarus_envoy::EnvoyImmediateResponse;
use tatarus_extproc::SentCall;
use tatarus_mcp::{HttpReply, RequestId};
use tatarus_net::PeerIdentity;
use tatarus_pep::ResponseAnswer;
use tokio::sync::{Semaphore, oneshot};

use crate::gateway::{BackendResponse, Gateway, ResponseHooks};
use crate::grpc::{
    Code, GrpcBody, GrpcLimits, MessageReader, MessageSender, Status, expect_grpc, status_response,
    streaming_response, unary_response,
};
use crate::path::{
    CheckInput, CheckOutcome, Forwarded, Stage2, StreamInput, StreamOutcome, Waiting, envoy_keeps,
    header_value, run_call,
};
use crate::peer::read_forwarded_certificate;
use crate::pending::{CallTag, PendingCalls};
use crate::proto::{
    BodyMutation, BodyResponse, CHECK_PATH, CheckRequest, CheckResponse, CommonResponse,
    DeniedHttpResponse, HeaderMutation, HeaderValueOption, HeadersResponse, HttpResponse,
    HttpStatus, ImmediateResponse, Mutation, OkHttpResponse, PROCESS_PATH, ProcessingRequest,
    ProcessingResponse, ProtocolConfiguration, Request as EnvoyRequest, Response as EnvoyResponse,
    RpcStatus, TrailersResponse, response_status, rpc_code,
};

/// The context extension the `ext_authz` filter names the route in.
pub const ROUTE_EXTENSION: &str = "tatarus.route";

/// How the server is run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerSettings {
    /// The workload identities that may consult the server: the Envoy
    /// instances of this enforcement point. Any other peer, in the trust
    /// domain or not, is refused before a message is read.
    pub allowed_clients: BTreeSet<SpiffeId>,
    /// How many calls may be between `Check` and the end of their request
    /// path at once; each holds a thread. Past it, `Check` answers
    /// `overloaded`.
    pub max_in_flight: usize,
    /// How long an admitted call waits for its stream before it is
    /// abandoned.
    pub pending_lifetime: Duration,
    /// How long a stream may stay open, from its first message to the end
    /// of the response, before the server ends it and records the call
    /// unanswered.
    pub stream_lifetime: Duration,
    /// Bounds on gRPC messages.
    pub grpc: GrpcLimits,
}

impl ServerSettings {
    /// Settings for `allowed_clients`, with the defaults for the rest.
    #[must_use]
    pub fn for_clients(allowed_clients: BTreeSet<SpiffeId>) -> Self {
        Self {
            allowed_clients,
            max_in_flight: 256,
            pending_lifetime: Duration::from_secs(10),
            stream_lifetime: Duration::from_secs(120),
            grpc: GrpcLimits::default(),
        }
    }
}

/// The header that marks a `Check` denial's local reply.
///
/// Envoy sends a reply it makes itself, `ext_authz`'s denial among them,
/// through the encoder filters, so the `ext_proc` filter opens a stream for
/// it whose first message is the response headers. Unmarked, that reply
/// cannot be told from a backend's answer whose request skipped this
/// server, and it is refused: the caller would get `403` where `Check`
/// denied `401` or `429`. The mark is a single-use tag that `Check`
/// records with the status it denied with; the stream that presents it
/// passes the reply unchanged, the mark removed.
const DENIAL_HEADER: &str = "x-tatarus-denial";

const RECORD_HEADER: &str = "x-tatarus-outcome-record";
const OPERATION_HEADER: &str = "x-tatarus-operation";

/// How many denials, per call the server may run at once, can wait for
/// their local reply's stream. Past it a denial goes out unmarked, and its
/// caller gets `403`: still a refusal.
const DENIALS_PER_WORKER: usize = 16;

/// A `Check` denial waiting for its local reply's stream.
struct Denied {
    /// The status `Check` denied with, which the reply must carry.
    status: u16,
}

type CallJob = Box<dyn FnOnce() + Send + 'static>;

struct PoolState {
    queue: std::collections::VecDeque<CallJob>,
    alive: usize,
    active_jobs: usize,
    closed: bool,
}

struct PoolInner {
    max_workers: usize,
    state: std::sync::Mutex<PoolState>,
    wake: std::sync::Condvar,
}

/// Bounded persistent OS worker pool for `run_call` so steady-state `Check`
/// traffic reuses parked threads without `pthread_create` syscall churn while
/// guaranteeing zero head-of-line queueing behind parked calls.
struct CallWorkerPool {
    inner: Arc<PoolInner>,
}

impl CallWorkerPool {
    fn new(max_workers: usize) -> Self {
        Self {
            inner: Arc::new(PoolInner {
                max_workers,
                state: std::sync::Mutex::new(PoolState {
                    queue: std::collections::VecDeque::new(),
                    alive: 0,
                    active_jobs: 0,
                    closed: false,
                }),
                wake: std::sync::Condvar::new(),
            }),
        }
    }

    fn execute(&self, job: CallJob) -> std::io::Result<()> {
        self.execute_with_spawner(job, |inner, initial| {
            std::thread::Builder::new()
                .name("tatarus-call".to_owned())
                .spawn(move || call_worker_loop(&inner, initial))
                .map(drop)
        })
    }

    fn execute_with_spawner<F>(&self, job: CallJob, spawn: F) -> std::io::Result<()>
    where
        F: FnOnce(Arc<PoolInner>, CallJob) -> std::io::Result<()>,
    {
        if self.inner.max_workers == 0 {
            return Err(std::io::Error::other(
                "worker pool configured with zero workers",
            ));
        }
        let mut pending_job = Some(job);
        let spawn_now = {
            let mut state = self
                .inner
                .state
                .lock()
                .map_err(|_| std::io::Error::other("worker pool lock poisoned"))?;
            if state.closed {
                return Err(std::io::Error::other("worker pool closed"));
            }
            let occupied_before = state.active_jobs;
            state.active_jobs = state.active_jobs.saturating_add(1);
            if state.alive > occupied_before || state.alive >= self.inner.max_workers {
                if let Some(queued) = pending_job.take() {
                    state.queue.push_back(queued);
                }
                false
            } else {
                state.alive = state.alive.saturating_add(1);
                true
            }
        };
        if !spawn_now {
            self.inner.wake.notify_one();
            return Ok(());
        }
        let Some(initial) = pending_job.take() else {
            return Err(std::io::Error::other("missing initial worker job"));
        };
        let inner = Arc::clone(&self.inner);
        if let Err(err) = spawn(inner, initial) {
            // A spawn can fail after another caller has already queued work
            // against the worker this attempt reserved. If no worker remains,
            // drop that queued work so its callers observe a closed reply
            // instead of waiting forever.
            let orphaned = if let Ok(mut state) = self.inner.state.lock() {
                state.alive = state.alive.saturating_sub(1);
                state.active_jobs = state.active_jobs.saturating_sub(1);
                if state.alive == 0 {
                    let drained: Vec<CallJob> = state.queue.drain(..).collect();
                    state.active_jobs = state.active_jobs.saturating_sub(drained.len());
                    drained
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };
            drop(orphaned);
            return Err(err);
        }
        Ok(())
    }
}

impl Drop for CallWorkerPool {
    fn drop(&mut self) {
        if let Ok(mut state) = self.inner.state.lock() {
            state.closed = true;
        }
        self.inner.wake.notify_all();
    }
}

fn call_worker_loop(inner: &PoolInner, initial: CallJob) {
    struct AliveGuard<'a>(&'a PoolInner);
    impl Drop for AliveGuard<'_> {
        fn drop(&mut self) {
            if let Ok(mut state) = self.0.state.lock() {
                state.alive = state.alive.saturating_sub(1);
            }
        }
    }

    let finish_job = || {
        if let Ok(mut state) = inner.state.lock() {
            state.active_jobs = state.active_jobs.saturating_sub(1);
        }
    };

    let _alive = AliveGuard(inner);
    drop(std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        initial,
    )));
    finish_job();

    loop {
        let next = {
            let Ok(mut state) = inner.state.lock() else {
                return;
            };
            while state.queue.is_empty() && !state.closed {
                state = match inner.wake.wait(state) {
                    Ok(guard) => guard,
                    Err(_) => return,
                };
            }
            state.queue.pop_front()
        };
        let Some(job) = next else {
            return;
        };
        drop(std::panic::catch_unwind(std::panic::AssertUnwindSafe(job)));
        finish_job();
    }
}

/// The server. Cheap to clone; every clone serves the same calls.
pub struct ProcessingServer<G: Gateway> {
    gateway: Arc<G>,
    pending: Arc<PendingCalls<Waiting<G>>>,
    denials: Arc<PendingCalls<Denied>>,
    workers: Arc<Semaphore>,
    pool: Arc<CallWorkerPool>,
    settings: Arc<ServerSettings>,
}

impl<G: Gateway> Clone for ProcessingServer<G> {
    fn clone(&self) -> Self {
        Self {
            gateway: self.gateway.clone(),
            pending: self.pending.clone(),
            denials: self.denials.clone(),
            workers: self.workers.clone(),
            pool: self.pool.clone(),
            settings: self.settings.clone(),
        }
    }
}

impl<G: Gateway> std::fmt::Debug for ProcessingServer<G> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcessingServer")
            .field("pending", &self.pending)
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl<G: Gateway> ProcessingServer<G> {
    /// A server over `gateway`.
    #[must_use]
    pub fn new(gateway: Arc<G>, settings: ServerSettings) -> Self {
        let pending = Arc::new(PendingCalls::new(
            settings.max_in_flight,
            settings.pending_lifetime,
        ));
        // A denial's local reply reaches its stream as soon as `Check`
        // answers; it may take as long as an admitted call's request.
        let denials = Arc::new(PendingCalls::new(
            settings.max_in_flight.saturating_mul(DENIALS_PER_WORKER),
            settings.pending_lifetime,
        ));
        let pool = Arc::new(CallWorkerPool::new(settings.max_in_flight));
        Self {
            gateway,
            pending,
            denials,
            workers: Arc::new(Semaphore::new(settings.max_in_flight)),
            pool,
            settings: Arc::new(settings),
        }
    }

    /// The settings.
    #[must_use]
    pub fn settings(&self) -> &ServerSettings {
        &self.settings
    }

    /// How many admitted calls are waiting for their stream.
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.pending.len()
    }

    /// Drops the table entries of calls whose wait has ended, and the marks
    /// of denials whose local reply never came. The calls' threads abandon
    /// the calls themselves; this only frees the tables.
    pub fn sweep(&self) {
        let now = Instant::now();
        drop(self.pending.expire(now));
        drop(self.denials.expire(now));
    }

    /// The handler for [`tatarus_net::serve`].
    pub fn handler(
        self,
    ) -> impl Fn(Request<Incoming>, Arc<PeerIdentity>) -> ServeFuture + Clone + Send + Sync + 'static
    {
        move |request, peer| {
            let server = self.clone();
            Box::pin(async move { server.handle(request, &peer).await })
        }
    }

    /// Answers one request from Envoy.
    pub async fn handle(
        &self,
        request: Request<Incoming>,
        peer: &PeerIdentity,
    ) -> Response<GrpcBody> {
        if !self.settings.allowed_clients.contains(peer.spiffe_id()) {
            tracing::warn!(peer = %peer.spiffe_id(), "a workload that is not Envoy consulted the processing server");
            return status_response(Status::new(
                Code::PERMISSION_DENIED,
                "not a client of this server",
            ));
        }
        if let Err(not_grpc) = expect_grpc(&request) {
            return not_grpc.response();
        }
        match request.uri().path() {
            CHECK_PATH => self.check(request.into_body()).await,
            PROCESS_PATH => self.process(request.into_body()),
            _ => status_response(Status::new(Code::UNIMPLEMENTED, "unknown method")),
        }
    }

    // ---- Check -----------------------------------------------------------

    async fn check(&self, body: Incoming) -> Response<GrpcBody> {
        self.sweep();
        let mut reader = MessageReader::new(body, self.settings.grpc);
        let request: CheckRequest = match reader.next().await {
            Ok(Some(request)) => request,
            Ok(None) => {
                return status_response(Status::new(Code::INVALID_ARGUMENT, "no request"));
            }
            Err(error) => return status_response(error.status()),
        };
        // `Check` is unary: its request is the whole stream. Reading to the
        // end before admitting anything means a stream that carries more,
        // or ends inside another message, admits no call. Envoy sends the
        // request with the end of the stream, so this costs it no wait.
        match reader.next::<CheckRequest>().await {
            Ok(None) => {}
            Ok(Some(_)) => {
                return status_response(Status::new(
                    Code::INVALID_ARGUMENT,
                    "more than one request",
                ));
            }
            Err(error) => return status_response(error.status()),
        }
        let outcome = self.run_check(request).await;
        unary_response(&check_response(outcome, &self.denials))
    }

    async fn run_check(&self, request: CheckRequest) -> CheckOutcome {
        let attributes = request.attributes.unwrap_or_default();
        let http = attributes.request.and_then(|r| r.http).unwrap_or_default();
        if http.header_map.is_none() {
            // Envoy sends the request's headers as a map unless the filter
            // sets `encode_raw_headers`. The map joins a repeated header
            // into one comma-separated value and rewrites bytes that are
            // not UTF-8, so gate 4 would take a repeated MCP header for
            // one the caller sent once. The server reads the raw form
            // only; a filter without the setting is misconfigured.
            tracing::error!(
                "ext_authz sent the request headers as a map; the filter must set \
                 encode_raw_headers: true; call refused"
            );
            return CheckOutcome::Deny(EnvoyImmediateResponse::from_refusal(Refusal::new(
                Reason::PolicyError,
                Stage::Validate,
            )));
        }
        let certificate = attributes.source.map(|s| s.certificate).unwrap_or_default();
        let peer = if certificate.is_empty() {
            None
        } else {
            match read_forwarded_certificate(
                &certificate,
                self.gateway.trust_domain(),
                self.gateway.now(),
            ) {
                Ok(peer) => Some(peer),
                Err(error) => {
                    // Envoy validated the chain; a leaf it forwards that
                    // this server cannot read is in another trust domain or
                    // of another shape than a workload SVID. It is not a
                    // workload of this enforcement point.
                    tracing::info!(%error, "the forwarded caller certificate yields no identity");
                    return CheckOutcome::Deny(EnvoyImmediateResponse::from_refusal(Refusal::new(
                        Reason::Unauthenticated,
                        Stage::Authenticate,
                    )));
                }
            }
        };
        let route = attributes
            .context_extensions
            .get(ROUTE_EXTENSION)
            .and_then(|name| RouteId::parse(name).ok());
        let input = CheckInput {
            peer,
            route,
            headers: http.header_pairs(),
        };

        let Ok(permit) = self.workers.clone().try_acquire_owned() else {
            return CheckOutcome::Deny(EnvoyImmediateResponse::from_refusal(
                Refusal::new(Reason::Overloaded, Stage::Admit).with_retry_after_secs(1),
            ));
        };
        let (reply, answer) = oneshot::channel();
        let gateway = self.gateway.clone();
        let pending = self.pending.clone();
        let runtime = tokio::runtime::Handle::current();
        let wait = self.settings.pending_lifetime;
        let dispatched = self.pool.execute(Box::new(move || {
            let _held = permit;
            run_call(&*gateway, &pending, &runtime, input, reply, wait);
        }));
        if let Err(error) = dispatched {
            tracing::error!(%error, "no worker available for a call");
            return CheckOutcome::Deny(EnvoyImmediateResponse::from_refusal(Refusal::new(
                Reason::DependencyUnavailable,
                Stage::Admit,
            )));
        }
        match answer.await {
            Ok(outcome) => outcome,
            // The thread ended without answering: it panicked. The call it
            // held is dropped with it; `tatarus-pep` counts the drop.
            Err(_) => CheckOutcome::Deny(EnvoyImmediateResponse::from_refusal(Refusal::new(
                Reason::DependencyUnavailable,
                Stage::Admit,
            ))),
        }
    }

    // ---- Process ---------------------------------------------------------

    fn process(&self, body: Incoming) -> Response<GrpcBody> {
        let (response, sender) = streaming_response(4);
        let reader = MessageReader::new(body, self.settings.grpc);
        let server = self.clone();
        drop(tokio::spawn(async move {
            let mut stream = Stream::new(server, sender);
            let lifetime = stream.server.settings.stream_lifetime;
            let status = match tokio::time::timeout(lifetime, stream.drive(reader)).await {
                Ok(status) => status,
                Err(_elapsed) => Status::new(Code::DEADLINE_EXCEEDED, "stream lifetime"),
            };
            stream.end(status).await;
        }));
        response
    }
}

/// The future [`ProcessingServer::handler`] returns.
pub type ServeFuture = std::pin::Pin<Box<dyn Future<Output = Response<GrpcBody>> + Send + 'static>>;

fn check_response(outcome: CheckOutcome, denials: &PendingCalls<Denied>) -> CheckResponse {
    match outcome {
        CheckOutcome::Allow {
            tag,
            remove_headers,
        } => CheckResponse {
            status: Some(RpcStatus {
                code: rpc_code::OK,
                message: String::new(),
            }),
            // Envoy's ext_authz client copies the string `value` of these
            // headers and never `raw_value`: a tag in `raw_value` arrives
            // empty and every admitted call is then refused as untagged.
            http_response: Some(HttpResponse::OkResponse(OkHttpResponse {
                headers: vec![HeaderValueOption::overwrite_text(
                    CallTag::HEADER,
                    &tag.to_hex(),
                )],
                headers_to_remove: remove_headers
                    .into_iter()
                    .filter(|name| name != CallTag::HEADER)
                    .collect(),
            })),
        },
        CheckOutcome::Deny(response) => {
            let (status, headers, _body) =
                tatarus_mcp::refusal_reply(None, &response.refusal).into_parts();
            let status = status.as_u16();
            // The refusal's headers are ASCII the MCP reply wrote
            // (`retry-after`, the content type); `value` is a string.
            let mut headers: Vec<HeaderValueOption> = headers
                .iter()
                .filter_map(|(k, v)| {
                    v.to_str()
                        .ok()
                        .map(|v| HeaderValueOption::overwrite_text(k.as_str(), v))
                })
                .collect();
            match denials.register(Denied { status }, Instant::now()) {
                Ok(mark) => headers.push(HeaderValueOption::overwrite_text(
                    DENIAL_HEADER,
                    &mark.to_hex(),
                )),
                Err((error, _denied)) => tracing::warn!(
                    %error,
                    status,
                    "a denial goes out unmarked; its caller will get 403"
                ),
            }
            CheckResponse {
                status: Some(RpcStatus {
                    code: rpc_code::PERMISSION_DENIED,
                    message: String::new(),
                }),
                http_response: Some(HttpResponse::DeniedResponse(DeniedHttpResponse {
                    status: Some(HttpStatus {
                        code: i32::from(status),
                    }),
                    headers,
                    body: String::new(),
                })),
            }
        }
    }
}

/// The immediate response for a refusal, as the MCP reply writes it.
fn immediate(response: &EnvoyImmediateResponse, id: Option<&RequestId>) -> ProcessingResponse {
    written(tatarus_mcp::refusal_reply(id, &response.refusal))
}

/// A reply the gateway wrote, sent to the caller in place of the backend's.
fn written(reply: HttpReply) -> ProcessingResponse {
    let (status, headers, body) = reply.into_parts();
    ProcessingResponse::of(EnvoyResponse::ImmediateResponse(ImmediateResponse {
        status: Some(HttpStatus {
            code: i32::from(status.as_u16()),
        }),
        headers: Some(HeaderMutation {
            set_headers: headers
                .iter()
                .map(|(k, v)| HeaderValueOption::overwrite(k.as_str(), v.as_bytes()))
                .collect(),
            remove_headers: Vec::new(),
        }),
        body: body.unwrap_or_default(),
        grpc_status: None,
        details: String::new(),
    }))
}

// Preserve the business result and Gate 8 ruling. This status concerns
// the audit record only and must never invite an automatic retry.
fn reported(mut reply: ProcessingResponse, operation: Option<&OperationId>) -> ProcessingResponse {
    let Some(operation) = operation else {
        return reply;
    };
    let slot = match &mut reply.response {
        Some(EnvoyResponse::ImmediateResponse(r)) => &mut r.headers,
        Some(EnvoyResponse::ResponseHeaders(r)) => {
            &mut r.response.get_or_insert_default().header_mutation
        }
        Some(EnvoyResponse::ResponseBody(r)) => {
            &mut r.response.get_or_insert_default().header_mutation
        }
        Some(EnvoyResponse::ResponseTrailers(r)) => &mut r.header_mutation,
        Some(
            EnvoyResponse::RequestHeaders(_)
            | EnvoyResponse::RequestBody(_)
            | EnvoyResponse::RequestTrailers(_),
        )
        | None => return reply,
    };
    let mutation = slot.get_or_insert_default();
    mutation
        .remove_headers
        .retain(|key| key != RECORD_HEADER && key != OPERATION_HEADER);
    mutation.set_headers.extend([
        HeaderValueOption::overwrite(RECORD_HEADER, b"unrecorded"),
        HeaderValueOption::overwrite(OPERATION_HEADER, operation.to_string().as_bytes()),
    ]);
    reply
}

fn continue_headers(response: EnvoyResponseKind) -> ProcessingResponse {
    // Only the processing server may supply recording status.
    let header_mutation = match response {
        EnvoyResponseKind::Request => None,
        EnvoyResponseKind::Response => Some(HeaderMutation {
            set_headers: Vec::new(),
            remove_headers: vec![RECORD_HEADER.to_owned(), OPERATION_HEADER.to_owned()],
        }),
    };
    let common = HeadersResponse {
        response: Some(CommonResponse {
            status: response_status::CONTINUE,
            header_mutation,
            ..CommonResponse::default()
        }),
    };
    ProcessingResponse::of(match response {
        EnvoyResponseKind::Request => EnvoyResponse::RequestHeaders(common),
        EnvoyResponseKind::Response => EnvoyResponse::ResponseHeaders(common),
    })
}

/// Lets a `Check` denial's local reply through as Envoy made it, without
/// its mark.
fn pass_local_reply() -> ProcessingResponse {
    ProcessingResponse::of(EnvoyResponse::ResponseHeaders(HeadersResponse {
        response: Some(CommonResponse {
            status: response_status::CONTINUE,
            header_mutation: Some(HeaderMutation {
                set_headers: Vec::new(),
                remove_headers: vec![DENIAL_HEADER.to_owned()],
            }),
            ..CommonResponse::default()
        }),
    }))
}

/// Lets a response body through unchanged.
fn continue_response_body() -> ProcessingResponse {
    ProcessingResponse::of(EnvoyResponse::ResponseBody(BodyResponse {
        response: Some(CommonResponse {
            status: response_status::CONTINUE,
            ..CommonResponse::default()
        }),
    }))
}

/// Replaces the body, in reply to the message that ended it: Envoy expects
/// one reply for each message it sends, of the same kind, and
/// `CONTINUE_AND_REPLACE` may replace the body in reply to headers as well as
/// to a body (the ext_proc v3 proto).
fn replace_body(
    response: EnvoyResponseKind,
    phase: Phase,
    body: Vec<u8>,
    header_mutation: Option<HeaderMutation>,
) -> ProcessingResponse {
    let common = Some(CommonResponse {
        status: response_status::CONTINUE_AND_REPLACE,
        header_mutation,
        body_mutation: Some(BodyMutation {
            mutation: Some(Mutation::Body(body)),
        }),
        clear_route_cache: false,
    });
    ProcessingResponse::of(match (response, phase) {
        (EnvoyResponseKind::Request, Phase::Headers) => {
            EnvoyResponse::RequestHeaders(HeadersResponse { response: common })
        }
        (EnvoyResponseKind::Request, Phase::Body) => {
            EnvoyResponse::RequestBody(BodyResponse { response: common })
        }
        (EnvoyResponseKind::Response, Phase::Headers) => {
            EnvoyResponse::ResponseHeaders(HeadersResponse { response: common })
        }
        (EnvoyResponseKind::Response, Phase::Body) => {
            EnvoyResponse::ResponseBody(BodyResponse { response: common })
        }
    })
}

/// Answers trailers by removing every one of them, or names the first
/// trailer Envoy would keep.
///
/// The header removal rules name headers, and a trailer is not a header: a
/// caller could carry a credential or the call's mark upstream in one, and a
/// backend could carry anything back past Gate 8, which rules on the body
/// and headers. Neither an MCP request nor its response needs a trailer, so
/// none crosses.
///
/// Envoy applies a trailers reply through the same mutation rules as a
/// headers reply (`processor_state.cc`, `handleTrailersResponse`), and keeps
/// `host`, `:`-names and `x-envoy` names from a processor
/// ([`envoy_keeps`]). Under the audited `disallow_is_error`, naming one of
/// those does not skip it: Envoy fails the whole call with its bare
/// `status_on_error` and closes the stream. Such a trailer is returned as
/// `Err`, for the caller to refuse the call or withhold the response with
/// the server's own reply: either way nothing crosses, and the server, not
/// Envoy, says why. HTTP/2 forbids pseudo-headers in trailers, and HTTP
/// forbids a `host` trailer to a sender, not to a recipient (RFC 9110,
/// 6.5.1); `x-envoy` trailers are anyone's to send.
fn remove_trailers(
    response: EnvoyResponseKind,
    trailers: Option<crate::proto::HeaderMap>,
) -> Result<ProcessingResponse, String> {
    if let Some(kept) = kept_trailer(trailers.as_ref()) {
        return Err(kept);
    }
    let names: BTreeSet<String> = header_pairs(trailers)
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    let common = TrailersResponse {
        header_mutation: (!names.is_empty()).then(|| HeaderMutation {
            set_headers: Vec::new(),
            remove_headers: names.into_iter().collect(),
        }),
    };
    Ok(ProcessingResponse::of(match response {
        EnvoyResponseKind::Request => EnvoyResponse::RequestTrailers(common),
        EnvoyResponseKind::Response => EnvoyResponse::ResponseTrailers(common),
    }))
}

/// The first trailer, by lowercase name, that Envoy keeps from a processor.
fn kept_trailer(trailers: Option<&crate::proto::HeaderMap>) -> Option<String> {
    trailers?
        .headers
        .iter()
        .map(|header| header.key.to_ascii_lowercase())
        .filter(|name| envoy_keeps(name))
        .min()
}

/// The reply that withholds a response at its trailers: a trailer Envoy
/// keeps from a processor would otherwise cross, or fail the call at Envoy.
fn withheld_at_trailers(id: Option<&RequestId>) -> ProcessingResponse {
    immediate(
        &EnvoyImmediateResponse::from_refusal(Refusal::new(
            Reason::ResponseWithheld,
            Stage::InspectAndRecord,
        )),
        id,
    )
}

#[derive(Clone, Copy)]
enum EnvoyResponseKind {
    Request,
    Response,
}

/// The message that completed a request or a response, when its reply
/// replaces the body.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Headers with `end_of_stream`: there is no body.
    Headers,
    /// The body.
    Body,
}

/// The message that ended a response, which Gate 8 rules on and its reply
/// must match.
enum ResponseEnd {
    /// Headers with `end_of_stream`: no body and no trailers.
    Headers,
    /// The body.
    Body,
    /// Trailers with no body before them. A trailers reply cannot carry a
    /// body.
    Trailers(Option<crate::proto::HeaderMap>),
}

fn header_pairs(headers: Option<crate::proto::HeaderMap>) -> Vec<(String, Vec<u8>)> {
    headers
        .map(|map| {
            map.headers
                .into_iter()
                .map(|h| (h.key.to_ascii_lowercase(), h.bytes().to_vec()))
                .collect()
        })
        .unwrap_or_default()
}

/// The JSON-RPC request id in an MCP body, for the error reply. A body
/// that is not one JSON object with an id gets a reply without one.
fn request_id(body: &[u8]) -> Option<RequestId> {
    let value = tatarus_canon::parse(body, &tatarus_canon::Limits::default()).ok()?;
    RequestId::from_value(value.get("id")?).ok()
}

fn policy_error(id: Option<&RequestId>) -> ProcessingResponse {
    immediate(
        &EnvoyImmediateResponse::from_refusal(Refusal::new(Reason::PolicyError, Stage::Validate)),
        id,
    )
}

/// Gate 8's ruling once the outcome is recorded and any debt settled.
enum Ruled {
    /// Return this body to the caller.
    Deliver(Vec<u8>),
    /// Answer the caller with this instead.
    Withhold(EnvoyImmediateResponse),
}

/// What one message does to the stream.
enum Step {
    /// Send this and read on.
    Reply(ProcessingResponse),
    /// Send this and end the stream: Envoy answers the caller itself.
    Last(ProcessingResponse),
    /// Read on.
    Nothing,
}

/// One `Process` stream.
struct Stream<G: Gateway> {
    server: ProcessingServer<G>,
    sender: Option<MessageSender>,
    /// Whether `RequestHeaders` has already arrived on this gRPC stream.
    started: bool,
    /// The admitted call, from request headers until the body is complete.
    waiting: Option<Waiting<G>>,
    request_headers: Vec<(String, Vec<u8>)>,
    protocol: Option<ProtocolConfiguration>,
    observability_mode: bool,
    request_id: Option<RequestId>,
    /// Whether the request was forwarded: its trailers may follow.
    forwarded: bool,
    /// The forwarded call, from the body's reply until the response ends.
    sent: Option<(SentCall, G::Response)>,
    /// Whether Gate 8 released the response: its trailers may follow.
    released: bool,
    unrecorded: Option<OperationId>,
    /// Whether the stream carries a `Check` denial's local reply, which
    /// passes unchanged: its body and trailers may follow.
    local_reply: bool,
    response_status: u16,
    response_headers: Vec<(String, Vec<u8>)>,
}

impl<G: Gateway> Stream<G> {
    fn new(server: ProcessingServer<G>, sender: MessageSender) -> Self {
        Self {
            server,
            sender: Some(sender),
            started: false,
            waiting: None,
            request_headers: Vec::new(),
            protocol: None,
            observability_mode: false,
            request_id: None,
            forwarded: false,
            sent: None,
            released: false,
            unrecorded: None,
            local_reply: false,
            response_status: 0,
            response_headers: Vec::new(),
        }
    }

    /// Reads messages until the stream ends or a step ends it.
    async fn drive(&mut self, mut reader: MessageReader) -> Status {
        loop {
            let message: ProcessingRequest = match reader.next().await {
                Ok(Some(message)) => message,
                Ok(None) => return Status::ok(),
                Err(error) => return error.status(),
            };
            if message.protocol_config.is_some() {
                self.protocol = message.protocol_config;
            }
            self.observability_mode |= message.observability_mode;
            let step = match message.request {
                Some(EnvoyRequest::RequestHeaders(headers)) => {
                    self.request_headers(headers.headers, headers.end_of_stream)
                        .await
                }
                // A BUFFERED body is one message, whatever its
                // `end_of_stream` says: false only means trailers follow.
                Some(EnvoyRequest::RequestBody(body)) => self.request_body(body.body).await,
                Some(EnvoyRequest::RequestTrailers(trailers)) => {
                    self.request_trailers(trailers.trailers).await
                }
                Some(EnvoyRequest::ResponseHeaders(headers)) => {
                    self.response_headers(headers.headers, headers.end_of_stream)
                        .await
                }
                Some(EnvoyRequest::ResponseBody(body)) => self.response_body(body.body).await,
                Some(EnvoyRequest::ResponseTrailers(trailers)) => {
                    self.response_trailers(trailers.trailers).await
                }
                None => Step::Nothing,
            };
            match step {
                Step::Nothing => {}
                Step::Reply(response) => {
                    if self.send(&response).await.is_err() {
                        return Status::ok();
                    }
                }
                Step::Last(response) => {
                    // The stream ends either way.
                    let _unread = self.send(&response).await;
                    return Status::ok();
                }
            }
        }
    }

    async fn send(&self, response: &ProcessingResponse) -> Result<(), ()> {
        match &self.sender {
            Some(sender) => sender.send(response).await.map_err(|_| ()),
            None => Err(()),
        }
    }

    async fn request_headers(
        &mut self,
        headers: Option<crate::proto::HeaderMap>,
        end_of_stream: bool,
    ) -> Step {
        if std::mem::replace(&mut self.started, true)
            || self.waiting.is_some()
            || self.sent.is_some()
            || self.local_reply
        {
            // Request headers twice on one stream, or after a response.
            return Step::Last(policy_error(None));
        }
        self.request_headers = header_pairs(headers);
        let tag = header_value(&self.request_headers, CallTag::HEADER)
            .and_then(|value| CallTag::from_hex(&value));
        let Some(tag) = tag else {
            // No admitted call: the ext_authz filter did not run for this
            // request, or something between the filters removed its mark.
            return Step::Last(policy_error(None));
        };
        let Some(waiting) = self.server.pending.take(&tag, Instant::now()) else {
            return Step::Last(policy_error(None));
        };
        let method = header_value(&self.request_headers, ":method").unwrap_or_default();
        let path = header_value(&self.request_headers, ":path").unwrap_or_default();
        if !waiting.matches(&method, &path) {
            // The stream's request is not the one that was admitted;
            // dropping `waiting` abandons the admitted call.
            drop(waiting);
            return Step::Last(policy_error(None));
        }
        if !waiting.serves_bodies(self.protocol.as_ref()) {
            // Answered `CONTINUE`, a request whose body Envoy does not
            // buffer would go upstream without the Engine's decision.
            // Dropping `waiting` abandons the admitted call.
            tracing::error!(
                protocol = ?self.protocol,
                "the stream's bodies are not BUFFERED, the only mode this server serves; call refused at the request headers"
            );
            drop(waiting);
            return Step::Last(policy_error(None));
        }
        self.waiting = Some(waiting);
        if end_of_stream {
            return self.run_request_path(Vec::new(), Phase::Headers).await;
        }
        Step::Reply(continue_headers(EnvoyResponseKind::Request))
    }

    /// The request body. Envoy sends a BUFFERED body as one message once
    /// the whole body has arrived, and waits for its reply before sending
    /// trailers; a body over its buffer limit it refuses itself. The gRPC
    /// message limit bounds what reaches this point.
    async fn request_body(&mut self, body: Vec<u8>) -> Step {
        if self.waiting.is_none() {
            // Before the headers, or after the body: BUFFERED sends one.
            return Step::Last(policy_error(self.request_id.as_ref()));
        }
        self.run_request_path(body, Phase::Body).await
    }

    async fn run_request_path(&mut self, body: Vec<u8>, phase: Phase) -> Step {
        let Some(waiting) = self.waiting.take() else {
            return Step::Last(policy_error(None));
        };
        self.request_id = request_id(&body);
        let (reply, answer) = oneshot::channel();
        let stage = Stage2 {
            input: StreamInput {
                headers: self.request_headers.clone(),
                body,
                protocol: self.protocol,
                observability_mode: self.observability_mode,
            },
            reply,
        };
        if waiting.deliver(stage).is_err() {
            // The call's thread gave up waiting just before the body came.
            return Step::Last(policy_error(self.request_id.as_ref()));
        }
        match answer.await {
            Ok(StreamOutcome::Forward(forwarded)) => {
                let Forwarded {
                    upstream,
                    sent,
                    response,
                } = *forwarded;
                self.sent = Some((sent, response));
                self.forwarded = true;
                let header_mutation = upstream.header_mutation();
                let mutation = HeaderMutation {
                    set_headers: header_mutation
                        .set_headers()
                        .iter()
                        .map(|(k, v)| HeaderValueOption::overwrite(k, v.as_bytes()))
                        .collect(),
                    remove_headers: header_mutation.remove_headers.clone(),
                };
                Step::Reply(replace_body(
                    EnvoyResponseKind::Request,
                    phase,
                    upstream.body_replacement().to_vec(),
                    Some(mutation),
                ))
            }
            Ok(StreamOutcome::Immediate(response)) => {
                Step::Last(immediate(&response, self.request_id.as_ref()))
            }
            Ok(StreamOutcome::Reply(reply)) => Step::Last(written(reply)),
            Err(_) => {
                // The thread ended without an answer: it panicked, and
                // dropped the admitted call with it.
                Step::Last(immediate(
                    &EnvoyImmediateResponse::from_refusal(Refusal::new(
                        Reason::DependencyUnavailable,
                        Stage::Authorize,
                    )),
                    self.request_id.as_ref(),
                ))
            }
        }
    }

    async fn response_headers(
        &mut self,
        headers: Option<crate::proto::HeaderMap>,
        end_of_stream: bool,
    ) -> Step {
        if self.sent.is_none() {
            if self.carries_nothing() {
                return self.local_reply_headers(headers, end_of_stream);
            }
            return Step::Last(policy_error(self.request_id.as_ref()));
        }
        self.response_headers = header_pairs(headers);
        self.response_status = header_value(&self.response_headers, ":status")
            .and_then(|v| std::str::from_utf8(&v).ok()?.parse().ok())
            .unwrap_or(0);
        if end_of_stream {
            return self.finish_response(Vec::new(), ResponseEnd::Headers).await;
        }
        Step::Reply(continue_headers(EnvoyResponseKind::Response))
    }

    /// Whether nothing has come on this stream before: no request, no
    /// response.
    fn carries_nothing(&self) -> bool {
        self.request_headers.is_empty()
            && self.waiting.is_none()
            && self.request_id.is_none()
            && !self.forwarded
            && !self.released
            && !self.local_reply
    }

    /// Response headers on a stream with no request: Envoy passing through
    /// `ext_proc` a reply it made itself. A reply that carries one live
    /// denial mark, with the status that denial had, is `Check`'s denial and
    /// passes unchanged but for the mark. Anything else is refused, as any
    /// response with no forwarded call is: under a configuration that skips
    /// the request phase, a backend's answer would otherwise come back past
    /// Gate 8.
    fn local_reply_headers(
        &mut self,
        headers: Option<crate::proto::HeaderMap>,
        end_of_stream: bool,
    ) -> Step {
        let headers = header_pairs(headers);
        let mut marks = headers.iter().filter(|(name, _)| name == DENIAL_HEADER);
        let mark = match (marks.next(), marks.next()) {
            (Some((_, value)), None) => CallTag::from_hex(value),
            _ => None,
        };
        let status = header_value(&headers, ":status")
            .and_then(|v| std::str::from_utf8(&v).ok()?.parse::<u16>().ok());
        // Taken before the status is compared: a mark is good for one
        // stream, whatever that stream carries.
        let denied = mark.and_then(|mark| self.server.denials.take(&mark, Instant::now()));
        match (denied, status) {
            (Some(denied), Some(status)) if denied.status == status => {
                self.local_reply = true;
                if end_of_stream {
                    Step::Last(pass_local_reply())
                } else {
                    Step::Reply(pass_local_reply())
                }
            }
            _ => {
                tracing::warn!(
                    marked = mark.is_some(),
                    status,
                    "a response with no request on its stream is not a denial this server made; refused"
                );
                Step::Last(policy_error(None))
            }
        }
    }

    /// The response body: one message, as for the request.
    async fn response_body(&mut self, body: Vec<u8>) -> Step {
        if self.local_reply {
            // The body of a denial's local reply: Envoy's, not a backend's.
            return Step::Reply(continue_response_body());
        }
        if self.sent.is_none() {
            return Step::Last(policy_error(self.request_id.as_ref()));
        }
        self.finish_response(body, ResponseEnd::Body).await
    }

    /// Request trailers: after the body's reply, or after the headers' when
    /// the request has no body.
    async fn request_trailers(&mut self, trailers: Option<crate::proto::HeaderMap>) -> Step {
        if let Some(waiting) = self.waiting.take() {
            // Trailers and no body. Envoy has held the headers for a body,
            // and they have had none of the call's mutations: answered, the
            // request would go upstream ungoverned, with whatever headers
            // the caller sent. An MCP request is its body. Dropping the
            // entry makes the call's thread abandon it.
            drop(waiting);
            return Step::Last(immediate(
                &EnvoyImmediateResponse::from_refusal(Refusal::new(
                    Reason::MalformedRequest,
                    Stage::Validate,
                )),
                None,
            ));
        }
        if !self.forwarded {
            return Step::Last(policy_error(self.request_id.as_ref()));
        }
        match remove_trailers(EnvoyResponseKind::Request, trailers) {
            Ok(reply) => Step::Reply(reply),
            Err(kept) => {
                // Named for removal, this trailer would have Envoy fail the
                // call itself, with its bare `status_on_error`, the stream
                // closed and the call recorded unknown. Envoy holds a
                // BUFFERED request until its trailers are answered
                // (`processor_state.cc`, `finalizeBodyResponse` sends them
                // and continues nothing), so nothing has gone upstream: the
                // call is refused with the caller's reply, and recorded
                // unsent. The name is logged escaped; the value is not.
                tracing::warn!(
                    trailer = ?kept,
                    "a request trailer Envoy keeps from a processor; call refused unsent"
                );
                let unrecorded = if let Some((sent, _hooks)) = self.sent.take() {
                    let operation = sent.operation().clone();
                    let gateway = Arc::clone(&self.server.gateway);
                    let task = tokio::spawn(async move {
                        let (mut refused, record) = sent.not_sent().await.into_parts();
                        let receipt_unrecorded = refused
                            .take_debt()
                            .is_some_and(|debt| !gateway.settle_with_receipt(debt));
                        let unrecorded =
                            receipt_unrecorded || matches!(&record, OutcomeRecord::Unrecorded(_));
                        gateway.outcome_recorded(record);
                        unrecorded
                    });
                    let failed = task.await.unwrap_or_else(|error| {
                        tracing::error!(%error, operation = %operation, "recording an unsent call failed");
                        true
                    });
                    failed.then_some(operation)
                } else {
                    None
                };
                Step::Last(reported(
                    immediate(
                        &EnvoyImmediateResponse::from_refusal(Refusal::new(
                            Reason::MalformedRequest,
                            Stage::Validate,
                        )),
                        self.request_id.as_ref(),
                    ),
                    unrecorded.as_ref(),
                ))
            }
        }
    }

    /// Response trailers. Envoy holds a BUFFERED response until they are
    /// answered. When a body came before them Gate 8 has ruled; when none
    /// did, it rules now, on a response with no body.
    async fn response_trailers(&mut self, trailers: Option<crate::proto::HeaderMap>) -> Step {
        if self.sent.is_some() {
            return self
                .finish_response(Vec::new(), ResponseEnd::Trailers(trailers))
                .await;
        }
        if self.released || self.local_reply {
            return match remove_trailers(EnvoyResponseKind::Response, trailers) {
                Ok(reply) => Step::Reply(reply),
                Err(kept) => {
                    // Envoy holds the released response for this reply.
                    // Named for removal, the trailer would have Envoy fail
                    // the call with its bare `status_on_error`; passed, it
                    // would cross Gate 8. The response is withheld with the
                    // caller's reply. The record came with the body's reply,
                    // as it must come before a release: it says released,
                    // and this line is the trace of the withhold.
                    tracing::warn!(
                        trailer = ?kept,
                        "a response trailer Envoy keeps from a processor, after the release; response withheld"
                    );
                    Step::Last(reported(
                        withheld_at_trailers(self.request_id.as_ref()),
                        self.unrecorded.as_ref(),
                    ))
                }
            };
        }
        Step::Last(policy_error(self.request_id.as_ref()))
    }

    /// Gate 8 and the outcome record, answering the message that ended the
    /// response.
    async fn finish_response(&mut self, body: Vec<u8>, end: ResponseEnd) -> Step {
        let Some((sent, mut hooks)) = self.sent.take() else {
            return Step::Last(policy_error(self.request_id.as_ref()));
        };
        let response = BackendResponse {
            status: self.response_status,
            headers: std::mem::take(&mut self.response_headers),
            body,
        };
        let Some(backend) = hooks.backend_result(&response) else {
            // A lost reply may also arrive as a gateway error. Never turn
            // missing commit evidence into a rejection that invites retry.
            // Complete the WAL duty even if the stream goes away.
            let operation = sent.operation().clone();
            let gateway = Arc::clone(&self.server.gateway);
            let task = tokio::spawn(async move {
                let (mut refused, record) = sent.no_answer().await.into_parts();
                let receipt_unrecorded = refused
                    .take_debt()
                    .is_some_and(|debt| !gateway.settle_with_receipt(debt));
                let unrecorded =
                    receipt_unrecorded || matches!(&record, OutcomeRecord::Unrecorded(_));
                gateway.outcome_recorded(record);
                (
                    EnvoyImmediateResponse::from_pep_refused(&refused),
                    unrecorded,
                )
            });
            let (reply, unrecorded) = task.await.unwrap_or_else(|error| {
                tracing::error!(%error, operation = %operation, "recording an unknown backend outcome failed");
                let refusal = Refusal::new(Reason::OutcomeUnknown, Stage::InspectAndRecord);
                (EnvoyImmediateResponse::from_refusal(refusal), true)
            });
            return Step::Last(reported(
                immediate(&reply, self.request_id.as_ref()),
                unrecorded.then_some(&operation),
            ));
        };
        let answered = sent.answered();
        let tag = answered.tag();
        let operation = answered.operation().clone();
        let mut reply = hooks.response_reply(tag, &operation, response);
        let receipt_unrecorded = hooks.receipt_unrecorded();
        if let ResponseEnd::Trailers(trailers) = &end
            && let Ok(ruling) = &mut reply
            && let ResponseAnswer::Release(released) = &ruling.answer
        {
            if let Some(kept) = kept_trailer(trailers.as_ref()) {
                // A trailer Envoy keeps from a processor ends the response.
                // Named for removal, it would have Envoy fail the call with
                // its bare `status_on_error` after the record; passed, it
                // would cross Gate 8. Withheld here, before the record,
                // which then says so.
                tracing::warn!(
                    operation = %operation,
                    trailer = ?kept,
                    "Gate 8 released a response with a trailer Envoy keeps from a processor; withheld"
                );
                ruling.answer = ResponseAnswer::Withhold;
            } else if !released.is_empty() {
                // Released in reply to trailers, a body cannot reach the
                // caller: a trailers reply carries none. It is withheld, and
                // recorded as withheld, rather than lost.
                tracing::warn!(
                    operation = %operation,
                    "Gate 8 released a body for a response that had none; withheld"
                );
                ruling.answer = ResponseAnswer::Withhold;
            }
        }
        // The record is the sent call's last duty and must not be lost with
        // the stream, which can end while the outcome is being appended:
        // the server's stream lifetime runs out, or Envoy goes away. It
        // runs as its own task, which the stream waits for but does not
        // own, and settles a withheld response's debt itself.
        let gateway = Arc::clone(&self.server.gateway);
        let recorded = tokio::spawn(async move {
            let (outcome, record) = answered.record(backend, reply).await.into_parts();
            let durable = matches!(&record, OutcomeRecord::Durable(_));
            let settled = match hooks.write_settlement(durable) {
                Some(finish) => tokio::task::spawn_blocking(finish).await.unwrap_or(false),
                None => true,
            };
            let mut unrecorded = !settled || matches!(&record, OutcomeRecord::Unrecorded(_));
            gateway.outcome_recorded(record);
            let ruled = match outcome {
                tatarus_envoy::ExtProcResponseOutcome::Deliver(delivery) => {
                    // A released reply can have an unresolved write. The
                    // route slot is independent of the accounting hold.
                    gateway.delivered(delivery.operation(), delivery.settled());
                    Ruled::Deliver(delivery.into_response())
                }
                tatarus_envoy::ExtProcResponseOutcome::Withhold {
                    response,
                    mut refused,
                } => {
                    if let Some(debt) = refused.take_debt() {
                        unrecorded |= !gateway.settle_with_receipt(debt);
                    }
                    Ruled::Withhold(response)
                }
            };
            (ruled, unrecorded)
        });
        let (ruled, unrecorded) = match recorded.await {
            Ok(ruled) => ruled,
            Err(error) => {
                // The task panicked and dropped what it held; `tatarus-pep`
                // counts the drop. The backend may have acted: the caller
                // is told the outcome is unknown, not to retry.
                tracing::error!(%error, operation = %operation, "recording a call's outcome failed");
                return Step::Last(reported(
                    immediate(
                        &EnvoyImmediateResponse::from_refusal(Refusal::new(
                            Reason::OutcomeUnknown,
                            Stage::InspectAndRecord,
                        )),
                        self.request_id.as_ref(),
                    ),
                    Some(&operation),
                ));
            }
        };
        self.unrecorded = (unrecorded || receipt_unrecorded).then_some(operation);
        let unrecorded = self.unrecorded.as_ref();
        match ruled {
            Ruled::Deliver(body) => {
                self.released = true;
                let phase = match end {
                    // The release is empty here, and no trailer is one
                    // Envoy keeps: both were withheld above.
                    ResponseEnd::Trailers(trailers) => {
                        return match remove_trailers(EnvoyResponseKind::Response, trailers) {
                            Ok(reply) => Step::Reply(reported(reply, unrecorded)),
                            Err(_kept) => Step::Last(reported(
                                withheld_at_trailers(self.request_id.as_ref()),
                                unrecorded,
                            )),
                        };
                    }
                    // No body came and none is released: the headers pass
                    // as they are.
                    ResponseEnd::Headers if body.is_empty() => {
                        return Step::Reply(reported(
                            continue_headers(EnvoyResponseKind::Response),
                            unrecorded,
                        ));
                    }
                    ResponseEnd::Headers => Phase::Headers,
                    ResponseEnd::Body => Phase::Body,
                };
                let mutation = HeaderMutation {
                    set_headers: vec![HeaderValueOption::overwrite(
                        "content-length",
                        body.len().to_string().as_bytes(),
                    )],
                    remove_headers: vec![
                        "transfer-encoding".to_owned(),
                        RECORD_HEADER.to_owned(),
                        OPERATION_HEADER.to_owned(),
                    ],
                };
                Step::Reply(reported(
                    replace_body(EnvoyResponseKind::Response, phase, body, Some(mutation)),
                    unrecorded,
                ))
            }
            Ruled::Withhold(response) => Step::Last(reported(
                immediate(&response, self.request_id.as_ref()),
                unrecorded,
            )),
        }
    }

    /// Settles what the stream left and ends the gRPC body.
    async fn end(mut self, status: Status) {
        // An admitted call whose body never came: dropping the table entry
        // makes its thread abandon it.
        drop(self.waiting.take());
        if let Some((sent, _hooks)) = self.sent.take() {
            // Forwarded, and the stream ended before the response: the
            // backend may or may not have acted. Detach so outer cancellation
            // cannot drop outcome recording.
            let operation = sent.operation().clone();
            let task_operation = operation.clone();
            let gateway = Arc::clone(&self.server.gateway);
            let task = tokio::spawn(async move {
                let (mut refused, record) = sent.no_answer().await.into_parts();
                if let Some(debt) = refused.take_debt()
                    && !gateway.settle_with_receipt(debt)
                {
                    tracing::error!(
                        operation = %task_operation,
                        "recording a settlement receipt for an abandoned backend call failed"
                    );
                }
                gateway.outcome_recorded(record);
            });
            if let Err(error) = task.await {
                tracing::error!(%error, operation = %operation, "recording an abandoned backend outcome failed");
            }
        }
        if let Some(sender) = self.sender.take() {
            sender.finish(status).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::mpsc::sync_channel;
    use std::thread::ThreadId;
    use std::time::Duration;

    use super::CallWorkerPool;

    /// A job reports its thread id before the worker decrements `active_jobs`.
    /// Waiting for that idle point keeps the next submission from racing the
    /// previous job's completion accounting.
    fn wait_until_idle(pool: &CallWorkerPool) {
        let started = std::time::Instant::now();
        loop {
            let idle = {
                let state = pool.inner.state.lock().expect("pool lock");
                state.active_jobs == 0 && state.queue.is_empty()
            };
            if idle {
                return;
            }
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "worker pool did not become idle"
            );
            std::thread::yield_now();
        }
    }

    #[test]
    fn worker_pool_reuses_idle_threads_avoids_hol_blocking_and_survives_panics() {
        let pool = CallWorkerPool::new(2);

        // 1. Sequential jobs reuse the exact same OS worker thread.
        let (tx1, rx1) = sync_channel::<ThreadId>(1);
        assert!(
            pool.execute(Box::new(move || {
                assert!(tx1.send(std::thread::current().id()).is_ok());
            }))
            .is_ok()
        );
        let first_tid = rx1
            .recv_timeout(Duration::from_secs(2))
            .expect("first worker reports its thread");
        wait_until_idle(&pool);

        let (tx2, rx2) = sync_channel::<ThreadId>(1);
        assert!(
            pool.execute(Box::new(move || {
                assert!(tx2.send(std::thread::current().id()).is_ok());
            }))
            .is_ok()
        );
        let second_tid = rx2
            .recv_timeout(Duration::from_secs(2))
            .expect("reused worker reports its thread");
        assert_eq!(first_tid, second_tid);
        wait_until_idle(&pool);

        // 2. While one worker is blocked on a long job, a concurrent job runs on
        //    another worker instead of queueing behind the blocked job.
        let (entered_tx, entered_rx) = sync_channel::<ThreadId>(1);
        let (release_tx, release_rx) = sync_channel::<()>(1);
        assert!(
            pool.execute(Box::new(move || {
                assert!(entered_tx.send(std::thread::current().id()).is_ok());
                assert!(release_rx.recv_timeout(Duration::from_secs(5)).is_ok());
            }))
            .is_ok()
        );
        let blocked_tid = entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("blocked worker reports its thread");

        let (concurrent_tx, concurrent_rx) = sync_channel::<ThreadId>(1);
        assert!(
            pool.execute(Box::new(move || {
                assert!(concurrent_tx.send(std::thread::current().id()).is_ok());
            }))
            .is_ok()
        );
        let concurrent_tid = concurrent_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("concurrent worker reports its thread");
        assert_ne!(concurrent_tid, blocked_tid);
        assert!(release_tx.send(()).is_ok());
        wait_until_idle(&pool);

        // 3. A panicking job does not kill the worker thread or wedge active_jobs.
        assert!(
            pool.execute(Box::new(|| {
                std::panic::resume_unwind(Box::new("simulated call panic"));
            }))
            .is_ok()
        );
        let (after_tx, after_rx) = sync_channel::<bool>(1);
        assert!(
            pool.execute(Box::new(move || {
                assert!(after_tx.send(true).is_ok());
            }))
            .is_ok()
        );
        assert_eq!(after_rx.recv_timeout(Duration::from_secs(2)), Ok(true));

        // 4. If the only worker fails to spawn, work queued against that
        //    reservation is dropped instead of left waiting for a worker.
        let failing_pool = Arc::new(CallWorkerPool::new(1));
        let (entered_tx, entered_rx) = sync_channel::<()>(1);
        let (release_tx, release_rx) = sync_channel::<()>(1);
        let spawn_pool = Arc::clone(&failing_pool);
        let spawn_thread = std::thread::spawn(move || {
            spawn_pool.execute_with_spawner(Box::new(|| {}), move |_inner, _job| {
                entered_tx.send(()).expect("spawn attempt starts");
                release_rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("spawn attempt is released");
                Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "simulated spawn failure",
                ))
            })
        });
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("first spawn is in flight");

        let (queued_tx, queued_rx) = sync_channel::<()>(1);
        assert!(
            failing_pool
                .execute(Box::new(move || {
                    queued_tx
                        .send(())
                        .expect("queued job runs only if a worker starts");
                }))
                .is_ok()
        );
        release_tx.send(()).expect("release the failed spawn");
        let spawn_err = spawn_thread
            .join()
            .expect("spawn thread joins")
            .expect_err("spawn failure is returned");
        assert_eq!(spawn_err.kind(), std::io::ErrorKind::WouldBlock);
        assert!(
            queued_rx.recv_timeout(Duration::from_millis(200)).is_err(),
            "queued work must not run after the only worker fails to spawn"
        );
        let state = failing_pool.inner.state.lock().expect("pool lock");
        assert_eq!(state.alive, 0);
        assert_eq!(state.active_jobs, 0);
        assert!(state.queue.is_empty());
    }
}
