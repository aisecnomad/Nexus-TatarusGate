//! The two gRPC methods Envoy calls, over [`crate::flow`].
//!
//! - `/envoy.service.auth.v3.Authorization/Check` (unary): gates 1 to 3 on
//!   the request headers. An allowed call is answered with a one-time
//!   handle in the `ext_authz` dynamic metadata; the presented token and the
//!   caller stay in the gateway, under that handle.
//! - `/envoy.service.ext_proc.v3.ExternalProcessor/Process` (bidirectional):
//!   takes the handle from the metadata Envoy forwards from `ext_authz`,
//!   runs gates 1 to 7 on the buffered body, answers the request body with
//!   exactly the bound bytes and the exchanged credential, refuses anything
//!   Envoy sends about the request after that, and runs gate 8 on the
//!   response.
//!
//! Every other path is answered `UNIMPLEMENTED`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming};
use tatarus_core::{Reason, RouteId, Sha256Digest, SpiffeId, Stage, TraceId};
use tatarus_crypto::sha256;
use tatarus_envoy::{ExtProcBodyMode, HeaderMutation, StreamSettings};
use tatarus_mcp::RequestId;
use tatarus_pep::{Caller, Dispatched};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use crate::flow::{
    self, AuthzVerdict, BodyInput, BodyVerdict, CallInput, Immediate, Release, ResponseFacts,
};
use crate::grpc::{self, Decoder, GrpcBody, Status};
use crate::ports::{AdmissionSlot, Backends};
use crate::proto;

/// The `ext_authz` method path.
pub const CHECK_PATH: &str = "/envoy.service.auth.v3.Authorization/Check";
/// The `ext_proc` method path.
pub const PROCESS_PATH: &str = "/envoy.service.ext_proc.v3.ExternalProcessor/Process";
/// The `context_extensions` key naming the Registry route, set per Envoy
/// route in `check_settings`.
pub const ROUTE_EXTENSION: &str = "tatarus_route";
/// The dynamic-metadata namespace Envoy files `ext_authz` metadata under,
/// and forwards to `ext_proc` through `metadata_options`.
pub const AUTHZ_NAMESPACE: &str = "envoy.filters.http.ext_authz";
/// The dynamic-metadata field carrying the one-time handle.
pub const HANDLE_FIELD: &str = "tatarus_handle";

/// How the gateway serves.
#[derive(Debug, Clone)]
pub struct GatewaySettings {
    /// Largest gRPC message accepted, in bytes.
    pub max_message_bytes: usize,
    /// Longest an `ext_authz` check may take, whatever `grpc-timeout` says.
    pub check_deadline: Duration,
    /// Longest the gates 1 to 7 decision on a body may take.
    pub decision_deadline: Duration,
    /// How long an `ext_authz` handle waits for its `ext_proc` stream.
    pub handle_ttl: Duration,
    /// Most handles held at once; a check past this is refused.
    pub max_handles: usize,
    /// The stream settings the deployed Envoy configuration declares
    /// (audited with `tatarus_envoy::audit_envoy_config` at start-up). The
    /// body mode and observability flag are replaced by what Envoy reports
    /// on each stream.
    pub stream: StreamSettings,
    /// Thumbprint of the Envoy egress identity exchanged credentials are
    /// bound to (`cnf`).
    pub sender_cnf_thumbprint: Sha256Digest,
}

/// One `ext_authz` handle waiting for its `ext_proc` stream.
struct Stash {
    created: Instant,
    input: CallInput,
}

/// The gateway: settings, backends and the handles in flight.
pub struct Gateway {
    backends: Backends,
    settings: GatewaySettings,
    handles: Mutex<HashMap<[u8; 16], Stash>>,
}

impl std::fmt::Debug for Gateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gateway")
            .field("backends", &self.backends)
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl Gateway {
    /// A gateway deciding with `backends`.
    #[must_use]
    pub fn new(backends: Backends, settings: GatewaySettings) -> Self {
        Self {
            backends,
            settings,
            handles: Mutex::new(HashMap::new()),
        }
    }

    /// The backends.
    #[must_use]
    pub const fn backends(&self) -> &Backends {
        &self.backends
    }

    /// Serves one gRPC request.
    pub async fn handle(self: Arc<Self>, request: Request<Incoming>) -> Response<GrpcBody> {
        if !is_grpc(request.headers()) {
            return grpc::trailers_only(Status::UNSUPPORTED_ENCODING);
        }
        if request.method() != http::Method::POST {
            return grpc::trailers_only(Status::UNIMPLEMENTED_METHOD);
        }
        let timeout = match request.headers().get("grpc-timeout") {
            Some(value) => match grpc::parse_timeout(value) {
                Ok(timeout) => Some(timeout),
                Err(status) => return grpc::trailers_only(status),
            },
            None => None,
        };
        match request.uri().path() {
            CHECK_PATH => {
                let deadline = timeout.map_or(self.settings.check_deadline, |t| {
                    t.min(self.settings.check_deadline)
                });
                let body = request.into_body();
                match tokio::time::timeout(deadline, self.check(body)).await {
                    Ok(response) => response,
                    Err(_) => grpc::trailers_only(Status::DEADLINE),
                }
            }
            PROCESS_PATH => {
                let (sender, receiver) = mpsc::channel(8);
                let body = request.into_body();
                tokio::spawn(async move {
                    self.process(body, sender, timeout).await;
                });
                grpc::reply(GrpcBody::streaming(receiver))
            }
            _ => grpc::trailers_only(Status::UNIMPLEMENTED_METHOD),
        }
    }

    // -----------------------------------------------------------------------
    // ext_authz
    // -----------------------------------------------------------------------

    async fn check(self: &Arc<Self>, body: Incoming) -> Response<GrpcBody> {
        let message = match read_unary(body, self.settings.max_message_bytes).await {
            Ok(message) => message,
            Err(status) => return grpc::trailers_only(status),
        };
        let check: proto::CheckRequest = match grpc::decode(message) {
            Ok(check) => check,
            Err(status) => return grpc::trailers_only(status),
        };
        let Some(attributes) = check.attributes else {
            return grpc::trailers_only(Status::MALFORMED);
        };
        let Some(http_request) = attributes.request.and_then(|r| r.http) else {
            return grpc::trailers_only(Status::MALFORMED);
        };
        let headers = check_headers(&http_request);
        let trace_id = trace_id(headers.iter().map(|(n, v)| (n.as_str(), v.as_bytes())));
        let route = attributes
            .context_extensions
            .get(ROUTE_EXTENSION)
            .and_then(|r| RouteId::parse(r).ok());
        let Some(route) = route else {
            return denied(&Immediate::refuse(
                None,
                Reason::RouteForbidden,
                Stage::Admit,
                &trace_id,
            ));
        };
        let caller = attributes
            .source
            .as_ref()
            .filter(|peer| !peer.principal.is_empty())
            .map(|peer| SpiffeId::parse(&peer.principal));
        let caller = match caller {
            Some(Ok(id)) => Some(Caller::Workload { id, instance: None }),
            Some(Err(_)) => {
                return denied(&Immediate::refuse(
                    None,
                    Reason::Unauthenticated,
                    Stage::Authenticate,
                    &trace_id,
                ));
            }
            None => None,
        };
        let token = bearer(&headers);
        let certificate = attributes
            .source
            .as_ref()
            .and_then(|peer| certificate_thumbprint(&peer.certificate));
        let mut names: Vec<String> = headers.iter().map(|(n, _)| n.clone()).collect();
        for pseudo in [":method", ":path"] {
            if !names.iter().any(|n| n == pseudo) {
                names.push(pseudo.to_owned());
            }
        }
        let input = CallInput {
            trace_id,
            route,
            caller,
            token,
            certificate,
        };
        let gateway = Arc::clone(self);
        let joined = tokio::task::spawn_blocking(move || {
            let verdict = flow::authorize(&gateway.backends, &input, &names);
            (verdict, input)
        })
        .await;
        let Ok((verdict, input)) = joined else {
            return grpc::trailers_only(Status::INTERNAL);
        };
        match verdict {
            AuthzVerdict::Deny(immediate) => denied(&immediate),
            AuthzVerdict::Allow { header_mutation } => {
                let trace_id = input.trace_id.clone();
                let Some(handle) = self.stash(input) else {
                    return denied(&Immediate::refuse(
                        None,
                        Reason::Overloaded,
                        Stage::Admit,
                        &trace_id,
                    ));
                };
                allowed(&header_mutation, &handle)
            }
        }
    }

    fn stash(&self, input: CallInput) -> Option<String> {
        let handle: [u8; 16] = tatarus_crypto::random::random_array().ok()?;
        let mut handles = self.handles.lock().unwrap_or_else(PoisonError::into_inner);
        let ttl = self.settings.handle_ttl;
        handles.retain(|_, stash| stash.created.elapsed() < ttl);
        if handles.len() >= self.settings.max_handles {
            return None;
        }
        handles.insert(
            handle,
            Stash {
                created: Instant::now(),
                input,
            },
        );
        Some(hex_lower(&handle))
    }

    fn take(&self, handle: &str) -> Option<CallInput> {
        let key = parse_handle(handle)?;
        let mut handles = self.handles.lock().unwrap_or_else(PoisonError::into_inner);
        let stash = handles.remove(&key)?;
        (stash.created.elapsed() < self.settings.handle_ttl).then_some(stash.input)
    }

    // -----------------------------------------------------------------------
    // ext_proc
    // -----------------------------------------------------------------------

    async fn process(
        self: Arc<Self>,
        mut body: Incoming,
        sender: mpsc::Sender<Frame<Bytes>>,
        timeout: Option<Duration>,
    ) {
        let mut stream = Stream {
            gateway: Arc::clone(&self),
            sender,
            phase: Phase::Headers,
            protocol: None,
            observability_mode: false,
            metadata: None,
        };
        let mut decoder = Decoder::new(self.settings.max_message_bytes);
        let started = tokio::time::Instant::now();
        let stream_deadline = timeout.map(|t| started.checked_add(t).unwrap_or(started));
        loop {
            let message = match decoder.next_message() {
                Ok(Some(message)) => message,
                Ok(None) => {
                    let frame = match stream_deadline {
                        Some(deadline) => {
                            match tokio::time::timeout_at(deadline, body.frame()).await {
                                Ok(frame) => frame,
                                Err(_) => {
                                    stream.fail(Status::DEADLINE).await;
                                    return;
                                }
                            }
                        }
                        None => body.frame().await,
                    };
                    match frame {
                        Some(Ok(frame)) => {
                            if let Ok(data) = frame.into_data()
                                && let Err(status) = decoder.push(&data)
                            {
                                stream.fail(status).await;
                                return;
                            }
                            continue;
                        }
                        Some(Err(_)) => {
                            stream.fail(Status::INTERNAL).await;
                            return;
                        }
                        None => {
                            if decoder.has_partial() {
                                stream.fail(Status::MALFORMED).await;
                            } else {
                                stream.finish().await;
                            }
                            return;
                        }
                    }
                }
                Err(status) => {
                    stream.fail(status).await;
                    return;
                }
            };
            let request: proto::ProcessingRequest = match grpc::decode(message) {
                Ok(request) => request,
                Err(status) => {
                    stream.fail(status).await;
                    return;
                }
            };
            if !stream.on_message(request).await {
                return;
            }
        }
    }
}

/// Where an `ext_proc` stream is.
enum Phase {
    /// Waiting for the request headers.
    Headers,
    /// Waiting for the complete request body.
    Body {
        input: CallInput,
        header_names: Vec<String>,
        headers: HeaderMap,
    },
    /// The call was released upstream; waiting for the response.
    Released {
        dispatched: Dispatched,
        request_id: RequestId,
        slot: Option<AdmissionSlot>,
    },
    /// The response is a reply Envoy made itself before this stream saw
    /// the request (an `ext_authz` denial, for one); it passes unchanged.
    LocalReply,
    /// Nothing more is accepted.
    Done,
}

struct Stream {
    gateway: Arc<Gateway>,
    sender: mpsc::Sender<Frame<Bytes>>,
    phase: Phase,
    protocol: Option<proto::ProtocolConfiguration>,
    observability_mode: bool,
    metadata: Option<proto::Metadata>,
}

impl Stream {
    fn backends(&self) -> &Backends {
        &self.gateway.backends
    }

    /// Handles one message. Returns `false` when the stream is over.
    async fn on_message(&mut self, request: proto::ProcessingRequest) -> bool {
        use proto::processing_request::Request as Req;
        if self.protocol.is_none() {
            self.protocol = request.protocol_config;
        }
        self.observability_mode |= request.observability_mode;
        if self.metadata.is_none() {
            self.metadata = request.metadata_context;
        }
        let Some(message) = request.request else {
            self.fail(Status::MALFORMED).await;
            return false;
        };
        let phase = std::mem::replace(&mut self.phase, Phase::Done);
        match (message, phase) {
            (Req::RequestHeaders(headers), Phase::Headers) => {
                self.on_request_headers(headers).await
            }
            (
                Req::RequestBody(body),
                Phase::Body {
                    input,
                    header_names,
                    headers,
                },
            ) => {
                self.on_request_body(body, input, header_names, headers)
                    .await
            }
            (
                Req::RequestBody(_) | Req::RequestTrailers(_),
                Phase::Released {
                    dispatched,
                    request_id,
                    slot,
                },
            ) => {
                // Envoy is sending more of the request after the decision:
                // the body that would go upstream is not the one decided on.
                flow::no_answer(self.backends(), dispatched);
                drop(slot);
                let trace = self.trace_hint();
                self.immediate(&Immediate::refuse(
                    Some(&request_id),
                    Reason::HeaderBodyMismatch,
                    Stage::Dispatch,
                    &trace,
                ))
                .await;
                false
            }
            (
                Req::ResponseHeaders(headers),
                Phase::Released {
                    dispatched,
                    request_id,
                    slot,
                },
            ) => {
                let event_stream = headers
                    .headers
                    .as_ref()
                    .and_then(|h| h.get("content-type"))
                    .is_some_and(|v| v.trim_ascii_start().starts_with(b"text/event-stream"));
                if headers.end_of_stream || event_stream {
                    return self
                        .gate_eight(dispatched, slot, ResponseFacts { event_stream }, true)
                        .await;
                }
                self.phase = Phase::Released {
                    dispatched,
                    request_id,
                    slot,
                };
                self.send(&headers_continue(true)).await
            }
            (
                Req::ResponseBody(body),
                Phase::Released {
                    dispatched, slot, ..
                },
            ) => {
                let facts = ResponseFacts {
                    event_stream: !body.end_of_stream,
                };
                self.gate_eight(dispatched, slot, facts, false).await
            }
            (Req::ResponseHeaders(headers), Phase::Headers) => {
                // Envoy opened this stream for the response alone: the
                // request never reached this filter, so the router never
                // ran and nothing went upstream. This is Envoy's own local
                // reply (an `ext_authz` denial, a 404), and it passes as is.
                if !headers.end_of_stream {
                    self.phase = Phase::LocalReply;
                }
                self.send(&headers_continue(true)).await
            }
            (Req::ResponseBody(body), Phase::LocalReply) => {
                if !body.end_of_stream {
                    self.phase = Phase::LocalReply;
                }
                self.send(&proto::ProcessingResponse {
                    response: Some(proto::processing_response::Response::ResponseBody(
                        proto::BodyResponse {
                            response: Some(proto::CommonResponse::default()),
                        },
                    )),
                })
                .await
            }
            (Req::ResponseTrailers(_), Phase::Done | Phase::LocalReply) => {
                self.send(&proto::ProcessingResponse {
                    response: Some(proto::processing_response::Response::ResponseTrailers(
                        proto::TrailersResponse::default(),
                    )),
                })
                .await
            }
            (_, phase) => {
                self.phase = phase;
                self.fail(Status::OUT_OF_ORDER).await;
                false
            }
        }
    }

    async fn on_request_headers(&mut self, headers: proto::HttpHeaders) -> bool {
        let handle = self
            .metadata
            .as_ref()
            .and_then(|m| m.filter_metadata.get(AUTHZ_NAMESPACE))
            .and_then(|s| s.string(HANDLE_FIELD))
            .map(str::to_owned);
        let input = handle.and_then(|h| self.gateway.take(&h));
        let map = headers.headers.unwrap_or_default();
        let trace = trace_id(map.headers.iter().map(|h| (h.key.as_str(), h.bytes())));
        let Some(input) = input else {
            // No `ext_authz` decision for this request: a route that skips
            // `ext_authz`, a replayed handle, or one that expired.
            self.immediate(&Immediate::refuse(
                None,
                Reason::Unauthenticated,
                Stage::Authenticate,
                &trace,
            ))
            .await;
            return false;
        };
        let buffered = self.protocol.as_ref().is_some_and(|p| {
            p.request_body_mode == proto::BODY_SEND_MODE_BUFFERED
                && p.response_body_mode == proto::BODY_SEND_MODE_BUFFERED
        });
        if !buffered || headers.end_of_stream {
            // The request and response bodies must reach the gateway whole,
            // and a tools/call has a body.
            let reason = if buffered {
                Reason::MalformedRequest
            } else {
                Reason::PolicyError
            };
            self.immediate(&Immediate::refuse(
                None,
                reason,
                Stage::Validate,
                &input.trace_id,
            ))
            .await;
            return false;
        }
        let mut header_names = Vec::with_capacity(map.headers.len());
        let mut regular = HeaderMap::new();
        for header in &map.headers {
            let name = header.key.to_ascii_lowercase();
            if !name.starts_with(':')
                && let (Ok(n), Ok(v)) = (
                    HeaderName::from_bytes(name.as_bytes()),
                    HeaderValue::from_bytes(header.bytes()),
                )
            {
                regular.append(n, v);
            }
            header_names.push(name);
        }
        self.phase = Phase::Body {
            input,
            header_names,
            headers: regular,
        };
        self.send(&headers_continue(false)).await
    }

    async fn on_request_body(
        &mut self,
        body: proto::HttpBody,
        input: CallInput,
        header_names: Vec<String>,
        headers: HeaderMap,
    ) -> bool {
        if !body.end_of_stream {
            // A body in more than one message is not the buffered body the
            // decision would cover.
            self.immediate(&Immediate::refuse(
                None,
                Reason::HeaderBodyMismatch,
                Stage::Validate,
                &input.trace_id,
            ))
            .await;
            return false;
        }
        let declared = headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok());
        if declared.is_some_and(|len| len != body.body.len()) {
            self.immediate(&Immediate::refuse(
                None,
                Reason::HeaderBodyMismatch,
                Stage::Validate,
                &input.trace_id,
            ))
            .await;
            return false;
        }
        let mut stream = self.gateway.settings.stream.clone();
        stream.observability_mode = self.observability_mode;
        stream.processing_mode.request_body_mode = ExtProcBodyMode::Buffered;
        stream.processing_mode.response_body_mode = ExtProcBodyMode::Buffered;
        let trace = input.trace_id.clone();
        let gateway = Arc::clone(&self.gateway);
        let (tx, mut rx) = oneshot::channel::<BodyVerdict>();
        let blocking = tokio::task::spawn_blocking(move || {
            let verdict = flow::decide(
                &gateway.backends,
                &input,
                BodyInput {
                    header_names: &header_names,
                    headers: &headers,
                    body: body.body,
                    stream: &stream,
                    sender_cnf_thumbprint: &gateway.settings.sender_cnf_thumbprint,
                },
            );
            if let Err(verdict) = tx.send(verdict) {
                discard(&gateway.backends, verdict);
            }
        });
        let deadline = self.gateway.settings.decision_deadline;
        let verdict = match tokio::time::timeout(deadline, &mut rx).await {
            Ok(Ok(verdict)) => verdict,
            Ok(Err(_)) => {
                drop(blocking);
                self.immediate(&Immediate::refuse(
                    None,
                    Reason::DependencyUnavailable,
                    Stage::Authorize,
                    &trace,
                ))
                .await;
                return false;
            }
            Err(_) => {
                // Too late: refuse, and end whatever the decision produces.
                rx.close();
                if let Ok(verdict) = rx.try_recv() {
                    discard(self.backends(), verdict);
                }
                drop(blocking);
                self.immediate(&Immediate::refuse(
                    None,
                    Reason::DependencyUnavailable,
                    Stage::Authorize,
                    &trace,
                ))
                .await;
                return false;
            }
        };
        match verdict {
            BodyVerdict::Refuse(immediate) => {
                self.immediate(&immediate).await;
                false
            }
            BodyVerdict::Forward(release) => self.release(release, &trace).await,
        }
    }

    async fn release(&mut self, release: Release, trace: &TraceId) -> bool {
        let Release {
            body,
            header_mutation,
            dispatched,
            binding,
            request_id,
            slot,
        } = release;
        let response = proto::ProcessingResponse {
            response: Some(proto::processing_response::Response::RequestBody(
                proto::BodyResponse {
                    response: Some(proto::CommonResponse {
                        status: proto::COMMON_RESPONSE_CONTINUE,
                        header_mutation: Some(ext_proc_mutation(&header_mutation)),
                        body_mutation: Some(proto::BodyMutation {
                            mutation: Some(proto::body_mutation::Mutation::Body(body)),
                        }),
                        clear_route_cache: false,
                    }),
                },
            )),
        };
        drop(header_mutation);
        // The last check before the bytes leave: the body in the reply is
        // the one the binding digests (the byte-exact mutation gap).
        let outgoing = match &response.response {
            Some(proto::processing_response::Response::RequestBody(proto::BodyResponse {
                response: Some(common),
            })) => common
                .body_mutation
                .as_ref()
                .and_then(|m| m.mutation.as_ref()),
            _ => None,
        };
        let exact = matches!(
            outgoing,
            Some(proto::body_mutation::Mutation::Body(bytes)) if sha256(bytes) == binding.digest()
        );
        if !exact {
            flow::not_sent(self.backends(), dispatched);
            self.immediate(&Immediate::refuse(
                Some(&request_id),
                Reason::HeaderBodyMismatch,
                Stage::Dispatch,
                trace,
            ))
            .await;
            return false;
        }
        if !self.send(&response).await {
            flow::not_sent(self.backends(), dispatched);
            return false;
        }
        self.phase = Phase::Released {
            dispatched,
            request_id,
            slot,
        };
        true
    }

    async fn gate_eight(
        &mut self,
        dispatched: Dispatched,
        slot: Option<AdmissionSlot>,
        facts: ResponseFacts,
        at_headers: bool,
    ) -> bool {
        let result = flow::respond(self.backends(), dispatched, facts);
        drop(slot);
        match result {
            Ok(()) => {
                let response = if at_headers {
                    headers_continue(true)
                } else {
                    proto::ProcessingResponse {
                        response: Some(proto::processing_response::Response::ResponseBody(
                            proto::BodyResponse {
                                response: Some(proto::CommonResponse::default()),
                            },
                        )),
                    }
                };
                self.send(&response).await
            }
            Err(immediate) => {
                self.immediate(&immediate).await;
                false
            }
        }
    }

    fn trace_hint(&self) -> TraceId {
        random_trace()
    }

    async fn send(&self, response: &proto::ProcessingResponse) -> bool {
        match grpc::encode(response) {
            Ok(bytes) => self.sender.send(Frame::data(bytes)).await.is_ok(),
            Err(_) => false,
        }
    }

    /// Answers with an immediate response and closes the stream.
    async fn immediate(&mut self, immediate: &Immediate) {
        let response = proto::ProcessingResponse {
            response: Some(proto::processing_response::Response::ImmediateResponse(
                immediate_response(immediate),
            )),
        };
        let _ = self.send(&response).await;
        self.close(Status::OK).await;
    }

    /// Ends the stream with `status`, ending any call in flight as one
    /// whose outcome is unknown.
    async fn fail(&mut self, status: Status) {
        if let Phase::Released { dispatched, .. } = std::mem::replace(&mut self.phase, Phase::Done)
        {
            flow::no_answer(self.backends(), dispatched);
        }
        self.close(status).await;
    }

    /// Envoy closed its side: end any call in flight, then close ours.
    async fn finish(&mut self) {
        self.fail(Status::OK).await;
    }

    async fn close(&mut self, status: Status) {
        self.phase = Phase::Done;
        self.sender
            .send(Frame::trailers(status.to_headers()))
            .await
            .unwrap_or_default();
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if let Phase::Released { dispatched, .. } = std::mem::replace(&mut self.phase, Phase::Done)
        {
            flow::no_answer(&self.gateway.backends, dispatched);
        }
    }
}

/// Ends a verdict nobody will send.
fn discard(backends: &Backends, verdict: BodyVerdict) {
    if let BodyVerdict::Forward(release) = verdict {
        flow::not_sent(backends, release.dispatched);
    }
}

fn headers_continue(response: bool) -> proto::ProcessingResponse {
    let headers = proto::HeadersResponse {
        response: Some(proto::CommonResponse::default()),
    };
    proto::ProcessingResponse {
        response: Some(if response {
            proto::processing_response::Response::ResponseHeaders(headers)
        } else {
            proto::processing_response::Response::RequestHeaders(headers)
        }),
    }
}

fn header_option(name: &str, value: &str, raw: bool) -> proto::HeaderValueOption {
    let header = if raw {
        proto::HeaderValue {
            key: name.to_owned(),
            value: String::new(),
            raw_value: value.as_bytes().to_vec(),
        }
    } else {
        proto::HeaderValue {
            key: name.to_owned(),
            value: value.to_owned(),
            raw_value: Vec::new(),
        }
    };
    proto::HeaderValueOption {
        header: Some(header),
        append_action: proto::OVERWRITE_IF_EXISTS_OR_ADD,
        keep_empty_value: false,
    }
}

fn ext_proc_mutation(mutation: &HeaderMutation) -> proto::HeaderMutation {
    proto::HeaderMutation {
        set_headers: mutation
            .set_headers()
            .iter()
            .map(|(name, value)| header_option(name, value, true))
            .collect(),
        remove_headers: mutation.remove_headers.clone(),
    }
}

fn immediate_response(immediate: &Immediate) -> proto::ImmediateResponse {
    proto::ImmediateResponse {
        status: Some(proto::HttpStatus {
            code: i32::from(immediate.status),
        }),
        headers: Some(proto::HeaderMutation {
            set_headers: immediate
                .headers
                .iter()
                .map(|(n, v)| header_option(n, v, true))
                .collect(),
            remove_headers: Vec::new(),
        }),
        body: Bytes::from(immediate.body.clone()),
        details: immediate.reason.as_str().to_owned(),
    }
}

fn denied(immediate: &Immediate) -> Response<GrpcBody> {
    let response = proto::CheckResponse {
        status: Some(proto::RpcStatus {
            code: i32::from(grpc::Code::PermissionDenied.value()),
            message: String::new(),
        }),
        http_response: Some(proto::check_response::HttpResponse::DeniedResponse(
            proto::DeniedHttpResponse {
                status: Some(proto::HttpStatus {
                    code: i32::from(immediate.status),
                }),
                headers: immediate
                    .headers
                    .iter()
                    .map(|(n, v)| header_option(n, v, false))
                    .collect(),
                body: String::from_utf8_lossy(&immediate.body).into_owned(),
            },
        )),
        dynamic_metadata: None,
    };
    unary(&response)
}

/// The `ext_authz` answer that lets the request on to `ext_proc`.
///
/// Envoy removes the untrusted headers `ext_authz` names, except the MCP
/// headers (`mcp-*`): `ext_proc` reads them to classify the message (a
/// legacy-era request is unreadable without `mcp-protocol-version` and
/// `mcp-session-id`) and removes them itself, with every other untrusted
/// header, in the mutation it releases the request with. Stock Envoy 1.40.2
/// showed this: removing them here made every call `EraUnknown`.
fn allowed(mutation: &HeaderMutation, handle: &str) -> Response<GrpcBody> {
    let headers_to_remove = mutation
        .remove_headers
        .iter()
        .filter(|name| !name.starts_with("mcp-"))
        .cloned()
        .collect();
    let response = proto::CheckResponse {
        status: Some(proto::RpcStatus::default()),
        http_response: Some(proto::check_response::HttpResponse::OkResponse(
            proto::OkHttpResponse {
                headers: Vec::new(),
                headers_to_remove,
            },
        )),
        dynamic_metadata: Some(proto::Struct::with_string(HANDLE_FIELD, handle.to_owned())),
    };
    unary(&response)
}

fn unary<M: prost::Message>(message: &M) -> Response<GrpcBody> {
    match grpc::encode(message) {
        Ok(bytes) => grpc::reply(GrpcBody::unary(bytes, Status::OK)),
        Err(status) => grpc::trailers_only(status),
    }
}

fn is_grpc(headers: &HeaderMap) -> bool {
    headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct == grpc::CONTENT_TYPE
                || ct.starts_with("application/grpc+proto")
                || ct.starts_with("application/grpc;")
        })
        && headers
            .get("grpc-encoding")
            .is_none_or(|v| v.as_bytes() == b"identity")
}

/// Reads exactly one message from a unary call's body.
async fn read_unary(mut body: Incoming, max: usize) -> Result<Bytes, Status> {
    let mut decoder = Decoder::new(max);
    let mut message = None;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| Status::INTERNAL)?;
        if let Ok(data) = frame.into_data() {
            decoder.push(&data)?;
            if let Some(next) = decoder.next_message()?
                && message.replace(next).is_some()
            {
                return Err(Status::WRONG_MESSAGE_COUNT);
            }
        }
        if body.is_end_stream() {
            break;
        }
    }
    if decoder.has_partial() {
        return Err(Status::MALFORMED);
    }
    message.ok_or(Status::WRONG_MESSAGE_COUNT)
}

/// The request headers of an `ext_authz` check, lowercase names: the
/// `header_map` when Envoy sends raw headers, the `headers` map otherwise.
fn check_headers(http_request: &proto::AttributeHttpRequest) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = match &http_request.header_map {
        Some(map) if !map.headers.is_empty() => map
            .headers
            .iter()
            .map(|h| {
                (
                    h.key.to_ascii_lowercase(),
                    String::from_utf8_lossy(h.bytes()).into_owned(),
                )
            })
            .collect(),
        _ => http_request
            .headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect(),
    };
    if !http_request.method.is_empty() && !headers.iter().any(|(n, _)| n == ":method") {
        headers.push((":method".to_owned(), http_request.method.clone()));
    }
    if !http_request.path.is_empty() && !headers.iter().any(|(n, _)| n == ":path") {
        headers.push((":path".to_owned(), http_request.path.clone()));
    }
    headers
}

/// The SHA-256 thumbprint of the leaf certificate in Envoy's
/// URL-encoded PEM `source.certificate`, if it holds one.
fn certificate_thumbprint(encoded: &str) -> Option<Sha256Digest> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    if encoded.is_empty() {
        return None;
    }
    let pem = percent_decode(encoded)?;
    let der = CertificateDer::from_pem_slice(&pem).ok()?;
    Some(sha256(der.as_ref()))
}

/// Decodes `%XX` escapes; any other `%` is malformed.
fn percent_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    while let Some((&first, tail)) = rest.split_first() {
        if first == b'%' {
            let (&[hi, lo], tail) = tail.split_first_chunk::<2>()?;
            let digit = |c: u8| {
                char::from(c)
                    .to_digit(16)
                    .and_then(|d| u8::try_from(d).ok())
            };
            out.push(digit(hi)?.checked_mul(16)?.checked_add(digit(lo)?)?);
            rest = tail;
        } else {
            out.push(first);
            rest = tail;
        }
    }
    Some(out)
}

/// The bearer token in `authorization`, if the caller presented one.
fn bearer(headers: &[(String, String)]) -> Option<Zeroizing<String>> {
    let (_, value) = headers.iter().find(|(n, _)| n == "authorization")?;
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty())
        .then(|| Zeroizing::new(token.to_owned()))
}

/// The trace of a request: the W3C `traceparent` trace id when the header
/// is well formed, a fresh random one otherwise.
fn trace_id<'a>(headers: impl Iterator<Item = (&'a str, &'a [u8])>) -> TraceId {
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("traceparent") {
            let trace = std::str::from_utf8(value)
                .ok()
                .and_then(|v| v.split('-').nth(1))
                .and_then(|t| TraceId::parse(t).ok());
            if let Some(trace) = trace {
                return trace;
            }
        }
    }
    random_trace()
}

fn random_trace() -> TraceId {
    loop {
        let bytes: [u8; 16] = tatarus_crypto::random::random_array().unwrap_or([0x5a; 16]);
        if let Ok(trace) = TraceId::parse(&hex_lower(&bytes)) {
            return trace;
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        for nibble in [byte >> 4, byte & 0x0f] {
            if let Some(&d) = DIGITS.get(usize::from(nibble)) {
                out.push(char::from(d));
            }
        }
    }
    out
}

fn parse_handle(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    for (slot, [hi, lo]) in out.iter_mut().zip(pairs) {
        let digit = |c: u8| {
            char::from(c)
                .to_digit(16)
                .and_then(|d| u8::try_from(d).ok())
        };
        *slot = digit(*hi)?.checked_mul(16)?.checked_add(digit(*lo)?)?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_round_trip_and_reject_other_text() {
        let bytes = [0xab_u8; 16];
        let text = hex_lower(&bytes);
        assert_eq!(parse_handle(&text), Some(bytes));
        assert_eq!(parse_handle("zz"), None);
        assert_eq!(parse_handle(&"g".repeat(32)), None);
    }

    #[test]
    fn bearer_tokens_are_read_case_insensitively() {
        let headers = vec![("authorization".to_owned(), "bEaReR abc.def".to_owned())];
        assert_eq!(
            bearer(&headers).as_deref().map(String::as_str),
            Some("abc.def")
        );
        let basic = vec![("authorization".to_owned(), "Basic abc".to_owned())];
        assert!(bearer(&basic).is_none());
    }

    #[test]
    fn traceparent_is_used_when_well_formed() {
        let id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let header = format!("00-{id}-00f067aa0ba902b7-01");
        let trace = trace_id([("traceparent", header.as_bytes())].into_iter());
        assert_eq!(trace.as_str(), id);
        let fresh = trace_id([("traceparent", b"garbage".as_slice())].into_iter());
        assert_ne!(fresh.as_str(), id);
    }
}
