//! The reference enforcement: the gates of `tatarus_envoy`, driven from the
//! wire.
//!
//! [`EnvoyPath`] is an [`Enforcement`] over an [`Assembly`]. The assembly is
//! the deployment's side: who the caller is, which backend a route is bound
//! to, and which services answer each gate. `EnvoyPath` is the part that does
//! not vary: it runs the same gate state machine as the in-process
//! `tatarus_envoy::run_envoy_request_path`, in the order Envoy's two filters
//! call it, and adds what only the wire shows.
//!
//! # The life of one request
//!
//! ```text
//!   Check ............ identify, gates 1-3 (ext_authz)
//!                      allow: headers to remove + claim    deny: refusal
//!   Process stream ... request headers   -> cross-check against the Check
//!                      continue
//!                      request body      -> gates 4-7 (the Engine, revocation
//!                                           at dispatch, intent, exchange)
//!                      release: the Engine's body + the credential
//!                                   or a refusal
//!                      response headers  -> continue
//!                      response body     -> gate 8 (inspect, record)
//!                      deliver: the released body       or a refusal
//! ```
//!
//! # What this driver decides itself
//!
//! - **What Envoy is doing.** The stream settings the gates audit are the
//!   assembly's account of the route, overlaid with what Envoy reports on the
//!   stream: the body modes, and whether the filter is in observability mode.
//!   What is observed replaces what is attested, so a filter changed behind
//!   the operator's back is refused rather than trusted. A stream that does
//!   not report its body modes is refused, because they are unverified.
//! - **That the stream is the request that was admitted.** The request id,
//!   method and path in the stream's headers must be those of the Check. A
//!   filter between the two that rewrote them has made the Check's decision
//!   about a different request.
//! - **That the exchange is whole.** The governed mode delivers a request
//!   and a response each in one piece. A body that is not marked complete,
//!   and any trailers, are refused (a request) or withheld (a response):
//!   gate 8 reads headers and body only, and trailers would pass unread.
//! - **That a release really replaces the body.** The reply to a request body
//!   always carries both the Engine's body and the header mutation. A request
//!   with no body can only be given a header mutation, so it is released
//!   only if the body the Engine authorised is empty too.
//! - **That nothing is left owing.** Every path that ends a call settles what
//!   it holds through [`Assembly::settle`], before the refusal is sent so a
//!   caller that retries at once does not meet the reservation it just
//!   gave up. A stream that ends after the release, before a response, is a
//!   call that may have reached the backend, and is accounted as one.
//!
//! # What the assembly owns
//!
//! Identity (a Check becomes a [`Call`]), the ports of the gates, the
//! exchange binding of each route, the response inspection and settlement.
//! The gate state machines are synchronous and their ports may wait on a
//! network, so every call into them is made through
//! [`tokio::task::block_in_place`], which needs a multi-threaded runtime;
//! every port is expected to keep to its own deadline.
//!
//! # Limits
//!
//! - A debt the assembly cannot take is counted ([`unsettled`]) and logged,
//!   not retried: a retry loop here has no bound that is not arbitrary. The
//!   reservation lapses with its own time to live.
//! - Header mutations on the release are the only ones made. The body of a
//!   refusal is the refusal JSON of ADR 0015, not a JSON-RPC envelope.

use std::sync::atomic::{AtomicU64, Ordering};

use tatarus_core::{OperationId, Reason, Refusal, RouteId, Stage, TraceId};
use tatarus_envoy::{
    DispatchIntentPort, EnvoyForward, EnvoyImmediateResponse, ExchangeBinding, ExtAuthzOutcome,
    ExtProcBodyMode, ExtProcRequestOutcome, ExtProcResponseOutcome, InboundHeaderNames,
    RouteAudiencePort, StreamSettings, TokenExchangePort, check_ext_authz, is_authorization_alias,
    process_ext_proc_request, process_ext_proc_response,
};
use tatarus_pep::{
    Admitted, Call, CallTag, Caller, Dispatched, Orphan, Port, PortFailure, Ports, PresentedToken,
    ResponseAnswer, ResponseReply, Target,
};
use tokio::task::block_in_place;
use zeroize::{Zeroize, Zeroizing};

use crate::grpc::{Code, Status};
use crate::proto::BodySendMode;
use crate::shell::{Enforcement, Lane};
use crate::stream::{Event, Fault, Observed, Stream};
use crate::translate::{self, AuthzRequest, HeaderList};

/// Debts the assembly could not take, since the process started.
static UNSETTLED: AtomicU64 = AtomicU64::new(0);

/// How many debts [`Assembly::settle`] has handed back since the process
/// started. Each is a reservation nobody released and a call nobody closed
/// in the Engine: it lapses with its own time to live, so a count that grows
/// is a settlement path that is down.
#[must_use]
pub fn unsettled() -> u64 {
    UNSETTLED.load(Ordering::Relaxed)
}

/// Who is calling, which route the request is on and what it is addressed
/// to, as the deployment reads them from a Check.
///
/// This crate does not interpret any of it: it is the assembly's judgment
/// from the request and from its own configuration, and the gates take it as
/// given.
pub struct Identified {
    /// The trace the call belongs to, from the request's `traceparent` when
    /// it is valid and minted otherwise.
    pub trace_id: TraceId,
    /// The route the call arrived on, from Envoy's route configuration and
    /// never from a header the caller chose.
    pub route: RouteId,
    /// Who the transport proved the caller to be.
    pub caller: Option<Caller>,
    /// The delegation token the caller presented. [`bearer_token`] reads the
    /// usual place.
    pub token: Option<Zeroizing<String>>,
    /// The Registry's facts about the route's backend,
    /// [`Target::unknown`] when the lookup did not succeed.
    pub target: Target,
}

impl std::fmt::Debug for Identified {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identified")
            .field("trace_id", &self.trace_id)
            .field("route", &self.route)
            .field("caller", &self.caller)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("target", &self.target)
            .finish()
    }
}

/// A backend's response, as gate 8 is shown it.
pub struct ResponseInspection<'a> {
    /// The call's tag, for the inspection to echo in its reply.
    pub tag: CallTag,
    /// The operation the call is recorded under.
    pub operation: &'a OperationId,
    /// The response's status code.
    pub status: u16,
    /// The response's headers, pseudo-headers included.
    pub headers: &'a HeaderList,
    /// The whole body. Ownership passes to the inspection, which wipes what
    /// it does not return.
    pub body: Vec<u8>,
}

impl std::fmt::Debug for ResponseInspection<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseInspection")
            .field("operation", &self.operation)
            .field("status", &self.status)
            .field("headers", &self.headers)
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

/// The deployment: what [`EnvoyPath`] needs that is not the same everywhere.
///
/// An implementation is shared by every request, so its methods take `&self`
/// and build what is per request (the ports, which hold the request's body)
/// fresh. The gate ports are synchronous and are called through
/// [`tokio::task::block_in_place`].
pub trait Assembly: Send + Sync + 'static {
    /// The ports of one call: token verification, revocation, admission,
    /// route rules, the Engine, revocation at dispatch and the route's
    /// audience.
    type Ports: Ports<Vec<u8>> + RouteAudiencePort + Send;
    /// Where the durable dispatch intent is written.
    type Intent: DispatchIntentPort + Send;
    /// The Token Service client.
    type Exchange: TokenExchangePort + Send;

    /// Reads a Check into the call it is.
    ///
    /// # Errors
    /// The refusal to answer the Check with, for a request the deployment
    /// cannot place: a route it does not know, an identity it cannot read.
    fn identify(&self, request: &AuthzRequest) -> Result<Identified, Refusal>;

    /// The ports for gates 1 to 3, which run on the Check, before any body.
    fn check_ports(&self) -> Self::Ports;

    /// The ports for gates 4 to 8, which run on the stream. `body` is the
    /// request body the Engine decides on; it is empty for a request with
    /// none. The ports own it from here and wipe it when done.
    fn stream_ports(&self, body: Vec<u8>) -> Self::Ports;

    /// Where the dispatch intent of one call is written.
    fn intent(&self) -> Self::Intent;

    /// The token exchange client of one call.
    fn exchange(&self) -> Self::Exchange;

    /// The exchange binding of `route`: the audience the Registry binds its
    /// backend to, the sender thumbprint of the egress identity and the hop
    /// budget. `None` for a route with no backend, which refuses the call.
    fn binding(&self, route: &RouteId) -> Option<ExchangeBinding>;

    /// The operator's account of `route`'s filter settings. What Envoy
    /// reports on the stream is laid over it: see the module documentation.
    fn baseline(&self, route: &RouteId) -> StreamSettings;

    /// Gate 8: inspects and records a backend response, and answers with
    /// what may be released. The reply must echo [`ResponseInspection::tag`]
    /// and name the operation.
    ///
    /// # Errors
    /// [`PortFailure`] when the inspection could not be done, which
    /// withholds the response.
    fn inspect_response(&self, inspection: ResponseInspection<'_>) -> Port<ResponseReply<Vec<u8>>>;

    /// Takes a call's debt: releases the reservation as
    /// [`Orphan::budget`] says and reports [`Orphan::outcome`] to the Engine.
    ///
    /// # Errors
    /// The orphan, when it could not be taken. It is counted and logged and
    /// not retried: see [`unsettled`].
    fn settle(&self, orphan: Orphan) -> Result<(), Orphan>;
}

/// How the path check ends when the forwarding binding may be absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResourcePath {
    /// A `POST` to the bound resource path.
    Accept,
    /// A binding exists and this request is not a `POST` to its path.
    Mismatch,
    /// No binding. The check fails closed; it is not skipped.
    Missing,
}

/// The path check for one Check.
///
/// `resource` is [`ExchangeBinding::audience`]'s path. `None` refuses the
/// call here, rather than letting it through to be refused on the stream
/// after a reservation.
pub(crate) fn resource_path(method: &str, path: &str, resource: Option<&str>) -> ResourcePath {
    match resource {
        None => ResourcePath::Missing,
        Some(resource) if method == "POST" && path == resource => ResourcePath::Accept,
        Some(_) => ResourcePath::Mismatch,
    }
}

/// The token of an `Authorization: Bearer <token>` header, if that is
/// exactly what the request carries.
///
/// The scheme is matched without regard to case and is followed by one space
/// and a token in the `token68` syntax of RFC 7235 (letters, digits and
/// `-._~+/`, then any `=` padding), which holds a compact JWT. Anything else
/// is `None`: another scheme, a second space, a control byte, an empty token,
/// or more than one `Authorization` header, so that a malformed credential
/// is no credential and Gate 1 refuses the call. An alias of the header
/// (`Authoriza_tion`, `Proxy-Authorization`) is never read: aliases are
/// stripped, not trusted.
#[must_use]
pub fn bearer_token(headers: &HeaderList) -> Option<Zeroizing<String>> {
    let mut found = headers.iter().filter(|(name, _)| *name == "authorization");
    let (_, value) = found.next()?;
    if found.next().is_some() {
        return None;
    }
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let unpadded = token.trim_end_matches('=');
    let syntax = |byte: u8| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
    };
    if unpadded.is_empty() || !unpadded.bytes().all(syntax) {
        return None;
    }
    Some(Zeroizing::new(token.to_owned()))
}

/// How a stream ends.
enum Ending {
    /// Answer with this refusal, then end the stream cleanly: Envoy turns
    /// the answer into the response to the caller.
    Answer(EnvoyImmediateResponse),
    /// There is nothing to answer with, or no one to answer: end with this
    /// status, which Envoy, failing closed, turns into an error response.
    Status(Status),
}

impl Ending {
    fn refusal(reason: Reason, stage: Stage, trace_id: &TraceId) -> Self {
        Self::Answer(EnvoyImmediateResponse::from_refusal(
            Refusal::new(reason, stage).with_trace(trace_id.clone()),
        ))
    }
}

/// Why a message of the exchange could not be used.
enum Stop {
    /// Refuse the call with this reason.
    Refuse(Reason, Stage),
    /// The stream is of no further use: end it with this status.
    End(Status),
}

impl Stop {
    const fn unexpected() -> Self {
        Self::End(Status::new(Code::InvalidArgument, "unexpected message"))
    }

    const fn ended() -> Self {
        Self::End(Status::new(Code::InvalidArgument, "the stream ended early"))
    }

    fn into_ending(self, trace_id: &TraceId) -> Ending {
        match self {
            Self::Refuse(reason, stage) => Ending::refusal(reason, stage, trace_id),
            Self::End(status) => Ending::Status(status),
        }
    }
}

impl From<Fault> for Stop {
    fn from(fault: Fault) -> Self {
        Self::End(status_of(fault))
    }
}

/// The status a stream ends with for a fault.
const fn status_of(fault: Fault) -> Status {
    match fault {
        Fault::Read(error) => error.status(),
        Fault::Malformed => Status::new(Code::InvalidArgument, "malformed message"),
        Fault::Observability => Status::new(Code::FailedPrecondition, "observability mode"),
        Fault::Deadline => Status::new(Code::DeadlineExceeded, "deadline exceeded"),
        Fault::Closed => Status::new(Code::Unavailable, "stream closed"),
        Fault::Encode => Status::new(Code::Internal, "internal error"),
    }
}

/// A request, read whole from the stream.
struct Inbound {
    headers: HeaderList,
    body: Vec<u8>,
    /// The headers ended the stream: there is no body message.
    bodyless: bool,
}

/// A response, read whole from the stream.
struct Outbound {
    /// `None` when the headers carry no status that is one.
    status: Option<u16>,
    headers: HeaderList,
    body: Vec<u8>,
    /// The body is the whole response: it is marked complete and no trailers
    /// follow. Anything else cannot be inspected.
    whole: bool,
    bodyless: bool,
}

/// The enforcement of Envoy's `ext_authz` and `ext_proc` calls, over an
/// [`Assembly`]. See the module documentation.
pub struct EnvoyPath<A> {
    assembly: A,
}

impl<A> std::fmt::Debug for EnvoyPath<A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvoyPath").finish_non_exhaustive()
    }
}

impl<A: Assembly> EnvoyPath<A> {
    /// The enforcement over `assembly`.
    #[must_use]
    pub const fn new(assembly: A) -> Self {
        Self { assembly }
    }

    /// The assembly.
    #[must_use]
    pub const fn assembly(&self) -> &A {
        &self.assembly
    }

    /// Takes a debt through the assembly. Nothing happens for `None`.
    fn settle(&self, debt: Option<Orphan>) {
        let Some(orphan) = debt else { return };
        let trace_id = orphan.trace_id().clone();
        let budget = orphan.budget();
        if let Err(unsettled) = block_in_place(|| self.assembly.settle(orphan)) {
            UNSETTLED.fetch_add(1, Ordering::Relaxed);
            tracing::error!(
                %trace_id,
                ?budget,
                outcome = ?unsettled.outcome(),
                "a call's debt could not be settled; its reservation lapses on its own"
            );
        }
    }

    /// Ends the stream as `ending` says.
    async fn conclude(&self, mut stream: Stream, ending: Ending) {
        let status = match ending {
            Ending::Answer(response) => match stream.send(translate::immediate(&response)).await {
                Ok(()) => Status::OK,
                Err(fault) => status_of(fault),
            },
            Ending::Status(status) => status,
        };
        stream.finish(status).await;
    }

    async fn enforce(&self, request: AuthzRequest, mut lane: Lane) {
        let identified = match self.assembly.identify(&request) {
            Ok(identified) => identified,
            Err(refusal) => {
                lane.deny(EnvoyImmediateResponse::from_refusal(refusal));
                return;
            }
        };
        let Identified {
            trace_id,
            route,
            caller,
            token,
            target,
        } = identified;
        // The gates govern the body, and Envoy forwards the method and the
        // path as the caller sent them: only a `POST` to the path of the
        // backend's resource, with no query, is the call the gates decide.
        // `ResourceUri` has one spelling, so the comparison is exact. The
        // resource is read from the binding the forward is made on, not from
        // the target of admission: the two come from different methods of the
        // assembly, and a target with no audience must not skip the check.
        // A route with no binding forwards nothing. That is refused here,
        // before a reservation, and not left to the stream.
        match resource_path(
            request.method(),
            request.path(),
            self.assembly
                .binding(&route)
                .as_ref()
                .map(|binding| binding.audience.path()),
        ) {
            ResourcePath::Accept => {}
            ResourcePath::Mismatch => {
                lane.deny(EnvoyImmediateResponse::from_refusal(
                    Refusal::new(Reason::RouteForbidden, Stage::Validate).with_trace(trace_id),
                ));
                return;
            }
            ResourcePath::Missing => {
                lane.deny(EnvoyImmediateResponse::from_refusal(
                    Refusal::new(Reason::PolicyError, Stage::Validate).with_trace(trace_id),
                ));
                return;
            }
        }
        // The token is borrowed by the call for as long as the call lives,
        // and the call by the admission that gates 1 to 3 give back.
        let call = Call {
            trace_id,
            route,
            caller,
            token: token
                .as_ref()
                .map(|token| PresentedToken::new(token.as_str())),
            target,
        };
        let Ok(names) = InboundHeaderNames::new(request.headers().names()) else {
            lane.deny(EnvoyImmediateResponse::from_refusal(
                Refusal::new(Reason::MalformedRequest, Stage::Authenticate)
                    .with_trace(call.trace_id.clone()),
            ));
            return;
        };

        let mut ports = self.assembly.check_ports();
        let outcome = block_in_place(|| check_ext_authz::<Vec<u8>, _>(&call, &names, &mut ports));
        match outcome {
            ExtAuthzOutcome::Deny {
                response,
                mut refused,
            } => {
                self.settle(refused.take_debt());
                lane.deny(response);
            }
            ExtAuthzOutcome::Allow {
                admitted,
                mut header_mutation,
            } => {
                let removals = std::mem::take(&mut header_mutation.remove_headers);
                if lane.allow(removals).is_err() {
                    // The Check ended first: no claim reached Envoy, so no
                    // stream will come.
                    self.settle(Some(admitted.abandon()));
                    return;
                }
                let Some(stream) = lane.stream().await else {
                    self.settle(Some(admitted.abandon()));
                    return;
                };
                self.drive(&call, admitted, &request, stream).await;
            }
        }
    }

    /// Gates 4 to 8 over one stream.
    async fn drive(
        &self,
        call: &Call<'_>,
        admitted: Admitted<'_>,
        check: &AuthzRequest,
        mut stream: Stream,
    ) {
        let tag = admitted.tag();
        let inbound = match read_request(&mut stream, check).await {
            Ok(inbound) => inbound,
            Err(stop) => {
                self.settle(Some(admitted.abandon()));
                self.conclude(stream, stop.into_ending(&call.trace_id))
                    .await;
                return;
            }
        };
        let Inbound {
            headers,
            body,
            bodyless,
        } = inbound;

        let Some(binding) = self.assembly.binding(&call.route) else {
            self.settle(Some(admitted.abandon()));
            self.conclude(
                stream,
                Ending::refusal(Reason::PolicyError, Stage::Validate, &call.trace_id),
            )
            .await;
            return;
        };
        let settings = overlay(
            self.assembly.baseline(&call.route),
            stream.observed(),
            &headers,
        );
        // The names to strip are those the processor is shown. The Check's answer
        // already had Envoy remove the names the Check saw, so they are not in the
        // stream, and they are not named again: Envoy's mutation rules refuse the
        // removal of some names (everything under `x-envoy-`) whether or not the
        // header is present, and `disallow_is_error`, which the audit requires,
        // turns that refusal into a 503 for the whole call. Naming them anyway made
        // every request that carried an `x-envoy-` header fail, and so would every
        // request through a listener that adds `x-envoy-external-address` itself
        // (observed against Envoy 1.40.2). A name still in the stream after the
        // Check's removal is named, so a removal Envoy refuses fails the call
        // closed instead of letting the header through.
        let Ok(names) = InboundHeaderNames::new(headers.names()) else {
            self.settle(Some(admitted.abandon()));
            self.conclude(
                stream,
                Ending::refusal(Reason::MalformedRequest, Stage::Validate, &call.trace_id),
            )
            .await;
            return;
        };
        drop(headers);

        let mut ports = self.assembly.stream_ports(body);
        let mut intent = self.assembly.intent();
        let mut exchange = self.assembly.exchange();
        let outcome = block_in_place(|| {
            process_ext_proc_request::<Vec<u8>, _, _, _>(
                call,
                admitted,
                &names,
                &settings,
                &binding,
                &mut ports,
                &mut intent,
                &mut exchange,
            )
        });
        match outcome {
            ExtProcRequestOutcome::Forward(forward) => {
                self.release(forward, tag, bodyless, stream).await;
            }
            ExtProcRequestOutcome::Pause {
                response,
                mut paused,
            } => {
                self.settle(paused.take_debt());
                self.conclude(stream, Ending::Answer(response)).await;
            }
            ExtProcRequestOutcome::Deny {
                response,
                mut refused,
            } => {
                self.settle(refused.take_debt());
                self.conclude(stream, Ending::Answer(response)).await;
            }
            ExtProcRequestOutcome::TokenExchangeFailed {
                response,
                mut exchange_refusal,
            } => {
                self.settle(exchange_refusal.take_debt());
                self.conclude(stream, Ending::Answer(response)).await;
            }
            ExtProcRequestOutcome::MisconfiguredStream {
                violations,
                response,
                orphan,
            } => {
                tracing::warn!(
                    trace_id = %call.trace_id,
                    ?violations,
                    "a stream was refused: the filter is not configured as governed routes require"
                );
                self.settle(Some(orphan));
                self.conclude(stream, Ending::Answer(response)).await;
            }
        }
    }

    /// Sends the release: the Engine's body and the credential. From here the
    /// call may reach the backend.
    async fn release(
        &self,
        forward: EnvoyForward,
        tag: CallTag,
        bodyless: bool,
        mut stream: Stream,
    ) {
        let (upstream, dispatched) = forward.dispatch();
        if bodyless && !upstream.body_replacement().is_empty() {
            // A request that has no body cannot be given one, and the one
            // that was authorised is not the one Envoy would forward.
            drop(upstream);
            let mut refused = dispatched.not_sent();
            self.settle(refused.take_debt());
            let response = EnvoyImmediateResponse::from_pep_refused(&refused);
            self.conclude(stream, Ending::Answer(response)).await;
            return;
        }
        let reply = if bodyless {
            translate::release_request_headers(upstream.header_mutation())
        } else {
            translate::release_request_body(
                upstream.body_replacement().to_vec(),
                upstream.header_mutation(),
            )
        };
        drop(upstream);
        if let Err(fault) = stream.send(reply).await {
            // The release was not taken, so nothing was sent.
            let mut refused = dispatched.not_sent();
            self.settle(refused.take_debt());
            self.conclude(stream, Ending::Status(status_of(fault)))
                .await;
            return;
        }
        self.complete(stream, dispatched, tag).await;
    }

    /// Gate 8: the backend's response, inspected and delivered or withheld.
    async fn complete(&self, mut stream: Stream, dispatched: Dispatched, tag: CallTag) {
        let outbound = match read_response(&mut stream).await {
            Ok(outbound) => outbound,
            Err(stop) => {
                // The call was sent and no response came back whole: it may
                // have done its work, and is accounted as one that did.
                let mut refused = dispatched.no_answer();
                self.settle(refused.take_debt());
                let ending = match stop {
                    Stop::Refuse(..) => {
                        Ending::Answer(EnvoyImmediateResponse::from_pep_refused(&refused))
                    }
                    Stop::End(status) => match status.code() {
                        // Envoy has stopped listening; there is nobody to
                        // tell what happened.
                        Code::Unavailable => Ending::Status(status),
                        Code::Ok
                        | Code::InvalidArgument
                        | Code::DeadlineExceeded
                        | Code::PermissionDenied
                        | Code::ResourceExhausted
                        | Code::FailedPrecondition
                        | Code::Unimplemented
                        | Code::Internal => {
                            Ending::Answer(EnvoyImmediateResponse::from_pep_refused(&refused))
                        }
                    },
                };
                self.conclude(stream, ending).await;
                return;
            }
        };
        let Outbound {
            status,
            headers,
            body,
            whole,
            bodyless,
        } = outbound;

        let reply = match (status, whole) {
            (Some(status), true) => {
                let inspected = block_in_place(|| {
                    self.assembly.inspect_response(ResponseInspection {
                        tag,
                        operation: dispatched.operation(),
                        status,
                        headers: &headers,
                        body,
                    })
                });
                // A response with no body cannot be given one.
                inspected.and_then(|reply| match &reply.answer {
                    ResponseAnswer::Release(released) if bodyless && !released.is_empty() => {
                        Err(PortFailure::Malformed)
                    }
                    ResponseAnswer::Release(_) | ResponseAnswer::Withhold => Ok(reply),
                })
            }
            (None, _) | (Some(_), false) => {
                let mut body = body;
                body.zeroize();
                Err(PortFailure::Malformed)
            }
        };
        drop(headers);

        match process_ext_proc_response(dispatched, reply) {
            ExtProcResponseOutcome::Deliver(delivery) => {
                tracing::debug!(operation = %delivery.operation(), "a response was released");
                let body = delivery.into_response();
                let message = if bodyless {
                    translate::continue_response_headers()
                } else {
                    translate::deliver_response_body(body)
                };
                let status = match stream.send(message).await {
                    Ok(()) => Status::OK,
                    Err(fault) => status_of(fault),
                };
                stream.finish(status).await;
            }
            ExtProcResponseOutcome::Withhold {
                response,
                mut refused,
            } => {
                self.settle(refused.take_debt());
                self.conclude(stream, Ending::Answer(response)).await;
            }
        }
    }
}

impl<A: Assembly> Enforcement for EnvoyPath<A> {
    async fn run(&self, request: AuthzRequest, lane: Lane) {
        self.enforce(request, lane).await;
    }
}

/// The request line and id of the stream are those of the Check.
fn agrees(check: &AuthzRequest, stream: &HeaderList) -> bool {
    stream.get(":method") == Some(check.method())
        && stream.get(":path") == Some(check.path())
        && stream.get("x-request-id") == check.request_id()
}

/// The stream settings the gates audit: the operator's account, with what
/// Envoy reports laid over it.
///
/// Envoy reports the two body modes and whether the filter is in
/// observability mode. A body mode that is not reported, or that this server
/// does not know, is forbidden. If either side says observability, it is on.
/// If an `Authorization` header (in any spelling) reached the processor,
/// Envoy did not strip the caller's credential, whatever the operator says.
fn overlay(
    mut settings: StreamSettings,
    observed: Observed,
    headers: &HeaderList,
) -> StreamSettings {
    settings.observability_mode |= observed.observability_mode;
    settings.processing_mode.request_body_mode = body_mode(observed.request_body_mode);
    settings.processing_mode.response_body_mode = body_mode(observed.response_body_mode);
    settings.inbound_authorization_stripped &= !headers.names().any(is_authorization_alias);
    settings
}

/// A body mode Envoy reported, in the gates' terms.
const fn body_mode(reported: Option<BodySendMode>) -> ExtProcBodyMode {
    match reported {
        Some(BodySendMode::Buffered) => ExtProcBodyMode::Buffered,
        Some(BodySendMode::BufferedPartial) => ExtProcBodyMode::BufferedPartial,
        Some(BodySendMode::Streamed | BodySendMode::Grpc) => ExtProcBodyMode::Streamed,
        Some(BodySendMode::None) | None => ExtProcBodyMode::None,
        // This server does not hold a duplex body, which is the only form
        // of that mode the gates permit.
        Some(BodySendMode::FullDuplexStreamed) => ExtProcBodyMode::FullDuplexStreamed {
            server_holds_body_until_checked: false,
        },
    }
}

/// Reads the whole request from the stream, answering the headers so the
/// body follows.
async fn read_request(stream: &mut Stream, check: &AuthzRequest) -> Result<Inbound, Stop> {
    let (headers, bodyless) = match stream.next().await? {
        Some(Event::RequestHeaders {
            headers,
            end_of_stream,
        }) => (headers, end_of_stream),
        Some(
            Event::RequestBody { .. }
            | Event::RequestTrailers { .. }
            | Event::ResponseHeaders { .. }
            | Event::ResponseBody { .. }
            | Event::ResponseTrailers { .. },
        ) => return Err(Stop::unexpected()),
        None => return Err(Stop::ended()),
    };
    if !agrees(check, &headers) {
        return Err(Stop::Refuse(Reason::PolicyError, Stage::Validate));
    }
    if bodyless {
        return Ok(Inbound {
            headers,
            body: Vec::new(),
            bodyless,
        });
    }
    // The enforcement refuses any stream whose bodies are not BUFFERED, but
    // only once the body is read. It must be refused before the headers are
    // answered: Envoy sends no request body in `NONE` mode, forwards the
    // headers and then the body in pieces in `STREAMED` and
    // `BUFFERED_PARTIAL` mode, and waits for no reply in
    // `FULL_DUPLEX_STREAMED` mode, so after `CONTINUE` the request reaches
    // the backend with no Engine decision and no WAL intent.
    if !bodies_buffered(stream.observed()) {
        return Err(Stop::Refuse(Reason::PolicyError, Stage::Validate));
    }
    stream.send(translate::continue_request_headers()).await?;
    match stream.next().await? {
        Some(Event::RequestBody {
            body,
            end_of_stream: true,
        }) => Ok(Inbound {
            headers,
            body,
            bodyless: false,
        }),
        // The body is not whole, or trailers follow it: the governed mode
        // delivers a request in one piece, and trailers would reach the
        // backend as nobody decided.
        Some(Event::RequestBody {
            mut body,
            end_of_stream: false,
        }) => {
            body.zeroize();
            Err(Stop::Refuse(Reason::MalformedRequest, Stage::Validate))
        }
        Some(Event::RequestTrailers { .. }) => {
            Err(Stop::Refuse(Reason::MalformedRequest, Stage::Validate))
        }
        Some(
            Event::RequestHeaders { .. }
            | Event::ResponseHeaders { .. }
            | Event::ResponseBody { .. }
            | Event::ResponseTrailers { .. },
        ) => Err(Stop::unexpected()),
        None => Err(Stop::ended()),
    }
}

/// Whether Envoy reported both bodies BUFFERED, the one mode this server
/// serves. A mode that was not reported is not BUFFERED.
fn bodies_buffered(observed: Observed) -> bool {
    observed.request_body_mode == Some(BodySendMode::Buffered)
        && observed.response_body_mode == Some(BodySendMode::Buffered)
}

/// Reads the whole response from the stream, answering the headers so the
/// body follows.
async fn read_response(stream: &mut Stream) -> Result<Outbound, Stop> {
    let (headers, bodyless) = match stream.next().await? {
        Some(Event::ResponseHeaders {
            headers,
            end_of_stream,
        }) => (headers, end_of_stream),
        Some(
            Event::RequestHeaders { .. }
            | Event::RequestBody { .. }
            | Event::RequestTrailers { .. }
            | Event::ResponseBody { .. }
            | Event::ResponseTrailers { .. },
        ) => return Err(Stop::unexpected()),
        None => return Err(Stop::ended()),
    };
    let status = headers
        .get(":status")
        .and_then(|status| status.parse::<u16>().ok())
        .filter(|status| (100..=599).contains(status));
    if bodyless {
        return Ok(Outbound {
            status,
            headers,
            body: Vec::new(),
            whole: true,
            bodyless,
        });
    }
    stream.send(translate::continue_response_headers()).await?;
    match stream.next().await? {
        Some(Event::ResponseBody {
            body,
            end_of_stream,
        }) => Ok(Outbound {
            status,
            headers,
            body,
            whole: end_of_stream,
            bodyless: false,
        }),
        // Trailers with no body message before them: the response is not
        // whole.
        Some(Event::ResponseTrailers { .. }) => Ok(Outbound {
            status,
            headers,
            body: Vec::new(),
            whole: false,
            bodyless: false,
        }),
        Some(
            Event::RequestHeaders { .. }
            | Event::RequestBody { .. }
            | Event::RequestTrailers { .. }
            | Event::ResponseHeaders { .. },
        ) => Err(Stop::unexpected()),
        None => Err(Stop::ended()),
    }
}

#[cfg(test)]
mod tests;
