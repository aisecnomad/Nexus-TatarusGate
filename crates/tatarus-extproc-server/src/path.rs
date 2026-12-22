//! One call, from its `Check` to the end of its `ext_proc` stream.
//!
//! The pipeline's admitted state borrows the call it was admitted for, and
//! the call outlives the gRPC request that admitted it: `Check` answers
//! Envoy while gates 4 to 8 are still to come on another stream. So each
//! call runs on a thread of its own, which owns the call and its admitted
//! state from gate 1 until the body is forwarded or the call is refused.
//! The thread answers `Check` through a channel, then waits for the stream
//! to deliver the request body, runs the request path on it, and answers
//! the stream through another channel. Whatever ends the wait without a
//! body, a timeout or a stream that was refused, abandons the call, and
//! the abandoned reservation goes back to the gateway.
//!
//! The request path blocks on the Receipt WAL and may block on the Engine
//! and the Token Service; a thread per call is what lets it, without
//! holding a runtime worker. The number of such threads is bounded by the
//! server, which refuses calls past the bound with `overloaded`.

use std::sync::mpsc::{RecvTimeoutError, SyncSender, sync_channel};
use std::time::{Duration, Instant};

use tatarus_core::{Reason, Refusal, ResourceUri, RouteId, Stage, TraceId};
use tatarus_crypto::random::random_array;
use tatarus_envoy::config::{ExtProcBodyMode, StreamSettings};
use tatarus_envoy::{
    EnvoyImmediateResponse, ExtAuthzOutcome, ExtProcRequestOutcome, HeaderMutation,
    InboundHeaderNames, audit_stream_settings, check_ext_authz,
};
use tatarus_extproc::{RequestOutcome, SentCall, process_request};
use tatarus_mcp::HttpReply;
use tatarus_pep::{Admitted, Call, Ports as _, PresentedToken};
use tokio::sync::oneshot;

use crate::gateway::{CallParts, Gateway, LocalAnswer, RequestSink as _};
use crate::peer::PresentedPeer;
use crate::pending::{CallTag, PendingCalls, RegisterError};
use crate::proto::{ProtocolConfiguration, body_send_mode};

/// What `Check` learned about the request.
#[derive(Debug)]
pub(crate) struct CheckInput {
    /// The caller, from the forwarded certificate; `None` when Envoy
    /// forwarded none.
    pub peer: Option<PresentedPeer>,
    /// The route the filter names; `None` when it names none or the name
    /// does not parse.
    pub route: Option<RouteId>,
    /// Every request header, lowercase names, pseudo-headers included.
    pub headers: Vec<(String, Vec<u8>)>,
}

/// What `Check` answers.
#[derive(Debug)]
pub(crate) enum CheckOutcome {
    /// Gates 1 to 3 passed. Envoy must carry `tag` to the stream and strip
    /// `remove_headers` from the upstream request.
    Allow {
        tag: CallTag,
        remove_headers: Vec<String>,
    },
    /// Refused, with nothing left to settle.
    Deny(EnvoyImmediateResponse),
}

/// What the stream delivers for the request path.
#[derive(Debug)]
pub struct StreamInput {
    /// Every request header as the stream saw it, lowercase names.
    pub headers: Vec<(String, Vec<u8>)>,
    /// The request body, complete.
    pub body: Vec<u8>,
    /// The body modes Envoy reported on the stream, when it did.
    pub protocol: Option<ProtocolConfiguration>,
    /// Whether Envoy opened the stream in observability mode.
    pub observability_mode: bool,
}

/// What the request path answers the stream.
pub(crate) enum StreamOutcome<G: Gateway> {
    /// Forward the call and wait for the response.
    Forward(Box<Forwarded<G>>),
    /// Answer the caller now; nothing is forwarded.
    Immediate(EnvoyImmediateResponse),
    /// Answer the caller with a reply the gateway wrote itself.
    Reply(HttpReply),
}

/// A call every gate passed, ready for Envoy.
pub(crate) struct Forwarded<G: Gateway> {
    /// The immutable operation and the credential bound to it.
    pub upstream: tatarus_envoy::server::EnvoyUpstreamRequest,
    /// The call, to end when the response has been handled.
    pub sent: SentCall,
    /// The response half.
    pub response: G::Response,
}

impl<G: Gateway> std::fmt::Debug for StreamOutcome<G> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Forward(forwarded) => f
                .debug_struct("Forward")
                .field("body_len", &forwarded.upstream.body_replacement().len())
                .field("operation", forwarded.sent.operation())
                .finish_non_exhaustive(),
            Self::Immediate(response) => f.debug_tuple("Immediate").field(response).finish(),
            Self::Reply(reply) => f.debug_tuple("Reply").field(reply).finish(),
        }
    }
}

pub(crate) struct Stage2<G: Gateway> {
    pub input: StreamInput,
    pub reply: oneshot::Sender<StreamOutcome<G>>,
}

/// A call admitted at `Check` and waiting for its stream.
pub(crate) struct Waiting<G: Gateway> {
    sender: SyncSender<Stage2<G>>,
    method: Vec<u8>,
    path: Vec<u8>,
    /// The route's configured stream settings, as `Check` found them. The
    /// stream's request headers are checked against them before the server
    /// answers `CONTINUE`.
    configured: StreamSettings,
}

impl<G: Gateway> Waiting<G> {
    /// Whether the stream's request is the one `Check` admitted.
    pub(crate) fn matches(&self, method: &[u8], path: &[u8]) -> bool {
        self.method == method && self.path == path
    }

    /// Whether the stream's bodies will both be BUFFERED, the one mode this
    /// server serves, as Envoy reported them on the stream.
    ///
    /// The request path makes the same check once the body arrives. It
    /// must also be made at the request headers, before `CONTINUE`. In
    /// `NONE` mode Envoy sends no request body at all. In `STREAMED` and
    /// `BUFFERED_PARTIAL` mode it forwards the headers on `CONTINUE` and then
    /// the body in pieces, so the backend has the start of the request before
    /// any whole body can be decided. In `FULL_DUPLEX_STREAMED` mode it does
    /// not wait for replies at all. Each would let the request leave without
    /// an Engine decision and a WAL intent. A filter changed behind the
    /// operator's back is refused here, at the first message that shows it.
    ///
    /// A stream that reports no modes is refused too, as `tatarus-envoy-grpc`
    /// refuses it: the Envoy this server is qualified against reports them on
    /// the first message of every stream, and the route's configuration says
    /// what the filter should do, not what it does.
    pub(crate) fn serves_bodies(&self, protocol: Option<&ProtocolConfiguration>) -> bool {
        let Some(protocol) = protocol else {
            return false;
        };
        let mut settings = self.configured.clone();
        apply_reported_body_modes(&mut settings, Some(protocol));
        buffered_both_ways(&settings)
    }

    /// Hands the stream's input to the call's thread. Fails when the thread
    /// has given up waiting; the input is returned.
    pub(crate) fn deliver(self, stage: Stage2<G>) -> Result<(), Stage2<G>> {
        self.sender.try_send(stage).map_err(|error| match error {
            std::sync::mpsc::TrySendError::Full(s)
            | std::sync::mpsc::TrySendError::Disconnected(s) => s,
        })
    }
}

/// Runs one call to its end. Blocks the calling thread.
///
/// `check_reply` receives the `Check` answer. `wait` bounds how long the
/// call waits for its stream after `Check` answered allow.
pub(crate) fn run_call<G: Gateway>(
    gateway: &G,
    pending: &PendingCalls<Waiting<G>>,
    runtime: &tokio::runtime::Handle,
    input: CheckInput,
    check_reply: oneshot::Sender<CheckOutcome>,
    wait: Duration,
) {
    let trace_id = match mint_trace_id() {
        Some(id) => id,
        None => {
            deny(
                check_reply,
                refusal(Reason::DependencyUnavailable, Stage::Authenticate, None),
            );
            return;
        }
    };
    let Some(route) = input.route else {
        // A governed route names itself in the filter's context extensions;
        // one that does not is misconfigured, and the call cannot be
        // evaluated against any route's rules.
        deny(
            check_reply,
            refusal(Reason::PolicyError, Stage::Validate, Some(trace_id)),
        );
        return;
    };

    let token_text = match bearer_token(&input.headers) {
        Ok(text) => text,
        Err(()) => {
            deny(
                check_reply,
                refusal(Reason::InvalidToken, Stage::VerifyTokens, Some(trace_id)),
            );
            return;
        }
    };
    let names = match InboundHeaderNames::new(input.headers.iter().map(|(name, _)| name)) {
        Ok(names) => names,
        Err(_) => {
            deny(
                check_reply,
                refusal(Reason::MalformedRequest, Stage::Validate, Some(trace_id)),
            );
            return;
        }
    };

    let mut parts: CallParts<G> = gateway.begin(&route, input.peer.as_ref());
    // The resource is the one the forward is bound to, not the audience admission
    // was given. [`Target::unknown`] has no audience, and a gateway can leave it
    // unset while still holding a binding: skipping the check then would forward
    // a GET, or a different path, as the call the gates are about to admit.
    // No binding forwards nothing, and is refused here, before a reservation.
    match forward_gate(
        &input.headers,
        parts.binding.as_ref().map(|binding| &binding.audience),
    ) {
        ForwardGate::Proceed => {}
        ForwardGate::WrongPath => {
            deny(
                check_reply,
                refusal(Reason::RouteForbidden, Stage::Validate, Some(trace_id)),
            );
            return;
        }
        ForwardGate::NoBinding => {
            deny(
                check_reply,
                refusal(Reason::PolicyError, Stage::Validate, Some(trace_id)),
            );
            return;
        }
    }
    let call = Call {
        trace_id: trace_id.clone(),
        route,
        caller: input.peer.as_ref().map(PresentedPeer::caller),
        token: token_text.as_deref().map(PresentedToken::new),
        target: parts.target.clone(),
    };

    let (admitted, header_mutation) = match check_ext_authz(&call, &names, &mut parts.ports) {
        ExtAuthzOutcome::Allow {
            admitted,
            header_mutation,
        } => (admitted, header_mutation),
        ExtAuthzOutcome::Deny {
            response,
            mut refused,
        } => {
            if let Some(debt) = refused.take_debt() {
                gateway.settle(debt);
            }
            deny(check_reply, response);
            return;
        }
    };

    // Admitted. From here every exit settles `admitted`.
    let (sender, receiver) = sync_channel::<Stage2<G>>(1);
    let waiting = Waiting {
        sender,
        method: header_value(&input.headers, ":method").unwrap_or_default(),
        path: header_value(&input.headers, ":path").unwrap_or_default(),
        configured: parts.route.configured.clone(),
    };
    let tag = match pending.register(waiting, Instant::now()) {
        Ok(tag) => tag,
        Err((RegisterError::Full, _)) => {
            gateway.settle(admitted.abandon());
            deny(
                check_reply,
                EnvoyImmediateResponse::from_refusal(
                    Refusal::new(Reason::Overloaded, Stage::Admit)
                        .with_trace(trace_id)
                        .with_retry_after_secs(1),
                ),
            );
            return;
        }
        Err((RegisterError::NoRandomness, _)) => {
            gateway.settle(admitted.abandon());
            deny(
                check_reply,
                refusal(Reason::DependencyUnavailable, Stage::Admit, Some(trace_id)),
            );
            return;
        }
    };

    let answered = check_reply
        .send(CheckOutcome::Allow {
            tag,
            remove_headers: header_mutation.remove_headers.clone(),
        })
        .is_ok();
    if !answered {
        // The Check request is gone, so Envoy never learns the tag and no
        // stream will present it: nothing to wait for.
        drop(pending.take(&tag, Instant::now()));
        gateway.settle(admitted.abandon());
        return;
    }

    let Stage2 {
        input: stream,
        reply,
    } = match receiver.recv_timeout(wait) {
        Ok(stage) => stage,
        Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {
            drop(pending.take(&tag, Instant::now()));
            gateway.settle(admitted.abandon());
            return;
        }
    };

    let caller_mcp = caller_mcp_headers(&input.headers);
    let outcome = request_path(
        gateway,
        runtime,
        &call,
        admitted,
        parts,
        stream,
        &caller_mcp,
    );
    if let Err(StreamOutcome::Forward(forwarded)) = reply.send(outcome) {
        // The stream closed before it could read the answer. A forward
        // that never reached Envoy was not sent, and is recorded so.
        let (mut refused, record) = runtime.block_on(forwarded.sent.not_sent()).into_parts();
        if let Some(debt) = refused.take_debt() {
            gateway.settle(debt);
        }
        gateway.outcome_recorded(record);
    }
}

/// Gates 4 to 7 on the body the stream delivered.
///
/// `caller_mcp` holds the caller's own MCP headers as `Check` read them.
/// Envoy stripped them from the request on `Check`'s answer, so the stream
/// does not carry them.
fn request_path<G: Gateway>(
    gateway: &G,
    runtime: &tokio::runtime::Handle,
    call: &Call<'_>,
    admitted: Admitted<'_>,
    mut parts: CallParts<G>,
    stream: StreamInput,
    caller_mcp: &[(String, Vec<u8>)],
) -> StreamOutcome<G> {
    let trace_id = call.trace_id.clone();
    let Some(binding) = parts.binding.take() else {
        // The route has no registered backend: nothing to exchange a
        // credential for, nothing to forward to.
        gateway.settle(admitted.abandon());
        return StreamOutcome::Immediate(refusal(
            Reason::PolicyError,
            Stage::Validate,
            Some(trace_id),
        ));
    };
    let names = match InboundHeaderNames::new(stream.headers.iter().map(|(name, _)| name)) {
        Ok(names) => names,
        Err(_) => {
            gateway.settle(admitted.abandon());
            return StreamOutcome::Immediate(refusal(
                Reason::MalformedRequest,
                Stage::Validate,
                Some(trace_id),
            ));
        }
    };
    let settings = observed_settings(parts.route.configured.clone(), &stream);
    if !buffered_both_ways(&settings) {
        // The audit in `process_request` permits a full-duplex streamed
        // body the server holds (`MODE-081`). This server cannot serve
        // one: it replaces a body with one `body` mutation, which Envoy
        // applies only to a BUFFERED body, and full-duplex replies are
        // `streamed_response` mutations it does not write. Forwarded, the
        // backend would not receive the Engine's payload. Refused as the
        // audit refuses, before the ports see the body.
        tracing::error!(
            trace_id = %trace_id,
            request_body_mode = ?settings.processing_mode.request_body_mode,
            response_body_mode = ?settings.processing_mode.response_body_mode,
            "the stream's bodies are not BUFFERED, the only mode this server serves; call refused"
        );
        gateway.settle(admitted.abandon());
        return StreamOutcome::Immediate(refusal(
            Reason::PolicyError,
            Stage::Validate,
            Some(trace_id),
        ));
    }

    if stream.headers.iter().any(|(name, _)| is_mcp_header(name)) {
        // `Check` had Envoy strip every MCP header before the stream
        // opened. One on the stream was not stripped, or was written again
        // after `Check` answered: the edge strip did not hold, and gate 4
        // could not tell the caller's header from the other.
        tracing::error!(
            trace_id = %trace_id,
            "an MCP header reached the stream after Check had Envoy strip it; call refused"
        );
        gateway.settle(admitted.abandon());
        return StreamOutcome::Immediate(refusal(
            Reason::PolicyError,
            Stage::Validate,
            Some(trace_id),
        ));
    }

    if let Some(name) = kept_removal(&names) {
        // The forward would name this header for removal, and Envoy keeps
        // it from a processor ([`envoy_keeps`]): under the audited
        // `disallow_is_error`, Envoy would fail the call itself, with its
        // bare `status_on_error`, the stream closed and the call recorded
        // unknown. `Check` named every such header it saw, and Envoy's
        // authorizer removed them: one on the stream was never at `Check`,
        // or was not removed. Refused before the Engine, as the MCP header
        // above is.
        tracing::error!(
            trace_id = %trace_id,
            header = ?name,
            "a header Envoy keeps from a processor is on the stream; call refused"
        );
        gateway.settle(admitted.abandon());
        return StreamOutcome::Immediate(refusal(
            Reason::PolicyError,
            Stage::Validate,
            Some(trace_id),
        ));
    }

    // The gates take the call's facts; the Engine port reads the request
    // it is given here, and nothing else: the stream's headers, the
    // caller's MCP headers as `Check` read them, and the body.
    let mut request_headers = stream.headers.clone();
    request_headers.extend_from_slice(caller_mcp);
    parts.ports.request_arrived(&request_headers, &stream.body);

    // The handshake and the tool list are the gateway's own to answer. A
    // stream whose settings fail the audit is not answered here: the request
    // path below refuses it, as it refuses every call on such a stream.
    if audit_stream_settings(&settings).is_ok()
        && let Some(answer) = parts.ports.local_answer(call, &admitted)
    {
        return answer_locally(gateway, call, admitted, &mut parts.ports, answer);
    }

    match process_request(
        call,
        admitted,
        &names,
        &settings,
        &binding,
        &mut parts.ports,
        parts.intent,
        &mut parts.exchange,
    ) {
        RequestOutcome::Forward(recorded) => {
            let (mut upstream, sent) = recorded.dispatch();
            for (name, value) in parts.ports.upstream_headers() {
                if upstream.set_mcp_header(&name, &value) {
                    continue;
                }
                // The ports named a header the server does not write: the
                // credential's, or one Envoy cannot carry. Nothing has
                // reached Envoy, and the call ends unsent. The name is
                // logged escaped; the value is not logged.
                tracing::error!(
                    trace_id = %trace_id,
                    header = ?name,
                    "the ports named an upstream header the server does not write; call refused unsent"
                );
                let (mut refused, record) = runtime.block_on(sent.not_sent()).into_parts();
                if let Some(debt) = refused.take_debt() {
                    gateway.settle(debt);
                }
                gateway.outcome_recorded(record);
                return StreamOutcome::Immediate(refusal(
                    Reason::PolicyError,
                    Stage::Dispatch,
                    Some(trace_id),
                ));
            }
            StreamOutcome::Forward(Box::new(Forwarded {
                upstream,
                sent,
                response: parts.response,
            }))
        }
        RequestOutcome::Stopped(mut stopped) => {
            if let Some(record) = stopped.take_closed() {
                gateway.outcome_recorded(record);
            }
            let response = match stopped.into_outcome() {
                ExtProcRequestOutcome::Forward(forward) => {
                    // Not reachable: a forward is `RequestOutcome::Forward`.
                    // Dispatch and record it unsent rather than drop it.
                    let (_unsent, dispatched) = forward.dispatch();
                    let mut refused = dispatched.not_sent();
                    if let Some(debt) = refused.take_debt() {
                        gateway.settle(debt);
                    }
                    EnvoyImmediateResponse::from_pep_refused(&refused)
                }
                ExtProcRequestOutcome::Pause {
                    response,
                    mut paused,
                } => {
                    // Release 1a routes have no hold: the ticket is
                    // reported in the refusal and the reservation released.
                    if let Some(debt) = paused.take_debt() {
                        gateway.settle(debt);
                    }
                    response
                }
                ExtProcRequestOutcome::Deny {
                    response,
                    mut refused,
                } => {
                    if let Some(debt) = refused.take_debt() {
                        gateway.settle(debt);
                    }
                    response
                }
                ExtProcRequestOutcome::TokenExchangeFailed {
                    response,
                    mut exchange_refusal,
                } => {
                    if let Some(debt) = exchange_refusal.take_debt() {
                        gateway.settle(debt);
                    }
                    response
                }
                ExtProcRequestOutcome::MisconfiguredStream {
                    violations,
                    response,
                    orphan,
                } => {
                    tracing::error!(
                        trace_id = %trace_id,
                        ?violations,
                        "ext_proc stream settings fail the conformance audit; call refused"
                    );
                    gateway.settle(orphan);
                    response
                }
            };
            StreamOutcome::Immediate(response)
        }
    }
}

/// Ends a call the gateway answered itself. Nothing is forwarded, no intent is
/// written and no credential is minted.
fn answer_locally<G: Gateway>(
    gateway: &G,
    call: &Call<'_>,
    admitted: Admitted<'_>,
    ports: &mut G::Ports,
    answer: LocalAnswer,
) -> StreamOutcome<G> {
    match answer {
        LocalAnswer::Served(reply) => {
            // Gate 6 for an answer: a kill that arrived since admission, or a
            // revocation copy that has gone stale, stops it as it would stop a
            // dispatch.
            let token = admitted.token().cloned();
            let now = ports.revocation(call, token.as_ref());
            match admitted.answered(now) {
                Ok(owed) => {
                    gateway.settle(owed);
                    match ports.answer_leaving(call) {
                        Ok(()) => StreamOutcome::Reply(reply),
                        Err(refusal) => {
                            StreamOutcome::Immediate(EnvoyImmediateResponse::from_refusal(refusal))
                        }
                    }
                }
                Err(mut refused) => {
                    if let Some(debt) = refused.take_debt() {
                        gateway.settle(debt);
                    }
                    StreamOutcome::Immediate(EnvoyImmediateResponse::from_pep_refused(&refused))
                }
            }
        }
        LocalAnswer::Refused(reply) => {
            gateway.settle(admitted.abandon());
            StreamOutcome::Reply(reply)
        }
    }
}

/// Whether both bodies are BUFFERED, the one mode whose replies this
/// server writes.
fn buffered_both_ways(settings: &StreamSettings) -> bool {
    settings.processing_mode.request_body_mode == ExtProcBodyMode::Buffered
        && settings.processing_mode.response_body_mode == ExtProcBodyMode::Buffered
}

/// The configured settings with what the stream shows written over them.
fn observed_settings(mut settings: StreamSettings, stream: &StreamInput) -> StreamSettings {
    apply_reported_body_modes(&mut settings, stream.protocol.as_ref());
    settings.observability_mode = stream.observability_mode;
    settings.inbound_authorization_stripped &= !stream
        .headers
        .iter()
        .any(|(name, _)| tatarus_envoy::is_authorization_alias(name));
    settings
}

/// Writes the body modes Envoy reported, when it did, over the configured
/// ones.
fn apply_reported_body_modes(
    settings: &mut StreamSettings,
    protocol: Option<&ProtocolConfiguration>,
) {
    if let Some(protocol) = protocol {
        let configured = settings.processing_mode;
        settings.processing_mode.request_body_mode =
            body_mode(protocol.request_body_mode, configured.request_body_mode);
        settings.processing_mode.response_body_mode =
            body_mode(protocol.response_body_mode, configured.response_body_mode);
    }
}

/// The body mode Envoy reports, as the audit names it. Full-duplex
/// streaming is reported without saying whether the server holds the body;
/// only the configured setting knows, and is kept when it agrees on the
/// mode. An unknown value is a mode the audit does not permit.
fn body_mode(reported: i32, configured: ExtProcBodyMode) -> ExtProcBodyMode {
    match reported {
        body_send_mode::NONE => ExtProcBodyMode::None,
        body_send_mode::STREAMED => ExtProcBodyMode::Streamed,
        body_send_mode::BUFFERED => ExtProcBodyMode::Buffered,
        body_send_mode::BUFFERED_PARTIAL => ExtProcBodyMode::BufferedPartial,
        body_send_mode::FULL_DUPLEX_STREAMED => match configured {
            ExtProcBodyMode::FullDuplexStreamed { .. } => configured,
            ExtProcBodyMode::Buffered
            | ExtProcBodyMode::Streamed
            | ExtProcBodyMode::BufferedPartial
            | ExtProcBodyMode::None => ExtProcBodyMode::FullDuplexStreamed {
                server_holds_body_until_checked: false,
            },
        },
        _ => ExtProcBodyMode::Streamed,
    }
}

/// Answers `Check` with a refusal. The answer may find no reader when the
/// request has already gone; there is nothing more to do for it then.
fn deny(check_reply: oneshot::Sender<CheckOutcome>, response: EnvoyImmediateResponse) {
    let _unread = check_reply.send(CheckOutcome::Deny(response));
}

fn refusal(reason: Reason, stage: Stage, trace_id: Option<TraceId>) -> EnvoyImmediateResponse {
    let refusal = Refusal::new(reason, stage);
    let refusal = match trace_id {
        Some(id) => refusal.with_trace(id),
        None => refusal,
    };
    EnvoyImmediateResponse::from_refusal(refusal)
}

fn mint_trace_id() -> Option<TraceId> {
    let bytes = random_array::<16>().ok()?;
    let mut hex = String::with_capacity(32);
    for b in bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    TraceId::parse(&hex).ok()
}

/// Whether `name`, lowercase, names an MCP header: the `mcp-*` family the
/// edge strips (`NTG-SWARM-006`) and gate 4 reads.
fn is_mcp_header(name: &str) -> bool {
    name.starts_with("mcp-")
}

/// The caller's own MCP headers among `headers`, in order, repeats kept.
fn caller_mcp_headers(headers: &[(String, Vec<u8>)]) -> Vec<(String, Vec<u8>)> {
    headers
        .iter()
        .filter(|(name, _)| is_mcp_header(name))
        .cloned()
        .collect()
}

/// Whether Envoy keeps a header or trailer of this lowercase name from a
/// processor: it will not remove `host` or a `:`-name for one, ever, nor a
/// name with its own `x-envoy` prefix unless the filter's `mutation_rules`
/// set `allow_envoy` (Envoy v1.40.2, `mutation_rules.cc`,
/// `Checker::isAllowed`; the prefix is matched without a dash, as Envoy
/// matches it).
///
/// The audit requires `mutation_rules.disallow_is_error`, under which a
/// refused removal is not skipped: `applyHeaderMutations` returns
/// `header_mutation_remove_headers_failed` (`mutation_utils.cc`) and the
/// filter answers the caller with its `status_on_error` and no body, and
/// closes the stream (`ext_proc.cc`, `handleErrorResponse`). Naming one of
/// these for removal fails the whole call, on headers as on trailers. The
/// server never names one: it refuses the call itself where the name would
/// otherwise cross, with the caller's own reply and the outcome recorded.
///
/// A deployment that changes Envoy's header prefix (`header_prefix` in the
/// bootstrap) is not recognised: its prefixed names fail at Envoy as before,
/// closed.
pub(crate) fn envoy_keeps(name: &str) -> bool {
    name == "host" || name.starts_with(':') || name.starts_with("x-envoy")
}

/// The first header, by name, that the forward's reply would have Envoy
/// remove ([`HeaderMutation::strip_untrusted`] and the untrusted prefixes
/// among `names`, as `tatarus_envoy::process_request` builds it) and that
/// Envoy keeps from a processor.
fn kept_removal(names: &InboundHeaderNames) -> Option<String> {
    let mut removals = HeaderMutation::strip_untrusted();
    removals.strip_untrusted_prefixes(names.as_slice());
    removals
        .remove_headers
        .iter()
        .filter(|name| envoy_keeps(name))
        .min()
        .cloned()
}

/// The first value of `name`.
pub(crate) fn header_value(headers: &[(String, Vec<u8>)], name: &str) -> Option<Vec<u8>> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.clone())
}

/// How the path check ends when the forwarding resource may be absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ForwardGate {
    /// A `POST` to the bound resource path.
    Proceed,
    /// A binding exists and this request is not a `POST` to its path.
    WrongPath,
    /// Nothing to forward to. The check fails closed instead of being skipped.
    NoBinding,
}

/// The path check for one `Check`.
///
/// `resource` is the forwarding binding's audience. `None` — including when
/// admission's [`tatarus_pep::Target`] has no audience — refuses the call.
/// It is not treated as "no path to compare, so allow".
pub(crate) fn forward_gate(
    headers: &[(String, Vec<u8>)],
    resource: Option<&ResourceUri>,
) -> ForwardGate {
    match resource {
        None => ForwardGate::NoBinding,
        Some(resource) if addresses(headers, resource) => ForwardGate::Proceed,
        Some(_) => ForwardGate::WrongPath,
    }
}

/// Whether the request is the one kind a governed route forwards: a `POST`
/// to the path of the backend's resource, with no query.
///
/// Gates 4 to 6 govern the body and nothing else, and Envoy forwards the
/// method and path as the caller sent them. Without this check a caller
/// allowed one tool could send that tool's body to any other path the Envoy
/// route matches, or with a query the backend acts on, and the decision,
/// the token and the receipt would all describe a call that was not the one
/// made. The comparison is on bytes: [`ResourceUri`] has one spelling, so a
/// percent-encoded, differently cased or slash-terminated path is another
/// path and is refused, not normalised.
fn addresses(headers: &[(String, Vec<u8>)], resource: &ResourceUri) -> bool {
    let only = |name: &str| {
        let mut values = headers.iter().filter(|(k, _)| k == name).map(|(_, v)| v);
        match (values.next(), values.next()) {
            (Some(value), None) => Some(value.as_slice()),
            _ => None,
        }
    };
    only(":method") == Some(b"POST".as_slice()) && only(":path") == Some(resource.path().as_bytes())
}

/// The bearer token in `authorization`, if the header is present and well
/// formed. `Ok(None)` when there is no header; `Err` when there is one
/// that is not `Bearer <token>`, which gate 2 would read as no token and
/// this server reads as a refusal: a credential was offered and cannot be
/// checked.
fn bearer_token(headers: &[(String, Vec<u8>)]) -> Result<Option<String>, ()> {
    let mut found = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.as_slice());
    let Some(value) = found.next() else {
        return Ok(None);
    };
    if found.next().is_some() {
        return Err(());
    }
    let text = std::str::from_utf8(value).map_err(|_| ())?;
    let (scheme, token) = text.trim().split_once(' ').ok_or(())?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(());
    }
    let token = token.trim();
    if token.is_empty() || token.contains(|c: char| c.is_ascii_whitespace()) {
        return Err(());
    }
    Ok(Some(token.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, Vec<u8>)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.as_bytes().to_vec()))
            .collect()
    }

    #[test]
    fn a_missing_forwarding_audience_fails_closed() {
        let resource = ResourceUri::parse("https://payments.tools.corp.example/mcp").unwrap();
        let post = headers(&[(":method", "POST"), (":path", "/mcp")]);
        // Admission can name no audience (`Target::unknown`) while the route
        // still has a forwarding binding. The check uses the binding.
        assert!(tatarus_pep::Target::unknown().audience.is_none());
        assert_eq!(
            forward_gate(&post, Some(&resource)),
            ForwardGate::Proceed,
            "a binding is checked even when admission named no audience"
        );
        // No binding at all is a refusal, not a skipped check. A POST to a
        // plausible path does not get through.
        assert_eq!(forward_gate(&post, None), ForwardGate::NoBinding);
        assert_eq!(
            forward_gate(&headers(&[(":method", "GET"), (":path", "/mcp")]), None),
            ForwardGate::NoBinding
        );
        assert_eq!(
            forward_gate(
                &headers(&[(":method", "POST"), (":path", "/admin")]),
                Some(&resource)
            ),
            ForwardGate::WrongPath
        );
        assert_eq!(
            forward_gate(
                &headers(&[(":method", "GET"), (":path", "/mcp")]),
                Some(&resource)
            ),
            ForwardGate::WrongPath
        );
    }

    #[test]
    fn a_governed_request_is_a_post_to_the_resource_path_and_nothing_else() {
        let resource = ResourceUri::parse("https://payments.tools.corp.example/mcp").unwrap();
        let to = |method: &str, path: &str| headers(&[(":method", method), (":path", path)]);
        assert!(addresses(&to("POST", "/mcp"), &resource));
        for (method, path) in [
            ("GET", "/mcp"),
            ("DELETE", "/mcp"),
            ("post", "/mcp"),
            ("POST", "/admin"),
            ("POST", "/mcp/"),
            ("POST", "/mcp/admin"),
            ("POST", "/MCP"),
            ("POST", "/%6dcp"),
            ("POST", "/mcp?force=true"),
            ("POST", "/mcp?"),
            ("POST", "/mcp#x"),
            ("POST", "/mcp;v=1"),
            ("POST", "//mcp"),
            ("POST", "/./mcp"),
            ("POST", "mcp"),
            ("POST", ""),
            ("POST", "https://payments.tools.corp.example/mcp"),
        ] {
            assert!(!addresses(&to(method, path), &resource), "{method} {path}");
        }
        // A pseudo-header that is absent or repeated names no single request.
        assert!(!addresses(&headers(&[(":method", "POST")]), &resource));
        assert!(!addresses(&headers(&[(":path", "/mcp")]), &resource));
        assert!(!addresses(
            &headers(&[(":method", "POST"), (":path", "/mcp"), (":path", "/admin")]),
            &resource
        ));
        assert!(!addresses(
            &headers(&[(":method", "GET"), (":method", "POST"), (":path", "/mcp")]),
            &resource
        ));
        // A resource with no path is addressed at the root.
        let root = ResourceUri::parse("https://tokens.dev.example").unwrap();
        assert!(addresses(&to("POST", "/"), &root));
        assert!(!addresses(&to("POST", "/mcp"), &root));
        assert!(!addresses(&to("POST", ""), &root));
    }

    #[test]
    fn envoy_keeps_host_colon_names_and_its_own_prefix_from_a_processor() {
        for kept in [
            "host",
            ":authority",
            ":status",
            "x-envoy-attempt-count",
            "x-envoy",
            "x-envoyish",
        ] {
            assert!(envoy_keeps(kept), "{kept}");
        }
        for removable in [
            "authorization",
            "hostname",
            "x-host",
            "x-tatarus-call",
            "grpc-status",
            "x_envoy_foo",
            "xx-envoy-foo",
            "",
        ] {
            assert!(!envoy_keeps(removable), "{removable}");
        }
    }

    #[test]
    fn a_kept_removal_is_an_x_envoy_name_the_forward_would_strip() {
        let names = |pairs: &[&str]| {
            InboundHeaderNames::new(pairs.iter().copied()).expect("the names are given")
        };
        // The fixed list names nothing Envoy keeps, whatever the stream has.
        assert_eq!(
            kept_removal(&names(&[
                ":method",
                ":path",
                "host",
                "authorization",
                "x-foo"
            ])),
            None
        );
        // An `x-envoy-` name on the stream would be named, and Envoy keeps it.
        assert_eq!(
            kept_removal(&names(&[
                ":method",
                ":path",
                "x-envoy-retry-on",
                "x-envoy-attempt-count"
            ])),
            Some("x-envoy-attempt-count".to_owned())
        );
        // A name Envoy keeps that the forward would not name is not one.
        assert_eq!(
            kept_removal(&names(&[":method", ":path", "x-envoyish"])),
            None
        );
    }

    #[test]
    fn a_bearer_token_is_taken_and_other_schemes_are_refused() {
        assert_eq!(
            bearer_token(&headers(&[("authorization", "Bearer abc.def")])),
            Ok(Some("abc.def".to_owned()))
        );
        assert_eq!(
            bearer_token(&headers(&[("authorization", "bearer  abc ")])),
            Ok(Some("abc".to_owned()))
        );
        assert_eq!(bearer_token(&headers(&[])), Ok(None));
        assert_eq!(
            bearer_token(&headers(&[("authorization", "Basic abc")])),
            Err(())
        );
        assert_eq!(
            bearer_token(&headers(&[("authorization", "Bearer")])),
            Err(())
        );
        assert_eq!(
            bearer_token(&headers(&[("authorization", "Bearer a b")])),
            Err(())
        );
        assert_eq!(
            bearer_token(&headers(&[
                ("authorization", "Bearer first"),
                ("authorization", "Bearer second"),
            ])),
            Err(()),
            "duplicate authorization headers must be rejected"
        );
    }

    #[test]
    fn the_stream_overrides_what_it_can_show() {
        let configured =
            crate::gateway::RouteSettings::conformant(Duration::from_secs(5)).configured;
        let stream = StreamInput {
            headers: headers(&[(":method", "POST"), ("authorization", "Bearer x")]),
            body: Vec::new(),
            protocol: Some(ProtocolConfiguration {
                request_body_mode: body_send_mode::STREAMED,
                response_body_mode: body_send_mode::BUFFERED,
                send_body_without_waiting_for_header_response: false,
            }),
            observability_mode: true,
        };
        let observed = observed_settings(configured.clone(), &stream);
        assert_eq!(
            observed.processing_mode.request_body_mode,
            ExtProcBodyMode::Streamed
        );
        assert_eq!(
            observed.processing_mode.response_body_mode,
            ExtProcBodyMode::Buffered
        );
        assert!(observed.observability_mode);
        assert!(!observed.inbound_authorization_stripped);
        assert!(tatarus_envoy::audit_stream_settings(&observed).is_err());

        for alias in [
            "proxy-authorization",
            "dpop",
            "authoriza_tion",
            "http_authorization",
        ] {
            let alias_stream = StreamInput {
                headers: headers(&[(":method", "POST"), (alias, "Bearer leaked")]),
                body: Vec::new(),
                protocol: None,
                observability_mode: false,
            };
            let alias_observed = observed_settings(configured.clone(), &alias_stream);
            assert!(
                !alias_observed.inbound_authorization_stripped,
                "surviving credential alias `{alias}` must mark inbound_authorization_stripped false"
            );
        }

        let mut unstripped = configured;
        unstripped.inbound_authorization_stripped = false;
        let clean_stream = StreamInput {
            headers: headers(&[(":method", "POST")]),
            body: Vec::new(),
            protocol: None,
            observability_mode: false,
        };
        assert!(
            !observed_settings(unstripped, &clean_stream).inbound_authorization_stripped,
            "configured false inbound_authorization_stripped must never be overwritten to true"
        );
    }

    #[test]
    fn the_callers_mcp_headers_are_picked_in_order_with_repeats() {
        let all = headers(&[
            (":method", "POST"),
            ("mcp-session-id", "a"),
            ("authorization", "Bearer t"),
            ("mcp-protocol-version", "2025-11-25"),
            ("x-mcp-session-id", "not-one"),
            ("mcp-session-id", "b"),
        ]);
        assert_eq!(
            caller_mcp_headers(&all),
            headers(&[
                ("mcp-session-id", "a"),
                ("mcp-protocol-version", "2025-11-25"),
                ("mcp-session-id", "b"),
            ]),
            "a repeat stays a repeat, for gate 4 to refuse"
        );
        assert!(caller_mcp_headers(&headers(&[(":path", "/mcp")])).is_empty());
    }

    #[test]
    fn duplicate_authorization_headers_are_refused() {
        assert_eq!(
            bearer_token(&headers(&[
                ("authorization", "Bearer first.token"),
                ("authorization", "Bearer second.token"),
            ])),
            Err(())
        );
    }

    #[test]
    fn observed_settings_never_promote_unstripped_config_to_stripped() {
        let mut configured =
            crate::gateway::RouteSettings::conformant(Duration::from_secs(5)).configured;
        configured.inbound_authorization_stripped = false;
        let stream_without_auth = StreamInput {
            headers: headers(&[(":method", "POST"), (":path", "/mcp")]),
            body: Vec::new(),
            protocol: None,
            observability_mode: false,
        };
        let observed = observed_settings(configured, &stream_without_auth);
        assert!(
            !observed.inbound_authorization_stripped,
            "an omission of Authorization by the client must not mask a misconfigured route"
        );
        assert!(tatarus_envoy::audit_stream_settings(&observed).is_err());

        let configured_ok =
            crate::gateway::RouteSettings::conformant(Duration::from_secs(5)).configured;
        let stream_with_proxy_auth = StreamInput {
            headers: headers(&[
                (":method", "POST"),
                (":path", "/mcp"),
                ("proxy-authorization", "Bearer leaked"),
            ]),
            body: Vec::new(),
            protocol: None,
            observability_mode: false,
        };
        let observed_alias = observed_settings(configured_ok, &stream_with_proxy_auth);
        assert!(
            !observed_alias.inbound_authorization_stripped,
            "any authorization alias surviving on the stream invalidates edge stripping"
        );
    }

    #[test]
    fn a_minted_trace_id_is_a_trace_id() {
        let id = mint_trace_id().unwrap_or_else(|| panic!("random source"));
        assert_eq!(id.as_str().len(), 32);
    }
}
