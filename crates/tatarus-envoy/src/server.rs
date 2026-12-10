//! Envoy `ext_authz` (gates 1–3) and `ext_proc` (gates 4–8 + gate 7 token exchange) server logic (`MODE-075`, `MODE-076`, `MODE-084`, `MODE-086..088`).
//!
//! Both filters drive the exact same [`tatarus_pep`] gate state machine as the
//! native agentgateway fork, guaranteeing identical decisions, reason codes,
//! HTTP statuses, `Retry-After` headers and forwarded bytes across both data
//! planes (`MODE-093`, `MODE-097`).
//!
//! Forwarded bytes are identical because the fork sends the Engine-authorised
//! payload byte for byte, and on Envoy the only way to release an allowed call
//! is [`EnvoyForward::dispatch`], which hands that same payload over as the
//! [`EnvoyUpstreamRequest::body_replacement`] for the `ext_proc` reply. Stock
//! Envoy forwards the client's original body unless `ext_proc` replaces it, so
//! a transport adapter MUST send that replacement (see
//! [`EnvoyUpstreamRequest`]); a header-only reply would forward fields the
//! canonical rebuild drops, such as `_meta.tatarus` and `inputResponses`.

use std::fmt;

use serde::{Deserialize, Serialize};
use tatarus_core::limits::delegation::HOPS_CEILING;
use tatarus_core::{
    OperationId, Outcome, Reason, Refusal, ResourceUri, RouteId, Sha256Digest, Stage, TraceId,
};
use tatarus_pep::{
    Admitted, Binding, Bound, Call, Caller, Completion, Delivery, Dispatched, Forward, IntentSeq,
    Orphan, OrphanSink, Paused, Port, PortFailure, Ports, PresentedToken, Refused, ResponseReply,
    Ruling, Target, TokenFacts,
};

use crate::config::{ConfigViolation, StreamSettings, audit_stream_settings};
use crate::headers::{ExchangedCredential, HeaderMutation, InboundHeaderNames};

/// Immediate HTTP refusal response returned by `ext_authz` or `ext_proc` to
/// Envoy (`MODE-075`, `MODE-076`, `MODE-080`).
///
/// Mirrors [`Refusal`] strictly: closed reason vocabulary, HTTP status,
/// optional `Retry-After` header (present ONLY on outages/throttles), and no
/// free-text policy or error leakage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvoyImmediateResponse {
    /// HTTP status code (`401`, `403`, `429`, `503`, `504`).
    pub http_status: u16,
    /// Closed-vocabulary refusal payload.
    pub refusal: Refusal,
    /// Optional `Retry-After` header value in seconds (only when retryable).
    pub retry_after_secs: Option<u32>,
    /// JSON-RPC error code when the route carries MCP/A2A JSON-RPC.
    pub jsonrpc_error_code: i32,
}

impl EnvoyImmediateResponse {
    /// Builds an Envoy immediate response from a [`Refusal`].
    #[must_use]
    pub fn from_refusal(refusal: Refusal) -> Self {
        let http_status = refusal.http_status();
        let retry_after_secs = refusal.retry_after_secs;
        let jsonrpc_error_code = refusal.reason.jsonrpc_code();
        Self {
            http_status,
            refusal,
            retry_after_secs,
            jsonrpc_error_code,
        }
    }

    /// Builds an Envoy immediate response from a `tatarus_pep::Refused`.
    #[must_use]
    pub fn from_pep_refused(refused: &Refused) -> Self {
        Self::from_refusal(refused.refusal().clone())
    }
}

/// Cryptographic RFC 8693 binding parameters required for Gate 7 token exchange
/// on unmodified Envoy (`MODE-086`).
///
/// The exchanged credential is checked against these values, so they must
/// come from configuration the adapter trusts, never from the request.
///
/// The audience must be the one the Registry binds the backend of the call's
/// route to, never one read from `:authority`, `Host` or a path segment.
/// [`process_ext_proc_request`] asks the [`RouteAudiencePort`] for the
/// audience of [`Call::route`] and refuses a binding that names any other
/// audience, or a route with none, before the dispatch intent is recorded or
/// the Token Service is asked (`CCA-011`). The route is the only link this
/// crate has between the call and a backend: the target the Engine resolves
/// (`tatarus_pep::Target`) names a kind, classes and an effect but no
/// audience, so the binding is not compared with the Engine's decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeBinding {
    /// Target backend canonical audience URI (`aud`), from the Registry
    /// entry for the route's backend. It must equal
    /// [`RouteAudiencePort::route_audience`] for the call's route.
    pub audience: ResourceUri,
    /// Sender-constrained key thumbprint (`cnf.x5t#S256` / `jkt`) of the
    /// forwarding Envoy egress identity.
    pub sender_cnf_thumbprint: Sha256Digest,
    /// Remaining hop budget carried from the verified parent token. A call
    /// the Engine resolves to an agent spends a hop, so it is refused at
    /// zero. A value above the platform ceiling ([`HOPS_CEILING`]) is refused
    /// for every call (`CCA-011`).
    ///
    /// This value is the adapter's and is not compared with the token: the
    /// verified facts this crate receives ([`TokenFacts`]) hold the tree
    /// (`txn`), the subject and the session start, but no hop claim. The
    /// check here therefore bounds only what the adapter says. The
    /// platform's token exchange (`tatarus_token::exchange`) does not take
    /// the budget from this field: it spends the hop from the verified parent
    /// token's own `hops_left` and refuses an agent target when that is zero.
    /// An overstated value here therefore cannot raise the budget of the
    /// minted credential, and an understated one is refused here.
    pub hops_left: u8,
}

/// Request handed to the Gate 7 Token Service exchange on plain Envoy
/// (`MODE-086`), carrying full RFC 8693 binding fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenExchangeRequest<'a> {
    /// Operation opened by the Engine.
    pub operation: &'a OperationId,
    /// Target resolved by the Engine.
    pub target: &'a Target,
    /// Canonical target audience URI (`aud`).
    pub audience: &'a ResourceUri,
    /// Verified caller identity from Gate 1, if any.
    pub caller: Option<&'a Caller>,
    /// Caller's presented subject token from Gate 1/2, if any.
    pub subject_token: Option<PresentedToken<'a>>,
    /// Verified caller token facts (`txn` + `subject`), if any.
    pub token: Option<&'a TokenFacts>,
    /// Sender-constrained confirmation thumbprint (`cnf.x5t#S256` / `jkt`) to
    /// bind into the exchanged backend credential.
    pub sender_cnf_thumbprint: &'a Sha256Digest,
    /// Remaining hop budget from the parent token.
    pub hops_left: u8,
    /// Trace identifier of the call.
    pub trace_id: &'a TraceId,
}

/// Gate 7 Token Service client port used by the Envoy `ext_proc` server
/// (`MODE-086`).
///
/// Envoy itself has no RFC 8693 token-exchange client, so `ext_proc` invokes
/// this port only after `Cleared::revocation` succeeds and stream settings
/// pass [`audit_stream_settings`].
///
/// The implementation builds the credential with
/// [`ExchangedCredential::bound`], which copies the token. The Token
/// Service's reply, and every buffer the token passed through on the way,
/// are the implementation's to wipe: hold them in wiping storage such as
/// `zeroize::Zeroizing`.
pub trait TokenExchangePort {
    /// Exchanges for a short-lived backend credential bound to `request`.
    fn exchange(&mut self, request: &TokenExchangeRequest<'_>) -> Port<ExchangedCredential>;
}

/// The Registry's audience for the backend of each route (`CCA-011`).
///
/// The `Ports` object an `ext_proc` entry point is given must also answer
/// this, so the audience in the [`ExchangeBinding`] is checked against the
/// route the call arrived on ([`Call::route`]) before the dispatch intent is
/// recorded or a credential is minted. Answer from the same Registry entry
/// the route's backend is served from, never from the request.
pub trait RouteAudiencePort {
    /// The canonical audience URI (`aud`) of the backend the Registry binds
    /// `route` to, or `None` if the route has no registered backend or the
    /// Registry copy cannot be read. `None` refuses the call with
    /// `Reason::PolicyError`.
    fn route_audience(&mut self, route: &RouteId) -> Option<ResourceUri>;
}

/// Durable dispatch-intent parameters committed to the Receipt WAL after Gate 6
/// second-look revocation and strictly BEFORE Gate 7 token exchange (`INV-07`,
/// `TG-AUD-070`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchIntentRequest<'a> {
    /// Operation opened by the Engine.
    pub operation: &'a OperationId,
    /// Target resolved by the Engine.
    pub target: &'a Target,
    /// Canonical target audience URI (`aud`).
    pub audience: &'a ResourceUri,
    /// Verified caller identity from Gate 1, if any.
    pub caller: Option<&'a Caller>,
    /// Verified caller token facts (`txn` + `subject`), if any.
    pub token: Option<&'a TokenFacts>,
    /// Trace identifier of the call.
    pub trace_id: &'a TraceId,
}

/// Port recording the durable dispatch intent in the Receipt WAL prior to
/// Gate 7 token exchange (`INV-07`, `TG-AUD-070`).
pub trait DispatchIntentPort {
    /// Writes the signed dispatch intent to a WAL quorum before any token is
    /// minted or credential is injected.
    fn record_intent(&mut self, request: &DispatchIntentRequest<'_>) -> Port<()>;
}

/// Unified Gate 7 refusal carrying the exact [`Refusal`] used on BOTH the wire
/// [`EnvoyImmediateResponse`] and audit receipts, the Engine's [`OperationId`],
/// and the `tatarus-pep` `Outcome::NotSent` cleanup debt.
#[derive(Debug)]
pub struct TokenExchangeRefusal {
    /// Engine operation closed as `Outcome::NotSent` (`AG-AUD-013`).
    operation: OperationId,
    /// Authoritative refusal matching the wire response byte-for-byte.
    refusal: Refusal,
    /// Clean `NotSent` outcome recorded for the closed Gate 7 operation.
    outcome: Outcome,
    /// Optional settlement/reservation debt extracted from `tatarus-pep`.
    debt: Option<Orphan>,
}

impl TokenExchangeRefusal {
    /// Engine operation ID closed as `NotSent` so callers can invoke
    /// `DecisionEngine::close_operation` (`AG-AUD-013`).
    #[must_use]
    pub const fn operation(&self) -> &OperationId {
        &self.operation
    }

    /// Authoritative refusal reason & stage for audit receipts and metrics.
    #[must_use]
    pub const fn refusal(&self) -> &Refusal {
        &self.refusal
    }

    /// Operation outcome (`Outcome::NotSent`).
    #[must_use]
    pub const fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// Takes the underlying `tatarus-pep` cleanup debt exactly once.
    pub fn take_debt(&mut self) -> Option<Orphan> {
        self.debt.take()
    }
}

/// Result of running Envoy `ext_authz` (Gates 1–3, `MODE-075`).
#[derive(Debug)]
pub enum ExtAuthzOutcome<'c> {
    /// Gates 1–3 passed; hand `admitted` (and stripped untrusted headers) to
    /// `ext_proc`.
    Allow {
        /// `tatarus-pep` admitted state carrying the Gate 3 budget reservation.
        admitted: Admitted<'c>,
        /// Baseline header removals to strip spoofed identity & inbound
        /// `Authorization` headers (`MODE-087`).
        header_mutation: HeaderMutation,
    },
    /// Gates 1–3 refused the call. Caller MUST take `refused.take_debt()`.
    Deny {
        /// Wire response to return to Envoy.
        response: EnvoyImmediateResponse,
        /// Underlying `tatarus-pep` refusal holding any Gate 3 debt.
        refused: Refused,
    },
}

/// Runs Envoy `ext_authz` (Gates 1–3) directly over [`tatarus_pep`]
/// (`MODE-075`), stripping the untrusted inbound headers, prefixes and
/// separator- or CGI-smuggled spellings `inbound_header_names` lists (see
/// [`HeaderMutation::strip_untrusted_prefixes`]; `TG-AUD-002`,
/// `NTG-SWARM-006`).
///
/// This is the only `ext_authz` entry point. It takes the inbound header
/// names, so the stripping cannot be left out (`CCA-054`).
pub fn check_ext_authz<'c, P, D>(
    call: &'c Call<'c>,
    inbound_header_names: &InboundHeaderNames,
    ports: &mut D,
) -> ExtAuthzOutcome<'c>
where
    D: Ports<P>,
{
    let authed = match tatarus_pep::authenticate(call) {
        Ok(a) => a,
        Err(refused) => {
            return ExtAuthzOutcome::Deny {
                response: EnvoyImmediateResponse::from_pep_refused(&refused),
                refused,
            };
        }
    };

    let token_answer = authed
        .needs_token_verification()
        .then(|| ports.verify_token(call));
    let token_checked = match authed.token(token_answer) {
        Ok(t) => t,
        Err(refused) => {
            return ExtAuthzOutcome::Deny {
                response: EnvoyImmediateResponse::from_pep_refused(&refused),
                refused,
            };
        }
    };

    let rev = ports.revocation(call, token_checked.token());
    let verified = match token_checked.revocation(rev) {
        Ok(v) => v,
        Err(refused) => {
            return ExtAuthzOutcome::Deny {
                response: EnvoyImmediateResponse::from_pep_refused(&refused),
                refused,
            };
        }
    };

    let admission = ports.admit(call, verified.token());
    let reserved = match verified.admit(admission) {
        Ok(r) => r,
        Err(refused) => {
            return ExtAuthzOutcome::Deny {
                response: EnvoyImmediateResponse::from_pep_refused(&refused),
                refused,
            };
        }
    };

    let rules = ports.route_rules(call);
    match reserved.route_rules(rules) {
        Ok(admitted) => {
            let mut header_mutation = HeaderMutation::strip_untrusted();
            header_mutation.strip_untrusted_prefixes(inbound_header_names.as_slice());
            ExtAuthzOutcome::Allow {
                admitted,
                header_mutation,
            }
        }
        Err(refused) => ExtAuthzOutcome::Deny {
            response: EnvoyImmediateResponse::from_pep_refused(&refused),
            refused,
        },
    }
}

/// Cleared Envoy upstream dispatch carrying both the [`Forward`] proof token
/// from `tatarus-pep`, which holds the Engine-authorised payload, and the
/// Gate 7 [`HeaderMutation`] containing the exchanged credential (`MODE-086`,
/// `MODE-088`).
///
/// The payload can leave only through [`EnvoyForward::dispatch`], as the body
/// that replaces the client's (`MODE-097`):
///
/// ```
/// fn release(
///     forward: tatarus_envoy::EnvoyForward<Vec<u8>>,
/// ) -> (Vec<u8>, tatarus_envoy::HeaderMutation, tatarus_pep::Dispatched) {
///     let (reply, dispatched) = forward.dispatch();
///     let (body, headers) = reply.into_reply_parts();
///     (body, headers, dispatched)
/// }
/// ```
///
/// An adapter cannot take the dispatch duty while leaving the body behind:
///
/// ```compile_fail
/// fn header_only(
///     forward: tatarus_envoy::EnvoyForward<Vec<u8>>,
/// ) -> (Vec<u8>, tatarus_pep::Dispatched) {
///     forward.forward.dispatch()
/// }
/// ```
pub struct EnvoyForward<P> {
    /// `tatarus-pep` forward handle (unforgeable outside `tatarus-pep`).
    forward: Forward<P>,
    /// Header mutations setting the Gate 7 exchanged `Authorization` header
    /// and stripping untrusted headers.
    pub header_mutation: HeaderMutation,
}

impl<P> EnvoyForward<P> {
    /// The operation this call is recorded under.
    #[must_use]
    pub const fn operation(&self) -> &OperationId {
        self.forward.operation()
    }

    /// What the call is addressed to, as the Engine resolved it.
    #[must_use]
    pub const fn target(&self) -> &Target {
        self.forward.target()
    }

    /// Names who is told if this call is dropped before it has ended
    /// (see [`Forward::watched`]).
    #[must_use = "a forward must be dispatched and then ended"]
    pub fn watched(self, sink: OrphanSink) -> Self {
        Self {
            forward: self.forward.watched(sink),
            header_mutation: self.header_mutation,
        }
    }
}

impl<P: AsRef<[u8]>> EnvoyForward<P> {
    /// Hands over the `ext_proc` reply that releases the call upstream: the
    /// Engine-authorised payload as the body replacement, and the header
    /// mutation with `content-length` set to the payload's length
    /// (`MODE-086`, `MODE-097`; CC-SWARM-020).
    ///
    /// Like [`Forward::dispatch`], the [`Dispatched`] value must be ended by
    /// exactly one of [`Dispatched::not_sent`] (the reply never reached
    /// Envoy), [`Dispatched::no_answer`] and [`Dispatched::answered`]
    /// (through [`process_ext_proc_response`]).
    #[must_use = "the dispatched call must be ended"]
    pub fn dispatch(self) -> (EnvoyUpstreamRequest<P>, Dispatched) {
        let Self {
            forward,
            header_mutation,
        } = self;
        let (payload, dispatched) = forward.dispatch();
        (upstream_request(payload, header_mutation), dispatched)
    }

    /// Ties the call to the bytes it will send, as [`Forward::bind`] does:
    /// `sha256` digests the Engine-authorised payload and `intent` names the
    /// dispatch-intent record written for it (CR-13). The bound value
    /// releases exactly the bytes its [`EnvoyBound::binding`] digests, so a
    /// transport adapter can check the body it puts on the wire against the
    /// digest before the reply leaves (the byte-exact mutation check of
    /// `docs/agentgateway-patches.md`).
    #[must_use = "a bound forward must be dispatched and then ended"]
    pub fn bind(
        self,
        intent: IntentSeq,
        sha256: impl FnOnce(&[u8]) -> Sha256Digest,
    ) -> EnvoyBound<P> {
        let Self {
            forward,
            header_mutation,
        } = self;
        EnvoyBound {
            bound: forward.bind(intent, sha256),
            header_mutation,
        }
    }
}

/// Builds the release reply around `payload`.
///
/// Envoy keeps the client's `content-length` on a buffered body unless the
/// reply sets one; it rejects a body replacement whose length does not
/// match. Remove `transfer-encoding` alongside setting `content-length` so a
/// chunked inbound request cannot reach upstream with both framing headers
/// (RFC 9112 §6.3). The name and a decimal length are always accepted.
fn upstream_request<P: AsRef<[u8]>>(
    payload: P,
    mut header_mutation: HeaderMutation,
) -> EnvoyUpstreamRequest<P> {
    if !header_mutation
        .remove_headers
        .iter()
        .any(|h| h == "transfer-encoding")
    {
        header_mutation
            .remove_headers
            .push("transfer-encoding".to_owned());
    }
    let _ = header_mutation.set_header("content-length", &payload.as_ref().len().to_string());
    EnvoyUpstreamRequest {
        body_replacement: payload,
        header_mutation,
    }
}

/// A cleared Envoy upstream dispatch tied to the bytes it sends
/// ([`EnvoyForward::bind`]).
///
/// It carries the `tatarus-pep` [`Bound`] value and the Gate 7 header
/// mutation. The payload leaves only through [`EnvoyBound::dispatch`], which
/// returns the very bytes [`EnvoyBound::binding`] digests.
pub struct EnvoyBound<P> {
    /// `tatarus-pep` bound forward (unforgeable outside `tatarus-pep`).
    bound: Bound<P>,
    /// Header mutations setting the Gate 7 exchanged `Authorization` header
    /// and stripping untrusted headers.
    header_mutation: HeaderMutation,
}

impl<P> EnvoyBound<P> {
    /// The digest of the payload and the dispatch-intent record it is tied
    /// to.
    #[must_use]
    pub const fn binding(&self) -> Binding {
        self.bound.binding()
    }

    /// The operation this call is recorded under.
    #[must_use]
    pub const fn operation(&self) -> &OperationId {
        self.bound.operation()
    }

    /// What the call is addressed to, as the Engine resolved it.
    #[must_use]
    pub const fn target(&self) -> &Target {
        self.bound.target()
    }

    /// The header mutation the release reply will carry, before
    /// `content-length` and `transfer-encoding` are set.
    #[must_use]
    pub const fn header_mutation(&self) -> &HeaderMutation {
        &self.header_mutation
    }

    /// Names who is told if this call is dropped before it has ended
    /// (see [`Forward::watched`]).
    #[must_use = "a bound forward must be dispatched and then ended"]
    pub fn watched(self, sink: OrphanSink) -> Self {
        Self {
            bound: self.bound.watched(sink),
            header_mutation: self.header_mutation,
        }
    }
}

impl<P: AsRef<[u8]>> EnvoyBound<P> {
    /// Hands over the `ext_proc` reply that releases the call upstream, as
    /// [`EnvoyForward::dispatch`] does, carrying the very bytes
    /// [`EnvoyBound::binding`] digests.
    #[must_use = "the dispatched call must be ended"]
    pub fn dispatch(self) -> (EnvoyUpstreamRequest<P>, Dispatched) {
        let Self {
            bound,
            header_mutation,
        } = self;
        let (payload, dispatched) = bound.dispatch();
        (upstream_request(payload, header_mutation), dispatched)
    }
}

impl<P> fmt::Debug for EnvoyBound<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvoyBound")
            .field("bound", &self.bound)
            .field("header_mutation", &self.header_mutation)
            .finish()
    }
}

/// The `ext_proc` reply that releases an allowed call upstream on stock Envoy
/// (`MODE-076`, `MODE-086`, `MODE-097`).
///
/// Stock Envoy forwards the client's original request body unless the
/// processing server replaces it. The transport adapter MUST therefore answer
/// Envoy's request-body message with BOTH parts of this value:
///
/// - **Buffered body** (`request_body_mode: BUFFERED`): a `BodyResponse` whose
///   `CommonResponse` carries `header_mutation` and
///   `body_mutation.body = body_replacement` (status `CONTINUE`, or
///   `CONTINUE_AND_REPLACE` semantics). `header_mutation` already sets
///   `content-length` to the replacement's length, which Envoy requires when
///   it forwards a mutated buffered body.
/// - **Full-duplex streamed body, held until checked**: stream
///   `body_replacement` back as the `StreamedBodyResponse` chunks, ending
///   with `end_of_stream`, in place of the client's chunks. Envoy removes
///   `content-length` in this mode.
///
/// A reply that carries only the header mutation lets Envoy forward the
/// client's own body, including fields the canonical rebuild drops, so the
/// two data planes would send different bytes. The fields are private so an
/// adapter cannot move `header_mutation` out without also receiving
/// `body_replacement` via [`EnvoyUpstreamRequest::into_reply_parts`]:
///
/// ```compile_fail,E0616
/// fn drop_body(reply: tatarus_envoy::EnvoyUpstreamRequest<Vec<u8>>) -> tatarus_envoy::HeaderMutation {
///     reply.header_mutation
/// }
/// ```
///
/// `Debug` redacts `body_replacement`.
#[must_use = "both body_replacement and header_mutation must be applied to the ext_proc reply"]
pub struct EnvoyUpstreamRequest<P> {
    /// The Engine-authorised payload (for MCP, the canonical rebuild) that
    /// replaces the client's request body.
    body_replacement: P,
    /// Header mutations: untrusted-header removals, the Gate 7
    /// `authorization` credential, `x-tatarus-operation-id`, `transfer-encoding`
    /// removal, and the replacement's `content-length`.
    header_mutation: HeaderMutation,
}

impl<P> EnvoyUpstreamRequest<P> {
    /// Consumes the reply into `(body_replacement, header_mutation)` together so
    /// the transport adapter receives both parts of the Envoy `ext_proc` answer
    /// in a single step.
    #[must_use]
    pub fn into_reply_parts(self) -> (P, HeaderMutation) {
        (self.body_replacement, self.header_mutation)
    }

    /// Borrow the Engine-authorised body replacement payload.
    #[must_use]
    pub const fn body_replacement(&self) -> &P {
        &self.body_replacement
    }

    /// Borrow the upstream header mutations paired with [`Self::body_replacement`].
    #[must_use]
    pub const fn header_mutation(&self) -> &HeaderMutation {
        &self.header_mutation
    }
}

impl<P> fmt::Debug for EnvoyUpstreamRequest<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvoyUpstreamRequest")
            .field("body_replacement", &"<redacted>")
            .field("header_mutation", &self.header_mutation)
            .finish()
    }
}

impl<P> fmt::Debug for EnvoyForward<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvoyForward")
            .field("forward", &self.forward)
            .field("header_mutation", &self.header_mutation)
            .finish()
    }
}

/// Outcome of Envoy `ext_proc` request processing (Gates 4–7, `MODE-076`,
/// `MODE-084`, `MODE-086..088`).
#[derive(Debug)]
pub enum ExtProcRequestOutcome<P> {
    /// Every gate and stream check passed. Release the call with
    /// [`EnvoyForward::dispatch`] and answer Envoy with the
    /// [`EnvoyUpstreamRequest`] it returns: the authorised body replacement
    /// plus `header_mutation`.
    Forward(EnvoyForward<P>),
    /// Held for human approval (`Paused` carries the ticket and debt).
    Pause {
        /// Immediate HTTP response (`403` / approval pending).
        response: EnvoyImmediateResponse,
        /// Underlying `tatarus-pep` pause carrying ticket and debt.
        paused: Paused,
    },
    /// Refused by the Engine or second-look revocation (`response.refusal`
    /// equals `refused.refusal()`).
    Deny {
        /// Immediate HTTP response to Envoy.
        response: EnvoyImmediateResponse,
        /// Underlying `tatarus-pep` refusal holding reservation/operation debt.
        refused: Refused,
    },
    /// Refused at Gate 7 token exchange (a binding audience the Registry does
    /// not give the call's route, a hop budget the call cannot spend, a
    /// dispatch intent that could not be recorded, Token Service outage,
    /// timeout, malformed reply, or mismatched `(aud, txn, cnf)` binding): `response`
    /// and `exchange_refusal.refusal()` carry the exact same refusal reason,
    /// ZERO credentials are injected, and the operation is closed `NotSent`.
    TokenExchangeFailed {
        /// Immediate HTTP response to Envoy (`503` or `403`).
        response: EnvoyImmediateResponse,
        /// Unified audit/receipt refusal and `tatarus-pep` `NotSent` cleanup debt.
        exchange_refusal: TokenExchangeRefusal,
    },
    /// Rejected by `ext_proc` per-stream self-audit (`MODE-084`): ZERO
    /// credentials injected, Token Service never called, Gate 3 reservation
    /// released cleanly in `orphan`.
    MisconfiguredStream {
        /// Every conformance violation detected on this stream.
        violations: Vec<ConfigViolation>,
        /// Fail-closed `403 policy_error` response to Envoy.
        response: EnvoyImmediateResponse,
        /// Released Gate 3 reservation / cleanup debt.
        orphan: Orphan,
    },
}

fn close_exchange_failure<P>(
    forward: Forward<P>,
    reason: Reason,
    trace_id: TraceId,
) -> ExtProcRequestOutcome<P> {
    let operation = forward.operation().clone();
    let (_unsent_payload, dispatched) = forward.dispatch();
    let mut pep_refused = dispatched.not_sent();
    let outcome = pep_refused.outcome().unwrap_or(Outcome::NotSent);
    let debt = pep_refused.take_debt();
    let refusal = Refusal::new(reason, Stage::Dispatch).with_trace(trace_id);
    let response = EnvoyImmediateResponse::from_refusal(refusal.clone());
    ExtProcRequestOutcome::TokenExchangeFailed {
        response,
        exchange_refusal: TokenExchangeRefusal {
            operation,
            refusal,
            outcome,
            debt,
        },
    }
}

/// The refusal for a binding whose audience is not the one the Registry gives
/// the call's route, or for a route with no registered audience (`CCA-011`).
fn audience_refusal(registered: Option<&ResourceUri>, bound: &ResourceUri) -> Option<Reason> {
    if registered == Some(bound) {
        None
    } else {
        Some(Reason::PolicyError)
    }
}

/// The refusal for a hop budget the Engine-resolved `target` cannot spend
/// (`CCA-011`): a delegation to an agent with no hop left, or a budget above
/// the platform ceiling.
fn hop_budget_refusal(target: &Target, hops_left: u8) -> Option<Reason> {
    if hops_left > HOPS_CEILING {
        Some(Reason::PolicyError)
    } else if target.is_new_delegation() && hops_left == 0 {
        Some(Reason::HopBudgetExhausted)
    } else {
        None
    }
}

/// Runs Envoy `ext_proc` request processing: the per-stream self-audit,
/// Gates 4–6, the durable dispatch intent and the Gate 7 token exchange
/// (`MODE-076`, `MODE-084`, `MODE-086..088`, `INV-07`, `TG-AUD-070`,
/// `TG-AUD-002`, `NTG-SWARM-006`).
///
/// This is the only `ext_proc` request entry point. It takes the dispatch
/// intent port and the inbound header names, so neither the intent nor the
/// header stripping can be left out (`CCA-047`, `CCA-054`).
///
/// * If [`audit_stream_settings`] finds ANY violation, returns
///   [`ExtProcRequestOutcome::MisconfiguredStream`] immediately: neither the
///   Engine, the Receipt WAL, nor the Token Service is invoked, ZERO
///   credentials are injected, and the Gate 3 reservation is released cleanly.
/// * Otherwise drives `Admitted::engine` -> `Cleared::revocation` ->
///   `DispatchIntentPort::record_intent` -> `TokenExchangePort::exchange`.
/// * Before the intent is recorded, refuses with `Reason::PolicyError` a
///   `binding.audience` that is not [`RouteAudiencePort::route_audience`]
///   for `call.route`, or a route with no registered audience (`CCA-011`).
/// * Before the intent is recorded, refuses a call the Engine resolved to an
///   agent when `binding.hops_left` is zero (`Reason::HopBudgetExhausted`),
///   and any call whose `binding.hops_left` is above the platform ceiling
///   (`Reason::PolicyError`). Neither the Receipt WAL nor the Token Service
///   is called, and `Forward` is closed `NotSent` (`CCA-011`).
/// * If WAL intent persistence fails, `TokenExchangePort::exchange` is NEVER
///   called, ZERO credentials are injected, and `Forward` is closed `NotSent`
///   with `Reason::RecordUnavailable` (`503`) or `Reason::PolicyError` (`403`).
/// * Verifies that the returned [`ExchangedCredential`] matches
///   `(binding.audience, token.txn, binding.sender_cnf_thumbprint)` before
///   injecting `Authorization` and stripping all untrusted inbound prefixes.
#[allow(clippy::too_many_arguments)]
pub fn process_ext_proc_request<P, D, I, T>(
    call: &Call<'_>,
    admitted: Admitted<'_>,
    inbound_header_names: &InboundHeaderNames,
    stream_settings: &StreamSettings,
    binding: &ExchangeBinding,
    ports: &mut D,
    dispatch_intent: &mut I,
    token_exchange: &mut T,
) -> ExtProcRequestOutcome<P>
where
    D: Ports<P> + RouteAudiencePort,
    I: DispatchIntentPort,
    T: TokenExchangePort,
{
    // MODE-084: inspect stream settings before consulting Engine or injecting
    // any credential.
    if let Err(violations) = audit_stream_settings(stream_settings) {
        let orphan = admitted.abandon();
        let refusal =
            Refusal::new(Reason::PolicyError, Stage::Validate).with_trace(call.trace_id.clone());
        return ExtProcRequestOutcome::MisconfiguredStream {
            violations,
            response: EnvoyImmediateResponse::from_refusal(refusal),
            orphan,
        };
    }

    let engine_reply = ports.engine(call, &admitted);
    let cleared = match admitted.engine(engine_reply) {
        Ruling::Allow(c) => c,
        Ruling::Refuse(refused) => {
            return ExtProcRequestOutcome::Deny {
                response: EnvoyImmediateResponse::from_pep_refused(&refused),
                refused,
            };
        }
        Ruling::Pause(paused) => {
            let response = EnvoyImmediateResponse::from_refusal(paused.refusal().clone());
            return ExtProcRequestOutcome::Pause { response, paused };
        }
    };

    let token_facts = cleared.token().cloned();
    let rev_now = ports.revocation_at_dispatch(
        call,
        token_facts.as_ref(),
        cleared.operation(),
        cleared.target(),
    );
    let forward = match cleared.revocation(rev_now) {
        Ok(fwd) => fwd,
        Err(refused) => {
            return ExtProcRequestOutcome::Deny {
                response: EnvoyImmediateResponse::from_pep_refused(&refused),
                refused,
            };
        }
    };

    // CCA-011: the credential is minted only for the audience the Registry
    // gives the route the call arrived on, never for one the adapter alone
    // vouches for.
    let registered = ports.route_audience(&call.route);
    if let Some(reason) = audience_refusal(registered.as_ref(), &binding.audience) {
        return close_exchange_failure(forward, reason, call.trace_id.clone());
    }

    // CCA-011: the hop budget is spent by what the Engine resolved the target
    // to be, never by what the request said it was.
    if let Some(reason) = hop_budget_refusal(forward.target(), binding.hops_left) {
        return close_exchange_failure(forward, reason, call.trace_id.clone());
    }

    // INV-07 & TG-AUD-070: commit durable dispatch intent to the Receipt WAL
    // strictly BEFORE calling the Token Service to mint an operation-bound
    // token (`F118-1`) or forwarding the payload.
    let intent_req = DispatchIntentRequest {
        operation: forward.operation(),
        target: forward.target(),
        audience: &binding.audience,
        caller: call.caller.as_ref(),
        token: token_facts.as_ref(),
        trace_id: &call.trace_id,
    };
    if let Err(failure) = dispatch_intent.record_intent(&intent_req) {
        let reason = match failure {
            PortFailure::Unavailable | PortFailure::DeadlineExceeded => Reason::RecordUnavailable,
            PortFailure::Malformed => Reason::PolicyError,
        };
        return close_exchange_failure(forward, reason, call.trace_id.clone());
    }

    // MODE-086..088: Envoy has no token-exchange client, so ext_proc exchanges
    // for a short-lived backend credential here and verifies its exact
    // `(audience, txn, cnf_thumbprint)` bindings before injecting it via
    // HeaderMutation (after inbound Authorization was stripped by Envoy).
    let exchange_req = TokenExchangeRequest {
        operation: forward.operation(),
        target: forward.target(),
        audience: &binding.audience,
        caller: call.caller.as_ref(),
        subject_token: call.token,
        token: token_facts.as_ref(),
        sender_cnf_thumbprint: &binding.sender_cnf_thumbprint,
        hops_left: binding.hops_left,
        trace_id: &call.trace_id,
    };
    match token_exchange.exchange(&exchange_req) {
        Ok(cred) => {
            let expected_txn = token_facts.as_ref().map(|t| &t.txn);
            if cred.bound_audience() != &binding.audience
                || cred.bound_txn() != expected_txn
                || cred.bound_cnf_thumbprint() != &binding.sender_cnf_thumbprint
            {
                return close_exchange_failure(forward, Reason::PolicyError, call.trace_id.clone());
            }
            let mut header_mutation = HeaderMutation::strip_untrusted();
            header_mutation.strip_untrusted_prefixes(inbound_header_names.as_slice());
            header_mutation.set_authorization(&cred);
            let _ =
                header_mutation.set_header("x-tatarus-operation-id", forward.operation().as_ref());
            ExtProcRequestOutcome::Forward(EnvoyForward {
                forward,
                header_mutation,
            })
        }
        Err(failure) => {
            let reason = match failure {
                PortFailure::Unavailable | PortFailure::DeadlineExceeded => {
                    Reason::DependencyUnavailable
                }
                PortFailure::Malformed => Reason::PolicyError,
            };
            close_exchange_failure(forward, reason, call.trace_id.clone())
        }
    }
}

/// Outcome of Gate 8 response mediation on Envoy `ext_proc` (`MODE-076`).
#[derive(Debug)]
pub enum ExtProcResponseOutcome<R> {
    /// Engine released the response for delivery to the caller.
    Deliver(Delivery<R>),
    /// Engine withheld the response or failed on an unresolved high-impact call
    /// (`504 outcome_unknown`).
    Withhold {
        /// Immediate HTTP response to return to Envoy.
        response: EnvoyImmediateResponse,
        /// Underlying `tatarus-pep` refusal holding settlement debt.
        refused: Refused,
    },
}

/// Runs Gate 8 response mediation on Envoy `ext_proc` (`MODE-076`).
pub fn process_ext_proc_response<R>(
    dispatched: Dispatched,
    response_reply: Port<ResponseReply<R>>,
) -> ExtProcResponseOutcome<R> {
    let answered = dispatched.answered();
    match answered.record(response_reply) {
        Completion::Deliver(delivery) => ExtProcResponseOutcome::Deliver(delivery),
        Completion::Withhold(refused) => ExtProcResponseOutcome::Withhold {
            response: EnvoyImmediateResponse::from_pep_refused(&refused),
            refused,
        },
    }
}

/// Full synchronous Envoy request-path runner (`ext_authz` + `ext_proc`, Gates
/// 1–7) for cross-data-plane differential conformance replay (`MODE-093`,
/// `MODE-097`). It strips untrusted headers and prefixes across both filters
/// and records the durable dispatch intent before the Gate 7 token exchange
/// (`TG-AUD-002`, `NTG-SWARM-006`, `INV-07`, `TG-AUD-070`).
///
/// This is the only full request-path entry point. It takes the dispatch
/// intent port and the inbound header names (`CCA-047`, `CCA-054`), and
/// `ports` must answer the route's audience (`CCA-011`).
pub fn run_envoy_request_path<P, D, I, T>(
    call: &Call<'_>,
    inbound_header_names: &InboundHeaderNames,
    stream_settings: &StreamSettings,
    binding: &ExchangeBinding,
    ports: &mut D,
    dispatch_intent: &mut I,
    token_exchange: &mut T,
) -> ExtProcRequestOutcome<P>
where
    D: Ports<P> + RouteAudiencePort,
    I: DispatchIntentPort,
    T: TokenExchangePort,
{
    match check_ext_authz(call, inbound_header_names, ports) {
        ExtAuthzOutcome::Deny { response, refused } => {
            ExtProcRequestOutcome::Deny { response, refused }
        }
        ExtAuthzOutcome::Allow {
            admitted,
            header_mutation: mut authz_headers,
        } => {
            let mut outcome = process_ext_proc_request(
                call,
                admitted,
                inbound_header_names,
                stream_settings,
                binding,
                ports,
                dispatch_intent,
                token_exchange,
            );
            if let ExtProcRequestOutcome::Forward(ref mut fwd) = outcome {
                for removed in std::mem::take(&mut authz_headers.remove_headers) {
                    if !removed.eq_ignore_ascii_case("authorization")
                        && removed != "x-tatarus-operation-id"
                        && !fwd.header_mutation.remove_headers.contains(&removed)
                    {
                        fwd.header_mutation.remove_headers.push(removed);
                    }
                }
            }
            outcome
        }
    }
}
