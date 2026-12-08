//! Envoy `ext_authz` (gates 1–3) and `ext_proc` (gates 4–8 + gate 7 token exchange) server logic (`MODE-075`, `MODE-076`, `MODE-084`, `MODE-086..088`).
//!
//! Both filters drive the exact same [`tatarus_pep`] gate state machine as the
//! native agentgateway fork, guaranteeing identical decisions, reason codes,
//! HTTP statuses, `Retry-After` headers and forwarded bytes across both data
//! planes (`MODE-093`, `MODE-097`).

use std::fmt;

use serde::{Deserialize, Serialize};
use tatarus_core::{
    OperationId, Outcome, Reason, Refusal, ResourceUri, Sha256Digest, Stage, TraceId,
};
use tatarus_pep::{
    Admitted, Call, Caller, Completion, Delivery, Dispatched, Forward, Orphan, Paused, Port,
    PortFailure, Ports, PresentedToken, Refused, ResponseReply, Ruling, Target, TokenFacts,
};

use crate::config::{ConfigViolation, StreamSettings, audit_stream_settings};
use crate::headers::{BodyMutation, ExchangedCredential, HeaderMutation};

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
/// on unmodified Envoy (`MODE-086`, `CCA-011`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeBinding {
    /// Engine/Registry-verified target that this binding authorizes (`CCA-011`).
    /// Must match the Engine's `forward.target()` before calling WAL or Token Service.
    pub expected_target: Target,
    /// Target backend canonical audience URI (`aud`).
    pub audience: ResourceUri,
    /// Sender-constrained key thumbprint (`cnf.x5t#S256` / `jkt`) of the
    /// forwarding Envoy egress identity.
    pub sender_cnf_thumbprint: Sha256Digest,
    /// Remaining hop budget carried from the verified parent token.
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
/// this port only after `Cleared::revocation` succeeds, stream settings pass
/// [`audit_stream_settings`], and durable dispatch intent is written (`INV-03`).
pub trait TokenExchangePort {
    /// Exchanges for a short-lived backend credential bound to `request`.
    fn exchange(&mut self, request: &TokenExchangeRequest<'_>) -> Port<ExchangedCredential>;
}

/// Durable dispatch-intent parameters committed to the Receipt WAL after Gate 6
/// second-look revocation and strictly BEFORE Gate 7 token exchange (`INV-03`,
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
/// Gate 7 token exchange (`INV-03`, `TG-AUD-070`).
pub trait DispatchIntentPort {
    /// Writes the signed dispatch intent to a WAL quorum before any token is
    /// minted or credential is injected.
    fn record_intent(&mut self, request: &DispatchIntentRequest<'_>) -> Port<()>;
}

struct UnwiredIntentPort;

impl DispatchIntentPort for UnwiredIntentPort {
    fn record_intent(&mut self, _request: &DispatchIntentRequest<'_>) -> Port<()> {
        // CCA-047: INV-03 intent-before-exchange is mandatory; callers omitting
        // a DispatchIntentPort fail closed with RecordUnavailable (503) before
        // any Token Service mint or upstream dispatch occurs.
        Err(PortFailure::Unavailable)
    }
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

/// Runs Envoy `ext_authz` (Gates 1–3) directly over [`tatarus_pep`] while
/// dynamically stripping untrusted inbound prefixes and underscore-smuggled
/// headers (`MODE-075`, `TG-AUD-002`, `NTG-SWARM-006`, `CCA-054`).
pub fn check_ext_authz<'c, P, D, S>(
    call: &'c Call<'c>,
    inbound_header_names: &[S],
    ports: &mut D,
) -> ExtAuthzOutcome<'c>
where
    D: Ports<P>,
    S: AsRef<str>,
{
    check_ext_authz_with_headers(call, inbound_header_names, ports)
}

/// Alias for [`check_ext_authz`] retained for explicitness (`TG-AUD-002`,
/// `NTG-SWARM-006`, `CCA-054`).
pub fn check_ext_authz_with_headers<'c, P, D, S>(
    call: &'c Call<'c>,
    inbound_header_names: &[S],
    ports: &mut D,
) -> ExtAuthzOutcome<'c>
where
    D: Ports<P>,
    S: AsRef<str>,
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
            header_mutation.strip_untrusted_prefixes(inbound_header_names);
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
/// from `tatarus-pep` and the Gate 7 [`HeaderMutation`] containing the
/// exchanged credential (`MODE-086`, `MODE-088`, `CC-SWARM-020`).
///
/// The inner `Forward<P>` is sealed so Envoy adapters MUST call
/// [`Self::into_ext_proc_mutations`] or [`Self::into_dispatch_mutations`] to
/// obtain `(BodyMutation, HeaderMutation, Dispatched)`, guaranteeing that
/// Envoy forwards the exact Engine-canonicalized body bytes via
/// `CONTINUE_AND_REPLACE` with an updated `content-length` header (`CC-SWARM-020`).
pub struct EnvoyForward<P> {
    forward: Forward<P>,
    header_mutation: HeaderMutation,
}

impl<P> EnvoyForward<P> {
    /// Engine operation ID opened for this call.
    #[must_use]
    pub fn operation(&self) -> &OperationId {
        self.forward.operation()
    }

    /// Engine-resolved target classification for this call.
    #[must_use]
    pub fn target(&self) -> &Target {
        self.forward.target()
    }

    /// Read-only view of the prepared [`HeaderMutation`] prior to body-length
    /// finalization.
    #[must_use]
    pub const fn header_mutation(&self) -> &HeaderMutation {
        &self.header_mutation
    }

    /// Consumes this cleared dispatch, encodes the Engine-authorized payload
    /// into a `CONTINUE_AND_REPLACE` [`BodyMutation`], updates `content-length`
    /// (and strips `transfer-encoding`) in [`HeaderMutation`], and transitions
    /// to [`Dispatched`] (`CC-SWARM-020`).
    pub fn into_dispatch_mutations(
        mut self,
        encode: impl FnOnce(P) -> Vec<u8>,
    ) -> (BodyMutation, HeaderMutation, Dispatched) {
        let (payload, dispatched) = self.forward.dispatch();
        let body_mutation = BodyMutation::replace(encode(payload));
        self.header_mutation
            .set_content_length(body_mutation.content_length());
        (body_mutation, self.header_mutation, dispatched)
    }
}

impl EnvoyForward<Vec<u8>> {
    /// Consumes this cleared dispatch, returning the ready-to-send canonical
    /// [`BodyMutation`] (`CONTINUE_AND_REPLACE`), the [`HeaderMutation`] with
    /// updated `content-length` and Gate 7 `Authorization`, and the
    /// [`Dispatched`] handle for Gate 8 (`CC-SWARM-020`).
    pub fn into_ext_proc_mutations(self) -> (BodyMutation, HeaderMutation, Dispatched) {
        self.into_dispatch_mutations(|bytes| bytes)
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
    /// Every gate and stream check passed; call
    /// [`EnvoyForward::into_ext_proc_mutations`] (or
    /// [`EnvoyForward::into_dispatch_mutations`]) to emit BOTH the canonical
    /// `BodyMutation` (`CONTINUE_AND_REPLACE`) and `HeaderMutation` to Envoy.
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
    /// Refused at Gate 7 token exchange (WAL outage, Token Service outage,
    /// timeout, malformed reply, hop budget exhaustion, or mismatched
    /// `(target, aud, txn, cnf)` binding): `response` and
    /// `exchange_refusal.refusal()` carry the exact same refusal reason,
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

/// Fail-closed wrapper invoked when no [`DispatchIntentPort`] is wired
/// (`CCA-047`, `INV-03`): always refuses with `503 RecordUnavailable` before
/// calling `TokenExchangePort`. Use [`process_ext_proc_request_with_intent`]
/// or [`process_ext_proc_request_with_headers`] with a durable Receipt WAL port.
#[allow(clippy::too_many_arguments)]
pub fn process_ext_proc_request<P, D, T, S>(
    call: &Call<'_>,
    admitted: Admitted<'_>,
    inbound_header_names: &[S],
    stream_settings: &StreamSettings,
    binding: &ExchangeBinding,
    ports: &mut D,
    token_exchange: &mut T,
) -> ExtProcRequestOutcome<P>
where
    D: Ports<P>,
    T: TokenExchangePort,
    S: AsRef<str>,
{
    let mut unwired = UnwiredIntentPort;
    process_ext_proc_request_with_headers(
        call,
        admitted,
        inbound_header_names,
        stream_settings,
        binding,
        ports,
        &mut unwired,
        token_exchange,
    )
}

/// Runs Envoy `ext_proc` request processing with mandatory inbound header
/// stripping and durable Receipt WAL intent persistence strictly BEFORE Gate 7
/// token exchange (`INV-03`, `TG-AUD-070`, `CCA-054`).
#[allow(clippy::too_many_arguments)]
pub fn process_ext_proc_request_with_intent<P, D, I, T, S>(
    call: &Call<'_>,
    admitted: Admitted<'_>,
    inbound_header_names: &[S],
    stream_settings: &StreamSettings,
    binding: &ExchangeBinding,
    ports: &mut D,
    dispatch_intent: &mut I,
    token_exchange: &mut T,
) -> ExtProcRequestOutcome<P>
where
    D: Ports<P>,
    I: DispatchIntentPort,
    T: TokenExchangePort,
    S: AsRef<str>,
{
    process_ext_proc_request_with_headers(
        call,
        admitted,
        inbound_header_names,
        stream_settings,
        binding,
        ports,
        dispatch_intent,
        token_exchange,
    )
}

/// Runs Envoy `ext_proc` request processing with inbound untrusted prefix /
/// underscore header stripping AND durable Receipt WAL intent persistence
/// strictly BEFORE Gate 7 token exchange (`TG-AUD-002`, `NTG-SWARM-006`,
/// `INV-03`, `TG-AUD-070`, `CCA-011`, `CCA-054`).
///
/// * If [`audit_stream_settings`] finds ANY violation, returns
///   [`ExtProcRequestOutcome::MisconfiguredStream`] immediately: neither the
///   Engine, the Receipt WAL, nor the Token Service is invoked, ZERO
///   credentials are injected, and the Gate 3 reservation is released cleanly.
/// * Otherwise drives `Admitted::engine` -> `Cleared::revocation` ->
///   `(expected_target, hops_left)` cross-check -> `DispatchIntentPort::record_intent`
///   -> `TokenExchangePort::exchange`.
/// * If `binding.expected_target != forward.target()` or hop limits are
///   violated, neither WAL nor Token Service is called (`CCA-011`).
/// * If WAL intent persistence fails, `TokenExchangePort::exchange` is NEVER
///   called, ZERO credentials are injected, and `Forward` is closed `NotSent`
///   with `Reason::RecordUnavailable` (`503`) or `Reason::PolicyError` (`403`).
/// * Verifies that the returned [`ExchangedCredential`] matches
///   `(binding.audience, token.txn, binding.sender_cnf_thumbprint)` before
///   injecting `Authorization` and stripping all untrusted inbound prefixes.
#[allow(clippy::too_many_arguments)]
pub fn process_ext_proc_request_with_headers<P, D, I, T, S>(
    call: &Call<'_>,
    admitted: Admitted<'_>,
    inbound_header_names: &[S],
    stream_settings: &StreamSettings,
    binding: &ExchangeBinding,
    ports: &mut D,
    dispatch_intent: &mut I,
    token_exchange: &mut T,
) -> ExtProcRequestOutcome<P>
where
    D: Ports<P>,
    I: DispatchIntentPort,
    T: TokenExchangePort,
    S: AsRef<str>,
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

    // CCA-011: cross-check the adapter-supplied ExchangeBinding target and
    // hop budget against the Engine/Registry-verified `forward.target()`
    // strictly BEFORE calling WAL or the Token Service.
    if &binding.expected_target != forward.target()
        || binding.hops_left > tatarus_core::limits::delegation::HOPS_CEILING
    {
        return close_exchange_failure(forward, Reason::PolicyError, call.trace_id.clone());
    }
    if forward.target().is_new_delegation() && binding.hops_left == 0 {
        return close_exchange_failure(forward, Reason::HopBudgetExhausted, call.trace_id.clone());
    }

    // INV-03 & TG-AUD-070: commit durable dispatch intent to the Receipt WAL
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
            header_mutation.strip_untrusted_prefixes(inbound_header_names);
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

/// Fail-closed wrapper invoked when no [`DispatchIntentPort`] is wired
/// (`CCA-047`, `INV-03`): always refuses with `503 RecordUnavailable` before
/// calling `TokenExchangePort`. Use [`run_envoy_request_path_with_intent`] or
/// [`run_envoy_request_path_with_headers`] with a durable Receipt WAL port.
pub fn run_envoy_request_path<P, D, T, S>(
    call: &Call<'_>,
    inbound_header_names: &[S],
    stream_settings: &StreamSettings,
    binding: &ExchangeBinding,
    ports: &mut D,
    token_exchange: &mut T,
) -> ExtProcRequestOutcome<P>
where
    D: Ports<P>,
    T: TokenExchangePort,
    S: AsRef<str>,
{
    let mut unwired = UnwiredIntentPort;
    run_envoy_request_path_with_headers(
        call,
        inbound_header_names,
        stream_settings,
        binding,
        ports,
        &mut unwired,
        token_exchange,
    )
}

/// Full synchronous Envoy request-path runner (`ext_authz` + `ext_proc`, Gates
/// 1–7) enforcing dynamic untrusted header/prefix stripping AND durable Receipt
/// WAL intent persistence strictly BEFORE Gate 7 token exchange (`INV-03`,
/// `TG-AUD-070`, `CCA-054`).
pub fn run_envoy_request_path_with_intent<P, D, I, T, S>(
    call: &Call<'_>,
    inbound_header_names: &[S],
    stream_settings: &StreamSettings,
    binding: &ExchangeBinding,
    ports: &mut D,
    dispatch_intent: &mut I,
    token_exchange: &mut T,
) -> ExtProcRequestOutcome<P>
where
    D: Ports<P>,
    I: DispatchIntentPort,
    T: TokenExchangePort,
    S: AsRef<str>,
{
    run_envoy_request_path_with_headers(
        call,
        inbound_header_names,
        stream_settings,
        binding,
        ports,
        dispatch_intent,
        token_exchange,
    )
}

/// Full synchronous Envoy request-path runner (`ext_authz` + `ext_proc`, Gates
/// 1–7) enforcing dynamic untrusted header/prefix stripping across both filters
/// and durable Receipt WAL intent persistence prior to Gate 7 token exchange
/// (`TG-AUD-002`, `NTG-SWARM-006`, `INV-03`, `TG-AUD-070`, `CCA-054`).
pub fn run_envoy_request_path_with_headers<P, D, I, T, S>(
    call: &Call<'_>,
    inbound_header_names: &[S],
    stream_settings: &StreamSettings,
    binding: &ExchangeBinding,
    ports: &mut D,
    dispatch_intent: &mut I,
    token_exchange: &mut T,
) -> ExtProcRequestOutcome<P>
where
    D: Ports<P>,
    I: DispatchIntentPort,
    T: TokenExchangePort,
    S: AsRef<str>,
{
    match check_ext_authz_with_headers(call, inbound_header_names, ports) {
        ExtAuthzOutcome::Deny { response, refused } => {
            ExtProcRequestOutcome::Deny { response, refused }
        }
        ExtAuthzOutcome::Allow {
            admitted,
            header_mutation: authz_headers,
        } => {
            let mut outcome = process_ext_proc_request_with_headers(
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
                for removed in authz_headers.remove_headers {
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
