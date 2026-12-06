//! Envoy `ext_authz` (gates 1–3) and `ext_proc` (gates 4–8 + gate 7 token exchange) server logic (`MODE-075`, `MODE-076`, `MODE-084`, `MODE-086..088`).
//!
//! Both filters drive the exact same [`tatarus_pep`] gate state machine as the
//! native agentgateway fork, guaranteeing identical decisions, reason codes,
//! HTTP statuses, `Retry-After` headers and forwarded bytes across both data
//! planes (`MODE-093`, `MODE-097`).

use std::fmt;

use serde::{Deserialize, Serialize};
use tatarus_core::{OperationId, Reason, Refusal, Stage, TraceId};
use tatarus_pep::{
    Admitted, Call, Completion, Delivery, Dispatched, Forward, Orphan, Paused, Port, PortFailure,
    Ports, Refused, ResponseReply, Ruling, Target, TokenFacts,
};

use crate::config::{ConfigViolation, StreamSettings, audit_stream_settings};
use crate::headers::{ExchangedCredential, HeaderMutation};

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

/// Request handed to the Gate 7 Token Service exchange on plain Envoy
/// (`MODE-086`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenExchangeRequest<'a> {
    /// Operation opened by the Engine.
    pub operation: &'a OperationId,
    /// Target resolved by the Engine.
    pub target: &'a Target,
    /// Verified caller token facts, if any.
    pub token: Option<&'a TokenFacts>,
    /// Trace identifier of the call.
    pub trace_id: &'a TraceId,
}

/// Gate 7 Token Service client port used by the Envoy `ext_proc` server
/// (`MODE-086`).
///
/// Envoy itself has no RFC 8693 token-exchange client, so `ext_proc` invokes
/// this port only after `Cleared::revocation` succeeds and stream settings
/// pass [`audit_stream_settings`].
pub trait TokenExchangePort {
    /// Exchanges for a short-lived backend credential bound to `request`.
    fn exchange(&mut self, request: &TokenExchangeRequest<'_>) -> Port<ExchangedCredential>;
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
/// (`MODE-075`).
pub fn check_ext_authz<'c, P, D>(call: &'c Call<'c>, ports: &mut D) -> ExtAuthzOutcome<'c>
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
        Ok(admitted) => ExtAuthzOutcome::Allow {
            admitted,
            header_mutation: HeaderMutation::strip_untrusted(),
        },
        Err(refused) => ExtAuthzOutcome::Deny {
            response: EnvoyImmediateResponse::from_pep_refused(&refused),
            refused,
        },
    }
}

/// Cleared Envoy upstream dispatch carrying both the [`Forward`] proof token
/// from `tatarus-pep` and the Gate 7 [`HeaderMutation`] containing the
/// exchanged credential (`MODE-086`, `MODE-088`).
pub struct EnvoyForward<P> {
    /// `tatarus-pep` forward handle (unforgeable outside `tatarus-pep`).
    pub forward: Forward<P>,
    /// Header mutations setting the Gate 7 exchanged `Authorization` header
    /// and stripping untrusted headers.
    pub header_mutation: HeaderMutation,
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
    /// Every gate and stream check passed; forward `forward` with
    /// `header_mutation` applied.
    Forward(EnvoyForward<P>),
    /// Held for human approval (`Paused` carries the ticket and debt).
    Pause {
        /// Immediate HTTP response (`403` / approval pending).
        response: EnvoyImmediateResponse,
        /// Underlying `tatarus-pep` pause carrying ticket and debt.
        paused: Paused,
    },
    /// Refused by the Engine, second-look revocation, or Gate 7 token exchange.
    Deny {
        /// Immediate HTTP response to Envoy.
        response: EnvoyImmediateResponse,
        /// Underlying `tatarus-pep` refusal holding reservation/operation debt.
        refused: Refused,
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

/// Runs Envoy `ext_proc` request processing (per-stream self-audit + Gates
/// 4–7 + Gate 7 token exchange) (`MODE-076`, `MODE-084`, `MODE-086..088`).
///
/// * If [`audit_stream_settings`] finds ANY violation (forbidden body mode,
///   observability mode, `failure_mode_allow`, default 200 ms timeout, missing
///   inbound `Authorization` strip or per-route bypass), returns
///   [`ExtProcRequestOutcome::MisconfiguredStream`] immediately: neither the
///   Engine nor the Token Service is invoked, ZERO credentials are injected,
///   and the Gate 3 reservation is released cleanly.
/// * Otherwise drives `Admitted::engine` -> `Cleared::revocation` ->
///   `TokenExchangePort::exchange`. If token exchange fails, `Forward` is
///   cleanly closed as `NotSent` (releasing the reservation and closing the
///   Engine operation), returning `503` `DependencyUnavailable` (on outage /
///   deadline) or `403` `PolicyError` (on malformed credential).
pub fn process_ext_proc_request<P, D, T>(
    call: &Call<'_>,
    admitted: Admitted<'_>,
    stream_settings: &StreamSettings,
    ports: &mut D,
    token_exchange: &mut T,
) -> ExtProcRequestOutcome<P>
where
    D: Ports<P>,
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

    // MODE-086..088: Envoy has no token-exchange client, so ext_proc exchanges
    // for a short-lived backend credential here and injects it via
    // HeaderMutation (after inbound Authorization was stripped by Envoy).
    let exchange_req = TokenExchangeRequest {
        operation: forward.operation(),
        target: forward.target(),
        token: token_facts.as_ref(),
        trace_id: &call.trace_id,
    };
    match token_exchange.exchange(&exchange_req) {
        Ok(cred) => {
            let mut header_mutation = HeaderMutation::strip_untrusted();
            header_mutation.set_authorization(&cred);
            let _ =
                header_mutation.set_header("x-tatarus-operation-id", forward.operation().as_ref());
            ExtProcRequestOutcome::Forward(EnvoyForward {
                forward,
                header_mutation,
            })
        }
        Err(failure) => {
            // Never forward without a valid exchanged credential. Cleanly close
            // the Forward as NotSent so budget reservation is released and the
            // open Engine operation is closed without leaking an orphan.
            let (_unsent_payload, dispatched) = forward.dispatch();
            let refused = dispatched.not_sent();
            let reason = match failure {
                PortFailure::Unavailable | PortFailure::DeadlineExceeded => {
                    Reason::DependencyUnavailable
                }
                PortFailure::Malformed => Reason::PolicyError,
            };
            let refusal = Refusal::new(reason, Stage::Dispatch).with_trace(call.trace_id.clone());
            ExtProcRequestOutcome::Deny {
                response: EnvoyImmediateResponse::from_refusal(refusal),
                refused,
            }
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
/// `MODE-097`).
pub fn run_envoy_request_path<P, D, T>(
    call: &Call<'_>,
    stream_settings: &StreamSettings,
    ports: &mut D,
    token_exchange: &mut T,
) -> ExtProcRequestOutcome<P>
where
    D: Ports<P>,
    T: TokenExchangePort,
{
    match check_ext_authz(call, ports) {
        ExtAuthzOutcome::Deny { response, refused } => {
            ExtProcRequestOutcome::Deny { response, refused }
        }
        ExtAuthzOutcome::Allow {
            admitted,
            header_mutation: _,
        } => process_ext_proc_request(call, admitted, stream_settings, ports, token_exchange),
    }
}
