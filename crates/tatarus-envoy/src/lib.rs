//! Second data plane for Nexus TatarusGate: unmodified Envoy 1.40+ `ext_authz` and `ext_proc` server logic (`MODE-074..088`, `MODE-093`, `MODE-097`).
//!
//! This crate adapts unmodified Envoy's two standard HTTP filters — external
//! authorization (`ext_authz`, gates 1 to 3) and external processing
//! (`ext_proc`, gates 4 to 8 plus Gate 7 token exchange) — onto the exact same
//! [`tatarus_pep`] enforcement hook used by the native agentgateway fork.
//!
//! # What is here
//!
//! | Module | Contents |
//! |---|---|
//! | [`config`] | Envoy 1.40+ filter/route conformance verifier (`audit_envoy_config`) and per-stream `ext_proc` self-audit (`audit_stream_settings`) |
//! | [`headers`] | Credential-safe [`ExchangedCredential`] and [`HeaderMutation`] with CRLF rejection, `Debug` redaction and zeroization, and the [`InboundHeaderNames`] every entry point strips by |
//! | [`server`] | [`check_ext_authz`], [`process_ext_proc_request`], [`process_ext_proc_response`] and [`run_envoy_request_path`] built directly on [`tatarus_pep`] |
//!
//! # Security invariants enforced by construction
//!
//! 1. **Same enforcement state machine as the fork (`MODE-093`, `MODE-097`).**
//!    `ext_authz` drives `tatarus_pep::authenticate` through
//!    `Reserved::route_rules` to produce an [`tatarus_pep::Admitted`]; `ext_proc`
//!    drives `Admitted::engine` through `Cleared::revocation` to produce a
//!    [`tatarus_pep::Forward`]. Neither server can forge a `Forward` or bypass
//!    a gate.
//! 2. **Fail-closed runtime & per-stream conformance (`MODE-077..085`).**
//!    Both filters reject `failure_mode_allow = true`, plain `Streamed` or
//!    `BufferedPartial` body modes, `observability_mode = true`, Envoy's
//!    inherited 200 ms default timeout, per-route filter bypasses and missing
//!    inbound `Authorization` stripping. On any stream violation, `ext_proc`
//!    never calls the Token Service and injects zero credentials (`MODE-084`).
//! 3. **Gate 7 token exchange with inbound stripping (`MODE-086..088`).**
//!    Envoy's own config removes the caller's inbound `Authorization` header;
//!    `ext_proc` injects an [`ExchangedCredential`] only after
//!    `Cleared::revocation` succeeds. If token exchange fails, `Forward` is
//!    closed as `NotSent` and the caller receives `503` (on outage/timeout) or
//!    `403` (on malformed credential).
//! 4. **Nothing on the request path is opt-in (`CCA-047`, `CCA-054`,
//!    `CCA-011`).** Every request-path entry point takes the
//!    [`DispatchIntentPort`] and the [`InboundHeaderNames`], so the Receipt
//!    WAL intent is always recorded before the token exchange (`INV-03`) and
//!    the inbound prefixes and separator or CGI spellings are always
//!    stripped. The
//!    `Ports` object must also be a [`RouteAudiencePort`], and a binding
//!    whose audience is not the Registry's for the call's route, or a hop
//!    budget the Engine-resolved target cannot spend, is refused before
//!    either. The exchanged credential is not `Clone` and is wiped from
//!    memory when dropped.
//! 5. **The intent and the credential name the bytes that are sent.** The
//!    [`DispatchIntentRequest`] and the [`TokenExchangeRequest`] carry the
//!    digest of the Engine-authorised payload, taken from the `Forward`
//!    itself (`Forward::payload_digest`), and it is the digest of the body
//!    replacement [`EnvoyForward::dispatch`] releases. What a port does with
//!    it is the port's: an implementation that writes it to the Receipt WAL
//!    record and passes it as the Token Service's operation binding ties both
//!    to the bytes that are sent. In this repository `tatarus-extproc`
//!    implements the intent port over the Receipt WAL, and only test doubles
//!    implement the token-exchange port.
//!
//! # Where the specification leaves a choice
//!
//! - **Per-stream self-audit refusal reason (`MODE-084`).** A stream that
//!   violates Envoy filter requirements fails closed at `Stage::Validate` with
//!   `Reason::PolicyError` (HTTP `403`), releasing any Gate 3 reservation and
//!   never calling the Engine or Token Service.
//! - **Token exchange failure reason (`MODE-086`).** An unreachable or timed-out
//!   Token Service returns HTTP `503` (`Reason::DependencyUnavailable` with
//!   `Retry-After`), while a malformed exchange reply returns HTTP `403`
//!   (`Reason::PolicyError`), matching `tatarus_pep`'s outage-vs-refusal table.
//!
//! # Concurrency model and mid-flight revocation (`TG-AUD-091`)
//!
//! Envoy runs `ext_authz` (gates 1 to 3) and then `ext_proc` (gates 4 to 8)
//! for one request, as two calls. The revocation list can change between
//! them: a token that `ext_authz` admitted may be revoked by the time
//! `ext_proc` runs.
//!
//! **What is caught.** `ext_proc` does not reuse what `ext_authz` saw. After
//! the Engine's reply it asks [`tatarus_pep::Ports::revocation_at_dispatch`]
//! for the list as it is then and gives the answer to `Cleared::revocation`.
//! A revocation that lands between the two filters is refused there, before
//! the dispatch intent is written and before a credential is exchanged.
//!
//! **What the adapter must do.** Read that view when the port is called. A
//! view cached from the `ext_authz` call says nothing that gate 2 has not
//! already judged.
//!
//! **What is left.** This crate does not look again after
//! `Cleared::revocation`. A revocation that lands while the intent is written
//! and the credential exchanged does not stop this call. What limits the call
//! is the credential it is sent with: the adapter gives the exchange at most
//! [`TOKEN_EXCHANGE_DEADLINE`], the Token Service mints a short-lived
//! credential, and `ext_proc` injects it only if it is bound to this call's
//! audience, tree and sender key ([`ExchangedCredential`]).
//!
//! # What this crate does not do
//!
//! It does not open a gRPC socket (`tonic` / Envoy protobuf wire server),
//! scrape Envoy's `/config_dump` admin endpoint over HTTP, or perform live
//! stream resets (`MODE-090`, `MODE-091`). Those transport adapters call into
//! the pure, deterministic state machines and conformance checkers here.

pub mod config;
pub mod headers;
pub mod server;

pub use config::{
    ConfigViolation, ENGINE_DEADLINE, ENVOY_DEFAULT_MESSAGE_TIMEOUT, EnvoyRuntimeConfig,
    EnvoyVersion, ExtAuthzConfig, ExtProcBodyMode, ExtProcConfig, FAST_PATH_DEADLINE,
    HOLD_DEADLINE, INLINE_DEEP_PATH_DEADLINE, MIN_ENVOY_MAJOR, MIN_ENVOY_MINOR, StreamSettings,
    TOKEN_EXCHANGE_DEADLINE, VerifiedEnvoyConfig, audit_envoy_config, audit_stream_settings,
    required_inspection_deadline, required_route_deadline,
};
pub use headers::{
    CredentialError, ExchangedCredential, HeaderMutation, InboundHeaderNames,
    MissingInboundHeaders, STRIPPED_UNTRUSTED_HEADERS, STRIPPED_UNTRUSTED_PREFIXES,
    is_authorization_alias,
};
pub use server::{
    DispatchIntentPort, DispatchIntentRequest, EnvoyForward, EnvoyImmediateResponse,
    ExchangeBinding, ExtAuthzOutcome, ExtProcRequestOutcome, ExtProcResponseOutcome,
    RouteAudiencePort, TokenExchangePort, TokenExchangeRefusal, TokenExchangeRequest,
    check_ext_authz, process_ext_proc_request, process_ext_proc_response, run_envoy_request_path,
};
