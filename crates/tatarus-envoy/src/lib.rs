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
//! | [`headers`] | Credential-safe [`ExchangedCredential`] and [`HeaderMutation`] with CRLF rejection and `Debug` redaction |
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
//! Envoy routes each HTTP request through `ext_authz` (gates 1–3) *before*
//! `ext_proc` (gates 4–8) on the same stream.  Between the two filter calls
//! the revocation list may update: a token revoked after `ext_authz` admitted
//! the call could still be live when `ext_proc` runs.  This is a known TOCTOU
//! window inherent to Envoy's two-filter architecture.
//!
//! **Mitigation:** `ext_proc` calls [`Cleared::revocation`](tatarus_pep::Cleared)
//! with a *fresh* revocation view, not the one `ext_authz` saw.  A revocation
//! that lands between the two filter calls is therefore caught before any
//! credential is exchanged or any `Forward` is produced.  For the narrower
//! window inside `ext_proc` itself (revocation between `Cleared::revocation`
//! and the response mutation), the token exchange deadline (see
//! [`TOKEN_EXCHANGE_DEADLINE`]) bounds the exposure, and the upstream PEP's
//! [`OrphanSink`](tatarus_pep::OrphanSink) releases the reservation on
//! cancellation.
//!
//! Transport adapters that drive these state machines must ensure that the
//! revocation view passed to `ext_proc` is obtained *after* `ext_authz`
//! returns, not cached from the authorization phase.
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
    CredentialError, ExchangedCredential, HeaderMutation, STRIPPED_UNTRUSTED_HEADERS,
    STRIPPED_UNTRUSTED_PREFIXES,
};
pub use server::{
    DispatchIntentPort, DispatchIntentRequest, EnvoyForward, EnvoyImmediateResponse,
    ExchangeBinding, ExtAuthzOutcome, ExtProcRequestOutcome, ExtProcResponseOutcome,
    TokenExchangePort, TokenExchangeRefusal, TokenExchangeRequest, check_ext_authz,
    check_ext_authz_with_headers, process_ext_proc_request, process_ext_proc_request_with_headers,
    process_ext_proc_request_with_intent, process_ext_proc_response, run_envoy_request_path,
    run_envoy_request_path_with_headers, run_envoy_request_path_with_intent,
};
