//! The first runnable enforcement point of Nexus TatarusGate: the gRPC
//! server that unmodified Envoy 1.40+ calls through its `ext_authz` and
//! `ext_proc` filters (ADR 0018, ADR 0027).
//!
//! Envoy carries the traffic; this crate makes the decisions. It speaks the
//! subset of the Envoy v3 APIs the two filters use ([`proto`], [`grpc`]),
//! accepts connections only from the pinned Envoy identity over mutual TLS
//! ([`server`]), and drives `tatarus-envoy`'s gate functions, which are
//! `tatarus-pep`'s state machine, over the platform's crates ([`flow`],
//! [`ports`], [`adapters`]).
//!
//! # One request, end to end
//!
//! 1. Envoy's `ext_authz` filter calls `Authorization/Check` with the
//!    request headers. Gates 1 to 3 run: the caller, named by the client
//!    certificate chain Envoy forwards and the gateway verifies itself
//!    against its own trust bundle and deny list ([`forwarded`]), the
//!    delegation token it presented, which must be bound to that
//!    certificate, the revocation copy, admission and the route. A refusal
//!    is a denied response with the fixed refusal reply. An allowed call is
//!    answered with a one-time handle in the filter's dynamic metadata; the
//!    token itself stays in the gateway.
//! 2. Envoy strips the inbound `Authorization` header, buffers the body and
//!    opens an `ExternalProcessor/Process` stream, forwarding the handle.
//!    On the complete body, gates 1 to 7 run again over the MCP
//!    `tools/call` the body holds: the caller's chain is verified again,
//!    the Engine decides, the revocation copy is read again, the dispatch
//!    intent is written to the WAL and synced, and only then is the token
//!    exchanged, for the caller the chain proves, for a credential bound to
//!    the route's backend.
//! 3. The body reply carries exactly the bytes the dispatch intent and the
//!    [`tatarus_pep::Binding`] digest, the exchanged credential, and the
//!    removal of every untrusted header. Anything more Envoy sends about the
//!    request after that is refused.
//! 4. Gate 8 runs on the response.
//!
//! # What this crate does not do
//!
//! The gaps against the five hooks `docs/agentgateway-patches.md` names, and
//! the rest of what a production gateway needs, are listed in
//! `docs/kernel/known-limits.md` under `tatarus-gateway`.

pub mod adapters;
pub mod config;
pub mod flow;
pub mod forwarded;
pub mod grpc;
pub mod ports;
pub mod proto;
pub mod server;
pub mod service;
pub mod startup;

pub use flow::{AuthzVerdict, BodyVerdict, CallInput, Immediate, Release};
pub use forwarded::ForwardClientCert;
pub use ports::{
    Admission, AdmissionSlot, Backends, CallerVerifier, Catalog, CredentialExchange, Decision,
    DecisionRequest, ExchangeContext, IntentLog, IntentRecord, PolicyEngine, RevocationQuery,
    RevocationSource, RouteFacts, TokenCheck, TokenVerifier, ToolFacts, VerifiedToken,
};
pub use server::{ServeCounters, ServeOptions, serve};
pub use service::{
    AUTHZ_NAMESPACE, CHECK_PATH, Gateway, GatewaySettings, HANDLE_FIELD, PROCESS_PATH,
    ROUTE_EXTENSION,
};
