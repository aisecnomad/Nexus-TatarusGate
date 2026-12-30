//! The processing server: Envoy's external authorizer and external
//! processor for a governed route, over gRPC on mutual TLS.
//!
//! Envoy consults this server twice for every call on a governed route.
//! The `ext_authz` filter sends one `Check` with the request's headers and
//! the caller's certificate; the server runs gates 1 to 3
//! ([`tatarus_envoy::check_ext_authz`]) and answers allow or deny. The
//! `ext_proc` filter then opens a stream for the same request, sends the
//! headers and the buffered body, and the server runs gates 4 to 8
//! ([`tatarus_extproc::process_request`]): the Engine's decision, the
//! dispatch intent in the Receipt WAL, the token exchange, and the body
//! that is actually forwarded. The stream stays open for the backend's
//! response, which the server records and either releases or withholds.
//!
//! The two consultations are joined by a call tag: `Check` returns it to
//! Envoy as a request header, and the `ext_proc` stream presents it on its
//! first message. A stream whose tag names no admitted call, or whose
//! method, path or credential differ from the ones the tag was issued for,
//! is refused: Envoy's two filters are two clients of this server, and a
//! second client is not trusted to speak for the first.
//!
//! `Check` has Envoy strip the caller's credential and every `mcp-*`
//! header from the request before the stream opens (`NTG-SWARM-006`), so
//! the backend receives only MCP headers the gateway wrote from the
//! verified call. Gate 4 verifies the call against the caller's own MCP
//! headers, which the server keeps from `Check` for the stream. It reads
//! `Check`'s headers in Envoy's raw form, so the `ext_authz` filter must
//! set `encode_raw_headers: true` as well as `include_peer_certificate:
//! true`: the map form joins a repeated header into one value, and a
//! `Check` in that form is refused.
//!
//! A denial keeps the status `Check` chose. Envoy sends the denial's local
//! reply through the `ext_proc` filter too, as a stream whose first message
//! is the response; `Check` marks each denial with a single-use tag
//! (`x-tatarus-denial`) bound to its status, and that stream passes the
//! reply unchanged, the mark removed. Any other stream that starts at the
//! response is refused `403`, so a backend's answer cannot come back past
//! Gate 8 under a configuration that skips the request phase.
//!
//! The server does not decide anything itself. Every decision is the
//! library's ([`tatarus_envoy`], [`tatarus_extproc`], and the [`Ports`]
//! implementation a deployment supplies through [`Gateway`]); this crate
//! moves bytes between Envoy's protocol and the library's types, in both
//! directions, and makes sure that a call admitted at gate 3 is always
//! settled: forwarded and recorded, refused with its debt released, or
//! abandoned when Envoy never came back for it. The [`deployment`] module
//! is the [`Gateway`] for Release 1a: it binds the ports to a signed
//! Registry, the Token Service's verifier, a revocation replica, a route
//! rate limit, the decision Engine and the WAL recorder.
//!
//! [`Ports`]: tatarus_pep::Ports
//! [`Gateway`]: crate::gateway::Gateway

pub mod approval_host;
pub mod audit_receiver;
pub mod deployment;
pub mod feed;
pub mod files;
pub mod gateway;
pub mod grpc;
pub mod log;
pub mod path;
pub mod peer;
pub mod pending;
pub mod proto;
pub mod service;
pub mod write_control;

pub use gateway::{
    BackendResponse, CallParts, Gateway, LocalAnswer, RequestSink, ResponseHooks, RouteSettings,
};
pub use grpc::{Code, GrpcLimits, Status};
pub use path::StreamInput;
pub use peer::{PeerCertificateError, PresentedPeer};
pub use pending::PendingCalls;
pub use service::{ProcessingServer, ServerSettings};
