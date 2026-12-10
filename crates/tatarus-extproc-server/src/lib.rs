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

pub mod deployment;
pub mod feed;
pub mod files;
pub mod gateway;
pub mod grpc;
pub mod path;
pub mod peer;
pub mod pending;
pub mod proto;
pub mod service;

pub use gateway::{BackendResponse, CallParts, Gateway, RequestSink, ResponseHooks, RouteSettings};
pub use grpc::{Code, GrpcLimits, Status};
pub use path::StreamInput;
pub use peer::{PeerCertificateError, PresentedPeer};
pub use pending::PendingCalls;
pub use service::{ProcessingServer, ServerSettings};
