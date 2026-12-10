//! Mutual TLS with SPIFFE identities, and the HTTP server and client plumbing
//! every Nexus TatarusGate service shares.
//!
//! The crate answers one question for the rest of the workspace: who is on
//! the other end of this connection? It answers it from the TLS session, or
//! for a Unix socket from the kernel, and from nothing a peer can simply
//! assert.
//!
//! - [`identity`] holds this workload's own certificate, key and trust
//!   bundle, and replaces them when they rotate.
//! - [`tls`] builds the TLS 1.3 configurations: a client certificate is
//!   required, a peer is accepted by the SPIFFE ID in its certificate, and a
//!   client pins the server it expects.
//! - [`peer`] is the result: a [`PeerIdentity`] that exists only for a
//!   verified certificate.
//! - [`forwarded`] verifies a client chain that arrives outside a handshake,
//!   forwarded by the proxy that terminated the client's TLS or carried in a
//!   token exchange, with the checks a handshake applies, the certificate
//!   deny list included.
//! - [`server`] and [`client`] carry HTTP/1.1 and HTTP/2 over those
//!   connections, with a limit on everything the other side controls: how
//!   many connections one identity may hold, how long a connection may sit
//!   idle or unused, and the end of a connection whose certificates or trust
//!   bundle no longer vouch for the peer. The client retires pooled
//!   connections when its own certificate or its trust bundle is replaced.
//! - [`uds`] does the same over a Unix socket, with the kernel's peer
//!   credentials in place of a certificate.
//! - [`egress`] is the address policy a client made with
//!   [`Client::with_egress_policy`] dials under: loopback, private,
//!   link-local and the other addresses that name this host or this network
//!   are refused before a connection is attempted, unless a range is opted
//!   back in.
//! - [`body`] and [`headers`] are the small pieces every handler needs:
//!   reading a body up to a limit, building a response, and removing headers
//!   that claim an identity.
//!
//! Policy, tokens and the meaning of a request body are not here. This crate
//! moves bytes between authenticated peers and stops there.
//!
//! The crate supports Unix platforms only: it reads file permission bits and
//! socket peer credentials.

pub mod body;
pub mod client;
pub mod egress;
pub mod forwarded;
pub mod headers;
pub mod identity;
pub mod peer;
pub mod server;
pub mod tls;
pub mod uds;
pub mod workload;
mod x509;

pub use body::{BodyError, empty_response, json_response, read_limited, read_limited_within};
pub use client::{
    Address, AddressError, AfterSendError, Client, ClientError, Destination, InvalidRequest,
    RequestBody, server_identity,
};
pub use egress::{
    Cidr, CidrError, EgressPolicy, EgressPolicyError, EgressRefused, MAX_ALLOWED_RANGES,
};
pub use forwarded::{ForwardedPeerError, ForwardedSvid, ForwardedSvidError};
pub use headers::strip_untrusted_headers;
pub use identity::{IdentityError, IdentityPart, IdentityPaths, IdentitySource, WorkloadIdentity};
pub use peer::{PeerIdentity, PeerIdentityError};
pub use server::{BoxError, ResponseBody, ServerLimits, ShutdownReport, serve};
pub use tls::{
    ClientTls, ExpectedServer, HandshakeError, Protocol, RevokedSerial, RevokedSerialError,
    RevokedSerials, ServerTls, ServerTlsPolicy, TlsConfigError, client_config, server_config,
};
pub use uds::{PeerCredPolicy, SocketMode, UdsClient, UdsError, UdsListener, UdsPeer, serve_uds};
