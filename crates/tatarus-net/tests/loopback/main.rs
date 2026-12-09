//! Loopback tests of mutual TLS, the HTTP server and client, and Unix sockets.
//!
//! Every test uses certificates from `tatarus-devpki`, ports the operating
//! system chooses and a manual clock. None depends on the date or on anything
//! beyond the loopback interface.

#[cfg(test)]
mod adversarial;
#[cfg(test)]
mod client_semantics;
#[cfg(test)]
mod common;
#[cfg(test)]
mod connection_limits;
#[cfg(test)]
mod handshake;
#[cfg(test)]
mod http_server;
#[cfg(test)]
mod revocation;
#[cfg(test)]
mod rotation;
#[cfg(test)]
mod unix_sockets;
