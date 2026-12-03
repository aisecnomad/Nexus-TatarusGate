//! Loopback tests of mutual TLS, the HTTP server and client, and Unix sockets.
//!
//! Every test uses certificates from `tatarus-devpki`, ports the operating
//! system chooses and a manual clock. None depends on the date or on anything
//! beyond the loopback interface.

mod common;
mod handshake;
mod http_server;
mod rotation;
