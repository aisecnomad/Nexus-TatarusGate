//! Tests of the Receipt WAL: the framed log, the store, the statements, the
//! quorum logic, the replica and client over mutual TLS, and reconciliation.

mod common;
mod framed_log;
mod quorum;
mod statements;
mod store;
