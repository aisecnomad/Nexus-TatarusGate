//! Tests of the Receipt WAL: the framed log, the store, the statements, the
//! quorum logic, the replica and client over mutual TLS, and reconciliation.
//!
//! Every module is marked `#[cfg(test)]` so that the workspace's allowance of
//! `unwrap` and indexing in tests (`clippy.toml`) covers the helpers as well
//! as the test functions, as it does in the other crates' test suites.

#[cfg(test)]
mod access_document;
#[cfg(test)]
mod attribution;
#[cfg(test)]
mod common;
#[cfg(test)]
mod compaction;
#[cfg(test)]
mod e2e;
#[cfg(test)]
mod framed_log;
#[cfg(test)]
mod hardening;
#[cfg(test)]
mod quorum;
#[cfg(test)]
mod reconcile;
#[cfg(test)]
mod resolution;
#[cfg(test)]
mod statements;
#[cfg(test)]
mod store;
