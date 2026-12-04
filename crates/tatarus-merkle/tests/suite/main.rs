//! Tests of `tatarus-merkle`, written against RFC 9162 section 2.1 and not against the crate.
//!
//! The oracle is a second implementation of the RFC's definitions that shares no code with
//! the crate; the known answers come from a Python script that shares none either. Most of
//! the modules compare the crate with those two and then try to break what it accepts.
//!
//! Every module is marked `#[cfg(test)]` so that the workspace's allowance of `unwrap` and
//! indexing in tests (`clippy.toml`) covers the helpers as well as the test functions, as it
//! does in the other crates' test suites.

// Integration tests assert with `unwrap` and indexing, which the workspace
// allows in test code (clippy.toml) but cannot see as test code here, because
// each file in tests/ is compiled as its own crate.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[cfg(test)]
mod attacks;
#[cfg(test)]
mod known_answers;
#[cfg(test)]
mod large;
#[cfg(test)]
mod oracle;
#[cfg(test)]
mod proofs;
#[cfg(test)]
mod properties;
#[cfg(test)]
mod refusals;
#[cfg(test)]
mod support;
#[cfg(test)]
mod tree;
