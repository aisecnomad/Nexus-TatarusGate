//! The receiver's integration tests, one binary.

// Integration tests assert with `unwrap` and indexing, which the workspace
// allows in test code (clippy.toml) but cannot see as test code here, because
// each file in tests/ is compiled as its own crate.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    missing_docs,
    unreachable_pub
)]

mod boundaries;
mod common;
mod configuration;
mod deliveries;
mod http;
mod isolation;
mod journal;
mod properties;
mod refusals;
mod replay_and_outages;
