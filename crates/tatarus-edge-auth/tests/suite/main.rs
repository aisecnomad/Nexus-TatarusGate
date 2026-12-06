//! The edge's gates 1 and 2, tested through the public interface with
//! tokens and proofs signed the way identity providers and clients sign
//! them: RS256 by `rcgen`, ES256 and Ed25519 by `tatarus-crypto`.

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

mod access;
mod challenges;
mod common;
mod configuration;
mod gate;
mod limits;
mod metadata;
mod proofs;
mod properties;
mod register;
mod review;
