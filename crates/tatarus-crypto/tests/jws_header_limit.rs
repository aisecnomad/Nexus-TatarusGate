//! The pinned JWS verifiers read at most 32 header parameters.
//!
//! A header that names its algorithm needs a handful of members. The pinned
//! verifiers refuse one with more than 32, so that an authenticated header
//! cannot make them keep an unbounded set of names. This file pins both sides
//! of that limit through the public functions, for each key type.

// Integration tests assert with `unwrap`, which the workspace allows in test
// code (clippy.toml) but cannot see as test code here, because each file in
// tests/ is compiled as its own crate.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use tatarus_crypto::jws::{JwsError, sign_compact, split_compact, verify_compact_pinned};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};

/// The most parameters a header may have.
const LIMIT: usize = 32;
const MAX_TOKEN: usize = 16 * 1024;

/// A header with `count` parameters, one of them `alg`, at position `alg_at`.
fn header(alg: &str, count: usize, alg_at: usize) -> Vec<u8> {
    let members: Vec<String> = (0..count)
        .map(|n| {
            if n == alg_at {
                format!(r#""alg":"{alg}""#)
            } else {
                format!(r#""x{n}":{n}"#)
            }
        })
        .collect();
    format!("{{{}}}", members.join(",")).into_bytes()
}

/// Signs `header` for real and gives the pinned verifier's answer, so the header is
/// the only thing that can be wrong with the token.
fn pinned(key: &SigningKey, header: &[u8]) -> Result<(), JwsError> {
    let token = sign_compact(header, br#"{"sub":"agent"}"#, key).unwrap();
    let parts = split_compact(&token, MAX_TOKEN).unwrap();
    verify_compact_pinned(&parts, &key.public_key()).map(|_| ())
}

#[test]
fn a_header_with_as_many_parameters_as_the_limit_is_read_and_one_more_is_refused() {
    for (algorithm, name) in [
        (SignatureAlgorithm::Es256, "ES256"),
        (SignatureAlgorithm::Ed25519, "EdDSA"),
    ] {
        let key = SigningKey::generate(algorithm).unwrap();
        for alg_at in [0, LIMIT - 1] {
            assert_eq!(
                pinned(&key, &header(name, LIMIT, alg_at)),
                Ok(()),
                "{name} {alg_at}"
            );
        }
        // One more is refused wherever `alg` stands: first, where it has been read by
        // then, and last, where it has not.
        for alg_at in [0, LIMIT] {
            assert_eq!(
                pinned(&key, &header(name, LIMIT + 1, alg_at)),
                Err(JwsError::Header),
                "{name} {alg_at}"
            );
        }
    }
}

#[test]
fn the_limit_is_on_the_members_of_the_header_and_not_on_what_they_hold() {
    // One member holding a thousand values is one parameter.
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let many = vec!["0"; 1_000].join(",");
    let header = format!(r#"{{"alg":"ES256","x":[{many}]}}"#);
    assert_eq!(pinned(&key, header.as_bytes()), Ok(()));
}
