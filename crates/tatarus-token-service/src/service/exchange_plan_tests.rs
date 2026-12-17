//! Request binding and lifetime limits during exchange.

use std::time::Duration;

use tatarus_core::limits::delegation::TOKEN_MAX_TTL;
use tatarus_core::limits::size::MCP_REQUEST_MAX;
use tatarus_core::{OperationId, UnixMillis};
use tatarus_crypto::sha256;

use super::MintError;
use super::exchange::{bound_request_bytes, session_limited_lifetime};

const NOW: UnixMillis = UnixMillis(1_800_000_000_000);

#[test]
fn binding_accepts_optional_bytes_and_the_inclusive_size_limit() {
    let operation = OperationId::parse("op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a0001").unwrap();
    let bytes = vec![0; MCP_REQUEST_MAX];
    let binding = (operation, sha256(&bytes));

    assert_eq!(bound_request_bytes(None, None), Ok(None));
    assert_eq!(bound_request_bytes(None, Some(&binding)), Ok(None));
    assert_eq!(
        bound_request_bytes(Some(&bytes), Some(&binding)),
        Ok(Some(bytes.as_slice()))
    );
}

#[test]
fn byte_checks_report_missing_binding_then_size_then_digest() {
    let operation = OperationId::parse("op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a0001").unwrap();
    let binding = (operation, sha256(b"{}"));
    let mut bytes = vec![0; MCP_REQUEST_MAX];
    bytes.push(0);

    assert_eq!(
        bound_request_bytes(Some(&bytes), None),
        Err(MintError::InvalidParameter(
            "a canonical request is carried only with an operation binding",
        ))
    );
    assert_eq!(
        bound_request_bytes(Some(&bytes), Some(&binding)),
        Err(MintError::InvalidParameter(
            "the canonical request is larger than an MCP request may be",
        ))
    );
    assert_eq!(
        bound_request_bytes(Some(b"[]"), Some(&binding)),
        Err(MintError::RequestDigestMismatch(binding.0))
    );
}

#[test]
fn session_deadline_preserves_the_default_and_only_shortens_a_call() {
    let short = Some(Duration::from_secs(5));
    let long = Some(Duration::from_secs(15));
    let beyond_max = Some(Duration::from_secs(120));
    for (call, session, expected) in [
        (None, None, None),
        (short, None, short),
        (None, beyond_max, Some(TOKEN_MAX_TTL)),
        (None, short, short),
        (short, long, short),
        (long, short, short),
    ] {
        let bound = session.map(|left| NOW.plus(left));
        assert_eq!(session_limited_lifetime(call, bound, NOW), Ok(expected));
    }
}

#[test]
fn exactly_one_second_left_in_the_session_is_sufficient() {
    let expiry = NOW.plus(Duration::from_secs(1));
    assert_eq!(
        session_limited_lifetime(None, Some(expiry), NOW),
        Ok(Some(Duration::from_secs(1)))
    );
    let later = NOW.plus(Duration::from_millis(1));
    assert_eq!(
        session_limited_lifetime(None, Some(expiry), later),
        Err(MintError::TreeExpiredOrExhausted)
    );
}
