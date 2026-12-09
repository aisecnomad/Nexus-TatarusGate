//! The limits are the values the documentation states, and each is exact:
//! the largest accepted value is accepted and the next one is not.

use std::time::Duration;

use bytes::Bytes;
use http::StatusCode;
use serde_json::json;
use tatarus_idp_events::event_types::CAEP_SESSION_REVOKED;
use tatarus_idp_events::push::{MEDIA_TYPE, PATH, RETRY_AFTER_SECS, handle};
use tatarus_idp_events::{
    Cause, DEFAULT_CAPACITY, DEFAULT_FUTURE_SKEW, DEFAULT_MAX_AGE, Delivery, ErrorCode, IssuerName,
    MAX_EVENT_TYPE_LEN, MAX_EVENT_TYPES, MAX_FUTURE_SKEW, MAX_ISSUERS, MAX_KEYS_PER_ISSUER,
    MAX_MAX_AGE, MAX_SUBJECT_ISSUERS, MAX_TOKEN_LEN, MAX_URI_LEN, MIN_MAX_AGE, MemoryReplayStore,
    Receiver, UserRevocation,
};

use crate::common::*;

#[test]
fn the_limits_have_their_documented_values() {
    assert_eq!(MAX_TOKEN_LEN, 16_384);
    assert_eq!(DEFAULT_MAX_AGE, Duration::from_secs(86_400));
    assert_eq!(MIN_MAX_AGE, Duration::from_secs(60));
    assert_eq!(MAX_MAX_AGE, Duration::from_secs(604_800));
    assert_eq!(tatarus_idp_events::DEFAULT_WRITES_PER_MINUTE, 600);
    assert_eq!(tatarus_idp_events::MAX_WRITES_PER_MINUTE, 100_000);
    assert_eq!(tatarus_idp_events::MAX_KID_LEN, 256);
    assert_eq!(
        tatarus_idp_events::MAX_DEFERRABLE_AHEAD,
        Duration::from_secs(300)
    );
    assert_eq!(
        tatarus_idp_events::KEY_NOT_PINNED_RETRY,
        Duration::from_secs(300)
    );
    // Thirty seconds since CR-18: the outside-party rule the federation
    // adapters apply to the same provider's tokens (ADR 0023, amended).
    assert_eq!(DEFAULT_FUTURE_SKEW, Duration::from_secs(30));
    assert_eq!(MAX_FUTURE_SKEW, Duration::from_secs(300));
    assert_eq!(MAX_ISSUERS, 64);
    assert_eq!(MAX_KEYS_PER_ISSUER, 8);
    assert_eq!(MAX_SUBJECT_ISSUERS, 8);
    assert_eq!(MAX_EVENT_TYPES, 16);
    assert_eq!(MAX_URI_LEN, 512);
    assert_eq!(MAX_EVENT_TYPE_LEN, 256);
    assert_eq!(DEFAULT_CAPACITY, 100_000);
    assert_eq!(RETRY_AFTER_SECS, 5);
}

/// A valid token from issuer A padded, through a claim the receiver does not
/// read, to exactly `len` bytes.
fn token_of_length(len: usize, jti: &str) -> String {
    let build = |filler: usize| {
        let mut c = claims(
            OKTA,
            CAEP_SESSION_REVOKED,
            iss_sub(OKTA_USERS, "00u-big"),
            jti,
        );
        c["padding"] = json!("p".repeat(filler));
        sign(&keys().okta_current, &header(&keys().okta_current), &c)
    };
    // Base64url writes four characters for three bytes, and an ES256
    // signature is always 86 characters, so the filler is found by estimate
    // and a short search around it.
    let unpadded = build(0).len();
    let estimate = (len - unpadded) * 3 / 4;
    for filler in estimate.saturating_sub(4)..estimate + 8 {
        let token = build(filler);
        if token.len() == len {
            return token;
        }
    }
    panic!("no filler gives a token of {len} bytes");
}

fn post(token: String) -> http::Request<Bytes> {
    http::Request::builder()
        .method(http::Method::POST)
        .uri(PATH)
        .header(http::header::CONTENT_TYPE, MEDIA_TYPE)
        .body(Bytes::from(token))
        .unwrap()
}

#[test]
fn a_token_of_exactly_the_limit_is_accepted_and_one_byte_more_is_not() {
    let at_limit = token_of_length(MAX_TOKEN_LEN, "jti-limit");
    let h = Harness::new();
    let (response, delivery) = handle(&h.receiver, &post(at_limit), now());
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert!(matches!(delivery, Some(Delivery::Accepted(_))));

    let over = format!("{}A", token_of_length(MAX_TOKEN_LEN, "jti-over"));
    let (response, delivery) = handle(&h.receiver, &post(over.clone()), now());
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(delivery.is_none());
    // Called directly, the receiver refuses the same body without reading it.
    assert!(matches!(
        h.receive(&over),
        Delivery::Rejected(tatarus_idp_events::Rejection::NotCompact)
    ));
    assert_eq!(h.sink.writes().len(), 1);
}

#[test]
fn a_store_lent_by_reference_remembers_like_an_owned_one() {
    let resolver = Resolver::default();
    let sink = Sink::default();
    let store = MemoryReplayStore::default();
    let receiver = Receiver::new(config(), &resolver, &sink, &store);
    assert!(store.is_empty());
    let token = okta_session_revoked("00u-ref", "jti-ref");
    assert!(matches!(
        receiver.receive(token.as_bytes(), now()),
        Delivery::Accepted(_)
    ));
    assert!(!store.is_empty());
    assert_eq!(store.len(), 1);
    match receiver.receive(token.as_bytes(), now()) {
        Delivery::Accepted(accepted) => assert!(accepted.repeat),
        other @ (Delivery::Rejected(_) | Delivery::Deferred(_) | Delivery::Unavailable(_)) => {
            panic!("expected a repeat, got {other:?}")
        }
    }
    assert_eq!(sink.writes().len(), 1);
}

#[test]
fn what_is_printed_names_the_tenant_the_handle_the_cause_and_the_issuer() {
    let revocation = UserRevocation {
        tenant: tatarus_core::Namespace::parse(OKTA_TENANT).unwrap(),
        user: handle_of(OKTA_TENANT, OKTA_USERS, "x"),
        cause: Cause::UserDisabled,
        issuer: IssuerName::parse("okta-prod").unwrap(),
        issued_before: None,
    };
    let text = format!("{revocation:?}");
    for part in [
        OKTA_TENANT,
        revocation.user.as_str(),
        "UserDisabled",
        "okta-prod",
    ] {
        assert!(text.contains(part), "{text} lacks {part}");
    }
    assert_eq!(ErrorCode::InvalidKey.to_string(), "invalid_key");
    assert_eq!(ErrorCode::AccessDenied.to_string(), "access_denied");
}
