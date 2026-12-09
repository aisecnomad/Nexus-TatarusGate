//! Repeat deliveries, reused identifiers, and dependencies that fail.
//!
//! The property under test throughout: `202` is said only when the user's
//! entry is durable, and a failure before that leaves nothing remembered, so
//! the transmitter's retry is processed in full.

use std::sync::atomic::Ordering;

use tatarus_core::{Sha256Digest, UnixMillis};
use tatarus_crypto::{b64url_decode_strict, b64url_encode};
use tatarus_idp_events::{
    Delivery, Dependency, MemoryReplayStore, Receiver, ReplayKey, ReplayStore, ReplayStoreError,
    Seen,
};

use crate::common::*;

fn is_accepted(delivery: &Delivery) -> bool {
    matches!(delivery, Delivery::Accepted(_))
}

#[test]
fn a_repeat_is_accepted_without_a_second_write() {
    let h = Harness::new();
    let token = okta_session_revoked("00u-repeat", "jti-repeat");
    let first = h.receive(&token);
    let second = h.receive(&token);
    let (Delivery::Accepted(first), Delivery::Accepted(second)) = (first, second) else {
        panic!("both deliveries must be accepted");
    };
    assert!(!first.repeat);
    assert!(second.repeat);
    assert_eq!(
        second.user, None,
        "a repeat does not ask the Token Service again"
    );
    assert_eq!(first.event_id, second.event_id);
    assert_eq!(h.sink.writes().len(), 1);
    assert_eq!(h.resolver.calls.load(Ordering::SeqCst), 1);
}

/// The order of the P-256 group, big-endian (SEC 2, section 2.4.2).
const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// `n - s` for a 32-byte big-endian `s` below `n`.
fn negate(s: &[u8]) -> Vec<u8> {
    let mut out = vec![0_u8; 32];
    let mut borrow = 0_i16;
    for i in (0..32).rev() {
        let mut d = i16::from(P256_ORDER[i]) - i16::from(s[i]) - borrow;
        borrow = 0;
        if d < 0 {
            d += 256;
            borrow = 1;
        }
        out[i] = u8::try_from(d).unwrap();
    }
    assert_eq!(borrow, 0);
    out
}

#[test]
fn the_second_spelling_of_an_es256_signature_is_the_same_delivery() {
    // (r, s) and (r, n - s) both verify. A replay store keyed on the token's
    // text would take the second as a new token; this one keys on the issuer
    // and jti and compares the signed bytes, so it is a repeat, not a new
    // delivery and not a conflict.
    let h = Harness::new();
    let token = okta_session_revoked("00u-twin", "jti-twin");
    let (signed, signature) = token.rsplit_once('.').unwrap();
    let mut bytes = b64url_decode_strict(signature).unwrap();
    let twin_s = negate(&bytes[32..]);
    bytes[32..].copy_from_slice(&twin_s);
    let twin = format!("{signed}.{}", b64url_encode(&bytes));
    assert_ne!(twin, token);

    assert!(is_accepted(&h.receive(&token)));
    match h.receive(&twin) {
        Delivery::Accepted(accepted) => assert!(accepted.repeat),
        other @ (Delivery::Rejected(_) | Delivery::Deferred(_) | Delivery::Unavailable(_)) => {
            panic!("the twin must be a repeat, got {other:?}")
        }
    }
    assert_eq!(h.sink.writes().len(), 1);
}

#[test]
fn after_its_window_a_token_is_stale_not_new() {
    let h = Harness::new();
    let token = entra_account_disabled("u-window", "e-window");
    assert!(is_accepted(&h.receive(&token)));
    // Issuer B's window is ten minutes. Past it, the store may have forgotten
    // the token, and the age check refuses it.
    let later = UnixMillis::from_secs(NOW_SECS + 601);
    assert!(matches!(h.receive_at(&token, later), Delivery::Rejected(_)));
    assert_eq!(h.sink.writes().len(), 1);
}

#[test]
fn a_resolver_that_cannot_answer_gives_503_and_the_retry_is_processed() {
    let h = Harness::new();
    let token = okta_session_revoked("00u-resolver", "jti-resolver");
    h.resolver.down.store(true, Ordering::SeqCst);
    assert_eq!(
        h.receive(&token),
        Delivery::Unavailable(Dependency::SubjectResolver)
    );
    assert!(h.sink.writes().is_empty());
    assert!(
        h.replay.is_empty(),
        "nothing may be remembered before the write"
    );

    h.resolver.down.store(false, Ordering::SeqCst);
    match h.receive(&token) {
        Delivery::Accepted(accepted) => assert!(!accepted.repeat),
        other @ (Delivery::Rejected(_) | Delivery::Deferred(_) | Delivery::Unavailable(_)) => {
            panic!("the retry must be processed in full, got {other:?}")
        }
    }
    assert_eq!(h.sink.writes().len(), 1);
}

#[test]
fn a_list_that_cannot_write_gives_503_and_the_retry_is_processed() {
    let h = Harness::new();
    let token = okta_session_revoked("00u-sink", "jti-sink");
    h.sink.down.store(true, Ordering::SeqCst);
    assert_eq!(
        h.receive(&token),
        Delivery::Unavailable(Dependency::RevocationList)
    );
    assert!(
        h.replay.is_empty(),
        "a token whose entry is not durable is not remembered"
    );

    h.sink.down.store(false, Ordering::SeqCst);
    match h.receive(&token) {
        Delivery::Accepted(accepted) => assert!(!accepted.repeat),
        other @ (Delivery::Rejected(_) | Delivery::Deferred(_) | Delivery::Unavailable(_)) => {
            panic!("the retry must be processed in full, got {other:?}")
        }
    }
    assert_eq!(h.sink.writes().len(), 1);
}

#[test]
fn a_full_replay_store_still_answers_202_after_the_write() {
    let h = Harness::with_replay(MemoryReplayStore::new(1));
    assert!(is_accepted(
        &h.receive(&okta_session_revoked("00u-1", "jti-full-1"))
    ));
    match h.receive(&okta_session_revoked("00u-2", "jti-full-2")) {
        Delivery::Accepted(accepted) => {
            assert!(!accepted.replay_recorded);
            assert!(accepted.user.is_some());
        }
        other @ (Delivery::Rejected(_) | Delivery::Deferred(_) | Delivery::Unavailable(_)) => {
            panic!("expected Accepted, got {other:?}")
        }
    }
    assert_eq!(
        h.sink.writes().len(),
        2,
        "the revocation is written whatever the store says"
    );
}

/// A replay store that cannot be reached.
struct DownStore;

impl ReplayStore for DownStore {
    fn seen(
        &self,
        _: &ReplayKey,
        _: &Sha256Digest,
        _: UnixMillis,
    ) -> Result<Seen, ReplayStoreError> {
        Err(ReplayStoreError::Unavailable)
    }

    fn remember(
        &self,
        _: ReplayKey,
        _: Sha256Digest,
        _: UnixMillis,
        _: UnixMillis,
    ) -> Result<(), ReplayStoreError> {
        Err(ReplayStoreError::Unavailable)
    }
}

#[test]
fn a_replay_store_that_cannot_answer_gives_503_before_anything_is_written() {
    let resolver = Resolver::default();
    let sink = Sink::default();
    let receiver = Receiver::new(config(), &resolver, &sink, DownStore);
    let delivery = receiver.receive(okta_session_revoked("00u-x", "jti-down").as_bytes(), now());
    assert_eq!(delivery, Delivery::Unavailable(Dependency::ReplayStore));
    assert!(sink.writes().is_empty());
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn a_refused_token_is_never_remembered_so_it_cannot_block_the_real_one() {
    // An attacker who learns a jti in advance and sends a forged token with
    // it must not make the issuer's genuine token look like a conflict.
    let h = Harness::new();
    let forged = sign(
        stranger(),
        &header(stranger()),
        &claims(
            OKTA,
            tatarus_idp_events::event_types::CAEP_SESSION_REVOKED,
            iss_sub(OKTA_USERS, "00u-victim"),
            "predicted-jti",
        ),
    );
    assert!(matches!(h.receive(&forged), Delivery::Rejected(_)));
    assert!(is_accepted(
        &h.receive(&okta_session_revoked("00u-victim", "predicted-jti"))
    ));
}

#[test]
fn a_kid_not_yet_pinned_is_deferred_and_accepted_once_it_is() {
    // Review finding R2: during a key rotation that configuration has not
    // caught up with, the transmitter is asked to retry instead of being
    // told its revocation is wrong for good.
    let rotated = Es256::new(Some("okta-2027-04"));
    let token = sign(
        &rotated,
        &header(&rotated),
        &claims(
            OKTA,
            tatarus_idp_events::event_types::CAEP_SESSION_REVOKED,
            iss_sub(OKTA_USERS, "00u-rotation"),
            "jti-rotation",
        ),
    );
    let h = Harness::new();
    assert_eq!(
        h.receive(&token),
        Delivery::Deferred(tatarus_idp_events::Deferral {
            reason: tatarus_idp_events::DeferReason::KeyNotPinned,
            retry_after: std::time::Duration::from_secs(300),
        })
    );
    h.assert_untouched();

    // The operator pins the new key; the retried token is accepted.
    let mut spec = okta_spec();
    spec.keys.push(rotated.pinned());
    let config =
        tatarus_idp_events::ReceiverConfig::new(AUDIENCE, vec![spec, entra_spec()]).unwrap();
    let resolver = Resolver::default();
    let sink = Sink::default();
    let receiver = Receiver::new(config, &resolver, &sink, MemoryReplayStore::default());
    assert!(is_accepted(&receiver.receive(token.as_bytes(), now())));
}

#[test]
fn a_token_a_little_ahead_of_the_clock_is_deferred_then_accepted() {
    // Review finding R2: a transmitter whose clock is 61 s fast retries and
    // succeeds instead of losing the revocation. With the thirty-second
    // outside-party skew (CR-18) it is asked to wait the other 31 s.
    let h = Harness::new();
    let mut c = claims(
        OKTA,
        tatarus_idp_events::event_types::CAEP_SESSION_REVOKED,
        iss_sub(OKTA_USERS, "00u-skew"),
        "jti-skew",
    );
    c["iat"] = serde_json::json!(NOW_SECS + 61);
    let token = sign(&keys().okta_current, &header(&keys().okta_current), &c);
    assert_eq!(
        h.receive(&token),
        Delivery::Deferred(tatarus_idp_events::Deferral {
            reason: tatarus_idp_events::DeferReason::IssuedAhead,
            retry_after: std::time::Duration::from_secs(31),
        })
    );
    h.assert_untouched();
    assert!(!is_accepted(
        &h.receive_at(&token, UnixMillis::from_secs(NOW_SECS + 30))
    ));
    h.assert_untouched();
    assert!(is_accepted(
        &h.receive_at(&token, UnixMillis::from_secs(NOW_SECS + 31))
    ));
}

#[test]
fn an_issuer_that_uses_its_budget_is_deferred_and_others_are_not() {
    // Review finding R5: one issuer, honest or not, cannot write faster than
    // its budget; the surplus is deferred, not lost, and other issuers are
    // not affected.
    let mut okta = okta_spec();
    okta.writes_per_minute = Some(2);
    let config =
        tatarus_idp_events::ReceiverConfig::new(AUDIENCE, vec![okta, entra_spec()]).unwrap();
    let resolver = Resolver::default();
    let sink = Sink::default();
    let receiver = Receiver::new(config, &resolver, &sink, MemoryReplayStore::default());
    let receive = |token: &str, at: UnixMillis| receiver.receive(token.as_bytes(), at);

    let first = okta_session_revoked("00u-1", "b-1");
    assert!(is_accepted(&receive(&first, now())));
    assert!(is_accepted(&receive(
        &okta_session_revoked("00u-2", "b-2"),
        now()
    )));
    let third = okta_session_revoked("00u-3", "b-3");
    assert_eq!(
        receive(&third, now()),
        Delivery::Deferred(tatarus_idp_events::Deferral {
            reason: tatarus_idp_events::DeferReason::WriteBudget,
            retry_after: std::time::Duration::from_secs(30),
        })
    );
    // A repeat costs nothing, and another issuer is untouched.
    assert!(is_accepted(&receive(&first, now())));
    assert!(is_accepted(&receive(
        &entra_account_disabled("u-1", "e-b-1"),
        now()
    )));
    // Thirty seconds later the deferred token goes through.
    assert!(is_accepted(&receive(
        &third,
        UnixMillis::from_secs(NOW_SECS + 30)
    )));
    assert_eq!(sink.writes().len(), 4);
}

#[test]
fn a_write_that_fails_gives_its_budget_back() {
    let mut okta = okta_spec();
    okta.writes_per_minute = Some(1);
    let config =
        tatarus_idp_events::ReceiverConfig::new(AUDIENCE, vec![okta, entra_spec()]).unwrap();
    let resolver = Resolver::default();
    let sink = Sink::default();
    let receiver = Receiver::new(config, &resolver, &sink, MemoryReplayStore::default());
    let token = okta_session_revoked("00u-refund", "jti-refund");
    sink.down.store(true, Ordering::SeqCst);
    assert_eq!(
        receiver.receive(token.as_bytes(), now()),
        Delivery::Unavailable(Dependency::RevocationList)
    );
    resolver.down.store(true, Ordering::SeqCst);
    sink.down.store(false, Ordering::SeqCst);
    assert_eq!(
        receiver.receive(token.as_bytes(), now()),
        Delivery::Unavailable(Dependency::SubjectResolver)
    );
    resolver.down.store(false, Ordering::SeqCst);
    // The one write a minute is still there for the retry.
    assert!(is_accepted(&receiver.receive(token.as_bytes(), now())));
}
