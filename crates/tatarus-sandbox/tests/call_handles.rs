//! The call handle: what its signature binds, and every way a handle that
//! should not be honoured is refused (`SBX-043` to `SBX-050`, `SBX-053`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::time::Duration;

use common::{T0, claims, key, origin, pinned, pod};
use proptest::prelude::*;
use tatarus_core::{Sha256Digest, UnixMillis};
use tatarus_crypto::jws::sign_compact;
use tatarus_crypto::{SignatureAlgorithm, SigningKey, b64url_decode_strict, b64url_encode};
use tatarus_sandbox::handle::{
    CallHandle, CallHandleClaims, DEFAULT_CALL_DEADLINE, HANDLE_TYPE, HandleError, HandleKeys,
    MAX_HANDLE_LEN, MAX_HANDLE_LIFETIME, MAX_ISSUE_SKEW, MintError, Presentation, call_deadline,
    mint, verify,
};

fn present(
    handle: &CallHandle,
    keys: &HandleKeys,
    claims: &CallHandleClaims,
    now: UnixMillis,
) -> Result<CallHandleClaims, HandleError> {
    let presentation = Presentation {
        peer: &claims.pod,
        destination: &claims.origin,
        now,
    };
    verify(handle.expose(), keys, &presentation).map(|verified| verified.claims().clone())
}

/// Signs an arbitrary header and payload with `key`, bypassing `mint`, to
/// build tokens the Token Service would never issue.
fn forge(key: &SigningKey, header: &serde_json::Value, payload: &serde_json::Value) -> String {
    sign_compact(
        header.to_string().as_bytes(),
        payload.to_string().as_bytes(),
        key,
    )
    .unwrap()
}

fn header(key: &SigningKey) -> serde_json::Value {
    serde_json::json!({
        "alg": key.algorithm().as_str(),
        "kid": key.key_id().as_str(),
        "typ": HANDLE_TYPE,
    })
}

fn payload(claims: &CallHandleClaims) -> serde_json::Value {
    let mut payload = serde_json::json!({
        "op": claims.op.as_str(),
        "txn": claims.txn.as_str(),
        "sub": claims.sub.as_str(),
        "tenant": claims.tenant.as_str(),
        "backend": claims.backend.as_str(),
        "tool": claims.tool.as_str(),
        "scope": claims.scope.as_str(),
        "origin": claims.origin.canonical_string(),
        "pod": claims.pod.as_str(),
        "issued_at_ms": claims.issued_at.as_millis(),
        "expires_at_ms": claims.expires_at.as_millis(),
    });
    if let Some(approval) = claims.approval {
        payload["approval"] = approval.to_hex().into();
    }
    payload
}

fn at(token: &str, keys: &HandleKeys, now: UnixMillis) -> Result<(), HandleError> {
    let claims = claims(1);
    let presentation = Presentation {
        peer: &claims.pod,
        destination: &claims.origin,
        now,
    };
    verify(token, keys, &presentation).map(|_| ())
}

#[test]
fn a_minted_handle_verifies_under_both_algorithms_and_returns_every_claim() {
    for algorithm in SignatureAlgorithm::ALL {
        let key = key(algorithm);
        let mut claims = claims(1);
        claims.approval = Some(Sha256Digest::from_hex(&"ab".repeat(32)).unwrap());
        let handle = mint(&claims, &key).unwrap();
        assert!(handle.expose().len() <= MAX_HANDLE_LEN);
        assert_eq!(present(&handle, &pinned(&key), &claims, T0), Ok(claims));
    }
}

#[test]
fn the_forged_payload_helper_matches_what_mint_signs() {
    // The negative tests below build tokens with `forge`. This shows that a
    // well-formed forged token verifies, so each of those tests fails for the
    // one thing it changes and not because the helper is wrong.
    let key = key(SignatureAlgorithm::Es256);
    let claims = claims(1);
    let token = forge(&key, &header(&key), &payload(&claims));
    assert_eq!(at(&token, &pinned(&key), T0), Ok(()));
}

#[test]
fn a_handle_presented_by_another_pod_is_refused() {
    let key = key(SignatureAlgorithm::Es256);
    let claims = claims(1);
    let handle = mint(&claims, &key).unwrap();
    let other = pod("server-b");
    let presentation = Presentation {
        peer: &other,
        destination: &claims.origin,
        now: T0,
    };
    assert_eq!(
        verify(handle.expose(), &pinned(&key), &presentation),
        Err(HandleError::WrongPod)
    );
}

#[test]
fn a_handle_is_good_for_its_one_origin_only() {
    let key = key(SignatureAlgorithm::Es256);
    let claims = claims(1);
    let handle = mint(&claims, &key).unwrap();
    for other in [
        origin("evil.example"),
        origin("api.tracker.example:8443"),
        origin("uploads.api.tracker.example"),
    ] {
        let presentation = Presentation {
            peer: &claims.pod,
            destination: &other,
            now: T0,
        };
        assert_eq!(
            verify(handle.expose(), &pinned(&key), &presentation),
            Err(HandleError::WrongOrigin),
            "{other}"
        );
    }
}

#[test]
fn a_handle_dies_at_its_deadline_and_not_a_millisecond_before() {
    let key = key(SignatureAlgorithm::Es256);
    let claims = claims(1);
    let handle = mint(&claims, &key).unwrap();
    let keys = pinned(&key);
    let last = UnixMillis(claims.expires_at.as_millis() - 1);
    assert!(present(&handle, &keys, &claims, last).is_ok());
    assert_eq!(
        present(&handle, &keys, &claims, claims.expires_at),
        Err(HandleError::Expired)
    );
    assert_eq!(
        present(
            &handle,
            &keys,
            &claims,
            claims.expires_at.plus(Duration::from_secs(3600))
        ),
        Err(HandleError::Expired)
    );
}

#[test]
fn a_handle_from_the_future_is_refused_beyond_the_allowed_skew() {
    let key = key(SignatureAlgorithm::Es256);
    let claims = claims(1);
    let handle = mint(&claims, &key).unwrap();
    let keys = pinned(&key);
    let edge = claims.issued_at.minus(MAX_ISSUE_SKEW);
    assert!(present(&handle, &keys, &claims, edge).is_ok());
    assert_eq!(
        present(&handle, &keys, &claims, UnixMillis(edge.as_millis() - 1)),
        Err(HandleError::NotYetValid)
    );
}

#[test]
fn mint_refuses_a_lifetime_no_call_may_have() {
    let key = key(SignatureAlgorithm::Es256);
    let mut dead = claims(1);
    dead.expires_at = dead.issued_at;
    assert_eq!(mint(&dead, &key), Err(MintError::Lifetime));
    let mut backwards = claims(1);
    backwards.expires_at = UnixMillis(backwards.issued_at.as_millis() - 1);
    assert_eq!(mint(&backwards, &key), Err(MintError::Lifetime));
    let mut long = claims(1);
    long.expires_at = long
        .issued_at
        .plus(MAX_HANDLE_LIFETIME)
        .plus(Duration::from_millis(1));
    assert_eq!(mint(&long, &key), Err(MintError::Lifetime));
    let mut longest = claims(1);
    longest.expires_at = longest.issued_at.plus(MAX_HANDLE_LIFETIME);
    assert!(mint(&longest, &key).is_ok());
    let mut wrapping = claims(1);
    wrapping.issued_at = UnixMillis(i64::MIN);
    wrapping.expires_at = UnixMillis(i64::MAX);
    assert_eq!(mint(&wrapping, &key), Err(MintError::Lifetime));
}

#[test]
fn mint_refuses_a_handle_longer_than_any_verifier_reads() {
    let key = key(SignatureAlgorithm::Es256);
    let long = |tag: char| {
        let path: String = std::iter::repeat_n(tag, 2000).collect();
        tatarus_core::SpiffeId::parse(&format!("spiffe://prod.example/{path}")).unwrap()
    };
    let mut claims = claims(1);
    claims.pod = long('p');
    assert!(mint(&claims, &key).is_ok());
    claims.sub = tatarus_core::Subject::parse(long('s').as_str()).unwrap();
    assert_eq!(mint(&claims, &key), Err(MintError::TooLong));
}

#[test]
fn an_ed25519_handle_has_one_spelling_of_its_algorithm() {
    // The JWS layer accepts both `EdDSA` and `Ed25519` for an Ed25519 key.
    // A handle is written with one of them, and read with that one only.
    let key = key(SignatureAlgorithm::Ed25519);
    let keys = pinned(&key);
    let body = payload(&claims(1));
    assert_eq!(at(&forge(&key, &header(&key), &body), &keys, T0), Ok(()));
    let mut older = header(&key);
    older["alg"] = "EdDSA".into();
    assert_eq!(
        at(&forge(&key, &older, &body), &keys, T0),
        Err(HandleError::NotAHandle)
    );
}

#[test]
fn verify_refuses_a_signed_handle_whose_lifetime_no_call_may_have() {
    // A Token Service that signed a day-long handle made a mistake. The
    // verifier does not honour it.
    let key = key(SignatureAlgorithm::Es256);
    let keys = pinned(&key);
    let mut long = claims(1);
    long.expires_at = long.issued_at.plus(Duration::from_secs(86_400));
    let token = forge(&key, &header(&key), &payload(&long));
    assert_eq!(at(&token, &keys, T0), Err(HandleError::Lifetime));
    let mut wrapping = payload(&claims(1));
    wrapping["issued_at_ms"] = i64::MIN.into();
    wrapping["expires_at_ms"] = i64::MAX.into();
    // Outside the range strict JSON carries exactly, so it is refused even
    // earlier, as malformed claims.
    let token = forge(&key, &header(&key), &wrapping);
    assert!(matches!(
        at(&token, &keys, T0),
        Err(HandleError::Lifetime | HandleError::Claims)
    ));
}

#[test]
fn a_handle_signed_by_a_key_that_is_not_pinned_is_refused() {
    let signer = key(SignatureAlgorithm::Es256);
    let other = key(SignatureAlgorithm::Es256);
    let handle = mint(&claims(1), &signer).unwrap();
    assert_eq!(
        at(handle.expose(), &pinned(&other), T0),
        Err(HandleError::UnknownKey)
    );
    assert_eq!(
        at(handle.expose(), &HandleKeys::new(), T0),
        Err(HandleError::UnknownKey)
    );
    // Revoking the Token Service's key voids every handle it signed.
    let mut keys = pinned(&signer);
    assert_eq!(at(handle.expose(), &keys, T0), Ok(()));
    keys.unpin(&signer.key_id());
    assert!(keys.is_empty());
    assert_eq!(at(handle.expose(), &keys, T0), Err(HandleError::UnknownKey));
}

#[test]
fn a_header_that_names_a_pinned_key_does_not_make_another_keys_signature_verify() {
    let trusted = key(SignatureAlgorithm::Es256);
    let attacker = key(SignatureAlgorithm::Es256);
    // Signed by the attacker, with a header that claims the trusted key.
    let token = forge(&attacker, &header(&trusted), &payload(&claims(1)));
    assert_eq!(
        at(&token, &pinned(&trusted), T0),
        Err(HandleError::Signature)
    );
}

#[test]
fn every_claim_is_under_the_signature() {
    let key = key(SignatureAlgorithm::Es256);
    let keys = pinned(&key);
    let mut approved = claims(1);
    approved.approval = Some(Sha256Digest::from_hex(&"ab".repeat(32)).unwrap());
    let handle = mint(&approved, &key).unwrap();
    // The helper below writes the same members `mint` does.
    assert_eq!(present(&handle, &keys, &approved, T0), Ok(approved.clone()));
    let mut segments = handle.expose().split('.');
    let (head, body, signature) = (
        segments.next().unwrap(),
        segments.next().unwrap(),
        segments.next().unwrap(),
    );
    let original: serde_json::Value =
        serde_json::from_slice(&b64url_decode_strict(body).unwrap()).unwrap();
    let mut other = claims(2);
    other.pod = pod("server-b");
    other.origin = origin("evil.example");
    other.expires_at = other.expires_at.plus(Duration::from_secs(60));
    other.issued_at = other.issued_at.plus(Duration::from_secs(1));
    other.sub = tatarus_core::Subject::parse("usr_0000000000000001").unwrap();
    other.tenant = tatarus_core::Namespace::parse("team-b").unwrap();
    other.backend = tatarus_core::BackendName::parse("ledger-mcp").unwrap();
    other.tool = tatarus_core::ToolName::parse("pay_invoice").unwrap();
    other.scope = tatarus_core::ScopeName::parse("payments:write").unwrap();
    other.approval = Some(Sha256Digest::from_hex(&"cd".repeat(32)).unwrap());
    let replacement = payload(&other);
    assert_eq!(payload(&approved), original);
    let mut exercised = 0;
    for member in original.as_object().unwrap().keys() {
        let mut changed = original.clone();
        changed[member] = replacement[member].clone();
        assert_ne!(changed, original, "{member} is the same in both handles");
        exercised += 1;
        let token = format!(
            "{head}.{}.{signature}",
            b64url_encode(changed.to_string().as_bytes())
        );
        assert_eq!(
            at(&token, &keys, T0),
            Err(HandleError::Signature),
            "{member}"
        );
    }
    // All twelve claims, the approval digest among them.
    assert_eq!(exercised, 12);
}

#[test]
fn the_deadline_is_thirty_seconds_unless_the_entry_sets_one() {
    let secs = Duration::from_secs;
    assert_eq!(DEFAULT_CALL_DEADLINE, secs(30));
    assert_eq!(call_deadline(T0, None), Ok(T0.plus(secs(30))));
    assert_eq!(call_deadline(T0, Some(secs(5))), Ok(T0.plus(secs(5))));
    assert_eq!(
        call_deadline(T0, Some(Duration::from_millis(1))),
        Ok(UnixMillis(T0.as_millis() + 1))
    );
    // The longest call a sandboxed server may run, and one millisecond more.
    assert_eq!(
        call_deadline(T0, Some(MAX_HANDLE_LIFETIME)),
        Ok(T0.plus(MAX_HANDLE_LIFETIME))
    );
    assert_eq!(
        call_deadline(T0, Some(MAX_HANDLE_LIFETIME + Duration::from_millis(1))),
        Err(MintError::Lifetime)
    );
    // An entry that says zero, or something absurd, is refused and not
    // rounded to a deadline nobody chose.
    assert_eq!(
        call_deadline(T0, Some(Duration::ZERO)),
        Err(MintError::Lifetime)
    );
    assert_eq!(
        call_deadline(T0, Some(Duration::MAX)),
        Err(MintError::Lifetime)
    );
    assert_eq!(
        call_deadline(UnixMillis(i64::MAX - 10), None),
        Err(MintError::Lifetime)
    );
    // What it returns is a lifetime `mint` accepts.
    let key = key(SignatureAlgorithm::Ed25519);
    let mut claims = claims(1);
    claims.expires_at = call_deadline(claims.issued_at, None).unwrap();
    assert!(mint(&claims, &key).is_ok());
}

#[test]
fn a_token_of_another_kind_under_the_same_key_is_not_a_handle() {
    // The Token Service may sign delegation tokens with the same key. Their
    // `typ` is `at+jwt`; a handle's is its own.
    let key = key(SignatureAlgorithm::Es256);
    let keys = pinned(&key);
    let body = payload(&claims(1));
    for typ in ["at+jwt", "JWT", "tatarus-call-handle", ""] {
        let mut head = header(&key);
        head["typ"] = typ.into();
        assert_eq!(
            at(&forge(&key, &head, &body), &keys, T0),
            Err(HandleError::NotAHandle),
            "{typ:?}"
        );
    }
    let mut no_typ = header(&key);
    no_typ.as_object_mut().unwrap().remove("typ");
    assert_eq!(
        at(&forge(&key, &no_typ, &body), &keys, T0),
        Err(HandleError::NotAHandle)
    );
}

#[test]
fn a_header_with_anything_but_the_three_members_is_refused() {
    let key = key(SignatureAlgorithm::Es256);
    let keys = pinned(&key);
    let body = payload(&claims(1));
    let mut extra = header(&key);
    extra["jku"] = "https://evil.example/keys".into();
    // The token is validly signed by the pinned key, so the refusal below is
    // for the header member and nothing else. It comes before any key is
    // chosen: a header that names where to fetch a key is never acted on.
    assert_eq!(
        at(&forge(&key, &extra, &body), &keys, T0),
        Err(HandleError::Malformed)
    );
    assert_eq!(
        at(&forge(&key, &extra, &body), &HandleKeys::new(), T0),
        Err(HandleError::Malformed)
    );
    let mut critical = header(&key);
    critical["crit"] = serde_json::json!(["exp"]);
    assert_eq!(
        at(&forge(&key, &critical, &body), &keys, T0),
        Err(HandleError::Malformed)
    );
    // The same token with the three members alone is accepted.
    assert!(at(&forge(&key, &header(&key), &body), &keys, T0).is_ok());
    let mut wrong_alg = header(&key);
    wrong_alg["alg"] = "none".into();
    assert_eq!(
        at(&forge(&key, &wrong_alg, &body), &keys, T0),
        Err(HandleError::NotAHandle)
    );
    let mut mac = header(&key);
    mac["alg"] = "HS256".into();
    assert_eq!(
        at(&forge(&key, &mac, &body), &keys, T0),
        Err(HandleError::NotAHandle)
    );
}

#[test]
fn claims_with_a_missing_unknown_or_malformed_member_are_refused() {
    let key = key(SignatureAlgorithm::Es256);
    let keys = pinned(&key);
    let good = payload(&claims(1));
    for member in good.as_object().unwrap().keys() {
        let mut missing = good.clone();
        missing.as_object_mut().unwrap().remove(member);
        assert_eq!(
            at(&forge(&key, &header(&key), &missing), &keys, T0),
            Err(HandleError::Claims),
            "without {member}"
        );
    }
    let mut unknown = good.clone();
    unknown["max_uses"] = 99.into();
    assert_eq!(
        at(&forge(&key, &header(&key), &unknown), &keys, T0),
        Err(HandleError::Claims)
    );
    for (member, value) in [
        ("origin", "http://api.tracker.example"),
        ("origin", "https://169.254.169.254"),
        ("origin", "https://api.tracker.example/path"),
        ("pod", "https://prod.example/ns/sandboxes/sa/server-a"),
        ("tool", "create issue"),
        ("txn", "del-not-a-uuid"),
        ("sub", "alice@example.com"),
        ("approval", "abcd"),
    ] {
        let mut bad = good.clone();
        bad[member] = value.into();
        assert_eq!(
            at(&forge(&key, &header(&key), &bad), &keys, T0),
            Err(HandleError::Claims),
            "{member} = {value}"
        );
    }
}

#[test]
fn a_repeated_claim_is_refused_whichever_copy_a_parser_would_keep() {
    let key = key(SignatureAlgorithm::Es256);
    let keys = pinned(&key);
    let good = payload(&claims(1)).to_string();
    // The same object with `pod` written twice: first the real pod, then
    // another. A parser that keeps the first and one that keeps the last
    // would disagree about who may present the handle.
    let doubled = format!(
        "{},\"pod\":\"spiffe://prod.example/ns/sandboxes/sa/server-b\"}}",
        good.strip_suffix('}').unwrap()
    );
    let token = sign_compact(
        header(&key).to_string().as_bytes(),
        doubled.as_bytes(),
        &key,
    )
    .unwrap();
    assert_eq!(at(&token, &keys, T0), Err(HandleError::Claims));
}

/// The order of the P-256 group, big-endian.
const P256_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

#[test]
fn the_second_spelling_of_an_es256_signature_is_refused() {
    // `(r, n - s)` verifies wherever `(r, s)` does. A sandbox that saw one
    // handle must not be able to write a second text for it.
    let key = key(SignatureAlgorithm::Es256);
    let keys = pinned(&key);
    let handle = mint(&claims(1), &key).unwrap();
    let (signed, signature) = handle.expose().rsplit_once('.').unwrap();
    let mut bytes = b64url_decode_strict(signature).unwrap();
    assert_eq!(bytes.len(), 64);
    let mut borrow = 0i16;
    for index in (0..32).rev() {
        let difference = i16::from(P256_N[index]) - i16::from(bytes[32 + index]) - borrow;
        borrow = i16::from(difference < 0);
        bytes[32 + index] = u8::try_from(difference.rem_euclid(256)).unwrap();
    }
    assert_eq!(borrow, 0);
    let other = format!("{signed}.{}", b64url_encode(&bytes));
    assert_ne!(other, handle.expose());
    assert_eq!(at(&other, &keys, T0), Err(HandleError::Signature));
    assert_eq!(at(handle.expose(), &keys, T0), Ok(()));
}

#[test]
fn text_that_is_not_a_token_is_refused_before_anything_is_checked() {
    let key = key(SignatureAlgorithm::Es256);
    let keys = pinned(&key);
    let handle = mint(&claims(1), &key).unwrap();
    for text in [
        String::new(),
        "a.b".to_owned(),
        "a.b.c.d".to_owned(),
        format!("{} ", handle.expose()),
        format!("{}=", handle.expose()),
        format!("Bearer {}", handle.expose()),
        "x".repeat(MAX_HANDLE_LEN + 1),
    ] {
        assert_eq!(
            at(&text, &keys, T0),
            Err(HandleError::Malformed),
            "{}",
            text.len()
        );
    }
    // A header that is not JSON, or has no usable `kid`.
    for head in [
        "bm90IGpzb24",
        &b64url_encode(br#"{"alg":"ES256","typ":"x"}"#),
    ] {
        let (_, rest) = handle.expose().split_once('.').unwrap();
        assert_eq!(
            at(&format!("{head}.{rest}"), &keys, T0),
            Err(HandleError::Malformed)
        );
    }
}

#[test]
fn received_handle_text_is_checked_for_shape_before_the_shim_carries_it() {
    // The shim writes the handle into a request header. Text that could end
    // the header line, or that no compact JWS could be, never becomes a
    // handle.
    let key = key(SignatureAlgorithm::Es256);
    let good = mint(&claims(1), &key).unwrap().expose().to_owned();
    for bad in [
        String::new(),
        format!("{good}\r\nX-Injected: 1"),
        format!("{good}\n"),
        format!("{good} "),
        format!(" {good}"),
        format!("{good}\0"),
        format!("{good}="),
        format!("{good}+"),
        format!("{good}/"),
        format!("{good}\u{e9}"),
        "a".repeat(MAX_HANDLE_LEN + 1),
    ] {
        assert_eq!(
            CallHandle::from_received(bad.clone()),
            Err(HandleError::Malformed),
            "{bad:?}"
        );
    }
    // Every character a compact JWS has, and the longest text allowed.
    let alphabet = "ABCXYZabcxyz0189-_.".to_owned();
    assert_eq!(
        CallHandle::from_received(alphabet.clone())
            .unwrap()
            .expose(),
        alphabet
    );
    assert!(CallHandle::from_received("a".repeat(MAX_HANDLE_LEN)).is_ok());
    assert!(CallHandle::from_received("a".to_owned()).is_ok());
}

#[test]
fn the_fingerprint_is_the_same_for_the_same_claims_and_no_others() {
    // The egress gate tells a call's one handle from another by this value,
    // so every claim has to move it.
    let mut approved = claims(1);
    approved.approval = Some(Sha256Digest::from_hex(&"ab".repeat(32)).unwrap());
    assert_eq!(approved.fingerprint(), approved.clone().fingerprint());
    let mut variants: Vec<(&str, CallHandleClaims)> = Vec::new();
    let mut vary = |what: &'static str, change: &dyn Fn(&mut CallHandleClaims)| {
        let mut changed = approved.clone();
        change(&mut changed);
        variants.push((what, changed));
    };
    vary("op", &|c| c.op = common::op(2));
    vary("txn", &|c| c.txn = common::txn(2));
    vary("sub", &|c| {
        c.sub = tatarus_core::Subject::parse("usr_0000000000000001").unwrap();
    });
    vary("tenant", &|c| {
        c.tenant = tatarus_core::Namespace::parse("team-b").unwrap();
    });
    vary("backend", &|c| {
        c.backend = tatarus_core::BackendName::parse("ledger-mcp").unwrap();
    });
    vary("tool", &|c| {
        c.tool = tatarus_core::ToolName::parse("pay_invoice").unwrap();
    });
    vary("scope", &|c| {
        c.scope = tatarus_core::ScopeName::parse("payments:write").unwrap();
    });
    vary("origin", &|c| c.origin = origin("evil.example"));
    vary("pod", &|c| c.pod = pod("server-b"));
    vary("approval", &|c| {
        c.approval = Some(Sha256Digest::from_hex(&"cd".repeat(32)).unwrap());
    });
    vary("no approval", &|c| c.approval = None);
    vary("issued_at", &|c| {
        c.issued_at = UnixMillis(c.issued_at.as_millis() + 1);
    });
    vary("expires_at", &|c| {
        c.expires_at = UnixMillis(c.expires_at.as_millis() + 1);
    });
    // Two instants that swap between the two time claims.
    vary("times swapped", &|c| {
        std::mem::swap(&mut c.issued_at, &mut c.expires_at);
    });
    assert_eq!(variants.len(), 14);
    let mut seen = std::collections::BTreeSet::new();
    seen.insert(approved.fingerprint());
    for (what, changed) in &variants {
        assert_ne!(changed, &approved, "{what} did not change the claims");
        assert!(
            seen.insert(changed.fingerprint()),
            "{what} left the fingerprint where another set of claims has it"
        );
    }
}

#[test]
fn a_handle_is_not_printed_by_debug() {
    let key = key(SignatureAlgorithm::Es256);
    let handle = mint(&claims(1), &key).unwrap();
    let printed = format!("{handle:?}");
    assert!(!printed.contains(handle.expose()));
    let signature = handle.expose().rsplit_once('.').unwrap().1;
    assert!(!printed.contains(signature));
    assert_eq!(
        CallHandle::from_received(handle.expose().to_owned()),
        Ok(handle)
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Against a model: a handle verifies exactly when the presenter is its
    /// pod, the destination is its origin, and the clock is inside
    /// `[issued_at - skew, expires_at)`.
    #[test]
    fn verification_agrees_with_the_model(
        lifetime_ms in 1i64..=300_000,
        offset_ms in -400_000i64..=400_000,
        right_pod in any::<bool>(),
        right_origin in any::<bool>(),
    ) {
        let key = key(SignatureAlgorithm::Ed25519);
        let mut claims = claims(1);
        claims.expires_at = UnixMillis(claims.issued_at.as_millis() + lifetime_ms);
        let handle = mint(&claims, &key).unwrap();
        let now = UnixMillis(claims.issued_at.as_millis() + offset_ms);
        let peer = if right_pod { claims.pod.clone() } else { pod("server-b") };
        let destination = if right_origin { claims.origin.clone() } else { origin("evil.example") };
        let presentation = Presentation { peer: &peer, destination: &destination, now };
        let skew = i64::try_from(MAX_ISSUE_SKEW.as_millis()).unwrap();
        let in_time = offset_ms >= -skew && offset_ms < lifetime_ms;
        let expected = in_time && right_pod && right_origin;
        let result = verify(handle.expose(), &pinned(&key), &presentation);
        prop_assert_eq!(result.is_ok(), expected, "{:?}", result);
    }
}
