//! Every refusal, each reached by changing one thing in a valid token.
//!
//! Each case asserts three things: the refusal is the expected one, nothing
//! was written, and the Token Service was never asked. The last test checks
//! that the cases reach every [`Rejection`].

use std::collections::BTreeSet;

use serde_json::{Value, json};
use tatarus_crypto::{b64url_decode_strict, b64url_encode};
use tatarus_idp_events::event_types::{CAEP_SESSION_REVOKED, RISC_ACCOUNT_PURGED, SCIM_DEACTIVATE};
use tatarus_idp_events::{Delivery, MAX_TOKEN_LEN, Rejection};

use crate::common::*;

/// A valid event from issuer A, as JSON to change.
fn base_claims() -> Value {
    claims(
        OKTA,
        CAEP_SESSION_REVOKED,
        iss_sub(OKTA_USERS, "00u-target"),
        "jti-r",
    )
}

fn okta_header() -> Value {
    header(&keys().okta_current)
}

fn okta(header: &Value, claims: &Value) -> String {
    sign(&keys().okta_current, header, claims)
}

fn with_claim(name: &str, value: Value) -> String {
    let mut c = base_claims();
    c[name] = value;
    okta(&okta_header(), &c)
}

fn without_claim(name: &str) -> String {
    let mut c = base_claims();
    c.as_object_mut().unwrap().remove(name);
    okta(&okta_header(), &c)
}

fn with_header(name: &str, value: Value) -> String {
    let mut h = okta_header();
    h[name] = value;
    okta(&h, &base_claims())
}

fn without_header(name: &str) -> String {
    let mut h = okta_header();
    h.as_object_mut().unwrap().remove(name);
    okta(&h, &base_claims())
}

fn valid() -> String {
    okta(&okta_header(), &base_claims())
}

/// The valid token with its signature changed in one bit.
fn flipped_signature() -> String {
    let token = valid();
    let (signed, signature) = token.rsplit_once('.').unwrap();
    let mut bytes = b64url_decode_strict(signature).unwrap();
    bytes[10] ^= 0x01;
    format!("{signed}.{}", b64url_encode(&bytes))
}

type Case = (&'static str, fn() -> String, Rejection);

fn cases() -> Vec<Case> {
    use Rejection::*;
    vec![
        // 1. Not one canonical compact JWS.
        ("an empty body", || String::new(), NotCompact),
        ("two segments", || "eyJh.eyJh".to_owned(), NotCompact),
        (
            "five segments, as a JWE has",
            || "a.b.c.d.e".to_owned(),
            NotCompact,
        ),
        (
            "padding on the signature",
            || format!("{}=", valid()),
            NotCompact,
        ),
        (
            "a trailing newline",
            || format!("{}\n", valid()),
            NotCompact,
        ),
        (
            "a body over the limit",
            || "a".repeat(MAX_TOKEN_LEN + 1),
            NotCompact,
        ),
        // 2. The header.
        (
            "a header that is an array",
            || sign_raw(&keys().okta_current, "[1]", &base_claims().to_string()),
            MalformedHeader,
        ),
        (
            "kid given twice",
            || {
                sign_raw(
                    &keys().okta_current,
                    r#"{"alg":"ES256","typ":"secevent+jwt","kid":"okta-2026-11","kid":"okta-2027-01"}"#,
                    &base_claims().to_string(),
                )
            },
            MalformedHeader,
        ),
        (
            "kid null",
            || with_header("kid", Value::Null),
            MalformedHeader,
        ),
        (
            "typ given as a number",
            || with_header("typ", json!(1)),
            MalformedHeader,
        ),
        // 3. The claims, read before and after the signature.
        (
            "claims that are an array",
            || sign_raw(&keys().okta_current, &okta_header().to_string(), "[]"),
            MalformedClaims,
        ),
        ("no iss", || without_claim("iss"), MalformedClaims),
        (
            "iss given twice",
            || {
                let text = base_claims().to_string().replacen(
                    "{",
                    r#"{"iss":"https://acme.okta.example","#,
                    1,
                );
                sign_raw(&keys().okta_current, &okta_header().to_string(), &text)
            },
            MalformedClaims,
        ),
        ("no jti", || without_claim("jti"), MalformedClaims),
        (
            "an empty jti",
            || with_claim("jti", json!("")),
            MalformedClaims,
        ),
        (
            "a jti over 256 bytes",
            || with_claim("jti", json!("j".repeat(257))),
            MalformedClaims,
        ),
        (
            "a jti with a control character",
            || with_claim("jti", json!("a\u{1}b")),
            MalformedClaims,
        ),
        ("no iat", || without_claim("iat"), MalformedClaims),
        (
            "an iat with a fraction",
            || with_claim("iat", json!(1_800_000_000.5)),
            MalformedClaims,
        ),
        (
            "an iat as text",
            || with_claim("iat", json!("1800000000")),
            MalformedClaims,
        ),
        (
            "an iat too large for milliseconds",
            || with_claim("iat", json!(i64::MAX)),
            MalformedClaims,
        ),
        ("no events", || without_claim("events"), MalformedClaims),
        (
            "an iss_sub with a member it does not define",
            || {
                let mut sub_id = iss_sub(OKTA_USERS, "00u-target");
                sub_id["email"] = json!("a@acme.example");
                with_claim("sub_id", sub_id)
            },
            MalformedClaims,
        ),
        // 4. Typing.
        ("no typ", || without_header("typ"), NotTyped),
        ("typ JWT", || with_header("typ", json!("JWT")), NotTyped),
        (
            "typ of an access token",
            || with_header("typ", json!("at+jwt")),
            NotTyped,
        ),
        // 5. Issuer and key.
        (
            "an issuer nobody pinned",
            || with_claim("iss", json!("https://evil.example")),
            UnknownIssuer,
        ),
        (
            "the issuer with a trailing slash",
            || with_claim("iss", json!("https://acme.okta.example/")),
            UnknownIssuer,
        ),
        (
            "a kid the issuer did not pin",
            || with_header("kid", json!("okta-1999")),
            UnknownKey,
        ),
        (
            "no kid where the issuer pins two keys",
            || without_header("kid"),
            UnknownKey,
        ),
        // 6. The signature.
        (
            "signed by a key nobody pinned, under a pinned kid",
            || sign(stranger(), &okta_header(), &base_claims()),
            BadSignature,
        ),
        (
            "one bit of the signature flipped",
            flipped_signature,
            BadSignature,
        ),
        (
            "an ES256 signature for an issuer that pins RS256",
            || {
                let mut h = header(&keys().entra);
                h["alg"] = json!("ES256");
                let c = claims(ENTRA, CAEP_SESSION_REVOKED, iss_sub(ENTRA, "u"), "e-r");
                sign(&keys().okta_current, &h, &c)
            },
            BadSignature,
        ),
        (
            "a header that names ES384",
            || with_header("alg", json!("ES384")),
            AlgorithmNotPinned,
        ),
        (
            "a header that names none",
            || with_header("alg", json!("none")),
            AlgorithmNotPinned,
        ),
        (
            "a header that names HS256",
            || with_header("alg", json!("HS256")),
            AlgorithmNotPinned,
        ),
        (
            "an RS256 issuer's header that names RS512",
            || {
                let mut h = header(&keys().entra);
                h["alg"] = json!("RS512");
                let c = claims(ENTRA, CAEP_SESSION_REVOKED, iss_sub(ENTRA, "u"), "e-r");
                sign(&keys().entra, &h, &c)
            },
            AlgorithmNotPinned,
        ),
        (
            "a crit header",
            || with_header("crit", json!(["exp"])),
            CriticalHeader,
        ),
        // 7. Audience.
        ("no aud", || without_claim("aud"), WrongAudience),
        (
            "an empty audience array",
            || with_claim("aud", json!([])),
            WrongAudience,
        ),
        (
            "another audience",
            || with_claim("aud", json!("https://other.example")),
            WrongAudience,
        ),
        (
            "an audience array without this receiver",
            || with_claim("aud", json!(["https://a.example", "https://b.example"])),
            WrongAudience,
        ),
        (
            "this receiver's audience in other case",
            || with_claim("aud", json!(AUDIENCE.to_uppercase())),
            WrongAudience,
        ),
        // 8. Time.
        (
            "issued an hour and a second ago",
            || with_claim("iat", json!(NOW_SECS - 3601)),
            Stale,
        ),
        ("issued before 1970", || with_claim("iat", json!(-1)), Stale),
        (
            "issued 61 seconds ahead",
            || with_claim("iat", json!(NOW_SECS + 61)),
            IssuedInFuture,
        ),
        // 9. The event.
        ("no event", || with_claim("events", json!({})), EventCount),
        (
            "two events",
            || {
                with_claim(
                    "events",
                    json!({ CAEP_SESSION_REVOKED: {}, SCIM_DEACTIVATE: {} }),
                )
            },
            EventCount,
        ),
        (
            "one event type written twice",
            || {
                let text = base_claims().to_string().replacen(
                    &format!(r#""{CAEP_SESSION_REVOKED}":{{}}"#),
                    &format!(r#""{CAEP_SESSION_REVOKED}":{{}},"{CAEP_SESSION_REVOKED}":{{}}"#),
                    1,
                );
                sign_raw(&keys().okta_current, &okta_header().to_string(), &text)
            },
            EventCount,
        ),
        (
            "an event type nobody configured",
            || {
                with_claim(
                    "events",
                    json!({ "https://schemas.openid.net/secevent/caep/event-type/credential-change": {} }),
                )
            },
            EventTypeNotAccepted,
        ),
        (
            "an event type configured for another issuer only",
            || with_claim("events", json!({ RISC_ACCOUNT_PURGED: {} })),
            EventTypeNotAccepted,
        ),
        (
            "the draft spelling of the SCIM deactivation",
            || {
                with_claim(
                    "events",
                    json!({ "urn:ietf:params:SCIM:event:prov:deactivate": {} }),
                )
            },
            EventTypeNotAccepted,
        ),
        (
            "an event payload that is not an object",
            || with_claim("events", json!({ CAEP_SESSION_REVOKED: [] })),
            MalformedClaims,
        ),
        // 10. The subject.
        (
            "a sub claim beside sub_id",
            || with_claim("sub", json!("00u-other")),
            AmbiguousSubject,
        ),
        (
            "a subject inside the event payload",
            || {
                with_claim(
                    "events",
                    json!({ CAEP_SESSION_REVOKED: { "subject": iss_sub(OKTA_USERS, "00u-other") } }),
                )
            },
            AmbiguousSubject,
        ),
        (
            "no sub_id",
            || without_claim("sub_id"),
            SubjectFormatNotAccepted,
        ),
        (
            "an e-mail subject",
            || {
                with_claim(
                    "sub_id",
                    json!({ "format": "email", "email": "jane@acme.example" }),
                )
            },
            SubjectFormatNotAccepted,
        ),
        (
            "an opaque subject",
            || with_claim("sub_id", json!({ "format": "opaque", "id": "1234" })),
            SubjectFormatNotAccepted,
        ),
        (
            "a user of another tenant's identity provider",
            || with_claim("sub_id", iss_sub(ENTRA, "victim")),
            SubjectIssuerNotAllowed,
        ),
        (
            "a user of the transmitter itself, which speaks only for its authorisation server",
            || with_claim("sub_id", iss_sub(OKTA, "00u-target")),
            SubjectIssuerNotAllowed,
        ),
    ]
}

#[test]
fn every_case_is_refused_for_its_reason_and_writes_nothing() {
    for (name, build, expected) in cases() {
        let h = Harness::new();
        let delivery = h.receive(&build());
        assert_eq!(delivery, Delivery::Rejected(expected), "{name}");
        h.assert_untouched();
        assert!(
            h.replay.is_empty(),
            "{name}: the replay store remembered a refusal"
        );
    }
}

#[test]
fn a_body_that_is_not_utf8_is_not_compact() {
    let h = Harness::new();
    let delivery = h
        .receiver
        .receive(&[0xff, 0xfe, b'.', b'a', b'.', b'b'], now());
    assert_eq!(delivery, Delivery::Rejected(Rejection::NotCompact));
    h.assert_untouched();
}

#[test]
fn a_reused_jti_with_other_bytes_is_refused_and_writes_nothing_more() {
    let h = Harness::new();
    assert!(matches!(
        h.receive(&okta_session_revoked("00u-a", "same-jti")),
        Delivery::Accepted(_)
    ));
    let other = okta_session_revoked("00u-b", "same-jti");
    assert_eq!(
        h.receive(&other),
        Delivery::Rejected(Rejection::ReplayConflict)
    );
    assert_eq!(h.sink.writes().len(), 1);
    assert_eq!(
        h.resolver.calls.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
}

#[test]
fn the_cases_reach_every_refusal() {
    let mut reached: BTreeSet<String> = cases()
        .into_iter()
        .map(|(_, _, rejection)| format!("{rejection:?}"))
        .collect();
    // Reached by its own test above, which needs two deliveries.
    reached.insert(format!("{:?}", Rejection::ReplayConflict));
    let all: BTreeSet<String> = Rejection::ALL.iter().map(|r| format!("{r:?}")).collect();
    assert_eq!(reached, all);
}
