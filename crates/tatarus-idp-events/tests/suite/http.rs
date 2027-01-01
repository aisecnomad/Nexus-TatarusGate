//! The RFC 8935 face: status codes, headers and bodies.

use std::sync::atomic::Ordering;

use bytes::Bytes;
use http::header::{ALLOW, CONTENT_TYPE, RETRY_AFTER};
use http::{Method, Request, StatusCode};
use tatarus_idp_events::push::{MEDIA_TYPE, PATH};
use tatarus_idp_events::{Delivery, MAX_TOKEN_LEN, Rejection, TransportPrincipal};

use crate::common::*;

fn post(body: impl Into<Bytes>) -> Request<Bytes> {
    Request::builder()
        .method(Method::POST)
        .uri(format!("https://revocation.gate.example{PATH}"))
        .header(CONTENT_TYPE, MEDIA_TYPE)
        .header("accept", "application/json")
        .body(body.into())
        .unwrap()
}

#[test]
fn an_accepted_event_is_202_with_no_body() {
    let h = Harness::new();
    let (response, delivery) = handle(
        &h.receiver,
        &post(okta_session_revoked("00u-http", "jti-http")),
        now(),
    );
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert!(response.body().is_empty());
    assert!(matches!(delivery, Some(Delivery::Accepted(_))));
    assert_eq!(
        h.sink.writes().len(),
        1,
        "the entry is written before the answer"
    );
}

#[test]
fn a_request_without_the_configured_peer_is_refused_before_the_token_is_read() {
    let h = Harness::new();
    let token = okta_session_revoked("00u-anon", "jti-anon");
    for principal in [
        TransportPrincipal::authenticated(""),
        TransportPrincipal::authenticated("spiffe://dev.example/ns/system/sa/other"),
    ] {
        let (response, delivery) = tatarus_idp_events::push::handle(
            &h.receiver,
            &post(token.clone()),
            now(),
            principal,
            RELAY_PEER,
        );
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(response.body().is_empty());
        assert!(delivery.is_none());
    }
    assert!(
        h.sink.writes().is_empty(),
        "a transport refusal writes no revocation"
    );
}

#[test]
fn a_refused_event_is_400_with_the_rfc_8935_error_object() {
    let h = Harness::new();
    let token = sign(
        stranger(),
        &header(stranger()),
        &claims(
            OKTA,
            tatarus_idp_events::event_types::CAEP_SESSION_REVOKED,
            iss_sub(OKTA_USERS, "00u-http"),
            "jti-http",
        ),
    );
    let (response, delivery) = handle(&h.receiver, &post(token), now());
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        response
            .headers()
            .get(http::header::CONTENT_LANGUAGE)
            .unwrap(),
        "en"
    );
    assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
    let body: serde_json::Value = serde_json::from_slice(response.body()).unwrap();
    assert_eq!(body["err"], "invalid_key");
    assert_eq!(
        body["description"],
        "the signature does not verify under the key pinned for the issuer"
    );
    assert_eq!(delivery, Some(Delivery::Rejected(Rejection::BadSignature)));
    h.assert_untouched();
}

#[test]
fn each_refusal_reports_its_rfc_8935_code() {
    let expected = [
        (Rejection::UnknownIssuer, "invalid_issuer"),
        (Rejection::KidMissing, "invalid_key"),
        (Rejection::BadSignature, "invalid_key"),
        (Rejection::AlgorithmNotPinned, "invalid_key"),
        (Rejection::WrongAudience, "invalid_audience"),
        (Rejection::SubjectIssuerNotAllowed, "access_denied"),
        (Rejection::Stale, "invalid_request"),
    ];
    for (rejection, code) in expected {
        let response = tatarus_idp_events::push::error_response(rejection);
        let body: serde_json::Value = serde_json::from_slice(response.body()).unwrap();
        assert_eq!(body["err"], code, "{rejection:?}");
    }
}

#[test]
fn an_outage_is_503_with_retry_after_and_no_body() {
    let h = Harness::new();
    h.sink.down.store(true, Ordering::SeqCst);
    let (response, _) = handle(
        &h.receiver,
        &post(okta_session_revoked("00u-http", "jti-http")),
        now(),
    );
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()[RETRY_AFTER], "5");
    assert!(response.body().is_empty());
}

#[test]
fn only_post_on_the_path_is_a_delivery() {
    let h = Harness::new();
    let token = okta_session_revoked("00u-http", "jti-http");
    for method in [
        Method::GET,
        Method::PUT,
        Method::DELETE,
        Method::PATCH,
        Method::OPTIONS,
    ] {
        let mut request = post(token.clone());
        *request.method_mut() = method.clone();
        let (response, delivery) = handle(&h.receiver, &request, now());
        assert_eq!(
            response.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{method}"
        );
        assert_eq!(response.headers()[ALLOW], "POST");
        assert!(delivery.is_none());
    }
    for path in [
        "/v1/revocations",
        "/v1/revocations/idp-events/",
        "/V1/revocations/idp-events",
    ] {
        let mut request = post(token.clone());
        *request.uri_mut() = path.parse().unwrap();
        let (response, delivery) = handle(&h.receiver, &request, now());
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        assert!(delivery.is_none());
    }
    h.assert_untouched();
}

#[test]
fn an_oversized_body_is_413_and_never_parsed() {
    let h = Harness::new();
    let (response, delivery) = handle(&h.receiver, &post("a".repeat(MAX_TOKEN_LEN + 1)), now());
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(delivery.is_none());
}

#[test]
fn the_media_type_must_be_that_of_a_security_event_token() {
    let token = okta_session_revoked("00u-media", "jti-media");
    let refused = [
        Some("application/jwt"),
        Some("application/json"),
        Some("text/plain"),
        Some("application/secevent+jwt2"),
        None,
    ];
    for content_type in refused {
        let h = Harness::new();
        let mut request = post(token.clone());
        request.headers_mut().remove(CONTENT_TYPE);
        if let Some(value) = content_type {
            request
                .headers_mut()
                .insert(CONTENT_TYPE, value.parse().unwrap());
        }
        let (response, _) = handle(&h.receiver, &request, now());
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "{content_type:?}"
        );
        h.assert_untouched();
    }

    // Two Content-Type headers are refused: which one counts is ambiguous.
    let h = Harness::new();
    let mut request = post(token.clone());
    request
        .headers_mut()
        .append(CONTENT_TYPE, "application/json".parse().unwrap());
    assert_eq!(
        handle(&h.receiver, &request, now()).0.status(),
        StatusCode::BAD_REQUEST
    );
    h.assert_untouched();

    // Case and parameters do not matter to the media type.
    for (value, jti) in [
        ("Application/SecEvent+JWT", "m-1"),
        ("application/secevent+jwt; charset=utf-8", "m-2"),
    ] {
        let h = Harness::new();
        let mut request = post(okta_session_revoked("00u-media", jti));
        request
            .headers_mut()
            .insert(CONTENT_TYPE, value.parse().unwrap());
        assert_eq!(
            handle(&h.receiver, &request, now()).0.status(),
            StatusCode::ACCEPTED,
            "{value}"
        );
    }
}

#[test]
fn an_error_never_quotes_the_request() {
    // A token whose every attacker-controlled field carries a marker: the
    // body of the refusal is one of the fixed texts and has no marker.
    let h = Harness::new();
    let marker = "<script>MARKER</script>";
    let hostile = [
        format!("{marker}.{marker}.{marker}"),
        sign_raw(
            &keys().okta_current,
            &format!(r#"{{"alg":"ES256","typ":"secevent+jwt","kid":"{marker}"}}"#),
            &format!(r#"{{"iss":"{marker}"}}"#),
        ),
        okta_session_revoked(marker, marker),
    ];
    for token in hostile {
        let (response, _) = handle(&h.receiver, &post(token), now());
        let body = String::from_utf8(response.body().to_vec()).unwrap();
        assert!(!body.contains("MARKER"), "{body}");
        let fixed: Vec<String> = Rejection::ALL
            .iter()
            .map(|r| {
                String::from_utf8(tatarus_idp_events::push::error_response(*r).body().to_vec())
                    .unwrap()
            })
            .collect();
        assert!(body.is_empty() || fixed.contains(&body), "{body}");
    }
}

#[test]
fn a_deferred_token_is_503_with_its_own_retry_after() {
    let h = Harness::new();
    // A kid issuer A has not pinned yet: five minutes.
    let mut hdr = header(&keys().okta_current);
    hdr["kid"] = serde_json::json!("okta-2027-04");
    let token = sign(
        &keys().okta_current,
        &hdr,
        &claims(
            OKTA,
            tatarus_idp_events::event_types::CAEP_SESSION_REVOKED,
            iss_sub(OKTA_USERS, "00u-rotation"),
            "jti-rotation",
        ),
    );
    let (response, delivery) = handle(&h.receiver, &post(token), now());
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()[RETRY_AFTER], "300");
    assert!(response.body().is_empty());
    assert!(matches!(delivery, Some(Delivery::Deferred(_))));
    h.assert_untouched();
}
