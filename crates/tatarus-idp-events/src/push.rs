//! The HTTP face of the receiver: push delivery as RFC 8935 defines it.
//!
//! | Request | Answer |
//! |---|---|
//! | Not `POST` | `405`, `Allow: POST`, no body |
//! | Another path | `404`, no body |
//! | Body over [`MAX_TOKEN_LEN`] | `413`, no body |
//! | `Content-Type` not `application/secevent+jwt` | `400`, `invalid_request` |
//! | A token the receiver refuses | `400`, the RFC 8935 error object |
//! | A token the receiver defers | `503`, `Retry-After` of the deferral, no body |
//! | A dependency that cannot answer | `503`, `Retry-After: 5`, no body |
//! | An accepted token | `202`, no body |
//!
//! The error object is `{"err": <code>, "description": <text>}` with
//! `Content-Type: application/json` (RFC 8935 section 2.3). The description
//! is the fixed text of the [`Rejection`], never a quotation of the request.
//!
//! The function takes a request whose body has already been read. The server
//! must stop reading at [`MAX_TOKEN_LEN`] bytes (`tatarus_net::read_limited`
//! does), so that an oversized body costs nothing beyond that.

use std::time::Duration;

use bytes::Bytes;
use http::header::{ALLOW, CONTENT_LANGUAGE, CONTENT_TYPE, RETRY_AFTER};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use tatarus_core::UnixMillis;

use crate::ports::{EventResolver, RevocationSink};
use crate::receiver::{Delivery, Receiver};
use crate::rejection::Rejection;
use crate::replay::ReplayStore;
pub use crate::token::MAX_TOKEN_LEN;

/// The path the receiver answers on.
pub const PATH: &str = "/v1/revocations/idp-events";

/// The media type of a pushed security event token (RFC 8417 section 7.2).
pub const MEDIA_TYPE: &str = "application/secevent+jwt";

/// Seconds a transmitter is asked to wait after a `503`.
pub const RETRY_AFTER_SECS: u32 = 5;

/// The peer the listener authenticated before this function sees the body.
///
/// An empty id is not a peer. The id is the SPIFFE ID from the TLS stack,
/// not a value read from the request.
#[derive(Clone, Copy, Debug)]
pub struct TransportPrincipal<'a> {
    id: &'a str,
}

impl<'a> TransportPrincipal<'a> {
    /// `id` is the SPIFFE ID the listener authenticated for this connection.
    #[must_use]
    pub const fn authenticated(id: &'a str) -> Self {
        Self { id }
    }

    /// Whether this peer is exactly `allowed`, compared in constant time
    /// for equal lengths. An empty id or an empty allow-list never admits.
    #[must_use]
    pub fn admits(self, allowed: &str) -> bool {
        let presented = self.id.as_bytes();
        let expected = allowed.as_bytes();
        if presented.is_empty() || expected.is_empty() || presented.len() != expected.len() {
            return false;
        }
        let mut diff = 0u8;
        for (left, right) in presented.iter().zip(expected.iter()) {
            diff |= left ^ right;
        }
        diff == 0
    }
}

/// Handles one request at time `now`.
///
/// `principal` must be the peer the listener authenticated, and `allowed_peer`
/// the relay configured for this receiver. A miss is `403` and the body is
/// not read as a token: no signature check runs.
///
/// Returns the response and, when the request was a delivery the receiver
/// looked at, what became of it, for the receipt and the log.
pub fn handle<R, S, P>(
    receiver: &Receiver<R, S, P>,
    request: &Request<Bytes>,
    now: UnixMillis,
    principal: TransportPrincipal<'_>,
    allowed_peer: &str,
) -> (Response<Bytes>, Option<Delivery>)
where
    R: EventResolver,
    S: RevocationSink,
    P: ReplayStore,
{
    if !principal.admits(allowed_peer) {
        return (status(StatusCode::FORBIDDEN), None);
    }
    if request.method() != Method::POST {
        let mut response = status(StatusCode::METHOD_NOT_ALLOWED);
        response
            .headers_mut()
            .insert(ALLOW, HeaderValue::from_static("POST"));
        return (response, None);
    }
    if request.uri().path() != PATH {
        return (status(StatusCode::NOT_FOUND), None);
    }
    if request.body().len() > MAX_TOKEN_LEN {
        return (status(StatusCode::PAYLOAD_TOO_LARGE), None);
    }
    if !is_set_media_type(request) {
        let delivery = Delivery::Rejected(Rejection::NotCompact);
        return (respond(&delivery), Some(delivery));
    }
    let delivery = receiver.receive(request.body(), now);
    (respond(&delivery), Some(delivery))
}

/// The response for a delivery.
#[must_use]
pub fn respond(delivery: &Delivery) -> Response<Bytes> {
    match delivery {
        Delivery::Accepted(_) => status(StatusCode::ACCEPTED),
        Delivery::Rejected(rejection) => error_response(*rejection),
        Delivery::Deferred(deferral) => retry_later(retry_after_secs(deferral.retry_after)),
        Delivery::Unavailable(_) => retry_later(RETRY_AFTER_SECS),
    }
}

/// Whole seconds for `Retry-After`: rounded up, at least one, at most an
/// hour.
fn retry_after_secs(wait: Duration) -> u32 {
    let secs = wait.as_millis().div_ceil(1000).clamp(1, 3600);
    u32::try_from(secs).unwrap_or(3600)
}

fn retry_later(secs: u32) -> Response<Bytes> {
    let mut response = status(StatusCode::SERVICE_UNAVAILABLE);
    response
        .headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(secs));
    response
}

/// The `400` response for a refusal, with the RFC 8935 error object.
#[must_use]
pub fn error_response(rejection: Rejection) -> Response<Bytes> {
    let mut response = Response::new(Bytes::from(error_body(rejection)));
    *response.status_mut() = StatusCode::BAD_REQUEST;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
        .headers_mut()
        .insert(CONTENT_LANGUAGE, HeaderValue::from_static("en"));
    response
}

/// The error object. The code and the description are fixed ASCII text with
/// no character JSON would escape; a test checks every refusal's body parses
/// back to the same two strings.
fn error_body(rejection: Rejection) -> String {
    format!(
        r#"{{"err":"{}","description":"{}"}}"#,
        rejection.code().as_str(),
        rejection.description()
    )
}

fn status(code: StatusCode) -> Response<Bytes> {
    let mut response = Response::new(Bytes::new());
    *response.status_mut() = code;
    response
}

/// Whether the request has exactly one `Content-Type`, and it is
/// `application/secevent+jwt`, compared without regard to ASCII case.
/// Parameters after a `;` are allowed and ignored: the body is read as a
/// compact JWS whatever they say.
fn is_set_media_type(request: &Request<Bytes>) -> bool {
    let mut values = request.headers().get_all(CONTENT_TYPE).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return false;
    };
    let Ok(text) = value.to_str() else {
        return false;
    };
    let media_type = text.split(';').next().unwrap_or_default().trim();
    media_type.eq_ignore_ascii_case(MEDIA_TYPE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_error_body_is_json_with_the_fixed_code_and_text() {
        for rejection in Rejection::ALL {
            let body = error_body(rejection);
            let value: serde_json::Value = serde_json::from_str(&body).unwrap();
            let object = value.as_object().unwrap();
            assert_eq!(object.len(), 2, "{body}");
            assert_eq!(object["err"], rejection.code().as_str(), "{body}");
            assert_eq!(object["description"], rejection.description(), "{body}");
            assert!(body.is_ascii(), "{body}");
        }
    }
}
