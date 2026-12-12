//! The wire form of the sidecar's question and the Engine's answer.
//!
//! The contract is the one `tatarus_sidecar::authority` documents, mirrored
//! here from that documentation rather than imported, so that this crate does
//! not depend on the sidecar and the two sides are checked against each other
//! in the integration tests.
//!
//! A request is one JSON object:
//!
//! ```json
//! {"v":1,"host":"api.example.com","port":443,"kind":"connect","agent_uid":20001}
//! {"v":1,"host":"api.example.com","port":443,"kind":"http","method":"GET","agent_uid":20001}
//! ```
//!
//! An answer is one JSON object, `{"v":1,"decision":"allow"}` or
//! `{"v":1,"decision":"deny","reason":"..."}`. The sidecar refuses an answer
//! with a member it does not know, so nothing else is ever written.

use serde::{Deserialize, Serialize};
use tatarus_engine::egress::{EgressDecision, EgressKind, EgressQuery, MAX_HOST_BYTES};

/// The path on the socket that answers egress questions.
pub const AUTHORIZE_PATH: &str = "/v1/egress/authorize";

/// The protocol version carried in every request and every answer.
pub const PROTOCOL_VERSION: u8 = 1;

/// The largest request body read. A question is under two hundred bytes;
/// the limit matches the sidecar's limit on the answer.
pub const MAX_REQUEST_BYTES: usize = 4 * 1024;

/// Why a request body is not a question.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    /// The body is not the JSON object described in the module documentation:
    /// it does not parse, has a member this version does not know, or lacks
    /// one it needs.
    #[error("the request body is not an egress question")]
    Malformed,
    /// The body names a protocol version this process does not speak.
    #[error("unexpected protocol version {0}")]
    Version(u8),
    /// The host is longer than a DNS name can be. The sidecar validates the
    /// host before it asks, so this is not the sidecar.
    #[error("the host is longer than {MAX_HOST_BYTES} bytes")]
    HostTooLong,
}

/// Tunnel or plain request, as the `kind` member spells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum WireKind {
    Connect,
    Http,
}

/// The request as it is on the wire. `kind` and `method` are separate
/// members here, where the sidecar flattens an enum, so that an unknown
/// member can be refused: serde does not check unknown members through a
/// flattened enum.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequest {
    v: u8,
    host: String,
    port: u16,
    kind: WireKind,
    #[serde(default)]
    method: Option<String>,
    agent_uid: u32,
}

/// Decodes a request body into the question the authority decides.
///
/// # Errors
/// Returns [`WireError`] when the body is not a question of the expected
/// version. A `connect` with a `method`, or an `http` without one, is
/// malformed.
pub fn decode_request(body: &[u8]) -> Result<EgressQuery, WireError> {
    let wire: WireRequest = serde_json::from_slice(body).map_err(|_| WireError::Malformed)?;
    if wire.v != PROTOCOL_VERSION {
        return Err(WireError::Version(wire.v));
    }
    // One byte more than the maximum, for a trailing dot.
    if wire.host.len() > MAX_HOST_BYTES.saturating_add(1) {
        return Err(WireError::HostTooLong);
    }
    let kind = match wire.kind {
        WireKind::Connect => match wire.method {
            None => EgressKind::Connect,
            Some(_) => return Err(WireError::Malformed),
        },
        WireKind::Http => match wire.method {
            Some(method) if is_token(&method) => EgressKind::Http { method },
            Some(_) | None => return Err(WireError::Malformed),
        },
    };
    Ok(EgressQuery {
        host: wire.host,
        port: wire.port,
        kind,
        agent_uid: wire.agent_uid,
    })
}

/// Whether `method` is an HTTP token (RFC 9110 section 5.6.2) of a sensible
/// length. The sidecar validated it; this is what keeps a method that is not
/// one out of the logs and the record.
fn is_token(method: &str) -> bool {
    const MAX_METHOD_BYTES: usize = 32;
    !method.is_empty()
        && method.len() <= MAX_METHOD_BYTES
        && method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// The answer as it is on the wire.
#[derive(Debug, Serialize)]
struct WireResponse<'a> {
    v: u8,
    decision: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
}

/// Encodes a decision as the answer body. Cannot fail: the answer is three
/// members of plain text.
#[must_use]
pub fn encode_decision(decision: &EgressDecision) -> Vec<u8> {
    let response = match decision {
        EgressDecision::Allow => WireResponse {
            v: PROTOCOL_VERSION,
            decision: "allow",
            reason: None,
        },
        EgressDecision::Deny { reason, .. } => WireResponse {
            v: PROTOCOL_VERSION,
            decision: "deny",
            reason: Some(reason),
        },
    };
    // Serialising a struct of a u8, a static string and an optional string
    // cannot fail; the fallback keeps the type honest without a panic path.
    serde_json::to_vec(&response).unwrap_or_else(|_| {
        br#"{"v":1,"decision":"deny","reason":"the answer could not be encoded"}"#.to_vec()
    })
}

#[cfg(test)]
mod tests {
    use tatarus_engine::egress::ReasonCode;

    use super::*;

    #[test]
    fn the_two_request_shapes_the_sidecar_sends_decode() {
        let connect = decode_request(
            br#"{"v":1,"host":"api.example.com","port":443,"kind":"connect","agent_uid":20001}"#,
        )
        .unwrap();
        assert_eq!(
            connect,
            EgressQuery {
                host: "api.example.com".to_owned(),
                port: 443,
                kind: EgressKind::Connect,
                agent_uid: 20_001,
            }
        );
        let http = decode_request(
            br#"{"v":1,"host":"api.example.com","port":443,"kind":"http","method":"GET","agent_uid":20001}"#,
        )
        .unwrap();
        assert_eq!(
            http.kind,
            EgressKind::Http {
                method: "GET".to_owned()
            }
        );
        // Member order does not matter.
        let reordered = decode_request(
            br#"{"agent_uid":20001,"method":"POST","kind":"http","port":8443,"host":"x.internal","v":1}"#,
        )
        .unwrap();
        assert_eq!(reordered.port, 8443);
    }

    #[test]
    fn anything_else_is_malformed() {
        let cases: [(&[u8], WireError); 12] = [
            (b"", WireError::Malformed),
            (b"not json", WireError::Malformed),
            (b"[]", WireError::Malformed),
            (
                br#"{"host":"a.b","port":443,"kind":"connect","agent_uid":1}"#,
                WireError::Malformed,
            ),
            (
                br#"{"v":2,"host":"a.b","port":443,"kind":"connect","agent_uid":1}"#,
                WireError::Version(2),
            ),
            (
                br#"{"v":1,"host":"a.b","port":443,"kind":"tunnel","agent_uid":1}"#,
                WireError::Malformed,
            ),
            (
                br#"{"v":1,"host":"a.b","port":443,"kind":"http","agent_uid":1}"#,
                WireError::Malformed,
            ),
            (
                br#"{"v":1,"host":"a.b","port":443,"kind":"connect","method":"GET","agent_uid":1}"#,
                WireError::Malformed,
            ),
            (
                br#"{"v":1,"host":"a.b","port":443,"kind":"connect","agent_uid":1,"extra":true}"#,
                WireError::Malformed,
            ),
            (
                br#"{"v":1,"host":"a.b","port":70000,"kind":"connect","agent_uid":1}"#,
                WireError::Malformed,
            ),
            (
                br#"{"v":1,"host":"a.b","port":443,"kind":"http","method":"G E T","agent_uid":1}"#,
                WireError::Malformed,
            ),
            (
                br#"{"v":1,"host":"a.b","port":443,"kind":"http","method":"","agent_uid":1}"#,
                WireError::Malformed,
            ),
        ];
        for (body, expected) in cases {
            assert_eq!(
                decode_request(body),
                Err(expected),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
        let long = format!(
            r#"{{"v":1,"host":"{}","port":443,"kind":"connect","agent_uid":1}}"#,
            "a".repeat(300)
        );
        assert_eq!(decode_request(long.as_bytes()), Err(WireError::HostTooLong));
    }

    #[test]
    fn answers_are_the_two_documents_the_sidecar_accepts() {
        let allow: serde_json::Value =
            serde_json::from_slice(&encode_decision(&EgressDecision::Allow)).unwrap();
        assert_eq!(allow, serde_json::json!({ "v": 1, "decision": "allow" }));
        let deny: serde_json::Value =
            serde_json::from_slice(&encode_decision(&EgressDecision::Deny {
                code: ReasonCode::TaintFloor,
                reason: "why".to_owned(),
            }))
            .unwrap();
        assert_eq!(
            deny,
            serde_json::json!({ "v": 1, "decision": "deny", "reason": "why" })
        );
        // The reason code is for the record and the logs, never the wire.
        assert!(deny.get("code").is_none());
    }
}
