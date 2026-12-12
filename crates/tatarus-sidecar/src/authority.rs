//! The authority port: who decides whether an egress request proceeds.
//!
//! The proxy never decides alone. After the compiled allowlist has let a
//! destination through, the request is put to an [`Authority`], which in a
//! deployment is the Engine on the other end of a Unix socket. An authority
//! that cannot be reached, answers late or answers something the proxy does
//! not understand is an outage, and an outage is a `503`: nothing is
//! connected, and the record says the dependency failed rather than that the
//! policy refused.

use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::time::Duration;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::Full;
use serde::{Deserialize, Serialize};
use tatarus_net::{ClientError, PeerCredPolicy, UdsClient, read_limited_within};
use tokio::time::Instant;

/// The path on the Engine's socket that answers egress questions.
pub const AUTHORIZE_PATH: &str = "/v1/egress/authorize";

/// The protocol version carried in every request and expected in every
/// response.
pub const PROTOCOL_VERSION: u8 = 1;

/// The largest response body accepted from the authority. A decision is a
/// few dozen bytes; a reason is bounded by [`MAX_REASON_BYTES`].
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024;

/// The longest deny reason kept from an authority. Longer ones are cut.
pub const MAX_REASON_BYTES: usize = 256;

/// What the agent asked the proxy to do.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RequestKind {
    /// A `CONNECT` tunnel: bytes are relayed and never inspected.
    Connect,
    /// A plain HTTP request to an absolute URI, forwarded after its hop-by-hop
    /// headers are removed.
    Http {
        /// The request method, a validated HTTP token.
        method: String,
    },
}

impl fmt::Display for RequestKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect => f.write_str("CONNECT"),
            Self::Http { method } => write!(f, "HTTP {method}"),
        }
    }
}

/// One egress request as the authority sees it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EgressRequest {
    /// The destination host: a validated DNS name, never an IP literal.
    pub host: String,
    /// The destination port.
    pub port: u16,
    /// Tunnel or plain request.
    #[serde(flatten)]
    pub kind: RequestKind,
    /// The user the agent runs as, from configuration. A TCP connection on
    /// loopback carries no peer credentials, so this is what the deployment
    /// said and not something the kernel checked.
    pub agent_uid: u32,
}

/// The authority's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Decision {
    /// The request may proceed.
    Allow,
    /// The request is refused.
    Deny {
        /// Why, for the record. Bounded to [`MAX_REASON_BYTES`].
        reason: String,
    },
}

/// Why no decision was obtained. Every variant is an outage, never a refusal.
#[derive(Debug, thiserror::Error)]
pub enum AuthorityError {
    /// The authority could not be reached: the socket is missing, refuses
    /// connections, or the process on it is not the expected user.
    #[error("the authority is unreachable")]
    Unreachable(#[source] ClientError),
    /// The authority did not answer within the deadline.
    #[error("the authority did not answer in time")]
    Timeout,
    /// The authority answered something that is not a decision: a status
    /// other than `200`, a body over the limit, or a document that does not
    /// parse as a decision with the expected version.
    #[error("the authority answered with something that is not a decision: {0}")]
    Protocol(&'static str),
}

/// Who decides whether an egress request the allowlist admits may proceed.
pub trait Authority: Send + Sync + 'static {
    /// Decides `request`. An `Err` is an outage and ends in a `503`, never in
    /// a connection.
    fn authorize(
        &self,
        request: &EgressRequest,
    ) -> impl Future<Output = Result<Decision, AuthorityError>> + Send;
}

/// An authority that refuses everything. The safe default when no Engine is
/// configured, and the control in tests.
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAllAuthority;

impl Authority for DenyAllAuthority {
    async fn authorize(&self, _request: &EgressRequest) -> Result<Decision, AuthorityError> {
        Ok(Decision::Deny {
            reason: "no authority is configured".to_owned(),
        })
    }
}

/// The wire form of a request to the Engine.
#[derive(Serialize)]
struct WireRequest<'a> {
    v: u8,
    #[serde(flatten)]
    request: &'a EgressRequest,
}

/// The wire form of the Engine's answer. Unknown fields are refused: an
/// answer the proxy does not fully understand is not a decision.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireResponse {
    v: u8,
    decision: WireDecision,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(try_from = "String")]
enum WireDecision {
    Allow,
    Deny,
}

impl TryFrom<String> for WireDecision {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            _ => Err("unknown egress decision"),
        }
    }
}

impl WireResponse {
    fn into_decision(self) -> Decision {
        match self.decision {
            WireDecision::Allow => Decision::Allow,
            WireDecision::Deny => Decision::Deny {
                reason: truncate_reason(
                    self.reason
                        .unwrap_or_else(|| "the authority gave no reason".to_owned()),
                ),
            },
        }
    }
}

/// The Engine over its Unix socket.
///
/// Each decision is one HTTP/1.1 exchange: a `POST` of the request as JSON
/// to [`AUTHORIZE_PATH`], answered with `200` and a JSON decision. The
/// socket's peer must run as the configured user, or the connection is
/// closed before the request is written: a path is only a name, and whoever
/// can write to its directory can put another socket there.
#[derive(Debug, Clone)]
pub struct UdsAuthority {
    client: UdsClient,
    timeout: Duration,
}

impl UdsAuthority {
    /// An authority at `socket`, served by a process running as `engine`,
    /// given `timeout` for connecting, asking and reading the answer.
    #[must_use]
    pub fn new(socket: impl Into<PathBuf>, engine: PeerCredPolicy, timeout: Duration) -> Self {
        Self {
            client: UdsClient::new(socket, engine),
            timeout,
        }
    }

    fn request(request: &EgressRequest) -> Result<Request<Full<Bytes>>, AuthorityError> {
        let body = serde_json::to_vec(&WireRequest {
            v: PROTOCOL_VERSION,
            request,
        })
        .map_err(|_| AuthorityError::Protocol("the request could not be serialised"))?;
        let mut http = Request::new(Full::new(Bytes::from(body)));
        *http.method_mut() = Method::POST;
        *http.uri_mut() = http::Uri::from_static(AUTHORIZE_PATH);
        http.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        Ok(http)
    }
}

impl Authority for UdsAuthority {
    async fn authorize(&self, request: &EgressRequest) -> Result<Decision, AuthorityError> {
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or(AuthorityError::Timeout)?;
        let http = Self::request(request)?;
        let response = match self.client.send_until(http, deadline).await {
            Ok(response) => response,
            Err(ClientError::DeadlineBeforeSend) => return Err(AuthorityError::Timeout),
            Err(ClientError::AfterSend(_)) => return Err(AuthorityError::Timeout),
            Err(other) => return Err(AuthorityError::Unreachable(other)),
        };
        if response.status() != StatusCode::OK {
            return Err(AuthorityError::Protocol("status is not 200"));
        }
        let body = read_limited_within(response.into_body(), MAX_RESPONSE_BYTES, deadline)
            .await
            .map_err(|_| AuthorityError::Protocol("body is over the limit or incomplete"))?;
        // The protocol requires a JSON object with a string decision.
        // Serde also supports positional structs and object-form enums.
        if !body.trim_ascii_start().starts_with(b"{") {
            return Err(AuthorityError::Protocol("body is not a decision"));
        }
        let wire: WireResponse = serde_json::from_slice(&body)
            .map_err(|_| AuthorityError::Protocol("body is not a decision"))?;
        if wire.v != PROTOCOL_VERSION {
            return Err(AuthorityError::Protocol("unexpected protocol version"));
        }
        Ok(wire.into_decision())
    }
}

/// Cuts a reason to [`MAX_REASON_BYTES`] on a character boundary.
fn truncate_reason(mut reason: String) -> String {
    if reason.len() > MAX_REASON_BYTES {
        let mut cut = MAX_REASON_BYTES;
        while !reason.is_char_boundary(cut) {
            cut = cut.saturating_sub(1);
        }
        reason.truncate(cut);
    }
    reason
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_serialises_flat() {
        let request = EgressRequest {
            host: "api.example.com".to_owned(),
            port: 443,
            kind: RequestKind::Connect,
            agent_uid: 20_001,
        };
        let json = serde_json::to_value(WireRequest {
            v: 1,
            request: &request,
        })
        .unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "v": 1,
                "host": "api.example.com",
                "port": 443,
                "kind": "connect",
                "agent_uid": 20001
            })
        );
        let http = EgressRequest {
            kind: RequestKind::Http {
                method: "GET".to_owned(),
            },
            ..request
        };
        let json = serde_json::to_value(&http).unwrap();
        assert_eq!(json["kind"], "http");
        assert_eq!(json["method"], "GET");
    }

    #[test]
    fn response_parses_both_decisions() {
        let allow: WireResponse = serde_json::from_str(r#"{"v":1,"decision":"allow"}"#).unwrap();
        assert_eq!(allow.into_decision(), Decision::Allow);
        let deny: WireResponse =
            serde_json::from_str(r#"{"v":1,"decision":"deny","reason":"budget"}"#).unwrap();
        assert_eq!(
            deny.into_decision(),
            Decision::Deny {
                reason: "budget".to_owned()
            }
        );
        let bare: WireResponse = serde_json::from_str(r#"{"v":1,"decision":"deny"}"#).unwrap();
        assert!(matches!(bare.into_decision(), Decision::Deny { .. }));
        assert!(serde_json::from_str::<WireResponse>(r#"{"v":1,"decision":"maybe"}"#).is_err());
        assert!(serde_json::from_str::<WireResponse>(r#"{"decision":"allow"}"#).is_err());
        assert!(
            serde_json::from_str::<WireResponse>(r#"{"v":1,"decision":"allow","extra":1}"#)
                .is_err()
        );
    }

    #[test]
    fn reasons_are_bounded() {
        let long = "é".repeat(MAX_REASON_BYTES);
        let cut = truncate_reason(long);
        assert!(cut.len() <= MAX_REASON_BYTES);
        assert!(cut.chars().all(|c| c == 'é'));
    }

    #[tokio::test]
    async fn deny_all_denies() {
        let request = EgressRequest {
            host: "api.example.com".to_owned(),
            port: 443,
            kind: RequestKind::Connect,
            agent_uid: 1,
        };
        assert!(matches!(
            DenyAllAuthority.authorize(&request).await,
            Ok(Decision::Deny { .. })
        ));
    }
}
