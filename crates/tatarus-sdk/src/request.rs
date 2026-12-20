//! Gateway request and response types.
//!
//! These types model the SDK's view of a gateway interaction. The
//! response always carries enough information for the caller to
//! distinguish a refusal from an outage.

use serde::{Deserialize, Serialize};
use tatarus_core::{SpiffeId, ToolName, UnixMillis};

use crate::error::{GatewayError, GatewayErrorKind, classify_status};

/// A request to the gateway.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayRequest {
    /// The tool being called.
    tool_name: ToolName,
    /// The calling agent's identity.
    caller_id: SpiffeId,
    /// When the request was created.
    created_at: UnixMillis,
}

impl GatewayRequest {
    /// Creates a new gateway request.
    #[must_use]
    pub fn new(tool_name: ToolName, caller_id: SpiffeId, created_at: UnixMillis) -> Self {
        Self {
            tool_name,
            caller_id,
            created_at,
        }
    }

    /// The tool being called.
    #[must_use]
    pub fn tool_name(&self) -> &ToolName {
        &self.tool_name
    }

    /// The calling agent.
    #[must_use]
    pub fn caller_id(&self) -> &SpiffeId {
        &self.caller_id
    }
}

/// The status of a gateway response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ResponseStatus {
    /// The call was allowed.
    Allowed,
    /// The call was denied by policy.
    Denied,
    /// The call is held pending approval.
    Held,
}

/// A response from the gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayResponse {
    /// The status of the decision.
    status: ResponseStatus,
    /// The receipt ID, if one was issued.
    receipt_id: Option<String>,
    /// The approval ticket ID, if the call is held.
    approval_ticket_id: Option<String>,
}

impl GatewayResponse {
    /// Creates an allowed response.
    #[must_use]
    pub fn allowed(receipt_id: String) -> Self {
        Self {
            status: ResponseStatus::Allowed,
            receipt_id: Some(receipt_id),
            approval_ticket_id: None,
        }
    }

    /// Creates a denied response.
    #[must_use]
    pub fn denied(receipt_id: String) -> Self {
        Self {
            status: ResponseStatus::Denied,
            receipt_id: Some(receipt_id),
            approval_ticket_id: None,
        }
    }

    /// Creates a held response.
    #[must_use]
    pub fn held(receipt_id: String, ticket_id: String) -> Self {
        Self {
            status: ResponseStatus::Held,
            receipt_id: Some(receipt_id),
            approval_ticket_id: Some(ticket_id),
        }
    }

    /// The response status.
    #[must_use]
    pub fn status(&self) -> ResponseStatus {
        self.status
    }

    /// The receipt ID.
    #[must_use]
    pub fn receipt_id(&self) -> Option<&str> {
        self.receipt_id.as_deref()
    }

    /// The approval ticket ID (only for held responses).
    #[must_use]
    pub fn approval_ticket_id(&self) -> Option<&str> {
        self.approval_ticket_id.as_deref()
    }

    /// Whether the call may proceed.
    #[must_use]
    pub fn may_proceed(&self) -> bool {
        self.status == ResponseStatus::Allowed
    }
}

const MAX_GATEWAY_RESPONSE_BYTES: usize = 64 * 1024;

/// Interprets an HTTP response from the gateway into a typed result.
///
/// This is the core of the "refusal vs outage" distinction. Status `200` and
/// `202` parse a strict JSON [`GatewayResponse`] payload (`202` admits only
/// [`ResponseStatus::Held`] with a non-empty `approval_ticket_id`), `403` means
/// denied (do not retry), and `5xx`/`429` means outage (retry with backoff).
///
/// # Errors
/// Returns [`GatewayError`] for non-`200`/`202` HTTP statuses or when a
/// `200`/`202` payload is malformed, contains unknown or duplicate fields, or
/// violates [`GatewayResponse`] status/ticket coherence.
pub fn interpret_http_response(status: u16, body: &str) -> Result<GatewayResponse, GatewayError> {
    if matches!(status, 200 | 202) {
        let resp = parse_gateway_response_json(body).map_err(|reason| {
            GatewayError::server_error(format!("malformed gateway response: {reason}"))
        })?;
        let coherent = match (status, resp.status) {
            (200, ResponseStatus::Allowed | ResponseStatus::Denied) => {
                resp.receipt_id.is_some() && resp.approval_ticket_id.is_none()
            }
            (200 | 202, ResponseStatus::Held) => {
                resp.receipt_id.is_some() && resp.approval_ticket_id.is_some()
            }
            _ => false,
        };
        if !coherent {
            return Err(GatewayError::server_error(
                "gateway response status and ticket fields are inconsistent with HTTP status"
                    .to_string(),
            ));
        }
        return Ok(resp);
    }

    match classify_status(status) {
        GatewayErrorKind::Refusal => Err(GatewayError::refusal(body.to_string())),
        GatewayErrorKind::Outage => Err(GatewayError::outage(body.to_string())),
        GatewayErrorKind::ClientError => Err(GatewayError::client_error(body.to_string(), status)),
        GatewayErrorKind::ServerError => Err(GatewayError::server_error(body.to_string())),
    }
}

struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(input: &'a str) -> Result<Self, &'static str> {
        if input.len() > MAX_GATEWAY_RESPONSE_BYTES {
            return Err("payload exceeds 64 KiB");
        }
        Ok(Self {
            bytes: input.as_bytes(),
            pos: 0,
        })
    }

    fn skip_ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\r' | b'\n') = self.bytes.get(self.pos).copied() {
            self.pos = self.pos.saturating_add(1);
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos = self.pos.saturating_add(1);
        Some(b)
    }

    fn consume_exact(&mut self, literal: &[u8]) -> bool {
        let end = self.pos.saturating_add(literal.len());
        if self.bytes.get(self.pos..end) == Some(literal) {
            self.pos = end;
            true
        } else {
            false
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, &'static str> {
        let mut acc: u16 = 0;
        for _ in 0..4 {
            let digit = match self.next_byte().ok_or("truncated unicode escape")? {
                b @ b'0'..=b'9' => u16::from(b.saturating_sub(b'0')),
                b @ b'a'..=b'f' => u16::from(b.saturating_sub(b'a')).saturating_add(10),
                b @ b'A'..=b'F' => u16::from(b.saturating_sub(b'A')).saturating_add(10),
                _ => return Err("invalid hex digit in unicode escape"),
            };
            acc = (acc << 4) | digit;
        }
        Ok(acc)
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        if self.next_byte() != Some(b'"') {
            return Err("expected JSON string");
        }
        let mut out = String::new();
        loop {
            let b = self.next_byte().ok_or("unterminated JSON string")?;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.next_byte().ok_or("unterminated escape sequence")?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let unit = self.parse_hex4()?;
                            let scalar = if (0xD800..=0xDBFF).contains(&unit) {
                                if !self.consume_exact(b"\\u") {
                                    return Err("unpaired high surrogate");
                                }
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid low surrogate");
                                }
                                0x1_0000_u32
                                    .saturating_add(u32::from(unit).saturating_sub(0xD800) << 10)
                                    .saturating_add(u32::from(low).saturating_sub(0xDC00))
                            } else if (0xDC00..=0xDFFF).contains(&unit) {
                                return Err("unpaired low surrogate");
                            } else {
                                u32::from(unit)
                            };
                            let ch = char::from_u32(scalar).ok_or("invalid unicode scalar")?;
                            out.push(ch);
                        }
                        _ => return Err("invalid string escape"),
                    }
                }
                0x00..=0x1f => return Err("unescaped control character in JSON string"),
                ascii @ 0x20..=0x7f => out.push(char::from(ascii)),
                first => {
                    // Valid `&str` input guarantees valid UTF-8 starting at `pos - 1`.
                    let start = self.pos.saturating_sub(1);
                    let width = if first & 0xE0 == 0xC0 {
                        2
                    } else if first & 0xF0 == 0xE0 {
                        3
                    } else if first & 0xF8 == 0xF0 {
                        4
                    } else {
                        return Err("invalid UTF-8 lead byte");
                    };
                    let end = start.saturating_add(width);
                    let slice = self
                        .bytes
                        .get(start..end)
                        .ok_or("truncated UTF-8 sequence")?;
                    let s = core::str::from_utf8(slice).map_err(|_| "invalid UTF-8 sequence")?;
                    out.push_str(s);
                    self.pos = end;
                }
            }
        }
    }

    fn parse_nullable_nonempty_string(&mut self) -> Result<Option<String>, &'static str> {
        self.skip_ws();
        if self.consume_exact(b"null") {
            return Ok(None);
        }
        let s = self.parse_string()?;
        if s.trim().is_empty() || s.chars().any(char::is_control) {
            return Err("identifier field must be non-blank without control characters");
        }
        Ok(Some(s))
    }
}

fn parse_gateway_response_json(body: &str) -> Result<GatewayResponse, &'static str> {
    let mut cur = JsonCursor::new(body)?;
    cur.skip_ws();
    if cur.next_byte() != Some(b'{') {
        return Err("expected JSON object");
    }

    let mut status: Option<ResponseStatus> = None;
    let mut receipt_id: Option<Option<String>> = None;
    let mut approval_ticket_id: Option<Option<String>> = None;

    cur.skip_ws();
    if cur.peek() == Some(b'}') {
        return Err("missing required status field");
    }

    loop {
        cur.skip_ws();
        let key = cur.parse_string()?;
        cur.skip_ws();
        if cur.next_byte() != Some(b':') {
            return Err("expected ':' after object key");
        }
        cur.skip_ws();
        match key.as_str() {
            "status" => {
                if status.is_some() {
                    return Err("duplicate status field");
                }
                let raw = cur.parse_string()?;
                status = Some(match raw.as_str() {
                    "Allowed" => ResponseStatus::Allowed,
                    "Denied" => ResponseStatus::Denied,
                    "Held" => ResponseStatus::Held,
                    _ => return Err("unknown ResponseStatus variant"),
                });
            }
            "receipt_id" => {
                if receipt_id.is_some() {
                    return Err("duplicate receipt_id field");
                }
                receipt_id = Some(cur.parse_nullable_nonempty_string()?);
            }
            "approval_ticket_id" => {
                if approval_ticket_id.is_some() {
                    return Err("duplicate approval_ticket_id field");
                }
                approval_ticket_id = Some(cur.parse_nullable_nonempty_string()?);
            }
            _ => return Err("unknown field in GatewayResponse"),
        }

        cur.skip_ws();
        match cur.next_byte() {
            Some(b',') => {}
            Some(b'}') => break,
            _ => return Err("expected ',' or '}' in JSON object"),
        }
    }

    cur.skip_ws();
    if cur.pos != cur.bytes.len() {
        return Err("trailing characters after JSON object");
    }

    let Some(status) = status else {
        return Err("missing required status field");
    };

    Ok(GatewayResponse {
        status,
        receipt_id: receipt_id.flatten(),
        approval_ticket_id: approval_ticket_id.flatten(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_response_may_proceed() {
        let resp = GatewayResponse::allowed("rcpt-1".to_string());
        assert!(resp.may_proceed());
        assert_eq!(resp.status(), ResponseStatus::Allowed);
        assert!(resp.approval_ticket_id().is_none());
    }

    #[test]
    fn denied_response_may_not_proceed() {
        let resp = GatewayResponse::denied("rcpt-2".to_string());
        assert!(!resp.may_proceed());
        assert_eq!(resp.status(), ResponseStatus::Denied);
    }

    #[test]
    fn held_response_has_ticket() {
        let resp = GatewayResponse::held("rcpt-3".to_string(), "tkt-1".to_string());
        assert!(!resp.may_proceed());
        assert_eq!(resp.approval_ticket_id(), Some("tkt-1"));
    }

    #[test]
    fn interpret_200_allowed_returns_ok_and_does_not_retry() {
        let resp = interpret_http_response(
            200,
            r#"{"status":"Allowed","receipt_id":"rcpt-1","approval_ticket_id":null}"#,
        )
        .expect("200 Allowed should succeed");
        assert_eq!(resp, GatewayResponse::allowed("rcpt-1".to_string()));
        assert!(resp.may_proceed());
    }

    #[test]
    fn interpret_202_and_200_held_return_ok_with_ticket() {
        let body = r#"{"status":"Held","receipt_id":"rcpt-3","approval_ticket_id":"apr-123"}"#;
        let held_202 = interpret_http_response(202, body).expect("202 Held should succeed");
        assert_eq!(
            held_202,
            GatewayResponse::held("rcpt-3".to_string(), "apr-123".to_string())
        );
        assert!(!held_202.may_proceed());

        let held_200 = interpret_http_response(200, body).expect("200 Held should succeed");
        assert_eq!(held_200, held_202);
    }

    #[test]
    fn interpret_200_or_202_rejects_malformed_unknown_duplicate_or_inconsistent_bodies() {
        for (status, bad_body) in [
            (200, ""),
            (200, "[]"),
            (200, r#"{"status":"Allowed","extra":1}"#),
            (200, r#"{"status":"Allowed","status":"Allowed"}"#),
            (200, r#"{"status":"Allowed","approval_ticket_id":"apr-1"}"#),
            (
                200,
                r#"{"status":"Held","receipt_id":"rcpt-1","approval_ticket_id":null}"#,
            ),
            (200, r#"{"status":"Allowed","receipt_id":""}"#),
            (200, r#"{"status":"Allowed"}"#),
            (200, r#"{"status":"Allowed","receipt_id":null}"#),
            (200, r#"{"status":"Denied"}"#),
            (200, r#"{"status":"Denied","receipt_id":null}"#),
            (200, r#"{"status":"Allowed"} trailing"#),
            (202, r#"{"status":"Allowed","receipt_id":"rcpt-1"}"#),
            (202, r#"{"status":"Denied","receipt_id":"rcpt-2"}"#),
        ] {
            let err = interpret_http_response(status, bad_body).unwrap_err();
            assert_eq!(
                err.kind(),
                GatewayErrorKind::ServerError,
                "status={status} body={bad_body}"
            );
        }
    }

    #[test]
    fn interpret_403_is_refusal() {
        let err = interpret_http_response(403, "policy denied").unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::Refusal);
        assert!(!err.should_retry());
    }

    #[test]
    fn interpret_503_is_outage() {
        let err = interpret_http_response(503, "unavailable").unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::Outage);
        assert!(err.should_retry());
    }

    #[test]
    fn interpret_429_is_outage() {
        let err = interpret_http_response(429, "rate limited").unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::Outage);
        assert!(err.should_retry());
    }

    #[test]
    fn interpret_400_is_client_error() {
        let err = interpret_http_response(400, "bad request").unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::ClientError);
        assert!(!err.should_retry());
    }

    #[test]
    fn request_construction() {
        let req = GatewayRequest::new(
            ToolName::parse("read_file").expect("valid"),
            SpiffeId::parse("spiffe://test.example/agent/a1").expect("valid"),
            UnixMillis(1_000_000),
        );
        assert_eq!(req.tool_name().as_str(), "read_file");
    }

    // --- Adversarial tests ---

    #[test]
    fn interpret_500_is_server_error() {
        let err = interpret_http_response(500, "internal error").unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::ServerError);
        assert!(err.should_retry());
    }

    #[test]
    fn interpret_502_is_outage() {
        let err = interpret_http_response(502, "bad gateway").unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::Outage);
        assert!(err.should_retry());
    }

    #[test]
    fn interpret_504_is_outage() {
        let err = interpret_http_response(504, "timeout").unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::Outage);
    }

    #[test]
    fn held_response_has_receipt_id() {
        let resp = GatewayResponse::held("rcpt-hold".to_string(), "tkt-1".to_string());
        assert_eq!(resp.receipt_id(), Some("rcpt-hold"));
        assert_eq!(resp.approval_ticket_id(), Some("tkt-1"));
        assert!(!resp.may_proceed());
    }

    #[test]
    fn allowed_response_has_receipt_id() {
        let resp = GatewayResponse::allowed("rcpt-allow".to_string());
        assert_eq!(resp.receipt_id(), Some("rcpt-allow"));
        assert!(resp.may_proceed());
    }

    #[test]
    fn denied_response_has_receipt_id() {
        let resp = GatewayResponse::denied("rcpt-deny".to_string());
        assert_eq!(resp.receipt_id(), Some("rcpt-deny"));
        assert!(!resp.may_proceed());
    }

    #[test]
    fn all_error_statuses_are_errors() {
        for status in [400, 401, 403, 404, 429, 500, 502, 503, 504] {
            assert!(interpret_http_response(status, "err").is_err());
        }
    }

    #[test]
    fn interpret_preserves_body_in_error() {
        let err = interpret_http_response(403, "policy: floor denies").unwrap_err();
        assert_eq!(err.message(), "policy: floor denies");
    }

    #[test]
    fn held_response_without_receipt_id_is_refused() {
        for status in [200, 202] {
            for payload in [
                r#"{"status":"Held","approval_ticket_id":"apr-1"}"#,
                r#"{"status":"Held","receipt_id":null,"approval_ticket_id":"apr-1"}"#,
            ] {
                assert!(
                    interpret_http_response(status, payload).is_err(),
                    "status {status} with {payload} must be refused"
                );
            }
            let valid = r#"{"status":"Held","receipt_id":"rcpt-1","approval_ticket_id":"apr-1"}"#;
            let parsed = interpret_http_response(status, valid).unwrap();
            assert_eq!(parsed.status(), ResponseStatus::Held);
            assert_eq!(parsed.receipt_id(), Some("rcpt-1"));
            assert_eq!(parsed.approval_ticket_id(), Some("apr-1"));
        }
    }
}
