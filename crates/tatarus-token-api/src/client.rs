use std::collections::BTreeSet;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{Method, Request, StatusCode};
use http_body_util::Full;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::limits::delegation::{HOPS_CEILING, HOPS_DEFAULT, TOKEN_MAX_TTL};
use tatarus_core::{Jti, Refusal, ResourceUri, ScopeName, SpiffeId, Txn};
use tatarus_net::{
    Address, BodyError, Client, ClientError, Destination, ExpectedServer, read_limited_within,
};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::wire::{
    ACCESS_TOKEN_TYPE, ConfirmationBody, EXCHANGE_PATH, ExchangeBody, HEALTH_PATH, HealthBody,
    KEYS_LIMITS, KEYS_PATH, KeysBody, MAX_REQUEST_BYTES, ROOT_PATH, RootBody, TokenResponse,
};

/// The limits for reading a token. A token is a few hundred bytes; the rest is the room a long
/// scope list and a future member would need.
const ANSWER_LIMITS: Limits = Limits::new(64 * 1024, 8, 1024);
/// The limits for reading a refusal, which has five members and no free text.
const REFUSAL_LIMITS: Limits = Limits::new(4 * 1024, 4, 64);
/// The longest token accepted. The service issues compact `at+jwt` tokens a little over a
/// kilobyte long with a long scope list; this leaves a wide margin and still keeps a token that
/// goes into one header comfortably under a header-size limit.
const TOKEN_MAX_BYTES: usize = 8 * 1024;
/// The one content type every answer has.
const JSON: &str = "application/json";

/// Why a call to the Token Service did not produce a token or an answer.
///
/// Only [`CallError::NotSent`] and [`CallError::Unencodable`] mean that the service has not seen
/// the request. Every other variant means it was delivered, so an exchange may have been charged
/// to its tree and a mint recorded, and the call must not be repeated without the caller deciding
/// to.
#[derive(Debug, thiserror::Error)]
pub enum CallError {
    /// The request could not be encoded within the size the protocol allows. Nothing was sent.
    #[error("the request cannot be encoded within the protocol's size bound")]
    Unencodable,
    /// Nothing was sent: the service could not be reached, did not prove its identity, or the
    /// deadline passed first.
    #[error("nothing was sent to the Token Service")]
    NotSent(#[source] ClientError),
    /// The request may have been received and acted on. Its fate is unknown.
    #[error("the Token Service call ended after the request may have been sent")]
    Unknown(#[source] ClientError),
    /// The deadline passed while the answer was being read.
    #[error("the deadline passed before the whole answer was read")]
    Deadline,
    /// The connection failed or closed while the answer was being read.
    #[error("the answer could not be read")]
    Incomplete,
    /// The service refused. The refusal is the service's own, with the reason it gave.
    #[error("the Token Service refused the request")]
    Refused(Refusal),
    /// The answer was not one the protocol allows. The service is not trusted to be right about
    /// what it said, and the token, if there was one, is dropped.
    #[error("the answer does not follow the protocol")]
    Protocol(AnswerFault),
}

/// What was wrong with an answer that did not follow the protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AnswerFault {
    /// A status the endpoint does not answer with, or one that carries no refusal.
    #[error("unexpected HTTP status {0}")]
    Status(u16),
    /// The answer is not `application/json`.
    #[error("the answer is not application/json")]
    ContentType,
    /// The answer is longer than the protocol allows.
    #[error("the answer is longer than the protocol allows")]
    TooLarge,
    /// The body is not the message this endpoint answers with.
    #[error("the body is not the message the endpoint answers with")]
    Body,
    /// The refusal's reason carries a different HTTP status than the one it arrived with.
    #[error("the refusal does not match its HTTP status")]
    RefusalStatus,
    /// The token types are not the ones the service issues.
    #[error("the token type is not the one the service issues")]
    TokenType,
    /// The token is not a compact token of the shape the service issues.
    #[error("the token is not a compact token of the issued shape")]
    TokenShape,
    /// The lifetime is zero or longer than a token may live.
    #[error("the token's lifetime is outside what the protocol allows")]
    Lifetime,
    /// The scope is empty, malformed, or wider than the scope asked for.
    #[error("the token's scope is not within the scope asked for")]
    Scope,
}

/// A token the service issued for one call, after the checks the client can make on its own.
///
/// The token is held so that it is scrubbed when dropped and does not appear in `Debug` output.
/// The buffer the answer was read from is not scrubbed. It lives for one call, and the token in
/// it is bound to the caller's key and lives at most [`TOKEN_MAX_TTL`].
pub struct Issued {
    token: Zeroizing<String>,
    /// The resource the token is for (`aud`). The caller compares it with the backend it means to
    /// send the token to.
    pub audience: ResourceUri,
    /// The key the token is bound to (`cnf`). The caller compares it with the key it will present
    /// the token with.
    pub cnf: ConfirmationBody,
    /// The delegation tree.
    pub txn: Txn,
    /// The token's identifier.
    pub jti: Jti,
    /// How many more delegations to another agent the token allows.
    pub hops_left: u8,
    /// Seconds until the token expires, between one and [`TOKEN_MAX_TTL`].
    pub expires_in: u64,
    /// What the token allows at its audience. Never empty, and within the scope asked for.
    pub scope: BTreeSet<ScopeName>,
}

impl Issued {
    /// The compact token, for an `Authorization` header and nowhere else.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// The compact token, still scrubbed when dropped.
    #[must_use]
    pub fn into_token(self) -> Zeroizing<String> {
        self.token
    }
}

impl std::fmt::Debug for Issued {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issued")
            .field("token", &"<redacted>")
            .field("audience", &self.audience)
            .field("cnf", &self.cnf)
            .field("txn", &self.txn)
            .field("jti", &self.jti)
            .field("hops_left", &self.hops_left)
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .finish()
    }
}

/// A client of one Token Service, pinned to the SPIFFE ID the service must prove.
///
/// Clones share the connection pool of the underlying [`Client`].
#[derive(Clone)]
pub struct TokenServiceClient {
    client: Client,
    service: Destination,
}

impl TokenServiceClient {
    /// A client that sends to `address` and accepts only a server that proves `service`.
    #[must_use]
    pub fn new(client: Client, address: Address, service: SpiffeId) -> Self {
        Self {
            client,
            service: Destination {
                address,
                expected: ExpectedServer::Exact(service),
            },
        }
    }

    /// Exchanges the token in `request` for one for the next hop (`POST /v1/token/exchange`).
    ///
    /// The caller is the mutual TLS peer, and the service decides from that identity whether the
    /// caller may exchange at all. The answer is checked before it is returned: the token types
    /// are the ones the service issues, the token is a compact token of the issued shape, the
    /// lifetime is between one second and [`TOKEN_MAX_TTL`], and the scope is non-empty and no
    /// wider than `request.scope`.
    ///
    /// # Errors
    /// [`CallError`], and a request is never repeated here. See [`CallError`] for which failures
    /// leave the call possibly done.
    pub async fn exchange(
        &self,
        request: &ExchangeBody,
        deadline: Instant,
    ) -> Result<Issued, CallError> {
        let body = encode(request)?;
        let response: TokenResponse = self
            .call(Method::POST, EXCHANGE_PATH, body, &ANSWER_LIMITS, deadline)
            .await?;
        issued(response, &request.scope).map_err(CallError::Protocol)
    }

    /// Opens a new tree from authority independently verified by an authorized edge.
    /// `audience` is the resource URI the edge expects for the request's Registry name.
    /// The service assigns a new tree ID. Calling this method is an explicit decision
    /// by the edge, including when an earlier tree ended at restart.
    ///
    /// # Errors
    /// Returns the service's refusal or a transport or protocol error (see [`CallError`]).
    /// The request is sent once. A lost reply can leave the pod bound to the new tree.
    pub async fn mint_root(
        &self,
        request: &RootBody,
        audience: &ResourceUri,
        deadline: Instant,
    ) -> Result<Issued, CallError> {
        let response: TokenResponse = self
            .call(
                Method::POST,
                ROOT_PATH,
                encode(request)?,
                &ANSWER_LIMITS,
                deadline,
            )
            .await?;
        let root = issued(response, &request.scope).map_err(CallError::Protocol)?;
        if &root.audience != audience
            || root.cnf != request.agent_cnf
            || root.hops_left
                > request
                    .requested_hops
                    .unwrap_or(HOPS_DEFAULT)
                    .min(HOPS_CEILING)
            || request
                .requested_tree_ttl_secs
                .is_some_and(|secs| root.expires_in > secs)
        {
            return Err(CallError::Protocol(AnswerFault::Body));
        }
        Ok(root)
    }

    /// The certificates of the working keys that sign the service's tokens
    /// (`GET /v1/token/keys`), unchecked: the caller verifies each against the trust roots it has
    /// pinned and pins the keys of those that verify. What this returns is the service's word
    /// for which certificates exist, and carries no trust of its own.
    ///
    /// # Errors
    /// [`CallError`]. A request for the keys is not a mint, so it changes nothing at the service.
    pub async fn keys(&self, deadline: Instant) -> Result<KeysBody, CallError> {
        self.call(Method::GET, KEYS_PATH, Vec::new(), &KEYS_LIMITS, deadline)
            .await
    }

    /// Whether the service can mint now (`GET /v1/token/health`).
    ///
    /// # Errors
    /// [`CallError`]. A health answer is not a mint, so this changes nothing at the service.
    pub async fn health(&self, deadline: Instant) -> Result<HealthBody, CallError> {
        self.call(
            Method::GET,
            HEALTH_PATH,
            Vec::new(),
            &REFUSAL_LIMITS,
            deadline,
        )
        .await
    }

    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Vec<u8>,
        answer_limits: &Limits,
        deadline: Instant,
    ) -> Result<T, CallError> {
        // A pooled connection writes before it looks at the clock, so a deadline that has already
        // passed is checked here: a request that is too late to be answered is not sent.
        if Instant::now() >= deadline {
            return Err(CallError::NotSent(ClientError::DeadlineBeforeSend));
        }
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(CONTENT_TYPE, JSON)
            .body(Full::new(Bytes::from(body)))
            .map_err(|_| CallError::Unencodable)?;
        let response = self
            .client
            .send_until(&self.service, request, deadline)
            .await
            .map_err(|error| {
                if error.nothing_was_sent() {
                    CallError::NotSent(error)
                } else {
                    CallError::Unknown(error)
                }
            })?;
        let (head, body) = response.into_parts();
        let is_json = head
            .headers
            .get(CONTENT_TYPE)
            .is_some_and(|value| value.as_bytes() == JSON.as_bytes());
        let limits = if head.status == StatusCode::OK {
            answer_limits
        } else {
            &REFUSAL_LIMITS
        };
        // The status and content type are looked at before the body is read, so that a peer that
        // is not speaking the protocol is not read at length.
        if !is_json {
            return Err(CallError::Protocol(if head.status == StatusCode::OK {
                AnswerFault::ContentType
            } else {
                AnswerFault::Status(head.status.as_u16())
            }));
        }
        let bytes = read_limited_within(body, limits.max_bytes, deadline)
            .await
            .map_err(|error| match error {
                BodyError::TooLarge { .. } => CallError::Protocol(AnswerFault::TooLarge),
                BodyError::Read(_) => CallError::Incomplete,
                BodyError::DeadlineExceeded => CallError::Deadline,
            })?;
        if head.status == StatusCode::OK {
            return parse_as(&bytes, limits).map_err(|_| CallError::Protocol(AnswerFault::Body));
        }
        let refusal: Refusal = parse_as(&bytes, limits)
            .map_err(|_| CallError::Protocol(AnswerFault::Status(head.status.as_u16())))?;
        // The reason fixes the status. A refusal that arrives under another status was not made
        // by this protocol's server, or was altered on the way.
        if refusal.http_status() != head.status.as_u16() {
            return Err(CallError::Protocol(AnswerFault::RefusalStatus));
        }
        Err(CallError::Refused(refusal))
    }
}

fn encode<T: Serialize>(request: &T) -> Result<Vec<u8>, CallError> {
    let bytes = canonical_bytes_of(request).map_err(|_| CallError::Unencodable)?;
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(CallError::Unencodable);
    }
    Ok(bytes)
}

/// Turns the service's answer into an [`Issued`], or says what was wrong with it.
fn issued(response: TokenResponse, asked: &BTreeSet<ScopeName>) -> Result<Issued, AnswerFault> {
    if response.issued_token_type != ACCESS_TOKEN_TYPE || response.token_type != "Bearer" {
        return Err(AnswerFault::TokenType);
    }
    if !is_compact_token(&response.access_token) {
        return Err(AnswerFault::TokenShape);
    }
    if response.expires_in == 0 || response.expires_in > TOKEN_MAX_TTL.as_secs() {
        return Err(AnswerFault::Lifetime);
    }
    let scope = response
        .scope
        .split(' ')
        .map(ScopeName::parse)
        .collect::<Result<BTreeSet<_>, _>>()
        .map_err(|_| AnswerFault::Scope)?;
    if scope.is_empty() || !scope.is_subset(asked) {
        return Err(AnswerFault::Scope);
    }
    Ok(Issued {
        token: Zeroizing::new(response.access_token),
        audience: response.audience,
        cnf: response.cnf,
        txn: response.txn,
        jti: response.jti,
        hops_left: response.hops_left,
        expires_in: response.expires_in,
        scope,
    })
}

/// Whether `text` has the shape of a compact JWS: three non-empty base64url segments.
///
/// The token goes into an `Authorization` header, so nothing outside that alphabet may pass, and
/// the check is what keeps a control character out of the header. The signature is the backend's
/// to verify, not this client's.
fn is_compact_token(text: &str) -> bool {
    let mut segments = 0_usize;
    for segment in text.split('.') {
        segments = segments.saturating_add(1);
        let well_formed = !segment.is_empty()
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
        if !well_formed {
            return false;
        }
    }
    segments == 3 && text.len() <= TOKEN_MAX_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token() -> String {
        "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln".to_owned()
    }

    #[test]
    fn a_compact_token_is_three_base64url_segments() {
        assert!(is_compact_token(&token()));
        assert!(is_compact_token("a.b.c"));
    }

    #[test]
    fn anything_else_is_not_a_token_and_never_reaches_a_header() {
        for bad in [
            "",
            "a.b",
            "a.b.c.d",
            "a..c",
            ".b.c",
            "a.b.",
            "a.b.c\r\nX-Injected: 1",
            "a.b.c ",
            "a.b.c\u{0}",
            "a.b.c=",
            "a.b.c+/",
            "a.b.\u{e9}",
        ] {
            assert!(!is_compact_token(bad), "{bad:?}");
        }
        let long = format!("a.b.{}", "c".repeat(TOKEN_MAX_BYTES));
        assert!(!is_compact_token(&long));
    }
}
