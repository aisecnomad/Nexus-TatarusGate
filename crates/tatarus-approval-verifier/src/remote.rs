//! The desk over mutual TLS: the Token Service holds the tickets and the
//! Verifier asks it (`APR-011`).

use std::time::Duration;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::Full;
use serde::de::DeserializeOwned;
use tatarus_core::{RuleId, TicketId};
use tatarus_net::{Client, Destination, read_limited};

use crate::desk::{BoxFuture, DeskError, TicketDesk};
use crate::wire::{
    AssertionOutcome, AssertionSubmission, ChallengeRequest, Decision, ErrorWire, IssuedChallenge,
    PageModel,
};

/// The largest answer the desk may give: a page model with 64 arguments of
/// 512 characters each is well under this.
const MAX_ANSWER_BYTES: usize = 256 * 1024;

/// A [`TicketDesk`] served by another process behind [`crate::DeskApi`].
pub struct RemoteDesk {
    client: Client,
    destination: Destination,
    timeout: Duration,
}

impl std::fmt::Debug for RemoteDesk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteDesk")
            .field("destination", &self.destination)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl RemoteDesk {
    /// A desk at `destination`, reached with `client`'s identity.
    #[must_use]
    pub fn new(client: Client, destination: Destination, timeout: Duration) -> Self {
        Self {
            client,
            destination,
            timeout,
        }
    }

    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: String,
        body: Option<Vec<u8>>,
    ) -> Result<T, DeskError> {
        let deadline = tokio::time::Instant::now()
            .checked_add(self.timeout)
            .ok_or(DeskError::Unavailable)?;
        let mut request = Request::builder().method(method).uri(path);
        if body.is_some() {
            request = request.header(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        }
        let request = request
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(|_| DeskError::Malformed("request"))?;
        let response = self
            .client
            .send_until(&self.destination, request, deadline)
            .await
            .map_err(|error| {
                tracing::warn!(%error, "the remote desk could not be reached");
                DeskError::Unavailable
            })?;
        let status = response.status();
        let body = tokio::time::timeout_at(
            deadline,
            read_limited(response.into_body(), MAX_ANSWER_BYTES),
        )
        .await
        .map_err(|_| DeskError::Unavailable)?
        .map_err(|_| DeskError::Unavailable)?;
        if status.is_success() {
            return serde_json::from_slice(&body).map_err(|error| {
                tracing::warn!(%error, "the remote desk answered something unreadable");
                DeskError::Unavailable
            });
        }
        if status.is_server_error() && status != StatusCode::SERVICE_UNAVAILABLE {
            return Err(DeskError::Unavailable);
        }
        let code = serde_json::from_slice::<ErrorWire>(&body)
            .map(|error| error.error)
            .unwrap_or_else(|_| "unavailable".to_owned());
        if status == StatusCode::NOT_FOUND && code == "unknown_ticket" {
            return Err(DeskError::UnknownTicket);
        }
        Err(DeskError::Remote {
            status: status.as_u16(),
            code,
        })
    }
}

impl TicketDesk for RemoteDesk {
    fn page(&self, ticket: &TicketId) -> BoxFuture<'_, Result<PageModel, DeskError>> {
        let path = format!("/v1/tickets/{}/page", ticket.as_str());
        Box::pin(async move { self.call(Method::GET, path, None).await })
    }

    fn challenge(
        &self,
        ticket: &TicketId,
        rule: &RuleId,
        decision: Decision,
    ) -> BoxFuture<'_, Result<IssuedChallenge, DeskError>> {
        let path = format!("/v1/tickets/{}/challenge", ticket.as_str());
        let body = serde_json::to_vec(&ChallengeRequest {
            rule: rule.as_str().to_owned(),
            decision,
        });
        Box::pin(async move {
            let body = body.map_err(|_| DeskError::Malformed("rule"))?;
            self.call(Method::POST, path, Some(body)).await
        })
    }

    fn submit(
        &self,
        ticket: &TicketId,
        submission: AssertionSubmission,
    ) -> BoxFuture<'_, Result<AssertionOutcome, DeskError>> {
        let path = format!("/v1/tickets/{}/assertions", ticket.as_str());
        let body = serde_json::to_vec(&submission);
        Box::pin(async move {
            let body = body.map_err(|_| DeskError::Malformed("submission"))?;
            self.call(Method::POST, path, Some(body)).await
        })
    }
}
