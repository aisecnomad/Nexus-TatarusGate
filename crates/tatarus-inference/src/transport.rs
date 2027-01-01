//! One bounded HTTPS exchange with an inference endpoint: a POST over the
//! mutual-TLS [`Client`], the response head and a body read up to a limit,
//! all under one deadline. Nothing here looks at the bytes.

use bytes::Bytes;
use http::header::{ACCEPT, CONTENT_TYPE};
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::Full;
use tatarus_net::{
    AfterSendError, BodyError, Client, ClientError, Destination, read_limited_within,
};
use tokio::time::Instant;

/// How the transport to an inference endpoint failed. No variant carries the
/// peer's data; the underlying error is logged by the caller at debug level
/// only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportFault {
    /// The request could not be built or is not one the client sends.
    InvalidRequest,
    /// No TCP connection to the address could be made.
    Connect,
    /// The TLS handshake failed, this workload's own certificate included.
    Handshake,
    /// The server proved a valid identity that is not the pinned one.
    IdentityMismatch,
    /// The peer on a Unix socket is not the expected user.
    PeerCredentials,
    /// The connection closed before the request was written.
    ClosedBeforeSend,
    /// The connection failed after the request may have been written.
    AfterSend,
    /// The response body failed or ended early.
    BodyRead,
    /// The task carrying the exchange was lost before it reported.
    Lost,
}

/// Why an exchange produced no `(status, body)` pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExchangeFault {
    /// The deadline passed before the response, head or body, was complete.
    Timeout,
    /// The transport failed.
    Transport(TransportFault),
    /// The response body is longer than the limit.
    ResponseTooLarge,
}

/// Sends `body` as a JSON POST to `path` on `destination` and reads the
/// response body up to `max_response_bytes`, all before `deadline`.
pub(crate) async fn exchange(
    client: &Client,
    destination: &Destination,
    path: &'static str,
    body: Bytes,
    deadline: Instant,
    max_response_bytes: usize,
) -> Result<(StatusCode, Bytes), ExchangeFault> {
    let request = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .header(ACCEPT, HeaderValue::from_static("application/json"))
        .body(Full::new(body))
        .map_err(|_| ExchangeFault::Transport(TransportFault::InvalidRequest))?;
    let response = client
        .send_until(destination, request, deadline)
        .await
        .map_err(classify)?;
    let status = response.status();
    let bytes = read_limited_within(response.into_body(), max_response_bytes, deadline)
        .await
        .map_err(|error| match error {
            BodyError::TooLarge { .. } => ExchangeFault::ResponseTooLarge,
            BodyError::Read(_) => ExchangeFault::Transport(TransportFault::BodyRead),
            BodyError::DeadlineExceeded => ExchangeFault::Timeout,
        })?;
    Ok((status, bytes))
}

/// Maps a client error to the fault a caller records.
fn classify(error: ClientError) -> ExchangeFault {
    tracing::debug!(error = %error, "inference endpoint exchange failed");
    match error {
        ClientError::InvalidRequest(_) => ExchangeFault::Transport(TransportFault::InvalidRequest),
        ClientError::AddressDenied { .. } | ClientError::Connect(_) => {
            ExchangeFault::Transport(TransportFault::Connect)
        }
        ClientError::Handshake(_) => ExchangeFault::Transport(TransportFault::Handshake),
        ClientError::IdentityMismatch(_) => {
            ExchangeFault::Transport(TransportFault::IdentityMismatch)
        }
        ClientError::PeerCredentials => ExchangeFault::Transport(TransportFault::PeerCredentials),
        ClientError::DeadlineBeforeSend => ExchangeFault::Timeout,
        ClientError::ClosedBeforeSend(_) => {
            ExchangeFault::Transport(TransportFault::ClosedBeforeSend)
        }
        ClientError::AfterSend(AfterSendError::Deadline) => ExchangeFault::Timeout,
        ClientError::AfterSend(AfterSendError::Transport(_)) => {
            ExchangeFault::Transport(TransportFault::AfterSend)
        }
    }
}

/// The point `after` from now, or now itself if the clock cannot represent
/// it, so that a request never waits without bound.
pub(crate) fn deadline_after(after: std::time::Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(after).unwrap_or(now)
}
