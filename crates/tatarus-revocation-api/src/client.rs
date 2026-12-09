use bytes::{Buf, Bytes};
use http::header::CONTENT_TYPE;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use serde::Serialize;
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{Reason, Refusal, SpiffeId};
use tatarus_net::{Address, BodyError, Client, ClientError, Destination, ExpectedServer};
use tatarus_revocation_state::revocation::{
    Head, PULL_PAGE_ENTRIES, PullEnd, PullPage, PullRequest, SNAPSHOT_LIMITS, Snapshot,
    SnapshotRequest, StreamEvent,
};
use tokio::time::{Instant, timeout_at};

use crate::{PULL_PATH, REQUEST_LIMITS, SNAPSHOT_PATH, STREAM_CONTENT_TYPE, STREAM_PATH};

const PAGE_LIMITS: Limits = Limits {
    max_bytes: 512 * 1024,
    ..Limits::DEFAULT
};

/// Failure to read signed revocation data from the pinned authority.
#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    /// The request could not be sent or the authority could not be authenticated.
    #[error("revocation transport failed")]
    Transport(#[from] ClientError),
    /// The authority returned an HTTP status outside the revocation protocol.
    #[error("revocation authority returned {0}")]
    Status(StatusCode),
    /// The authority rejected the subscriber's verified journal head.
    #[error("revocation authority rejected the resume head")]
    ResumeRejected,
    /// The reply did not conform to the bounded signed wire format.
    #[error("invalid revocation response")]
    InvalidProof,
    /// The stream ended or could not be read before another complete event.
    #[error("revocation stream ended")]
    Closed,
    /// No complete reply was received before the caller's deadline.
    #[error("revocation read deadline expired")]
    Deadline,
}

impl ReadError {
    /// Whether the caller must immediately invalidate its freshness proof.
    /// Transport loss lets the last verified heartbeat age. Known kills stay
    /// effective even after a protocol error invalidates the proof.
    #[must_use]
    pub fn invalidates_proof(&self) -> bool {
        matches!(
            self,
            Self::ResumeRejected
                | Self::InvalidProof
                | Self::Status(StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
        )
    }
}

/// Read-only mTLS client pinned to one exact SPIFFE server identity.
///
/// Feed every returned record and heartbeat to a replica for verification.
/// The authenticated channel authenticates the peer. The independently
/// pinned signing keys and current cursor govern the evidence itself.
pub struct DistributionClient {
    client: Client,
    authority: Destination,
}

impl DistributionClient {
    /// Direct all requests to the supplied address and pin the TLS identity.
    #[must_use]
    pub fn new(client: Client, address: Address, authority: SpiffeId) -> Self {
        Self {
            client,
            authority: Destination {
                address,
                expected: ExpectedServer::Exact(authority),
            },
        }
    }

    /// Read the next bounded page using a caller-generated fresh challenge.
    ///
    /// # Errors
    /// Returns a transport, timeout or protocol error if the page is unavailable.
    pub async fn pull(
        &self,
        request: &PullRequest,
        deadline: Instant,
    ) -> Result<PullPage, ReadError> {
        let response = self.send(PULL_PATH, request, deadline).await?;
        let body = checked_body(response, "application/json", deadline).await?;
        let json = read_body(body, PAGE_LIMITS.max_bytes, deadline).await?;
        let page: PullPage = parse_as(&json, &PAGE_LIMITS).map_err(|_| ReadError::InvalidProof)?;
        if page.entries.len() > PULL_PAGE_ENTRIES
            || matches!(page.end, PullEnd::More) && page.entries.len() != PULL_PAGE_ENTRIES
        {
            return Err(ReadError::InvalidProof);
        }
        Ok(page)
    }

    /// Read the authority's current signed snapshot of the effective set.
    ///
    /// The caller verifies and installs it with `Replica::install_snapshot`,
    /// which also refuses one that would roll the replica back. Parsing is
    /// bounded by [`SNAPSHOT_LIMITS`].
    ///
    /// # Errors
    /// Returns a transport, timeout or protocol error if no snapshot is available.
    pub async fn snapshot(&self, deadline: Instant) -> Result<Snapshot, ReadError> {
        let response = self
            .send(SNAPSHOT_PATH, &SnapshotRequest::default(), deadline)
            .await?;
        let body = checked_body(response, "application/json", deadline).await?;
        let json = read_body(body, SNAPSHOT_LIMITS.max_bytes, deadline).await?;
        parse_as(&json, &SNAPSHOT_LIMITS).map_err(|_| ReadError::InvalidProof)
    }

    /// Start reading signed events from a previously verified journal head.
    ///
    /// # Errors
    /// Returns an error if TLS, the response head or the resume cursor fails.
    pub async fn subscribe(
        &self,
        head: &Head,
        deadline: Instant,
    ) -> Result<Subscription, ReadError> {
        let response = self.send(STREAM_PATH, head, deadline).await?;
        let body = checked_body(response, STREAM_CONTENT_TYPE, deadline).await?;
        Ok(Subscription {
            body: Some(body),
            pending: Bytes::new(),
            line: Vec::new(),
        })
    }

    async fn send<T: Serialize>(
        &self,
        path: &str,
        value: &T,
        deadline: Instant,
    ) -> Result<Response<Incoming>, ReadError> {
        let body = canonical_bytes_of(value).map_err(|_| ReadError::InvalidProof)?;
        let request = Request::post(path)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .map_err(|_| ReadError::InvalidProof)?;
        Ok(self
            .client
            .send_until(&self.authority, request, deadline)
            .await?)
    }
}

async fn checked_body(
    response: Response<Incoming>,
    content_type: &str,
    deadline: Instant,
) -> Result<Incoming, ReadError> {
    let (parts, body) = response.into_parts();
    let response_type = parts
        .headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if parts.status == StatusCode::OK {
        return if response_type == Some(content_type) {
            Ok(body)
        } else {
            Err(ReadError::InvalidProof)
        };
    }
    if parts.status == StatusCode::SERVICE_UNAVAILABLE && response_type == Some("application/json")
    {
        let json = read_body(body, REQUEST_LIMITS.max_bytes, deadline).await?;
        let refusal: Refusal =
            parse_as(&json, &REQUEST_LIMITS).map_err(|_| ReadError::InvalidProof)?;
        if refusal.reason == Reason::StaleFreshness {
            return Err(ReadError::ResumeRejected);
        }
    }
    Err(ReadError::Status(parts.status))
}

async fn read_body(body: Incoming, limit: usize, deadline: Instant) -> Result<Bytes, ReadError> {
    tatarus_net::read_limited_within(body, limit, deadline)
        .await
        .map_err(|error| match error {
            BodyError::TooLarge { .. } => ReadError::InvalidProof,
            BodyError::Read(_) => ReadError::Closed,
            BodyError::DeadlineExceeded => ReadError::Deadline,
        })
}

/// A bounded reader for a subscription's RFC 7464 event stream.
pub struct Subscription {
    body: Option<Incoming>,
    pending: Bytes,
    line: Vec<u8>,
}

impl Subscription {
    /// Read one complete event. HTTP frames may split or coalesce events.
    ///
    /// # Errors
    /// A timeout, closed stream or malformed event ends the subscription.
    /// Reconnect from the last verified head to resume.
    pub async fn next(&mut self, deadline: Instant) -> Result<StreamEvent, ReadError> {
        let result = match timeout_at(deadline, self.read_event()).await {
            Ok(result) => result,
            Err(_) => Err(ReadError::Deadline),
        };
        if result.is_err() {
            self.body = None;
            self.pending.clear();
            self.line.clear();
        }
        result
    }

    async fn read_event(&mut self) -> Result<StreamEvent, ReadError> {
        let body = self.body.as_mut().ok_or(ReadError::Closed)?;
        loop {
            if self.pending.is_empty() {
                let frame = body.frame().await.ok_or(ReadError::Closed)?;
                let frame = frame.map_err(|_| ReadError::Closed)?;
                self.pending = frame.into_data().map_err(|_| ReadError::InvalidProof)?;
                continue;
            }
            let newline = self.pending.iter().position(|byte| *byte == b'\n');
            let chunk_len = newline.unwrap_or(self.pending.len());
            if self.line.len().saturating_add(chunk_len) >= REQUEST_LIMITS.max_bytes {
                return Err(ReadError::InvalidProof);
            }
            self.line.extend(self.pending.split_to(chunk_len));
            if newline.is_some() {
                self.pending.advance(1);
                let json = self
                    .line
                    .strip_prefix(&[0x1e])
                    .ok_or(ReadError::InvalidProof)?;
                let event = parse_as(json, &REQUEST_LIMITS).map_err(|_| ReadError::InvalidProof);
                self.line.clear();
                return event;
            }
        }
    }
}
