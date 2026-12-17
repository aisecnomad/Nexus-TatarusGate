//! The independent notice, and the channel it leaves by (`APR-008`,
//! `APR-025`, `APR-065`).
//!
//! The notice is the approver's second account of the request: tool, target,
//! the exact scope set the approval authorises, key arguments and the
//! eight-character code. The specification has the Token
//! Service send it through a channel that neither the Broker nor the Verifier
//! controls. The desk returns the notice to the authenticated intake caller for
//! exactly that, and this port lets a deployment also hand it to a delivery
//! service of its own. A notice that cannot be delivered fails the intake: a
//! ticket nobody was told about must not sit waiting for a signature.

use std::time::Duration;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::Full;
use tatarus_core::PersonId;
use tatarus_net::{Client, Destination};

use crate::desk::BoxFuture;
use crate::wire::NoticeWire;

/// One notice for one person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// Who it is for.
    pub recipient: PersonId,
    /// What it says.
    pub notice: NoticeWire,
}

/// Why notices were not delivered.
#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    /// The channel answered with a refusal.
    #[error("the notice channel refused: {0}")]
    Refused(StatusCode),
    /// The channel could not be reached or did not answer in time.
    #[error("the notice channel could not be reached: {0}")]
    Transport(String),
}

/// A channel that delivers notices to people.
pub trait Notifier: Send + Sync {
    /// Delivers every notice, or fails as a whole.
    fn notify(&self, notices: &[Notice]) -> BoxFuture<'_, Result<(), NotifyError>>;
}

/// Delivers notices to a service over mutual TLS: one `POST` with a JSON
/// array of `{"recipient", "notice"}` documents. The pinned service must
/// confirm delivery of the entire batch with 200 or 204. Queued requests
/// and partial successes do not confirm delivery.
pub struct WebhookNotifier {
    client: Client,
    destination: Destination,
    path: String,
    timeout: Duration,
}

impl std::fmt::Debug for WebhookNotifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookNotifier")
            .field("destination", &self.destination)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl WebhookNotifier {
    /// A notifier that posts to `path` at `destination` with `client`'s
    /// identity, waiting `timeout` for the answer.
    #[must_use]
    pub fn new(client: Client, destination: Destination, path: String, timeout: Duration) -> Self {
        Self {
            client,
            destination,
            path,
            timeout,
        }
    }
}

#[derive(serde::Serialize)]
struct Delivery<'a> {
    recipient: &'a str,
    notice: &'a NoticeWire,
}

impl Notifier for WebhookNotifier {
    fn notify(&self, notices: &[Notice]) -> BoxFuture<'_, Result<(), NotifyError>> {
        let deliveries: Vec<Delivery<'_>> = notices
            .iter()
            .map(|notice| Delivery {
                recipient: notice.recipient.as_str(),
                notice: &notice.notice,
            })
            .collect();
        let body = serde_json::to_vec(&deliveries);
        Box::pin(async move {
            let body = body.map_err(|error| NotifyError::Transport(error.to_string()))?;
            let request = Request::builder()
                .method(Method::POST)
                .uri(self.path.as_str())
                .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
                .body(Full::new(Bytes::from(body)))
                .map_err(|error| NotifyError::Transport(error.to_string()))?;
            let response = self
                .client
                .send(&self.destination, request, self.timeout)
                .await
                .map_err(|error| NotifyError::Transport(error.to_string()))?;
            if matches!(response.status(), StatusCode::OK | StatusCode::NO_CONTENT) {
                Ok(())
            } else {
                Err(NotifyError::Refused(response.status()))
            }
        })
    }
}

/// Writes each notice to the log with the code redacted.
///
/// For development only. Logging cannot confirm independent delivery,
/// so this notifier always refuses publication in both code modes.
#[derive(Debug, Default, Clone, Copy)]
pub struct RedactedLogNotifier;

impl Notifier for RedactedLogNotifier {
    fn notify(&self, notices: &[Notice]) -> BoxFuture<'_, Result<(), NotifyError>> {
        for notice in notices {
            tracing::warn!(
                recipient = notice.recipient.as_str(),
                ticket_id = notice.notice.ticket_id.as_str(),
                h = notice.notice.h.as_str(),
                tool = notice.notice.tool.as_str(),
                target = notice.notice.target.as_str(),
                "approval notice not delivered: no notice channel is configured; the code is withheld from this log"
            );
        }
        Box::pin(async {
            Err(NotifyError::Transport(
                "no notice channel configured".to_owned(),
            ))
        })
    }
}
