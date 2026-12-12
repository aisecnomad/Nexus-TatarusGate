//! Serving the authority on its Unix socket.
//!
//! Every accepted connection is checked against the configured sidecar uid
//! with the kernel's record of the peer before a byte is read
//! ([`tatarus_net::serve_uds`]). A permitted peer gets one answer per
//! request: `200` with a decision for a well-formed question, and a status
//! that is not `200` for anything else (`404` for another path, `405` for
//! another method, `413` for a body over [`MAX_REQUEST_BYTES`], `400` for a
//! body that is not a question of this version). The sidecar treats every
//! non-`200` as a protocol error, which is an outage and a `503` on its side:
//! a malformed question never becomes a decision.
//!
//! Logging: a denial is written at `INFO` with its reason code, class, kind
//! and port, and never with the reason text; the destination host of any
//! request is written at `DEBUG` only.

use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use tatarus_engine::egress::{
    EgressAuthority, EgressDecisionRecord, EgressState, Verdict, freshness_label,
};
use tatarus_net::{
    BodyError, PeerCredPolicy, ServerLimits, ShutdownReport, UdsError, UdsListener, UdsPeer,
    empty_response, json_response, read_limited, serve_uds,
};
use tokio::time::MissedTickBehavior;

use crate::config::Config;
use crate::state::FileEgressState;
use crate::wire::{self, MAX_REQUEST_BYTES};

/// Where decision records go.
pub trait Recorder: Send + Sync {
    /// Takes one record. It must not block for long: it runs on the request.
    fn record(&self, record: &EgressDecisionRecord);
}

/// A recorder that writes each record as a `tracing` event: denials at
/// `INFO` without the host, every decision with its host at `DEBUG`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TracingRecorder;

impl Recorder for TracingRecorder {
    fn record(&self, record: &EgressDecisionRecord) {
        let txn = record.txn.as_ref().map_or("", |txn| txn.as_str());
        match record.decision {
            Verdict::Allow => tracing::debug!(
                host = %record.host,
                port = u32::from(record.port),
                kind = %record.kind,
                class = %record.class,
                txn,
                "egress allowed"
            ),
            Verdict::Deny => {
                tracing::info!(
                    reason_code = %record.reason_code,
                    class = %record.class,
                    kind = %record.kind,
                    port = u32::from(record.port),
                    txn,
                    "egress denied"
                );
                tracing::debug!(
                    host = %record.host,
                    reason_code = %record.reason_code,
                    "egress denied: destination"
                );
            }
        }
    }
}

/// Serves `authority` on `listener` until `shutdown` resolves, then drains.
///
/// # Errors
/// Returns [`UdsError`] when the socket cannot be registered with the
/// runtime. Nothing has been served in that case.
pub async fn serve_authority<S, R, F>(
    listener: UdsListener,
    policy: PeerCredPolicy,
    limits: ServerLimits,
    authority: Arc<EgressAuthority<S>>,
    recorder: Arc<R>,
    shutdown: F,
) -> Result<ShutdownReport, UdsError>
where
    S: EgressState + 'static,
    R: Recorder + 'static,
    F: Future<Output = ()>,
{
    let handler = move |request: Request<Incoming>, peer: UdsPeer| {
        let authority = Arc::clone(&authority);
        let recorder = Arc::clone(&recorder);
        async move { handle(request, peer, &authority, &*recorder).await }
    };
    serve_uds(listener, policy, limits, handler, shutdown).await
}

/// Answers one request from a permitted peer.
async fn handle<S: EgressState, R: Recorder + ?Sized>(
    request: Request<Incoming>,
    peer: UdsPeer,
    authority: &EgressAuthority<S>,
    recorder: &R,
) -> Response<Full<Bytes>> {
    if request.uri().path() != wire::AUTHORIZE_PATH {
        tracing::debug!(uid = peer.uid, "request to an unknown path refused");
        return empty_response(StatusCode::NOT_FOUND);
    }
    if request.method() != Method::POST {
        tracing::debug!(uid = peer.uid, "request with another method refused");
        return empty_response(StatusCode::METHOD_NOT_ALLOWED);
    }
    let body = match read_limited(request.into_body(), MAX_REQUEST_BYTES).await {
        Ok(body) => body,
        Err(BodyError::TooLarge { limit }) => {
            tracing::info!(uid = peer.uid, limit, "oversized egress question refused");
            return empty_response(StatusCode::PAYLOAD_TOO_LARGE);
        }
        Err(BodyError::Read(_) | BodyError::DeadlineExceeded) => {
            tracing::debug!(uid = peer.uid, "egress question body could not be read");
            return empty_response(StatusCode::BAD_REQUEST);
        }
    };
    let query = match wire::decode_request(&body) {
        Ok(query) => query,
        Err(error) => {
            tracing::info!(uid = peer.uid, %error, "malformed egress question refused");
            return empty_response(StatusCode::BAD_REQUEST);
        }
    };
    let evaluated = authority.decide(&query);
    recorder.record(&evaluated.record);
    tracing::debug!(
        agent_uid = query.agent_uid,
        reason_code = %evaluated.decision.code(),
        "egress question answered"
    );
    json_response(StatusCode::OK, wire::encode_decision(&evaluated.decision))
}

/// The process's authority: bound to its socket, with its state loaded, not
/// yet serving.
///
/// Binding and serving are separate so that a start-up failure (a socket in
/// use, a state document that does not verify) is reported before anything
/// is served.
#[derive(Debug)]
pub struct Engined {
    listener: UdsListener,
    policy: PeerCredPolicy,
    limits: ServerLimits,
    refresh: Option<Duration>,
    state: Arc<FileEgressState>,
    authority: Arc<EgressAuthority<Arc<FileEgressState>>>,
}

impl Engined {
    /// Loads the state document, builds the authority and binds the socket.
    ///
    /// # Errors
    /// Returns an error when the destination table cannot be built, the
    /// state document cannot be read or does not verify, or the socket cannot
    /// be created. The document must load at start so that a wrong key or a
    /// wrong path is a refusal to start and not a process that denies
    /// everything.
    pub fn bind(config: &Config) -> Result<Self> {
        config.validate()?;
        let table = config.table().context("destinations")?;
        let state = Arc::new(config.state()?);
        let summary = state
            .reload()
            .with_context(|| format!("state document {}", config.state.path.display()))?;
        tracing::info!(
            trees = summary.trees,
            freshness = freshness_label(summary.freshness),
            "state document loaded"
        );
        let listener = UdsListener::bind(&config.socket.path, config.socket.mode.into())
            .with_context(|| format!("bind the socket {}", config.socket.path.display()))?;
        let authority = Arc::new(EgressAuthority::new(table, Arc::clone(&state)));
        Ok(Self {
            listener,
            policy: config.policy(),
            limits: config.server_limits(),
            refresh: (config.state.refresh_ms > 0)
                .then(|| Duration::from_millis(config.state.refresh_ms)),
            state,
            authority,
        })
    }

    /// The path of the bound socket.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        self.listener.path()
    }

    /// The state, for reloading it.
    #[must_use]
    pub const fn state(&self) -> &Arc<FileEgressState> {
        &self.state
    }

    /// The authority, for deciding without the socket.
    #[must_use]
    pub const fn authority(&self) -> &Arc<EgressAuthority<Arc<FileEgressState>>> {
        &self.authority
    }

    /// Serves until `shutdown` resolves, rereading the state document on the
    /// configured timer, then drains and removes the socket.
    ///
    /// # Errors
    /// Returns an error when the socket cannot be registered with the
    /// runtime.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<ShutdownReport> {
        let Self {
            listener,
            policy,
            limits,
            refresh,
            state,
            authority,
        } = self;
        let refresher = refresh.map(|every| tokio::spawn(refresh_on_timer(state, every)));
        let served = serve_authority(
            listener,
            policy,
            limits,
            authority,
            Arc::new(TracingRecorder),
            shutdown,
        )
        .await;
        if let Some(task) = refresher {
            task.abort();
        }
        served.context("serve the egress authority")
    }
}

/// An error followed by each error beneath it, joined by `: `.
fn with_causes(error: &(dyn std::error::Error + 'static)) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(next) = cause {
        text.push_str(": ");
        text.push_str(&next.to_string());
        cause = next.source();
    }
    text
}

/// Rereads the document every `every`, logging a change between readable and
/// not and a change from one failure to another, and never each repeat of a
/// failure: a document that is being replaced is a moment of unreadability,
/// not an event per second.
async fn refresh_on_timer(state: Arc<FileEgressState>, every: Duration) {
    let mut ticker = tokio::time::interval(every);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // What was last written for a failure, so that a different failure is
    // written too: an older document put back after a read error is not the
    // same event as the read error.
    let mut last_failure: Option<String> = None;
    loop {
        ticker.tick().await;
        match state.reload() {
            Ok(summary) => {
                if last_failure.take().is_some() {
                    tracing::info!(
                        trees = summary.trees,
                        freshness = freshness_label(summary.freshness),
                        "state document readable again"
                    );
                }
            }
            Err(error) => {
                // The error and its cause, so that a file that was missing and
                // is now unreadable counts as a different failure, and so that
                // the line says why.
                let failure = with_causes(&error);
                if last_failure.as_deref() != Some(failure.as_str()) {
                    tracing::warn!(
                        error = %failure,
                        "state document could not be reloaded; the last verified document is kept and ages on the ladder"
                    );
                    last_failure = Some(failure);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::PathBuf;

    use super::with_causes;
    use crate::state::StateError;

    #[test]
    fn a_failure_is_told_with_its_cause_so_two_causes_are_two_failures() {
        let path = PathBuf::from("/run/tatarus/state.json");
        let missing = StateError::Io {
            path: path.clone(),
            source: io::Error::from(io::ErrorKind::NotFound),
        };
        let unreadable = StateError::Io {
            path,
            source: io::Error::from(io::ErrorKind::PermissionDenied),
        };
        let (first, second) = (with_causes(&missing), with_causes(&unreadable));
        assert_ne!(first, second);
        assert!(
            first.starts_with("could not read the state document"),
            "{first}"
        );
        assert!(first.ends_with("entity not found"), "{first}");
        assert!(second.ends_with("permission denied"), "{second}");
        // An error with no cause is told as it is.
        assert_eq!(
            with_causes(&StateError::NotOwned),
            "an unsigned state document must be owned by the account running this process"
        );
    }
}
