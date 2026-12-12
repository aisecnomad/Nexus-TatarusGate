//! The adapter: one decision input out, one verdict back, inside a deadline.
//!
//! # Why a thread
//!
//! The Engine's port is a plain function. It is called from wherever the
//! Engine runs, which may be inside an asynchronous runtime, and a call that
//! started a runtime of its own there would panic. The adapter therefore
//! owns one worker thread with a small runtime of its own. A consultation
//! hands the worker a request and waits for the answer, for at most the
//! deadline. The wait is the only thing the calling thread does, so however
//! the advisor or the socket behaves, the call returns by the deadline.
//!
//! The calling thread is blocked for that long. With the deadline of an
//! advisor on the same host that is at most five milliseconds on the routes
//! that consult it.

use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError};
use std::time::Duration;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::Full;
use tatarus_core::Namespace;
use tatarus_engine::{AdvisorFailure, AdvisorVerdict, PolicyAdvisorPort};
use tatarus_net::{AfterSendError, BodyError, ClientError, PeerCredPolicy, UdsClient};
use tatarus_policy::DecisionInput;
use tokio::time::Instant;

use crate::contract::{
    DEFAULT_DEADLINE, DecisionPath, MAX_ANSWER_BYTES, MAX_DEADLINE, read_answer, request_body,
};

/// Where the advisor is and what is expected of it.
#[derive(Debug, Clone)]
pub struct OpaConfig {
    /// The Unix socket OPA listens on.
    pub socket: PathBuf,
    /// The account OPA must run as. A listener that runs as another account
    /// is not asked anything.
    pub server: PeerCredPolicy,
    /// The path of the rule that holds the decision.
    pub decision_path: DecisionPath,
    /// The owner every rule the advisor names must have, for example `opa`.
    /// No Cedar policy of the floor or of a team should use it.
    pub rule_owner: Namespace,
    /// How long one consultation may take, from 1 ms to [`MAX_DEADLINE`].
    pub deadline: Duration,
}

impl OpaConfig {
    /// A configuration with the deadline of an advisor on the same host
    /// ([`DEFAULT_DEADLINE`]).
    #[must_use]
    pub fn local(
        socket: impl Into<PathBuf>,
        server: PeerCredPolicy,
        decision_path: DecisionPath,
        rule_owner: Namespace,
    ) -> Self {
        Self {
            socket: socket.into(),
            server,
            decision_path,
            rule_owner,
            deadline: DEFAULT_DEADLINE,
        }
    }
}

/// Why an adapter could not be started.
#[derive(Debug, thiserror::Error)]
pub enum OpaAdvisorError {
    /// The deadline is under a millisecond or over [`MAX_DEADLINE`].
    #[error("the advisor deadline must be between 1 ms and 50 ms")]
    Deadline,
    /// The worker thread or its runtime could not be started.
    #[error("the advisor's worker could not be started")]
    Worker(#[source] std::io::Error),
}

struct Job {
    body: Bytes,
    deadline: Instant,
    reply: SyncSender<Result<AdvisorVerdict, AdvisorFailure>>,
}

/// The policy advisor port over a local OPA.
///
/// The worker thread ends when the adapter is dropped.
#[derive(Debug)]
pub struct OpaAdvisor {
    jobs: SyncSender<Job>,
    deadline: Duration,
}

impl std::fmt::Debug for Job {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The body is a decision input, which holds a call's arguments.
        f.debug_struct("Job")
            .field("body_bytes", &self.body.len())
            .finish_non_exhaustive()
    }
}

impl OpaAdvisor {
    /// Starts the adapter. It does not ask the advisor anything: an advisor
    /// that is not there is found by the first call that needs it, which is
    /// then refused.
    ///
    /// # Errors
    /// Returns [`OpaAdvisorError`] for a deadline outside the allowed range,
    /// and when the worker cannot be started.
    pub fn start(config: OpaConfig) -> Result<Self, OpaAdvisorError> {
        if config.deadline < Duration::from_millis(1) || config.deadline > MAX_DEADLINE {
            return Err(OpaAdvisorError::Deadline);
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .map_err(OpaAdvisorError::Worker)?;
        // One request may wait while the worker finishes the one before it.
        let (jobs, queue) = mpsc::sync_channel::<Job>(1);
        let deadline = config.deadline;
        let worker = Worker {
            client: UdsClient::new(config.socket, config.server),
            decision_path: config.decision_path,
            rule_owner: config.rule_owner,
        };
        std::thread::Builder::new()
            .name("tatarus-opa-advisor".to_owned())
            .spawn(move || {
                // Ends when the adapter, which holds the only sender, is dropped.
                for job in queue {
                    let answer = runtime.block_on(worker.ask(job.body, job.deadline));
                    // The caller may have stopped waiting. Its answer was a
                    // timeout, and this one is dropped.
                    drop(job.reply.try_send(answer));
                }
            })
            .map_err(OpaAdvisorError::Worker)?;
        Ok(Self { jobs, deadline })
    }

    /// The deadline of one consultation.
    #[must_use]
    pub const fn deadline(&self) -> Duration {
        self.deadline
    }
}

/// What a request that got no response head is to the Engine.
fn failure_of(error: &ClientError) -> AdvisorFailure {
    match error {
        ClientError::DeadlineBeforeSend | ClientError::AfterSend(AfterSendError::Deadline) => {
            AdvisorFailure::Timeout
        }
        // The request is one this adapter built. If the client will not send
        // it, the fault is here, and the call is denied.
        ClientError::InvalidRequest(_) => AdvisorFailure::Malformed,
        // A listener that is not the advisor is an advisor that is not there.
        // The rest are a connection that could not be made, or one that ended
        // before an answer.
        ClientError::PeerCredentials
        | ClientError::Connect(_)
        | ClientError::Handshake(_)
        | ClientError::IdentityMismatch(_)
        | ClientError::ClosedBeforeSend(_)
        | ClientError::AfterSend(AfterSendError::Transport(_)) => AdvisorFailure::Unavailable,
    }
}

struct Worker {
    client: UdsClient,
    decision_path: DecisionPath,
    rule_owner: Namespace,
}

impl Worker {
    async fn ask(&self, body: Bytes, deadline: Instant) -> Result<AdvisorVerdict, AdvisorFailure> {
        if Instant::now() >= deadline {
            return Err(AdvisorFailure::Timeout);
        }
        let request = Request::builder()
            .method(Method::POST)
            .uri(self.decision_path.as_str())
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .body(Full::new(body))
            .map_err(|_| AdvisorFailure::Malformed)?;
        let response = self
            .client
            .send_until(request, deadline)
            .await
            .map_err(|error| failure_of(&error))?;
        let status = response.status();
        if matches!(
            status,
            StatusCode::TOO_MANY_REQUESTS
                | StatusCode::BAD_GATEWAY
                | StatusCode::SERVICE_UNAVAILABLE
                | StatusCode::GATEWAY_TIMEOUT
        ) {
            return Err(AdvisorFailure::Unavailable);
        }
        if status != StatusCode::OK {
            // The advisor answered and the answer is not a decision: it
            // refused the input or failed to evaluate. Errors deny.
            return Err(AdvisorFailure::Malformed);
        }
        let body =
            tatarus_net::read_limited_within(response.into_body(), MAX_ANSWER_BYTES, deadline)
                .await
                .map_err(|error| match error {
                    BodyError::DeadlineExceeded => AdvisorFailure::Timeout,
                    BodyError::TooLarge { .. } => AdvisorFailure::Malformed,
                    BodyError::Read(_) => AdvisorFailure::Unavailable,
                })?;
        read_answer(&body, &self.rule_owner)
    }
}

impl PolicyAdvisorPort for OpaAdvisor {
    fn consult(&mut self, input: &DecisionInput) -> Result<AdvisorVerdict, AdvisorFailure> {
        let deadline = Instant::now()
            .checked_add(self.deadline)
            .ok_or(AdvisorFailure::Unavailable)?;
        // An input with no canonical form is one that Cedar denies, so the
        // Engine does not ask about it. If it is asked, nothing is sent and
        // the call is denied: there is no document that says what was asked.
        let document = input
            .canonical_document()
            .ok_or(AdvisorFailure::Malformed)?;
        let (reply, answer) = mpsc::sync_channel(1);
        self.jobs
            .try_send(Job {
                body: Bytes::from(request_body(&document)),
                deadline,
                reply,
            })
            .map_err(|error| match error {
                // The worker is still on an earlier consultation and another
                // already waits. Each ends by its own deadline, so this one
                // could not start before its own had passed.
                TrySendError::Full(_) => AdvisorFailure::Timeout,
                TrySendError::Disconnected(_) => AdvisorFailure::Unavailable,
            })?;
        match answer.recv_timeout(self.deadline) {
            Ok(answer) => answer,
            Err(RecvTimeoutError::Timeout) => Err(AdvisorFailure::Timeout),
            Err(RecvTimeoutError::Disconnected) => Err(AdvisorFailure::Unavailable),
        }
    }
}
