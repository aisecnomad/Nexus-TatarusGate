//! The adapter: one decision input out, one verdict back, inside a deadline.
//!
//! # Why a thread
//!
//! The Engine's port is a plain function. It is called from wherever the
//! Engine runs, which may be inside an asynchronous runtime, and a call that
//! started a runtime of its own there would panic. The adapter therefore
//! owns one worker thread with a small runtime of its own. A consultation
//! hands the worker a request and waits for the answer, for at most the
//! deadline. However the advisor or the socket behaves, the wait ends at the
//! deadline.
//!
//! The deadline is the advisor's: it starts when the request is ready to be
//! sent. Writing the decision input as a document comes before it and is the
//! Engine's own work, in proportion to the size of the call's arguments. An
//! input whose document is over the configured limit is not sent at all and
//! the call is denied, because an advisor that cannot read the arguments in
//! its deadline would otherwise turn every such call into an outage that a
//! retry cannot end.
//!
//! The calling thread blocks during the wait. The default deadline for a
//! local advisor is five milliseconds.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::time::Duration;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::Full;
use tatarus_core::Namespace;
use tatarus_engine::{AdvisorFailure, AdvisorVerdict, PolicyAdvisorPort};
use tatarus_net::{AfterSendError, BodyError, ClientError, PeerCredPolicy, UdsClient};
use tatarus_policy::DecisionInput;
use tokio::sync::Semaphore;
use tokio::sync::mpsc::error::TrySendError;
use tokio::time::Instant;

use crate::contract::{
    DEFAULT_DEADLINE, DEFAULT_MAX_INPUT_BYTES, DecisionPath, MAX_ANSWER_BYTES, MAX_DEADLINE,
    MAX_INPUT_BYTES, read_answer, request_body,
};

/// Maximum concurrent in-flight consultations served by one [`OpaAdvisor`]
/// worker runtime. Bounds file descriptors and memory while eliminating
/// single-slot head-of-line blocking under gateway concurrency.
pub const MAX_IN_FLIGHT: usize = 32;

/// Total bounded waiting job depth ahead of the concurrency semaphore.
const QUEUE_CAPACITY: usize = MAX_IN_FLIGHT * 2;
/// Ingress channel capacity (absorbs a full concurrent burst of `MAX_IN_FLIGHT`).
const CHANNEL_CAPACITY: usize = MAX_IN_FLIGHT;
/// EDF scheduler buffer capacity so `channel + pending <= QUEUE_CAPACITY`.
const PENDING_CAPACITY: usize = QUEUE_CAPACITY - CHANNEL_CAPACITY;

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
    /// It cannot be the platform's own. No Cedar policy of a team should use
    /// it either, and nothing here can check that.
    pub rule_owner: Namespace,
    /// How long the advisor has to answer, from 1 ms to [`MAX_DEADLINE`].
    pub deadline: Duration,
    /// The largest decision-input document that is sent, in bytes, up to
    /// [`MAX_INPUT_BYTES`]. A call with a larger one is denied unasked.
    pub max_input_bytes: usize,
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
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
        }
    }
}

/// Why an adapter could not be started.
#[derive(Debug, thiserror::Error)]
pub enum OpaAdvisorError {
    /// The deadline is under a millisecond or over [`MAX_DEADLINE`].
    #[error("the advisor deadline must be between 1 ms and 50 ms")]
    Deadline,
    /// The rule owner is the platform's. An advisor that could name the
    /// floor's rules could open a hold that an approval given for the floor
    /// satisfies.
    #[error("the advisor's rule owner is reserved for the platform")]
    ReservedOwner,
    /// The input limit is zero or over [`MAX_INPUT_BYTES`].
    #[error("the advisor's input limit must be between 1 byte and 4 MiB")]
    InputLimit,
    /// The worker thread or its runtime could not be started.
    #[error("the advisor's worker could not be started")]
    Worker(#[source] std::io::Error),
}

type Reply = Result<AdvisorVerdict, AdvisorFailure>;

struct Job {
    body: Bytes,
    deadline: Instant,
    reply: SyncSender<Reply>,
}

/// The policy advisor port over a local OPA.
///
/// The worker thread ends when the adapter is dropped. Multiple callers may
/// consult concurrently via [`OpaAdvisor::consult_concurrent`] up to
/// [`MAX_IN_FLIGHT`] simultaneous in-flight UDS requests.
#[derive(Debug, Clone)]
pub struct OpaAdvisor {
    jobs: tokio::sync::mpsc::Sender<Job>,
    deadline: Duration,
    max_input_bytes: usize,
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
        if config.rule_owner.is_reserved() {
            return Err(OpaAdvisorError::ReservedOwner);
        }
        if config.max_input_bytes == 0 || config.max_input_bytes > MAX_INPUT_BYTES {
            return Err(OpaAdvisorError::InputLimit);
        }
        let (jobs, mut queue) = tokio::sync::mpsc::channel::<Job>(CHANNEL_CAPACITY);
        let (started, ready) = mpsc::sync_channel::<std::io::Result<()>>(1);
        let worker = Arc::new(Worker {
            client: UdsClient::new(config.socket, config.server),
            target: config.decision_path.request_target(),
            rule_owner: config.rule_owner,
        });
        std::thread::Builder::new()
            .name("tatarus-opa-advisor".to_owned())
            .spawn(move || {
                // The runtime is made and dropped on this thread. Dropped on
                // the caller's, inside a runtime of the caller's, it would
                // panic.
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        drop(started.try_send(Err(error)));
                        return;
                    }
                };
                drop(started.try_send(Ok(())));
                let permits = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
                let returned = Arc::new(tokio::sync::Notify::new());
                runtime.block_on(async move {
                    let mut pending = std::collections::BTreeMap::<(Instant, u64), Job>::new();
                    let mut seq: u64 = 0;
                    let mut closed = false;
                    loop {
                        let now = Instant::now();
                        while let Some(entry) = pending.first_entry() {
                            if now >= entry.key().0 {
                                let (_, expired) = entry.remove_entry();
                                send_reply(
                                    &expired.reply,
                                    expired.deadline,
                                    Err(AdvisorFailure::Timeout),
                                );
                            } else {
                                break;
                            }
                        }
                        // Register wakeup interest before checking permits so a
                        // concurrent worker release can never be missed.
                        let notified = returned.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        while let Some(first_key) = pending.first_key_value().map(|(k, _)| *k) {
                            let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                                break;
                            };
                            if let Some(job) = pending.remove(&first_key) {
                                let worker = Arc::clone(&worker);
                                let notify = Arc::clone(&returned);
                                tokio::spawn(async move {
                                    let _guard = PermitGuard {
                                        permit: Some(permit),
                                        notify,
                                    };
                                    let answer = worker.ask(job.body, job.deadline).await;
                                    send_reply(&job.reply, job.deadline, answer);
                                });
                            }
                        }
                        if closed && pending.is_empty() {
                            break;
                        }
                        let next_expiry = pending.first_key_value().map(|((d, _), _)| *d);
                        let can_recv = !closed && pending.len() < PENDING_CAPACITY;
                        tokio::select! {
                            () = &mut notified, if !pending.is_empty() => {}
                            () = async {
                                if let Some(deadline) = next_expiry {
                                    tokio::time::sleep_until(deadline).await;
                                }
                            }, if next_expiry.is_some() => {}
                            maybe_job = queue.recv(), if can_recv => match maybe_job {
                                Some(job) => {
                                    if Instant::now() >= job.deadline {
                                        send_reply(&job.reply, job.deadline, Err(AdvisorFailure::Timeout));
                                    } else {
                                        let key = (job.deadline, seq);
                                        seq = seq.wrapping_add(1);
                                        pending.insert(key, job);
                                    }
                                }
                                None => {
                                    closed = true;
                                }
                            },
                        }
                    }
                });
            })
            .map_err(OpaAdvisorError::Worker)?;
        match ready.recv() {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return Err(OpaAdvisorError::Worker(error)),
            Err(_) => {
                return Err(OpaAdvisorError::Worker(std::io::Error::other(
                    "the worker ended before it started",
                )));
            }
        }
        Ok(Self {
            jobs,
            deadline: config.deadline,
            max_input_bytes: config.max_input_bytes,
        })
    }

    /// The deadline of one consultation.
    #[must_use]
    pub const fn deadline(&self) -> Duration {
        self.deadline
    }

    /// Consults OPA through a shared reference (`&self`), enabling concurrent
    /// consultations across gateway worker threads up to [`MAX_IN_FLIGHT`].
    ///
    /// # Errors
    /// Returns [`AdvisorFailure`] on malformed input/reply, timeout, or
    /// unavailability (fail closed).
    pub fn consult_concurrent(
        &self,
        input: &DecisionInput,
    ) -> Result<AdvisorVerdict, AdvisorFailure> {
        let document = input
            .canonical_document()
            .ok_or(AdvisorFailure::Malformed)?;
        if document.len() > self.max_input_bytes {
            return Err(AdvisorFailure::Malformed);
        }
        let body = Bytes::from(request_body(&document));
        let deadline = Instant::now()
            .checked_add(self.deadline)
            .ok_or(AdvisorFailure::Unavailable)?;
        let (reply, answer) = mpsc::sync_channel(1);
        self.jobs
            .try_send(Job {
                body,
                deadline,
                reply,
            })
            .map_err(|error| match error {
                TrySendError::Full(_) => AdvisorFailure::Timeout,
                TrySendError::Closed(_) => AdvisorFailure::Unavailable,
            })?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        match answer.recv_timeout(remaining) {
            Ok(answer) => answer,
            Err(RecvTimeoutError::Timeout) => Err(AdvisorFailure::Timeout),
            Err(RecvTimeoutError::Disconnected) => Err(AdvisorFailure::Unavailable),
        }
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
        // Bytes arrived and are not an HTTP response: an answer that cannot
        // be used, like a body that is not the contract's.
        ClientError::AfterSend(AfterSendError::Transport(error)) if error.is_parse() => {
            AdvisorFailure::Malformed
        }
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
    target: String,
    rule_owner: Namespace,
}

impl Worker {
    async fn ask(&self, body: Bytes, deadline: Instant) -> Result<AdvisorVerdict, AdvisorFailure> {
        if Instant::now() >= deadline {
            return Err(AdvisorFailure::Timeout);
        }
        let request = Request::builder()
            .method(Method::POST)
            .uri(self.target.as_str())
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
                    // A body that is not HTTP framing is an answer that
                    // cannot be used. One that stops before its announced
                    // end is an advisor that went away while answering.
                    BodyError::Read(error) if error.is_parse() => AdvisorFailure::Malformed,
                    BodyError::Read(_) => AdvisorFailure::Unavailable,
                })?;
        read_answer(&body, &self.rule_owner)
    }
}

impl PolicyAdvisorPort for OpaAdvisor {
    fn consult(&mut self, input: &DecisionInput) -> Result<AdvisorVerdict, AdvisorFailure> {
        self.consult_concurrent(input)
    }
}

// Check completion on the worker. A late verdict must time out even if
// the caller has yet to start waiting or is slow to resume.
fn send_reply(reply: &SyncSender<Reply>, deadline: Instant, answer: Reply) {
    let answer = if Instant::now() >= deadline {
        Err(AdvisorFailure::Timeout)
    } else {
        answer
    };
    drop(reply.try_send(answer));
}

struct PermitGuard {
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    notify: Arc<tokio::sync::Notify>,
}

impl Drop for PermitGuard {
    fn drop(&mut self) {
        // Release the permit back to the semaphore before waking the dispatcher
        // so `try_acquire_owned()` on wakeup sees the freed slot immediately.
        drop(self.permit.take());
        self.notify.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_late_allow_times_out_even_when_the_caller_is_still_listening() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let expired = Instant::now();
        send_reply(&sender, expired, Ok(AdvisorVerdict::NoObjection));
        assert_eq!(receiver.try_recv(), Ok(Err(AdvisorFailure::Timeout)));
    }

    #[test]
    fn permit_guard_releases_permit_before_notify() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let sem = Arc::new(Semaphore::new(1));
            let notify = Arc::new(tokio::sync::Notify::new());
            let permit = Arc::clone(&sem).try_acquire_owned().expect("permit");
            let guard = PermitGuard {
                permit: Some(permit),
                notify: Arc::clone(&notify),
            };
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            drop(guard);
            notified.await;
            assert!(
                Arc::clone(&sem).try_acquire_owned().is_ok(),
                "permit must already be available when dispatcher wakes"
            );
        });
    }
}
