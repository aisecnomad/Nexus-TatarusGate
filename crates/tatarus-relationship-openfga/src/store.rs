//! The adapter: two questions out, two booleans back, inside a deadline.
//!
//! # Why a thread
//!
//! The port is a plain function, called from wherever Gate 5 runs, which may
//! be inside an asynchronous runtime. The adapter therefore owns one worker
//! thread with a small runtime of its own, which also keeps the connection
//! to OpenFGA alive between questions. A check hands the worker a request
//! and waits for the answer for at most the deadline, so however OpenFGA or
//! the network behaves, the call returns by the deadline.
//!
//! # An answer at the deadline
//!
//! The wait ends at the deadline, and an answer that the worker handed over
//! just before it can reach a caller that wakes just after. It is returned
//! with the time the call really took, and is not turned into a timeout
//! here: the Gate 5 adapter does not allow a call on an answer that took
//! longer than the deadline, and it does deny on one, so a relationship that
//! was removed is not hidden behind a cached answer by a slow wake-up.
//!
//! # The first question
//!
//! A connection is made by the first request that needs one, and a TCP
//! connection with a TLS handshake can take longer than a check may. Call
//! [`OpenFgaStore::probe`] when the service starts: it reads the pinned
//! model with a longer timeout, which both shows that the store and the
//! model exist and leaves a connection for the checks that follow.

use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::time::Duration;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::Full;
use tatarus_canon::{Limits, Value, parse};
use tatarus_core::Subject;
use tatarus_net::{AfterSendError, BodyError, Client, ClientError, Destination};
use tatarus_relationship::{
    RELATIONSHIP_DEADLINE, RecordRef, Relation, RelationshipStorePort, StoreCheckReply, StoreError,
    StoreId, TaskId,
};
use tokio::sync::mpsc::error::TrySendError;
use tokio::time::Instant;

use crate::contract::{Contract, InvalidModelId, MAX_REPLY_BYTES, Mapping, ModelId, read_reply};

/// The longest a [probe](OpenFgaStore::probe) may take.
pub const MAX_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// The header in which OpenFGA names the model it evaluated a check under.
const MODEL_HEADER: &str = "openfga-authorization-model-id";
/// Maximum size of the JSON response to a model probe.
const MAX_MODEL_BYTES: usize = 1 << 20;

/// Where the store is and what is asked of it.
#[derive(Debug, Clone)]
pub struct OpenFgaConfig {
    /// The address of the listener in front of OpenFGA, and the SPIFFE ID it
    /// must prove.
    pub server: Destination,
    /// The OpenFGA store.
    pub store_id: StoreId,
    /// The authorization model every check is evaluated under.
    pub model_id: ModelId,
    /// How subjects and tasks are written as OpenFGA users and objects.
    pub mapping: Mapping,
}

/// Why an adapter could not be started.
#[derive(Debug, thiserror::Error)]
pub enum OpenFgaError {
    /// The store id is not one OpenFGA issues.
    #[error("the store id is not an OpenFGA id")]
    StoreId(#[source] InvalidModelId),
    /// The worker thread or its runtime could not be started.
    #[error("the relationship store's worker could not be started")]
    Worker(#[source] std::io::Error),
}

enum Job {
    Check {
        body: Bytes,
        deadline: Instant,
        reply: SyncSender<Result<(bool, bool), StoreError>>,
    },
    Probe {
        deadline: Instant,
        reply: SyncSender<Result<(), StoreError>>,
    },
}

/// The relationship store port over an OpenFGA server.
///
/// The worker thread ends when the adapter is dropped.
pub struct OpenFgaStore {
    jobs: tokio::sync::mpsc::Sender<Job>,
    contract: Contract,
}

impl std::fmt::Debug for OpenFgaStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenFgaStore")
            .field("contract", &self.contract)
            .finish_non_exhaustive()
    }
}

impl OpenFgaStore {
    /// Starts the adapter. It does not connect: a store that is not there is
    /// found by [`OpenFgaStore::probe`], or by the first call that needs it,
    /// which is then refused.
    ///
    /// `client` presents the workload's identity and verifies the server
    /// against its trust bundle.
    ///
    /// # Errors
    /// Returns [`OpenFgaError`] for a store id OpenFGA would not issue, and
    /// when the worker cannot be started.
    pub fn start(config: OpenFgaConfig, client: Client) -> Result<Self, OpenFgaError> {
        let contract = Contract::new(config.store_id, config.model_id, config.mapping)
            .map_err(OpenFgaError::StoreId)?;
        // One request may wait while the worker finishes the one before it.
        let (jobs, mut queue) = tokio::sync::mpsc::channel::<Job>(1);
        let (started, ready) = mpsc::sync_channel::<std::io::Result<()>>(1);
        let worker = Worker {
            client,
            server: config.server,
            check_path: contract.check_path(),
            model_path: contract.model_path(),
            model_id: contract.model_id().clone(),
        };
        std::thread::Builder::new()
            .name("tatarus-openfga".to_owned())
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
                // The runtime runs for as long as the adapter lives, and not
                // only while a question is open, so that the connection is
                // served between questions. It ends when the adapter, which
                // holds the only sender, is dropped.
                runtime.block_on(async move {
                    while let Some(job) = queue.recv().await {
                        // The caller may have stopped waiting. Its answer was
                        // a timeout, and this one is dropped.
                        match job {
                            Job::Check {
                                body,
                                deadline,
                                reply,
                            } => drop(reply.try_send(worker.check(body, deadline).await)),
                            Job::Probe { deadline, reply } => {
                                drop(reply.try_send(worker.probe(deadline).await));
                            }
                        }
                    }
                });
            })
            .map_err(OpenFgaError::Worker)?;
        match ready.recv() {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return Err(OpenFgaError::Worker(error)),
            Err(_) => {
                return Err(OpenFgaError::Worker(std::io::Error::other(
                    "the worker ended before it started",
                )));
            }
        }
        Ok(Self { jobs, contract })
    }

    /// The store, the model and the mapping this adapter asks with.
    #[must_use]
    pub const fn contract(&self) -> &Contract {
        &self.contract
    }

    /// Reads the pinned model from the store, inside `timeout` or
    /// [`MAX_PROBE_TIMEOUT`] if that is shorter.
    ///
    /// Success means the server proved its identity and returned the pinned
    /// model ID. A probe does not interpret the model rules.
    ///
    /// # Errors
    /// As [`RelationshipStorePort::check`]: [`StoreError::MalformedReply`]
    /// for an unknown store or model, a response larger than 1 MiB, invalid
    /// JSON or a missing or different model ID.
    pub fn probe(&mut self, timeout: Duration) -> Result<(), StoreError> {
        let timeout = timeout.min(MAX_PROBE_TIMEOUT);
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(StoreError::Unavailable)?;
        let (reply, answer) = mpsc::sync_channel(1);
        self.hand_over(Job::Probe { deadline, reply }, deadline)?;
        wait_for(&answer, deadline)?
    }

    /// Hands `job` to the worker, waiting for a place in its queue until
    /// `deadline`.
    ///
    /// The worker may still be on an earlier question, with another already
    /// waiting: one that a caller gave up on, which the worker drops as soon
    /// as it sees that its deadline has passed. A question is therefore only
    /// refused as a timeout once its own deadline has passed, and never
    /// unasked with time left.
    fn hand_over(&self, mut job: Job, deadline: Instant) -> Result<(), StoreError> {
        loop {
            match self.jobs.try_send(job) {
                Ok(()) => return Ok(()),
                Err(TrySendError::Closed(_)) => return Err(StoreError::Unavailable),
                Err(TrySendError::Full(returned)) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(StoreError::Timeout);
                    }
                    job = returned;
                    std::thread::sleep(left.min(HAND_OVER_POLL));
                }
            }
        }
    }
}

/// How often a question that found the worker's queue full looks again.
const HAND_OVER_POLL: Duration = Duration::from_micros(200);

/// Waits for the worker's answer until `deadline`, which was set before the
/// request was written: what that took is not added to the wait.
fn wait_for<T>(answer: &mpsc::Receiver<T>, deadline: Instant) -> Result<T, StoreError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    answer.recv_timeout(remaining).map_err(|error| match error {
        RecvTimeoutError::Timeout => StoreError::Timeout,
        RecvTimeoutError::Disconnected => StoreError::Unavailable,
    })
}

impl RelationshipStorePort for OpenFgaStore {
    fn check(
        &mut self,
        subject: &Subject,
        relation: &Relation,
        record: &RecordRef,
        task_id: &TaskId,
        deadline: Duration,
    ) -> Result<StoreCheckReply, StoreError> {
        let started = std::time::Instant::now();
        // The caller's deadline, and never more than the store's own.
        let timeout = deadline.min(RELATIONSHIP_DEADLINE);
        if timeout.is_zero() {
            return Err(StoreError::Timeout);
        }
        let until = Instant::now()
            .checked_add(timeout)
            .ok_or(StoreError::Unavailable)?;
        let body = self.contract.request(subject, relation, record, task_id)?;
        let (reply, answer) = mpsc::sync_channel(1);
        self.hand_over(
            Job::Check {
                body: Bytes::from(body),
                deadline: until,
                reply,
            },
            until,
        )?;
        let (user_has_relationship, record_in_task_scope) = wait_for(&answer, until)??;
        Ok(StoreCheckReply {
            user_has_relationship,
            record_in_task_scope,
            elapsed: started.elapsed(),
        })
    }
}

/// What a request that got no response head is to Gate 5.
fn failure_of(error: &ClientError) -> StoreError {
    match error {
        ClientError::DeadlineBeforeSend | ClientError::AfterSend(AfterSendError::Deadline) => {
            StoreError::Timeout
        }
        // The request is one this adapter built. If the client will not send
        // it, the fault is here, and it is not one a cached answer may cover.
        ClientError::InvalidRequest(_) => StoreError::MalformedReply,
        // The server proved the store's identity and then answered with
        // bytes that are not HTTP. That is an answer that cannot be used,
        // and not a store that is down.
        ClientError::AfterSend(AfterSendError::Transport(error)) if error.is_parse() => {
            StoreError::MalformedReply
        }
        // A server that is not the store is a store that is not there. The
        // rest are a connection that could not be made, or one that ended
        // before an answer.
        ClientError::PeerCredentials
        | ClientError::Connect(_)
        | ClientError::Handshake(_)
        | ClientError::IdentityMismatch(_)
        | ClientError::ClosedBeforeSend(_)
        | ClientError::AfterSend(AfterSendError::Transport(_)) => StoreError::Unavailable,
    }
}

/// What a status that is not `200` is.
fn failure_of_status(status: StatusCode) -> StoreError {
    if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
        StoreError::Unavailable
    } else {
        // OpenFGA answered and the answer is not a decision: it does not
        // know the store or the model, it refused the request, or something
        // between here and it answered in its place.
        StoreError::MalformedReply
    }
}

struct Worker {
    client: Client,
    server: Destination,
    check_path: String,
    model_path: String,
    model_id: ModelId,
}

impl Worker {
    async fn check(&self, body: Bytes, deadline: Instant) -> Result<(bool, bool), StoreError> {
        // A pooled connection writes before it looks at the clock.
        if Instant::now() >= deadline {
            return Err(StoreError::Timeout);
        }
        let request = Request::builder()
            .method(Method::POST)
            .uri(self.check_path.as_str())
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .body(Full::new(body))
            .map_err(|_| StoreError::MalformedReply)?;
        let response = self
            .client
            .send_until(&self.server, request, deadline)
            .await
            .map_err(|error| failure_of(&error))?;
        if response.status() != StatusCode::OK {
            return Err(failure_of_status(response.status()));
        }
        // The answer counts only if OpenFGA says it evaluated the pinned
        // model. Exactly one header: two that disagree say nothing.
        let mut models = response.headers().get_all(MODEL_HEADER).iter();
        let evaluated = models.next().filter(|_| models.next().is_none());
        if evaluated.is_none_or(|model| model.as_bytes() != self.model_id.as_str().as_bytes()) {
            return Err(StoreError::MalformedReply);
        }
        let body =
            tatarus_net::read_limited_within(response.into_body(), MAX_REPLY_BYTES, deadline)
                .await
                .map_err(|error| match error {
                    BodyError::DeadlineExceeded => StoreError::Timeout,
                    BodyError::TooLarge { .. } => StoreError::MalformedReply,
                    BodyError::Read(error) if error.is_parse() => StoreError::MalformedReply,
                    // The connection ended before the answer did.
                    BodyError::Read(_) => StoreError::Unavailable,
                })?;
        read_reply(&body)
    }

    async fn probe(&self, deadline: Instant) -> Result<(), StoreError> {
        if Instant::now() >= deadline {
            return Err(StoreError::Timeout);
        }
        let request = Request::builder()
            .method(Method::GET)
            .uri(self.model_path.as_str())
            .body(Full::new(Bytes::new()))
            .map_err(|_| StoreError::MalformedReply)?;
        let response = self
            .client
            .send_until(&self.server, request, deadline)
            .await
            .map_err(|error| failure_of(&error))?;
        if response.status() != StatusCode::OK {
            return Err(failure_of_status(response.status()));
        }
        let body =
            tatarus_net::read_limited_within(response.into_body(), MAX_MODEL_BYTES, deadline)
                .await
                .map_err(|error| match error {
                    BodyError::DeadlineExceeded => StoreError::Timeout,
                    BodyError::TooLarge { .. } => StoreError::MalformedReply,
                    BodyError::Read(error) if error.is_parse() => StoreError::MalformedReply,
                    BodyError::Read(_) => StoreError::Unavailable,
                })?;
        let limits = Limits {
            max_bytes: MAX_MODEL_BYTES,
            ..Limits::DEFAULT
        };
        let model = parse(&body, &limits).map_err(|_| StoreError::MalformedReply)?;
        if model
            .pointer("/authorization_model/id")
            .and_then(Value::as_str)
            != Some(self.model_id.as_str())
        {
            return Err(StoreError::MalformedReply);
        }
        Ok(())
    }
}
