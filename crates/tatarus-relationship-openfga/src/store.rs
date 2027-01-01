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

use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::time::Duration;

use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::Full;
use tatarus_canon::{Limits, Value, parse};
use tatarus_core::Subject;
use tatarus_net::{AfterSendError, BodyError, Client, ClientError, Destination};
use tatarus_relationship::{
    RELATIONSHIP_DEADLINE, RecordRef, Relation, RelationshipStorePort, StoreCheckReply, StoreError,
    StoreId, TaskId,
};
use tokio::sync::Semaphore;
use tokio::sync::mpsc::error::TrySendError;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::contract::{Contract, InvalidModelId, MAX_REPLY_BYTES, Mapping, ModelId, read_reply};

/// The longest a [probe](OpenFgaStore::probe) may take.
pub const MAX_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum concurrent in-flight OpenFGA batch checks per [`OpenFgaStore`].
pub const MAX_IN_FLIGHT: usize = 32;

/// Bounded queue depth ahead of the concurrency semaphore.
const QUEUE_CAPACITY: usize = MAX_IN_FLIGHT * 2;

/// Maximum byte length accepted for a [`BearerToken`].
pub const MAX_BEARER_TOKEN_BYTES: usize = 4 * 1024;

/// The header in which OpenFGA names the model it evaluated a check under.
const MODEL_HEADER: &str = "openfga-authorization-model-id";
/// Maximum size of the JSON response to a model probe.
const MAX_MODEL_BYTES: usize = 1 << 20;

/// Preshared key or OIDC bearer token sent to OpenFGA (`RS2`).
///
/// The token is stored in zeroizing memory, never logged or formatted by
/// `Debug`, and validated against header injection (printable ASCII only, no
/// whitespace or control characters).
#[derive(Clone)]
pub struct BearerToken {
    header_value: Zeroizing<String>,
}

impl std::fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BearerToken(<redacted>)")
    }
}

impl BearerToken {
    /// Validates and wraps a raw bearer token string.
    ///
    /// # Errors
    /// Returns [`OpenFgaError::InvalidToken`] when empty, oversized, or
    /// containing whitespace or non-printable ASCII.
    pub fn new(token: impl Into<String>) -> Result<Self, OpenFgaError> {
        let raw = Zeroizing::new(token.into());
        if raw.is_empty()
            || raw.len() > MAX_BEARER_TOKEN_BYTES
            || !raw
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
        {
            return Err(OpenFgaError::InvalidToken);
        }
        let header_str = Zeroizing::new(format!("Bearer {}", raw.as_str()));
        if HeaderValue::from_str(header_str.as_str()).is_err() {
            return Err(OpenFgaError::InvalidToken);
        }
        Ok(Self {
            header_value: header_str,
        })
    }

    /// Reads a bearer token from an owner-only (`0600` / `0400`) file (`RS2`).
    ///
    /// Refuses files readable or writable by group or others (`mode & 0o077 != 0`).
    ///
    /// # Errors
    /// Returns [`OpenFgaError::TokenFile`] on I/O or permission violations,
    /// and [`OpenFgaError::InvalidToken`] if the trimmed token is malformed.
    #[cfg(unix)]
    pub fn from_private_file(path: &std::path::Path) -> Result<Self, OpenFgaError> {
        use std::fs::OpenOptions;
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

        const fn open_flags() -> i32 {
            #[cfg(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "tvos",
                target_os = "watchos",
                target_os = "visionos",
                target_os = "freebsd",
                target_os = "dragonfly",
                target_os = "netbsd",
                target_os = "openbsd"
            ))]
            {
                0x0100 | 0x0004
            }
            #[cfg(all(
                any(target_os = "linux", target_os = "android"),
                any(
                    target_arch = "aarch64",
                    target_arch = "arm",
                    target_arch = "m68k",
                    target_arch = "powerpc",
                    target_arch = "powerpc64"
                )
            ))]
            {
                // O_NOFOLLOW (0o100_000) | O_NONBLOCK (0o4000)
                0o100_000 | 0o4000
            }
            #[cfg(all(
                any(target_os = "linux", target_os = "android"),
                any(target_arch = "sparc", target_arch = "sparc64")
            ))]
            {
                // O_NOFOLLOW (0x20000) | O_NONBLOCK (0x4000)
                0x20000 | 0x4000
            }
            #[cfg(all(
                any(target_os = "linux", target_os = "android"),
                any(target_arch = "mips", target_arch = "mips64")
            ))]
            {
                // O_NOFOLLOW (0x20000) | O_NONBLOCK (0x0080)
                0x20000 | 0x0080
            }
            #[cfg(all(
                any(target_os = "linux", target_os = "android"),
                not(any(
                    target_arch = "aarch64",
                    target_arch = "arm",
                    target_arch = "m68k",
                    target_arch = "powerpc",
                    target_arch = "powerpc64",
                    target_arch = "sparc",
                    target_arch = "sparc64",
                    target_arch = "mips",
                    target_arch = "mips64"
                ))
            ))]
            {
                // O_NOFOLLOW (0o400_000) | O_NONBLOCK (0o4000)
                0o400_000 | 0o4000
            }
            #[cfg(not(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "tvos",
                target_os = "watchos",
                target_os = "visionos",
                target_os = "freebsd",
                target_os = "dragonfly",
                target_os = "netbsd",
                target_os = "openbsd",
                target_os = "linux",
                target_os = "android"
            )))]
            {
                compile_error!("unsupported Unix target for O_NOFOLLOW | O_NONBLOCK open flags");
            }
        }

        let file = OpenOptions::new()
            .read(true)
            .custom_flags(open_flags())
            .open(path)
            .map_err(OpenFgaError::TokenFile)?;
        let meta = file.metadata().map_err(OpenFgaError::TokenFile)?;
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(OpenFgaError::TokenFile(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "token path must be a regular file with exactly one link",
            )));
        }
        let own_uid = {
            let query = || -> std::io::Result<u32> {
                if tokio::runtime::Handle::try_current().is_ok() {
                    return Ok(tatarus_net::PeerCredPolicy::current_process()?.uid);
                }
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .build()?;
                Ok(rt
                    .block_on(async { tatarus_net::PeerCredPolicy::current_process() })?
                    .uid)
            };
            query().map_err(|err| {
                OpenFgaError::TokenFile(std::io::Error::other(format!(
                    "failed to query process uid: {err}"
                )))
            })?
        };
        if meta.uid() != own_uid && meta.uid() != 0 {
            return Err(OpenFgaError::TokenFile(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "openfga bearer token file must be owned by current user or root",
            )));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(OpenFgaError::TokenFile(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "openfga bearer token file must not be accessible to group or others",
            )));
        }
        if meta.len() > u64::try_from(MAX_BEARER_TOKEN_BYTES.saturating_add(2)).unwrap_or(u64::MAX)
        {
            return Err(OpenFgaError::InvalidToken);
        }
        let mut buf = Zeroizing::new(String::new());
        let cap = u64::try_from(MAX_BEARER_TOKEN_BYTES.saturating_add(4)).unwrap_or(u64::MAX);
        file.take(cap)
            .read_to_string(&mut buf)
            .map_err(OpenFgaError::TokenFile)?;
        let trimmed = buf.trim_end_matches(['\r', '\n']).to_owned();
        Self::new(trimmed)
    }

    fn to_header_value(&self) -> Result<HeaderValue, StoreError> {
        let mut val = HeaderValue::from_str(self.header_value.as_str())
            .map_err(|_| StoreError::MalformedReply)?;
        val.set_sensitive(true);
        Ok(val)
    }
}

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
    /// The configured bearer token was empty, oversized, or contained invalid characters.
    #[error("invalid OpenFGA bearer token")]
    InvalidToken,
    /// The bearer token file could not be opened or failed permission checks.
    #[error("could not load OpenFGA bearer token file")]
    TokenFile(#[source] std::io::Error),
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
/// Clones share one worker and its [`MAX_IN_FLIGHT`] limit. The worker
/// ends when the last handle is dropped.
#[derive(Clone)]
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
    /// Starts the adapter without an application-level bearer token (relying
    /// strictly on a mutual-TLS sidecar in front of OpenFGA). For OpenFGA
    /// deployments with preshared-key or OIDC authentication enabled (`RS2`),
    /// prefer [`OpenFgaStore::start_authenticated`].
    ///
    /// # Errors
    /// Returns [`OpenFgaError`] for a store id OpenFGA would not issue, and
    /// when the worker cannot be started.
    pub fn start(config: OpenFgaConfig, client: Client) -> Result<Self, OpenFgaError> {
        Self::start_inner(config, client, None)
    }

    /// Starts the adapter sending `auth` as `Authorization: Bearer <token>` on
    /// every check and model probe (`RS2`), in addition to mTLS 1.3 SPIFFE
    /// verification of the server.
    ///
    /// # Errors
    /// Returns [`OpenFgaError`] for an invalid store ID or worker startup error.
    pub fn start_authenticated(
        config: OpenFgaConfig,
        client: Client,
        auth: BearerToken,
    ) -> Result<Self, OpenFgaError> {
        Self::start_inner(config, client, Some(auth))
    }

    fn start_inner(
        config: OpenFgaConfig,
        client: Client,
        auth: Option<BearerToken>,
    ) -> Result<Self, OpenFgaError> {
        let contract = Contract::new(config.store_id, config.model_id, config.mapping)
            .map_err(OpenFgaError::StoreId)?;
        let (jobs, mut queue) = tokio::sync::mpsc::channel::<Job>(QUEUE_CAPACITY);
        let (started, ready) = mpsc::sync_channel::<std::io::Result<()>>(1);
        let worker = Arc::new(Worker {
            client,
            server: config.server,
            check_path: contract.check_path(),
            model_path: contract.model_path(),
            model_id: contract.model_id().clone(),
            auth,
        });
        std::thread::Builder::new()
            .name("tatarus-openfga".to_owned())
            .spawn(move || {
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
                runtime.block_on(async move {
                    while let Some(job) = queue.recv().await {
                        let deadline = match &job {
                            Job::Check { deadline, .. } | Job::Probe { deadline, .. } => *deadline,
                        };
                        if Instant::now() >= deadline {
                            match job {
                                Job::Check { reply, .. } => {
                                    drop(reply.try_send(Err(StoreError::Timeout)));
                                }
                                Job::Probe { reply, .. } => {
                                    drop(reply.try_send(Err(StoreError::Timeout)));
                                }
                            }
                            continue;
                        }
                        let permit = match tokio::time::timeout_at(
                            deadline,
                            Arc::clone(&permits).acquire_owned(),
                        )
                        .await
                        {
                            Ok(Ok(permit)) => permit,
                            Ok(Err(_)) => {
                                match job {
                                    Job::Check { reply, .. } => {
                                        drop(reply.try_send(Err(StoreError::Unavailable)));
                                    }
                                    Job::Probe { reply, .. } => {
                                        drop(reply.try_send(Err(StoreError::Unavailable)));
                                    }
                                }
                                continue;
                            }
                            Err(_) => {
                                match job {
                                    Job::Check { reply, .. } => {
                                        drop(reply.try_send(Err(StoreError::Timeout)));
                                    }
                                    Job::Probe { reply, .. } => {
                                        drop(reply.try_send(Err(StoreError::Timeout)));
                                    }
                                }
                                continue;
                            }
                        };
                        let worker = Arc::clone(&worker);
                        tokio::spawn(async move {
                            let _permit = permit;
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
                        });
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
        | ClientError::AddressDenied { .. }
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
    auth: Option<BearerToken>,
}

impl Worker {
    async fn check(&self, body: Bytes, deadline: Instant) -> Result<(bool, bool), StoreError> {
        // A pooled connection writes before it looks at the clock.
        if Instant::now() >= deadline {
            return Err(StoreError::Timeout);
        }
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(self.check_path.as_str())
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(auth) = &self.auth {
            builder = builder.header(AUTHORIZATION, auth.to_header_value()?);
        }
        let request = builder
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
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(self.model_path.as_str());
        if let Some(auth) = &self.auth {
            builder = builder.header(AUTHORIZATION, auth.to_header_value()?);
        }
        let request = builder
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

#[cfg(test)]
mod bearer_tests {
    use super::*;

    #[test]
    fn bearer_token_validates_redacts_and_blocks_header_injection() {
        let token = BearerToken::new("fga_secret_token_12345").unwrap();
        assert_eq!(format!("{token:?}"), "BearerToken(<redacted>)");
        let hv = token.to_header_value().unwrap();
        assert!(hv.is_sensitive());
        assert_eq!(hv.to_str().unwrap(), "Bearer fga_secret_token_12345");

        assert!(matches!(
            BearerToken::new(""),
            Err(OpenFgaError::InvalidToken)
        ));
        assert!(matches!(
            BearerToken::new("tok\r\nX-Injected: 1"),
            Err(OpenFgaError::InvalidToken)
        ));
        assert!(matches!(
            BearerToken::new("tok with space"),
            Err(OpenFgaError::InvalidToken)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn bearer_token_from_private_file_enforces_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("openfga.tok");
        std::fs::write(&path, "fga_preshared_secret\n").unwrap();

        // Group/world-readable file must be refused.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            BearerToken::from_private_file(&path),
            Err(OpenFgaError::TokenFile(_))
        ));

        // Owner-only 0600 file succeeds and strips trailing newline.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let token = BearerToken::from_private_file(&path).unwrap();
        assert_eq!(
            token.to_header_value().unwrap().to_str().unwrap(),
            "Bearer fga_preshared_secret"
        );

        // Symbolic links must be refused (`O_NOFOLLOW`).
        let link = dir.path().join("openfga-link.tok");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(matches!(
            BearerToken::from_private_file(&link),
            Err(OpenFgaError::TokenFile(_))
        ));

        // Hard links must be refused (`nlink() != 1`).
        let hard = dir.path().join("openfga-hard.tok");
        std::fs::hard_link(&path, &hard).unwrap();
        assert!(matches!(
            BearerToken::from_private_file(&path),
            Err(OpenFgaError::TokenFile(_))
        ));
    }
}
