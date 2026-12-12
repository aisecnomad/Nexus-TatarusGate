//! The adapter: a reference in, a leased credential out, inside a deadline.
//!
//! # Why a thread
//!
//! The port is a plain function, called from wherever the broker runs, which
//! may be inside an asynchronous runtime. The adapter therefore owns one
//! worker thread with a small runtime of its own, which also keeps the
//! connection to Vault and the Vault token between reads. A read hands the
//! worker a request and waits for the answer for at most the deadline, so
//! however Vault or the network behaves, the call returns by the deadline.
//!
//! # Logging in
//!
//! The adapter logs in with Vault's TLS certificate auth method. The client
//! certificate is the workload's SVID, which `tatarus-net` presents on every
//! connection, so the configuration holds no Vault token, role ID or secret
//! ID. The token Vault returns stays in the worker, goes only to Vault, and
//! only in `X-Vault-Token`. It is replaced by a new login when two thirds of
//! its life have passed, outside any read, and it is not used in the last
//! tenth of its life.
//!
//! A login is also made by [`HashiCorpVault::probe`], by the first read that
//! finds no usable token, and by a read that Vault refused with `403` while
//! the token looked usable: Vault answers `403` for a token it revoked or
//! forgot as well as for a path the token's policy does not allow, and one
//! new login tells the two apart. After a login failure other than a timeout,
//! reads wait one second before another login. A `403` permits one retry every ten
//! seconds, so a policy that does not allow a path does not turn every read
//! into a login.
//!
//! # What is released
//!
//! A secret is read with `GET` from the path the configuration names for
//! the reference, and only a reply with a lease is a credential (see
//! `reply::read_lease`). Its expiry is the time the read was asked plus
//! the lease duration, which is no later than the end of Vault's lease. The
//! broker refuses a lease longer than its ceiling, five minutes unless it
//! was configured lower.
//!
//! # What a failure is
//!
//! | What happened | Error |
//! | --- | --- |
//! | A reference that is not configured, or not a HashiCorp Vault one | `SecretNotFound`, without a request |
//! | `404`; another `4xx` except `403`, `412` and `429`; `403` again after a new login, or with no new login allowed | `SecretNotFound` |
//! | A reply without a lease, or with a Vault or wrapping token in it | `NonCompliantCredential(ForbiddenCredentialKind)` |
//! | Any other `200` that is not a leased string in `data`, a `2xx` that is not `200`, more than 64 KiB, bytes that are not HTTP | `NonCompliantCredential(InvalidSecretValue)` |
//! | `3xx`, `412`, `429`, `5xx` (a sealed Vault answers `503`), no connection, a server that is not the configured one, a login refused or not possible | `Unavailable` |
//! | The deadline | `Timeout` |

use std::fmt;
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::time::Duration;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use tatarus_core::Clock;
use tatarus_net::{AfterSendError, BodyError, Client, ClientError, Destination};
use tatarus_vault::{
    CredentialError, ExternalVaultPort, RawVaultReply, VAULT_DEADLINE, VaultError, VaultSecretRef,
};
use tokio::sync::mpsc::error::TrySendError;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::config::{ConfigError, HashiCorpConfig, LoginRequest, Secret, Table, validate};
use crate::reply::{Lease, Login, MAX_REPLY_BYTES, read_lease, read_login};

/// The longest a [probe](HashiCorpVault::probe) may take.
pub const MAX_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// The header Vault reads its token from.
const TOKEN_HEADER: HeaderName = HeaderName::from_static("x-vault-token");
/// How long a read waits before it logs in again after a login failed.
const LOGIN_RETRY: Duration = Duration::from_secs(1);
/// How long after a `403` caused a login another one may.
const FORCED_LOGIN_INTERVAL: Duration = Duration::from_secs(10);
/// How long a login that replaces a token may take.
const REFRESH_TIMEOUT: Duration = Duration::from_secs(2);
/// How long after a failed replacement the next is tried.
const REFRESH_RETRY: Duration = Duration::from_secs(5);
/// The longest a token is kept before it is replaced, whatever its life.
const MAX_REFRESH_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// The shortest, whatever its life.
const MIN_REFRESH_INTERVAL: Duration = Duration::from_millis(500);
/// How often a read that found the worker's queue full looks again.
const HAND_OVER_POLL: Duration = Duration::from_micros(200);

/// Why an adapter could not be started.
#[derive(Debug, thiserror::Error)]
pub enum HashiCorpError {
    /// The configuration was refused.
    #[error("the configuration was refused")]
    Config(#[source] ConfigError),
    /// The worker thread or its runtime could not be started.
    #[error("the vault adapter's worker could not be started")]
    Worker(#[source] std::io::Error),
}

enum Job {
    Read {
        secret: Arc<Secret>,
        deadline: Instant,
        reply: SyncSender<Result<Lease, VaultError>>,
    },
    Login {
        deadline: Instant,
        reply: SyncSender<Result<(), VaultError>>,
    },
}

/// The external vault port over a HashiCorp Vault or OpenBao server.
///
/// The worker thread ends when the adapter is dropped. The token it held is
/// not revoked: it lapses at the end of its life.
pub struct HashiCorpVault {
    jobs: tokio::sync::mpsc::Sender<Job>,
    table: Table,
    clock: Arc<dyn Clock>,
    server: Destination,
}

impl fmt::Debug for HashiCorpVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HashiCorpVault")
            .field("server", &self.server)
            .field("secrets", &self.table.len())
            .finish_non_exhaustive()
    }
}

impl HashiCorpVault {
    /// Starts the adapter. It does not connect: a Vault that is not there,
    /// or that does not admit the workload, is found by
    /// [`HashiCorpVault::probe`], or by the first read, which is then
    /// refused.
    ///
    /// `client` presents the workload's SVID, which is also what Vault's
    /// certificate auth method checks, and verifies Vault's listener against
    /// the trust bundle. `clock` dates the credentials.
    ///
    /// # Errors
    /// Returns [`HashiCorpError`] for a configuration that is refused, and
    /// when the worker cannot be started.
    pub fn start(
        config: HashiCorpConfig,
        client: Client,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, HashiCorpError> {
        let (login, table) =
            validate(&config.login, &config.secrets).map_err(HashiCorpError::Config)?;
        // One read may wait while the worker finishes the one before it.
        let (jobs, mut queue) = tokio::sync::mpsc::channel::<Job>(1);
        let (started, ready) = mpsc::sync_channel::<std::io::Result<()>>(1);
        let mut worker = Worker {
            client,
            server: config.server.clone(),
            login,
            session: None,
            login_failed_at: None,
            forced_login_at: None,
        };
        std::thread::Builder::new()
            .name("tatarus-vault".to_owned())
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
                // The runtime runs for as long as the adapter lives, so that
                // the connection is served and the token replaced between
                // reads. It ends when the adapter, which holds the only
                // sender, is dropped.
                runtime.block_on(async move {
                    loop {
                        let next = match worker.refresh_at() {
                            Some(at) => match tokio::time::timeout_at(at, queue.recv()).await {
                                Ok(next) => next,
                                Err(_elapsed) => {
                                    worker.refresh().await;
                                    continue;
                                }
                            },
                            None => queue.recv().await,
                        };
                        let Some(job) = next else {
                            break;
                        };
                        // The caller may have stopped waiting. Its answer was
                        // a timeout, and this one is dropped.
                        match job {
                            Job::Read {
                                secret,
                                deadline,
                                reply,
                            } => drop(reply.try_send(worker.read(&secret, deadline).await)),
                            Job::Login { deadline, reply } => {
                                drop(reply.try_send(worker.login(deadline).await));
                            }
                        }
                    }
                });
            })
            .map_err(HashiCorpError::Worker)?;
        match ready.recv() {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return Err(HashiCorpError::Worker(error)),
            Err(_) => {
                return Err(HashiCorpError::Worker(std::io::Error::other(
                    "the worker ended before it started",
                )));
            }
        }
        Ok(Self {
            jobs,
            table,
            clock,
            server: config.server,
        })
    }

    /// Logs in, inside `timeout` or [`MAX_PROBE_TIMEOUT`] if that is
    /// shorter, and keeps the token for the reads that follow.
    ///
    /// Success means that Vault proved the configured identity and admitted
    /// the workload's certificate under the configured role. It does not
    /// show that the token's policy allows any path. Call it when the
    /// service starts: a TCP connection with a TLS handshake and a login can
    /// take longer than a read may.
    ///
    /// # Errors
    /// [`VaultError::Unavailable`] when the login is refused or not
    /// possible, and [`VaultError::Timeout`].
    pub fn probe(&mut self, timeout: Duration) -> Result<(), VaultError> {
        let timeout = timeout.min(MAX_PROBE_TIMEOUT);
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(VaultError::Unavailable)?;
        let (reply, answer) = mpsc::sync_channel(1);
        self.hand_over(Job::Login { deadline, reply }, deadline)?;
        wait_for(&answer, deadline)?
    }

    /// How many secrets the adapter may read.
    #[must_use]
    pub fn secrets(&self) -> usize {
        self.table.len()
    }

    /// Hands `job` to the worker, waiting for a place in its queue until
    /// `deadline`.
    ///
    /// The worker may still be on an earlier read, with another already
    /// waiting: one that a caller gave up on, which the worker drops as soon
    /// as it sees that its deadline has passed. A read is therefore only
    /// refused as a timeout once its own deadline has passed.
    fn hand_over(&self, mut job: Job, deadline: Instant) -> Result<(), VaultError> {
        loop {
            match self.jobs.try_send(job) {
                Ok(()) => return Ok(()),
                Err(TrySendError::Closed(_)) => return Err(VaultError::Unavailable),
                Err(TrySendError::Full(returned)) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(VaultError::Timeout);
                    }
                    job = returned;
                    std::thread::sleep(left.min(HAND_OVER_POLL));
                }
            }
        }
    }
}

/// Waits for the worker's answer until `deadline`, which was set before the
/// request was handed over: what that took is not added to the wait.
fn wait_for<T>(answer: &mpsc::Receiver<T>, deadline: Instant) -> Result<T, VaultError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    let result = answer.recv_timeout(remaining);
    // A ready message wins even with a zero timeout. Include time waiting
    // for the caller to be scheduled in the same monotonic budget.
    if Instant::now() >= deadline {
        return Err(VaultError::Timeout);
    }
    result.map_err(|error| match error {
        RecvTimeoutError::Timeout => VaultError::Timeout,
        RecvTimeoutError::Disconnected => VaultError::Unavailable,
    })
}

impl ExternalVaultPort for HashiCorpVault {
    fn fetch_short_lived_credential(
        &mut self,
        secret_ref: &VaultSecretRef,
        deadline: Duration,
    ) -> Result<RawVaultReply, VaultError> {
        let started = std::time::Instant::now();
        let secret = Arc::clone(
            self.table
                .get(secret_ref)
                .ok_or(VaultError::SecretNotFound)?,
        );
        // The caller's deadline, and never more than the broker's own.
        let timeout = deadline.min(VAULT_DEADLINE);
        if timeout.is_zero() {
            return Err(VaultError::Timeout);
        }
        let until = Instant::now()
            .checked_add(timeout)
            .ok_or(VaultError::Unavailable)?;
        // Vault issues the credential after this moment, so an expiry
        // counted from it is never later than the end of the lease.
        let asked_at = self.clock.now();
        let (reply, answer) = mpsc::sync_channel(1);
        self.hand_over(
            Job::Read {
                secret: Arc::clone(&secret),
                deadline: until,
                reply,
            },
            until,
        )?;
        let Lease {
            mut value,
            duration,
        } = wait_for(&answer, until)??;
        Ok(RawVaultReply {
            header_name: secret.header_name.clone(),
            header_prefix: secret.header_prefix.clone(),
            // Moved, not copied: the reply zeroizes it when it is dropped.
            secret: std::mem::take(&mut *value),
            kind: secret.kind,
            expires_at: asked_at.plus(duration),
            elapsed: started.elapsed(),
        })
    }
}

/// What a reply that cannot be used is.
const fn unusable() -> VaultError {
    VaultError::NonCompliantCredential(CredentialError::InvalidSecretValue)
}

/// What a request that got no response head is.
fn failure_of(error: &ClientError) -> VaultError {
    match error {
        ClientError::DeadlineBeforeSend | ClientError::AfterSend(AfterSendError::Deadline) => {
            VaultError::Timeout
        }
        // The request is one this adapter built from its configuration. If
        // the client will not send it, the fault is here, and it is not an
        // outage that a model route's lease may cover.
        ClientError::InvalidRequest(_) => VaultError::SecretNotFound,
        // The server proved Vault's identity and then answered with bytes
        // that are not HTTP.
        ClientError::AfterSend(AfterSendError::Transport(error)) if error.is_parse() => unusable(),
        // A server that is not Vault is a Vault that is not there. The rest
        // are a connection that could not be made, or one that ended before
        // an answer.
        ClientError::PeerCredentials
        | ClientError::Connect(_)
        | ClientError::Handshake(_)
        | ClientError::IdentityMismatch(_)
        | ClientError::ClosedBeforeSend(_)
        | ClientError::AfterSend(AfterSendError::Transport(_)) => VaultError::Unavailable,
    }
}

/// What a status that is not `200` or `403` is.
fn failure_of_status(status: StatusCode) -> VaultError {
    if status == StatusCode::NOT_FOUND {
        VaultError::SecretNotFound
    } else if status.is_success() {
        // An answer with no credential in it.
        unusable()
    } else if status.is_redirection()
        || status == StatusCode::PRECONDITION_FAILED
        || status == StatusCode::TOO_MANY_REQUESTS
        || status.is_server_error()
    {
        // A standby that redirects, a replica that is behind, a rate limit,
        // a sealed or failing Vault.
        VaultError::Unavailable
    } else if status.is_client_error() {
        // Vault answered, and will not give this secret: the request does
        // not suit the path, or the path is not one it serves.
        VaultError::SecretNotFound
    } else {
        VaultError::Unavailable
    }
}

/// Why a read of a secret did not give a lease.
enum Refusal {
    /// `403`: the token is not valid, or its policy does not allow the path.
    Forbidden,
    /// Anything else.
    Error(VaultError),
}

impl Refusal {
    const fn into_error(self) -> VaultError {
        match self {
            Self::Forbidden => VaultError::SecretNotFound,
            Self::Error(error) => error,
        }
    }
}

/// A Vault token, and when it stops being used and is replaced.
struct Session {
    token: Zeroizing<String>,
    usable_until: Option<Instant>,
    refresh_at: Option<Instant>,
}

impl Session {
    /// The token of `login`, which was asked for at `asked`.
    fn new(login: Login, asked: Instant) -> Self {
        let Login { token, duration } = login;
        if duration.is_zero() {
            // A token with no expiry is still replaced every hour.
            return Self {
                token,
                usable_until: None,
                refresh_at: asked.checked_add(MAX_REFRESH_INTERVAL),
            };
        }
        // Not in the last tenth of its life, so that it does not expire on
        // its way to Vault.
        let usable = duration
            .checked_div(10)
            .and_then(|tenth| duration.checked_sub(tenth))
            .unwrap_or(duration);
        let refresh = duration
            .checked_mul(2)
            .and_then(|twice| twice.checked_div(3))
            .unwrap_or(MAX_REFRESH_INTERVAL)
            .max(MIN_REFRESH_INTERVAL)
            .min(MAX_REFRESH_INTERVAL);
        Self {
            token,
            usable_until: asked.checked_add(usable),
            refresh_at: asked.checked_add(refresh),
        }
    }

    fn usable(&self, now: Instant) -> bool {
        self.usable_until.is_none_or(|until| now < until)
    }
}

struct Worker {
    client: Client,
    server: Destination,
    login: LoginRequest,
    session: Option<Session>,
    /// When a login last failed other than by its deadline.
    login_failed_at: Option<Instant>,
    /// When a `403` last caused a login.
    forced_login_at: Option<Instant>,
}

impl Worker {
    /// When the token is to be replaced.
    fn refresh_at(&self) -> Option<Instant> {
        self.session.as_ref().and_then(|session| session.refresh_at)
    }

    /// Replaces the token, outside any read. If that fails, the token in
    /// hand stays in use while it is usable, and the next attempt is a few
    /// seconds away.
    async fn refresh(&mut self) {
        let replaced = match Instant::now().checked_add(REFRESH_TIMEOUT) {
            Some(deadline) => self.login(deadline).await.is_ok(),
            None => false,
        };
        if replaced {
            return;
        }
        let now = Instant::now();
        match self.session.as_mut() {
            Some(session) if session.usable(now) => {
                session.refresh_at = now.checked_add(REFRESH_RETRY);
            }
            Some(_) | None => self.session = None,
        }
    }

    /// Logs in, inside `deadline`. The new token replaces the one in hand
    /// only if the login succeeds.
    async fn login(&mut self, deadline: Instant) -> Result<(), VaultError> {
        let asked = Instant::now();
        if asked >= deadline {
            return Err(VaultError::Timeout);
        }
        let login = match self.try_login(deadline).await {
            Ok(login) => login,
            Err(VaultError::Timeout) => return Err(VaultError::Timeout),
            Err(
                VaultError::Unavailable
                | VaultError::SecretNotFound
                | VaultError::NonCompliantCredential(_)
                | VaultError::CallHandleTrackerFull
                | VaultError::TenantTrackerShareFull,
            ) => {
                self.login_failed_at = Some(Instant::now());
                return Err(VaultError::Unavailable);
            }
        };
        self.session = Some(Session::new(login, asked));
        self.login_failed_at = None;
        Ok(())
    }

    async fn try_login(&self, deadline: Instant) -> Result<Login, VaultError> {
        let request = Request::builder()
            .method(Method::POST)
            .uri(self.login.path.as_str())
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .body(Full::new(Bytes::from(self.login.body.clone())))
            .map_err(|_| VaultError::Unavailable)?;
        let response = self.send(request, deadline).await?;
        // A refused login: a certificate the role does not admit, a role or
        // mount that does not exist, a sealed Vault.
        if response.status() != StatusCode::OK {
            return Err(VaultError::Unavailable);
        }
        let body = body_of(response, deadline).await?;
        read_login(&body).ok_or(VaultError::Unavailable)
    }

    /// Makes sure there is a usable token, logging in inside `deadline` if
    /// there is none and a login may be tried. Says whether it logged in.
    async fn ensure_session(&mut self, deadline: Instant) -> Result<bool, VaultError> {
        let now = Instant::now();
        if self
            .session
            .as_ref()
            .is_some_and(|session| session.usable(now))
        {
            return Ok(false);
        }
        self.session = None;
        if self
            .login_failed_at
            .is_some_and(|at| now.saturating_duration_since(at) < LOGIN_RETRY)
        {
            return Err(VaultError::Unavailable);
        }
        self.login(deadline).await.map(|()| true)
    }

    /// Whether a `403` may cause a new login now.
    fn may_force_login(&self, now: Instant) -> bool {
        self.forced_login_at
            .is_none_or(|at| now.saturating_duration_since(at) >= FORCED_LOGIN_INTERVAL)
    }

    async fn read(&mut self, secret: &Secret, deadline: Instant) -> Result<Lease, VaultError> {
        if Instant::now() >= deadline {
            return Err(VaultError::Timeout);
        }
        let fresh = self.ensure_session(deadline).await?;
        match self.get(secret, deadline).await {
            Err(Refusal::Forbidden) if !fresh && self.may_force_login(Instant::now()) => {
                self.forced_login_at = Some(Instant::now());
                self.session = None;
                self.ensure_session(deadline).await?;
                self.get(secret, deadline)
                    .await
                    .map_err(Refusal::into_error)
            }
            other => other.map_err(Refusal::into_error),
        }
    }

    /// One read of `secret` with the token in hand.
    async fn get(&self, secret: &Secret, deadline: Instant) -> Result<Lease, Refusal> {
        if Instant::now() >= deadline {
            return Err(Refusal::Error(VaultError::Timeout));
        }
        let Some(session) = self.session.as_ref() else {
            return Err(Refusal::Error(VaultError::Unavailable));
        };
        let mut token = HeaderValue::from_str(session.token.as_str())
            .map_err(|_| Refusal::Error(VaultError::Unavailable))?;
        // Not indexed by HTTP/2 header compression.
        token.set_sensitive(true);
        let request = Request::builder()
            .method(Method::GET)
            .uri(secret.request_path.as_str())
            .header(TOKEN_HEADER, token)
            .body(Full::new(Bytes::new()))
            .map_err(|_| Refusal::Error(VaultError::SecretNotFound))?;
        let response = self.send(request, deadline).await.map_err(Refusal::Error)?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::FORBIDDEN => return Err(Refusal::Forbidden),
            status => return Err(Refusal::Error(failure_of_status(status))),
        }
        let body = body_of(response, deadline).await.map_err(Refusal::Error)?;
        read_lease(&body, &secret.field).map_err(Refusal::Error)
    }

    async fn send(
        &self,
        request: Request<Full<Bytes>>,
        deadline: Instant,
    ) -> Result<Response<Incoming>, VaultError> {
        // A pooled connection writes before it looks at the clock.
        if Instant::now() >= deadline {
            return Err(VaultError::Timeout);
        }
        self.client
            .send_until(&self.server, request, deadline)
            .await
            .map_err(|error| failure_of(&error))
    }
}

/// The body of `response`, at most 64 KiB, inside `deadline`. The buffer is
/// zeroized when it is dropped.
async fn body_of(
    response: Response<Incoming>,
    deadline: Instant,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let body = tatarus_net::read_limited_within(response.into_body(), MAX_REPLY_BYTES, deadline)
        .await
        .map_err(|error| match error {
            BodyError::DeadlineExceeded => VaultError::Timeout,
            BodyError::TooLarge { .. } => unusable(),
            BodyError::Read(error) if error.is_parse() => unusable(),
            // The connection ended before the answer did.
            BodyError::Read(_) => VaultError::Unavailable,
        })?;
    Ok(Zeroizing::new(Vec::from(body)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ready_answers_cannot_outlive_the_deadline() {
        let (sender, receiver) = mpsc::channel();
        assert!(sender.send(()).is_ok());
        assert_eq!(
            wait_for(&receiver, Instant::now()),
            Err(VaultError::Timeout)
        );
    }
}
