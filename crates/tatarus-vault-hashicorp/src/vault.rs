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
//! its life have passed, and it is not used in the last tenth of its life.
//!
//! A login runs beside the reads, in a task of its own, and may take two
//! seconds ([`HashiCorpVault::probe`] gives it the probe's time). One is
//! started by the timer that replaces the token, by the probe, by a read
//! that finds no usable token, and by a read that Vault refused with `403`.
//! A read that needs the token waits for the login only until its own
//! deadline, and the login goes on: the read after it uses its token. A read
//! therefore never waits for a replacement while the token in hand is
//! usable, and a login slower than a read's deadline still ends.
//!
//! A login that failed is not tried again by a read for one second. If a
//! replacement fails because Vault could not be reached, the token in hand
//! stays in use while it is usable, and the next replacement is tried five
//! seconds later. If Vault refused it, the token in hand is no longer used:
//! Vault no longer admits the workload. A refused login is a `4xx` other
//! than `412` and `429`, or a reply that is not a usable token.
//!
//! Vault answers `403` for a token it revoked or forgot as well as for a
//! path the token's policy does not allow. One new login tells the two
//! apart: the read is tried again if a new token came by its deadline. A
//! `403` on a path starts at most one login every ten seconds, so a policy
//! that does not allow a path does not turn every read of it into a login,
//! and the token in hand is kept until a new one comes, so a `403` on one
//! path does not stop the reads of another.
//!
//! A refusal stands until Vault answers otherwise. A `403` is not found
//! unless a new token is answered with something else than a `403` or an
//! outage: a login that has not ended by the read's deadline, and a read
//! with the new token that Vault did not answer, leave it standing. After a
//! refused login, a read that has no usable token is not found until a
//! login succeeds: a login that has not ended by the read's deadline, or
//! that met an outage, leaves the refusal standing, whichever reference the
//! read is for and whether a read or the replacement of the token met the
//! refusal. Neither is an outage, which a model route's lease would cover
//! (`tatarus-vault`): access that Vault withdrew is not served from a lease
//! while a slow login goes on or while Vault cannot be reached.
//!
//! What Vault last said about a path stands the same way. A path whose last
//! answer from Vault was a refusal (`403` or `404`) is not found through an
//! outage, for every reference that names it, until a read of it succeeds.
//! A login that Vault refuses while a read waits on it ends the read at
//! once, as not found. A refusal that is ready for the caller is given even
//! after the deadline: it is Vault's word on the secret, not a measurement
//! of time. Only a credential that is ready too late is a timeout, and the
//! lease it names is revoked rather than left live.
//!
//! # What is released
//!
//! Before the first read of a path with each new token, the adapter asks
//! Vault what is mounted there (`GET /v1/sys/internal/ui/mounts/<path>`,
//! which Vault and OpenBao answer for any path the token's policy allows),
//! and reads nothing from a mount of another type than the configured
//! engine. A key value mount with `leased_passthrough` answers a read with a
//! lease, of a value that is stored and outlives it: this check is what
//! keeps such a value from being released as a short-lived one.
//!
//! A secret is then read with `GET` from the path the configuration names
//! for the reference, and only a reply with a lease is a credential (see
//! `reply::read_lease`). Its expiry is the time the read was asked plus the
//! lease duration, or plus what is left of the token's life if that is
//! shorter: Vault revokes the leases a token read when the token ends. It
//! is therefore no later than the end of the credential. The broker refuses
//! a lease longer than its ceiling, five minutes unless it was configured
//! lower.
//!
//! A lease the caller does not accept is revoked (`PUT /v1/sys/leases/revoke`
//! with `sync`): the answer was late, the caller had stopped waiting, or the
//! lease had already ended at handoff. The worker keeps reading for a short
//! drain after the caller stops, so a lease issued in that window is revoked
//! by the worker itself and a full read queue cannot drop the revoke. A
//! response later than the drain is not read. A lease the caller accepts is
//! not revoked here. It lives until the role's TTL (known limit `VH5`).
//!
//! # What a failure is
//!
//! | What happened | Error |
//! | --- | --- |
//! | A reference that is not configured, or not a HashiCorp Vault one | `SecretNotFound`, without a request |
//! | `404`; another `4xx` except `403`, `412` and `429`; a `403` that a new token is not answered otherwise for (see above); no usable token after a login Vault refused, until a login succeeds (see above) | `SecretNotFound` |
//! | A reply without a lease, from another type of engine, or with a Vault or wrapping token in it; a mount of another type | `NonCompliantCredential(ForbiddenCredentialKind)` |
//! | A credential whose lifetime has elapsed by handoff | `NonCompliantCredential(AlreadyExpired)` |
//! | Any other `200` that is not a leased string in `data`, a `2xx` that is not `200`, more than 64 KiB, bytes that are not HTTP | `NonCompliantCredential(InvalidSecretValue)` |
//! | `3xx`, `412`, `429`, `5xx` (a sealed Vault answers `503`), no connection, a server that is not the configured one, a login that could not be made unless a refusal stands | `Unavailable` |
//! | The deadline, except as above | `Timeout` |

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::time::Duration;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use tatarus_core::{Clock, UnixMillis};
use tatarus_net::{AfterSendError, BodyError, Client, ClientError, Destination};
use tatarus_vault::{
    CredentialError, ExternalVaultPort, RawVaultReply, VAULT_DEADLINE, VaultError, VaultSecretRef,
};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::oneshot;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::config::{ConfigError, HashiCorpConfig, LoginRequest, Secret, Table, validate};
use crate::reply::{
    Lease, Login, MAX_REPLY_BYTES, Mount, RejectedLease, forbidden, lease_id_is_revocable,
    read_lease_or_reject, read_login, read_mount,
};

/// The longest a [probe](HashiCorpVault::probe) may take.
pub const MAX_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// The header Vault reads its token from.
const TOKEN_HEADER: HeaderName = HeaderName::from_static("x-vault-token");
/// How long a read waits before it logs in again after a login failed.
const LOGIN_RETRY: Duration = Duration::from_secs(1);
/// How long after a `403` on a path caused a login another `403` on the
/// same path may.
const FORCED_LOGIN_INTERVAL: Duration = Duration::from_secs(10);
/// How long a login that a read or the timer started may take.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(2);
/// How long after a replacement that could not be made the next is tried.
const REFRESH_RETRY: Duration = Duration::from_secs(5);
/// How long before a read's deadline the worker gives an answer that is not
/// a timeout: the caller stops waiting at the deadline, and an answer that
/// comes then is a timeout.
const ANSWER_MARGIN: Duration = Duration::from_millis(50);
/// The longest a token is kept before it is replaced, whatever its life.
const MAX_REFRESH_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// The shortest, whatever its life, counted from when the login ended.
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

/// How long a best-effort revoke of an undelivered lease may take.
const REVOKE_BUDGET: Duration = Duration::from_millis(200);
/// How long the worker keeps reading a secret after the caller has stopped
/// waiting, so a lease Vault issues in that window is seen and revoked.
/// A response later than this is not read, and its lease cannot be revoked.
const LATE_ANSWER_DRAIN: Duration = Duration::from_millis(500);
/// How long the worker waits for the caller to accept a lease it was handed.
/// The caller accepts or drops before `fetch` returns; this only bounds a
/// caller that holds the lease and does neither.
const KEEP_BUDGET: Duration = Duration::from_secs(2);
/// Vault's synchronous lease revoke.
const REVOKE_PATH: &str = "/v1/sys/leases/revoke";

/// A lease offered to the caller. Sending on `keep` accepts it. Dropping
/// `keep` tells the worker to revoke it.
struct Handed {
    lease: Lease,
    keep: oneshot::Sender<()>,
}

/// Close atomically with respect to the caller's send. A successful send
/// must keep the lease even if it raced with the worker's timeout.
fn close_handoff(mut kept: oneshot::Receiver<()>) -> bool {
    kept.close();
    kept.try_recv().is_ok()
}

async fn accepted(mut kept: oneshot::Receiver<()>) -> bool {
    match tokio::time::timeout(KEEP_BUDGET, &mut kept).await {
        Ok(result) => result.is_ok(),
        Err(_) => close_handoff(kept),
    }
}

enum Job {
    Read {
        secret: Arc<Secret>,
        deadline: Instant,
        reply: SyncSender<Result<Handed, VaultError>>,
    },
    Login {
        deadline: Instant,
        reply: SyncSender<Result<(), VaultError>>,
    },
}

/// The worker's refusal decisions, also visible when it cannot answer before
/// the caller's deadline. Paths are fixed by configuration and shared by aliases.
struct Refusals {
    login: AtomicBool,
    paths: BTreeMap<String, AtomicBool>,
}

impl Refusals {
    fn new(table: &Table) -> Self {
        Self {
            login: AtomicBool::new(false),
            paths: table
                .paths()
                .map(|path| (path.to_owned(), AtomicBool::new(false)))
                .collect(),
        }
    }

    fn path_refused(&self, path: &str) -> bool {
        self.paths
            .get(path)
            .is_none_or(|refused| refused.load(Ordering::Acquire))
    }

    fn set_path(&self, path: &str, refused: bool) {
        if let Some(state) = self.paths.get(path) {
            state.store(refused, Ordering::Release);
        }
    }

    /// A delayed worker cannot turn a standing refusal into an outage, and
    /// an already queued credential cannot override a newer refusal.
    fn at_handoff<T>(&self, path: &str, result: Result<T, VaultError>) -> Result<T, VaultError> {
        if matches!(
            &result,
            Ok(_) | Err(VaultError::Timeout | VaultError::Unavailable)
        ) && (self.login.load(Ordering::Acquire) || self.path_refused(path))
        {
            Err(VaultError::SecretNotFound)
        } else {
            result
        }
    }
}

/// The external vault port over a HashiCorp Vault or OpenBao server.
///
/// The worker thread ends when the adapter is dropped, and a login under
/// way ends with it. The token it held is not revoked: it lapses at the end
/// of its life.
pub struct HashiCorpVault {
    jobs: tokio::sync::mpsc::Sender<Job>,
    table: Table,
    clock: Arc<dyn Clock>,
    server: Destination,
    /// The worker's current decisions, rechecked at the caller's handoff.
    refusals: Arc<Refusals>,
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
        let (login, table) = validate(&config).map_err(HashiCorpError::Config)?;
        // One read may wait while the worker finishes the one before it.
        let (jobs, mut queue) = tokio::sync::mpsc::channel::<Job>(1);
        let (started, ready) = mpsc::sync_channel::<std::io::Result<()>>(1);
        let refusals = Arc::new(Refusals::new(&table));
        let mut worker = Worker::new(
            Link {
                client,
                server: config.server.clone(),
                login,
            },
            Arc::clone(&refusals),
        );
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
                // the connection is served, a login goes on beside the reads
                // and the token is replaced between them. It ends when the
                // adapter, which holds the only sender, is dropped.
                runtime.block_on(async move {
                    loop {
                        let refresh_at = worker.refresh_at();
                        tokio::select! {
                            biased;
                            (asked, outcome) = login_done(&mut worker.pending) => {
                                worker.pending = None;
                                worker.settle(asked, outcome);
                            }
                            () = until(refresh_at) => worker.refresh(),
                            job = queue.recv() => match job {
                                Some(job) => worker.run(job).await,
                                None => break,
                            },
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
            refusals,
        })
    }

    /// Logs in, inside `timeout` or [`MAX_PROBE_TIMEOUT`] if that is
    /// shorter, and keeps the token for the reads that follow. A login
    /// already under way is waited for instead.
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
        self.hand_over(
            Job::Login { deadline, reply },
            deadline,
            VaultError::Unavailable,
        )?;
        wait_for(&answer, deadline, VaultError::Unavailable)
    }

    /// What a read is when the worker is gone: not found while a refused
    /// login stands, as the worker would answer it.
    fn without_worker(&self) -> VaultError {
        if self.refusals.login.load(Ordering::Acquire) {
            VaultError::SecretNotFound
        } else {
            VaultError::Unavailable
        }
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
    /// refused as a timeout once its own deadline has passed. A worker that
    /// is gone answers `closed`.
    fn hand_over(
        &self,
        mut job: Job,
        deadline: Instant,
        closed: VaultError,
    ) -> Result<(), VaultError> {
        loop {
            match self.jobs.try_send(job) {
                Ok(()) => return Ok(()),
                Err(TrySendError::Closed(_)) => return Err(closed),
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
/// request was handed over: what that took is not added to the wait. A
/// worker that is gone answers `closed`.
///
/// A credential that is ready once the deadline has passed is a timeout:
/// the time waiting for the caller to be scheduled is in the same monotonic
/// budget. A refusal that is ready stands, late or not: it is Vault's word
/// on the secret, which no deadline changes, and reported as a timeout it
/// would be served from a model route's lease.
fn wait_for<T>(
    answer: &mpsc::Receiver<Result<T, VaultError>>,
    deadline: Instant,
    closed: VaultError,
) -> Result<T, VaultError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    let result = answer.recv_timeout(remaining);
    // A ready message wins even with a zero timeout.
    let late = Instant::now() >= deadline;
    match result {
        Ok(Err(refusal @ (VaultError::SecretNotFound | VaultError::NonCompliantCredential(_)))) => {
            Err(refusal)
        }
        Ok(_) if late => Err(VaultError::Timeout),
        Ok(answer) => answer,
        Err(RecvTimeoutError::Timeout) => Err(VaultError::Timeout),
        Err(RecvTimeoutError::Disconnected) => Err(closed),
    }
}

/// A leased credential the caller either may use, or must not.
enum LeaseWait {
    Ready(Handed),
    /// The answer arrived after the deadline. Dropping it revokes the lease.
    Late(Handed),
    Failed(VaultError),
}

fn wait_for_lease(
    answer: &mpsc::Receiver<Result<Handed, VaultError>>,
    deadline: Instant,
    closed: VaultError,
) -> LeaseWait {
    let remaining = deadline.saturating_duration_since(Instant::now());
    let result = answer.recv_timeout(remaining);
    let late = Instant::now() >= deadline;
    match result {
        Ok(Err(refusal @ (VaultError::SecretNotFound | VaultError::NonCompliantCredential(_)))) => {
            LeaseWait::Failed(refusal)
        }
        Ok(Ok(handed)) if late => LeaseWait::Late(handed),
        Ok(Err(_)) if late => LeaseWait::Failed(VaultError::Timeout),
        Ok(Ok(handed)) => LeaseWait::Ready(handed),
        Ok(Err(error)) => LeaseWait::Failed(error),
        Err(RecvTimeoutError::Timeout) => LeaseWait::Failed(VaultError::Timeout),
        Err(RecvTimeoutError::Disconnected) => LeaseWait::Failed(closed),
    }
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
        let (reply, keep) = self
            .refusals
            .at_handoff(&secret.request_path, self.fetch(&secret, deadline, started))?;
        // Accept only once `at_handoff` confirms no background refusal settled
        // meanwhile. A worker that already closed `kept` revokes the lease,
        // and this read must not release it.
        if keep.send(()).is_err() {
            return Err(VaultError::Timeout);
        }
        Ok(reply)
    }
}

impl HashiCorpVault {
    fn fetch(
        &self,
        secret: &Arc<Secret>,
        deadline: Duration,
        started: std::time::Instant,
    ) -> Result<(RawVaultReply, oneshot::Sender<()>), VaultError> {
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
                secret: Arc::clone(secret),
                deadline: until,
                reply,
            },
            until,
            self.without_worker(),
        )?;
        let handed = match wait_for_lease(&answer, until, self.without_worker()) {
            LeaseWait::Ready(handed) => handed,
            LeaseWait::Late(handed) => {
                drop(handed);
                return Err(VaultError::Timeout);
            }
            LeaseWait::Failed(error) => return Err(error),
        };
        let Handed { lease, keep } = handed;
        let Lease {
            mut value,
            duration,
            id,
        } = lease;
        // The worker holds the id it will revoke unless `keep` is signalled.
        drop(id);
        let now = self.clock.now();
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            drop(keep);
            return Err(VaultError::Timeout);
        }
        let expires_at = match expiry_at_handoff(asked_at, duration, now, elapsed) {
            Ok(expires_at) => expires_at,
            Err(error) => {
                drop(keep);
                return Err(error);
            }
        };
        Ok((
            RawVaultReply {
                header_name: secret.header_name.clone(),
                header_prefix: secret.header_prefix.clone(),
                // Moved, not copied: the reply zeroizes it when it is dropped.
                secret: std::mem::take(&mut *value),
                kind: secret.kind,
                expires_at,
                elapsed,
            },
            keep,
        ))
    }
}

// The token can have less life left than the caller's deadline. Check the
// expiry we actually report, including the time spent receiving the answer
// even if the credential clock stopped or moved backwards.
fn expiry_at_handoff(
    asked_at: UnixMillis,
    duration: Duration,
    now: UnixMillis,
    elapsed: Duration,
) -> Result<UnixMillis, VaultError> {
    let expires_at = asked_at.plus(duration);
    if now.max(asked_at.plus(elapsed)) >= expires_at {
        return Err(VaultError::NonCompliantCredential(
            CredentialError::AlreadyExpired,
        ));
    }
    Ok(expires_at)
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
        | ClientError::AddressDenied { .. }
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
    } else if is_outage(status) {
        VaultError::Unavailable
    } else if status.is_client_error() {
        // Vault answered, and will not give this secret: the request does
        // not suit the path, or the path is not one it serves.
        VaultError::SecretNotFound
    } else {
        VaultError::Unavailable
    }
}

/// A standby that redirects, a replica that is behind, a rate limit, a
/// sealed or failing Vault.
fn is_outage(status: StatusCode) -> bool {
    status.is_redirection()
        || status == StatusCode::PRECONDITION_FAILED
        || status == StatusCode::TOO_MANY_REQUESTS
        || status.is_server_error()
}

/// Why a read of a secret did not give a lease.
enum Refusal {
    /// `403`: the token is not valid, or its policy does not allow the path.
    Forbidden,
    /// Vault answered, but the credential failed validation.
    Rejected(RejectedLease),
    /// Anything else.
    Error(VaultError),
}

impl From<VaultError> for RejectedLease {
    fn from(error: VaultError) -> Self {
        Self {
            error,
            lease_id: None,
        }
    }
}

impl From<Refusal> for RejectedLease {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Forbidden => VaultError::SecretNotFound.into(),
            Refusal::Rejected(rejected) => rejected,
            Refusal::Error(error) => error.into(),
        }
    }
}

/// Why a login gave no token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoginFailure {
    /// Vault answered, and did not log the workload in: a certificate the
    /// role does not admit, a role or a mount that does not exist, a reply
    /// that is not a usable token.
    Refused,
    /// Vault could not be asked, or did not answer in time.
    Unavailable,
}

impl LoginFailure {
    /// What a read that needed the token answers. A refusal is not an
    /// outage that a model route's lease may cover.
    const fn for_read(self) -> VaultError {
        match self {
            Self::Refused => VaultError::SecretNotFound,
            Self::Unavailable => VaultError::Unavailable,
        }
    }

    /// What a request of the login that got no usable answer is.
    const fn of(error: &VaultError) -> Self {
        match error {
            VaultError::Timeout | VaultError::Unavailable => Self::Unavailable,
            // A request the client would not send, an answer that is not
            // HTTP or is too large: nothing a second try would change.
            VaultError::SecretNotFound
            | VaultError::NonCompliantCredential(_)
            | VaultError::CallHandleTrackerFull
            | VaultError::TenantTrackerShareFull => Self::Refused,
        }
    }
}

type LoginOutcome = Result<Login, LoginFailure>;

/// What the worker needs to ask Vault anything, shared with the task of a
/// login.
struct Link {
    client: Client,
    server: Destination,
    login: LoginRequest,
}

impl Link {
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

    /// One login, inside `deadline`.
    async fn login(&self, deadline: Instant) -> LoginOutcome {
        let request = Request::builder()
            .method(Method::POST)
            .uri(self.login.path.as_str())
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .body(Full::new(Bytes::from(self.login.body.clone())))
            .map_err(|_| LoginFailure::Refused)?;
        let response = self
            .send(request, deadline)
            .await
            .map_err(|error| LoginFailure::of(&error))?;
        let status = response.status();
        if status != StatusCode::OK {
            // A certificate the role does not admit, a role or a mount that
            // does not exist: Vault answers `400` or `403`. A sealed Vault,
            // a standby, a rate limit: an outage.
            return Err(if is_outage(status) || status.is_informational() {
                LoginFailure::Unavailable
            } else {
                LoginFailure::Refused
            });
        }
        let body = body_of(response, deadline)
            .await
            .map_err(|error| LoginFailure::of(&error))?;
        read_login(&body).ok_or(LoginFailure::Refused)
    }

    /// `GET path` with `token`: the response if its status is `200`.
    async fn get(
        &self,
        token: &Zeroizing<String>,
        path: &str,
        deadline: Instant,
    ) -> Result<Response<Incoming>, Refusal> {
        let mut header =
            HeaderValue::from_str(token.as_str()).map_err(|_| Refusal::Error(unusable()))?;
        header.set_sensitive(true);
        let request = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(TOKEN_HEADER, header)
            .body(Full::new(Bytes::new()))
            .map_err(|_| Refusal::Error(VaultError::SecretNotFound))?;
        let response = self.send(request, deadline).await.map_err(Refusal::Error)?;
        match response.status() {
            StatusCode::OK => Ok(response),
            StatusCode::FORBIDDEN => Err(Refusal::Forbidden),
            status => Err(Refusal::Error(failure_of_status(status))),
        }
    }

    /// `PUT /v1/sys/leases/revoke` with `sync` so Vault finishes the revoke
    /// before it answers. A non-success is ignored by the caller.
    async fn revoke(
        &self,
        token: &Zeroizing<String>,
        lease_id: &str,
        deadline: Instant,
    ) -> Result<(), Refusal> {
        if !lease_id_is_revocable(lease_id) {
            return Err(Refusal::Error(unusable()));
        }
        let mut header =
            HeaderValue::from_str(token.as_str()).map_err(|_| Refusal::Error(unusable()))?;
        header.set_sensitive(true);
        let body = format!(r#"{{"lease_id":"{lease_id}","sync":true}}"#);
        let request = Request::builder()
            .method(Method::PUT)
            .uri(REVOKE_PATH)
            .header(TOKEN_HEADER, header)
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .body(Full::new(Bytes::from(body)))
            .map_err(|_| Refusal::Error(VaultError::SecretNotFound))?;
        let response = self.send(request, deadline).await.map_err(Refusal::Error)?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(Refusal::Error(failure_of_status(response.status())))
        }
    }

    /// What is mounted at `secret`'s path, asked with `token`.
    async fn mount(
        &self,
        token: &Zeroizing<String>,
        secret: &Secret,
        deadline: Instant,
    ) -> Result<Mount, Refusal> {
        let response = self.get(token, &secret.mount_path, deadline).await?;
        let body = body_of(response, deadline).await.map_err(Refusal::Error)?;
        read_mount(&body).ok_or(Refusal::Error(unusable()))
    }
}

/// A read keeps its token and both deadlines together across a refresh.
#[derive(Clone)]
struct Token {
    /// Zeroized at rest: this copy is wiped when the last session handle
    /// drops. Each request builds a `HeaderValue` from it, marked sensitive
    /// so HTTP/2 header compression never indexes it. That value is a
    /// `Bytes` copy owned by the HTTP stack, which this crate cannot wipe,
    /// so it can linger in freed memory until reused. Zeroization bounds
    /// the long-lived copy; it does not promise the token never reaches
    /// unzeroized memory.
    secret: Arc<Zeroizing<String>>,
    /// When Vault ends the token, counted from when the login was asked
    /// for: no later than the real end. `None` for a token with no expiry.
    expires_at: Option<Instant>,
    usable_until: Option<Instant>,
}

struct Session {
    token: Token,
    refresh_at: Option<Instant>,
    /// What Vault said is mounted at each path read with this token.
    mounts: BTreeMap<String, Mount>,
}

impl Session {
    /// The token of `login`, which was asked for at `asked` and came at
    /// `now`. `None` if the token is not a valid header value, which
    /// `read_login` has already made sure of.
    fn new(login: Login, asked: Instant, now: Instant) -> Option<Self> {
        let Login { token, duration } = login;
        // Validate HTTP header value syntax directly on the borrowed bytes
        // without copying the secret into an unzeroized `HeaderValue` buffer.
        // Matches `http::HeaderValue::from_str` (HTAB and visible ASCII 0x20..=0x7E).
        if token
            .as_bytes()
            .iter()
            .any(|&b| b != b'\t' && !(0x20..=0x7E).contains(&b))
        {
            return None;
        }
        let secret = Arc::new(token);
        let refresh = if duration.is_zero() {
            // A token with no expiry is still replaced every hour.
            MAX_REFRESH_INTERVAL
        } else {
            duration
                .checked_mul(2)
                .and_then(|twice| twice.checked_div(3))
                .unwrap_or(MAX_REFRESH_INTERVAL)
                .min(MAX_REFRESH_INTERVAL)
        };
        // Never sooner than a moment after this login ended, so that a
        // token whose life is shorter than its login cannot set off one
        // login after another.
        let refresh_at = asked
            .checked_add(refresh)
            .map(|at| at.max(now.checked_add(MIN_REFRESH_INTERVAL).unwrap_or(at)));
        if duration.is_zero() {
            return Some(Self {
                token: Token {
                    secret,
                    expires_at: None,
                    usable_until: None,
                },
                refresh_at,
                mounts: BTreeMap::new(),
            });
        }
        // Not in the last tenth of its life, so that it does not expire on
        // its way to Vault.
        let usable = duration
            .checked_div(10)
            .and_then(|tenth| duration.checked_sub(tenth))
            .unwrap_or(duration);
        Some(Self {
            token: Token {
                secret,
                expires_at: asked.checked_add(duration),
                usable_until: asked.checked_add(usable),
            },
            refresh_at,
            mounts: BTreeMap::new(),
        })
    }
}

impl Token {
    fn usable(&self, now: Instant) -> bool {
        self.usable_until.is_none_or(|until| now < until)
    }

    fn not_expired(&self, now: Instant) -> bool {
        self.expires_at.is_none_or(|expires_at| now < expires_at)
    }

    /// The longest a lease read now with this token can last.
    fn life_left(&self, now: Instant) -> Option<Duration> {
        self.expires_at
            .map(|expires_at| expires_at.saturating_duration_since(now))
    }
}

/// A login under way.
struct Pending {
    asked: Instant,
    outcome: oneshot::Receiver<LoginOutcome>,
}

struct Worker {
    link: Arc<Link>,
    session: Option<Session>,
    /// Changes each time a new token is taken into use.
    generation: u64,
    pending: Option<Pending>,
    /// When the last login failed, and how. Cleared by one that succeeds.
    failed: Option<(Instant, LoginFailure)>,
    /// Standing login and path refusals. An outage clears neither; a
    /// successful login clears only the login refusal, and a successful
    /// read clears only its path. Shared with the adapter's final handoff.
    refusals: Arc<Refusals>,
    /// When a `403` on each path last started a login.
    forced: BTreeMap<String, Instant>,
}

/// The outcome of the login under way, when it ends. Never ends if there
/// is none.
async fn login_done(pending: &mut Option<Pending>) -> (Instant, LoginOutcome) {
    match pending {
        Some(pending) => {
            // A task that ended without an answer is a login that was not
            // made.
            let outcome = (&mut pending.outcome)
                .await
                .unwrap_or(Err(LoginFailure::Unavailable));
            (pending.asked, outcome)
        }
        None => std::future::pending().await,
    }
}

/// When a read whose deadline is `deadline` is to be answered with something
/// else than a timeout.
fn answer_by(deadline: Instant) -> Instant {
    deadline.checked_sub(ANSWER_MARGIN).unwrap_or(deadline)
}

/// Ends at `at`, or never.
async fn until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

impl Worker {
    fn new(link: Link, refusals: Arc<Refusals>) -> Self {
        Self {
            link: Arc::new(link),
            session: None,
            generation: 0,
            pending: None,
            failed: None,
            refusals,
            forced: BTreeMap::new(),
        }
    }

    /// Whether Vault refused a login and none has succeeded since.
    fn refused(&self) -> bool {
        self.refusals.login.load(Ordering::Acquire)
    }

    async fn run(&mut self, job: Job) {
        // The caller may have stopped waiting. A lease it does not accept is revoked.
        match job {
            Job::Read {
                secret,
                deadline,
                reply,
            } => match self.read(&secret, deadline).await {
                Ok(lease) => {
                    let id = lease.id.clone();
                    let (keep, kept) = oneshot::channel();
                    if reply.try_send(Ok(Handed { lease, keep })).is_err() || !accepted(kept).await
                    {
                        self.revoke_undelivered(id).await;
                    }
                }
                Err(RejectedLease { error, lease_id }) => {
                    // A slow cleanup must not turn an authoritative refusal
                    // into an outage eligible for the broker's cached lease.
                    // The worker owns cleanup even when the caller is gone.
                    drop(reply.try_send(Err(error)));
                    if let Some(id) = lease_id {
                        self.revoke_undelivered(id).await;
                    }
                }
            },
            Job::Login { deadline, reply } => drop(reply.try_send(self.probe(deadline).await)),
        }
    }

    /// When the token is to be replaced: never while a login is under way.
    fn refresh_at(&self) -> Option<Instant> {
        if self.pending.is_some() {
            return None;
        }
        self.session.as_ref().and_then(|session| session.refresh_at)
    }

    /// Starts the replacement of the token.
    fn refresh(&mut self) {
        let now = Instant::now();
        self.start_login(now.checked_add(LOGIN_TIMEOUT).unwrap_or(now));
    }

    /// Starts a login that may take until `deadline`, unless one is under
    /// way.
    fn start_login(&mut self, deadline: Instant) {
        if self.pending.is_some() {
            return;
        }
        let (answer, outcome) = oneshot::channel();
        let link = Arc::clone(&self.link);
        // The task is not awaited: it ends on its own by `deadline`, or
        // with the runtime when the adapter is dropped.
        drop(tokio::spawn(async move {
            drop(answer.send(link.login(deadline).await));
        }));
        self.pending = Some(Pending {
            asked: Instant::now(),
            outcome,
        });
    }

    /// Takes the outcome of a login that was asked for at `asked` into use.
    fn settle(&mut self, asked: Instant, outcome: LoginOutcome) {
        let now = Instant::now();
        let failure = match outcome {
            Ok(login) => match Session::new(login, asked, now) {
                Some(session) => {
                    self.session = Some(session);
                    self.generation = self.generation.wrapping_add(1);
                    self.failed = None;
                    self.refusals.login.store(false, Ordering::Release);
                    return;
                }
                None => LoginFailure::Refused,
            },
            Err(failure) => failure,
        };
        self.failed = Some((now, failure));
        match failure {
            // Vault no longer admits the workload: what the token in hand
            // would read, it should no longer get.
            LoginFailure::Refused => {
                self.session = None;
                self.refusals.login.store(true, Ordering::Release);
            }
            // The token in hand stays in use while it is usable, and the
            // next replacement is a few seconds away. A refusal before it
            // stands: an outage is not Vault admitting the workload again.
            LoginFailure::Unavailable => {
                if let Some(session) = self.session.as_mut() {
                    session.refresh_at = now.checked_add(REFRESH_RETRY);
                }
            }
        }
    }

    /// Waits until `deadline` for the login under way to end, and takes its
    /// outcome into use. Returns at once if there is none.
    ///
    /// # Errors
    /// [`VaultError::Timeout`] if it has not ended by `deadline`. It goes
    /// on, and its outcome is taken into use when it ends.
    async fn await_login(&mut self, deadline: Instant) -> Result<(), VaultError> {
        let Some(pending) = self.pending.as_mut() else {
            return Ok(());
        };
        let outcome = tokio::time::timeout_at(deadline, &mut pending.outcome)
            .await
            .map_err(|_elapsed| VaultError::Timeout)?
            .unwrap_or(Err(LoginFailure::Unavailable));
        let asked = pending.asked;
        self.pending = None;
        self.settle(asked, outcome);
        Ok(())
    }

    fn usable(&self, now: Instant) -> bool {
        self.session
            .as_ref()
            .is_some_and(|session| session.token.usable(now))
    }

    /// Whether a login failed less than [`LOGIN_RETRY`] ago, and how.
    fn recent_failure(&self, now: Instant) -> Option<LoginFailure> {
        self.failed
            .filter(|(at, _)| now.saturating_duration_since(*at) < LOGIN_RETRY)
            .map(|(_, failure)| failure)
    }

    /// What a read that has no usable token answers, after a login that
    /// failed with `failure`: not found while a refusal stands, whatever a
    /// login met after it. A refusal is not an outage that a model route's
    /// lease may cover.
    fn without_token(&self, failure: Option<LoginFailure>) -> VaultError {
        if self.refused() {
            return VaultError::SecretNotFound;
        }
        match failure {
            Some(failure) => failure.for_read(),
            None => VaultError::Unavailable,
        }
    }

    /// Logs in for [`HashiCorpVault::probe`], inside `deadline`, whatever
    /// the last login did, or waits for the login under way.
    async fn probe(&mut self, deadline: Instant) -> Result<(), VaultError> {
        let before = self.generation;
        self.start_login(deadline);
        self.await_login(deadline).await?;
        if self.generation == before {
            return Err(VaultError::Unavailable);
        }
        Ok(())
    }

    /// Makes sure there is a usable token: the one in hand, or the one a
    /// login under way, or started now, brings by `deadline`.
    async fn ensure_token(&mut self, deadline: Instant) -> Result<(), VaultError> {
        let now = Instant::now();
        if self.usable(now) {
            return Ok(());
        }
        if self.pending.is_none() {
            if let Some(failure) = self.recent_failure(now) {
                return Err(self.without_token(Some(failure)));
            }
            self.start_login(now.checked_add(LOGIN_TIMEOUT).unwrap_or(now));
        }
        if self.refused() {
            // Vault refused a login, and has not admitted the workload since.
            // A login that has not ended when the read is to be answered does
            // not change it, and is not an outage.
            self.await_login(answer_by(deadline))
                .await
                .map_err(|_timeout| VaultError::SecretNotFound)?;
        } else {
            self.await_login(deadline).await?;
        }
        if self.usable(Instant::now()) {
            return Ok(());
        }
        Err(self.without_token(self.failed.map(|(_, failure)| failure)))
    }

    /// Reads `secret`, and remembers what Vault last said about its path:
    /// a refusal stands through an outage until a read of the path
    /// succeeds, whichever reference names the path.
    async fn read(&mut self, secret: &Secret, deadline: Instant) -> Result<Lease, RejectedLease> {
        let outcome = self.read_vault(secret, deadline).await;
        let outcome = match outcome {
            // Keep the ID for cleanup without clearing a standing refusal.
            Ok(lease) if Instant::now() >= deadline => Err(RejectedLease {
                error: VaultError::Timeout,
                lease_id: Some(lease.id),
            }),
            other => other,
        };
        match outcome {
            Ok(lease) => {
                self.refusals.set_path(&secret.request_path, false);
                Ok(lease)
            }
            Err(mut rejection) => {
                if matches!(
                    rejection.error,
                    VaultError::Timeout | VaultError::Unavailable
                ) && self.refusals.path_refused(&secret.request_path)
                {
                    rejection.error = VaultError::SecretNotFound;
                }
                Err(rejection)
            }
        }
    }

    /// One read of `secret`, with the token in hand or the one a login
    /// brings. Marks the path denied when Vault's own answer for it is a
    /// refusal.
    async fn read_vault(
        &mut self,
        secret: &Secret,
        deadline: Instant,
    ) -> Result<Lease, RejectedLease> {
        if Instant::now() >= deadline {
            return Err(VaultError::Timeout.into());
        }
        let before = self.generation;
        self.ensure_token(deadline).await?;
        let used = self.generation;
        let outcome = match self.get(secret, deadline).await {
            // A token this read has just taken into use is not one Vault
            // forgot: the `403` is the policy's.
            Err(Refusal::Forbidden) if used == before => {
                // The retry may still be draining a late reply when the
                // caller times out. Publish the refusal before any await.
                self.refusals.set_path(&secret.request_path, true);
                let answer_by = answer_by(deadline);
                match self.relogin_after_forbidden(secret, answer_by).await {
                    Ok(()) if self.generation != used && self.usable(Instant::now()) => self
                        .get(secret, answer_by)
                        .await
                        .map_err(RejectedLease::from),
                    Ok(()) | Err(_) => Err(VaultError::SecretNotFound.into()),
                }
            }
            other => other.map_err(RejectedLease::from),
        };
        if matches!(
            &outcome,
            Err(RejectedLease {
                error: VaultError::SecretNotFound,
                ..
            })
        ) && !self.refused()
        {
            // Vault's answer for the path, not a refused login's.
            self.refusals.set_path(&secret.request_path, true);
        }
        outcome
    }

    /// Revokes `lease_id` with the token in hand. A missing or expired
    /// token is ignored: the caller already failed the read, and this only
    /// shortens a credential that was not delivered.
    async fn revoke_undelivered(&mut self, lease_id: Zeroizing<String>) {
        if !lease_id_is_revocable(&lease_id) {
            return;
        }
        let Some(session) = self.session.as_ref() else {
            return;
        };
        if !session.token.not_expired(Instant::now()) {
            return;
        }
        let token = session.token.clone();
        let deadline = Instant::now()
            .checked_add(REVOKE_BUDGET)
            .unwrap_or_else(Instant::now);
        let link = Arc::clone(&self.link);
        drop(
            self.ask(link.revoke(&token.secret, &lease_id, deadline))
                .await,
        );
    }

    /// Awaits `request`, a question to Vault, and settles a login that ends
    /// meanwhile: one Vault refused ends the read at once, as not found.
    /// Otherwise the answer to the request.
    async fn ask<T>(&mut self, request: impl Future<Output = T>) -> Result<T, Refusal> {
        tokio::pin!(request);
        loop {
            tokio::select! {
                biased;
                (asked, outcome) = login_done(&mut self.pending) => {
                    self.pending = None;
                    self.settle(asked, outcome);
                    if self.refused() {
                        return Err(Refusal::Error(VaultError::SecretNotFound));
                    }
                }
                answer = &mut request => return Ok(answer),
            }
        }
    }

    /// After a `403` on `secret`'s path, waits until `deadline` for a new
    /// token: from the login under way, or from one started now if the
    /// path's budget allows it.
    ///
    /// # Errors
    /// [`VaultError::SecretNotFound`] if no login may be started, or if the
    /// login has not ended by `deadline`: the `403` stands. The login goes
    /// on, and its token serves the next read.
    async fn relogin_after_forbidden(
        &mut self,
        secret: &Secret,
        deadline: Instant,
    ) -> Result<(), VaultError> {
        if self.pending.is_none() {
            let now = Instant::now();
            let spent = self
                .forced
                .get(&secret.request_path)
                .is_some_and(|at| now.saturating_duration_since(*at) < FORCED_LOGIN_INTERVAL);
            if spent || self.recent_failure(now).is_some() {
                return Err(VaultError::SecretNotFound);
            }
            self.forced.insert(secret.request_path.clone(), now);
            self.start_login(now.checked_add(LOGIN_TIMEOUT).unwrap_or(now));
        }
        self.await_login(deadline)
            .await
            .map_err(|_timeout| VaultError::SecretNotFound)
    }

    /// One read of `secret` with the token in hand, after Vault has said,
    /// once for this token, what is mounted at its path.
    async fn get(&mut self, secret: &Secret, deadline: Instant) -> Result<Lease, Refusal> {
        if Instant::now() >= deadline {
            return Err(Refusal::Error(VaultError::Timeout));
        }
        let Some(session) = self.session.as_ref() else {
            return Err(Refusal::Error(VaultError::Unavailable));
        };
        let generation = self.generation;
        let token = session.token.clone();
        let known = session
            .mounts
            .get(&secret.vault_path)
            .map(|mount| mount.serves(&secret.vault_path, &secret.engine));
        let link = Arc::clone(&self.link);
        let serves = match known {
            Some(serves) => serves,
            None => {
                let mount = self
                    .ask(link.mount(&token.secret, secret, deadline))
                    .await??;
                let serves = mount.serves(&secret.vault_path, &secret.engine);
                // A replacement login can settle during discovery. Its
                // token must check this mount for itself.
                if self.generation == generation
                    && let Some(session) = self.session.as_mut()
                {
                    session.mounts.insert(secret.vault_path.clone(), mount);
                }
                serves
            }
        };
        if !serves {
            return Err(Refusal::Error(forbidden()));
        }
        // Mount discovery may have used up the token's usable lifetime.
        // Recheck just before the credential request and cap the lease with
        // the remaining life of the same token.
        let now = Instant::now();
        if !token.usable(now) {
            return Err(Refusal::Error(VaultError::Unavailable));
        }
        let life_left = token.life_left(now);
        // The caller may already have stopped at `deadline`. Keep reading
        // briefly so a lease issued in that window can be revoked.
        let http_deadline = deadline.checked_add(LATE_ANSWER_DRAIN).unwrap_or(deadline);
        let body = self
            .ask(async {
                let response = link
                    .get(&token.secret, &secret.request_path, http_deadline)
                    .await?;
                body_of(response, http_deadline)
                    .await
                    .map_err(Refusal::Error)
            })
            .await??;
        let mut lease = read_lease_or_reject(&body, &secret.field, &secret.engine)
            .map_err(Refusal::Rejected)?;
        if let Some(life_left) = life_left {
            lease.duration = lease.duration.min(life_left);
        }
        Ok(lease)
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

    /// Keep the worker out of the receive loop, so queue saturation and an
    /// unanswered read are deterministic rather than dependent on CPU load.
    #[allow(clippy::unwrap_used)]
    fn paused_worker(
        world: &crate::common::World,
        address: std::net::SocketAddr,
    ) -> (HashiCorpVault, Worker, tokio::sync::mpsc::Receiver<Job>) {
        use crate::common::{T0, VAULT_PATH, billing, config, gateway, globex, spec};

        let config = config(
            address,
            vec![billing(), spec("billing/alias", VAULT_PATH), globex()],
        );
        let (login, table) = validate(&config).unwrap();
        let refusals = Arc::new(Refusals::new(&table));
        let worker = Worker::new(
            Link {
                client: world.client(&gateway()),
                server: config.server.clone(),
                login,
            },
            Arc::clone(&refusals),
        );
        let (jobs, queue) = tokio::sync::mpsc::channel(1);
        let vault = HashiCorpVault {
            jobs,
            table,
            clock: Arc::new(tatarus_core::ManualClock::new(T0)),
            server: config.server,
            refusals,
        };
        (vault, worker, queue)
    }

    #[test]
    fn lease_handoff_has_one_winner_at_the_timeout_boundary() {
        let (keep, kept) = oneshot::channel();
        assert!(keep.send(()).is_ok());
        assert!(close_handoff(kept));

        let (keep, kept) = oneshot::channel();
        assert!(!close_handoff(kept));
        assert!(keep.send(()).is_err());

        let (keep, kept) = oneshot::channel();
        drop(keep);
        assert!(!close_handoff(kept));
    }

    #[test]
    fn a_three_second_token_refreshes_at_two_seconds_and_expires_at_three() {
        let asked = Instant::now();
        let session = Session::new(
            Login {
                token: Zeroizing::new("hvs.CAESIstandin0000".to_owned()),
                duration: Duration::from_secs(3),
            },
            asked,
            asked.checked_add(Duration::from_millis(100)).unwrap(),
        )
        .unwrap();
        let refresh = asked.checked_add(Duration::from_secs(2)).unwrap();
        let usable_until = asked.checked_add(Duration::from_millis(2_700)).unwrap();
        let expires = asked.checked_add(Duration::from_secs(3)).unwrap();
        assert_eq!(session.refresh_at, Some(refresh));
        assert_eq!(session.token.usable_until, Some(usable_until));
        assert_eq!(session.token.expires_at, Some(expires));
        assert!(session.token.usable(refresh));
        assert!(
            session
                .token
                .usable(usable_until.checked_sub(Duration::from_nanos(1)).unwrap())
        );
        assert!(!session.token.usable(usable_until));
        assert_eq!(
            session.token.life_left(refresh),
            Some(Duration::from_secs(1))
        );
        assert_eq!(session.token.life_left(expires), Some(Duration::ZERO));
    }

    #[test]
    fn a_completed_replacement_is_installed_before_the_next_read() {
        use crate::common::{FakeVault, World, reference};

        let world = World::new();
        let fake = FakeVault::start(&world);
        let (vault, mut worker, _queue) = paused_worker(&world, fake.address);
        let secret = vault.table.get(&reference()).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let setup_deadline = || Instant::now().checked_add(Duration::from_secs(10)).unwrap();
        runtime.block_on(async {
            worker.probe(setup_deadline()).await.unwrap();
            assert_eq!(fake.logins(), 1);
            assert_eq!(
                worker.session.as_ref().unwrap().token.secret.as_str(),
                "hvs.CAESIstandin0000"
            );

            // Drive the timer's production transition, but await the actual
            // login result rather than guessing when a response is installed.
            worker.refresh();
            let asked = worker.pending.as_ref().unwrap().asked;
            assert_eq!(worker.refresh_at(), None);
            assert_eq!(
                worker.session.as_ref().unwrap().token.secret.as_str(),
                "hvs.CAESIstandin0000"
            );
            worker.await_login(setup_deadline()).await.unwrap();
            assert!(worker.pending.is_none());
            assert_eq!(worker.generation, 2);
            assert_eq!(fake.logins(), 2);
            assert_eq!(fake.reads(), 0);
            assert_eq!(
                worker.session.as_ref().unwrap().token.secret.as_str(),
                "hvs.CAESIstandin0001"
            );
            assert_eq!(
                worker.refresh_at(),
                asked.checked_add(Duration::from_secs(200))
            );

            let reply = worker.read(secret, setup_deadline()).await.unwrap();
            assert_eq!(reply.duration, Duration::from_secs(240));
            let reads = fake.secret_reads();
            assert_eq!(reads.len(), 1);
            assert_eq!(reads[0].token.as_deref(), Some("hvs.CAESIstandin0001"));
        });
    }

    #[test]
    fn a_confirmed_login_refusal_survives_queue_and_response_timeouts() {
        use crate::common::{World, reference};

        let world = World::new();
        let (mut vault, mut worker, mut queue) =
            paused_worker(&world, std::net::SocketAddr::from(([127, 0, 0, 1], 1)));
        let read = |vault: &mut HashiCorpVault| {
            vault
                .fetch_short_lived_credential(&reference(), Duration::from_millis(1))
                .err()
        };

        // The same transition that handles a refused Vault login publishes it.
        worker.settle(Instant::now(), Err(LoginFailure::Refused));
        assert_eq!(read(&mut vault), Some(VaultError::SecretNotFound));
        assert_eq!(queue.len(), 1, "the first read was queued but not answered");
        assert_eq!(read(&mut vault), Some(VaultError::SecretNotFound));
        assert_eq!(
            queue.len(),
            1,
            "the second read could not enter the full queue"
        );
        assert!(queue.try_recv().is_ok());

        worker.settle(Instant::now(), Err(LoginFailure::Unavailable));
        assert_eq!(read(&mut vault), Some(VaultError::SecretNotFound));
        assert!(queue.try_recv().is_ok());
        assert_eq!(
            vault
                .fetch_short_lived_credential(&reference(), Duration::ZERO)
                .err(),
            Some(VaultError::SecretNotFound)
        );

        // A successful login clears the refusal; an unanswered read is again
        // a genuine timeout, without changing the caller's time budget.
        worker.settle(
            Instant::now(),
            Ok(Login {
                token: Zeroizing::new("hvs.CAESIrecovered".to_owned()),
                duration: Duration::from_secs(300),
            }),
        );
        assert_eq!(read(&mut vault), Some(VaultError::Timeout));
        assert!(queue.try_recv().is_ok());
    }

    #[test]
    fn a_confirmed_path_refusal_survives_handoff_until_that_path_succeeds() {
        use crate::common::{FakeVault, Script, World, globex_reference, reference};

        let world = World::new();
        let fake = FakeVault::start(&world);
        let (mut vault, mut worker, mut queue) = paused_worker(&world, fake.address);
        let secret = Arc::clone(vault.table.get(&reference()).unwrap());
        let alias = VaultSecretRef::new(
            tatarus_vault::ExternalVaultKind::HashiCorpVault,
            crate::common::TENANT,
            "billing/alias",
        )
        .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let setup_deadline = || Instant::now() + Duration::from_secs(10);
        runtime.block_on(worker.probe(setup_deadline())).unwrap();
        fake.hold(Script::Answer {
            status: 404,
            body: Vec::new(),
        });
        assert_eq!(
            runtime
                .block_on(worker.read(&secret, setup_deadline()))
                .err()
                .map(|rejection| rejection.error),
            Some(VaultError::SecretNotFound)
        );

        // Login recovery does not clear a path denial. Both configured aliases
        // retain it at the boundary even while the worker cannot answer.
        runtime.block_on(worker.probe(setup_deadline())).unwrap();
        for secret_ref in [&reference(), &alias] {
            assert_eq!(
                vault
                    .fetch_short_lived_credential(secret_ref, Duration::from_millis(1))
                    .err(),
                Some(VaultError::SecretNotFound)
            );
        }
        assert_eq!(queue.len(), 1);
        assert!(queue.try_recv().is_ok());
        assert_eq!(
            vault
                .fetch_short_lived_credential(&globex_reference(), Duration::from_millis(1))
                .err(),
            Some(VaultError::Timeout),
            "another configured path has no standing refusal"
        );
        assert!(queue.try_recv().is_ok());

        // Only a successful read of the path releases its aliases.
        fake.release();
        assert!(
            runtime
                .block_on(worker.read(&secret, setup_deadline()))
                .is_ok()
        );
        for secret_ref in [&reference(), &alias] {
            assert_eq!(
                vault
                    .fetch_short_lived_credential(secret_ref, Duration::from_millis(1))
                    .err(),
                Some(VaultError::Timeout)
            );
            assert!(queue.try_recv().is_ok());
        }
    }

    #[test]
    fn a_ready_reply_cannot_override_a_newer_refusal_at_handoff() {
        use crate::common::{World, reference};

        let world = World::new();
        let (vault, mut worker, _queue) =
            paused_worker(&world, std::net::SocketAddr::from(([127, 0, 0, 1], 1)));
        let secret = vault.table.get(&reference()).unwrap();
        for login_refusal in [true, false] {
            let (sender, receiver) = mpsc::channel();
            assert!(sender.send(Ok(())).is_ok());
            // A success was already queued when the worker learned a refusal.
            if login_refusal {
                worker.settle(Instant::now(), Err(LoginFailure::Refused));
            } else {
                worker.settle(
                    Instant::now(),
                    Ok(Login {
                        token: Zeroizing::new("hvs.CAESIrecovered".to_owned()),
                        duration: Duration::from_secs(300),
                    }),
                );
                worker.refusals.set_path(&secret.request_path, true);
            }
            let ready = wait_for(
                &receiver,
                Instant::now() + Duration::from_secs(10),
                VaultError::Unavailable,
            );
            assert_eq!(ready, Ok(()));
            assert_eq!(
                vault.refusals.at_handoff(&secret.request_path, ready),
                Err(VaultError::SecretNotFound)
            );
            for transient in [VaultError::Timeout, VaultError::Unavailable] {
                assert_eq!(
                    vault
                        .refusals
                        .at_handoff::<()>(&secret.request_path, Err(transient)),
                    Err(VaultError::SecretNotFound)
                );
            }
            let specific = VaultError::NonCompliantCredential(CredentialError::AlreadyExpired);
            assert_eq!(
                vault
                    .refusals
                    .at_handoff::<()>(&secret.request_path, Err(specific.clone())),
                Err(specific)
            );
        }
        assert_eq!(
            vault.refusals.at_handoff("/not/configured", Ok(())),
            Err(VaultError::SecretNotFound)
        );
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn a_mount_check_cannot_carry_a_token_into_its_last_tenth() {
        use crate::common::{FakeVault, World, reference};

        let world = World::new();
        let fake = FakeVault::start(&world);
        fake.token_life(1);
        let (vault, mut worker, _queue) = paused_worker(&world, fake.address);
        let secret = vault.table.get(&reference()).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let setup = Instant::now().checked_add(MAX_PROBE_TIMEOUT).unwrap();
            let login = worker.link.login(setup).await.unwrap();

            // Model a slow login without sleeping through it. The one-second
            // token still has 20 ms of its usable 900 ms when the read starts.
            let now = Instant::now();
            let asked = now.checked_sub(Duration::from_millis(880)).unwrap();
            worker.settle(asked, Ok(login));
            let cutoff = asked.checked_add(Duration::from_millis(900)).unwrap();
            assert!(worker.usable(now));
            assert!(!worker.usable(cutoff));

            // Poll through token selection into mount discovery, then withhold
            // the next poll until the cutoff, regardless of how fast Vault is.
            let deadline = now.checked_add(VAULT_DEADLINE).unwrap();
            let mut read = std::pin::pin!(worker.read(secret, deadline));
            std::future::poll_fn(|cx| {
                assert!(read.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            tokio::time::sleep_until(cutoff).await;

            assert!(matches!(
                read.await,
                Err(RejectedLease {
                    error: VaultError::Unavailable,
                    lease_id: None
                })
            ));
            assert_eq!(fake.logins(), 1);
            assert_eq!(fake.mount_checks(), 1);
            assert_eq!(fake.reads(), 0);
        });
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn refresh_during_discovery_keeps_the_read_and_mount_bound_to_the_original_token() {
        use crate::common::{FakeVault, World, billing, config, gateway, reference};

        let world = World::new();
        let fake = FakeVault::start(&world);
        let config = config(fake.address, vec![billing()]);
        let (login, table) = validate(&config).unwrap();
        let secret = table.get(&reference()).unwrap();
        let link = Link {
            client: world.client(&gateway()),
            server: config.server,
            login,
        };
        let mut worker = Worker::new(link, Arc::new(Refusals::new(&table)));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let deadline = Instant::now().checked_add(Duration::from_secs(10)).unwrap();
            fake.token_life(30);
            worker.probe(deadline).await.unwrap();

            // The biased select in ask settles this ready login during the
            // first mount lookup, after get has chosen the original token.
            fake.token_life(300);
            let asked = Instant::now();
            let replacement = worker.link.login(deadline).await.unwrap();
            let (tx, outcome) = oneshot::channel();
            assert!(tx.send(Ok(replacement)).is_ok());
            worker.pending = Some(Pending { asked, outcome });
            let first = worker.read(secret, deadline).await.unwrap();
            assert!(first.duration <= Duration::from_secs(30));
            assert_eq!(worker.generation, 2);
            assert_eq!(fake.mount_checks(), 1);

            // The replacement must discover the mount for itself. Its life
            // exceeds the stand-in's four-minute database lease.
            let second = worker.read(secret, deadline).await.unwrap();
            assert_eq!(second.duration, Duration::from_secs(240));
            assert_eq!(fake.mount_checks(), 2);
            let reads = fake.secret_reads();
            assert_eq!(reads.len(), 2);
            assert!(reads[0].token != reads[1].token);
        });
    }

    #[test]
    fn monotonic_elapsed_time_bounds_handoff_even_when_the_credential_clock_stops() {
        let start = UnixMillis(1_800_000_000_000);
        let duration = Duration::from_millis(150);
        assert_eq!(
            expiry_at_handoff(start, duration, start, Duration::from_millis(149)),
            Ok(start.plus(duration))
        );
        for elapsed in [duration, Duration::from_millis(200)] {
            assert_eq!(
                expiry_at_handoff(start, duration, start, elapsed),
                Err(VaultError::NonCompliantCredential(
                    CredentialError::AlreadyExpired
                ))
            );
        }
    }

    #[test]
    fn a_ready_credential_cannot_outlive_the_deadline_and_a_ready_refusal_stands() {
        let (sender, receiver) = mpsc::channel::<Result<(), VaultError>>();
        assert!(sender.send(Ok(())).is_ok());
        assert_eq!(
            wait_for(&receiver, Instant::now(), VaultError::Unavailable),
            Err(VaultError::Timeout)
        );
        // Vault's word on the secret is not changed by the deadline.
        for refusal in [
            VaultError::SecretNotFound,
            VaultError::NonCompliantCredential(CredentialError::AlreadyExpired),
        ] {
            assert!(sender.send(Err(refusal.clone())).is_ok());
            assert_eq!(
                wait_for(&receiver, Instant::now(), VaultError::Unavailable),
                Err(refusal)
            );
        }
        // An outage that is late is a timeout, as the credential is.
        assert!(sender.send(Err(VaultError::Unavailable)).is_ok());
        assert_eq!(
            wait_for(&receiver, Instant::now(), VaultError::Unavailable),
            Err(VaultError::Timeout)
        );
        // A worker that is gone answers what the adapter says it does.
        drop(sender);
        assert_eq!(
            wait_for(&receiver, Instant::now(), VaultError::SecretNotFound),
            Err(VaultError::SecretNotFound)
        );
    }
}
