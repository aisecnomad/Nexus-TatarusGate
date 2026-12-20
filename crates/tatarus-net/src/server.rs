//! The HTTP server every service runs: mutual TLS in front, HTTP/1.1 or
//! HTTP/2 behind it, and a limit on everything a peer controls.

use std::collections::HashMap;
use std::convert::Infallible;
use std::error::Error as StdError;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Either, Full};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulConnection;
use tatarus_core::{PodUid, SpiffeId};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::body::empty_response;
use crate::peer::PeerIdentity;
use crate::tls::{Lapse, Protocol, ServerTls, Vouching, server_protocol};

/// How long the accept loop pauses after the operating system refuses to
/// hand over a connection, typically because the process is out of file
/// descriptors. Retrying at once would spin.
pub(crate) const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);
/// The smallest read buffer the HTTP/1.1 implementation accepts.
const HTTP1_MIN_BUFFER: usize = 8192;
/// How often an HTTP/2 connection is probed, so that a peer that vanished
/// does not hold a connection slot for ever.
const HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
/// How long an HTTP/2 peer has to answer a probe.
const HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a connection that this server is closing for its own reasons
/// (no request in flight, or credentials that have lapsed) gets to say so to
/// the peer before it is dropped. A peer that does not read cannot extend it.
const CLOSE_GRACE: Duration = Duration::from_secs(2);
/// The least time between two checks of a connection's credentials, so that
/// a limit set to zero cannot make the check spin.
const MIN_CHECK_INTERVAL: Duration = Duration::from_millis(10);
/// The most often the refusals of a listener are written to the log.
const REFUSAL_REPORT_INTERVAL: Duration = Duration::from_secs(10);
/// Hard upper bound on concurrent pre-authentication TLS handshakes (`TG-AUD-006`),
/// ensuring stalled unauthenticated TCP connections cannot consume [`ServerLimits::max_connections`]
/// slots needed by authenticated mTLS peers.
pub const MAX_CONCURRENT_HANDSHAKES: usize = 256;

/// The error type a response body may fail with.
pub type BoxError = Box<dyn StdError + Send + Sync>;

/// The body of a response this server writes: the handler's own, or the
/// short one sent when the handler ran out of time.
pub type ResponseBody<B> = Either<B, Full<Bytes>>;

/// The limits a listener places on its peers.
///
/// Each one bounds something a peer controls. A value of zero for a size, a
/// count or a duration refuses or closes everything, which is the safe
/// reading of a mistake. A duration too large to add to the clock means "no
/// limit".
///
/// The limits that keep one authenticated workload from using up the
/// listener are the connection caps (`max_connections_per_peer` inside
/// `max_connections`) and the three that end a connection that does no work
/// (`first_request_timeout`, `idle_timeout`, `max_connection_age`). A
/// certificate is no defence against its own holder: any workload with a
/// valid one can open connections and keep them alive with HTTP/2 pings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerLimits {
    /// How long a peer has to finish the TLS handshake.
    pub tls_handshake_timeout: Duration,
    /// How long an HTTP/1.1 peer has to send a complete request head.
    pub header_read_timeout: Duration,
    /// The largest request head, in bytes: the request line and all headers
    /// in HTTP/1.1, the header list in HTTP/2.
    pub max_header_bytes: usize,
    /// How many connections are served at once, over all peers. A connection
    /// beyond this is closed as soon as it is accepted, before any
    /// handshake.
    pub max_connections: usize,
    /// How many connections one peer may hold at once.
    ///
    /// A peer is counted by its SPIFFE ID together with its pod instance
    /// when its certificate carries one, and not by certificate: a workload
    /// can hold several valid certificates for one pod, and a cap per
    /// certificate would multiply with them. The replicas of one service
    /// account share a SPIFFE ID and differ in pod instance, so each has an
    /// allowance of its own; one of them cannot use up its siblings', and a
    /// service with many replicas is not refused for being large. A
    /// certificate with no pod instance is counted by SPIFFE ID alone, so
    /// every replica that presents one shares a single allowance, and the cap
    /// has to be sized for all of them. The peer is known only after the
    /// handshake, so a connection over this cap is closed right after it,
    /// before a request is read and before any handler runs. It should be
    /// well under `max_connections`, so that one caller cannot fill the
    /// listener.
    pub max_connections_per_peer: usize,
    /// How many connections one remote address may have in the TLS handshake
    /// at once (`TG-AUD-006`).
    ///
    /// The peer is unknown until the handshake ends, so this is the only cap
    /// that can hold an unauthenticated host to a share of
    /// [`handshake_budget`](ServerLimits::handshake_budget). Without it one
    /// host that opens silent connections fills the whole budget and every
    /// new peer is refused until they time out. An IPv4 address counts alone.
    /// An IPv6 address counts by its /64 prefix, the smallest subnet a host
    /// normally holds, so one host cannot escape the cap by changing its
    /// address within that prefix. A wider delegation, such as a /56 or a /48
    /// given to one subscriber, holds one cap per /64 inside it, so the cap
    /// bounds each host, not the whole subscriber.
    ///
    /// The cap applies even when the budget has room: with the default of 8,
    /// a ninth concurrent handshake from one address is refused on an
    /// otherwise idle listener.
    ///
    /// Clients that share an address share this cap: a NAT, a load balancer
    /// or a Kubernetes SNAT hides many clients behind one IP. A connection
    /// over the cap is closed as soon as it is accepted, with no TLS alert and
    /// no log line of its own. Each such close is counted in the
    /// `handshake_remote_limit` field of the periodic warning about refused
    /// connections, unless the shared budget is also full, in which case it is
    /// counted in `handshake_limit`. Connections that have finished the
    /// handshake do not count.
    pub max_handshakes_per_remote: usize,
    /// How many requests one HTTP/2 connection may have in flight.
    pub max_concurrent_streams: u32,
    /// How long a handler has to produce a response head. A handler that
    /// takes longer is dropped and the peer receives `503`. The body of a
    /// response that is already under way is not covered.
    pub request_timeout: Duration,
    /// How long a peer has, from the end of the TLS handshake, to get its
    /// first request to the server. For HTTP/2 this covers the connection
    /// preface and the first request's headers, which the HTTP/1.1 header
    /// timeout does not.
    pub first_request_timeout: Duration,
    /// How long a connection may sit with no request in flight, from the end
    /// of its last response (body included). HTTP/2 pings do not count as
    /// activity.
    pub idle_timeout: Duration,
    /// The longest a connection lives, whatever it is doing. The server stops
    /// accepting new requests on it, lets those in flight finish within
    /// `request_timeout`, and closes it. A connection never outlives the
    /// validity of the peer's certificate or its own either; this limit
    /// bounds a connection whose certificates last longer than anyone
    /// expects.
    pub max_connection_age: Duration,
    /// The longest a connection goes without its credentials being looked at
    /// again. A certificate's end is waited for to the millisecond; this
    /// interval bounds how late a clock that jumped, or a trust bundle that
    /// was replaced, is noticed. A request is always checked as it arrives.
    /// Unlike the other durations, zero does not close everything: it is
    /// raised to ten milliseconds, so that the check cannot spin.
    pub credential_check_interval: Duration,
    /// How long connections may finish their work after shutdown is
    /// requested, before those that remain are closed.
    pub shutdown_grace: Duration,
}

impl ServerLimits {
    /// Maximum number of concurrent pre-authentication TLS handshakes allowed
    /// at once (`TG-AUD-006`). For listeners with `max_connections >= 4`, caps
    /// in-flight unauthenticated handshakes to `(max_connections / 4).clamp(2, 256)`
    /// so stalled TCP connections cannot exhaust `max_connections`.
    ///
    /// The budget is shared by all remote addresses; one address is held to
    /// [`ServerLimits::max_handshakes_per_remote`] of it. Many addresses
    /// together can still fill it for up to `tls_handshake_timeout`, so the
    /// protection is partial (`TG-AUD-006`).
    #[must_use]
    pub fn handshake_budget(&self) -> usize {
        if self.max_connections <= 3 {
            self.max_connections
        } else {
            (self.max_connections / 4).clamp(2, MAX_CONCURRENT_HANDSHAKES)
        }
    }
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            tls_handshake_timeout: Duration::from_secs(5),
            header_read_timeout: Duration::from_secs(10),
            max_header_bytes: 32 * 1024,
            max_connections: 1024,
            // A client keeps one HTTP/2 connection per destination and a few
            // HTTP/1.1 ones; thirty-two is generous for one workload and a
            // thirty-second part of the listener.
            max_connections_per_peer: 32,
            // A peer behind one address handshakes a few connections at a
            // time; this leaves a few dozen hosts needed to fill the budget.
            max_handshakes_per_remote: 8,
            max_concurrent_streams: 100,
            request_timeout: Duration::from_secs(60),
            first_request_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
            // Workload certificates live an hour, so this limit is normally
            // the second one a connection meets.
            max_connection_age: Duration::from_secs(60 * 60),
            credential_check_interval: Duration::from_secs(5),
            // Architecture specification, "Graceful drain": a node drains
            // for up to ten minutes and then resets what is left.
            shutdown_grace: tatarus_core::limits::GRACEFUL_DRAIN,
        }
    }
}

/// What happened to the connections that were open when shutdown began.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownReport {
    /// How many connections were still busy when the grace period ended and
    /// were closed.
    pub connections_cut_off: usize,
}

// ---- Counting refusals without logging each one --------------------------

/// Why a connection was turned away before it was served.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Refusal {
    /// The listener was full.
    ConnectionLimit,
    /// The pre-authentication TLS handshake budget was full (`TG-AUD-006`).
    HandshakeLimit,
    /// The remote address already had its share of handshakes in progress
    /// (`TG-AUD-006`).
    HandshakeRemoteLimit,
    /// The peer already held its share.
    PeerLimit,
    /// The TLS handshake failed.
    Handshake,
    /// The TLS handshake did not finish in time.
    HandshakeTimeout,
    /// A local peer is not the user the listener admits.
    PeerNotPermitted,
    /// The kernel would not say who a local peer is.
    PeerUnreadable,
}

/// Counts refused connections and reports the counts at most once in
/// [`REFUSAL_REPORT_INTERVAL`].
///
/// A refusal is something a peer can cause at will and at the rate of its
/// network connection. One log line per refusal would let it fill the log and
/// cost the listener a write for every attempt it already refused. The
/// per-attempt detail is logged at debug level, which a production listener
/// does not enable, and the totals are never lost.
pub(crate) struct Refusals {
    epoch: Instant,
    /// When the next report is due, in milliseconds after `epoch`.
    next_report: AtomicU64,
    connection_limit: AtomicU64,
    handshake_limit: AtomicU64,
    handshake_remote_limit: AtomicU64,
    peer_limit: AtomicU64,
    handshake: AtomicU64,
    handshake_timeout: AtomicU64,
    peer_not_permitted: AtomicU64,
    peer_unreadable: AtomicU64,
}

impl Refusals {
    fn new() -> Self {
        Self {
            epoch: Instant::now(),
            next_report: AtomicU64::new(0),
            connection_limit: AtomicU64::new(0),
            handshake_limit: AtomicU64::new(0),
            handshake_remote_limit: AtomicU64::new(0),
            peer_limit: AtomicU64::new(0),
            handshake: AtomicU64::new(0),
            handshake_timeout: AtomicU64::new(0),
            peer_not_permitted: AtomicU64::new(0),
            peer_unreadable: AtomicU64::new(0),
        }
    }

    fn counter(&self, refusal: Refusal) -> &AtomicU64 {
        match refusal {
            Refusal::ConnectionLimit => &self.connection_limit,
            Refusal::HandshakeLimit => &self.handshake_limit,
            Refusal::HandshakeRemoteLimit => &self.handshake_remote_limit,
            Refusal::PeerLimit => &self.peer_limit,
            Refusal::Handshake => &self.handshake,
            Refusal::HandshakeTimeout => &self.handshake_timeout,
            Refusal::PeerNotPermitted => &self.peer_not_permitted,
            Refusal::PeerUnreadable => &self.peer_unreadable,
        }
    }

    /// Counts one refusal and, when a report is due, writes it.
    pub(crate) fn note(&self, refusal: Refusal) {
        self.note_at(refusal, millis_since(self.epoch));
    }

    /// As [`Refusals::note`], at `now` milliseconds after the start. Returns
    /// whether it wrote a report.
    fn note_at(&self, refusal: Refusal, now: u64) -> bool {
        self.counter(refusal).fetch_add(1, Ordering::Relaxed);
        let due = self.next_report.load(Ordering::Relaxed);
        if now < due {
            return false;
        }
        let next = now.saturating_add(duration_millis(REFUSAL_REPORT_INTERVAL));
        // Whoever moves the due time reports; the others have nothing to do.
        if self
            .next_report
            .compare_exchange(due, next, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return false;
        }
        self.report();
        true
    }

    /// Writes the counts since the last report, if there are any.
    pub(crate) fn report(&self) {
        let connection_limit = self.connection_limit.swap(0, Ordering::Relaxed);
        let handshake_limit = self.handshake_limit.swap(0, Ordering::Relaxed);
        let handshake_remote_limit = self.handshake_remote_limit.swap(0, Ordering::Relaxed);
        let peer_limit = self.peer_limit.swap(0, Ordering::Relaxed);
        let handshake = self.handshake.swap(0, Ordering::Relaxed);
        let handshake_timeout = self.handshake_timeout.swap(0, Ordering::Relaxed);
        let peer_not_permitted = self.peer_not_permitted.swap(0, Ordering::Relaxed);
        let peer_unreadable = self.peer_unreadable.swap(0, Ordering::Relaxed);
        if [
            connection_limit,
            handshake_limit,
            handshake_remote_limit,
            peer_limit,
            handshake,
            handshake_timeout,
            peer_not_permitted,
            peer_unreadable,
        ]
        .iter()
        .all(|count| *count == 0)
        {
            return;
        }
        tracing::warn!(
            connection_limit,
            handshake_limit,
            handshake_remote_limit,
            peer_limit,
            handshake_failed = handshake,
            handshake_timed_out = handshake_timeout,
            local_peer_not_permitted = peer_not_permitted,
            local_peer_unreadable = peer_unreadable,
            "connections were refused since the last report"
        );
    }
}

fn millis_since(epoch: Instant) -> u64 {
    duration_millis(epoch.elapsed())
}

fn duration_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

// ---- The per-peer cap -----------------------------------------------------

/// Whom a connection counts against: the SPIFFE ID the peer proved and, if its
/// certificate carries one, the pod instance.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct PeerKey {
    id: SpiffeId,
    pod: Option<PodUid>,
}

impl PeerKey {
    fn of(peer: &PeerIdentity) -> Self {
        Self {
            id: peer.spiffe_id().clone(),
            pod: peer.pod_uid().cloned(),
        }
    }
}

/// How many connections each peer holds.
///
/// The map has an entry only for a peer that holds at least one slot, and
/// every slot sits inside a connection that holds a global permit, so it
/// never has more entries than `max_connections`.
pub(crate) struct PeerLimiter {
    max: usize,
    held: Mutex<HashMap<PeerKey, usize>>,
}

/// One connection's share of its peer's allowance. Dropping it gives the
/// share back, on every way a connection can end: it finishes, fails,
/// panics, or is aborted at shutdown.
pub(crate) struct PeerSlot {
    limiter: Arc<PeerLimiter>,
    key: PeerKey,
}

impl PeerLimiter {
    fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            max,
            held: Mutex::new(HashMap::new()),
        })
    }

    fn held(&self) -> std::sync::MutexGuard<'_, HashMap<PeerKey, usize>> {
        // The map is a set of counters, valid at every point a panic could
        // reach, so a poisoned lock is used as it is.
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A slot for one more connection of `key`, or `None` at the cap.
    pub(crate) fn acquire(self: &Arc<Self>, key: &PeerKey) -> Option<PeerSlot> {
        let mut held = self.held();
        if let Some(count) = held.get_mut(key) {
            if *count >= self.max {
                return None;
            }
            *count = count.saturating_add(1);
        } else {
            if self.max == 0 {
                return None;
            }
            held.insert(key.clone(), 1);
        }
        Some(PeerSlot {
            limiter: self.clone(),
            key: key.clone(),
        })
    }
}

impl Drop for PeerSlot {
    fn drop(&mut self) {
        let mut held = self.limiter.held();
        if let Some(count) = held.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                held.remove(&self.key);
            }
        }
    }
}

// ---- The per-remote handshake cap -----------------------------------------

/// Whom a connection in the TLS handshake counts against: its remote address,
/// an IPv6 one by its /64 prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum RemoteKey {
    V4(std::net::Ipv4Addr),
    V6Prefix(u64),
}

impl RemoteKey {
    pub(crate) fn of(address: IpAddr) -> Self {
        // An IPv4 peer of a dual-stack socket arrives as an IPv4-mapped IPv6
        // address and must not escape the IPv4 count by that.
        match address.to_canonical() {
            IpAddr::V4(v4) => Self::V4(v4),
            IpAddr::V6(v6) => {
                let [a, b, c, d, ..] = v6.segments();
                Self::V6Prefix(
                    u64::from(a) << 48 | u64::from(b) << 32 | u64::from(c) << 16 | u64::from(d),
                )
            }
        }
    }
}

/// How many connections each remote address has in the TLS handshake.
///
/// The map has an entry only for an address that holds at least one slot, and
/// every slot sits beside a handshake permit, so it never has more entries
/// than [`ServerLimits::handshake_budget`]. That is why `admit_tls` takes the
/// permit first, and why `HandshakeSlot` drops the remote's entry before the
/// permit: the map never records a slot with no permit beside it, not even for
/// a moment.
struct HandshakeLimiter {
    max: usize,
    held: Mutex<HashMap<RemoteKey, usize>>,
}

/// One connection's share of its remote address's handshake allowance.
/// Dropping it gives the share back.
struct RemoteSlot {
    limiter: Arc<HandshakeLimiter>,
    key: RemoteKey,
}

impl HandshakeLimiter {
    fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            max,
            held: Mutex::new(HashMap::new()),
        })
    }

    fn held(&self) -> std::sync::MutexGuard<'_, HashMap<RemoteKey, usize>> {
        // The map is a set of counters, valid at every point a panic could
        // reach, so a poisoned lock is used as it is.
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A slot for one more handshake of `key`, or `None` at the cap.
    fn acquire(self: &Arc<Self>, key: RemoteKey) -> Option<RemoteSlot> {
        let mut held = self.held();
        if let Some(count) = held.get_mut(&key) {
            if *count >= self.max {
                return None;
            }
            *count = count.saturating_add(1);
        } else {
            if self.max == 0 {
                return None;
            }
            held.insert(key, 1);
        }
        Some(RemoteSlot {
            limiter: self.clone(),
            key,
        })
    }
}

impl Drop for RemoteSlot {
    fn drop(&mut self) {
        let mut held = self.limiter.held();
        if let Some(count) = held.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                held.remove(&self.key);
            }
        }
    }
}

/// The right to be in the TLS handshake: a place in the listener's budget and
/// in the remote address's share of it. Dropping it, on every way a
/// handshake can end, gives both back.
///
/// Fields drop in declaration order. The remote's share is declared first, so
/// its entry leaves the map while the permit is still held.
pub(crate) struct HandshakeSlot {
    _remote: RemoteSlot,
    _budget: OwnedSemaphorePermit,
}

// ---- The set of connections ----------------------------------------------

/// The set of connections a listener is serving.
pub(crate) struct Connections {
    permits: Arc<Semaphore>,
    handshake_permits: Arc<Semaphore>,
    handshakes: Arc<HandshakeLimiter>,
    peers: Arc<PeerLimiter>,
    refusals: Arc<Refusals>,
    shutdown: watch::Sender<()>,
    tasks: JoinSet<()>,
}

/// The right to serve one connection.
pub(crate) struct Admission {
    /// Held for the life of the connection; dropping it frees the slot.
    pub(crate) permit: OwnedSemaphorePermit,
    /// Tells the connection when shutdown begins.
    pub(crate) shutdown: watch::Receiver<()>,
    /// The per-peer allowances, for a listener that knows who its peers are.
    pub(crate) peers: Arc<PeerLimiter>,
    /// Where a refusal is counted.
    pub(crate) refusals: Arc<Refusals>,
}

impl Connections {
    pub(crate) fn new(limits: &ServerLimits) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(
                limits.max_connections.min(Semaphore::MAX_PERMITS),
            )),
            handshake_permits: Arc::new(Semaphore::new(
                limits.handshake_budget().min(Semaphore::MAX_PERMITS),
            )),
            handshakes: HandshakeLimiter::new(limits.max_handshakes_per_remote),
            peers: PeerLimiter::new(limits.max_connections_per_peer),
            refusals: Arc::new(Refusals::new()),
            shutdown: watch::channel(()).0,
            tasks: JoinSet::new(),
        }
    }

    /// A slot for one more connection, or `None` when the listener is full.
    /// A refusal is counted and costs nothing more: the caller drops the
    /// connection it has just accepted.
    pub(crate) fn admit(&self) -> Option<Admission> {
        let Ok(permit) = self.permits.clone().try_acquire_owned() else {
            self.refusals.note(Refusal::ConnectionLimit);
            return None;
        };
        Some(Admission {
            permit,
            shutdown: self.shutdown.subscribe(),
            peers: self.peers.clone(),
            refusals: self.refusals.clone(),
        })
    }

    /// Acquires a bounded pre-authentication TLS handshake slot for `remote`
    /// and a global connection slot (`TG-AUD-006`). If `remote` already has
    /// [`ServerLimits::max_handshakes_per_remote`] handshakes in progress, or
    /// in-flight handshakes have saturated [`ServerLimits::handshake_budget`],
    /// turns the unauthenticated connection away immediately while preserving
    /// the remaining `max_connections` slots for established mTLS sessions
    /// and the remaining handshake budget for other addresses.
    pub(crate) fn admit_tls(&self, remote: IpAddr) -> Option<(Admission, HandshakeSlot)> {
        // The shared permit comes first, so a remote's slot is never recorded
        // without one beside it (see `HandshakeLimiter`).
        let Ok(budget) = self.handshake_permits.clone().try_acquire_owned() else {
            self.refusals.note(Refusal::HandshakeLimit);
            return None;
        };
        let Some(remote_slot) = self.handshakes.acquire(RemoteKey::of(remote)) else {
            self.refusals.note(Refusal::HandshakeRemoteLimit);
            return None;
        };
        let admission = self.admit()?;
        Some((
            admission,
            HandshakeSlot {
                _budget: budget,
                _remote: remote_slot,
            },
        ))
    }

    /// Counts a connection the caller turned away before it asked for a slot.
    pub(crate) fn refuse(&self, refusal: Refusal) {
        self.refusals.note(refusal);
    }

    pub(crate) fn spawn<F>(&mut self, connection: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.tasks.spawn(connection);
    }

    /// Waits for one connection task to end and forgets it. Never resolves
    /// while there are none, so it can sit in a `select!`.
    pub(crate) async fn reap(&mut self) {
        match self.tasks.join_next().await {
            None => std::future::pending().await,
            Some(Ok(())) => {}
            Some(Err(error)) => tracing::error!(%error, "a connection task failed"),
        }
    }

    /// Tells every connection to finish, waits up to `grace`, then closes
    /// the ones that are left. Returns how many were closed.
    pub(crate) async fn drain(self, grace: Duration) -> ShutdownReport {
        let Self {
            permits: _,
            handshake_permits: _,
            handshakes: _,
            peers: _,
            refusals,
            shutdown,
            mut tasks,
        } = self;
        let drained = async {
            // An error means there is no connection to tell.
            shutdown.send(()).unwrap_or_default();
            // Every connection holds a receiver until it is over.
            shutdown.closed().await;
            while tasks.join_next().await.is_some() {}
        };
        let finished = tokio::time::timeout(grace, drained).await.is_ok();
        let connections_cut_off = if finished { 0 } else { tasks.len() };
        // Aborts whatever is still running and waits until it is gone.
        tasks.shutdown().await;
        refusals.report();
        if connections_cut_off > 0 {
            tracing::warn!(
                connections_cut_off,
                "grace period ended with connections still busy"
            );
        }
        ShutdownReport {
            connections_cut_off,
        }
    }
}

// ---- What one connection is doing -----------------------------------------

/// What the server knows about one connection's activity, shared between the
/// service that handles its requests and the supervisor that decides when it
/// has gone on long enough.
pub(crate) struct ConnState {
    epoch: Instant,
    in_flight: AtomicUsize,
    served: AtomicBool,
    /// When the last request began or ended, in milliseconds after `epoch`.
    last_activity: AtomicU64,
    aborted: AtomicBool,
    /// Wakes the supervisor when something it looks at has changed.
    wake: Notify,
    /// Tells the handlers still running that the connection is being cut.
    abort: watch::Sender<()>,
}

/// One request in flight. Held from the moment the service is called until
/// the response, body included, is dropped.
pub(crate) struct InFlight(Arc<ConnState>);

impl ConnState {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            epoch: Instant::now(),
            in_flight: AtomicUsize::new(0),
            served: AtomicBool::new(false),
            last_activity: AtomicU64::new(0),
            aborted: AtomicBool::new(false),
            wake: Notify::new(),
            abort: watch::channel(()).0,
        })
    }

    fn touch(&self) {
        self.last_activity
            .store(millis_since(self.epoch), Ordering::Release);
    }

    /// Notes that a request has begun.
    pub(crate) fn begin(self: &Arc<Self>) -> InFlight {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        self.served.store(true, Ordering::Release);
        self.touch();
        self.wake.notify_one();
        InFlight(self.clone())
    }

    fn abort(&self) {
        self.aborted.store(true, Ordering::Release);
        // An error means no handler is listening.
        self.abort.send(()).unwrap_or_default();
    }

    /// Whether the connection is being cut and a request should not start.
    pub(crate) fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::Acquire)
    }

    /// A signal that resolves when the connection is cut.
    pub(crate) fn abort_signal(&self) -> watch::Receiver<()> {
        self.abort.subscribe()
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        // Store `last_activity` (Release) *before* decrementing `in_flight`
        // (AcqRel) so the supervisor reading `in_flight.load(Acquire) == 0`
        // and then `last_activity.load(Acquire)` always observes the request
        // completion timestamp rather than a stale earlier idle value.
        self.0.touch();
        self.0.in_flight.fetch_sub(1, Ordering::AcqRel);
        self.0.wake.notify_one();
    }
}

/// Resolves when `signal` fires. Never resolves if the sender has gone: a
/// connection that has ended has no handler left to cut.
async fn cut(mut signal: watch::Receiver<()>) {
    if signal.changed().await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Runs a handler under the per-request timeout.
pub(crate) async fn respond_within<Fut, B>(
    timeout: Duration,
    response: Fut,
) -> Response<ResponseBody<B>>
where
    Fut: Future<Output = Response<B>>,
{
    match tokio::time::timeout(timeout, response).await {
        Ok(response) => response.map(Either::Left),
        Err(_elapsed) => {
            tracing::warn!("a handler exceeded the request timeout");
            empty_response(StatusCode::SERVICE_UNAVAILABLE).map(Either::Right)
        }
    }
}

/// A response body that counts as a request in flight until it is dropped,
/// which is when the response has been written or abandoned.
///
/// The inner body is boxed so that this type needs no pin projection, and its
/// size hint is passed on: it decides whether HTTP/1.1 sends a
/// `Content-Length` or falls back to chunked encoding.
pub(crate) struct Tracked {
    inner: UnsyncBoxBody<Bytes, BoxError>,
    _guard: InFlight,
}

impl Body for Tracked {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Answers one request: the handler's response under the request timeout, a
/// refusal that the connection already decided on, or `503` when the
/// connection is cut while the handler runs.
///
/// `guard` is carried by the response body, so the request counts as in
/// flight until the response has been written or abandoned. A connection that
/// is still sending a response is not idle.
pub(crate) async fn respond<Fut, B>(
    request_timeout: Duration,
    guard: InFlight,
    cutting: watch::Receiver<()>,
    admitted: Result<Fut, StatusCode>,
) -> Result<Response<Tracked>, Infallible>
where
    Fut: Future<Output = Response<B>>,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    let response = match admitted {
        Ok(handler) => {
            tokio::select! {
                biased;
                () = cut(cutting) => empty_response(StatusCode::SERVICE_UNAVAILABLE).map(Either::Right),
                response = respond_within(request_timeout, handler) => response,
            }
        }
        Err(status) => empty_response(status).map(Either::Right),
    };
    Ok(response.map(|body| Tracked {
        inner: body.boxed_unsync(),
        _guard: guard,
    }))
}

// ---- Deciding when a connection has gone on long enough -------------------

/// The part of [`ServerLimits`] that governs one connection's life.
#[derive(Clone, Copy)]
pub(crate) struct Lifetime {
    idle_timeout: Duration,
    first_request_timeout: Duration,
    max_age: Duration,
    request_timeout: Duration,
    check_interval: Duration,
}

/// Maximum downward jitter applied to [`ServerLimits::max_connection_age`]
/// (10%) so connections opened together spread their reconnects without ever
/// outliving the configured ceiling (`N4`).
const MAX_AGE_JITTER_DIVISOR: u128 = 10;

/// Returns a connection age ceiling in `[0.9 * max_age, max_age]` using
/// uniform CSPRNG jitter (`N4`), while preserving sentinel limits (`ZERO` and
/// `MAX`).
fn jittered_max_age(max_age: Duration) -> Duration {
    if max_age.is_zero() || max_age == Duration::MAX {
        return max_age;
    }
    let span = max_age.as_nanos() / MAX_AGE_JITTER_DIVISOR;
    if span == 0 {
        return max_age;
    }
    let Ok(span_u64) = u64::try_from(span) else {
        return max_age;
    };
    let Ok(bytes) = tatarus_crypto::random::random_array::<8>() else {
        return max_age;
    };
    let sample = u64::from_le_bytes(bytes);
    // Unbiased Lemire range reduction into [0, span_u64].
    let offset_nanos =
        (u128::from(sample).saturating_mul(u128::from(span_u64).saturating_add(1))) >> 64;
    let Ok(offset_u64) = u64::try_from(offset_nanos) else {
        return max_age;
    };
    max_age.saturating_sub(Duration::from_nanos(offset_u64))
}

impl From<&ServerLimits> for Lifetime {
    fn from(limits: &ServerLimits) -> Self {
        Self {
            idle_timeout: limits.idle_timeout,
            first_request_timeout: limits.first_request_timeout,
            max_age: jittered_max_age(limits.max_connection_age),
            request_timeout: limits.request_timeout,
            check_interval: limits.credential_check_interval.max(MIN_CHECK_INTERVAL),
        }
    }
}

/// Why a connection is being closed by the server.
#[derive(Debug, Clone, Copy)]
enum Reason {
    CredentialsLapsed,
    TooOld,
    NoFirstRequest,
    Idle,
}

enum Verdict {
    /// Look again at this time, or when something changes.
    Wait(Option<Instant>),
    /// Stop taking requests, let those in flight finish for at most `limit`,
    /// and close.
    Close { reason: Reason, limit: Duration },
}

impl Lifetime {
    /// `left` is how long the connection's credentials last, if they can
    /// lapse at all; zero when they have.
    fn verdict(&self, state: &ConnState, left: Option<Duration>, now: Instant) -> Verdict {
        let mut next: Option<Instant> = None;
        let mut at = |moment: Option<Instant>| {
            if let Some(moment) = moment {
                next = Some(next.map_or(moment, |earlier| earlier.min(moment)));
            }
        };

        if left.is_some_and(|left| left.is_zero()) {
            return Verdict::Close {
                reason: Reason::CredentialsLapsed,
                limit: CLOSE_GRACE,
            };
        }
        if let Some(left) = left {
            at(now.checked_add(left.min(self.check_interval)));
        }

        let age_ends = state.epoch.checked_add(self.max_age);
        if age_ends.is_some_and(|ends| now >= ends) {
            return Verdict::Close {
                reason: Reason::TooOld,
                limit: self.request_timeout,
            };
        }
        at(age_ends);

        if state.in_flight.load(Ordering::Acquire) == 0 {
            let served = state.served.load(Ordering::Acquire);
            let (since, allowed, reason) = if served {
                let last = Duration::from_millis(state.last_activity.load(Ordering::Acquire));
                (last, self.idle_timeout, Reason::Idle)
            } else {
                (
                    Duration::ZERO,
                    self.first_request_timeout,
                    Reason::NoFirstRequest,
                )
            };
            let ends = state
                .epoch
                .checked_add(since)
                .and_then(|start| start.checked_add(allowed));
            if ends.is_some_and(|ends| now >= ends) {
                return Verdict::Close {
                    reason,
                    limit: CLOSE_GRACE,
                };
            }
            at(ends);
        }
        Verdict::Wait(next)
    }
}

/// What a connection that is already closing does next.
#[derive(Debug, PartialEq, Eq)]
enum Drain {
    /// Keep draining; look again at this time, or when something changes.
    Wait(Option<Instant>),
    /// The credentials lapsed during the drain: cut the running handlers and
    /// drop the connection by `hard`, which is never later than it was.
    Cut { hard: Option<Instant> },
}

impl Lifetime {
    /// The step for a connection that is closing for a reason other than
    /// lapsed credentials and must be dropped by `hard` (`None` is no limit).
    /// That drain can last as long as `request_timeout`, and the handlers
    /// must not outlive the authority they run under, so the credentials are
    /// still rechecked no later than the check interval.
    fn draining(&self, hard: Option<Instant>, left: Option<Duration>, now: Instant) -> Drain {
        match left {
            Some(left) if left.is_zero() => Drain::Cut {
                hard: earliest(hard, now.checked_add(CLOSE_GRACE)),
            },
            Some(left) => Drain::Wait(earliest(
                hard,
                now.checked_add(left.min(self.check_interval)),
            )),
            None => Drain::Wait(hard),
        }
    }
}

/// Drives one connection until it ends, and ends it when its limits say so.
///
/// `credentials_left` answers how long the connection's authentication lasts:
/// `None` for a connection that has none to lapse, `Some(zero)` when it has
/// lapsed. A closing decision stops new requests with a graceful shutdown
/// (HTTP/2 `GOAWAY`, HTTP/1.1 `Connection: close`), so a peer that is
/// merely idle learns of it and a request in flight is not lost; the
/// connection is dropped, in-flight or not, when the time given for that
/// runs out. A connection whose credentials have lapsed also has its running
/// handlers cut, because the authority they run under is gone.
pub(crate) async fn supervise<C, L>(
    connection: C,
    mut shutdown: watch::Receiver<()>,
    state: Arc<ConnState>,
    lifetime: Lifetime,
    credentials_left: L,
) -> Result<(), C::Error>
where
    C: GracefulConnection,
    L: Fn() -> Option<Duration>,
{
    let mut connection = pin!(connection);
    let mut shutting_down = false;
    // `None` while the connection is open. Once it is closing, the moment it
    // is dropped if it has not finished; `Some(None)` when the time allowed
    // is too long to add to the clock, which is no limit and not a limit of
    // zero.
    let mut closing: Option<Option<Instant>> = None;
    // Whether the running handlers have been cut because the credentials
    // lapsed. A connection closing for another reason (too old, idle) may
    // drain for as long as `request_timeout`; its credentials can lapse
    // during that drain, and the handlers must not outlive the authority
    // they run under.
    let mut handlers_cut = false;
    loop {
        let now = Instant::now();
        let wake = if let Some(hard) = closing {
            if hard.is_some_and(|hard| now >= hard) {
                tracing::debug!("the connection did not finish closing in time; dropped");
                return Ok(());
            }
            if handlers_cut {
                hard
            } else {
                match lifetime.draining(hard, credentials_left(), now) {
                    Drain::Wait(wake) => wake,
                    Drain::Cut { hard } => {
                        tracing::debug!("credentials lapsed while closing; handlers cut");
                        state.abort();
                        handlers_cut = true;
                        closing = Some(hard);
                        continue;
                    }
                }
            }
        } else {
            match lifetime.verdict(&state, credentials_left(), now) {
                Verdict::Wait(next) => next,
                Verdict::Close { reason, limit } => {
                    tracing::debug!(?reason, "closing a connection");
                    if matches!(reason, Reason::CredentialsLapsed) {
                        state.abort();
                        handlers_cut = true;
                    }
                    connection.as_mut().graceful_shutdown();
                    closing = Some(now.checked_add(limit));
                    continue;
                }
            }
        };
        tokio::select! {
            biased;
            result = connection.as_mut() => return result,
            _changed = shutdown.changed(), if !shutting_down => {
                shutting_down = true;
                connection.as_mut().graceful_shutdown();
            }
            () = state.wake.notified() => {}
            () = async {
                match wake {
                    Some(moment) => tokio::time::sleep_until(moment).await,
                    None => std::future::pending().await,
                }
            } => {}
        }
    }
}

/// The earlier of two deadlines, where `None` is no deadline at all (not a
/// deadline of zero).
fn earliest(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(only), None) | (None, Some(only)) => Some(only),
        (None, None) => None,
    }
}

/// The HTTP/1.1 settings that follow from the limits.
pub(crate) fn http1_builder(limits: &ServerLimits) -> http1::Builder {
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_read_timeout)
        .max_header_size(limits.max_header_bytes)
        // The read buffer bounds a head that never completes, which the
        // parsed-size check above cannot see.
        .max_buf_size(limits.max_header_bytes.max(HTTP1_MIN_BUFFER));
    builder
}

/// How many streams the peer may reset before this server has accepted them, before the
/// connection is closed with `GOAWAY` (`ENHANCE_YOUR_CALM`). A peer that opens a stream and
/// cancels it at once ("rapid reset") never holds a stream open, so the concurrent-stream
/// limit does not bound it; this does. 20 is the `h2` default today. It is set here so that a
/// change of a dependency's default cannot raise it.
const HTTP2_MAX_PENDING_ACCEPT_RESET_STREAMS: usize = 20;

/// How many streams this server may reset because of the peer's own errors, such as a request
/// with no `:path`, before the connection is closed. Each costs the server a frame and the peer
/// nothing. 1,024 is the `hyper` and `h2` default today, set here for the same reason.
const HTTP2_MAX_LOCAL_ERROR_RESET_STREAMS: usize = 1024;

fn http2_builder(limits: &ServerLimits) -> http2::Builder<TokioExecutor> {
    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .max_header_list_size(u32::try_from(limits.max_header_bytes).unwrap_or(u32::MAX))
        .max_concurrent_streams(limits.max_concurrent_streams)
        .max_pending_accept_reset_streams(HTTP2_MAX_PENDING_ACCEPT_RESET_STREAMS)
        .max_local_error_reset_streams(HTTP2_MAX_LOCAL_ERROR_RESET_STREAMS)
        .keep_alive_interval(HTTP2_KEEP_ALIVE_INTERVAL)
        .keep_alive_timeout(HTTP2_KEEP_ALIVE_TIMEOUT);
    builder
}

/// Serves HTTP over mutual TLS until `shutdown` resolves, then drains.
///
/// Each accepted connection goes through the TLS handshake of `tls` first. A
/// peer that fails it, or does not finish in time, is closed without having
/// been served a byte. The handler receives each request together with the
/// identity the peer proved in that handshake; there is no path to the
/// handler that bypasses it.
///
/// Two caps are enforced before any handler runs: `max_connections` as soon
/// as a connection is accepted, and `max_connections_per_peer` by SPIFFE ID
/// as soon as the handshake has said who the peer is. A slot is released
/// whichever way the connection ends.
///
/// Authentication is not a one-time event. A request is handed to the handler
/// only while this listener's own certificate and the one the peer proved are
/// both inside their validity period, judged by the clock of the identity
/// source, and while the current trust bundle still vouches for the chain the
/// peer proved. A bundle that is replaced is not by itself a lapse: the chain
/// is judged again against the new bundle, so adding an authority costs no
/// connection anything, and removing the one that signed a peer ends that
/// peer's connections. A peer whose certificate has expired gets `401`, and a
/// listener whose own certificate has expired answers `503` (Architecture
/// specification, "Identity and trust", identity rule 7). The connection is
/// then closed: a request that finds the authentication lapsed ends the
/// connection once the refusal is out, and a connection that nobody is using
/// is closed when the certificate ends, without waiting for a request. A
/// peer that reconnects meets the full handshake again.
///
/// A connection also ends when its peer does not get a first request to the
/// server in `first_request_timeout`, when it has had no request in flight
/// for `idle_timeout`, and when it is `max_connection_age` old. Closing for
/// those reasons is graceful: new requests are refused with an HTTP/2
/// `GOAWAY` or `Connection: close`, and a request already under way finishes
/// (within `request_timeout`) except when its credentials have lapsed.
///
/// The handler returns a response and cannot fail: a service turns its own
/// errors into refusals. The server does not strip headers by itself, because
/// which product headers a route reads is the route's knowledge; a handler
/// calls [`strip_untrusted_headers`](crate::headers::strip_untrusted_headers)
/// before it reads anything else.
///
/// Refused connections are counted, and the totals are logged at most once
/// every ten seconds; the detail of each refusal is logged at debug level.
///
/// When `shutdown` resolves the listener closes, idle connections close,
/// HTTP/2 peers are told to go away, and requests in flight get
/// `limits.shutdown_grace` to finish.
pub async fn serve<H, Fut, B, S>(
    listener: TcpListener,
    tls: ServerTls,
    limits: ServerLimits,
    handler: H,
    shutdown: S,
) -> ShutdownReport
where
    H: Fn(Request<Incoming>, Arc<PeerIdentity>) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
    S: Future<Output = ()>,
{
    let mut connections = Connections::new(&limits);
    let mut shutdown = pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            () = connections.reap() => {}
            accepted = listener.accept() => match accepted {
                Ok((tcp, remote)) => {
                    // A refusal is counted inside `admit_tls` and the connection
                    // is dropped here: nothing is read, written or logged.
                    let Some((admission, handshake_slot)) = connections.admit_tls(remote.ip()) else {
                        continue;
                    };
                    connections.spawn(connection(
                        tcp,
                        remote,
                        tls.clone(),
                        limits,
                        handler.clone(),
                        admission,
                        handshake_slot,
                    ));
                }
                Err(error) => {
                    tracing::warn!(%error, "accepting a connection failed");
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                }
            },
        }
    }
    drop(listener);
    connections.drain(limits.shutdown_grace).await
}

/// The status a request is refused with before the handler sees it, if the
/// connection's authentication no longer holds.
///
/// The authentication is judged first and the connection's own state second.
/// The supervisor may have noticed the lapse and begun closing the connection
/// before this request arrived; a caller whose certificate ended is told so
/// (`401`), and not that the server is unavailable, whichever of the two
/// reached it first.
fn refusal(
    tls: &ServerTls,
    peer: &PeerIdentity,
    vouching: &Vouching,
    state: &ConnState,
) -> Option<StatusCode> {
    match tls.lapse(peer, vouching) {
        Some(Lapse::OwnCertificate) => Some(StatusCode::SERVICE_UNAVAILABLE),
        Some(Lapse::PeerCertificate | Lapse::TrustBundle) => Some(StatusCode::UNAUTHORIZED),
        // A connection that is being cut takes no new work, whatever the
        // clock says now.
        None if state.is_aborted() => Some(StatusCode::SERVICE_UNAVAILABLE),
        None => None,
    }
}

/// Serves one connection from handshake to close.
///
/// Everything the connection holds that a limit counts (the global permit,
/// the peer's slot, the in-flight markers) is owned by this future or by
/// values it creates, so it is released when the future ends, panics or is
/// aborted.
async fn connection<H, Fut, B>(
    tcp: TcpStream,
    remote: SocketAddr,
    tls: ServerTls,
    limits: ServerLimits,
    handler: H,
    admission: Admission,
    handshake_slot: HandshakeSlot,
) where
    H: Fn(Request<Incoming>, Arc<PeerIdentity>) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    let Admission {
        permit: _permit,
        shutdown,
        peers,
        refusals,
    } = admission;
    // Responses are written whole; waiting to coalesce them only adds delay.
    // Failing to set the option changes nothing about correctness.
    if let Err(error) = tcp.set_nodelay(true) {
        tracing::debug!(%error, "could not disable Nagle's algorithm");
    }

    // The trust bundle and anchor expiry in force before the handshake: see `Vouching`.
    let trust = tls.trust_snapshot();
    let handshake = tokio::time::timeout(limits.tls_handshake_timeout, tls.accept(tcp)).await;
    // Release the pre-authentication handshake slot immediately so authenticated
    // sessions never consume handshake capacity (`TG-AUD-006`).
    drop(handshake_slot);
    let (stream, peer) = match handshake {
        Ok(Ok(accepted)) => accepted,
        Ok(Err(error)) => {
            // Anyone who can reach the port can fail a handshake at will.
            refusals.note(Refusal::Handshake);
            tracing::debug!(%remote, error = ?error, "TLS handshake refused");
            return;
        }
        Err(_elapsed) => {
            refusals.note(Refusal::HandshakeTimeout);
            tracing::debug!(%remote, "TLS handshake timed out");
            return;
        }
    };
    let caller = peer.spiffe_id().clone();
    // The per-peer cap, before a byte is read and before the handler can
    // run. The slot lives to the end of this function.
    let Some(_slot) = peers.acquire(&PeerKey::of(&peer)) else {
        refusals.note(Refusal::PeerLimit);
        tracing::debug!(%remote, %caller, "peer connection limit reached; connection refused");
        return;
    };
    let protocol = server_protocol(&stream);
    let vouching = Arc::new(tls.vouching(trust, &stream));
    let peer = Arc::new(peer);
    let state = ConnState::new();

    let service = {
        let tls = tls.clone();
        let peer = peer.clone();
        let vouching = vouching.clone();
        let state = state.clone();
        service_fn(move |request| {
            let guard = state.begin();
            let cutting = state.abort_signal();
            // The handshake authenticated this connection once. Each request
            // is served only while that authentication still holds, and the
            // handler is not even called otherwise. The supervisor is woken
            // by this request beginning and looks at the same credentials,
            // so the connection is closed once the refusal is out.
            let admitted = match refusal(&tls, &peer, &vouching, &state) {
                Some(status) => Err(status),
                None => Ok(handler(request, peer.clone())),
            };
            respond(limits.request_timeout, guard, cutting, admitted)
        })
    };
    let credentials = {
        let tls = tls.clone();
        let peer = peer.clone();
        move || Some(tls.authentication_left(&peer, &vouching))
    };
    let lifetime = Lifetime::from(&limits);
    let io = TokioIo::new(stream);
    let served = match protocol {
        Protocol::Http1 => {
            supervise(
                http1_builder(&limits).serve_connection(io, service),
                shutdown,
                state,
                lifetime,
                credentials,
            )
            .await
        }
        Protocol::Http2 => {
            supervise(
                http2_builder(&limits).serve_connection(io, service),
                shutdown,
                state,
                lifetime,
                credentials,
            )
            .await
        }
    };
    if let Err(error) = served {
        tracing::debug!(%remote, %caller, %error, "connection ended with an error");
    }
}

#[cfg(test)]
mod tests {
    use std::future::pending;

    use super::*;

    fn id(name: &str) -> SpiffeId {
        SpiffeId::parse(&format!("spiffe://dev.example/ns/test/sa/{name}")).unwrap()
    }

    /// A peer that proved `name` and no pod instance.
    fn key(name: &str) -> PeerKey {
        PeerKey {
            id: id(name),
            pod: None,
        }
    }

    /// A peer that proved `name` from the pod `n`.
    fn pod_key(name: &str, n: u8) -> PeerKey {
        PeerKey {
            id: id(name),
            pod: Some(PodUid::parse(&format!("8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c{n:02}")).unwrap()),
        }
    }

    fn held(limiter: &PeerLimiter) -> usize {
        limiter.held().len()
    }

    #[test]
    fn a_peer_gets_its_share_and_not_one_more() {
        let limiter = PeerLimiter::new(2);
        let first = limiter.acquire(&key("a")).unwrap();
        let second = limiter.acquire(&key("a")).unwrap();
        assert!(limiter.acquire(&key("a")).is_none());
        // Another identity has a share of its own.
        let other = limiter.acquire(&key("b")).unwrap();
        // Giving one back makes room for exactly one.
        drop(first);
        let third = limiter.acquire(&key("a")).unwrap();
        assert!(limiter.acquire(&key("a")).is_none());
        drop((second, third, other));
        assert_eq!(
            held(&limiter),
            0,
            "an identity with no connection has no entry"
        );
    }

    #[test]
    fn the_replicas_of_one_service_account_each_have_a_share_and_one_pod_has_one() {
        let limiter = PeerLimiter::new(1);
        let first = limiter.acquire(&pod_key("a", 1)).unwrap();
        // Another pod with the same SPIFFE ID is not the first one.
        let second = limiter.acquire(&pod_key("a", 2)).unwrap();
        assert!(limiter.acquire(&pod_key("a", 1)).is_none());
        // A certificate with no pod instance is one more peer of that ID.
        let bare = limiter.acquire(&key("a")).unwrap();
        assert!(limiter.acquire(&key("a")).is_none());
        drop((first, second, bare));
        assert_eq!(held(&limiter), 0);
    }

    #[test]
    fn a_cap_of_zero_gives_nobody_a_slot() {
        let limiter = PeerLimiter::new(0);
        assert!(limiter.acquire(&key("a")).is_none());
        assert_eq!(held(&limiter), 0);
    }

    #[tokio::test]
    async fn a_slot_is_given_back_when_the_task_that_holds_it_panics() {
        let limiter = PeerLimiter::new(1);
        let slot = limiter.acquire(&key("a")).unwrap();
        let task = tokio::spawn(async move {
            let _held = slot;
            panic!("a connection task that fails on purpose");
        });
        assert!(task.await.unwrap_err().is_panic());
        assert!(limiter.acquire(&key("a")).is_some());
    }

    #[tokio::test]
    async fn a_slot_is_given_back_when_the_task_that_holds_it_is_aborted() {
        // What the end of the shutdown grace period does to a connection.
        let limiter = PeerLimiter::new(1);
        let slot = limiter.acquire(&key("a")).unwrap();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let _held = slot;
            pending::<()>().await;
        });
        assert!(limiter.acquire(&key("a")).is_none());
        tasks.shutdown().await;
        assert!(limiter.acquire(&key("a")).is_some());
    }

    #[tokio::test]
    async fn the_global_permit_is_given_back_on_panic_and_abort_as_well() {
        let mut connections = Connections::new(&ServerLimits {
            max_connections: 1,
            ..ServerLimits::default()
        });
        let panicking = connections.admit().unwrap();
        assert!(connections.admit().is_none(), "one slot, one connection");
        connections.spawn(async move {
            let _held = panicking;
            panic!("a connection task that fails on purpose");
        });
        // Reaping reports the failure and forgets the task.
        connections.reap().await;
        let aborted = connections.admit().unwrap();
        connections.spawn(async move {
            let _held = aborted;
            pending::<()>().await;
        });
        assert!(connections.admit().is_none());
        let report = connections.drain(Duration::from_millis(50)).await;
        assert_eq!(report.connections_cut_off, 1);
    }

    #[tokio::test]
    async fn one_remote_address_cannot_use_more_than_its_share_of_the_handshake_budget() {
        let limits = ServerLimits {
            max_connections: 1024,
            max_handshakes_per_remote: 3,
            ..ServerLimits::default()
        };
        let connections = Connections::new(&limits);
        let attacker: IpAddr = "192.0.2.1".parse().unwrap();
        let mut held = Vec::new();
        for _ in 0..3 {
            held.push(connections.admit_tls(attacker).unwrap());
        }
        // Another budget's worth of attempts are all refused: the attacker
        // still holds three, and the budget has room for everyone else.
        for _ in 0..limits.handshake_budget() {
            assert!(connections.admit_tls(attacker).is_none());
        }
        let other: IpAddr = "192.0.2.2".parse().unwrap();
        assert!(connections.admit_tls(other).is_some());
        // A finished handshake gives its share back.
        drop(held.pop());
        assert!(connections.admit_tls(attacker).is_some());
    }

    #[tokio::test]
    async fn a_remote_over_its_cap_while_the_budget_is_full_is_counted_under_the_budget() {
        // The shared budget is checked before the remote's cap, so a refusal that
        // both caps would make is counted under the budget. The reverse order
        // counts it under the remote, which is what this test pins.
        let limits = ServerLimits {
            max_connections: 1024,
            max_handshakes_per_remote: 1,
            ..ServerLimits::default()
        };
        let connections = Connections::new(&limits);
        // A fresh listener's first refusal writes a report, and the report zeroes
        // the counts. Hold the report off so the test reads what this refusal counted.
        connections
            .refusals
            .next_report
            .store(u64::MAX, Ordering::Relaxed);
        let attacker: IpAddr = "192.0.2.1".parse().unwrap();
        let held = connections.admit_tls(attacker).unwrap();
        // Other handshakes in progress take the rest of the budget.
        let others: Vec<_> = (1..limits.handshake_budget())
            .map(|_| {
                connections
                    .handshake_permits
                    .clone()
                    .try_acquire_owned()
                    .unwrap()
            })
            .collect();
        assert!(connections.admit_tls(attacker).is_none());
        assert_eq!(
            connections.refusals.handshake_limit.load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            connections
                .refusals
                .handshake_remote_limit
                .load(Ordering::Relaxed),
            0
        );
        drop(others);
        drop(held);
    }

    #[tokio::test]
    async fn the_handshake_cap_counts_an_ipv6_prefix_and_an_ipv4_mapped_address_as_one_remote() {
        let limits = ServerLimits {
            max_handshakes_per_remote: 1,
            ..ServerLimits::default()
        };
        let connections = Connections::new(&limits);
        let first: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let same_prefix: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let other_prefix: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        let held = connections.admit_tls(first).unwrap();
        assert!(connections.admit_tls(same_prefix).is_none());
        assert!(connections.admit_tls(other_prefix).is_some());
        drop(held);
        let v4: IpAddr = "192.0.2.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        let held = connections.admit_tls(v4).unwrap();
        assert!(connections.admit_tls(mapped).is_none());
        drop(held);
    }

    #[tokio::test]
    async fn a_remote_slot_is_given_back_when_the_handshake_budget_refuses() {
        let limits = ServerLimits {
            max_connections: 1,
            max_handshakes_per_remote: 1,
            ..ServerLimits::default()
        };
        let connections = Connections::new(&limits);
        let remote: IpAddr = "192.0.2.1".parse().unwrap();
        let other: IpAddr = "192.0.2.2".parse().unwrap();
        let held = connections.admit_tls(remote).unwrap();
        // The handshake budget (one) is spent: the refusal must not keep
        // `other`'s share.
        assert!(connections.admit_tls(other).is_none());
        drop(held);
        assert!(connections.admit_tls(other).is_some());
    }

    #[tokio::test]
    async fn a_remote_slot_is_given_back_when_the_listener_is_full_but_the_budget_is_free() {
        let limits = ServerLimits {
            max_connections: 4,
            max_handshakes_per_remote: 1,
            ..ServerLimits::default()
        };
        assert_eq!(limits.handshake_budget(), 2, "the budget is not the limit");
        let connections = Connections::new(&limits);
        let other: IpAddr = "192.0.2.2".parse().unwrap();
        // Established sessions fill the listener; the handshake budget is
        // untouched, so the refusal comes from the listener alone.
        let mut established: Vec<_> = (0..4)
            .map(|_| connections.admit().expect("a free listener slot"))
            .collect();
        assert!(connections.admit_tls(other).is_none());
        // `other` must not have kept its one share: with a slot free again
        // it is admitted.
        drop(established.pop());
        assert!(connections.admit_tls(other).is_some());
    }

    #[tokio::test]
    async fn a_zero_per_remote_handshake_cap_admits_nobody() {
        let connections = Connections::new(&ServerLimits {
            max_handshakes_per_remote: 0,
            ..ServerLimits::default()
        });
        assert!(
            connections
                .admit_tls("192.0.2.1".parse().unwrap())
                .is_none()
        );
    }

    #[test]
    fn refusals_are_reported_at_most_once_in_the_reporting_interval() {
        let refusals = Refusals::new();
        let interval = duration_millis(REFUSAL_REPORT_INTERVAL);
        let mut reports = 0_u32;
        // A flood of ten thousand refusals, one every millisecond, from the
        // start to ten and a half intervals later.
        for tick in 0..10_000_u64 {
            let now = tick.saturating_mul(interval).saturating_mul(21) / 20_000;
            if refusals.note_at(Refusal::ConnectionLimit, now) {
                reports += 1;
            }
        }
        assert_eq!(reports, 11, "one at the start and one per interval after");
        // Nothing is lost between reports: what was not reported is counted.
        let waiting = refusals.connection_limit.load(Ordering::Relaxed);
        assert!(waiting > 0 && waiting < 10_000, "{waiting}");
    }

    /// A listener's TLS side and one of its peers, on a clock the test
    /// moves. The peer's certificate lasts `peer_for` and the listener's own
    /// `own_for`, both from the clock's start.
    fn connection_rig(
        peer_for: Duration,
        own_for: Duration,
    ) -> (
        ServerTls,
        PeerIdentity,
        Vouching,
        Arc<tatarus_core::ManualClock>,
    ) {
        use rustls::pki_types::CertificateDer;
        use tatarus_core::{ManualClock, TrustDomain, UnixMillis};
        use tatarus_devpki::{DevCa, LeafTemplate};

        use crate::identity::{IdentitySource, WorkloadIdentity};
        use crate::tls::{ServerTlsPolicy, server_config};

        let now = UnixMillis(1_795_478_400_000);
        let domain = TrustDomain::parse("dev.example").unwrap();
        let ca = DevCa::generate(&domain).unwrap();
        let own = ca
            .issue_unchecked(&LeafTemplate::workload(&id("backend"), None, own_for, now))
            .unwrap();
        let identity = WorkloadIdentity::from_pem(
            own.cert_chain_pem().as_bytes(),
            own.private_key_pem().as_bytes(),
            ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        let clock = Arc::new(ManualClock::new(now));
        let source = IdentitySource::fixed(identity, clock.clone());
        let tls = server_config(
            source,
            ServerTlsPolicy {
                allowed_trust_domains: std::iter::once(domain).collect(),
                require_pod_uid: false,
            },
        )
        .unwrap();
        let caller = ca
            .issue_unchecked(&LeafTemplate::workload(&id("agent"), None, peer_for, now))
            .unwrap();
        let leaf = CertificateDer::from(caller.certificate_der().to_vec());
        let peer = PeerIdentity::from_validated_leaf(&leaf).unwrap();
        let snapshot = tls.trust_snapshot();
        let vouching = Vouching::new(vec![leaf], snapshot.digest, snapshot.next_anchor_expiry);
        (tls, peer, vouching, clock)
    }

    #[test]
    fn max_connection_age_jitter_respects_ceiling_bounds_and_spreads() {
        assert_eq!(jittered_max_age(Duration::ZERO), Duration::ZERO);
        assert_eq!(jittered_max_age(Duration::MAX), Duration::MAX);
        let configured = Duration::from_secs(3600);
        let floor = Duration::from_secs(3240);
        let mut distinct = std::collections::BTreeSet::new();
        for _ in 0..256 {
            let sample = jittered_max_age(configured);
            assert!(
                sample >= floor && sample <= configured,
                "jittered age {sample:?} outside [{floor:?}, {configured:?}]"
            );
            distinct.insert(sample);
        }
        assert!(
            distinct.len() > 1,
            "jitter must spread connections across multiple reconnect times"
        );
    }

    const LONG: Duration = Duration::from_secs(24 * 3600);
    const HOUR: Duration = Duration::from_secs(3600);

    #[tokio::test]
    async fn a_healthy_connection_is_refused_nothing_until_it_is_being_cut() {
        let (tls, peer, vouching, _clock) = connection_rig(HOUR, LONG);
        let state = ConnState::new();
        assert_eq!(refusal(&tls, &peer, &vouching, &state), None);
        state.abort();
        assert_eq!(
            refusal(&tls, &peer, &vouching, &state),
            Some(StatusCode::SERVICE_UNAVAILABLE)
        );
    }

    #[tokio::test]
    async fn an_expired_caller_is_told_401_whether_or_not_the_connection_is_already_being_cut() {
        // The supervisor aborts the connection when it notices the lapse,
        // which can be before the request that is refused arrives.
        let (tls, peer, vouching, clock) = connection_rig(HOUR, LONG);
        clock.advance(HOUR * 2);
        let state = ConnState::new();
        assert_eq!(
            refusal(&tls, &peer, &vouching, &state),
            Some(StatusCode::UNAUTHORIZED)
        );
        state.abort();
        assert_eq!(
            refusal(&tls, &peer, &vouching, &state),
            Some(StatusCode::UNAUTHORIZED)
        );
    }

    #[tokio::test]
    async fn a_listener_whose_own_certificate_ended_answers_503_first() {
        let (tls, peer, vouching, clock) = connection_rig(HOUR, HOUR);
        clock.advance(HOUR * 2);
        let state = ConnState::new();
        state.abort();
        assert_eq!(
            refusal(&tls, &peer, &vouching, &state),
            Some(StatusCode::SERVICE_UNAVAILABLE)
        );
    }

    fn lifetime() -> Lifetime {
        Lifetime {
            idle_timeout: Duration::from_secs(60),
            first_request_timeout: Duration::from_secs(10),
            max_age: Duration::from_secs(3600),
            request_timeout: Duration::from_secs(30),
            check_interval: Duration::from_secs(5),
        }
    }

    fn closes(verdict: &Verdict) -> Option<Reason> {
        match verdict {
            Verdict::Close { reason, .. } => Some(*reason),
            Verdict::Wait(_) => None,
        }
    }

    #[tokio::test]
    async fn a_connection_that_has_sent_no_request_is_closed_at_the_first_request_deadline() {
        let state = ConnState::new();
        let at = |secs: u64| state.epoch + Duration::from_secs(secs);
        assert!(closes(&lifetime().verdict(&state, None, at(9))).is_none());
        assert!(matches!(
            lifetime().verdict(&state, None, at(10)),
            Verdict::Close {
                reason: Reason::NoFirstRequest,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn a_connection_with_a_request_in_flight_is_never_idle_and_one_without_is_idle_in_time() {
        let state = ConnState::new();
        let at = |secs: u64| state.epoch + Duration::from_secs(secs);
        let request = state.begin();
        // Long past both the first-request and the idle limit.
        assert!(closes(&lifetime().verdict(&state, None, at(300))).is_none());
        drop(request);
        // Dropping `InFlight` must refresh `last_activity` before releasing the
        // in-flight count (`NTG-SWARM-048`), even when time elapsed since `begin`.
        assert_eq!(state.in_flight.load(Ordering::Acquire), 0);
        let dropped_at = state.last_activity.load(Ordering::Acquire);
        tokio::time::sleep(Duration::from_millis(20)).await;
        let second = state.begin();
        tokio::time::sleep(Duration::from_millis(25)).await;
        drop(second);
        assert!(
            state.last_activity.load(Ordering::Acquire) > dropped_at,
            "InFlight::drop must advance last_activity on completion"
        );
        // The idle clock starts when the response ends, which is now.
        assert!(closes(&lifetime().verdict(&state, None, at(30))).is_none());
        assert!(matches!(
            lifetime().verdict(&state, None, at(61)),
            Verdict::Close {
                reason: Reason::Idle,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn the_age_limit_and_lapsed_credentials_close_a_busy_connection() {
        let state = ConnState::new();
        let at = |secs: u64| state.epoch + Duration::from_secs(secs);
        let _request = state.begin();
        assert!(matches!(
            lifetime().verdict(&state, None, at(3600)),
            Verdict::Close {
                reason: Reason::TooOld,
                ..
            }
        ));
        // Credentials with time left are rechecked no later than the check
        // interval, and at their end exactly when that comes sooner.
        let Verdict::Wait(Some(wake)) =
            lifetime().verdict(&state, Some(Duration::from_secs(3)), at(100))
        else {
            panic!("expected to wait");
        };
        assert_eq!(wake, at(103));
        let Verdict::Wait(Some(wake)) =
            lifetime().verdict(&state, Some(Duration::from_secs(3000)), at(100))
        else {
            panic!("expected to wait");
        };
        assert_eq!(wake, at(105));
        assert!(matches!(
            lifetime().verdict(&state, Some(Duration::ZERO), at(100)),
            Verdict::Close {
                reason: Reason::CredentialsLapsed,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn a_limit_too_large_to_add_to_the_clock_is_no_limit() {
        let state = ConnState::new();
        let forever = Lifetime {
            idle_timeout: Duration::MAX,
            first_request_timeout: Duration::MAX,
            max_age: Duration::MAX,
            ..lifetime()
        };
        let verdict = forever.verdict(&state, None, state.epoch + Duration::from_secs(1_000_000));
        assert!(matches!(verdict, Verdict::Wait(None)));
    }

    #[tokio::test]
    async fn a_limit_of_zero_closes_a_connection_at_once() {
        let state = ConnState::new();
        let none = Lifetime {
            first_request_timeout: Duration::ZERO,
            ..lifetime()
        };
        assert!(closes(&none.verdict(&state, None, state.epoch)).is_some());
    }

    #[tokio::test]
    async fn credentials_that_lapse_while_a_connection_drains_cut_its_handlers() {
        let state = ConnState::new();
        let at = |secs: u64| state.epoch + Duration::from_secs(secs);
        // Closing because it is too old: the drain may last request_timeout.
        let hard = Some(at(30));
        // Credentials with time left are rechecked within the check interval
        // during the drain, and at their end exactly when that comes sooner.
        assert_eq!(
            lifetime().draining(hard, Some(Duration::from_secs(3000)), at(0)),
            Drain::Wait(Some(at(5)))
        );
        assert_eq!(
            lifetime().draining(hard, Some(Duration::from_secs(2)), at(0)),
            Drain::Wait(Some(at(2)))
        );
        // The hard deadline still wins when it is sooner.
        assert_eq!(
            lifetime().draining(hard, Some(Duration::from_secs(3000)), at(28)),
            Drain::Wait(Some(at(30)))
        );
        // A connection with nothing to lapse keeps its drain deadline.
        assert_eq!(lifetime().draining(hard, None, at(0)), Drain::Wait(hard));
        // A lapse during the drain cuts the handlers and shortens the drain
        // to the close grace, never lengthening it.
        assert_eq!(
            lifetime().draining(hard, Some(Duration::ZERO), at(2)),
            Drain::Cut {
                hard: Some(at(2) + CLOSE_GRACE)
            }
        );
        assert_eq!(
            lifetime().draining(hard, Some(Duration::ZERO), at(29)),
            Drain::Cut { hard }
        );
        // A drain with no limit gains one at the lapse.
        assert_eq!(
            lifetime().draining(None, Some(Duration::ZERO), at(2)),
            Drain::Cut {
                hard: Some(at(2) + CLOSE_GRACE)
            }
        );
    }

    #[test]
    fn the_earliest_of_two_deadlines_treats_none_as_no_deadline() {
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        assert_eq!(earliest(Some(now), Some(later)), Some(now));
        assert_eq!(earliest(None, Some(later)), Some(later));
        assert_eq!(earliest(Some(now), None), Some(now));
        assert_eq!(earliest(None, None), None);
    }
}
