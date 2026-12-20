//! The explicit forward proxy the agent is pointed at.
//!
//! The agent container's `HTTPS_PROXY` and `HTTP_PROXY` name this listener,
//! which binds loopback only: the pod shares one network namespace, so
//! `127.0.0.1:<listen_port>` is reachable from the agent and from nothing
//! outside the pod. Two request shapes are served, `CONNECT host:port` for a
//! TLS tunnel and a plain request to an absolute `http://` URI; the agent's
//! TLS is never terminated.
//!
//! Every connection takes the same path and stops at the first refusal.
//!
//! 1. A permit from the connection cap, or `503` before a byte is read.
//! 2. A bounded, strictly parsed head, or `400`.
//! 3. The compiled allowlist ([`EgressVerdict`]), or `403` with nothing
//!    consulted and nothing connected.
//! 4. The [`Authority`]: `Deny` is `403`; an error or a timeout is `503`.
//!    Neither connects anything.
//! 5. Name resolution and a guard on the result: an address in loopback,
//!    private, link-local, multicast or unspecified space is refused with
//!    `403` unless the rule marks the destination internal, so a name whose
//!    records the destination's owner controls cannot aim the sidecar at the
//!    pod network or the node.
//! 6. A connection, with a timeout, and the relay, with an idle limit and a
//!    lifetime.
//! 7. For as long as the stream is open, the same question again. A client
//!    cannot present anything new in the middle of a stream, and the proxy
//!    does not look inside a tunnel, so the proxy puts the same
//!    [`EgressRequest`] to the same [`Authority`] every
//!    [`ProxyLimits::reauthorize_interval`] (60 seconds by default), with the
//!    same authority timeout. `Allow` lets the stream run on. `Deny`, an
//!    error or a late answer cuts it at once: the sockets are dropped, nothing
//!    more moves in either direction and no status is written. Errors deny
//!    here as they do at step 4. This covers a `CONNECT` tunnel for its whole
//!    life and a plain request from its head to the end of its response, so
//!    a response that streams for a long time is covered too.
//!
//! The interval starts with each question. If setup takes that long, the
//! proxy waits for another decision before opening the tunnel or forwarding
//! the request. During relay only one question is outstanding at a time.
//! A slow answer that consumes the interval leaves only the minimum pause
//! before the next question. Bytes relayed before a cut are not recalled.
//!
//! Each connection ends in exactly one [`DecisionRecord`] handed to the
//! [`Recorder`], whatever step it stopped at. The record counts the questions
//! of step 7, and a stream that step 7 cut ends in
//! [`Outcome::ReauthorizationDenied`] or [`Outcome::ReauthorizationUnavailable`].
//! Each of those questions is also one `tracing` event at `debug` level, with
//! the host and the decision, on the target `tatarus_sidecar::reauthorization`;
//! nothing is logged at `info` for them, because the record is the log.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout, timeout_at};

use crate::authority::{Authority, AuthorityError, Decision, EgressRequest, RequestKind};
use crate::head::{Head, HeadError, HeadLimits, Target, read_head};
use crate::netfilter::{EgressRule, EgressVerdict};
use crate::recorder::{DecisionRecord, Outcome, Recorder};

pub use crate::head::{MAX_HEADERS, MAX_HOST_BYTES};

/// The default cap on connections served at once.
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;

/// The default time between two questions to the authority about a stream
/// that is still open.
pub const DEFAULT_REAUTHORIZE_INTERVAL: Duration = Duration::from_secs(60);

/// The shortest pause the proxy leaves between two such questions, whatever
/// [`ProxyLimits::reauthorize_interval`] says, so that a zero built directly
/// cannot make a stream ask without stopping. The configuration refuses far
/// more than this.
const MIN_REAUTHORIZE_PAUSE: Duration = Duration::from_millis(1);

/// The size of the buffer each relay direction reads into.
const RELAY_BUFFER: usize = 16 * 1024;

/// How many resolved addresses are tried before the destination counts as
/// unreachable.
const MAX_CONNECT_ATTEMPTS: usize = 4;

/// How long a refusal written before anything is read may take to go out.
const REFUSAL_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// How long the accept loop pauses after `accept` fails, so a transient
/// error does not spin.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// The limits a proxy applies. Every one bounds something the agent or the
/// destination controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyLimits {
    /// Connections served at once. The next one gets `503` and is closed.
    pub max_connections: usize,
    /// The whole life of one connection, head to close.
    pub connection_lifetime: Duration,
    /// How long a relay may carry no byte in either direction.
    pub idle_timeout: Duration,
    /// How long the authority has to answer.
    pub authority_timeout: Duration,
    /// Time between the starts of consecutive authority checks. The initial
    /// check precedes connection setup. A check due during setup must finish
    /// before relay. Each check has its own [`authority_timeout`](Self::authority_timeout).
    /// A refusal, an error or a late answer cuts the stream. The configuration
    /// refuses less than [`MIN_REAUTHORIZE_INTERVAL_MS`](crate::MIN_REAUTHORIZE_INTERVAL_MS)
    /// milliseconds and more than
    /// [`MAX_REAUTHORIZE_INTERVAL_MS`](crate::MAX_REAUTHORIZE_INTERVAL_MS). A
    /// value built directly is used as given, down to one millisecond, which
    /// is for tests.
    pub reauthorize_interval: Duration,
    /// How long resolving and connecting to the destination may take, all
    /// addresses together.
    pub connect_timeout: Duration,
    /// How long connections that are still open at shutdown may finish.
    pub shutdown_grace: Duration,
    /// Limits on the request head.
    pub head: HeadLimits,
}

impl Default for ProxyLimits {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_CONNECTIONS,
            connection_lifetime: Duration::from_secs(60 * 60),
            idle_timeout: Duration::from_secs(5 * 60),
            authority_timeout: Duration::from_secs(2),
            reauthorize_interval: DEFAULT_REAUTHORIZE_INTERVAL,
            connect_timeout: Duration::from_secs(10),
            shutdown_grace: Duration::from_secs(10),
            head: HeadLimits::default(),
        }
    }
}

/// What [`Proxy::serve`] reports when it returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ShutdownReport {
    /// Connections that were still open when the grace period ended and
    /// were cut.
    pub connections_cut_off: usize,
}

/// The proxy: rules, authority, recorder and limits.
#[derive(Debug)]
pub struct Proxy<A, R> {
    rules: Vec<EgressRule>,
    authority: A,
    recorder: R,
    agent_uid: u32,
    limits: ProxyLimits,
    connections: Arc<Semaphore>,
}

/// Why the destination was not connected after the authority allowed it.
enum ConnectFailure {
    /// Resolution failed, or the name has no address.
    Resolve(String),
    /// Every address is one the proxy may not reach.
    AddressRefused,
    /// No address accepted the connection within the timeout.
    Connect(String),
}

/// What a connection reached, kept outside the cancellable work so that a
/// lifetime timeout still produces a record.
struct Progress {
    request: Option<EgressRequest>,
    responded: Option<u16>,
    relaying_response: bool,
    bytes_up: u64,
    bytes_down: u64,
}

impl<A: Authority, R: Recorder> Proxy<A, R> {
    /// A proxy that admits destinations in `rules`, asks `authority` about
    /// each, records to `recorder` and names `agent_uid` in every request.
    #[must_use]
    pub fn new(
        rules: Vec<EgressRule>,
        authority: A,
        recorder: R,
        agent_uid: u32,
        limits: ProxyLimits,
    ) -> Self {
        Self {
            connections: Arc::new(Semaphore::new(limits.max_connections)),
            rules,
            authority,
            recorder,
            agent_uid,
            limits,
        }
    }

    /// The recorder, for callers that hold one by reference through the
    /// proxy.
    #[must_use]
    pub fn recorder(&self) -> &R {
        &self.recorder
    }

    /// The limits in force.
    #[must_use]
    pub fn limits(&self) -> &ProxyLimits {
        &self.limits
    }

    /// Binds the proxy's listener on IPv4 loopback at `port`. `0` picks an
    /// ephemeral port, for tests.
    ///
    /// # Errors
    /// The operating system's error when the port cannot be bound.
    pub async fn bind_loopback(port: u16) -> io::Result<TcpListener> {
        TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).await
    }

    /// Serves `listener` until `shutdown` resolves, then lets open connections
    /// finish for the grace period and cuts the rest.
    ///
    /// A connection from an address that is not loopback is closed unread:
    /// the listener binds loopback, so one can only mean the listener was
    /// bound elsewhere, and the proxy does not serve the network.
    pub async fn serve<S>(self: Arc<Self>, listener: TcpListener, shutdown: S) -> ShutdownReport
    where
        S: Future<Output = ()>,
    {
        let listen_port = listener.local_addr().ok().map(|addr| addr.port());
        let mut tasks: JoinSet<()> = JoinSet::new();
        let mut shutdown = pin!(shutdown);
        let (interrupt, _) = watch::channel(());
        loop {
            tokio::select! {
                biased;
                () = &mut shutdown => break,
                Some(_finished) = tasks.join_next(), if !tasks.is_empty() => {}
                accepted = listener.accept() => match accepted {
                    Ok((stream, peer)) => {
                        if !peer.ip().is_loopback() {
                            tracing::warn!(%peer, "connection from a non-loopback address closed");
                            continue;
                        }
                        let proxy = Arc::clone(&self);
                        let permit = Arc::clone(&self.connections).try_acquire_owned().ok();
                        tasks.spawn(proxy.connection(
                            stream,
                            permit,
                            interrupt.subscribe(),
                            listen_port,
                        ));
                    }
                    Err(error) => {
                        tracing::warn!(%error, "accepting a connection failed");
                        sleep(ACCEPT_BACKOFF).await;
                    }
                },
            }
        }
        drop(listener);
        let draining = async { while tasks.join_next().await.is_some() {} };
        match timeout(self.limits.shutdown_grace, draining).await {
            Ok(()) => ShutdownReport::default(),
            Err(_elapsed) => {
                let connections_cut_off = tasks.len();
                // Cancel the I/O, then wait for each recorder before returning.
                interrupt.send_replace(());
                while tasks.join_next().await.is_some() {}
                ShutdownReport {
                    connections_cut_off,
                }
            }
        }
    }

    /// Keep recording outside the cancellable work, including at shutdown.
    async fn connection(
        self: Arc<Self>,
        mut stream: TcpStream,
        permit: Option<OwnedSemaphorePermit>,
        mut interrupt: watch::Receiver<()>,
        listen_port: Option<u16>,
    ) {
        let mut progress = Progress {
            request: None,
            responded: None,
            relaying_response: false,
            bytes_up: 0,
            bytes_down: 0,
        };
        // Counted outside `progress`, which the relay borrows whole, and
        // outside the cancellable work, so that a lifetime or a shutdown that
        // drops the relay still leaves the count for the record.
        let reasked = AtomicU64::new(0);
        let outcome = tokio::select! {
            biased;
            _ = interrupt.changed() => Outcome::Interrupted,
            outcome = self.handle(&mut stream, &mut progress, &reasked, permit, listen_port) => outcome,
        };
        let _shutdown = timeout(REFUSAL_WRITE_TIMEOUT, stream.shutdown()).await;
        self.recorder.record(DecisionRecord {
            request: progress.request,
            outcome,
            status: progress.responded,
            bytes_up: progress.bytes_up,
            bytes_down: progress.bytes_down,
            reauthorizations: reasked.load(Ordering::Relaxed),
        });
    }

    async fn handle(
        &self,
        stream: &mut TcpStream,
        progress: &mut Progress,
        reasked: &AtomicU64,
        permit: Option<OwnedSemaphorePermit>,
        listen_port: Option<u16>,
    ) -> Outcome {
        let Some(_permit) = permit else {
            // Read nothing when the connection cap is reached.
            if timeout(REFUSAL_WRITE_TIMEOUT, write_response(stream, 503))
                .await
                .is_ok_and(|written| written.is_ok())
            {
                progress.responded = Some(503);
            }
            return Outcome::Overloaded;
        };
        match timeout(
            self.limits.connection_lifetime,
            self.run(stream, progress, reasked, listen_port),
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(_elapsed) => {
                if progress.responded.is_none() && !progress.relaying_response {
                    let status = if progress.request.is_none() { 408 } else { 504 };
                    if timeout(REFUSAL_WRITE_TIMEOUT, write_response(stream, status))
                        .await
                        .is_ok_and(|written| written.is_ok())
                    {
                        progress.responded = Some(status);
                    }
                }
                Outcome::TimedOut
            }
        }
    }

    /// The decision path. Writes the response to the agent itself and
    /// returns what to record; `progress` and `reasked` keep what was reached
    /// so a cancellation still records it.
    async fn run(
        &self,
        stream: &mut TcpStream,
        progress: &mut Progress,
        reasked: &AtomicU64,
        listen_port: Option<u16>,
    ) -> Outcome {
        let (head, head_rest) = match read_head(stream, &self.limits.head).await {
            Ok(read) => read,
            Err(error) => return self.refuse_malformed(stream, progress, error).await,
        };
        let head = match crate::head::parse_head(&head, &self.limits.head) {
            Ok(head) => head,
            Err(error) => return self.refuse_malformed(stream, progress, error).await,
        };
        let request = EgressRequest {
            host: head.target.host().to_owned(),
            port: head.target.port(),
            kind: match head.target {
                Target::Connect { .. } => RequestKind::Connect,
                Target::Absolute { .. } => RequestKind::Http {
                    method: head.method.clone(),
                },
            },
            agent_uid: self.agent_uid,
        };
        progress.request = Some(request.clone());

        // 3. The compiled allowlist. Nothing is consulted and nothing is
        // connected for a destination outside it.
        if EgressVerdict::check(&self.rules, &request.host, request.port) == EgressVerdict::Deny {
            progress.responded = respond(stream, 403).await;
            return Outcome::DeniedByRules;
        }
        // The verdict was Allow, so a rule matches; without one the
        // destination is treated as external, the stricter reading.
        let internal = EgressRule::find(&self.rules, &request.host, request.port)
            .is_some_and(EgressRule::internal);

        // 4. The authority. An error or a late answer is an outage, not a
        // refusal, and connects nothing either way.
        let mut asked_at = Instant::now();
        match self.ask(&request, asked_at).await {
            Ok(Decision::Allow) => {}
            Ok(Decision::Deny { reason }) => {
                progress.responded = respond(stream, 403).await;
                return Outcome::DeniedByAuthority { reason };
            }
            Err(error) => {
                progress.responded = respond(stream, 503).await;
                return Outcome::AuthorityUnavailable {
                    detail: error.to_string(),
                };
            }
        }

        // 5 and 6. Resolve, guard, connect.
        let mut upstream = match self
            .connect(&request.host, request.port, internal, listen_port)
            .await
        {
            Ok(upstream) => upstream,
            Err(ConnectFailure::AddressRefused) => {
                progress.responded = respond(stream, 403).await;
                return Outcome::AddressRefused;
            }
            Err(ConnectFailure::Resolve(detail) | ConnectFailure::Connect(detail)) => {
                progress.responded = respond(stream, 502).await;
                return Outcome::UpstreamUnreachable { detail };
            }
        };

        // The first answer, resolution and connection all use time from
        // the first interval. Finish an overdue check before sending a 200
        // or forwarding any part of the agent's request.
        let interval = self.limits.reauthorize_interval.max(MIN_REAUTHORIZE_PAUSE);
        if asked_at.elapsed() >= interval {
            asked_at = Instant::now();
            if let Some(cut) = self.recheck(&request, reasked, asked_at).await {
                drop(upstream);
                let status = if matches!(cut, Outcome::ReauthorizationDenied { .. }) {
                    403
                } else {
                    503
                };
                progress.responded = respond(stream, status).await;
                return cut;
            }
        }

        // 7. The stream is open. Whatever it is doing, a blocked read or a
        // blocked write included, the question asked again at the interval
        // wins as soon as it ends the stream, and dropping the exchange
        // stops it at its next await.
        let idle = self.limits.idle_timeout;
        let exchange = async {
            match &head.target {
                Target::Connect { .. } => {
                    match timeout(idle, write_response(stream, 200)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => return Outcome::Allowed,
                        Err(_elapsed) => return Outcome::TimedOut,
                    }
                    progress.responded = Some(200);
                    if !head_rest.is_empty() {
                        match timeout(idle, upstream.write_all(&head_rest)).await {
                            Ok(Ok(())) => {}
                            Ok(Err(_)) => return Outcome::Allowed,
                            Err(_elapsed) => return Outcome::TimedOut,
                        }
                        progress.bytes_up =
                            progress.bytes_up.saturating_add(len_u64(head_rest.len()));
                    }
                    self.relay(stream, &mut upstream, progress).await
                }
                Target::Absolute { .. } => {
                    self.forward_plain(stream, &mut upstream, &head, head_rest, progress)
                        .await
                }
            }
        };
        tokio::select! {
            biased;
            cut = self.reauthorize(&request, reasked, asked_at, interval) => cut,
            outcome = exchange => outcome,
        }
    }

    /// A ready future can win the timeout poll after its deadline. Check
    /// completion time as well, both at admission and on an open stream.
    async fn ask(
        &self,
        request: &EgressRequest,
        started: Instant,
    ) -> Result<Decision, AuthorityError> {
        let deadline = started
            .checked_add(self.limits.authority_timeout)
            .ok_or(AuthorityError::Timeout)?;
        let answer = timeout_at(deadline, self.authority.authorize(request))
            .await
            .map_err(|_| AuthorityError::Timeout)?;
        if Instant::now() >= deadline {
            return Err(AuthorityError::Timeout);
        }
        answer
    }

    /// Count only completed questions, including a refusal or outage.
    async fn recheck(
        &self,
        request: &EgressRequest,
        reasked: &AtomicU64,
        asked_at: Instant,
    ) -> Option<Outcome> {
        let answer = self.ask(request, asked_at).await;
        let count = reasked.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        let (decision, cut) = match answer {
            Ok(Decision::Allow) => ("allow", None),
            Ok(Decision::Deny { reason }) => {
                ("deny", Some(Outcome::ReauthorizationDenied { reason }))
            }
            Err(error) => (
                "unavailable",
                Some(Outcome::ReauthorizationUnavailable {
                    detail: error.to_string(),
                }),
            ),
        };
        tracing::debug!(
            target: "tatarus_sidecar::reauthorization",
            host = request.host.as_str(),
            port = request.port,
            decision,
            reauthorizations = count,
            "open stream put to the authority again"
        );
        cut
    }

    /// Charge the time spent waiting for an answer to the interval. Start
    /// each interval at the actual question, so a delay never causes a burst.
    async fn reauthorize(
        &self,
        request: &EgressRequest,
        reasked: &AtomicU64,
        mut asked_at: Instant,
        interval: Duration,
    ) -> Outcome {
        loop {
            let remaining = interval.saturating_sub(asked_at.elapsed());
            sleep(remaining.max(MIN_REAUTHORIZE_PAUSE)).await;
            asked_at = Instant::now();
            if let Some(cut) = self.recheck(request, reasked, asked_at).await {
                return cut;
            }
        }
    }

    async fn refuse_malformed(
        &self,
        stream: &mut TcpStream,
        progress: &mut Progress,
        error: HeadError,
    ) -> Outcome {
        progress.responded = respond(stream, error.status()).await;
        Outcome::Malformed {
            detail: error.detail().to_owned(),
        }
    }

    /// Resolves `host` and connects to the first eligible address.
    async fn connect(
        &self,
        host: &str,
        port: u16,
        internal: bool,
        listen_port: Option<u16>,
    ) -> Result<TcpStream, ConnectFailure> {
        let deadline = Instant::now()
            .checked_add(self.limits.connect_timeout)
            .ok_or_else(|| ConnectFailure::Connect("deadline overflow".to_owned()))?;
        let resolved = timeout_at(deadline, tokio::net::lookup_host((host, port))).await;
        let addresses: Vec<SocketAddr> = match resolved {
            Ok(Ok(addresses)) => addresses.collect(),
            Ok(Err(error)) => return Err(ConnectFailure::Resolve(error.to_string())),
            Err(_elapsed) => {
                return Err(ConnectFailure::Resolve(
                    "resolution did not finish in time".to_owned(),
                ));
            }
        };
        if addresses.is_empty() {
            return Err(ConnectFailure::Resolve(
                "the name has no address".to_owned(),
            ));
        }
        let allow_loopback = is_localhost_domain(host);
        let eligible: Vec<SocketAddr> = addresses
            .into_iter()
            .filter(|address| {
                // Never allow the proxy to connect back to its own listener (`R2-L3`),
                // including IPv4-mapped IPv6 loopback addresses (`::ffff:127.0.0.1`).
                if is_self_loop(*address, listen_port) {
                    return false;
                }
                if internal {
                    is_allowed_internal(address.ip(), allow_loopback)
                } else {
                    is_public(address.ip())
                }
            })
            .take(MAX_CONNECT_ATTEMPTS)
            .collect();
        if eligible.is_empty() {
            return Err(ConnectFailure::AddressRefused);
        }
        let mut last = String::from("no address was tried");
        for address in eligible {
            match timeout_at(deadline, TcpStream::connect(address)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(error)) => last = error.to_string(),
                Err(_elapsed) => {
                    return Err(ConnectFailure::Connect(
                        "connecting did not finish in time".to_owned(),
                    ));
                }
            }
        }
        Err(ConnectFailure::Connect(last))
    }

    /// Relays bytes both ways until both sides have closed, either side
    /// fails, or nothing has moved for the idle limit.
    async fn relay(
        &self,
        client: &mut TcpStream,
        upstream: &mut TcpStream,
        progress: &mut Progress,
    ) -> Outcome {
        let (mut client_read, mut client_write) = client.split();
        let (mut upstream_read, mut upstream_write) = upstream.split();
        let started = Instant::now();
        let activity = AtomicU64::new(0);
        let pumps = async {
            let up = pump(
                &mut client_read,
                &mut upstream_write,
                &activity,
                started,
                &mut progress.bytes_up,
            );
            let down = pump(
                &mut upstream_read,
                &mut client_write,
                &activity,
                started,
                &mut progress.bytes_down,
            );
            tokio::join!(up, down)
        };
        tokio::select! {
            _ended = pumps => Outcome::Allowed,
            () = idle_watchdog(&activity, started, self.limits.idle_timeout) => Outcome::TimedOut,
        }
    }

    /// Forwards one plain request: the head rebuilt from its parsed parts,
    /// the announced body, then the destination's response until it closes.
    async fn forward_plain(
        &self,
        client: &mut TcpStream,
        upstream: &mut TcpStream,
        head: &Head,
        head_rest: Vec<u8>,
        progress: &mut Progress,
    ) -> Outcome {
        let idle = self.limits.idle_timeout;
        let rebuilt = rebuild_head(head);
        match timeout(idle, upstream.write_all(&rebuilt)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                progress.responded = respond(client, 502).await;
                return Outcome::UpstreamUnreachable {
                    detail: "the destination closed before the request was written".to_owned(),
                };
            }
            Err(_elapsed) => {
                progress.responded = respond(client, 504).await;
                return Outcome::TimedOut;
            }
        }
        // The agent is answered by the destination from here on.
        progress.responded = None;

        let mut remaining = head.content_length.unwrap_or(0);
        let early = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(head_rest.len());
        if early > 0 {
            match timeout(
                idle,
                upstream.write_all(head_rest.get(..early).unwrap_or(&[])),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Outcome::Allowed,
                Err(_elapsed) => return Outcome::TimedOut,
            }
            remaining = remaining.saturating_sub(len_u64(early));
            progress.bytes_up = progress.bytes_up.saturating_add(len_u64(early));
        }
        let mut buffer = vec![0u8; RELAY_BUFFER];
        while remaining > 0 {
            let want = usize::try_from(remaining)
                .unwrap_or(usize::MAX)
                .min(buffer.len());
            let read =
                match timeout(idle, client.read(buffer.get_mut(..want).unwrap_or(&mut []))).await {
                    Ok(Ok(0)) | Ok(Err(_)) => return Outcome::Allowed,
                    Ok(Ok(read)) => read,
                    Err(_elapsed) => return Outcome::TimedOut,
                };
            match timeout(idle, upstream.write_all(buffer.get(..read).unwrap_or(&[]))).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Outcome::Allowed,
                Err(_elapsed) => return Outcome::TimedOut,
            }
            remaining = remaining.saturating_sub(len_u64(read));
            progress.bytes_up = progress.bytes_up.saturating_add(len_u64(read));
        }
        match timeout(idle, upstream.shutdown()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Outcome::Allowed,
            Err(_elapsed) => return Outcome::TimedOut,
        }

        loop {
            let read = match timeout(idle, upstream.read(&mut buffer)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(read)) => read,
                Ok(Err(_)) => return Outcome::Allowed,
                Err(_elapsed) => return Outcome::TimedOut,
            };
            // After the first write starts, a timeout may only close the
            // stream. A generated 504 would become part of the response body.
            progress.relaying_response = true;
            match timeout(idle, client.write_all(buffer.get(..read).unwrap_or(&[]))).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Outcome::Allowed,
                Err(_elapsed) => return Outcome::TimedOut,
            }
            progress.bytes_down = progress.bytes_down.saturating_add(len_u64(read));
        }
        Outcome::Allowed
    }
}

/// Copies from `reader` to `writer` until the reader ends, then half-closes
/// the writer. Notes each byte moved in `activity` and `counter`.
async fn pump<Rd, Wr>(
    reader: &mut Rd,
    writer: &mut Wr,
    activity: &AtomicU64,
    started: Instant,
    counter: &mut u64,
) -> io::Result<()>
where
    Rd: AsyncRead + Unpin,
    Wr: AsyncWrite + Unpin,
{
    let mut buffer = vec![0u8; RELAY_BUFFER];
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            return writer.shutdown().await;
        }
        writer.write_all(buffer.get(..read).unwrap_or(&[])).await?;
        *counter = counter.saturating_add(len_u64(read));
        activity.store(elapsed_millis(started), Ordering::Relaxed);
    }
}

/// Resolves once `idle` has passed with no activity.
async fn idle_watchdog(activity: &AtomicU64, started: Instant, idle: Duration) {
    loop {
        let last = Duration::from_millis(activity.load(Ordering::Relaxed));
        let since = started.elapsed().saturating_sub(last);
        if since >= idle {
            return;
        }
        sleep(idle.saturating_sub(since)).await;
    }
}

fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn len_u64(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

/// Rebuilds the head of a plain request in origin form for the destination:
/// the parsed method and path, a `Host` from the parsed target, the
/// forwardable headers, the parsed `Content-Length`, and `Connection:
/// close`. Nothing the parser did not understand is in it.
fn rebuild_head(head: &Head) -> Vec<u8> {
    let (host, port, path) = match &head.target {
        Target::Absolute { host, port, path } => (host.as_str(), *port, path.as_str()),
        // Not reached: plain forwarding is only entered for an absolute
        // target. A `CONNECT` head is given an empty path on purpose.
        Target::Connect { host, port } => (host.as_str(), *port, "/"),
    };
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(head.method.as_bytes());
    out.extend_from_slice(b" ");
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(host.as_bytes());
    if port != 80 {
        out.extend_from_slice(format!(":{port}").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    for (name, value) in head.forwardable_headers() {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if let Some(length) = head.content_length {
        out.extend_from_slice(format!("Content-Length: {length}\r\n").as_bytes());
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out
}

/// Writes a bodiless response within [`REFUSAL_WRITE_TIMEOUT`] and returns the
/// status if it went out (`R2-M3`).
async fn respond(stream: &mut TcpStream, status: u16) -> Option<u16> {
    timeout(REFUSAL_WRITE_TIMEOUT, write_response(stream, status))
        .await
        .ok()
        .and_then(Result::ok)
        .map(|()| status)
}

/// Writes a bodiless HTTP/1.1 response with a fixed reason phrase.
async fn write_response<W: AsyncWrite + Unpin>(stream: &mut W, status: u16) -> io::Result<()> {
    let reason = match status {
        200 => "Connection Established",
        400 => "Bad Request",
        403 => "Forbidden",
        408 => "Request Timeout",
        411 => "Length Required",
        413 => "Content Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    };
    let head = if status == 200 {
        format!("HTTP/1.1 {status} {reason}\r\nProxy-Agent: tatarus-sidecar\r\n\r\n")
    } else {
        format!(
            "HTTP/1.1 {status} {reason}\r\nProxy-Agent: tatarus-sidecar\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    };
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await
}

fn is_self_loop(address: SocketAddr, listen_port: Option<u16>) -> bool {
    listen_port.is_some_and(|self_port| {
        address.ip().to_canonical().is_loopback() && address.port() == self_port
    })
}

/// Whether `host` names the RFC 6761 `localhost` domain (`localhost` or
/// `*.localhost`, with or without a trailing dot), the only domain for which
/// an `internal: true` rule may connect to a loopback address.
///
/// Shared with [`crate::spec`], whose `R2-L3` self-loop guard asks the same
/// question at spec-parse time, so the spec-time refusal and this
/// connect-time loopback decision cannot drift apart.
#[must_use]
pub(crate) fn is_localhost_domain(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    trimmed.eq_ignore_ascii_case("localhost")
        || trimmed
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.eq_ignore_ascii_case("localhost"))
}

/// Whether an address is eligible when the matching rule marks the destination
/// `internal: true`.
///
/// Cluster-internal private/CGNAT/ULA addresses and public addresses are
/// allowed, and loopback is allowed only when `allow_loopback` is true
/// (`localhost`). Cloud instance-metadata endpoints (`169.254.0.0/16`,
/// `100.100.100.200`, `fd00:ec2::254`), link-local, unspecified, multicast,
/// broadcast, reserved, and IPv4-embedding transition prefixes remain
/// unconditionally refused to block DNS-rebinding SSRF.
#[must_use]
pub fn is_allowed_internal(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_allowed_internal_v4(v4, allow_loopback),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_allowed_internal_v4(v4, allow_loopback),
            None => is_allowed_internal_v6(v6, allow_loopback),
        },
    }
}

fn is_allowed_internal_v4(ip: Ipv4Addr, allow_loopback: bool) -> bool {
    if is_public_v4(ip) {
        return true;
    }
    if ip.is_loopback() {
        return allow_loopback;
    }
    if ip.is_private() {
        return true;
    }
    let [a, b, c, d] = ip.octets();
    // Shared/CGNAT space (100.64.0.0/10) is used for cluster pod CIDRs, except
    // Alibaba Cloud's IMDS endpoint (100.100.100.200).
    a == 100 && (b & 0xc0) == 64 && [a, b, c, d] != [100, 100, 100, 200]
}

fn is_allowed_internal_v6(ip: Ipv6Addr, allow_loopback: bool) -> bool {
    if is_public_v6(ip) {
        return true;
    }
    if ip.is_loopback() {
        return allow_loopback;
    }
    let segments = ip.segments();
    let first = segments.first().copied().unwrap_or(0);
    // Unique-local unicast (fc00::/7), except AWS EC2 IPv6 IMDS (fd00:ec2::254).
    (first & 0xfe00) == 0xfc00 && segments != [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
}

/// Whether an address is one the proxy may connect to without the rule
/// marking the destination internal: not loopback, not private, not
/// link-local, not multicast, not unspecified, not a documentation or
/// benchmarking range, and for IPv6 strictly global unicast (`2000::/3`)
/// excluding special-purpose prefixes. A v4-mapped v6 address is judged as
/// its v4 address.
#[must_use]
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public_v4(v4),
            None => is_public_v6(v6),
        },
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        // "This network" (0.0.0.0/8).
        || a == 0
        // Shared address space (100.64.0.0/10), carrier-grade NAT.
        || (a == 100 && (b & 0xc0) == 64)
        // Benchmarking (198.18.0.0/15).
        || (a == 198 && (b & 0xfe) == 18)
        // Reserved (240.0.0.0/4).
        || a >= 240
        // IETF protocol assignments (192.0.0.0/24).
        || [a, b, c] == [192, 0, 0]
        // Deprecated 6to4 relay anycast (192.88.99.0/24, RFC 7526).
        || [a, b, c] == [192, 88, 99])
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    let first = segments.first().copied().unwrap_or(0);
    let second = segments.get(1).copied().unwrap_or(0);
    // Only IANA Global Unicast (2000::/3) can be public IPv6; this excludes
    // unspecified, loopback, ::/8, 64:ff9b::/96, 100::/64, ULA (fc00::/7),
    // link-local (fe80::/10), deprecated site-local (fec0::/10), SRv6
    // (5f00::/16), and multicast (ff00::/8).
    if (first & 0xe000) != 0x2000 {
        return false;
    }
    !(
        // IETF Protocol Assignments (2001::/23), including Teredo (2001::/32),
        // Benchmarking (2001:2::/48), ORCHID (2001:10::/28), and ORCHIDv2 (2001:20::/28).
        (first == 0x2001 && (second & 0xfe00) == 0x0000)
        // Documentation (2001:db8::/32, RFC 3849).
        || (first == 0x2001 && second == 0x0db8)
        // 6to4 (2002::/16), which embeds an unscreened IPv4 address.
        || first == 0x2002
        // Documentation (3fff::/20, RFC 9637: 3fff:0000:: through 3fff:0fff::).
        || (first == 0x3fff && (second & 0xf000) == 0x0000)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_address_guard() {
        let refused = [
            "127.0.0.1",
            "127.255.255.254",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "0.1.2.3",
            "100.64.0.1",
            "100.127.255.255",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "240.0.0.1",
            "192.0.2.1",
            "::1",
            "::",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "192.0.0.8",
            "192.88.99.1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::1",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "3fff::1",
            "3fff:0fff::1",
            "fec0::1",
            "100::1",
            "5f00::1",
        ];
        for text in refused {
            let ip: IpAddr = text.parse().unwrap();
            assert!(!is_public(ip), "{text} must be refused");
        }
        let allowed = [
            "93.184.216.34",
            "8.8.8.8",
            "100.128.0.1",
            "2606:4700::1111",
            "2001:4860:4860::8888",
            "3fff:1000::1",
        ];
        for text in allowed {
            let ip: IpAddr = text.parse().unwrap();
            assert!(is_public(ip), "{text} must be allowed");
        }
    }

    #[test]
    fn internal_address_guard_blocks_imds_and_non_localhost_loopback() {
        assert!(is_localhost_domain("localhost"));
        assert!(is_localhost_domain("LOCALHOST."));
        assert!(is_localhost_domain("api.localhost"));
        assert!(!is_localhost_domain("registry.internal.example"));
        assert!(!is_localhost_domain("notlocalhost"));

        // Unconditionally refused even on `internal: true` (including `localhost`).
        for always_refused in [
            "0.0.0.0",
            "0.1.2.3",
            "169.254.169.254",
            "169.254.170.2",
            "100.100.100.200",
            "224.0.0.1",
            "255.255.255.255",
            "240.0.0.1",
            "::",
            "fe80::1",
            "fd00:ec2::254",
            "ff02::1",
            "::ffff:169.254.169.254",
            "::ffff:100.100.100.200",
            "64:ff9b::a9fe:a9fe",
            "2001::1",
            "2002:a9fe:a9fe::1",
        ] {
            let ip: IpAddr = always_refused.parse().unwrap();
            assert!(
                !is_allowed_internal(ip, false) && !is_allowed_internal(ip, true),
                "{always_refused} must be unconditionally refused"
            );
        }

        // Loopback is allowed only when the domain is `localhost` (blocking DNS rebinding).
        for loopback in ["127.0.0.1", "127.0.0.53", "::1", "::ffff:127.0.0.1"] {
            let ip: IpAddr = loopback.parse().unwrap();
            assert!(
                !is_allowed_internal(ip, false),
                "{loopback} must be refused for non-localhost internal domains"
            );
            assert!(
                is_allowed_internal(ip, true),
                "{loopback} must be allowed for localhost internal rules"
            );
        }

        // Cluster-internal private/CGNAT/ULA and public addresses are allowed on internal rules.
        for cluster_ip in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "fd12::1",
            "93.184.216.34",
        ] {
            let ip: IpAddr = cluster_ip.parse().unwrap();
            assert!(
                is_allowed_internal(ip, false),
                "{cluster_ip} must be allowed for internal rules"
            );
        }
    }

    #[test]
    fn rebuilt_head_carries_only_parsed_parts() {
        let head = crate::head::parse_head(
            b"POST http://echo.example:8080/p?x=1 HTTP/1.1\r\nHost: evil.example\r\nProxy-Authorization: secret\r\nConnection: keep-alive, X-Hop\r\nX-Hop: gone\r\nX-Keep: kept\r\nContent-Length: 2\r\n\r\n",
            &HeadLimits::default(),
        )
        .unwrap();
        let rebuilt = String::from_utf8(rebuild_head(&head)).unwrap();
        assert_eq!(
            rebuilt,
            "POST /p?x=1 HTTP/1.1\r\nHost: echo.example:8080\r\nx-keep: kept\r\nContent-Length: 2\r\nConnection: close\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn responses_have_fixed_shape() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        write_response(&mut server, 403).await.unwrap();
        drop(server);
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(
            got,
            b"HTTP/1.1 403 Forbidden\r\nProxy-Agent: tatarus-sidecar\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn connect_refuses_loopback_self_loop_to_own_listen_port() {
        struct AllowAll;
        impl Authority for AllowAll {
            async fn authorize(
                &self,
                _request: &EgressRequest,
            ) -> Result<Decision, AuthorityError> {
                Ok(Decision::Allow)
            }
        }
        struct DropRecorder;
        impl Recorder for DropRecorder {
            fn record(&self, _record: DecisionRecord) {}
        }

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let own_port = listener.local_addr().unwrap().port();
        let proxy = Proxy::new(
            vec![EgressRule::new("localhost".to_owned(), None).with_internal(true)],
            AllowAll,
            DropRecorder,
            20001,
            ProxyLimits::default(),
        );
        // Connecting to localhost on own_port must be refused with AddressRefused,
        // even when an internal localhost wildcard-port rule is active (`R2-L3`).
        let result = proxy
            .connect("localhost", own_port, true, Some(own_port))
            .await;
        assert!(matches!(result, Err(ConnectFailure::AddressRefused)));
        // IPv4-mapped IPv6 loopback (`::ffff:127.0.0.1`) must also trigger self-loop refusal.
        let v4_mapped_loopback =
            SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), own_port);
        assert!(is_self_loop(v4_mapped_loopback, Some(own_port)));
        assert!(!is_self_loop(
            SocketAddr::new(
                IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
                own_port.wrapping_add(1)
            ),
            Some(own_port),
        ));
        // Connecting to a different loopback port remains allowed.
        let other = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let other_port = other.local_addr().unwrap().port();
        assert!(
            proxy
                .connect("localhost", other_port, true, Some(own_port))
                .await
                .is_ok()
        );
    }
}
