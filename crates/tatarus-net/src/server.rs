//! The HTTP server every service runs: mutual TLS in front, HTTP/1.1 or
//! HTTP/2 behind it, and a limit on everything a peer controls.

use std::convert::Infallible;
use std::error::Error as StdError;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{Either, Full};
use hyper::body::{Body, Incoming};
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::graceful::{GracefulShutdown, Watcher};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

use crate::body::empty_response;
use crate::peer::PeerIdentity;
use crate::tls::{Lapse, Protocol, ServerTls, server_protocol};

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

/// The error type a response body may fail with.
pub type BoxError = Box<dyn StdError + Send + Sync>;

/// The body of a response this server writes: the handler's own, or the
/// short one sent when the handler ran out of time.
pub type ResponseBody<B> = Either<B, Full<Bytes>>;

/// The limits a listener places on its peers.
///
/// Each one bounds something a peer controls. A value of zero for a size or a
/// count refuses everything, which is the safe reading of a mistake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerLimits {
    /// How long a peer has to finish the TLS handshake.
    pub tls_handshake_timeout: Duration,
    /// How long an HTTP/1.1 peer has to send a complete request head.
    pub header_read_timeout: Duration,
    /// The largest request head, in bytes: the request line and all headers
    /// in HTTP/1.1, the header list in HTTP/2.
    pub max_header_bytes: usize,
    /// How many connections are served at once. A connection beyond this is
    /// closed as soon as it is accepted, before any handshake.
    pub max_connections: usize,
    /// How many requests one HTTP/2 connection may have in flight.
    pub max_concurrent_streams: u32,
    /// How long a handler has to produce a response head. A handler that
    /// takes longer is dropped and the peer receives `503`. The body of a
    /// response that is already under way is not covered.
    pub request_timeout: Duration,
    /// How long connections may finish their work after shutdown is
    /// requested, before those that remain are closed.
    pub shutdown_grace: Duration,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            tls_handshake_timeout: Duration::from_secs(5),
            header_read_timeout: Duration::from_secs(10),
            max_header_bytes: 32 * 1024,
            max_connections: 1024,
            max_concurrent_streams: 100,
            request_timeout: Duration::from_secs(60),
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

/// The set of connections a listener is serving.
pub(crate) struct Connections {
    permits: Arc<Semaphore>,
    graceful: GracefulShutdown,
    tasks: JoinSet<()>,
}

/// The right to serve one connection.
pub(crate) struct Admission {
    /// Held for the life of the connection; dropping it frees the slot.
    pub(crate) permit: OwnedSemaphorePermit,
    /// Tells the connection when shutdown begins.
    pub(crate) watcher: Watcher,
}

impl Connections {
    pub(crate) fn new(max_connections: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(max_connections.min(Semaphore::MAX_PERMITS))),
            graceful: GracefulShutdown::new(),
            tasks: JoinSet::new(),
        }
    }

    /// A slot for one more connection, or `None` when the listener is full.
    pub(crate) fn admit(&self) -> Option<Admission> {
        let permit = self.permits.clone().try_acquire_owned().ok()?;
        Some(Admission {
            permit,
            watcher: self.graceful.watcher(),
        })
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
            graceful,
            mut tasks,
        } = self;
        let drained = async {
            graceful.shutdown().await;
            while tasks.join_next().await.is_some() {}
        };
        let finished = tokio::time::timeout(grace, drained).await.is_ok();
        let connections_cut_off = if finished { 0 } else { tasks.len() };
        // Aborts whatever is still running and waits until it is gone.
        tasks.shutdown().await;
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

fn http2_builder(limits: &ServerLimits) -> http2::Builder<TokioExecutor> {
    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .max_header_list_size(u32::try_from(limits.max_header_bytes).unwrap_or(u32::MAX))
        .max_concurrent_streams(limits.max_concurrent_streams)
        .keep_alive_interval(HTTP2_KEEP_ALIVE_INTERVAL)
        .keep_alive_timeout(HTTP2_KEEP_ALIVE_TIMEOUT);
    builder
}

/// Runs a handler under the per-request timeout.
pub(crate) async fn respond_within<Fut, B>(
    timeout: Duration,
    response: Fut,
) -> Result<Response<ResponseBody<B>>, Infallible>
where
    Fut: Future<Output = Response<B>>,
{
    Ok(match tokio::time::timeout(timeout, response).await {
        Ok(response) => response.map(Either::Left),
        Err(_elapsed) => {
            tracing::warn!("a handler exceeded the request timeout");
            empty_response(StatusCode::SERVICE_UNAVAILABLE).map(Either::Right)
        }
    })
}

/// Serves HTTP over mutual TLS until `shutdown` resolves, then drains.
///
/// Each accepted connection goes through the TLS handshake of `tls` first. A
/// peer that fails it, or does not finish in time, is closed without having
/// been served a byte. The handler receives each request together with the
/// identity the peer proved in that handshake; there is no path to the
/// handler that bypasses it.
///
/// Authentication is not a one-time event. A request is handed to the handler
/// only while this listener's own certificate and the one the peer proved are
/// both inside their validity period, judged by the clock of the identity
/// source. A peer whose certificate has expired gets `401`, and a listener
/// whose own certificate has expired answers `503` (Architecture
/// specification, "Identity and trust", identity rule 7). The connection is
/// not closed by this check, so a peer that reconnects meets the full
/// handshake again.
///
/// The handler returns a response and cannot fail: a service turns its own
/// errors into refusals. The server does not strip headers by itself, because
/// which product headers a route reads is the route's knowledge; a handler
/// calls [`strip_untrusted_headers`](crate::headers::strip_untrusted_headers)
/// before it reads anything else.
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
    let mut connections = Connections::new(limits.max_connections);
    let mut shutdown = pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            () = connections.reap() => {}
            accepted = listener.accept() => match accepted {
                Ok((tcp, remote)) => {
                    let Some(admission) = connections.admit() else {
                        tracing::warn!(%remote, "connection limit reached; connection refused");
                        continue;
                    };
                    connections.spawn(connection(
                        tcp,
                        remote,
                        tls.clone(),
                        limits,
                        handler.clone(),
                        admission,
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

/// Serves one connection from handshake to close.
async fn connection<H, Fut, B>(
    tcp: TcpStream,
    remote: SocketAddr,
    tls: ServerTls,
    limits: ServerLimits,
    handler: H,
    admission: Admission,
) where
    H: Fn(Request<Incoming>, Arc<PeerIdentity>) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    let Admission {
        permit: _permit,
        watcher,
    } = admission;
    // Responses are written whole; waiting to coalesce them only adds delay.
    // Failing to set the option changes nothing about correctness.
    if let Err(error) = tcp.set_nodelay(true) {
        tracing::debug!(%error, "could not disable Nagle's algorithm");
    }

    let handshake = tokio::time::timeout(limits.tls_handshake_timeout, tls.accept(tcp)).await;
    let (stream, peer) = match handshake {
        Ok(Ok(accepted)) => accepted,
        Ok(Err(error)) => {
            tracing::info!(%remote, error = ?error, "TLS handshake refused");
            return;
        }
        Err(_elapsed) => {
            tracing::info!(%remote, "TLS handshake timed out");
            return;
        }
    };
    let protocol = server_protocol(&stream);
    let peer = Arc::new(peer);
    let caller = peer.spiffe_id().clone();
    let service = service_fn(move |request| {
        // The handshake authenticated this connection once. Each request is
        // served only while that authentication still holds, and the handler
        // is not even called otherwise.
        let admitted = match tls.lapse(&peer) {
            Some(Lapse::OwnCertificate) => Err(StatusCode::SERVICE_UNAVAILABLE),
            Some(Lapse::PeerCertificate) => Err(StatusCode::UNAUTHORIZED),
            None => Ok(handler(request, peer.clone())),
        };
        async move {
            match admitted {
                Ok(response) => respond_within(limits.request_timeout, response).await,
                Err(status) => Ok(empty_response(status).map(Either::Right)),
            }
        }
    });
    let io = TokioIo::new(stream);
    let served = match protocol {
        Protocol::Http1 => {
            watcher
                .watch(http1_builder(&limits).serve_connection(io, service))
                .await
        }
        Protocol::Http2 => {
            watcher
                .watch(http2_builder(&limits).serve_connection(io, service))
                .await
        }
    };
    if let Err(error) = served {
        tracing::debug!(%remote, %caller, %error, "connection ended with an error");
    }
}
