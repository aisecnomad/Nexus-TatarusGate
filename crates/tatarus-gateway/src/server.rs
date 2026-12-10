//! The gateway's listener: mutual TLS through `tatarus-net`, a pinned Envoy
//! identity, and HTTP/2 through `hyper`.
//!
//! `tatarus_net::server_config` checks the client certificate chain against
//! the trust bundle and the allowed trust domains. The gateway then compares
//! the client's SPIFFE ID with the one Envoy identity it serves, and closes
//! the connection before reading a byte of HTTP/2 from any other peer. A
//! connection also ends when the peer's certificate expires.

use std::convert::Infallible;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tatarus_core::SpiffeId;
use tatarus_net::ServerTls;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use crate::service::Gateway;

/// Listener limits.
#[derive(Debug, Clone)]
pub struct ServeOptions {
    /// The only client SPIFFE ID served: the Envoy that calls the gateway.
    pub envoy_identity: SpiffeId,
    /// Longest a TLS handshake may take.
    pub handshake_timeout: Duration,
    /// Most connections held at once; more are closed on accept.
    pub max_connections: usize,
    /// Most concurrent HTTP/2 streams per connection.
    pub max_concurrent_streams: u32,
    /// Largest HTTP/2 header list accepted, in bytes.
    pub max_header_list_size: u32,
    /// How long open connections get to finish after shutdown starts.
    pub drain_timeout: Duration,
}

/// What the listener did, for the operator and for tests.
#[derive(Debug, Default)]
pub struct ServeCounters {
    /// Connections whose TLS handshake completed with the pinned Envoy.
    pub accepted: AtomicU64,
    /// Connections closed because the client identity was not Envoy's.
    pub refused_identity: AtomicU64,
    /// Connections whose TLS handshake failed or timed out.
    pub handshake_failures: AtomicU64,
    /// Connections closed because the listener was at capacity.
    pub over_capacity: AtomicU64,
}

impl ServeCounters {
    /// Reads one counter.
    #[must_use]
    pub fn get(counter: &AtomicU64) -> u64 {
        counter.load(Ordering::Relaxed)
    }
}

/// Serves `gateway` on `listener` until `shutdown` resolves, then lets open
/// connections finish for up to [`ServeOptions::drain_timeout`].
pub async fn serve(
    listener: TcpListener,
    tls: Arc<ServerTls>,
    gateway: Arc<Gateway>,
    options: ServeOptions,
    counters: Arc<ServeCounters>,
    shutdown: impl Future<Output = ()>,
) {
    let options = Arc::new(options);
    let capacity = Arc::new(Semaphore::new(options.max_connections));
    let (stop, stopping) = watch::channel(false);
    let mut connections = JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        while connections.try_join_next().is_some() {}
        tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => {
                let Ok((tcp, _)) = accepted else {
                    // Out of file descriptors or similar: back off briefly.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let Ok(permit) = Arc::clone(&capacity).try_acquire_owned() else {
                    counters.over_capacity.fetch_add(1, Ordering::Relaxed);
                    drop(tcp);
                    continue;
                };
                tcp.set_nodelay(true).unwrap_or_default();
                let tls = Arc::clone(&tls);
                let gateway = Arc::clone(&gateway);
                let options = Arc::clone(&options);
                let counters = Arc::clone(&counters);
                let stopping = stopping.clone();
                connections.spawn(async move {
                    connection(tcp, &tls, gateway, &options, &counters, stopping).await;
                    drop(permit);
                });
            }
        }
    }
    stop.send(true).unwrap_or_default();
    drop(listener);
    let drained = tokio::time::timeout(options.drain_timeout, async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        connections.shutdown().await;
    }
}

async fn connection(
    tcp: tokio::net::TcpStream,
    tls: &ServerTls,
    gateway: Arc<Gateway>,
    options: &ServeOptions,
    counters: &ServeCounters,
    mut stopping: watch::Receiver<bool>,
) {
    let handshake = tokio::time::timeout(options.handshake_timeout, tls.accept(tcp)).await;
    let Ok(Ok((stream, peer))) = handshake else {
        counters.handshake_failures.fetch_add(1, Ordering::Relaxed);
        return;
    };
    if peer.spiffe_id() != &options.envoy_identity {
        counters.refused_identity.fetch_add(1, Ordering::Relaxed);
        return;
    }
    counters.accepted.fetch_add(1, Ordering::Relaxed);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let not_after_ms = u64::try_from(peer.not_after().as_millis()).unwrap_or(0);
    let lifetime = Duration::from_millis(not_after_ms.saturating_sub(now_ms));

    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .max_concurrent_streams(options.max_concurrent_streams)
        .max_header_list_size(options.max_header_list_size)
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(10));
    let service = service_fn(move |request| {
        let gateway = Arc::clone(&gateway);
        async move { Ok::<_, Infallible>(gateway.handle(request).await) }
    });
    let conn = builder.serve_connection(TokioIo::new(stream), service);
    tokio::pin!(conn);
    let expiry = tokio::time::sleep(lifetime);
    tokio::pin!(expiry);
    let mut draining = false;
    loop {
        tokio::select! {
            result = conn.as_mut() => {
                result.unwrap_or_default();
                return;
            }
            () = &mut expiry, if !draining => {
                draining = true;
                conn.as_mut().graceful_shutdown();
            }
            changed = stopping.changed(), if !draining => {
                if changed.is_err() || *stopping.borrow() {
                    draining = true;
                    conn.as_mut().graceful_shutdown();
                }
            }
        }
    }
}
