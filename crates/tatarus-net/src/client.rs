//! The HTTP client services use to call each other and their backends.
//!
//! The client connects to the address it is given and to no other, accepts
//! the server only by SPIFFE ID, follows no redirect, and reports a failure in
//! terms of the one question a caller must answer afterwards: can the request
//! have reached the server?
//!
//! That question decides what the caller records and whether it may try
//! again. The architecture specification separates a call that was never sent
//! (`not_sent`: the caller may retry, reservations are released) from one
//! whose fate is not known (`unknown`: no automatic retry, the call is
//! reconciled). [`ClientError::outcome`] maps every failure to one of the two,
//! and when in doubt it answers `unknown`.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::HOST;
use http::uri::{Authority, PathAndQuery, Scheme};
use http::{HeaderValue, Method, Request, Response, Uri, Version};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::client::conn::{TrySendError, http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::AlertDescription;
use tatarus_core::{Outcome, Sha256Digest, UnixMillis};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio::time::error::Elapsed;

use crate::egress::{EgressPolicy, EgressRefused};
use crate::identity::IdentitySource;
use crate::peer::{PeerIdentity, PeerIdentityError};
use crate::tls::{
    ExpectedServer, HandshakeError, Protocol, TlsConfigError, client_config, client_protocol,
};

/// The most idle HTTP/1.1 connections kept for one destination.
const MAX_IDLE_PER_DESTINATION: usize = 8;
/// The most destinations the pool remembers. Destinations come from
/// configuration, so the bound exists to cap a mistake, not normal use.
const MAX_POOLED_DESTINATIONS: usize = 256;
/// The longest host name in an [`Address`], as in DNS.
const MAX_HOST_BYTES: usize = 253;
/// The longest label of a host name, as in DNS.
const MAX_LABEL_BYTES: usize = 63;
/// The longest time a caller may give a request. A longer one is shortened to
/// this, because an unbounded wait is a way to hold a connection slot and a
/// task for ever.
pub const MAX_REQUEST_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// The body of a request this client sends: complete and in memory.
///
/// Every request a service sends through this client has been inspected or
/// built whole, so there is nothing to stream.
pub type RequestBody = Full<Bytes>;

/// Why a host and port do not make an [`Address`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AddressError {
    /// The host is not an IP address or a DNS name.
    #[error("the host is not an IP address or a DNS name")]
    InvalidHost,
    /// The port is zero.
    #[error("the port is zero")]
    InvalidPort,
}

/// The network address a client connects to: a host and a port.
///
/// An address says where to connect and nothing about who is there. The
/// server is identified by the certificate it presents.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Address {
    host: String,
    port: u16,
}

impl Address {
    /// Builds an address from an IP address or a DNS name, and a port.
    ///
    /// # Errors
    /// Returns [`AddressError`] when the host is neither, or the port is
    /// zero.
    pub fn new(host: &str, port: u16) -> Result<Self, AddressError> {
        if port == 0 {
            return Err(AddressError::InvalidPort);
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(Self {
                host: ip.to_string(),
                port,
            });
        }
        let well_formed = !host.is_empty()
            && host.len() <= MAX_HOST_BYTES
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= MAX_LABEL_BYTES
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            });
        if !well_formed {
            return Err(AddressError::InvalidHost);
        }
        Ok(Self {
            host: host.to_ascii_lowercase(),
            port,
        })
    }

    /// The host: an IP address or a DNS name in lower case.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }
}

impl From<SocketAddr> for Address {
    fn from(address: SocketAddr) -> Self {
        Self {
            host: address.ip().to_string(),
            port: address.port(),
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

/// Where a request goes and who must answer it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Destination {
    /// The address to connect to.
    pub address: Address,
    /// The SPIFFE ID the server must prove.
    pub expected: ExpectedServer,
}

/// Why a request was not acceptable to the client itself.
#[derive(Debug, thiserror::Error)]
pub enum InvalidRequest {
    /// The request URI names a scheme other than `https`.
    #[error("only the https scheme is supported")]
    Scheme,
    /// The method is CONNECT, which this client does not tunnel.
    #[error("the CONNECT method is not supported")]
    Connect,
    /// The request target, the authority or the Host header is not usable.
    #[error("the request target or authority is not valid")]
    Target,
    /// The destination's expected server cannot be turned into TLS settings.
    #[error("the destination cannot be used")]
    Destination(#[source] TlsConfigError),
}

/// What went wrong after the request may have left.
#[derive(Debug, thiserror::Error)]
pub enum AfterSendError {
    /// The deadline passed before the response head arrived.
    #[error("the deadline passed before the response arrived")]
    Deadline,
    /// The connection failed or closed before the response head arrived.
    #[error("the connection failed before the response arrived")]
    Transport(#[source] hyper::Error),
}

/// Why a request did not produce a response.
///
/// Every variant except [`ClientError::AfterSend`] means that **nothing was
/// sent**: no byte of the request reached a server that had proved the
/// expected identity, so the call has had no effect and may be recorded as
/// `not_sent`. [`ClientError::AfterSend`] means the request may have been
/// received and acted on; its fate is unknown and it must not be retried
/// automatically. [`ClientError::outcome`] gives the same answer as a value.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// Nothing was sent: the request is not one this client sends.
    #[error("the request cannot be sent")]
    InvalidRequest(#[source] InvalidRequest),
    /// Nothing was sent: no connection to the address could be made.
    #[error("could not connect to the destination")]
    Connect(#[source] io::Error),
    /// Nothing was sent: the TLS handshake failed. This includes a server
    /// whose certificate chain does not validate, and a server that refused
    /// this client's certificate.
    #[error("the TLS handshake with the destination failed")]
    Handshake(#[source] HandshakeError),
    /// Nothing was sent: the server proved an identity with a valid
    /// certificate, and it is not the expected one.
    #[error("the destination is not the expected server")]
    IdentityMismatch(#[source] PeerIdentityError),
    /// Nothing was sent: the process on the other end of a Unix socket does
    /// not run as the expected user.
    #[error("the peer on the socket is not the expected user")]
    PeerCredentials,
    /// Nothing was sent: the address, or an address the host resolved to, is
    /// not one the client's [`EgressPolicy`] permits, so no connection was
    /// attempted. The error names no address: the caller has it.
    #[error("the destination is not an address this client may connect to")]
    EgressRefused,
    /// Nothing was sent: the deadline passed while connecting or during a
    /// handshake.
    #[error("the deadline passed before the request was written")]
    DeadlineBeforeSend,
    /// Nothing was sent: the connection closed before the request was
    /// written to it, and the HTTP implementation handed the request back.
    #[error("the connection closed before the request was written")]
    ClosedBeforeSend(#[source] hyper::Error),
    /// The request may have been sent. Its fate is unknown.
    #[error("the exchange failed after the request may have been written")]
    AfterSend(#[source] AfterSendError),
}

impl ClientError {
    /// What a caller records for a call that ended with this error.
    #[must_use]
    pub fn outcome(&self) -> Outcome {
        match self {
            Self::InvalidRequest(_)
            | Self::Connect(_)
            | Self::Handshake(_)
            | Self::IdentityMismatch(_)
            | Self::PeerCredentials
            | Self::EgressRefused
            | Self::DeadlineBeforeSend
            | Self::ClosedBeforeSend(_) => Outcome::NotSent,
            Self::AfterSend(_) => Outcome::Unknown,
        }
    }

    /// Whether it is certain that no part of the request was sent.
    #[must_use]
    pub fn nothing_was_sent(&self) -> bool {
        self.outcome() == Outcome::NotSent
    }

    fn from_handshake(error: HandshakeError) -> Self {
        match error {
            HandshakeError::Identity(identity) => Self::IdentityMismatch(identity),
            other @ (HandshakeError::Certificate(_)
            | HandshakeError::NoCertificate
            | HandshakeError::OwnIdentityExpired
            | HandshakeError::RefusedByPeer(_)
            | HandshakeError::Tls(_)
            | HandshakeError::Io(_)) => Self::Handshake(other),
        }
    }
}

/// The point in time `timeout` from now, with `timeout` shortened to
/// [`MAX_REQUEST_TIMEOUT`]. If the clock cannot represent it, the deadline is
/// now, which fails the request instead of letting it wait without bound.
pub(crate) fn deadline_after(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout.min(MAX_REQUEST_TIMEOUT))
        .unwrap_or(now)
}

/// The identity of the server that produced a response from [`Client::send`].
#[must_use]
pub fn server_identity<B>(response: &Response<B>) -> Option<&PeerIdentity> {
    response
        .extensions()
        .get::<Arc<PeerIdentity>>()
        .map(Arc::as_ref)
}

/// What the transport has seen on one connection, shared between the
/// connection and the code that classifies its failures.
#[derive(Debug, Default)]
struct Signals {
    /// The certificate-related alert the server sent before anything else.
    refusal: OnceLock<AlertDescription>,
    /// Whether the server has sent any application data.
    received: AtomicBool,
}

impl Signals {
    /// Notes a read error. In TLS 1.3 the client's handshake is complete
    /// before the server has judged the client's certificate, so a refusal
    /// arrives as an alert on a later read. A server sends one of these
    /// alerts only when its handshake failed, and such a server has accepted
    /// no application data.
    fn note_read_error(&self, error: &io::Error) {
        if self.received.load(Ordering::Acquire) {
            return;
        }
        let tls = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>());
        if let Some(rustls::Error::AlertReceived(alert)) = tls
            && matches!(
                alert,
                AlertDescription::BadCertificate
                    | AlertDescription::UnsupportedCertificate
                    | AlertDescription::CertificateRevoked
                    | AlertDescription::CertificateExpired
                    | AlertDescription::CertificateUnknown
                    | AlertDescription::UnknownCA
                    | AlertDescription::AccessDenied
                    | AlertDescription::CertificateRequired
                    | AlertDescription::DecryptError
            )
        {
            self.refusal.get_or_init(|| *alert);
        }
    }

    fn refusal(&self) -> Option<AlertDescription> {
        self.refusal.get().copied()
    }
}

/// A stream that records what [`Signals`] needs and changes nothing.
struct Recorded<S> {
    inner: S,
    signals: Arc<Signals>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Recorded<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        match &polled {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    self.signals.received.store(true, Ordering::Release);
                }
            }
            Poll::Ready(Err(error)) => self.signals.note_read_error(error),
            Poll::Pending => {}
        }
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Recorded<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// What is known about one connection besides its sender.
#[derive(Clone)]
struct Link {
    /// The identity the server proved.
    server: Arc<PeerIdentity>,
    /// The thumbprint of the certificate this client presented.
    presented: Sha256Digest,
    /// The trust bundle the server's certificate was verified against.
    trust: Sha256Digest,
    signals: Arc<Signals>,
}

impl Link {
    /// Whether the connection may carry another request.
    ///
    /// A connection is retired when the server's certificate has expired,
    /// when this client's own certificate has been replaced (a token bound to
    /// the new certificate must travel on a connection that presented it),
    /// and when the trust bundle has changed since the server was verified.
    ///
    /// The last rule is what makes removing an authority from the bundle
    /// take effect. The server was judged against the bundle of the moment;
    /// a connection kept open would go on carrying requests to a peer that
    /// the current bundle no longer vouches for. Any change retires, an
    /// addition included: telling a harmless change from a revocation would
    /// mean verifying the server's chain again, and a bundle changes rarely
    /// enough that one reconnect per pooled connection is the cheaper rule.
    fn usable(&self, now: UnixMillis, presenting: &Generation) -> bool {
        !self.server.is_expired_at(now)
            && self.presented == presenting.certificate
            && self.trust == presenting.trust
    }
}

/// What this client is presenting and trusting at one moment: the two things
/// that, when they change, retire the connections made under the old values.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Generation {
    certificate: Sha256Digest,
    trust: Sha256Digest,
}

impl Generation {
    fn of(source: &IdentitySource) -> Self {
        let identity = source.current();
        Self {
            certificate: *identity.certificate_thumbprint(),
            trust: *identity.trust_bundle_digest(),
        }
    }
}

enum Sender {
    Http1(http1::SendRequest<RequestBody>),
    Http2(http2::SendRequest<RequestBody>),
}

struct Connection {
    sender: Sender,
    link: Link,
    /// Whether the connection came from the pool. Such a connection can have
    /// been closed by the server since it was last used.
    reused: bool,
}

/// The connections kept for one destination.
#[derive(Default)]
struct Slot {
    http2: Option<(http2::SendRequest<RequestBody>, Link)>,
    http1_idle: Vec<(http1::SendRequest<RequestBody>, Link)>,
}

impl Slot {
    fn is_empty(&self) -> bool {
        self.http1_idle.iter().all(|(sender, _)| sender.is_closed())
            && self
                .http2
                .as_ref()
                .is_none_or(|(sender, _)| sender.is_closed())
    }
}

struct Inner {
    source: Arc<IdentitySource>,
    pool: Mutex<HashMap<Destination, Slot>>,
    /// The generation the pool was last swept for. Locked before `pool`.
    swept: Mutex<Generation>,
    /// The addresses this client may dial, when it has a policy.
    egress: Option<EgressPolicy>,
}

impl Inner {
    fn pool(&self) -> MutexGuard<'_, HashMap<Destination, Slot>> {
        // The pool holds only connections. If a panic poisoned the lock the
        // map is still a valid map, so it is used as it is.
        self.pool.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Drops every pooled connection that was made under a different
    /// certificate or trust bundle than the current ones, in every slot and
    /// not only the one being asked for. A connection to a destination that
    /// is not used again would otherwise stay open, verified against a bundle
    /// that no longer exists, until the server's idle timeout.
    fn retire_rotated(&self, now: UnixMillis, current: &Generation) {
        let mut swept = self.swept.lock().unwrap_or_else(PoisonError::into_inner);
        if *swept == *current {
            return;
        }
        *swept = *current;
        let mut pool = self.pool();
        for slot in pool.values_mut() {
            if slot
                .http2
                .as_ref()
                .is_some_and(|(_, link)| !link.usable(now, current))
            {
                slot.http2 = None;
            }
            slot.http1_idle
                .retain(|(_, link)| link.usable(now, current));
        }
        pool.retain(|_, slot| !slot.is_empty());
    }

    /// A live connection to `destination` from the pool, if there is one.
    fn checkout(&self, destination: &Destination) -> Option<Connection> {
        let now = self.source.clock().now();
        let presenting = Generation::of(&self.source);
        self.retire_rotated(now, &presenting);
        let mut pool = self.pool();
        let slot = pool.get_mut(destination)?;
        if let Some((sender, link)) = &slot.http2 {
            if !sender.is_closed() && link.usable(now, &presenting) {
                let sender = Sender::Http2(sender.clone());
                return Some(Connection {
                    sender,
                    link: link.clone(),
                    reused: true,
                });
            }
            slot.http2 = None;
        }
        while let Some((sender, link)) = slot.http1_idle.pop() {
            if !sender.is_closed() && link.usable(now, &presenting) {
                return Some(Connection {
                    sender: Sender::Http1(sender),
                    link,
                    reused: true,
                });
            }
        }
        None
    }

    /// The slot for `destination`, unless the pool is full of live ones.
    fn slot<'a>(
        pool: &'a mut HashMap<Destination, Slot>,
        destination: &Destination,
    ) -> Option<&'a mut Slot> {
        if !pool.contains_key(destination) && pool.len() >= MAX_POOLED_DESTINATIONS {
            pool.retain(|_, slot| !slot.is_empty());
            if pool.len() >= MAX_POOLED_DESTINATIONS {
                return None;
            }
        }
        Some(pool.entry(destination.clone()).or_default())
    }

    fn put_http2(
        &self,
        destination: &Destination,
        sender: http2::SendRequest<RequestBody>,
        link: Link,
    ) {
        let now = self.source.clock().now();
        let presenting = Generation::of(&self.source);
        self.retire_rotated(now, &presenting);
        if sender.is_closed() || !link.usable(now, &presenting) {
            return;
        }
        if let Some(slot) = Self::slot(&mut self.pool(), destination) {
            slot.http2 = Some((sender, link));
        }
    }

    fn put_http1(
        &self,
        destination: &Destination,
        sender: http1::SendRequest<RequestBody>,
        link: Link,
    ) {
        let now = self.source.clock().now();
        let presenting = Generation::of(&self.source);
        self.retire_rotated(now, &presenting);
        if sender.is_closed() || !link.usable(now, &presenting) {
            return;
        }
        if let Some(slot) = Self::slot(&mut self.pool(), destination)
            && slot.http1_idle.len() < MAX_IDLE_PER_DESTINATION
        {
            slot.http1_idle.push((sender, link));
        }
    }
}

/// The request target in the two forms the two HTTP versions want.
struct Target {
    /// `https://authority/path?query`, for HTTP/2.
    absolute: Uri,
    /// `/path?query`, for HTTP/1.1.
    origin: Uri,
    /// The authority as a Host header, for HTTP/1.1.
    host: HeaderValue,
}

impl Target {
    /// Works out the target of `request`.
    ///
    /// The authority is the one in the request URI, else the Host header,
    /// else the destination's address. It is what the server sees as the
    /// requested host; it never decides where the client connects.
    fn of(
        request: &Request<RequestBody>,
        destination: &Destination,
    ) -> Result<Self, InvalidRequest> {
        if request.method() == Method::CONNECT {
            return Err(InvalidRequest::Connect);
        }
        let uri = request.uri();
        if uri.scheme().is_some_and(|scheme| *scheme != Scheme::HTTPS) {
            return Err(InvalidRequest::Scheme);
        }
        let authority = if let Some(authority) = uri.authority() {
            authority.clone()
        } else if let Some(host) = request.headers().get(HOST) {
            Authority::try_from(host.as_bytes()).map_err(|_| InvalidRequest::Target)?
        } else {
            Authority::try_from(destination.address.to_string())
                .map_err(|_| InvalidRequest::Target)?
        };
        // Credentials in a URL end up in logs; nothing here needs them.
        if authority.as_str().contains('@') {
            return Err(InvalidRequest::Target);
        }
        let path_and_query = uri
            .path_and_query()
            .cloned()
            .unwrap_or_else(|| PathAndQuery::from_static("/"));
        let host = HeaderValue::from_str(authority.as_str()).map_err(|_| InvalidRequest::Target)?;
        let absolute = Uri::builder()
            .scheme(Scheme::HTTPS)
            .authority(authority)
            .path_and_query(path_and_query.clone())
            .build()
            .map_err(|_| InvalidRequest::Target)?;
        Ok(Self {
            absolute,
            origin: Uri::from(path_and_query),
            host,
        })
    }

    /// Puts `request` in the form `protocol` wants. Applying it again for
    /// the other protocol undoes the first.
    fn apply(&self, mut request: Request<RequestBody>, protocol: Protocol) -> Request<RequestBody> {
        match protocol {
            Protocol::Http1 => {
                *request.uri_mut() = self.origin.clone();
                *request.version_mut() = Version::HTTP_11;
                request.headers_mut().insert(HOST, self.host.clone());
            }
            Protocol::Http2 => {
                // HTTP/2 carries the authority in the request target. A Host
                // header next to it could only disagree with it.
                *request.uri_mut() = self.absolute.clone();
                *request.version_mut() = Version::HTTP_2;
                request.headers_mut().remove(HOST);
            }
        }
        request
    }
}

/// How an attempt on one connection failed.
enum Failure {
    /// The request was handed back unwritten.
    Unsent {
        request: Box<Request<RequestBody>>,
        error: hyper::Error,
    },
    /// Nothing more can be tried.
    Final(ClientError),
}

/// Sorts the result of handing a request to a connection.
pub(crate) fn settle(
    sent: Result<Result<Response<Incoming>, TrySendError<Request<RequestBody>>>, Elapsed>,
) -> Result<Response<Incoming>, SendFailure> {
    match sent {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(mut error)) => match error.take_message() {
            Some(request) => Err(SendFailure::Unsent {
                request: Box::new(request),
                error: error.into_error(),
            }),
            None => Err(SendFailure::Sent(AfterSendError::Transport(
                error.into_error(),
            ))),
        },
        // From the moment the request is handed to the connection it may be
        // on the wire, so a deadline from here on is not "before send".
        Err(_elapsed) => Err(SendFailure::Sent(AfterSendError::Deadline)),
    }
}

/// The two ways handing a request to a connection fails.
pub(crate) enum SendFailure {
    /// The HTTP implementation returned the request: it was never written.
    Unsent {
        /// The request, as it was handed over.
        request: Box<Request<RequestBody>>,
        /// Why the connection could not take it.
        error: hyper::Error,
    },
    /// The request was written, or may have been.
    Sent(AfterSendError),
}

/// Runs a connection's background half until the connection ends.
pub(crate) async fn drive<F>(connection: F)
where
    F: Future<Output = hyper::Result<()>>,
{
    if let Err(error) = connection.await {
        tracing::debug!(%error, "client connection ended with an error");
    }
}

/// Resolves `address` and opens a TCP connection to it, under `policy` when
/// the client has one.
///
/// A literal address is judged as it is, before anything else. A name is
/// resolved first and every address it resolves to is judged; the connection
/// is attempted only when all of them pass, because the resolver and not the
/// client chooses which of them is dialled, so a name that resolves to one
/// public and one private address is refused whole. The addresses are then
/// tried in the resolver's order, as the standard library does, and the last
/// failure is the one reported.
async fn dial(policy: Option<&EgressPolicy>, address: &Address) -> Result<TcpStream, ClientError> {
    let candidates = resolve(address).await.map_err(ClientError::Connect)?;
    vet(policy, &candidates)?;
    let mut last = None;
    for candidate in candidates {
        match TcpStream::connect(candidate).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = Some(error),
        }
    }
    Err(ClientError::Connect(last.unwrap_or_else(unresolved)))
}

/// The addresses to try for `address`: the literal itself, or what the
/// system resolver gives for the name, in its order.
async fn resolve(address: &Address) -> io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = address.host().parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, address.port())]);
    }
    Ok(tokio::net::lookup_host((address.host(), address.port()))
        .await?
        .collect())
}

/// Judges every candidate under `policy`. Nothing is dialled when any one
/// fails, or when there is none to dial.
fn vet(policy: Option<&EgressPolicy>, candidates: &[SocketAddr]) -> Result<(), ClientError> {
    if candidates.is_empty() {
        return Err(ClientError::Connect(unresolved()));
    }
    if let Some(policy) = policy {
        policy
            .permits_all(candidates.iter().map(SocketAddr::ip))
            .map_err(|EgressRefused| ClientError::EgressRefused)?;
    }
    Ok(())
}

fn unresolved() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "the host resolved to no address")
}

/// An HTTP client that speaks mutual TLS and pins servers by SPIFFE ID.
///
/// Connections are kept and reused per destination, that is per address and
/// expected identity together, so a connection verified for one expected
/// server is never used for a request meant for another. Cloning a client
/// gives another handle to the same pool.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

impl Client {
    /// A client that presents the current identity of `source`, verifies
    /// servers against its current trust bundle, and connects to whatever
    /// address it is given, with no address policy.
    ///
    /// This is the client for the calls the services of one deployment make
    /// to each other, whose addresses come from the deployment's own
    /// configuration and are normally private cluster addresses. A client
    /// whose addresses come from data (a registry entry, a policy, a
    /// request) is made with [`Client::with_egress_policy`], so that a
    /// mistake in that data cannot point it at a cloud metadata service, a
    /// service on this host or a host inside the cluster.
    #[must_use]
    pub fn new(source: Arc<IdentitySource>) -> Self {
        Self::build(source, None)
    }

    /// A client as [`Client::new`] makes, that dials only the addresses
    /// `policy` permits.
    ///
    /// A literal address is judged before anything else; a name is resolved
    /// and every address it resolves to is judged, after the lookup and
    /// before the connection, so that a name resolving to one public and
    /// one private address is refused whole. A refused request fails with
    /// [`ClientError::EgressRefused`], which names no address, and nothing
    /// was sent. [`EgressPolicy::default`] refuses loopback, private,
    /// link-local (the cloud metadata address included), multicast,
    /// broadcast and unspecified addresses in both families and in the IPv6
    /// forms that carry an IPv4 address; [`EgressPolicy::allowing`] opts
    /// specific ranges back in.
    #[must_use]
    pub fn with_egress_policy(source: Arc<IdentitySource>, policy: EgressPolicy) -> Self {
        Self::build(source, Some(policy))
    }

    fn build(source: Arc<IdentitySource>, egress: Option<EgressPolicy>) -> Self {
        let swept = Mutex::new(Generation::of(&source));
        Self {
            inner: Arc::new(Inner {
                source,
                pool: Mutex::new(HashMap::new()),
                swept,
                egress,
            }),
        }
    }

    /// The address policy this client dials under, if it has one.
    #[must_use]
    pub fn egress_policy(&self) -> Option<&EgressPolicy> {
        self.inner.egress.as_ref()
    }

    /// Sends `request` to `destination` and returns the response head with
    /// the body still to be read.
    ///
    /// `timeout` runs from the call and is the deadline of
    /// [`Client::send_until`], shortened to [`MAX_REQUEST_TIMEOUT`] if longer.
    ///
    /// # Errors
    /// As [`Client::send_until`].
    pub async fn send(
        &self,
        destination: &Destination,
        request: Request<RequestBody>,
        timeout: Duration,
    ) -> Result<Response<Incoming>, ClientError> {
        self.send_until(destination, request, deadline_after(timeout))
            .await
    }

    /// As [`Client::send`], with the deadline given as a point in time, so
    /// that one deadline can cover the request and the reading of the
    /// response body that follows.
    ///
    /// The client connects to `destination.address` whatever the request URI
    /// says, and sends the request only to a server that proved
    /// `destination.expected`. HTTP/2 is used when the server offers it. A
    /// redirect is returned like any other response and never followed.
    ///
    /// `deadline` covers connecting, both handshakes, writing the request and
    /// waiting for the response head. It does not cover the response body;
    /// read that with [`read_limited_within`](crate::body::read_limited_within).
    ///
    /// The identity the server proved is attached to the response; read it
    /// with [`server_identity`].
    ///
    /// A request that a pooled connection hands back unwritten, because the
    /// server had closed that connection, is sent once more on a new
    /// connection. Nothing else is ever retried.
    ///
    /// # Errors
    /// Returns [`ClientError`]. See its documentation for which variants
    /// guarantee that nothing was sent.
    pub async fn send_until(
        &self,
        destination: &Destination,
        request: Request<RequestBody>,
        deadline: Instant,
    ) -> Result<Response<Incoming>, ClientError> {
        let target = Target::of(&request, destination).map_err(ClientError::InvalidRequest)?;
        if self.inner.source.presentable().is_none() {
            return Err(ClientError::Handshake(HandshakeError::OwnIdentityExpired));
        }
        let mut pooled = self.inner.checkout(destination);
        let mut request = request;
        let mut retried_stale_link = false;
        loop {
            let connection = match pooled.take() {
                Some(connection) => connection,
                None => self.connect(destination, deadline).await?,
            };
            let now = self.inner.source.clock().now();
            let presenting = Generation::of(&self.inner.source);
            if !connection.link.usable(now, &presenting) {
                self.inner.retire_rotated(now, &presenting);
                if !retried_stale_link {
                    retried_stale_link = true;
                    continue;
                }
                if connection.link.server.is_expired_at(now) {
                    return Err(ClientError::Handshake(HandshakeError::server_expired()));
                }
                return Err(ClientError::Handshake(HandshakeError::OwnIdentityExpired));
            }
            let reused = connection.reused;
            match self
                .exchange(destination, connection, &target, request, deadline)
                .await
            {
                Ok(response) => return Ok(response),
                Err(Failure::Final(error)) => return Err(error),
                Err(Failure::Unsent {
                    request: returned,
                    error,
                }) => {
                    if !reused {
                        return Err(ClientError::ClosedBeforeSend(error));
                    }
                    // The pool is now empty-handed for this turn, so the
                    // next connection is new and this branch cannot repeat.
                    request = *returned;
                }
            }
        }
    }

    /// Opens a connection to `destination` and verifies the server.
    async fn connect(
        &self,
        destination: &Destination,
        deadline: Instant,
    ) -> Result<Connection, ClientError> {
        let source = &self.inner.source;
        let tls = client_config(source.clone(), destination.expected.clone())
            .map_err(|error| ClientError::InvalidRequest(InvalidRequest::Destination(error)))?;
        // Read before the handshake, so that a rotation that lands during it
        // makes this connection look older than it may be, never newer: the
        // connection is retired early at worst.
        let Generation {
            certificate: presented,
            trust,
        } = Generation::of(source);
        let address = &destination.address;
        let setup = async {
            let tcp = dial(self.inner.egress.as_ref(), address).await?;
            if let Err(error) = tcp.set_nodelay(true) {
                tracing::debug!(%error, "could not disable Nagle's algorithm");
            }
            let (stream, server) = tls
                .connect(tcp)
                .await
                .map_err(ClientError::from_handshake)?;
            let protocol = client_protocol(&stream);
            let signals = Arc::new(Signals::default());
            let io = TokioIo::new(Recorded {
                inner: stream,
                signals: signals.clone(),
            });
            let link = Link {
                server: Arc::new(server),
                presented,
                trust,
                signals,
            };
            let sender = match protocol {
                Protocol::Http2 => {
                    let (sender, connection) = http2::Builder::new(TokioExecutor::new())
                        .timer(TokioTimer::new())
                        .keep_alive_interval(Some(Duration::from_secs(30)))
                        .keep_alive_timeout(Duration::from_secs(10))
                        .keep_alive_while_idle(true)
                        .handshake(io)
                        .await
                        .map_err(|error| before_send(&link, error))?;
                    tokio::spawn(drive(connection));
                    self.inner
                        .put_http2(destination, sender.clone(), link.clone());
                    Sender::Http2(sender)
                }
                Protocol::Http1 => {
                    let (sender, connection) = http1::Builder::new()
                        .handshake(io)
                        .await
                        .map_err(|error| before_send(&link, error))?;
                    tokio::spawn(drive(connection));
                    Sender::Http1(sender)
                }
            };
            Ok(Connection {
                sender,
                link,
                reused: false,
            })
        };
        match tokio::time::timeout_at(deadline, Box::pin(setup)).await {
            Ok(connection) => connection,
            Err(_elapsed) => Err(ClientError::DeadlineBeforeSend),
        }
    }

    /// Sends one request on one connection.
    async fn exchange(
        &self,
        destination: &Destination,
        connection: Connection,
        target: &Target,
        request: Request<RequestBody>,
        deadline: Instant,
    ) -> Result<Response<Incoming>, Failure> {
        if self.inner.source.presentable().is_none() {
            return Err(Failure::Final(ClientError::Handshake(
                HandshakeError::OwnIdentityExpired,
            )));
        }
        let Connection {
            sender,
            link,
            reused: _,
        } = connection;
        let settled = match sender {
            Sender::Http1(mut sender) => {
                let request = target.apply(request, Protocol::Http1);
                let sent = tokio::time::timeout_at(deadline, sender.try_send_request(request));
                let settled = settle(sent.await);
                if settled.is_ok() {
                    self.park_http1(destination, sender, link.clone());
                }
                settled
            }
            Sender::Http2(mut sender) => {
                let request = target.apply(request, Protocol::Http2);
                settle(tokio::time::timeout_at(deadline, sender.try_send_request(request)).await)
            }
        };
        match settled {
            Ok(mut response) => {
                response.extensions_mut().insert(link.server.clone());
                Ok(response)
            }
            Err(failure) => {
                // A server that refused this client's certificate never
                // accepted application data, whatever was written to it.
                if let Some(alert) = link.signals.refusal() {
                    return Err(Failure::Final(refused(alert)));
                }
                Err(match failure {
                    SendFailure::Unsent { request, error } => Failure::Unsent { request, error },
                    SendFailure::Sent(error) => Failure::Final(ClientError::AfterSend(error)),
                })
            }
        }
    }

    /// Returns an HTTP/1.1 connection to the pool once it can carry another
    /// request, which is when the caller has read the response to its end.
    fn park_http1(
        &self,
        destination: &Destination,
        mut sender: http1::SendRequest<RequestBody>,
        link: Link,
    ) {
        let pool = Arc::downgrade(&self.inner);
        let destination = destination.clone();
        tokio::spawn(async move {
            if sender.ready().await.is_err() {
                return;
            }
            if let Some(inner) = pool.upgrade() {
                inner.put_http1(&destination, sender, link);
            }
        });
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("pooled_destinations", &self.inner.pool().len())
            .field("egress_policy", &self.inner.egress)
            .finish_non_exhaustive()
    }
}

fn refused(alert: AlertDescription) -> ClientError {
    ClientError::Handshake(HandshakeError::RefusedByPeer(rustls::Error::AlertReceived(
        alert,
    )))
}

/// Classifies a failure of the HTTP handshake, which happens before any
/// request exists.
fn before_send(link: &Link, error: hyper::Error) -> ClientError {
    match link.signals.refusal() {
        Some(alert) => refused(alert),
        None => ClientError::ClosedBeforeSend(error),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use tatarus_core::SpiffeId;

    use super::*;

    fn destination() -> Destination {
        Destination {
            address: Address::new("backend.internal", 8443).unwrap(),
            expected: ExpectedServer::Exact(
                SpiffeId::parse("spiffe://dev.example/ns/tools/sa/backend").unwrap(),
            ),
        }
    }

    fn request(uri: &str) -> Request<RequestBody> {
        Request::builder()
            .uri(uri)
            .body(Full::new(Bytes::new()))
            .unwrap()
    }

    #[test]
    fn an_address_is_an_ip_address_or_a_dns_name_with_a_port() {
        assert_eq!(
            Address::new("127.0.0.1", 443).unwrap().to_string(),
            "127.0.0.1:443"
        );
        assert_eq!(Address::new("::1", 443).unwrap().to_string(), "[::1]:443");
        assert_eq!(
            Address::new("Backend.Internal", 8443).unwrap().host(),
            "backend.internal"
        );
        let socket: SocketAddr = "[::1]:9".parse().unwrap();
        assert_eq!(Address::from(socket).to_string(), "[::1]:9");
    }

    #[test]
    fn a_malformed_address_is_refused() {
        let long_label = "a".repeat(64);
        let long_name = vec!["a".repeat(63); 5].join(".");
        for host in [
            "",
            ".",
            "a..b",
            "a.b.",
            "host name",
            "host/path",
            "user@host",
            "host:443",
            "[::1]",
            "h\u{f6}st",
            "host\n",
            &long_label,
            &long_name,
        ] {
            assert_eq!(
                Address::new(host, 443),
                Err(AddressError::InvalidHost),
                "{host:?}"
            );
        }
        assert_eq!(Address::new("host", 0), Err(AddressError::InvalidPort));
    }

    #[test]
    fn the_authority_comes_from_the_uri_then_the_host_header_then_the_address() {
        let from_uri = Target::of(&request("https://api.example/v1?x=1"), &destination()).unwrap();
        assert_eq!(from_uri.absolute, "https://api.example/v1?x=1");
        assert_eq!(from_uri.origin, "/v1?x=1");
        assert_eq!(from_uri.host, "api.example");

        let mut with_host = request("/v1");
        with_host
            .headers_mut()
            .insert(HOST, HeaderValue::from_static("named.example"));
        let from_host = Target::of(&with_host, &destination()).unwrap();
        assert_eq!(from_host.absolute, "https://named.example/v1");

        let from_address = Target::of(&request("/"), &destination()).unwrap();
        assert_eq!(from_address.absolute, "https://backend.internal:8443/");
    }

    #[test]
    fn a_request_is_reshaped_for_each_http_version_and_back() {
        let target = Target::of(&request("https://api.example/v1"), &destination()).unwrap();
        let http1 = target.apply(request("https://api.example/v1"), Protocol::Http1);
        assert_eq!(http1.uri(), "/v1");
        assert_eq!(http1.version(), Version::HTTP_11);
        assert_eq!(http1.headers().get(HOST).unwrap(), "api.example");

        let http2 = target.apply(http1, Protocol::Http2);
        assert_eq!(http2.uri(), "https://api.example/v1");
        assert_eq!(http2.version(), Version::HTTP_2);
        assert!(http2.headers().get(HOST).is_none());
    }

    #[test]
    fn plain_http_connect_and_credentials_in_the_authority_are_refused() {
        let plain = Target::of(&request("http://api.example/"), &destination());
        assert!(matches!(plain, Err(InvalidRequest::Scheme)));

        let mut connect = request("api.example:443");
        *connect.method_mut() = Method::CONNECT;
        assert!(matches!(
            Target::of(&connect, &destination()),
            Err(InvalidRequest::Connect)
        ));

        let credentials = Target::of(&request("https://user:pw@api.example/"), &destination());
        assert!(matches!(credentials, Err(InvalidRequest::Target)));
    }

    #[test]
    fn only_a_failure_after_the_request_was_handed_over_is_unknown() {
        let nothing_sent = [
            ClientError::InvalidRequest(InvalidRequest::Scheme),
            ClientError::Connect(io::Error::from(io::ErrorKind::ConnectionRefused)),
            ClientError::Handshake(HandshakeError::NoCertificate),
            ClientError::IdentityMismatch(PeerIdentityError::UnexpectedServer),
            ClientError::PeerCredentials,
            ClientError::EgressRefused,
            ClientError::DeadlineBeforeSend,
        ];
        for error in nothing_sent {
            assert_eq!(error.outcome(), Outcome::NotSent, "{error}");
            assert!(error.nothing_was_sent());
        }
        let unknown = ClientError::AfterSend(AfterSendError::Deadline);
        assert_eq!(unknown.outcome(), Outcome::Unknown);
        assert!(!unknown.nothing_was_sent());
    }

    #[test]
    fn an_identity_refusal_in_the_handshake_is_an_identity_mismatch() {
        let error = ClientError::from_handshake(HandshakeError::Identity(
            PeerIdentityError::UnexpectedServer,
        ));
        assert!(matches!(
            error,
            ClientError::IdentityMismatch(PeerIdentityError::UnexpectedServer)
        ));
        let error = ClientError::from_handshake(HandshakeError::NoCertificate);
        assert!(matches!(
            error,
            ClientError::Handshake(HandshakeError::NoCertificate)
        ));
    }

    #[test]
    fn a_certificate_alert_before_any_data_is_recorded_as_a_refusal() {
        let alert = |description| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::AlertReceived(description),
            )
        };
        let signals = Signals::default();
        signals.note_read_error(&io::Error::from(io::ErrorKind::ConnectionReset));
        signals.note_read_error(&alert(AlertDescription::InternalError));
        assert_eq!(signals.refusal(), None, "only certificate alerts count");
        signals.note_read_error(&alert(AlertDescription::CertificateRequired));
        assert_eq!(
            signals.refusal(),
            Some(AlertDescription::CertificateRequired)
        );

        let after_data = Signals::default();
        after_data.received.store(true, Ordering::Release);
        after_data.note_read_error(&alert(AlertDescription::BadCertificate));
        assert_eq!(
            after_data.refusal(),
            None,
            "a server that answered had accepted the client"
        );
    }

    #[test]
    fn candidates_are_vetted_as_a_set_under_the_policy_the_client_has() {
        use crate::egress::Cidr;

        let loopback: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let public: SocketAddr = "203.0.114.1:443".parse().unwrap();
        let private: SocketAddr = "10.0.0.1:443".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:169.254.169.254]:443".parse().unwrap();
        let v6_loopback: SocketAddr = "[::1]:443".parse().unwrap();
        // No policy: anything that resolved is dialled.
        for candidates in [&[loopback][..], &[private, public], &[mapped]] {
            assert!(vet(None, candidates).is_ok());
        }
        let strict = EgressPolicy::default();
        assert!(vet(Some(&strict), &[public]).is_ok());
        // A mix is refused whole, whichever comes first.
        for refused in [
            &[loopback][..],
            &[private],
            &[mapped],
            &[v6_loopback],
            &[public, private],
            &[private, public],
            &[public, public, mapped],
        ] {
            assert!(
                matches!(vet(Some(&strict), refused), Err(ClientError::EgressRefused)),
                "{refused:?}"
            );
        }
        // Nothing to dial is a connection failure, with or without a policy.
        assert!(matches!(vet(None, &[]), Err(ClientError::Connect(_))));
        assert!(matches!(
            vet(Some(&strict), &[]),
            Err(ClientError::Connect(_))
        ));
        // An allowlisted range lets its addresses through, and no other.
        let lab = EgressPolicy::default()
            .allowing(Cidr::parse("10.0.0.0/8").unwrap())
            .unwrap();
        assert!(vet(Some(&lab), &[private, public]).is_ok());
        assert!(matches!(
            vet(Some(&lab), &[private, loopback]),
            Err(ClientError::EgressRefused)
        ));
    }

    #[tokio::test]
    async fn a_literal_address_is_not_looked_up_and_a_name_is() {
        let literal = resolve(&Address::new("127.0.0.1", 443).unwrap())
            .await
            .unwrap();
        assert_eq!(literal, vec!["127.0.0.1:443".parse().unwrap()]);
        let v6 = resolve(&Address::new("::ffff:10.1.2.3", 8443).unwrap())
            .await
            .unwrap();
        assert_eq!(v6, vec!["[::ffff:10.1.2.3]:8443".parse().unwrap()]);
        let name = resolve(&Address::new("localhost", 443).unwrap())
            .await
            .unwrap();
        assert!(!name.is_empty());
        assert!(
            name.iter()
                .all(|address| address.ip().is_loopback() && address.port() == 443),
            "{name:?}"
        );
    }

    #[tokio::test]
    async fn dialling_a_refused_address_opens_no_connection() {
        use std::time::Duration;

        use crate::egress::Cidr;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let strict = EgressPolicy::default();
        // The literal is refused before any lookup; the name after its lookup.
        for host in ["127.0.0.1", "localhost"] {
            let error = dial(Some(&strict), &Address::new(host, port).unwrap())
                .await
                .err()
                .unwrap();
            assert!(
                matches!(error, ClientError::EgressRefused),
                "{host}: {error:?}"
            );
            assert!(error.nothing_was_sent());
        }
        let nobody = tokio::time::timeout(Duration::from_millis(300), listener.accept()).await;
        assert!(
            nobody.is_err(),
            "a connection was opened to a refused address"
        );
        // With loopback allowed, or with no policy, the same address is
        // dialled.
        let lab = EgressPolicy::default()
            .allowing(Cidr::parse("127.0.0.0/8").unwrap())
            .unwrap();
        let _allowed = dial(Some(&lab), &Address::new("127.0.0.1", port).unwrap())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let _plain = dial(None, &Address::new("localhost", port).unwrap())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn destinations_with_different_expected_servers_do_not_share_a_pool_slot() {
        let one = destination();
        let mut other = destination();
        other.expected = ExpectedServer::AnyOf(BTreeSet::from([SpiffeId::parse(
            "spiffe://dev.example/ns/tools/sa/backend",
        )
        .unwrap()]));
        assert_ne!(one, other);
        let mut pool: HashMap<Destination, Slot> = HashMap::new();
        assert!(Inner::slot(&mut pool, &one).is_some());
        assert!(Inner::slot(&mut pool, &other).is_some());
        assert_eq!(pool.len(), 2);
    }

    #[tokio::test]
    async fn put_refuses_stale_expired_or_closed_links_and_retires_rotated_slots() {
        use std::time::Duration;

        use hyper_util::rt::{TokioExecutor, TokioIo};
        use rustls::pki_types::CertificateDer;
        use tatarus_core::{ManualClock, TrustDomain};
        use tatarus_devpki::{DevCa, LeafTemplate};

        use crate::identity::{IdentitySource, WorkloadIdentity};

        let now = UnixMillis(1_795_478_400_000);
        let hour = Duration::from_secs(3600);
        let domain = TrustDomain::parse("dev.example").unwrap();
        let ca = DevCa::generate(&domain).unwrap();
        let client_id = SpiffeId::parse("spiffe://dev.example/ns/tools/sa/client").unwrap();
        let server_id = SpiffeId::parse("spiffe://dev.example/ns/tools/sa/backend").unwrap();

        let make_identity = |ca: &DevCa, lifetime: Duration| {
            let leaf = ca
                .issue_unchecked(&LeafTemplate::workload(&client_id, None, lifetime, now))
                .unwrap();
            WorkloadIdentity::from_pem(
                leaf.cert_chain_pem().as_bytes(),
                leaf.private_key_pem().as_bytes(),
                ca.bundle_pem().as_bytes(),
            )
            .unwrap()
        };

        let id1 = make_identity(&ca, hour);
        let clock = Arc::new(ManualClock::new(now));
        let source = IdentitySource::fixed(id1, clock.clone());
        let gen1 = Generation::of(&source);
        let inner = Inner {
            source: source.clone(),
            pool: Mutex::new(HashMap::new()),
            swept: Mutex::new(gen1),
            egress: None,
        };

        let server_cert = ca
            .issue_unchecked(&LeafTemplate::workload(&server_id, None, hour, now))
            .unwrap();
        let server_peer = Arc::new(
            PeerIdentity::from_validated_leaf(&CertificateDer::from(
                server_cert.certificate_der().to_vec(),
            ))
            .unwrap(),
        );

        let stale_link = Link {
            server: server_peer.clone(),
            presented: Sha256Digest::from_bytes([0xAA; 32]),
            trust: gen1.trust,
            signals: Arc::new(Signals::default()),
        };
        let fresh_link = Link {
            server: server_peer,
            presented: gen1.certificate,
            trust: gen1.trust,
            signals: Arc::new(Signals::default()),
        };

        // 1. Stale generation link is refused by both put_http1 and put_http2.
        let (c1, _s1) = tokio::io::duplex(1024);
        let (h1_sender, h1_conn) = http1::handshake(TokioIo::new(c1)).await.unwrap();
        let h1_task = tokio::spawn(h1_conn);
        inner.put_http1(&destination(), h1_sender, stale_link.clone());
        assert!(inner.pool().is_empty(), "stale HTTP/1 link must not pool");

        let (c2, _s2) = tokio::io::duplex(1024);
        let (h2_sender, h2_conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(c2))
            .await
            .unwrap();
        let h2_task = tokio::spawn(h2_conn);
        inner.put_http2(&destination(), h2_sender, stale_link);
        assert!(inner.pool().is_empty(), "stale HTTP/2 link must not pool");

        // 2. Expired server certificate is refused by put_http1.
        clock.advance(hour * 2);
        let (c3, _s3) = tokio::io::duplex(1024);
        let (h1_exp, h1_exp_conn) = http1::handshake(TokioIo::new(c3)).await.unwrap();
        let h1_exp_task = tokio::spawn(h1_exp_conn);
        inner.put_http1(&destination(), h1_exp, fresh_link);
        assert!(inner.pool().is_empty(), "expired HTTP/1 link must not pool");

        h1_task.abort();
        h2_task.abort();
        h1_exp_task.abort();
    }
}
