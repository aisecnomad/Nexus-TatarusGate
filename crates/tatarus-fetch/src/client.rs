//! The client: one `GET`, to one checked address, with no second chance for
//! the server to send it somewhere else.

use std::error::Error as StdError;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::header::{ACCEPT, ACCEPT_ENCODING, CONNECTION, CONTENT_ENCODING, HOST, USER_AGENT};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Empty};
use hyper::body::Body as _;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::net::{CheckedAddress, Dial, Resolve, SystemResolver, TcpDialer};
use crate::policy::{AddressRule, FetchPolicy, Refusal, check_addresses};
use crate::tls::{ALPN_HTTP11, TrustAnchors, TrustError, client_config};
use crate::url::FetchUrl;

/// How many of a reply's addresses the client tries before it gives up.
/// Every address in the reply has been checked; this bounds only how long a
/// fetch spends on a destination whose first addresses do not answer.
pub const MAX_CONNECT_ATTEMPTS: usize = 3;

/// The `User-Agent` the client sends. It names the client and no version, so
/// a fetched server learns nothing about the build.
const USER_AGENT_VALUE: &str = "tatarus-fetch";

/// The bounds on one fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetchLimits {
    /// The whole fetch, from the name lookup to the last byte of the body.
    /// More than zero and at most [`Self::MAX_DEADLINE`].
    pub deadline: Duration,
    /// One connection attempt. More than zero and at most `deadline`.
    pub connect_timeout: Duration,
    /// The largest response body accepted, in bytes, after any transfer
    /// coding is removed. More than zero and at most
    /// [`Self::MAX_BODY_BYTES`]. A larger body fails the fetch; it is never
    /// cut short and returned.
    pub max_body_bytes: usize,
    /// The largest response head (status line and headers) accepted, in
    /// bytes. Between [`Self::MIN_HEAD_BYTES`] and [`Self::MAX_HEAD_BYTES`].
    pub max_head_bytes: usize,
    /// How many fetches may be in flight at once. A fetch over the bound is
    /// refused at once, not queued. Between one and
    /// [`Self::MAX_IN_FLIGHT`].
    ///
    /// The bound applies twice over: once to destinations the policy names
    /// and once to those it does not. Fetches of URLs someone else chose,
    /// held open by a server that answers slowly, cannot take the places of
    /// the fetches the deployment configured, such as a key set.
    pub max_in_flight: usize,
}

impl FetchLimits {
    /// The longest deadline a client accepts.
    pub const MAX_DEADLINE: Duration = Duration::from_secs(60);
    /// The largest body bound a client accepts.
    pub const MAX_BODY_BYTES: usize = 16 * 1_024 * 1_024;
    /// The smallest head bound a client accepts.
    pub const MIN_HEAD_BYTES: usize = 8 * 1_024;
    /// The largest head bound a client accepts.
    pub const MAX_HEAD_BYTES: usize = 256 * 1_024;
    /// The largest in-flight bound a client accepts.
    pub const MAX_IN_FLIGHT: usize = 1_024;

    /// Ten seconds for the fetch, three for a connection attempt, a 1 MiB
    /// body, a 64 KiB head and sixteen fetches in flight.
    pub const DEFAULT: Self = Self {
        deadline: Duration::from_secs(10),
        connect_timeout: Duration::from_secs(3),
        max_body_bytes: 1_024 * 1_024,
        max_head_bytes: 64 * 1_024,
        max_in_flight: 16,
    };

    fn check(&self) -> Result<(), LimitsError> {
        if self.deadline.is_zero() || self.deadline > Self::MAX_DEADLINE {
            return Err(LimitsError::Deadline);
        }
        if self.connect_timeout.is_zero() || self.connect_timeout > self.deadline {
            return Err(LimitsError::ConnectTimeout);
        }
        if self.max_body_bytes == 0 || self.max_body_bytes > Self::MAX_BODY_BYTES {
            return Err(LimitsError::Body);
        }
        if self.max_head_bytes < Self::MIN_HEAD_BYTES || self.max_head_bytes > Self::MAX_HEAD_BYTES
        {
            return Err(LimitsError::Head);
        }
        if self.max_in_flight == 0 || self.max_in_flight > Self::MAX_IN_FLIGHT {
            return Err(LimitsError::InFlight);
        }
        Ok(())
    }
}

impl Default for FetchLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Which bound of a [`FetchLimits`] is outside what a client accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum LimitsError {
    /// `deadline` is zero or above [`FetchLimits::MAX_DEADLINE`].
    #[error("the deadline is zero or too long")]
    Deadline,
    /// `connect_timeout` is zero or above the deadline.
    #[error("the connect timeout is zero or longer than the deadline")]
    ConnectTimeout,
    /// `max_body_bytes` is zero or above [`FetchLimits::MAX_BODY_BYTES`].
    #[error("the body bound is zero or too large")]
    Body,
    /// `max_head_bytes` is outside its range.
    #[error("the head bound is too small or too large")]
    Head,
    /// `max_in_flight` is zero or above [`FetchLimits::MAX_IN_FLIGHT`].
    #[error("the in-flight bound is zero or too large")]
    InFlight,
}

/// Why a client could not be built.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BuildError {
    /// The limits are outside what a client accepts.
    #[error(transparent)]
    Limits(#[from] LimitsError),
    /// The TLS settings could not be built from the trust anchors.
    #[error(transparent)]
    Trust(#[from] TrustError),
}

/// Why a TLS handshake failed, in words that hold nothing the server sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TlsFailure {
    /// The server's certificate did not prove, under the configured trust
    /// anchors, that it is the host the URL names: an unknown issuer, another
    /// name, an expired certificate or one not issued for a server.
    #[error("the server's certificate does not verify for the host")]
    Certificate,
    /// The server did not agree to HTTP/1.1.
    #[error("the server did not agree to HTTP/1.1")]
    Protocol,
    /// The handshake broke off or the server sent what TLS 1.3 does not
    /// allow.
    #[error("the handshake failed ({0})")]
    Handshake(io::ErrorKind),
}

/// Why a fetch produced no response.
///
/// No variant carries bytes the server sent, so an error can be logged as
/// it stands. A TLS failure is named by [`TlsFailure`], not by the library's
/// text, which quotes the names in the server's certificate. The text of
/// [`Http`](Self::Http) comes from the HTTP library and describes the
/// failure in its own words.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FetchError {
    /// The client refused the fetch and opened no connection.
    #[error("the fetch was refused: {0}")]
    Refused(#[from] Refusal),
    /// As many fetches as the client allows are already in flight.
    #[error("too many fetches are in flight")]
    Busy,
    /// The `Accept` value the caller gave cannot be a header value.
    #[error("the accept value cannot be sent as a header")]
    Accept,
    /// The name lookup failed.
    #[error("the host could not be resolved ({0})")]
    Resolve(io::ErrorKind),
    /// None of the checked addresses that were tried accepted a connection.
    #[error("no checked address accepted a connection ({0})")]
    Connect(io::ErrorKind),
    /// The TLS handshake failed. The server did not prove, under the
    /// configured trust anchors, that it is the host the URL names; no
    /// request was sent.
    #[error("the TLS handshake failed: {0}")]
    Tls(TlsFailure),
    /// The exchange failed below the level of a response: the connection
    /// broke, or what came back was not HTTP/1.1.
    #[error("the HTTP exchange failed: {0}")]
    Http(String),
    /// The response head is larger than [`FetchLimits::max_head_bytes`].
    #[error("the response head is larger than the limit")]
    HeadTooLarge,
    /// The response body is larger than the limit. Nothing of it is
    /// returned.
    #[error("the response body is larger than {limit} bytes")]
    BodyTooLarge {
        /// The limit the body went over.
        limit: usize,
    },
    /// The response body carries a content coding. The client asks for none
    /// and decodes none, so a compressed body cannot expand past the body
    /// bound.
    #[error("the response body carries a content coding the client did not ask for")]
    Encoded,
    /// The fetch did not finish within [`FetchLimits::deadline`].
    #[error("the fetch did not finish within its deadline")]
    Timeout,
}

/// The server answered with a status other than 200.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the server answered {0}, not 200")]
pub struct UnexpectedStatus(pub StatusCode);

/// What the server answered.
///
/// Any status is a response, a redirect included. The client asked for the
/// one URL it was given and for nothing the answer points at (`MED-102`).
/// A caller that reads `Location` from a response and fetches it has built
/// the redirect follower the specification rules out.
#[derive(Debug, Clone)]
pub struct FetchResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
    connected_to: SocketAddr,
}

impl FetchResponse {
    /// The status the server answered with.
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        self.status
    }

    /// The response headers. They are the server's words: data, to be read
    /// with the same care as the body.
    #[must_use]
    pub const fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// The response body, at most [`FetchLimits::max_body_bytes`] long.
    #[must_use]
    pub const fn body(&self) -> &Bytes {
        &self.body
    }

    /// The address the response came from: the one the client resolved,
    /// checked and connected to. It belongs in the record of the fetch.
    #[must_use]
    pub const fn connected_to(&self) -> SocketAddr {
        self.connected_to
    }

    /// The body of a 200 response.
    ///
    /// # Errors
    /// Returns [`UnexpectedStatus`] for any other status, so a caller that
    /// wants a document cannot take a redirect or an error page for one.
    pub fn into_ok_body(self) -> Result<Bytes, UnexpectedStatus> {
        if self.status == StatusCode::OK {
            Ok(self.body)
        } else {
            Err(UnexpectedStatus(self.status))
        }
    }
}

/// The hardened client.
///
/// One value serves every fetch a process makes. See the crate documentation
/// for what it guarantees and what it leaves to its caller.
pub struct FetchClient<R = SystemResolver, D = TcpDialer> {
    policy: FetchPolicy,
    limits: FetchLimits,
    tls: TlsConnector,
    resolver: R,
    dialer: D,
    in_flight: Semaphore,
    unlisted_in_flight: Semaphore,
}

impl FetchClient {
    /// Builds a client that resolves names with the operating system's
    /// resolver.
    ///
    /// # Errors
    /// Returns [`BuildError`] when the limits are out of range or the TLS
    /// settings cannot be built.
    pub fn new(
        policy: FetchPolicy,
        anchors: TrustAnchors,
        limits: FetchLimits,
    ) -> Result<Self, BuildError> {
        Self::with_resolver(policy, anchors, limits, SystemResolver)
    }
}

impl<R: Resolve> FetchClient<R> {
    /// Builds a client that resolves names with `resolver`.
    ///
    /// # Errors
    /// Returns [`BuildError`] when the limits are out of range or the TLS
    /// settings cannot be built.
    pub fn with_resolver(
        policy: FetchPolicy,
        anchors: TrustAnchors,
        limits: FetchLimits,
        resolver: R,
    ) -> Result<Self, BuildError> {
        Self::assemble(policy, anchors, limits, resolver, TcpDialer)
    }
}

impl<R: Resolve, D: Dial> FetchClient<R, D> {
    pub(crate) fn assemble(
        policy: FetchPolicy,
        anchors: TrustAnchors,
        limits: FetchLimits,
        resolver: R,
        dialer: D,
    ) -> Result<Self, BuildError> {
        limits.check()?;
        Ok(Self {
            policy,
            limits,
            tls: TlsConnector::from(client_config(anchors)?),
            resolver,
            dialer,
            in_flight: Semaphore::new(limits.max_in_flight),
            unlisted_in_flight: Semaphore::new(limits.max_in_flight),
        })
    }

    /// The policy the client enforces.
    #[must_use]
    pub const fn policy(&self) -> &FetchPolicy {
        &self.policy
    }

    /// The limits the client enforces.
    #[must_use]
    pub const fn limits(&self) -> &FetchLimits {
        &self.limits
    }

    /// Fetches `url` with one `GET` and returns whatever the server
    /// answered.
    ///
    /// `accept` is sent as the `Accept` header. The request carries nothing
    /// else of the caller's: no credential, no cookie, no header taken from
    /// an inbound request. `Host` is the URL's own.
    ///
    /// In order: the destination is checked against the policy; the host is
    /// resolved once; every address in the reply is checked; a connection is
    /// opened to a checked address; the server proves over TLS 1.3 that it
    /// is the named host; the request is sent; the response is read within
    /// the size bounds. The whole of it runs under the deadline. A failure
    /// at any step ends the fetch, and no step is retried.
    ///
    /// # Errors
    /// Returns [`FetchError`]. [`FetchError::Refused`] and
    /// [`FetchError::Busy`] mean nothing left this process but, for an
    /// address refusal, the one name lookup.
    pub async fn get(&self, url: &FetchUrl, accept: &str) -> Result<FetchResponse, FetchError> {
        let accept = HeaderValue::from_str(accept).map_err(|_| FetchError::Accept)?;
        let rule = self.policy.rule_for(url.origin())?;
        let places = if self.policy.names(url.origin()) {
            &self.in_flight
        } else {
            &self.unlisted_in_flight
        };
        let Ok(_in_flight) = places.try_acquire() else {
            return Err(FetchError::Busy);
        };
        timeout(self.limits.deadline, self.exchange(url, rule, accept))
            .await
            .unwrap_or(Err(FetchError::Timeout))
    }

    async fn exchange(
        &self,
        url: &FetchUrl,
        rule: AddressRule,
        accept: HeaderValue,
    ) -> Result<FetchResponse, FetchError> {
        let origin = url.origin();
        let resolved = self
            .resolver
            .resolve(origin.host(), origin.port())
            .await
            .map_err(|error| FetchError::Resolve(error.kind()))?;
        // The reply is checked whole, and the connection below goes to one
        // of these addresses by number. The name is not resolved again.
        check_addresses(rule, &resolved)?;
        let (stream, connected_to) = self.connect(&resolved, origin.port()).await?;

        // The origin parser admits DNS names only, so this conversion does
        // not fail; if it did, nothing would have been sent.
        let server_name = ServerName::try_from(origin.host().to_owned())
            .map_err(|_| FetchError::Tls(TlsFailure::Certificate))?;
        let stream = self
            .tls
            .connect(server_name, stream)
            .await
            .map_err(|error| FetchError::Tls(tls_failure(&error)))?;
        // rustls refuses a protocol the client did not offer, and accepts a
        // server that names none. A server that did not agree to HTTP/1.1
        // may be some other service holding a certificate for the name.
        if stream.get_ref().1.alpn_protocol() != Some(ALPN_HTTP11) {
            return Err(FetchError::Tls(TlsFailure::Protocol));
        }

        let host = if origin.port() == 443 {
            origin.host().to_owned()
        } else {
            format!("{}:{}", origin.host(), origin.port())
        };
        let request = Request::builder()
            .method(Method::GET)
            .uri(url.target())
            .header(HOST, host)
            .header(ACCEPT, accept)
            // No content coding: the client decodes none, so the body bound
            // is a bound on what the caller is handed.
            .header(ACCEPT_ENCODING, "identity")
            // One request for each connection. Nothing is pooled, so no
            // connection is ever reused for a second destination.
            .header(CONNECTION, "close")
            .header(USER_AGENT, USER_AGENT_VALUE)
            .body(Empty::<Bytes>::new())
            .map_err(|error| FetchError::Http(error.to_string()))?;
        self.round_trip(stream, request, connected_to).await
    }

    /// Opens a connection to one of the checked addresses, in the order the
    /// resolver gave them.
    async fn connect(
        &self,
        checked: &[IpAddr],
        port: u16,
    ) -> Result<(D::Stream, SocketAddr), FetchError> {
        let mut last = io::ErrorKind::NotConnected;
        for ip in checked.iter().take(MAX_CONNECT_ATTEMPTS) {
            let address = SocketAddr::new(*ip, port);
            let dial = self.dialer.dial(CheckedAddress::after_check(address));
            match timeout(self.limits.connect_timeout, dial).await {
                Ok(Ok(stream)) => return Ok((stream, address)),
                Ok(Err(error)) => last = error.kind(),
                Err(_) => last = io::ErrorKind::TimedOut,
            }
        }
        Err(FetchError::Connect(last))
    }

    /// Sends the request and reads the response, driving the connection in
    /// this task. Nothing is spawned, so a fetch that is dropped or times
    /// out leaves nothing running.
    async fn round_trip<S>(
        &self,
        stream: S,
        request: Request<Empty<Bytes>>,
        connected_to: SocketAddr,
    ) -> Result<FetchResponse, FetchError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        // `max_header_size` bounds the head exactly. `max_buf_size` alone
        // is checked only before each read, and a read may fill the buffer
        // well past it.
        let (mut sender, connection) = http1::Builder::new()
            .max_buf_size(self.limits.max_head_bytes)
            .max_header_size(self.limits.max_head_bytes)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|error| http_error(&error))?;
        let limit = self.limits.max_body_bytes;

        let exchange = async {
            let response = sender
                .send_request(request)
                .await
                .map_err(|error| http_error(&error))?;
            let (head, mut body) = response.into_parts();
            let encoded = head
                .headers
                .get_all(CONTENT_ENCODING)
                .iter()
                .any(|coding| !coding.as_bytes().eq_ignore_ascii_case(b"identity"));
            if encoded {
                return Err(FetchError::Encoded);
            }
            // A declared length over the bound ends the fetch before any of
            // the body is read.
            if body.size_hint().lower() > u64::try_from(limit).unwrap_or(u64::MAX) {
                return Err(FetchError::BodyTooLarge { limit });
            }
            let mut collected = BytesMut::new();
            while let Some(frame) = body.frame().await {
                let frame = frame.map_err(|error| http_error(&error))?;
                // A frame that is not data is a trailer section. Trailers
                // are dropped.
                if let Ok(data) = frame.into_data() {
                    if data.len() > limit.saturating_sub(collected.len()) {
                        return Err(FetchError::BodyTooLarge { limit });
                    }
                    collected.extend_from_slice(&data);
                }
            }
            Ok(FetchResponse {
                status: head.status,
                headers: head.headers,
                body: collected.freeze(),
                connected_to,
            })
        };

        tokio::pin!(exchange);
        tokio::pin!(connection);
        let mut connection_running = true;
        loop {
            tokio::select! {
                biased;
                result = &mut exchange => return result,
                // When the connection ends first, the exchange learns of it
                // on its next poll and reports the failure, or returns the
                // response it had already read.
                _ = &mut connection, if connection_running => connection_running = false,
            }
        }
    }
}

impl<R, D> fmt::Debug for FetchClient<R, D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FetchClient")
            .field("policy", &self.policy)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

fn http_error(error: &hyper::Error) -> FetchError {
    if error.is_parse_too_large() {
        FetchError::HeadTooLarge
    } else {
        FetchError::Http(describe(error))
    }
}

/// Names a handshake failure without the library's text.
fn tls_failure(error: &io::Error) -> TlsFailure {
    let certificate = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(|inner| {
            matches!(
                inner,
                rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented
            )
        });
    if certificate {
        TlsFailure::Certificate
    } else {
        TlsFailure::Handshake(error.kind())
    }
}

/// An error and its causes on one line, so that "connection error" comes
/// with the reason beneath it.
fn describe(error: &dyn StdError) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(inner) = cause {
        let inner_text = inner.to_string();
        if !text.contains(&inner_text) {
            text.push_str(": ");
            text.push_str(&inner_text);
        }
        cause = inner.source();
    }
    text
}
