//! Name resolution and the one place in this crate that opens a socket.
//!
//! The client never hands a host name to the operating system's connect
//! call. It asks a [`Resolve`] for the addresses, checks them, and gives the
//! dialer a socket address it has checked. There is no second lookup between
//! the check and the connection, which is what closes DNS rebinding
//! (`MED-101`).

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};

use std::net::ToSocketAddrs as _;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

/// Turns a host name into addresses.
///
/// The reply is not trusted: the client checks every address in it against
/// the destination's rule before it connects to any. A resolver can
/// therefore be swapped (for a resolver that pins answers, or one a test
/// scripts) without widening what the client reaches.
pub trait Resolve: Send + Sync {
    /// Resolves `host`, a lowercase DNS name. `port` is the port the client
    /// will connect to; a resolver may ignore it.
    ///
    /// # Errors
    /// Returns the lookup's error. The client reports its kind and sends
    /// nothing.
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> impl Future<Output = io::Result<Vec<IpAddr>>> + Send;
}

/// The most lookups through the operating system's resolver that may be
/// running at once in the process, across every client.
///
/// A lookup runs on a blocking thread until the operating system answers,
/// and a fetch that stops waiting at its deadline does not stop the thread.
/// Each lookup holds its place until its thread returns, so names that never
/// resolve can occupy at most this many threads. A lookup over the bound
/// waits for a place, within its fetch's deadline.
pub const MAX_SYSTEM_LOOKUPS: usize = 32;

static SYSTEM_LOOKUPS: Semaphore = Semaphore::const_new(MAX_SYSTEM_LOOKUPS);

/// The operating system's resolver, on a blocking thread, at most
/// [`MAX_SYSTEM_LOOKUPS`] at a time.
///
/// It reads the host's resolver configuration, the hosts file and the search
/// list included, so a name may be completed with a search suffix before it
/// is looked up (in a Kubernetes pod, `idp.example.com` is first tried under
/// the cluster's suffixes). Whoever can answer for such a completed name can
/// choose the addresses. Two checks still stand after that: every address is
/// tested against the destination's rule, so a cluster address is refused
/// for a public destination, and the server must present a certificate for
/// the name in the URL under the configured trust anchors. What remains is
/// a fetch that fails. Asking for the name as absolute (with a final dot)
/// would close it, at the cost of the hosts file, which the C library does
/// not consult for such a name; this resolver keeps the hosts file.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

impl Resolve for SystemResolver {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<IpAddr>> {
        let place = SYSTEM_LOOKUPS
            .acquire()
            .await
            .map_err(|_| io::Error::other("the lookup bound is closed"))?;
        let host = host.to_owned();
        tokio::task::spawn_blocking(move || {
            let addresses = (host.as_str(), port).to_socket_addrs();
            // The place is given back when the operating system answers,
            // not when the fetch stops waiting.
            drop(place);
            Ok(addresses?.map(|address| address.ip()).collect())
        })
        .await
        .map_err(|_| io::Error::other("the lookup thread failed"))?
    }
}

mod sealed {
    pub trait Sealed {}
}

/// A socket address the client resolved and checked against the
/// destination's rule.
///
/// Only this crate makes one, and only from an address that passed
/// [`check_addresses`](crate::check_addresses). It is what a [`Dial`]
/// accepts, so a dialer cannot be used, from inside the crate or out, to
/// reach an address that was not checked: outside code that names
/// [`TcpDialer`] can hold it and cannot call it.
///
/// ```compile_fail
/// # async fn f() {
/// use tatarus_fetch::{Dial as _, TcpDialer};
/// let metadata: std::net::SocketAddr = "169.254.169.254:80".parse().unwrap();
/// drop(TcpDialer.dial(metadata).await);
/// # }
/// ```
///
/// ```compile_fail
/// # async fn f() {
/// use tatarus_fetch::{CheckedAddress, Dial as _, TcpDialer};
/// let metadata: std::net::SocketAddr = "169.254.169.254:80".parse().unwrap();
/// drop(TcpDialer.dial(CheckedAddress(metadata)).await);
/// # }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckedAddress(SocketAddr);

impl CheckedAddress {
    /// Wraps an address from a reply that [`check_addresses`] accepted.
    ///
    /// [`check_addresses`]: crate::check_addresses
    pub(crate) const fn after_check(address: SocketAddr) -> Self {
        Self(address)
    }

    /// The address.
    #[must_use]
    pub const fn socket_addr(&self) -> SocketAddr {
        self.0
    }
}

/// Opens the connection to an address the client has checked.
///
/// The trait is sealed: only this crate implements it. A caller cannot
/// supply a dialer of its own, so nothing built on the public interface can
/// make the client connect anywhere but the address it resolved and checked,
/// over TCP. Nor can a caller use the crate's dialer directly: it takes a
/// [`CheckedAddress`], which only the client makes. The crate's own tests
/// implement it over an in-memory pipe.
pub trait Dial: sealed::Sealed + Send + Sync {
    /// The byte stream of an open connection.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send;

    /// Connects to `address` and to nothing else.
    ///
    /// # Errors
    /// Returns the connect error.
    fn dial(
        &self,
        address: CheckedAddress,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

/// A direct TCP connection to the checked address.
///
/// It reads no proxy setting. `HTTPS_PROXY` and its relatives are ignored on
/// purpose: a proxy named by the environment would resolve the host name a
/// second time, on a machine this client cannot see.
#[derive(Debug, Clone, Copy, Default)]
pub struct TcpDialer;

impl sealed::Sealed for TcpDialer {}

impl Dial for TcpDialer {
    type Stream = TcpStream;

    async fn dial(&self, address: CheckedAddress) -> io::Result<TcpStream> {
        TcpStream::connect(address.socket_addr()).await
    }
}

#[cfg(test)]
pub(crate) use sealed::Sealed;
