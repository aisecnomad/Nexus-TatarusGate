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

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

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

/// The operating system's resolver, through `tokio::net::lookup_host`.
///
/// It reads the host's resolver configuration, the hosts file and the search
/// list included, so a name may be completed with a search suffix before it
/// is looked up (in a Kubernetes pod, `idp.example.com` is first tried under
/// the cluster's suffixes). Whoever can answer for such a completed name can
/// choose the addresses. Two checks still stand after that: every address is
/// tested against the destination's rule, so a cluster address is refused
/// for a public destination, and the server must present a certificate for
/// the name in the URL under the configured trust anchors.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

impl Resolve for SystemResolver {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<IpAddr>> {
        Ok(tokio::net::lookup_host((host, port))
            .await?
            .map(|address| address.ip())
            .collect())
    }
}

mod sealed {
    pub trait Sealed {}
}

/// Opens the connection to an address the client has checked.
///
/// The trait is sealed: only this crate implements it. A caller cannot
/// supply a dialer of its own, so nothing built on the public interface can
/// make the client connect anywhere but the address it resolved and checked,
/// over TCP. The crate's own tests implement it over an in-memory pipe.
pub trait Dial: sealed::Sealed + Send + Sync {
    /// The byte stream of an open connection.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send;

    /// Connects to `address` and to nothing else.
    ///
    /// # Errors
    /// Returns the connect error.
    fn dial(&self, address: SocketAddr) -> impl Future<Output = io::Result<Self::Stream>> + Send;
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

    async fn dial(&self, address: SocketAddr) -> io::Result<TcpStream> {
        TcpStream::connect(address).await
    }
}

#[cfg(test)]
pub(crate) use sealed::Sealed;
