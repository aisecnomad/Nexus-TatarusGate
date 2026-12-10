//! The one hardened client for outbound HTTPS fetches (`MED-096` to
//! `MED-102`, and the fetch client of `RMP-070`).
//!
//! The architecture specification gives the product one client for every URL
//! it fetches on its own account (a key set, a metadata document, an Agent
//! Card) and says what that client must not do. The danger it answers is
//! server-side request forgery: a component that fetches a URL someone else
//! influenced, from inside the network, with the network position of the
//! gateway.
//!
//! # What the client guarantees
//!
//! - **Only allowed destinations.** A [`FetchPolicy`] names the origins that
//!   may be fetched. Any other is refused before its name is looked up
//!   (`RMP-070`), unless the policy says unlisted destinations are fetched
//!   as public ones.
//! - **No address literal.** A [`FetchUrl`] holds a DNS name. An address, in
//!   any spelling a resolver library would read as one, is not a URL the
//!   client parses (`MED-099`).
//! - **No private, link-local or metadata address** (`MED-097`, `MED-098`).
//!   Every address the name resolves to must be globally routable, whether
//!   it is written as IPv4 or carried inside IPv6. A reply with one bad
//!   address is refused whole.
//! - **Unless the host is listed** (`MED-100`). An origin the policy marks
//!   [`AddressRule::Listed`] may resolve to a private address. It may still
//!   not resolve to a loopback, link-local or cloud metadata address.
//! - **It connects to the address it checked** (`MED-101`). The name is
//!   resolved once. The connection is opened to one of the checked addresses
//!   by number, and the dialer is sealed inside this crate, so there is no
//!   second lookup for a hostile name server to answer differently.
//! - **No redirect is followed** (`MED-102`). A redirect is returned as the
//!   response it is. The client has no code that reads `Location`.
//! - **The server proves who it is.** TLS 1.3, verified against the trust
//!   anchors in the configuration and the host name in the URL. No request
//!   byte is written before that.
//! - **Nothing ambient goes out.** The request has no credential, no cookie
//!   and no caller-supplied header other than `Accept`. No proxy setting is
//!   read from the environment.
//! - **Bounded.** One deadline covers the whole fetch. The response head and
//!   body have size bounds, and a body over the bound fails the fetch
//!   instead of being cut short. No content coding is requested or decoded.
//!   The number of fetches in flight is bounded, and a fetch over the bound
//!   is refused, not queued.
//!
//! # What it leaves to its caller
//!
//! - **The response is untrusted.** The body and headers are whatever the
//!   server sent. A caller parses them with the strict readers the product
//!   already has and treats the result as data.
//! - **Where the URL came from.** The specification rules that public URLs
//!   come from configuration and never from request headers (`MED-103`).
//!   This crate cannot see where a string came from.
//! - **That it is the only client.** `MED-096` asks that no component fetch
//!   a URL any other way. The crate's `one_client` test lists every source
//!   file in the workspace that names a socket or HTTP-client interface and
//!   fails when the list changes without review. It is a tripwire for an
//!   honest mistake, not a proof: it reads source text.
//! - **Rate.** The in-flight bound stops a pile-up. It is not a rate limit
//!   for each destination or each caller.
//! - **Revocation.** A certificate is checked for its chain, its name, its
//!   validity period and its purpose. No revocation list or OCSP answer is
//!   consulted, so a revoked certificate that has not expired is accepted.
//! - **GET only.** The client sends no request body. A feature that must
//!   post to a URL is not served by this crate yet.
//!
//! # Example
//!
//! ```no_run
//! # async fn example(anchors_pem: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
//! use tatarus_egress::PinnedOrigin;
//! use tatarus_fetch::{
//!     AddressRule, FetchClient, FetchLimits, FetchPolicy, FetchUrl, TrustAnchors, Unlisted,
//! };
//!
//! let policy = FetchPolicy::new(
//!     [(PinnedOrigin::parse("https://idp.example.com")?, AddressRule::Public)],
//!     Unlisted::Refused,
//! )?;
//! let client = FetchClient::new(
//!     policy,
//!     TrustAnchors::from_pem(anchors_pem)?,
//!     FetchLimits::DEFAULT,
//! )?;
//! let url = FetchUrl::parse("https://idp.example.com/.well-known/jwks.json")?;
//! let key_set = client.get(&url, "application/json").await?.into_ok_body()?;
//! # drop(key_set);
//! # Ok(())
//! # }
//! ```

mod client;
mod net;
mod policy;
mod tls;
mod url;

#[cfg(test)]
mod tests;

pub use client::{
    BuildError, FetchClient, FetchError, FetchLimits, FetchResponse, LimitsError,
    MAX_CONNECT_ATTEMPTS, UnexpectedStatus,
};
pub use net::{Dial, Resolve, SystemResolver, TcpDialer};
pub use policy::{
    AddressRule, FetchPolicy, MAX_DESTINATIONS, MAX_RESOLVED_ADDRESSES, PolicyError, Refusal,
    Unlisted, check_addresses,
};
pub use tls::{MAX_TRUST_ANCHORS, TrustAnchors, TrustError};
pub use url::{FetchUrl, MAX_URL_LEN, UrlError};
