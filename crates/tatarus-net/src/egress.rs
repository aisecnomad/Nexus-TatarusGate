//! Which addresses a client may connect to.
//!
//! A gateway is told *names* (a backend in the Registry, a URL in a
//! configuration) and connects to *addresses*. The step between them is where
//! a request can be turned toward something it was never meant to reach: a
//! name that resolves to the loopback interface, to the node's own services,
//! or to the cloud's instance-metadata endpoint, which hands out the
//! credentials of the machine. This module is that step.
//!
//! # What it does
//!
//! - [`classify`] says what an IP address is, from the IANA special-purpose
//!   address registries: public, private-use, loopback, link-local, a named
//!   cloud-metadata endpoint, unspecified, multicast, or reserved. It is pure
//!   and total. An IPv4 address carried inside an IPv6 one (IPv4-mapped,
//!   IPv4-translated, and the NAT64 prefix of RFC 6052) is classified as the
//!   IPv4 address it carries, so `::ffff:169.254.169.254` is the metadata
//!   address and not a "global" IPv6 one (requirement MED-098).
//! - [`EgressPolicy`] says which classes may be dialled. Link-local,
//!   cloud-metadata, unspecified, multicast and reserved addresses are never
//!   permitted by any policy: the type has no way to say otherwise. The
//!   choice a deployment makes is only whether private-use addresses (a
//!   cluster's own range) and loopback (development) are allowed.
//! - [`EgressGuard`] resolves a name, checks **every** address it got, and
//!   returns the checked socket addresses. The client then connects to exactly
//!   those, and to nothing it resolves later, which closes DNS rebinding
//!   (MED-101). A name for which any answer is refused is refused whole: a
//!   mixed answer is the shape of an attack, and a client that quietly used
//!   the permitted half would hide it.
//!
//! # What it does not do
//!
//! - It does not decide *which names* may be called. The Registry does. This
//!   module decides what a permitted name may turn out to be.
//! - It does not follow redirects, because the client does not (MED-102).
//! - It does not re-check a connection that is already open. Pooled
//!   connections are not re-resolved; they end when their certificate or the
//!   trust bundle does.
//! - Its list of named metadata endpoints is not exhaustive. A provider can
//!   put one in space this module calls public or private. A deployment that
//!   runs somewhere with such an endpoint must also deny it in the network
//!   (an egress rule), as it would without this module.
//! - It cannot make an exception for a host the Registry lists
//!   (requirement MED-100). What a listing may lift is an open question
//!   (MED-Q16); until it is answered, nothing lifts the refusal of
//!   link-local, metadata, unspecified, multicast or reserved addresses.
//!
//! # Using it
//!
//! Build the client with [`Client::hardened`](crate::Client::hardened). Do not
//! call [`EgressGuard::resolve_checked`] and then connect somewhere else with
//! the name: a second resolution can give a different answer, and that is the
//! attack. The method is public for tools that only report (a registry lint,
//! an operator command), never for connecting.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

use crate::client::Address;

/// The most addresses a name may resolve to before the rest are ignored. They
/// are ignored, not dialled: only an address that was checked is ever used.
pub const MAX_RESOLVED_ADDRESSES: usize = 32;

/// What an IP address is, for the one question of whether to connect to it.
///
/// The variants are listed from the least to the most restrictive, and the
/// derived order is that order: where an address carries another, the class of
/// the two is the greater.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AddressClass {
    /// Routable on the public internet: global unicast space that no
    /// special-purpose registry entry takes out.
    Public,
    /// Private-use space: RFC 1918, the shared address space of RFC 6598 (a
    /// range some clusters use for pods) and the unique local addresses of
    /// RFC 4193.
    Private,
    /// The loopback interface: `127.0.0.0/8` and `::1`.
    Loopback,
    /// Link-local space (`169.254.0.0/16`, `fe80::/10`) that is not a named
    /// metadata endpoint.
    LinkLocal,
    /// A named cloud instance-metadata or host-agent endpoint. These hand out
    /// credentials. The class exists apart from [`AddressClass::LinkLocal`] so
    /// that a report says what was aimed at, and so that a later decision to
    /// lift the refusal for link-local space (MED-Q16) cannot reach these.
    CloudMetadata,
    /// "This network" (`0.0.0.0/8`) or the unspecified IPv6 address. On Linux
    /// a connection to `0.0.0.0` reaches the local host.
    Unspecified,
    /// Multicast: `224.0.0.0/4` and `ff00::/8`.
    Multicast,
    /// Reserved, documentation, benchmarking, protocol-assignment and
    /// transition-mechanism space, and every IPv6 address outside `2000::/3`
    /// that is not a case above. Nothing a client should reach is here.
    Reserved,
}

impl AddressClass {
    /// Every class, least restrictive first.
    pub const ALL: [Self; 8] = [
        Self::Public,
        Self::Private,
        Self::Loopback,
        Self::LinkLocal,
        Self::CloudMetadata,
        Self::Unspecified,
        Self::Multicast,
        Self::Reserved,
    ];

    /// A short phrase for an operator, which says what the address is.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Public => "a public address",
            Self::Private => "a private-use address",
            Self::Loopback => "a loopback address",
            Self::LinkLocal => "a link-local address",
            Self::CloudMetadata => "a cloud metadata address",
            Self::Unspecified => "an unspecified address",
            Self::Multicast => "a multicast address",
            Self::Reserved => "a reserved or special-purpose address",
        }
    }

    /// Whether no [`EgressPolicy`] permits this class.
    #[must_use]
    pub const fn is_always_refused(self) -> bool {
        match self {
            Self::Public | Self::Private | Self::Loopback => false,
            Self::LinkLocal
            | Self::CloudMetadata
            | Self::Unspecified
            | Self::Multicast
            | Self::Reserved => true,
        }
    }
}

impl fmt::Display for AddressClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.description())
    }
}

// ---- The tables ------------------------------------------------------------
//
// One row says "every address under this prefix is this class". The longest
// matching prefix wins, so the order of the rows means nothing, and a named
// endpoint (a /32) beats the range it sits in. A test checks that every row
// is a network and that no two rows are the same prefix.

#[derive(Clone, Copy)]
struct V4Row {
    network: u32,
    prefix: u32,
    class: AddressClass,
}

const fn v4(a: u8, b: u8, c: u8, d: u8, prefix: u32, class: AddressClass) -> V4Row {
    V4Row {
        network: Ipv4Addr::new(a, b, c, d).to_bits(),
        prefix,
        class,
    }
}

#[derive(Clone, Copy)]
struct V6Row {
    network: u128,
    prefix: u32,
    class: AddressClass,
    /// The low 32 bits are an IPv4 address, and the class of the address is
    /// the greater of this row's and that address's.
    carries_v4: bool,
}

#[allow(clippy::too_many_arguments)] // eight hextets, as `Ipv6Addr::new` takes them
const fn v6(segments: [u16; 8], prefix: u32, class: AddressClass, carries_v4: bool) -> V6Row {
    let [a, b, c, d, e, f, g, h] = segments;
    V6Row {
        network: Ipv6Addr::new(a, b, c, d, e, f, g, h).to_bits(),
        prefix,
        class,
        carries_v4,
    }
}

/// IANA IPv4 Special-Purpose Address Registry, and named endpoints.
///
/// Anything under no row is public.
const V4_TABLE: &[V4Row] = &[
    // "This network" (RFC 791, 3.2).
    v4(0, 0, 0, 0, 8, AddressClass::Unspecified),
    // Private-use (RFC 1918).
    v4(10, 0, 0, 0, 8, AddressClass::Private),
    v4(172, 16, 0, 0, 12, AddressClass::Private),
    v4(192, 168, 0, 0, 16, AddressClass::Private),
    // Shared address space (RFC 6598). Some clusters number pods from it.
    v4(100, 64, 0, 0, 10, AddressClass::Private),
    // Loopback (RFC 1122, 3.2.1.3).
    v4(127, 0, 0, 0, 8, AddressClass::Loopback),
    // Link-local (RFC 3927).
    v4(169, 254, 0, 0, 16, AddressClass::LinkLocal),
    // IETF protocol assignments, documentation, 6to4 relay anycast and
    // benchmarking (RFC 6890, RFC 5737, RFC 7526, RFC 2544).
    v4(192, 0, 0, 0, 24, AddressClass::Reserved),
    v4(192, 0, 2, 0, 24, AddressClass::Reserved),
    v4(192, 88, 99, 0, 24, AddressClass::Reserved),
    v4(198, 18, 0, 0, 15, AddressClass::Reserved),
    v4(198, 51, 100, 0, 24, AddressClass::Reserved),
    v4(203, 0, 113, 0, 24, AddressClass::Reserved),
    // Multicast (RFC 5771), and the reserved block with the limited
    // broadcast address at its end (RFC 1112, RFC 919).
    v4(224, 0, 0, 0, 4, AddressClass::Multicast),
    v4(240, 0, 0, 0, 4, AddressClass::Reserved),
    // Named metadata and host-agent endpoints. The first is the one that AWS,
    // Google Cloud, Azure, OpenStack and DigitalOcean share; the second is
    // the credentials endpoint of AWS container tasks; the third is the
    // Azure host agent, which lives in public space; the fourth is Alibaba
    // Cloud's, inside the shared address space.
    v4(169, 254, 169, 254, 32, AddressClass::CloudMetadata),
    v4(169, 254, 170, 2, 32, AddressClass::CloudMetadata),
    v4(168, 63, 129, 16, 32, AddressClass::CloudMetadata),
    v4(100, 100, 100, 200, 32, AddressClass::CloudMetadata),
];

/// IANA IPv6 Special-Purpose Address Registry, and named endpoints.
///
/// The first row makes everything that no other row names reserved, so an
/// address that the IETF has not allocated is refused. Global unicast space
/// (`2000::/3`) is the one public row.
const V6_TABLE: &[V6Row] = &[
    v6([0, 0, 0, 0, 0, 0, 0, 0], 0, AddressClass::Reserved, false),
    v6(
        [0x2000, 0, 0, 0, 0, 0, 0, 0],
        3,
        AddressClass::Public,
        false,
    ),
    // Unspecified and loopback.
    v6(
        [0, 0, 0, 0, 0, 0, 0, 0],
        128,
        AddressClass::Unspecified,
        false,
    ),
    v6([0, 0, 0, 0, 0, 0, 0, 1], 128, AddressClass::Loopback, false),
    // An IPv4 address carried in an IPv6 one. The carrier is public; the
    // class is the carried address's.
    //   IPv4-mapped, `::ffff:0:0/96` (RFC 4291, 2.5.5.2).
    v6(
        [0, 0, 0, 0, 0, 0xffff, 0, 0],
        96,
        AddressClass::Public,
        true,
    ),
    //   IPv4-translated, `::ffff:0:0:0/96` (RFC 2765, RFC 6145).
    v6(
        [0, 0, 0, 0, 0xffff, 0, 0, 0],
        96,
        AddressClass::Public,
        true,
    ),
    //   NAT64, the well-known prefix (RFC 6052).
    v6(
        [0x64, 0xff9b, 0, 0, 0, 0, 0, 0],
        96,
        AddressClass::Public,
        true,
    ),
    // Everything below is refused outright. A local-use NAT64 prefix is
    // refused because what it carries cannot be told.
    v6(
        [0x64, 0xff9b, 1, 0, 0, 0, 0, 0],
        48,
        AddressClass::Reserved,
        false,
    ),
    //   Discard-only (RFC 6666), dummy (RFC 9780).
    v6(
        [0x100, 0, 0, 0, 0, 0, 0, 0],
        64,
        AddressClass::Reserved,
        false,
    ),
    v6(
        [0x100, 0, 0, 1, 0, 0, 0, 0],
        64,
        AddressClass::Reserved,
        false,
    ),
    //   IETF protocol assignments, which hold Teredo (RFC 4380), and
    //   documentation (RFC 3849, RFC 9637).
    v6(
        [0x2001, 0, 0, 0, 0, 0, 0, 0],
        23,
        AddressClass::Reserved,
        false,
    ),
    v6(
        [0x2001, 0xdb8, 0, 0, 0, 0, 0, 0],
        32,
        AddressClass::Reserved,
        false,
    ),
    v6(
        [0x3fff, 0, 0, 0, 0, 0, 0, 0],
        20,
        AddressClass::Reserved,
        false,
    ),
    //   6to4 (RFC 3056, deprecated by RFC 7526), SRv6 segment identifiers.
    v6(
        [0x2002, 0, 0, 0, 0, 0, 0, 0],
        16,
        AddressClass::Reserved,
        false,
    ),
    v6(
        [0x5f00, 0, 0, 0, 0, 0, 0, 0],
        16,
        AddressClass::Reserved,
        false,
    ),
    // Unique local (RFC 4193): a cluster's own range.
    v6(
        [0xfc00, 0, 0, 0, 0, 0, 0, 0],
        7,
        AddressClass::Private,
        false,
    ),
    //   AWS's IPv6 instance-metadata endpoint, inside it.
    v6(
        [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x254],
        128,
        AddressClass::CloudMetadata,
        false,
    ),
    // Link-local (RFC 4291), site-local (deprecated, RFC 3879), multicast.
    v6(
        [0xfe80, 0, 0, 0, 0, 0, 0, 0],
        10,
        AddressClass::LinkLocal,
        false,
    ),
    v6(
        [0xfec0, 0, 0, 0, 0, 0, 0, 0],
        10,
        AddressClass::Reserved,
        false,
    ),
    v6(
        [0xff00, 0, 0, 0, 0, 0, 0, 0],
        8,
        AddressClass::Multicast,
        false,
    ),
];

const fn mask4(prefix: u32) -> u32 {
    match u32::MAX.checked_shl(32u32.wrapping_sub(prefix)) {
        Some(mask) => mask,
        None => 0,
    }
}

const fn mask6(prefix: u32) -> u128 {
    match u128::MAX.checked_shl(128u32.wrapping_sub(prefix)) {
        Some(mask) => mask,
        None => 0,
    }
}

// The lookups take the table as an argument so that a test can edit a copy of
// it, one row at a time, and show that the known answers notice (see the
// tests). The production entry points below pass the real tables.

fn classify_v4_in(table: &[V4Row], address: Ipv4Addr) -> AddressClass {
    let bits = address.to_bits();
    table
        .iter()
        .filter(|row| bits & mask4(row.prefix) == row.network)
        .max_by_key(|row| row.prefix)
        .map_or(AddressClass::Public, |row| row.class)
}

fn classify_v6_in(v4: &[V4Row], v6: &[V6Row], address: Ipv6Addr) -> AddressClass {
    let bits = address.to_bits();
    let row = v6
        .iter()
        .filter(|row| bits & mask6(row.prefix) == row.network)
        .max_by_key(|row| row.prefix);
    // The first row matches every address, so a row is always found. If the
    // table were ever edited so that it was not, the answer is the refusal.
    let Some(row) = row else {
        return AddressClass::Reserved;
    };
    if row.carries_v4 {
        let [.., a, b, c, d] = address.octets();
        row.class.max(classify_v4_in(v4, Ipv4Addr::new(a, b, c, d)))
    } else {
        row.class
    }
}

fn classify_v4(address: Ipv4Addr) -> AddressClass {
    classify_v4_in(V4_TABLE, address)
}

fn classify_v6(address: Ipv6Addr) -> AddressClass {
    classify_v6_in(V4_TABLE, V6_TABLE, address)
}

/// What `address` is. See [`AddressClass`].
///
/// An address that carries an IPv4 address (IPv4-mapped `::ffff:a.b.c.d`,
/// IPv4-translated, NAT64) is the class of the carried address. This never
/// panics and never allocates.
#[must_use]
pub fn classify(address: IpAddr) -> AddressClass {
    match address {
        IpAddr::V4(address) => classify_v4(address),
        IpAddr::V6(address) => classify_v6(address),
    }
}

// ---- The policy ------------------------------------------------------------

/// Why a connection to an address was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{address} is {class}, and the egress policy does not permit a connection to it")]
pub struct Refusal {
    address: IpAddr,
    class: AddressClass,
}

impl Refusal {
    /// The address that was refused.
    #[must_use]
    pub fn address(&self) -> IpAddr {
        self.address
    }

    /// What it was.
    #[must_use]
    pub fn class(&self) -> AddressClass {
        self.class
    }
}

/// Which classes of address a client may connect to.
///
/// Public addresses are always permitted. Link-local, cloud-metadata,
/// unspecified, multicast and reserved addresses never are: there is no
/// constructor that permits them. A deployment chooses two things only, and
/// there is deliberately no `Default`, so that the choice is written down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EgressPolicy {
    private: bool,
    loopback: bool,
}

impl EgressPolicy {
    /// Public addresses only. For a client that calls services outside the
    /// cluster.
    #[must_use]
    pub const fn public_only() -> Self {
        Self {
            private: false,
            loopback: false,
        }
    }

    /// Public and private-use addresses. What a gateway needs to call
    /// backends inside a cluster. Loopback is refused.
    #[must_use]
    pub const fn public_and_private() -> Self {
        Self {
            private: true,
            loopback: false,
        }
    }

    /// This policy, and loopback as well. For tests and single-host
    /// development: a production gateway has no reason to call itself.
    #[must_use]
    pub const fn with_loopback(self) -> Self {
        Self {
            loopback: true,
            ..self
        }
    }

    /// Whether this policy permits a connection to an address of `class`.
    #[must_use]
    pub const fn permits(self, class: AddressClass) -> bool {
        match class {
            AddressClass::Public => true,
            AddressClass::Private => self.private,
            AddressClass::Loopback => self.loopback,
            AddressClass::LinkLocal
            | AddressClass::CloudMetadata
            | AddressClass::Unspecified
            | AddressClass::Multicast
            | AddressClass::Reserved => false,
        }
    }

    /// The class of `address`, if this policy permits a connection to it.
    ///
    /// # Errors
    /// Returns a [`Refusal`] naming the address and what it is.
    pub fn check(self, address: IpAddr) -> Result<AddressClass, Refusal> {
        let class = classify(address);
        if self.permits(class) {
            Ok(class)
        } else {
            Err(Refusal { address, class })
        }
    }
}

// ---- Resolving, and checking what was resolved ----------------------------

/// The answer of a [`Resolve`]: the addresses of a name, or why there are none.
pub type Resolved<'a> = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'a>>;

/// Turns a host name and a port into the addresses to try.
///
/// The production implementation is [`SystemResolver`]. The trait exists so
/// that a test can give a name one answer, then another, and so show that the
/// client asks once and connects to what it checked.
pub trait Resolve: Send + Sync + 'static {
    /// The socket addresses of `host`, in the order to try them. `host` is a
    /// DNS name, never an IP literal.
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> Resolved<'a>;
}

/// The operating system's resolver, run on a blocking thread by `tokio`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

impl Resolve for SystemResolver {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> Resolved<'a> {
        Box::pin(async move {
            let found = tokio::net::lookup_host((host, port)).await?;
            Ok(found.take(MAX_RESOLVED_ADDRESSES).collect())
        })
    }
}

/// Why a name could not be turned into addresses that may be dialled.
#[derive(Debug, thiserror::Error)]
pub enum EgressError {
    /// The resolver failed.
    #[error("the host name did not resolve")]
    Unresolved(#[source] io::Error),
    /// The resolver answered, with no address.
    #[error("the host name resolved to no address")]
    NoAddress,
    /// An address the name resolved to is one the policy does not permit.
    #[error("the destination is not an address that may be connected to")]
    Refused(#[source] Refusal),
}

/// A policy and the resolver it is applied to. See the [module
/// documentation](self).
#[derive(Clone)]
pub struct EgressGuard {
    policy: EgressPolicy,
    resolver: Arc<dyn Resolve>,
}

impl fmt::Debug for EgressGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EgressGuard")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl EgressGuard {
    /// A guard that applies `policy` to what the operating system resolves.
    #[must_use]
    pub fn new(policy: EgressPolicy) -> Self {
        Self::with_resolver(policy, Arc::new(SystemResolver))
    }

    /// A guard that applies `policy` to what `resolver` answers.
    #[must_use]
    pub fn with_resolver(policy: EgressPolicy, resolver: Arc<dyn Resolve>) -> Self {
        Self { policy, resolver }
    }

    /// The policy this guard applies.
    #[must_use]
    pub fn policy(&self) -> EgressPolicy {
        self.policy
    }

    /// The socket addresses of `address`, every one of them checked.
    ///
    /// An IP literal is checked and returned as it is, with no resolver call.
    /// A name is resolved once; its answer is cut to [`MAX_RESOLVED_ADDRESSES`]
    /// and given `address`'s port, whatever port the resolver says; and the
    /// whole answer is refused if any address in it is.
    ///
    /// Connect to the returned addresses and to nothing else. Resolving the
    /// name again to connect is the attack this method exists to close.
    ///
    /// # Errors
    /// [`EgressError::Refused`] for the first refused address,
    /// [`EgressError::Unresolved`] when the resolver fails, and
    /// [`EgressError::NoAddress`] when it answers with nothing.
    pub async fn resolve_checked(&self, address: &Address) -> Result<Vec<SocketAddr>, EgressError> {
        let port = address.port();
        if let Ok(ip) = address.host().parse::<IpAddr>() {
            self.policy.check(ip).map_err(EgressError::Refused)?;
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let answer = self
            .resolver
            .resolve(address.host(), port)
            .await
            .map_err(EgressError::Unresolved)?;
        let mut checked = Vec::with_capacity(answer.len().min(MAX_RESOLVED_ADDRESSES));
        for socket in answer.into_iter().take(MAX_RESOLVED_ADDRESSES) {
            let ip = socket.ip();
            self.policy.check(ip).map_err(EgressError::Refused)?;
            checked.push(SocketAddr::new(ip, port));
        }
        if checked.is_empty() {
            return Err(EgressError::NoAddress);
        }
        Ok(checked)
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use proptest::prelude::*;

    use super::*;

    fn ip(text: &str) -> IpAddr {
        IpAddr::from_str(text).unwrap()
    }

    fn class(text: &str) -> AddressClass {
        classify(ip(text))
    }

    #[test]
    fn every_row_is_a_network_and_no_two_rows_are_one_prefix() {
        for row in V4_TABLE {
            assert!(row.prefix <= 32);
            assert_eq!(row.network & !mask4(row.prefix), 0, "{:#x}", row.network);
        }
        for row in V6_TABLE {
            assert!(row.prefix <= 128);
            assert_eq!(row.network & !mask6(row.prefix), 0, "{:#x}", row.network);
        }
        for (index, row) in V4_TABLE.iter().enumerate() {
            for other in V4_TABLE.iter().skip(index + 1) {
                assert!((row.network, row.prefix) != (other.network, other.prefix));
            }
        }
        for (index, row) in V6_TABLE.iter().enumerate() {
            for other in V6_TABLE.iter().skip(index + 1) {
                assert!((row.network, row.prefix) != (other.network, other.prefix));
            }
        }
    }

    #[test]
    fn the_masks_are_the_masks_of_their_prefixes() {
        assert_eq!(mask4(0), 0);
        assert_eq!(mask4(8), 0xff00_0000);
        assert_eq!(mask4(31), 0xffff_fffe);
        assert_eq!(mask4(32), u32::MAX);
        assert_eq!(mask6(0), 0);
        assert_eq!(mask6(3), 0xe000_0000_0000_0000_0000_0000_0000_0000);
        assert_eq!(mask6(127), u128::MAX << 1);
        assert_eq!(mask6(128), u128::MAX);
    }

    /// The vectors of requirements MED-097, MED-098 and the registries.
    use AddressClass::{
        CloudMetadata, LinkLocal, Loopback, Multicast, Private, Public, Reserved, Unspecified,
    };

    /// What each address is. Written by hand from the registries and the
    /// requirements' own examples, with the address on each side of every edge
    /// that matters. Nothing here is computed from the tables.
    const KNOWN: &[(&str, AddressClass)] = &[
        // MED-097's own five.
        ("10.0.0.1", Private),
        ("192.168.1.1", Private),
        ("169.254.1.1", LinkLocal),
        ("fe80::1", LinkLocal),
        ("169.254.169.254", CloudMetadata),
        // Private-use edges.
        ("10.255.255.255", Private),
        ("11.0.0.0", Public),
        ("9.255.255.255", Public),
        ("172.15.255.255", Public),
        ("172.16.0.0", Private),
        ("172.31.255.255", Private),
        ("172.32.0.0", Public),
        ("192.167.255.255", Public),
        ("192.169.0.0", Public),
        // Shared address space, and Alibaba's endpoint inside it.
        ("100.63.255.255", Public),
        ("100.64.0.0", Private),
        ("100.100.100.199", Private),
        ("100.100.100.200", CloudMetadata),
        ("100.100.100.201", Private),
        ("100.127.255.255", Private),
        ("100.128.0.0", Public),
        // Loopback.
        ("127.0.0.1", Loopback),
        ("127.255.255.255", Loopback),
        ("126.255.255.255", Public),
        ("128.0.0.0", Public),
        ("::1", Loopback),
        // "This network".
        ("0.0.0.0", Unspecified),
        ("0.1.2.3", Unspecified),
        ("0.255.255.255", Unspecified),
        ("1.0.0.0", Public),
        ("::", Unspecified),
        // Link-local and the named endpoints in it.
        ("169.253.255.255", Public),
        ("169.254.0.0", LinkLocal),
        ("169.254.169.253", LinkLocal),
        ("169.254.169.255", LinkLocal),
        ("169.254.170.2", CloudMetadata),
        ("169.254.170.3", LinkLocal),
        ("169.255.0.0", Public),
        ("febf::1", LinkLocal),
        ("fe80::", LinkLocal),
        ("fec0::1", Reserved),
        // The Azure host agent, which is in public space.
        ("168.63.129.16", CloudMetadata),
        ("168.63.129.15", Public),
        ("168.63.129.17", Public),
        // AWS's IPv6 endpoint, inside the unique local range.
        ("fd00:ec2::254", CloudMetadata),
        ("fd00:ec2::253", Private),
        ("fd00:ec2::255", Private),
        ("fc00::1", Private),
        ("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Private),
        ("fbff::1", Reserved),
        // Multicast and the reserved block.
        ("224.0.0.1", Multicast),
        ("239.255.255.255", Multicast),
        ("223.255.255.255", Public),
        ("240.0.0.0", Reserved),
        ("255.255.255.255", Reserved),
        ("ff02::1", Multicast),
        ("ff00::", Multicast),
        // Documentation, benchmarking, protocol assignments.
        ("192.0.0.1", Reserved),
        ("192.0.0.192", Reserved),
        ("192.0.1.0", Public),
        ("192.0.2.1", Reserved),
        ("192.88.99.1", Reserved),
        ("198.17.255.255", Public),
        ("198.18.0.0", Reserved),
        ("198.19.255.255", Reserved),
        ("198.20.0.0", Public),
        ("198.51.100.7", Reserved),
        ("203.0.113.7", Reserved),
        ("2001:db8::1", Reserved),
        ("3fff::1", Reserved),
        ("100::1", Reserved),
        ("2001::1", Reserved),
        ("2001:1ff::1", Reserved),
        ("2001:200::1", Public),
        ("2002::1", Reserved),
        ("5f00::1", Reserved),
        // Public, v4 and v6.
        ("1.1.1.1", Public),
        ("8.8.8.8", Public),
        ("93.184.216.34", Public),
        ("2606:4700:4700::1111", Public),
        ("2001:4860:4860::8888", Public),
        ("2a00:1450:4001::200e", Public),
        ("2000::1", Public),
        ("3ffe::1", Public),
        ("3fff:1000::1", Public),
        // Space the IETF has not allocated is refused, not guessed at.
        ("4000::1", Reserved),
        ("8000::1", Reserved),
        ("e000::1", Reserved),
        ("1fff::1", Reserved),
        ("::2", Reserved),
        // MED-098: IPv4 carried in IPv6 is the IPv4 address.
        ("::ffff:10.0.0.1", Private),
        ("::ffff:169.254.169.254", CloudMetadata),
        ("::ffff:127.0.0.1", Loopback),
        ("::ffff:0.0.0.0", Unspecified),
        ("::ffff:224.0.0.1", Multicast),
        ("::ffff:192.0.2.1", Reserved),
        ("::ffff:8.8.8.8", Public),
        ("::ffff:a9fe:a9fe", CloudMetadata),
        ("::ffff:0:169.254.169.254", CloudMetadata),
        ("::ffff:0:10.0.0.1", Private),
        ("::ffff:0:8.8.8.8", Public),
        ("64:ff9b::169.254.169.254", CloudMetadata),
        ("64:ff9b::7f00:1", Loopback),
        ("64:ff9b::a00:1", Private),
        ("64:ff9b::8.8.8.8", Public),
        ("64:ff9b:1::8.8.8.8", Reserved),
        // The IPv4-compatible form is deprecated, and is not a way in.
        ("::127.0.0.1", Reserved),
        ("::169.254.169.254", Reserved),
        ("::8.8.8.8", Reserved),
        // The far edge of a row, and the address just past a row, where a
        // wrong prefix would show. `every_edit_of_a_table_row...` found each
        // of these missing.
        ("192.0.2.255", Reserved),
        ("192.0.3.0", Public),
        ("192.168.255.255", Private),
        ("192.88.99.255", Reserved),
        ("192.88.98.255", Public),
        ("198.51.100.255", Reserved),
        ("198.51.101.0", Public),
        ("203.0.113.255", Reserved),
        ("203.0.112.255", Public),
        ("100:0:0:1::1", Reserved),
        ("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", Reserved),
        ("2001:db9::1", Public),
        ("2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Reserved),
        ("2003::1", Public),
        ("3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", Reserved),
        ("fe00::1", Reserved),
        ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Multicast),
        // A multicast address whose low 32 bits read as a reserved IPv4
        // address is multicast: only the three carriers look inside.
        ("ff02::f000:1", Multicast),
        // Just outside each carrier, where the low 32 bits are not an IPv4
        // address and the address is in no carrier at all.
        ("64:ff9b::1:0:0", Reserved),
        ("::fffe:0:1", Reserved),
        ("::ffff:1:0:1", Reserved),
    ];

    #[test]
    fn known_addresses_have_known_classes() {
        for (text, expected) in KNOWN {
            assert_eq!(class(text), *expected, "{text}");
        }
    }

    #[test]
    fn no_policy_permits_a_class_that_is_always_refused() {
        let policies = [
            EgressPolicy::public_only(),
            EgressPolicy::public_and_private(),
            EgressPolicy::public_only().with_loopback(),
            EgressPolicy::public_and_private().with_loopback(),
        ];
        for policy in policies {
            for class in AddressClass::ALL {
                if class.is_always_refused() {
                    assert!(!policy.permits(class), "{policy:?} permits {class:?}");
                }
            }
            assert!(policy.permits(AddressClass::Public));
        }
        // And the other way: a class that is not always refused is one that
        // some policy permits. The two statements are one fact, so the flag
        // cannot drift from what the policies do.
        for class in AddressClass::ALL {
            assert_eq!(
                class.is_always_refused(),
                !policies.iter().any(|policy| policy.permits(class)),
                "{class:?}"
            );
        }
        assert!(!EgressPolicy::public_only().permits(AddressClass::Private));
        assert!(!EgressPolicy::public_only().permits(AddressClass::Loopback));
        assert!(EgressPolicy::public_and_private().permits(AddressClass::Private));
        assert!(!EgressPolicy::public_and_private().permits(AddressClass::Loopback));
        assert!(
            EgressPolicy::public_and_private()
                .with_loopback()
                .permits(AddressClass::Loopback)
        );
        assert!(
            !EgressPolicy::public_only()
                .with_loopback()
                .permits(AddressClass::Private)
        );
    }

    #[test]
    fn a_guard_shows_its_policy_and_not_its_resolver_when_it_is_debugged() {
        let shown = format!("{:?}", EgressGuard::new(EgressPolicy::public_and_private()));
        assert!(shown.starts_with("EgressGuard {"), "{shown}");
        assert!(shown.contains("private: true"), "{shown}");
        assert!(shown.contains("loopback: false"), "{shown}");
        assert!(shown.ends_with(".. }"), "{shown}");
    }

    #[test]
    fn a_refusal_names_the_address_and_what_it_is() {
        let refusal = EgressPolicy::public_and_private()
            .check(ip("::ffff:169.254.169.254"))
            .unwrap_err();
        assert_eq!(refusal.class(), AddressClass::CloudMetadata);
        assert_eq!(refusal.address(), ip("::ffff:169.254.169.254"));
        let text = refusal.to_string();
        assert!(text.contains("a cloud metadata address"), "{text}");
        assert!(text.contains("::ffff:169.254.169.254"), "{text}");
        assert_eq!(
            EgressPolicy::public_and_private().check(ip("10.1.2.3")),
            Ok(AddressClass::Private)
        );
    }

    // ---- Every row is pinned by a known answer -------------------------------
    //
    // A table is data. A test that asks only questions whose answers it already
    // knows can leave a row unasked, and then a wrong prefix or a wrong class in
    // that row passes everything. So this edits a copy of each table one row at
    // a time, in the ways a slip or a bad merge would (delete the row, give it
    // another class, move it by one block, halve it, double it, and for a
    // carrier flip the flag), and requires the known answers to notice every
    // edit that changes what any address is.
    //
    // "Changes what any address is" is decided, not assumed: the answer of a
    // table is constant between the edges of its rows, so comparing the two
    // tables at the start of every stretch compares them everywhere.

    fn known_answers_hold(v4: &[V4Row], v6: &[V6Row]) -> bool {
        KNOWN.iter().all(|(text, expected)| {
            let found = match ip(text) {
                IpAddr::V4(address) => classify_v4_in(v4, address),
                IpAddr::V6(address) => classify_v6_in(v4, v6, address),
            };
            found == *expected
        })
    }

    /// The start of every stretch of IPv4 space over which either table gives
    /// one answer.
    fn v4_probes(tables: [&[V4Row]; 2]) -> Vec<u32> {
        let mut probes = vec![0u32];
        for row in tables.into_iter().flatten() {
            probes.push(row.network);
            probes.extend((row.network | !mask4(row.prefix)).checked_add(1));
        }
        probes
    }

    /// As [`v4_probes`], for IPv6. Inside a carrier the answer also depends on
    /// the IPv4 table, so every IPv4 probe is placed in every carrier.
    fn v6_probes(v4: [&[V4Row]; 2], v6: [&[V6Row]; 2]) -> Vec<u128> {
        let inside = v4_probes(v4);
        let mut probes = vec![0u128];
        for row in v6.into_iter().flatten() {
            probes.push(row.network);
            probes.extend((row.network | !mask6(row.prefix)).checked_add(1));
            if row.carries_v4 {
                probes.extend(inside.iter().map(|low| row.network | u128::from(*low)));
            }
        }
        probes
    }

    /// Whether the two pairs of tables classify every address alike.
    fn same_everywhere(original: (&[V4Row], &[V6Row]), edited: (&[V4Row], &[V6Row])) -> bool {
        let v4_alike = v4_probes([original.0, edited.0]).into_iter().all(|bits| {
            let address = Ipv4Addr::from(bits);
            classify_v4_in(original.0, address) == classify_v4_in(edited.0, address)
        });
        v4_alike
            && v6_probes([original.0, edited.0], [original.1, edited.1])
                .into_iter()
                .all(|bits| {
                    let address = Ipv6Addr::from(bits);
                    classify_v6_in(original.0, original.1, address)
                        == classify_v6_in(edited.0, edited.1, address)
                })
    }

    /// The edits tried on one IPv4 row; `None` is the row deleted.
    fn v4_edits(row: V4Row) -> Vec<(&'static str, Option<V4Row>)> {
        let mut edits: Vec<(&'static str, Option<V4Row>)> = vec![("deleted", None)];
        for class in AddressClass::ALL.into_iter().filter(|c| *c != row.class) {
            edits.push(("given another class", Some(V4Row { class, ..row })));
        }
        if let Some(prefix) = row.prefix.checked_sub(1) {
            let network = row.network & mask4(prefix);
            edits.push((
                "widened by a bit",
                Some(V4Row {
                    network,
                    prefix,
                    ..row
                }),
            ));
            let next_block = 1u32.checked_shl(32u32.wrapping_sub(row.prefix));
            if let Some(bit) = next_block {
                let network = row.network ^ bit;
                edits.push(("moved to the next block", Some(V4Row { network, ..row })));
            }
        }
        if row.prefix < 32 {
            let prefix = row.prefix.wrapping_add(1);
            edits.push(("narrowed to its lower half", Some(V4Row { prefix, ..row })));
            if let Some(half) = 1u32.checked_shl(31u32.wrapping_sub(row.prefix)) {
                let network = row.network | half;
                edits.push((
                    "narrowed to its upper half",
                    Some(V4Row {
                        network,
                        prefix,
                        ..row
                    }),
                ));
            }
        }
        edits
    }

    /// The edits tried on one IPv6 row.
    fn v6_edits(row: V6Row) -> Vec<(&'static str, Option<V6Row>)> {
        let mut edits: Vec<(&'static str, Option<V6Row>)> = vec![("deleted", None)];
        for class in AddressClass::ALL.into_iter().filter(|c| *c != row.class) {
            edits.push(("given another class", Some(V6Row { class, ..row })));
        }
        let carries_v4 = !row.carries_v4;
        edits.push(("carrier flag flipped", Some(V6Row { carries_v4, ..row })));
        if let Some(prefix) = row.prefix.checked_sub(1) {
            let network = row.network & mask6(prefix);
            edits.push((
                "widened by a bit",
                Some(V6Row {
                    network,
                    prefix,
                    ..row
                }),
            ));
            if let Some(bit) = 1u128.checked_shl(128u32.wrapping_sub(row.prefix)) {
                let network = row.network ^ bit;
                edits.push(("moved to the next block", Some(V6Row { network, ..row })));
            }
        }
        if row.prefix < 128 {
            let prefix = row.prefix.wrapping_add(1);
            edits.push(("narrowed to its lower half", Some(V6Row { prefix, ..row })));
            if let Some(half) = 1u128.checked_shl(127u32.wrapping_sub(row.prefix)) {
                let network = row.network | half;
                edits.push((
                    "narrowed to its upper half",
                    Some(V6Row {
                        network,
                        prefix,
                        ..row
                    }),
                ));
            }
        }
        edits
    }

    /// `table` with the row at `index` replaced by `edited`, or removed when
    /// `edited` is `None`.
    fn with_row_edited<T: Copy>(table: &[T], index: usize, edited: Option<T>) -> Vec<T> {
        table
            .iter()
            .enumerate()
            .filter_map(|(at, row)| if at == index { edited } else { Some(*row) })
            .collect()
    }

    #[test]
    fn the_known_answers_can_fail() {
        // The harness is only evidence if it can say no.
        assert!(known_answers_hold(V4_TABLE, V6_TABLE));
        assert!(!known_answers_hold(&[], V6_TABLE));
        assert!(!known_answers_hold(V4_TABLE, &[]));
        let loopback_as_private: Vec<V4Row> = V4_TABLE
            .iter()
            .map(|row| {
                if row.class == Loopback {
                    V4Row {
                        class: Private,
                        ..*row
                    }
                } else {
                    *row
                }
            })
            .collect();
        assert!(!known_answers_hold(&loopback_as_private, V6_TABLE));
        // And the test for "no difference" can see one.
        assert!(same_everywhere((V4_TABLE, V6_TABLE), (V4_TABLE, V6_TABLE)));
        assert!(!same_everywhere(
            (V4_TABLE, V6_TABLE),
            (&loopback_as_private, V6_TABLE)
        ));
    }

    #[test]
    fn every_edit_of_a_table_row_that_changes_an_answer_is_caught_by_a_known_answer() {
        let mut survivors: Vec<String> = Vec::new();
        let mut caught = 0usize;
        let mut harmless = 0usize;
        for (index, row) in V4_TABLE.iter().enumerate() {
            for (what, edited) in v4_edits(*row) {
                let table = with_row_edited(V4_TABLE, index, edited);
                if same_everywhere((V4_TABLE, V6_TABLE), (&table, V6_TABLE)) {
                    harmless = harmless.saturating_add(1);
                } else if known_answers_hold(&table, V6_TABLE) {
                    let network = Ipv4Addr::from(row.network);
                    survivors.push(format!(
                        "IPv4 {network}/{} ({:?}): {what}",
                        row.prefix, row.class
                    ));
                } else {
                    caught = caught.saturating_add(1);
                }
            }
        }
        for (index, row) in V6_TABLE.iter().enumerate() {
            for (what, edited) in v6_edits(*row) {
                let table = with_row_edited(V6_TABLE, index, edited);
                if same_everywhere((V4_TABLE, V6_TABLE), (V4_TABLE, &table)) {
                    harmless = harmless.saturating_add(1);
                } else if known_answers_hold(V4_TABLE, &table) {
                    let network = Ipv6Addr::from(row.network);
                    survivors.push(format!(
                        "IPv6 {network}/{} ({:?}): {what}",
                        row.prefix, row.class
                    ));
                } else {
                    caught = caught.saturating_add(1);
                }
            }
        }
        assert!(
            survivors.is_empty(),
            "{} edits of a table row change what an address is, and every known answer \
             still holds. Add a known answer that the edit breaks:\n{}",
            survivors.len(),
            survivors.join("\n")
        );
        // A harness that tried nothing would pass. These are floors, not counts
        // to maintain: every row has at least this many edits that matter.
        let rows = V4_TABLE.len().saturating_add(V6_TABLE.len());
        assert!(
            caught >= rows.saturating_mul(4),
            "only {caught} edits were caught"
        );
        assert!(
            harmless <= rows.saturating_mul(2),
            "{harmless} edits changed nothing"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]

        /// MED-098 for every IPv4 address: the three ways of carrying it in
        /// IPv6 give the class that the address has on its own.
        #[test]
        fn an_ipv4_address_carried_in_ipv6_has_its_own_class(bits in any::<u32>()) {
            let plain = classify(IpAddr::V4(Ipv4Addr::from(bits)));
            let mapped = Ipv6Addr::from(0x0000_0000_0000_0000_0000_ffff_0000_0000u128 | u128::from(bits));
            let translated = Ipv6Addr::from(0x0000_0000_0000_0000_ffff_0000_0000_0000u128 | u128::from(bits));
            let nat64 = Ipv6Addr::from(0x0064_ff9b_0000_0000_0000_0000_0000_0000u128 | u128::from(bits));
            prop_assert_eq!(classify(IpAddr::V6(mapped)), plain);
            prop_assert_eq!(classify(IpAddr::V6(translated)), plain);
            prop_assert_eq!(classify(IpAddr::V6(nat64)), plain);
        }

        /// Classification is total: every address has a class, and finding it
        /// cannot panic.
        #[test]
        fn every_ipv6_address_has_a_class(bits in any::<u128>()) {
            let class = classify(IpAddr::V6(Ipv6Addr::from(bits)));
            prop_assert!(AddressClass::ALL.contains(&class));
        }

        /// The standard library's own predicates, as an oracle that shares no
        /// table with this module: whatever it calls private, loopback,
        /// link-local, unspecified, multicast, broadcast or documentation, this
        /// module refuses or classes the same way.
        #[test]
        fn the_standard_library_agrees_where_it_has_an_opinion(bits in any::<u32>()) {
            let address = Ipv4Addr::from(bits);
            let class = classify(IpAddr::V4(address));
            if address.is_private() {
                prop_assert_eq!(class, AddressClass::Private);
            }
            if address.is_loopback() {
                prop_assert_eq!(class, AddressClass::Loopback);
            }
            if address.is_link_local() {
                prop_assert!(
                    class == AddressClass::LinkLocal || class == AddressClass::CloudMetadata
                );
            }
            if address.is_unspecified() || address.octets().first() == Some(&0) {
                prop_assert_eq!(class, AddressClass::Unspecified);
            }
            if address.is_multicast() {
                prop_assert_eq!(class, AddressClass::Multicast);
            }
            if address.is_broadcast() || address.is_documentation() {
                prop_assert_eq!(class, AddressClass::Reserved);
            }
        }

        /// What no policy permits is never returned as permitted.
        #[test]
        fn a_permitted_address_is_public_private_or_loopback(bits in any::<u128>(), v4 in any::<bool>()) {
            let address = if v4 {
                IpAddr::V4(Ipv4Addr::from(u32::try_from(bits & 0xffff_ffff).unwrap_or(0)))
            } else {
                IpAddr::V6(Ipv6Addr::from(bits))
            };
            for policy in [
                EgressPolicy::public_only(),
                EgressPolicy::public_and_private(),
                EgressPolicy::public_and_private().with_loopback(),
            ] {
                if let Ok(class) = policy.check(address) {
                    prop_assert!(!class.is_always_refused());
                    prop_assert_eq!(class, classify(address));
                }
            }
        }
    }
}
