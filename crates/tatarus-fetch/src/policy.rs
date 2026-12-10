//! Which destinations the client fetches from, and which addresses a
//! destination's name may resolve to.
//!
//! Two questions are kept apart because they fail differently. *May this
//! destination be fetched at all?* is answered from configuration before the
//! name is looked up. *May the connection go to this address?* is answered
//! from the resolver's reply, for every address in it, before a socket is
//! opened.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tatarus_egress::{
    PinnedOrigin, is_globally_routable_ip, validate_internal_resolved_ips, validate_resolved_ips,
};
use thiserror::Error;

/// The most destinations a policy lists.
pub const MAX_DESTINATIONS: usize = 4_096;

/// The most addresses a resolver's reply may hold. A longer reply is refused
/// whole: every address is checked, and none is skipped to make the check
/// cheaper.
pub const MAX_RESOLVED_ADDRESSES: usize = 64;

/// Which addresses a destination's name may resolve to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressRule {
    /// Every resolved address must be globally routable. A private,
    /// loopback, link-local, shared, documentation, multicast or reserved
    /// address is refused, and so is any of them carried inside an IPv6
    /// address: mapped (`::ffff:a.b.c.d`), IPv4-compatible (`::a.b.c.d`) or
    /// behind the NAT64 prefix (`MED-097`, `MED-098`).
    Public,
    /// The host is listed in the Registry or the platform floor, which lifts
    /// the block on private addresses for it (`MED-100`).
    ///
    /// What a listing admits is a list, not the complement of one: a
    /// globally routable address, or one in the private ranges where
    /// internal backends live (`10.0.0.0/8`, `172.16.0.0/12`,
    /// `192.168.0.0/16`, the shared `100.64.0.0/10` and the unique local
    /// `fc00::/7`), in its own spelling or mapped into IPv6. Every other
    /// address is refused, whatever new special-purpose block it falls in:
    /// loopback, unspecified, link-local, multicast, benchmarking and
    /// protocol-assignment space, and an IPv4 address carried in an IPv6
    /// tunnel or translation form that the check cannot follow (6to4,
    /// Teredo, `::ffff:0:a.b.c.d`).
    ///
    /// Inside those ranges the cloud metadata and platform services are
    /// refused by name: `169.254.0.0/16`, `100.100.100.200`,
    /// `168.63.129.16`, `fd00:ec2::/32` and `fd20:ce::/32`. The
    /// specification does not say whether a listing reaches that far
    /// (`MED-Q16`). This crate takes the reading that fails closed: no
    /// backend the product fetches from lives at those addresses, and a
    /// listing is a line of configuration that a mistake or a poisoned DNS
    /// answer could otherwise turn into a read of instance credentials.
    Listed,
}

/// What the client does with a destination the policy does not name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Unlisted {
    /// It is refused before its name is looked up. This is the default.
    #[default]
    Refused,
    /// It is fetched under [`AddressRule::Public`], and only on port 443.
    /// For a feature whose URLs are chosen by someone else, such as a client
    /// metadata document. The port bound keeps such a feature from being
    /// used to probe the ports of public hosts from the gateway's address.
    ///
    /// The refusals tell apart a name that resolves to a private address
    /// ([`Refusal::NotPublic`]) and one that does not resolve
    /// ([`FetchError::Resolve`](crate::FetchError::Resolve)). A caller that
    /// reports a failed fetch to whoever chose the URL reports one failure
    /// for both, or it lets them map names inside the network.
    Public,
}

/// Why a policy could not be built.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicyError {
    /// One origin was given twice. The two entries could carry different
    /// rules, and which one wins must not depend on their order.
    #[error("the destination {0} is listed twice")]
    Duplicate(PinnedOrigin),
    /// More than [`MAX_DESTINATIONS`] destinations were given.
    #[error("more than {MAX_DESTINATIONS} destinations")]
    TooMany,
}

/// Why the client refused a fetch without sending anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum Refusal {
    /// The destination is outside the allowed set. No name was looked up.
    #[error("the destination is outside the allowed set")]
    NotAllowed,
    /// The resolver returned no address.
    #[error("the host resolved to no address")]
    NoAddress,
    /// The resolver returned more than [`MAX_RESOLVED_ADDRESSES`] addresses.
    #[error("the host resolved to more than {MAX_RESOLVED_ADDRESSES} addresses")]
    TooManyAddresses,
    /// At least one resolved address is not globally routable, and the
    /// destination is not listed. No connection was opened, to that address
    /// or to any other in the reply.
    #[error("the host resolved to an address that is not public, and it is not listed")]
    NotPublic,
    /// At least one resolved address is a loopback, unspecified, link-local,
    /// multicast or cloud metadata address. A listing does not lift this.
    #[error("the host resolved to a loopback, link-local, multicast or cloud metadata address")]
    LocalOrMetadata,
    /// At least one resolved address of a listed destination is neither
    /// public nor in a private range: special-purpose space, or an IPv4
    /// address in an IPv6 tunnel or translation form. A listing does not
    /// lift this.
    #[error("the host resolved to an address that is neither public nor private")]
    NotPrivate,
}

/// The allowed set of destinations and the address rule of each.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FetchPolicy {
    destinations: BTreeMap<PinnedOrigin, AddressRule>,
    unlisted: Unlisted,
}

impl FetchPolicy {
    /// Builds a policy from the destinations it names and what it does with
    /// any other.
    ///
    /// A destination is an origin: scheme, host and port. Listing
    /// `https://idp.example.com` says nothing about port 8443 on the same
    /// host. The specification speaks of a listed *host*; keying on the
    /// origin is the narrower reading and matches how the Registry pins a
    /// destination.
    ///
    /// # Errors
    /// Returns [`PolicyError`] when an origin appears twice or there are too
    /// many.
    pub fn new(
        destinations: impl IntoIterator<Item = (PinnedOrigin, AddressRule)>,
        unlisted: Unlisted,
    ) -> Result<Self, PolicyError> {
        let mut map = BTreeMap::new();
        for (origin, rule) in destinations {
            if map.len() >= MAX_DESTINATIONS {
                return Err(PolicyError::TooMany);
            }
            if map.contains_key(&origin) {
                return Err(PolicyError::Duplicate(origin));
            }
            map.insert(origin, rule);
        }
        Ok(Self {
            destinations: map,
            unlisted,
        })
    }

    /// The address rule for `origin`, or the refusal when the policy does
    /// not allow it.
    ///
    /// # Errors
    /// Returns [`Refusal::NotAllowed`] for a destination the policy does not
    /// name, unless the policy fetches unlisted destinations as public.
    pub fn rule_for(&self, origin: &PinnedOrigin) -> Result<AddressRule, Refusal> {
        match (self.destinations.get(origin), self.unlisted) {
            (Some(rule), _) => Ok(*rule),
            (None, Unlisted::Public) if origin.port() == UNLISTED_PORT => Ok(AddressRule::Public),
            (None, Unlisted::Public) => Err(Refusal::NotAllowed),
            (None, Unlisted::Refused) => Err(Refusal::NotAllowed),
        }
    }

    /// Whether the policy names `origin`, whatever its rule.
    #[must_use]
    pub fn names(&self, origin: &PinnedOrigin) -> bool {
        self.destinations.contains_key(origin)
    }

    /// How many destinations the policy names.
    #[must_use]
    pub fn len(&self) -> usize {
        self.destinations.len()
    }

    /// Whether the policy names no destination.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.destinations.is_empty()
    }
}

/// Checks a resolver's reply against the rule of the destination it is for.
///
/// Every address must pass. One bad address refuses the whole reply, because
/// a reply that mixes a public address with a private one is how a hostile
/// name server gets a second chance: the client would otherwise be free to
/// pick the private one, now or on a retry.
///
/// The address tests are the egress enforcement point's
/// ([`validate_resolved_ips`], [`validate_internal_resolved_ips`]), so the
/// product has one definition of a public address and one of a forbidden
/// one.
///
/// # Errors
/// Returns the [`Refusal`] that names what was wrong with the reply.
pub fn check_addresses(rule: AddressRule, resolved: &[IpAddr]) -> Result<(), Refusal> {
    if resolved.is_empty() {
        return Err(Refusal::NoAddress);
    }
    if resolved.len() > MAX_RESOLVED_ADDRESSES {
        return Err(Refusal::TooManyAddresses);
    }
    match rule {
        AddressRule::Public => {
            validate_resolved_ips(resolved).map_err(|_| Refusal::NotPublic)?;
        }
        AddressRule::Listed => {
            validate_internal_resolved_ips(resolved).map_err(|_| Refusal::LocalOrMetadata)?;
        }
    }
    if resolved.iter().copied().any(is_platform_service) {
        return Err(Refusal::LocalOrMetadata);
    }
    if rule == AddressRule::Listed && !resolved.iter().copied().all(is_public_or_private) {
        return Err(Refusal::NotPrivate);
    }
    Ok(())
}

/// The one port an unlisted destination is fetched on.
const UNLISTED_PORT: u16 = 443;

/// The IPv4 address an IPv6 address carries in a form a host or translator
/// on the path delivers to it: mapped (`::ffff:0:0/96`) or behind the NAT64
/// well-known prefix (`64:ff9b::/96`).
fn carried_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return Some(mapped);
    }
    match v6.segments() {
        [0x0064, 0xff9b, 0, 0, 0, 0, high, low] => {
            let [a, b] = high.to_be_bytes();
            let [c, d] = low.to_be_bytes();
            Some(Ipv4Addr::new(a, b, c, d))
        }
        _ => None,
    }
}

/// A cloud platform service that answers on an address a public or
/// private check would admit, in any spelling the client can be handed.
fn is_platform_service(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_platform_service_v4(v4),
        IpAddr::V6(v6) => carried_v4(v6).map_or_else(
            || {
                // AWS (`fd00:ec2::254` metadata, `::23` pod identity) and
                // Google Cloud (`fd20:ce::254` metadata) put their platform
                // services in unique local space.
                matches!(v6.segments(), [0xfd00, 0x0ec2, ..] | [0xfd20, 0x00ce, ..])
            },
            is_platform_service_v4,
        ),
    }
}

fn is_platform_service_v4(v4: Ipv4Addr) -> bool {
    // Azure's WireServer is globally routable, and the Alibaba Cloud
    // metadata service sits in shared address space. Link-local space,
    // where the other providers' metadata services live, is refused by
    // both rules already.
    v4 == Ipv4Addr::new(168, 63, 129, 16) || v4 == Ipv4Addr::new(100, 100, 100, 200)
}

/// Whether a listed destination may resolve to `ip`: a globally routable
/// address or one in a private range, in its own spelling or carried in
/// IPv6. Everything else is refused, so a block this crate does not know of
/// is refused too.
fn is_public_or_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_or_private_v4(v4),
        IpAddr::V6(v6) => carried_v4(v6).map_or_else(
            || {
                let [first, ..] = v6.segments();
                // Unique local space, `fc00::/7`.
                is_globally_routable_ip(IpAddr::V6(v6)) || (first & 0xfe00) == 0xfc00
            },
            is_public_or_private_v4,
        ),
    }
}

fn is_public_or_private_v4(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    is_globally_routable_ip(IpAddr::V4(v4))
        || a == 10
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 100 && (64..=127).contains(&b))
}
