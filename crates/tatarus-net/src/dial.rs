//! Connect-time destination IP validation and DNS-rebinding defense (`R1`, `DEP-035`).
//!
//! [`Client`](crate::Client) resolves a destination's hostname at most once per
//! dial, checks **every** returned address against its [`DialPolicy`] before
//! opening a socket, and connects directly to the validated [`SocketAddr`] list
//! so a second lookup cannot rebind to a disallowed address.

use std::net::{IpAddr, SocketAddr};

use crate::client::Address;
use crate::ip_policy::IpPolicy;

/// Maximum resolved socket addresses accepted from a single DNS answer.
///
/// Caps memory and connection-attempt fan-out against adversarial or broken
/// resolvers returning oversized address sets.
pub const MAX_RESOLVED_ADDRESSES: usize = 64;

/// Connect-time IP address policy enforced before opening a TCP socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DialPolicy {
    /// Safe default for local and cluster services: permits loopback, private
    /// cluster ranges (RFC 1918, RFC 6598 shared space, IPv6 ULA) and global
    /// unicast, while blocking all cloud metadata endpoints (`169.254.0.0/16`,
    /// `100.100.100.200`, `fd00:ec2::254`), link-local, unspecified (`0.0.0.0`,
    /// `::`), multicast, broadcast, documentation/benchmarking ranges and
    /// IPv6 transition/tunnel smuggling prefixes.
    #[default]
    Default,
    /// Strict in-cluster service policy: permits private cluster ranges and
    /// global unicast while refusing loopback (`127.0.0.0/8`, `::1`), cloud
    /// metadata, link-local, unspecified, multicast and tunnelled prefixes.
    ClusterInternal,
    /// Strict external egress policy: permits globally routable unicast
    /// addresses only, refusing all private, shared, ULA, loopback, metadata,
    /// link-local and special-purpose ranges.
    PublicOnly,
}

impl DialPolicy {
    /// Converts this policy to the canonical [`IpPolicy`] backing it.
    #[must_use]
    pub const fn into_ip_policy(self) -> IpPolicy {
        match self {
            Self::Default => IpPolicy::ClusterAndLoopback,
            Self::ClusterInternal => IpPolicy::InternalBackend,
            Self::PublicOnly => IpPolicy::PublicOnly,
        }
    }

    /// Converts an [`IpPolicy`] into its corresponding [`DialPolicy`].
    #[must_use]
    pub const fn from_ip_policy(policy: IpPolicy) -> Self {
        match policy {
            IpPolicy::ClusterAndLoopback => Self::Default,
            IpPolicy::InternalBackend => Self::ClusterInternal,
            IpPolicy::PublicOnly => Self::PublicOnly,
        }
    }

    /// Whether `ip` is permitted to be dialled under this policy.
    #[must_use]
    pub fn allows(self, ip: IpAddr) -> bool {
        self.into_ip_policy().allows(ip)
    }

    /// Checks a resolved address list, requiring at least one address, at most
    /// [`MAX_RESOLVED_ADDRESSES`] addresses, and that **every** resolved IP
    /// passes [`Self::allows`].
    ///
    /// Refusing the entire answer when *any* record fails prevents split-horizon
    /// and multi-record DNS-rebinding bypasses when an earlier record resets.
    ///
    /// # Errors
    /// Returns [`RefusedAddressError`] when the set is empty, oversized, or
    /// contains a disallowed IP address.
    pub fn validate_addrs(self, addrs: &[SocketAddr]) -> Result<(), RefusedAddressError> {
        if addrs.is_empty() {
            return Err(RefusedAddressError::EmptyResolution);
        }
        if addrs.len() > MAX_RESOLVED_ADDRESSES {
            return Err(RefusedAddressError::TooManyAddresses {
                count: addrs.len(),
                max: MAX_RESOLVED_ADDRESSES,
            });
        }
        for addr in addrs {
            let ip = addr.ip();
            if !self.allows(ip) {
                return Err(RefusedAddressError::DisallowedIp { policy: self, ip });
            }
        }
        Ok(())
    }
}

/// Why connect-time destination validation refused a dial before opening a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RefusedAddressError {
    /// DNS resolution returned zero addresses.
    #[error("destination host resolved to zero socket addresses")]
    EmptyResolution,
    /// DNS resolution returned more than [`MAX_RESOLVED_ADDRESSES`] records.
    #[error("destination host resolved to {count} addresses, exceeding limit of {max}")]
    TooManyAddresses {
        /// Observed address count (capped at `max + 1`).
        count: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// At least one literal or resolved IP violates the client's [`DialPolicy`].
    #[error("destination IP {ip} is refused by dial policy {policy:?}")]
    DisallowedIp {
        /// Active dial policy that rejected the address.
        policy: DialPolicy,
        /// Disallowed IP address.
        ip: IpAddr,
    },
}

/// Resolves `address` once (or parses a literal IP without invoking DNS) and
/// validates every candidate [`SocketAddr`] against `policy`.
pub(crate) async fn resolve_and_validate(
    address: &Address,
    policy: DialPolicy,
) -> Result<Vec<SocketAddr>, ResolveError> {
    if let Ok(ip) = address.host().parse::<IpAddr>() {
        let sock = SocketAddr::new(ip, address.port());
        policy
            .validate_addrs(std::slice::from_ref(&sock))
            .map_err(ResolveError::Refused)?;
        return Ok(vec![sock]);
    }

    let resolved_iter = tokio::net::lookup_host((address.host(), address.port()))
        .await
        .map_err(ResolveError::Lookup)?;
    let cap = MAX_RESOLVED_ADDRESSES.saturating_add(1);
    let mut addrs = Vec::new();
    for sock in resolved_iter.take(cap) {
        addrs.push(sock);
    }
    policy
        .validate_addrs(&addrs)
        .map_err(ResolveError::Refused)?;
    Ok(addrs)
}

pub(crate) enum ResolveError {
    Lookup(std::io::Error),
    Refused(RefusedAddressError),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_blocks_metadata_link_local_unspecified_and_tunnels_while_allowing_loopback() {
        for allowed in [
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "10.0.0.5",
            "172.16.10.2",
            "192.168.1.20",
            "100.64.0.10",
            "fd12:3456::1",
            "93.184.216.34",
            "2606:2800:220:1:248:1893:25c8:1946",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                DialPolicy::Default.allows(ip),
                "Default should allow {allowed}"
            );
        }

        for blocked in [
            "169.254.169.254",
            "169.254.0.1",
            "::ffff:169.254.169.254",
            "100.100.100.200",
            "::ffff:100.100.100.200",
            "fd00:ec2::254",
            "0.0.0.0",
            "0.0.0.1",
            "::",
            "fe80::1",
            "fec0::1",
            "224.0.0.1",
            "255.255.255.255",
            "ff02::1",
            "192.0.2.1",
            "198.18.0.1",
            "2001:db8::1",
            "2002:7f00:1::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "64:ff9b::169.254.169.254",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::1",
            "::ffff:0:127.0.0.1",
            "100::1",
            "5f00::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                !DialPolicy::Default.allows(ip),
                "Default must block {blocked}"
            );
            assert!(
                !DialPolicy::ClusterInternal.allows(ip),
                "ClusterInternal must block {blocked}"
            );
            assert!(
                !DialPolicy::PublicOnly.allows(ip),
                "PublicOnly must block {blocked}"
            );
        }
    }

    #[test]
    fn cluster_internal_and_public_only_enforce_stricter_tiers() {
        for loopback in ["127.0.0.1", "127.255.255.254", "::1", "::ffff:127.0.0.1"] {
            let ip: IpAddr = loopback.parse().unwrap();
            assert!(DialPolicy::Default.allows(ip));
            assert!(!DialPolicy::ClusterInternal.allows(ip));
            assert!(!DialPolicy::PublicOnly.allows(ip));
        }

        for private in [
            "10.1.2.3",
            "172.20.0.1",
            "192.168.1.1",
            "100.64.1.1",
            "fd00::1",
        ] {
            let ip: IpAddr = private.parse().unwrap();
            assert!(DialPolicy::ClusterInternal.allows(ip));
            assert!(!DialPolicy::PublicOnly.allows(ip));
        }

        let public_ip: IpAddr = "93.184.216.34".parse().unwrap();
        assert!(DialPolicy::PublicOnly.allows(public_ip));
    }

    #[test]
    fn validate_addrs_rejects_empty_oversized_and_mixed_rebinding_sets() {
        assert_eq!(
            DialPolicy::Default.validate_addrs(&[]),
            Err(RefusedAddressError::EmptyResolution)
        );

        let good: SocketAddr = "10.0.0.5:8443".parse().unwrap();
        let imds: SocketAddr = "169.254.169.254:8443".parse().unwrap();
        assert_eq!(
            DialPolicy::Default.validate_addrs(&[good, imds]),
            Err(RefusedAddressError::DisallowedIp {
                policy: DialPolicy::Default,
                ip: imds.ip(),
            })
        );

        let oversized = vec![good; MAX_RESOLVED_ADDRESSES + 1];
        assert_eq!(
            DialPolicy::Default.validate_addrs(&oversized),
            Err(RefusedAddressError::TooManyAddresses {
                count: MAX_RESOLVED_ADDRESSES + 1,
                max: MAX_RESOLVED_ADDRESSES,
            })
        );
    }
}
