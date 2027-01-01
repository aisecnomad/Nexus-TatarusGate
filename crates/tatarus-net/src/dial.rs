//! Connect-time destination IP validation and DNS-rebinding defense (`R1`, `DEP-035`).
//!
//! [`Client`](crate::Client) resolves a destination's hostname at most once per
//! dial, checks **every** returned address against its [`DialPolicy`] before
//! opening a socket, and connects directly to the validated [`SocketAddr`] list
//! so a second lookup cannot rebind to a disallowed address.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::client::Address;

/// Maximum resolved socket addresses accepted from a single DNS answer.
///
/// Caps memory and connection-attempt fan-out against adversarial or broken
/// resolvers returning oversized address sets.
pub const MAX_RESOLVED_ADDRESSES: usize = 64;

/// AWS EC2 instance-metadata service over IPv6 (`fd00:ec2::254`), located
/// inside the unique-local range `fc00::/7`.
const AWS_METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// Alibaba Cloud instance-metadata service (`100.100.100.200`), located inside
/// the RFC 6598 shared address space `100.64.0.0/10`.
const ALIBABA_METADATA_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);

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
    /// Whether `ip` is permitted to be dialled under this policy.
    #[must_use]
    pub fn allows(self, ip: IpAddr) -> bool {
        match self {
            Self::Default => is_loopback_ip(ip) || is_cluster_internal_ip(ip),
            Self::ClusterInternal => is_cluster_internal_ip(ip),
            Self::PublicOnly => is_globally_routable_ip(ip),
        }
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
) -> Result<Vec<SocketAddr>, io::Error> {
    if let Ok(ip) = address.host().parse::<IpAddr>() {
        let sock = SocketAddr::new(ip, address.port());
        policy
            .validate_addrs(std::slice::from_ref(&sock))
            .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err))?;
        return Ok(vec![sock]);
    }

    let resolved_iter = tokio::net::lookup_host((address.host(), address.port())).await?;
    let cap = MAX_RESOLVED_ADDRESSES.saturating_add(1);
    let mut addrs = Vec::new();
    for sock in resolved_iter.take(cap) {
        addrs.push(sock);
    }
    policy
        .validate_addrs(&addrs)
        .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err))?;
    Ok(addrs)
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return true;
            }
            v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn is_cluster_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_cluster_internal_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_cluster_internal_v4(v4),
            None => is_cluster_internal_v6(v6),
        },
    }
}

fn is_cluster_internal_v4(v4: Ipv4Addr) -> bool {
    if v4 == ALIBABA_METADATA_V4 {
        return false;
    }
    let [a, b, _, _] = v4.octets();
    is_globally_routable_v4(v4) || v4.is_private() || (a == 100 && (b & 0xc0) == 64) // 100.64.0.0/10 shared pod/CGNAT space
}

fn is_cluster_internal_v6(v6: Ipv6Addr) -> bool {
    if v6 == AWS_METADATA_V6 {
        return false;
    }
    let [first, ..] = v6.segments();
    is_globally_routable_v6(v6) || (first & 0xfe00) == 0xfc00
}

/// Returns `true` when `ip` is a globally routable unicast address outside
/// loopback, private, CGNAT, link-local, metadata, documentation, multicast,
/// and IPv6 transition/tunnel ranges.
pub fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_globally_routable_v4(v4),
        IpAddr::V6(v6) => is_globally_routable_v6(v6),
    }
}

fn is_globally_routable_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _d] = v4.octets();
    !(a == 0 // 0.0.0.0/8 unspecified / "this network"
        || a == 10 // 10.0.0.0/8 RFC 1918
        || a == 127 // 127.0.0.0/8 loopback
        || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10 shared/CGNAT
        || (a == 169 && b == 254) // 169.254.0.0/16 link-local & cloud IMDS
        || (a == 172 && (16..=31).contains(&b)) // 172.16.0.0/12 RFC 1918
        || (a == 192 && b == 168) // 192.168.0.0/16 RFC 1918
        || (a == 192 && b == 0 && (c == 0 || c == 2)) // IETF protocol / TEST-NET-1
        || (a == 192 && b == 88 && c == 99) // 6to4 relay anycast
        || (a == 198 && (b == 18 || b == 19)) // 198.18.0.0/15 benchmarking
        || (a == 198 && b == 51 && c == 100) // TEST-NET-2
        || (a == 203 && b == 0 && c == 113) // TEST-NET-3
        || a >= 224) // 224/4 multicast + 240/4 reserved/broadcast
}

fn is_globally_routable_v6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return false;
    }
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_globally_routable_v4(mapped);
    }
    let segs = v6.segments();
    // Unique local fc00::/7 (includes fd00:ec2::254 AWS IMDSv2).
    if (segs[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-local fe80::/10 and deprecated site-local fec0::/10.
    if (segs[0] & 0xffc0) == 0xfe80 || (segs[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    // Discard-only prefix 100::/64 and SRv6 SIDs 5f00::/16.
    if (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0) || segs[0] == 0x5f00 {
        return false;
    }
    // 6to4, Teredo, benchmarking, ORCHID/ORCHIDv2, documentation.
    if segs[0] == 0x2002
        || (segs[0] == 0x2001
            && (segs[1] == 0
                || (segs[1] == 2 && segs[2] == 0)
                || (0x10..=0x2f).contains(&segs[1])
                || segs[1] == 0xdb8))
        || (segs[0] == 0x3fff && segs[1] <= 0x0fff)
    {
        return false;
    }
    // Deprecated IPv4-compatible ::/96 and SIIT ::ffff:0:0:0/96.
    if (segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0)
        || (segs[0] == 0
            && segs[1] == 0
            && segs[2] == 0
            && segs[3] == 0
            && segs[4] == 0xffff
            && segs[5] == 0)
    {
        return false;
    }
    // NAT64 well-known prefix 64:ff9b::/96 -> inspect embedded IPv4 bytes without casts.
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let [a, b] = segs[6].to_be_bytes();
        let [c, d] = segs[7].to_be_bytes();
        return is_globally_routable_v4(Ipv4Addr::new(a, b, c, d));
    }
    // NAT64 local-use prefix 64:ff9b:1::/48 -> always non-global.
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return false;
    }
    // Global unicast 2000::/3 only.
    (segs[0] & 0xe000) == 0x2000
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
