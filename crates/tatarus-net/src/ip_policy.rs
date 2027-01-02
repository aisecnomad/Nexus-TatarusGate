//! Connect-time destination IP allowlist policy for SSRF and DNS-rebinding defense (`R1`, `DEP-035`).
//!
//! [`Client`](crate::Client) resolves a destination hostname **once**, validates every
//! returned [`IpAddr`] against its [`IpPolicy`], and connects directly to the validated
//! socket addresses without issuing a second DNS lookup. Empty or oversized
//! answers and answers containing even one denied address are refused before
//! a TCP SYN leaves the process (`Outcome::NotSent`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Largest DNS answer the client will consider for one connection.
/// The entire answer is rejected if the resolver returns more records.
pub const MAX_RESOLVED_ADDRESSES: usize = 64;

/// AWS IPv6 instance-metadata service (`fd00:ec2::254`), inside `fc00::/7`.
const AWS_METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// Alibaba Cloud IPv4 instance-metadata service (`100.100.100.200`), inside `100.64.0.0/10`.
const ALIBABA_METADATA_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);

/// Connect-time destination IP allowlist enforced on every resolved address before dialling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum IpPolicy {
    /// Globally routable unicast addresses only (external SaaS and partner egress).
    ///
    /// Denies loopback, unspecified, RFC 1918 private, CGNAT (`100.64/10`), IPv6 ULA
    /// (`fc00::/7`), link-local and cloud metadata (`169.254/16`, `fe80::/10`,
    /// `fd00:ec2::254`, `100.100.100.200`), documentation, benchmarking, multicast,
    /// broadcast, reserved ranges, and non-global NAT64 / tunnelled / translated IPv6.
    PublicOnly,
    /// Globally routable plus internal cluster/private address spaces: RFC 1918
    /// (`10/8`, `172.16/12`, `192.168/16`), CGNAT/pod CIDRs (`100.64/10` excluding
    /// Alibaba IMDS `100.100.100.200`), and IPv6 ULA (`fc00::/7` excluding AWS IMDSv2
    /// `fd00:ec2::254`).
    ///
    /// Denies loopback (`127/8`, `::1`), unspecified (`0/8`, `::`), link-local and cloud
    /// metadata (`169.254/16`, `fe80::/10`), multicast, broadcast, documentation,
    /// benchmarking, reserved ranges, and IPv6 translation/tunnel bypasses (`::/96`,
    /// `::ffff:0:0:0/96`, `2002::/16`, `2001::/32`, `64:ff9b:1::/48`, `64:ff9b::/96`
    /// carrying a non-global IPv4 address, `100::/64`, `5f00::/16`, `fec0::/10`).
    InternalBackend,
    /// As [`IpPolicy::InternalBackend`], plus explicit host loopback (`127.0.0.0/8` and
    /// `::1`, including `::ffff:127.0.0.0/104`).
    ///
    /// This is the default for [`Client::new`](crate::Client::new): internal cluster
    /// services and loopback endpoints continue to work while cloud metadata services,
    /// link-local addresses, `0.0.0.0/8`, multicast, broadcast, and IPv6 tunnel/translator
    /// SSRF targets are blocked at connect time by default.
    #[default]
    ClusterAndLoopback,
}

impl IpPolicy {
    /// Returns `true` strictly if `ip` is permitted by this connect-time allowlist.
    #[must_use]
    pub fn allows(self, ip: IpAddr) -> bool {
        match self {
            Self::PublicOnly => is_globally_routable_ip(ip),
            Self::InternalBackend => is_internal_backend_ip(ip),
            Self::ClusterAndLoopback => is_cluster_or_loopback_ip(ip),
        }
    }

    /// Checks the record limit, rejects empty answers and requires every IP
    /// to pass [`Self::allows`].
    #[must_use]
    pub fn allows_all(self, resolved: &[IpAddr]) -> bool {
        self.validate_ips(resolved.iter().copied()).is_ok()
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
        self.validate_ips(addrs.iter().map(SocketAddr::ip))
    }

    fn validate_ips(
        self,
        ips: impl ExactSizeIterator<Item = IpAddr>,
    ) -> Result<(), RefusedAddressError> {
        let count = ips.len();
        if count == 0 {
            return Err(RefusedAddressError::EmptyResolution);
        }
        if count > MAX_RESOLVED_ADDRESSES {
            return Err(RefusedAddressError::TooManyAddresses {
                count,
                max: MAX_RESOLVED_ADDRESSES,
            });
        }
        for ip in ips {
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
        /// Observed address count.
        count: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// At least one literal or resolved IP violates the client's [`IpPolicy`].
    #[error("destination IP {ip} is refused by dial policy {policy:?}")]
    DisallowedIp {
        /// Active dial policy that rejected the address.
        policy: IpPolicy,
        /// Disallowed IP address.
        ip: IpAddr,
    },
}

/// Strictly globally routable unicast IP check.
#[must_use]
pub fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_globally_routable_v4(v4),
        IpAddr::V6(v6) => is_globally_routable_v6(v6),
    }
}

fn is_globally_routable_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _d] = v4.octets();
    !(a == 0 // 0.0.0.0/8 unspecified ("this host")
        || a == 10 // 10.0.0.0/8 RFC 1918
        || a == 127 // 127.0.0.0/8 loopback
        || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10 CGNAT & Alibaba IMDS
        || (a == 169 && b == 254) // 169.254.0.0/16 link-local & AWS/GCP/Azure IMDS
        || (a == 172 && (16..=31).contains(&b)) // 172.16.0.0/12 RFC 1918
        || (a == 192 && b == 168) // 192.168.0.0/16 RFC 1918
        || (a == 192 && b == 0 && (c == 0 || c == 2)) // IETF protocol / TEST-NET-1
        || (a == 192 && b == 88 && c == 99) // deprecated 6to4 relays
        || (a == 198 && (b == 18 || b == 19)) // 198.18.0.0/15 benchmarking
        || (a == 198 && b == 51 && c == 100) // TEST-NET-2
        || (a == 203 && b == 0 && c == 113) // TEST-NET-3
        || a >= 224) // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
}

fn is_globally_routable_v6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return false;
    }
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_globally_routable_v4(mapped);
    }
    let segs = v6.segments();
    // Unique local fc00::/7 (includes AWS IMDSv2 fd00:ec2::254).
    if (segs[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-local fe80::/10 and deprecated site-local fec0::/10.
    if (segs[0] & 0xffc0) == 0xfe80 || (segs[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    // Tunnel (6to4 2002::/16, Teredo 2001::/32), benchmark (2001:2::/48),
    // ORCHID/ORCHIDv2 (2001:10::/28..2001:2f::), documentation (2001:db8::/32, 3fff::/20).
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
    // Deprecated IPv4-compatible ::/96, SIIT ::ffff:0:0:0/96, discard 100::/64, SRv6 5f00::/16.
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
        || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
        || segs[0] == 0x5f00
    {
        return false;
    }
    // NAT64 well-known prefix 64:ff9b::/96 -> require embedded IPv4 to be globally routable.
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let embedded = Ipv4Addr::new(
            u8::try_from(segs[6] >> 8).unwrap_or(0),
            u8::try_from(segs[6] & 0xff).unwrap_or(0),
            u8::try_from(segs[7] >> 8).unwrap_or(0),
            u8::try_from(segs[7] & 0xff).unwrap_or(0),
        );
        return is_globally_routable_v4(embedded);
    }
    // NAT64 local-use prefix 64:ff9b:1::/48 -> never global.
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return false;
    }
    // Allow only global unicast space 2000::/3.
    (segs[0] & 0xe000) == 0x2000
}

fn is_internal_backend_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_internal_backend_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_internal_backend_v4(v4),
            None => is_internal_backend_v6(v6),
        },
    }
}

fn is_internal_backend_v4(v4: Ipv4Addr) -> bool {
    if v4 == ALIBABA_METADATA_V4 {
        return false;
    }
    if is_globally_routable_v4(v4) {
        return true;
    }
    let [a, b, _, _] = v4.octets();
    a == 10
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 100 && (64..=127).contains(&b))
}

fn is_internal_backend_v6(v6: Ipv6Addr) -> bool {
    if v6 == AWS_METADATA_V6 {
        return false;
    }
    if is_globally_routable_v6(v6) {
        return true;
    }
    // Unique local fc00::/7 (excluding AWS_METADATA_V6 above).
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

fn is_cluster_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || is_internal_backend_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.is_loopback() || is_internal_backend_v4(v4),
            None => v6.is_loopback() || is_internal_backend_v6(v6),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse()
            .unwrap_or_else(|e| panic!("bad test ip {text}: {e}"))
    }

    #[test]
    fn cloud_metadata_link_local_unspecified_and_tunnel_bypasses_denied_under_all_policies() {
        let always_denied = [
            // Cloud metadata & link-local
            "169.254.169.254",
            "169.254.170.2",
            "100.100.100.200",
            "fd00:ec2::254",
            "fe80::1",
            "fec0::1",
            // Unspecified & broadcast & multicast & reserved
            "0.0.0.0",
            "0.1.2.3",
            "::",
            "255.255.255.255",
            "224.0.0.1",
            "240.0.0.1",
            "ff02::1",
            // IPv4-mapped metadata/unspecified
            "::ffff:169.254.169.254",
            "::ffff:100.100.100.200",
            "::ffff:0.0.0.0",
            // Deprecated IPv4-compatible, SIIT, 6to4, Teredo, discard, SRv6, local NAT64
            "::169.254.169.254",
            "::127.0.0.1",
            "::ffff:0:169.254.169.254",
            "2002:a9fe:a9fe::1",
            "2001:0:4136:e378::1",
            "100::1",
            "5f00::1",
            "64:ff9b::169.254.169.254",
            "64:ff9b::127.0.0.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b:1::8.8.8.8",
            // Documentation & benchmarking
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "2001:db8::1",
            "3fff::1",
        ];
        for policy in [
            IpPolicy::PublicOnly,
            IpPolicy::InternalBackend,
            IpPolicy::ClusterAndLoopback,
        ] {
            for addr in always_denied {
                assert!(
                    !policy.allows(ip(addr)),
                    "policy {policy:?} unexpectedly allowed {addr}"
                );
            }
        }
    }

    #[test]
    fn policy_tiers_distinguish_public_internal_and_loopback() {
        let public = [
            "1.1.1.1",
            "93.184.216.34",
            "2606:4700:4700::1111",
            "64:ff9b::1.1.1.1",
        ];
        let internal = [
            "10.0.0.5",
            "172.16.4.2",
            "192.168.1.10",
            "100.64.0.1",
            "fd12:3456::1",
            "::ffff:10.0.0.5",
        ];
        let loopback = ["127.0.0.1", "127.0.1.1", "::1", "::ffff:127.0.0.1"];

        for addr in public {
            assert!(IpPolicy::PublicOnly.allows(ip(addr)), "{addr}");
            assert!(IpPolicy::InternalBackend.allows(ip(addr)), "{addr}");
            assert!(IpPolicy::ClusterAndLoopback.allows(ip(addr)), "{addr}");
        }
        for addr in internal {
            assert!(!IpPolicy::PublicOnly.allows(ip(addr)), "{addr}");
            assert!(IpPolicy::InternalBackend.allows(ip(addr)), "{addr}");
            assert!(IpPolicy::ClusterAndLoopback.allows(ip(addr)), "{addr}");
        }
        for addr in loopback {
            assert!(!IpPolicy::PublicOnly.allows(ip(addr)), "{addr}");
            assert!(!IpPolicy::InternalBackend.allows(ip(addr)), "{addr}");
            assert!(IpPolicy::ClusterAndLoopback.allows(ip(addr)), "{addr}");
        }
    }

    #[test]
    fn allows_all_rejects_empty_and_mixed_split_horizon_records() {
        assert!(!IpPolicy::ClusterAndLoopback.allows_all(&[]));
        assert!(!IpPolicy::PublicOnly.allows_all(&[ip("1.1.1.1"), ip("169.254.169.254")]));
        assert!(!IpPolicy::InternalBackend.allows_all(&[ip("10.0.0.5"), ip("127.0.0.1")]));
        assert!(!IpPolicy::ClusterAndLoopback.allows_all(&[ip("10.0.0.5"), ip("fd00:ec2::254")]));
        assert!(IpPolicy::InternalBackend.allows_all(&[ip("10.0.0.5"), ip("fd12::1")]));
    }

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
                IpPolicy::ClusterAndLoopback.allows(ip),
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
                !IpPolicy::ClusterAndLoopback.allows(ip),
                "Default must block {blocked}"
            );
            assert!(
                !IpPolicy::InternalBackend.allows(ip),
                "InternalBackend must block {blocked}"
            );
            assert!(
                !IpPolicy::PublicOnly.allows(ip),
                "PublicOnly must block {blocked}"
            );
        }
    }

    #[test]
    fn cluster_internal_and_public_only_enforce_stricter_tiers() {
        for loopback in ["127.0.0.1", "127.255.255.254", "::1", "::ffff:127.0.0.1"] {
            let ip: IpAddr = loopback.parse().unwrap();
            assert!(IpPolicy::ClusterAndLoopback.allows(ip));
            assert!(!IpPolicy::InternalBackend.allows(ip));
            assert!(!IpPolicy::PublicOnly.allows(ip));
        }

        for private in [
            "10.1.2.3",
            "172.20.0.1",
            "192.168.1.1",
            "100.64.1.1",
            "fd00::1",
        ] {
            let ip: IpAddr = private.parse().unwrap();
            assert!(IpPolicy::InternalBackend.allows(ip));
            assert!(!IpPolicy::PublicOnly.allows(ip));
        }

        let public_ip: IpAddr = "93.184.216.34".parse().unwrap();
        assert!(IpPolicy::PublicOnly.allows(public_ip));
    }

    #[test]
    fn validate_addrs_rejects_empty_oversized_and_mixed_rebinding_sets() {
        assert_eq!(
            IpPolicy::ClusterAndLoopback.validate_addrs(&[]),
            Err(RefusedAddressError::EmptyResolution)
        );

        let good: SocketAddr = "10.0.0.5:8443".parse().unwrap();
        let imds: SocketAddr = "169.254.169.254:8443".parse().unwrap();
        assert_eq!(
            IpPolicy::ClusterAndLoopback.validate_addrs(&[good, imds]),
            Err(RefusedAddressError::DisallowedIp {
                policy: IpPolicy::ClusterAndLoopback,
                ip: imds.ip(),
            })
        );

        let boundary = [good; MAX_RESOLVED_ADDRESSES];
        assert_eq!(IpPolicy::InternalBackend.validate_addrs(&boundary), Ok(()));
        assert!(IpPolicy::InternalBackend.allows_all(&[good.ip(); MAX_RESOLVED_ADDRESSES]));
        assert!(!IpPolicy::InternalBackend.allows_all(&[good.ip(); MAX_RESOLVED_ADDRESSES + 1]));
        let oversized = vec![good; MAX_RESOLVED_ADDRESSES + 1];
        assert_eq!(
            IpPolicy::ClusterAndLoopback.validate_addrs(&oversized),
            Err(RefusedAddressError::TooManyAddresses {
                count: MAX_RESOLVED_ADDRESSES + 1,
                max: MAX_RESOLVED_ADDRESSES,
            })
        );
    }
}
