//! Connect-time destination IP allowlist policy for SSRF and DNS-rebinding defense (`R1`, `DEP-035`).
//!
//! [`Client`](crate::Client) resolves a destination hostname **once**, validates every
//! returned [`IpAddr`] against its [`IpPolicy`], and connects directly to the validated
//! socket addresses without issuing a second DNS lookup. If resolution returns no
//! addresses or **any** returned address is denied (including dual-stack or multi-record
//! responses mixing allowed and metadata/link-local addresses), the connection is refused
//! before a TCP SYN leaves the process (`Outcome::NotSent`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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

    /// Verifies that a resolved address set is non-empty and that **every** resolved
    /// address satisfies [`Self::allows`].
    #[must_use]
    pub fn allows_all(self, resolved: &[IpAddr]) -> bool {
        !resolved.is_empty() && resolved.iter().all(|ip| self.allows(*ip))
    }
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
}
