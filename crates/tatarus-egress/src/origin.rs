//! SSRF-hardened canonical HTTPS origins and destination IP validation
//! (`SUP-056`, `OPS-030`, `DEP-035`, `REL-074`).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned when parsing or validating an outbound destination origin.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OriginError {
    /// Destination scheme is missing or not `https`.
    #[error("outbound origin must use the https scheme")]
    NonHttpsScheme,
    /// Origin contained userinfo (`@`), backslash, whitespace, control bytes or path segments.
    #[error("outbound origin contains forbidden syntax or path/userinfo components")]
    MalformedOrigin,
    /// Hostname is empty, too long, a literal IP address, or fails RFC 1035/1123 syntax.
    #[error("outbound host is invalid or a disallowed literal IP address")]
    InvalidHost,
    /// Port is zero or unparseable.
    #[error("outbound port is invalid")]
    InvalidPort,
    /// Resolved IP address set is empty or contains a non-globally-routable IP (SSRF defense).
    #[error("resolved destination IP is empty or non-globally-routable")]
    NonGlobalResolvedIp,
    /// Resolved IP address set of an internal destination contains an
    /// address outside the internal allowlist: one that is neither globally
    /// routable nor private, shared or unique-local, such as a loopback,
    /// unspecified, link-local, multicast or tunnelled address, or a
    /// cloud-metadata address (SSRF defense; see
    /// [`validate_internal_resolved_ips`]).
    #[error(
        "resolved destination IP is outside the internal backend allowlist: a loopback, unspecified, link-local, multicast, tunnelled, special-purpose or cloud-metadata address"
    )]
    LocalOrMetadataResolvedIp,
}

/// Canonical, SSRF-hardened HTTPS origin (`https://<lowercase-hostname>:<port>`).
///
/// Rejects userinfo, paths, queries, fragments, control characters, trailing
/// dots, literal IP addresses and non-HTTPS schemes at construction time so
/// pinned-origin equality (`SUP-056`, `OPS-030`) is exact and unambiguous.
///
/// [`parse`](Self::parse) is the only constructor. Serialisation goes through
/// the canonical string in both directions, so a deserialised origin has
/// passed the same checks as one parsed at runtime: a configuration file or
/// route store cannot smuggle `localhost`, `169.254.169.254`, a trailing dot or
/// port `0` into a pinned origin by spelling out the fields (`CC-SWARM-023`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PinnedOrigin {
    host: String,
    port: u16,
}

impl PinnedOrigin {
    /// Parses and canonicalizes an HTTPS origin such as `https://api.partner.example`
    /// or `https://api.partner.example:8443`.
    ///
    /// # Errors
    /// Returns [`OriginError`] if the input is not a strict `https://host[:port]`
    /// origin with a valid DNS hostname (no literal IPs, no userinfo, no paths).
    pub fn parse(raw: &str) -> Result<Self, OriginError> {
        if raw.is_empty()
            || raw.len() > 300
            || raw.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b'\\')
        {
            return Err(OriginError::MalformedOrigin);
        }

        let Some((scheme, rest)) = raw.split_once("://") else {
            return Err(OriginError::NonHttpsScheme);
        };
        if !scheme.eq_ignore_ascii_case("https") {
            return Err(OriginError::NonHttpsScheme);
        }
        if rest.is_empty()
            || rest.contains('@')
            || rest.contains('/')
            || rest.contains('?')
            || rest.contains('#')
        {
            return Err(OriginError::MalformedOrigin);
        }

        let (host_raw, port) = if let Some((h, p_str)) = rest.rsplit_once(':') {
            if h.contains(':') {
                // Rejects IPv6 brackets or multiple colons.
                return Err(OriginError::InvalidHost);
            }
            let p: u16 = p_str.parse().map_err(|_| OriginError::InvalidPort)?;
            if p == 0 {
                return Err(OriginError::InvalidPort);
            }
            (h, p)
        } else {
            (rest, 443_u16)
        };

        let host = host_raw.to_ascii_lowercase();
        if !is_valid_external_hostname(&host) {
            return Err(OriginError::InvalidHost);
        }

        Ok(Self { host, port })
    }

    /// Lowercase canonical DNS hostname.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Canonical TCP port (443 by default).
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Canonical serialized origin string (`https://<host>:<port>`).
    #[must_use]
    pub fn canonical_string(&self) -> String {
        format!("https://{}:{}", self.host, self.port)
    }
}

impl fmt::Display for PinnedOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "https://{}:{}", self.host, self.port)
    }
}

impl TryFrom<String> for PinnedOrigin {
    type Error = OriginError;

    /// Parses through [`PinnedOrigin::parse`], so every deserialised origin is
    /// canonical and SSRF-checked.
    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw)
    }
}

impl TryFrom<&str> for PinnedOrigin {
    type Error = OriginError;

    fn try_from(raw: &str) -> Result<Self, Self::Error> {
        Self::parse(raw)
    }
}

impl From<PinnedOrigin> for String {
    /// The canonical `https://<host>:<port>` spelling; the form
    /// [`PinnedOrigin::parse`] accepts back unchanged.
    fn from(origin: PinnedOrigin) -> Self {
        origin.canonical_string()
    }
}

/// Validates a lowercase DNS hostname and rejects literal IPs, trailing dots,
/// single-label internal names (like `localhost` or `metadata`), and invalid labels.
fn is_valid_external_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.ends_with('.') || host.starts_with('.') {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return false;
    }
    // Reject single-label hostnames (`localhost`, `metadata`, `kubernetes`) and `.local`/`.internal`.
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    if matches!(
        labels.last().copied(),
        Some("localhost" | "local" | "internal" | "localdomain")
    ) {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
    }
    // The last label must start with a letter, as every IANA top-level domain
    // does, `xn--` included (`CCA-010`). `inet_aton`, and the `getaddrinfo`
    // built on it, read `0x7f.0x1`, `127.0.0.0x1`, `0177.0.0.01`, `127.1` and
    // `2130706433.0` as 127.0.0.1 or the metadata address, so a numeric last
    // label is an address in disguise. The rule also refuses spellings no
    // resolver reads as an address but no registry issues either
    // (`127.0.0.1a`, `1e3.1e3`). It is stricter than the predicate
    // `tatarus_core` applies to a resource URI's host, which refuses the
    // decimal and `0x` spellings alone: a pinned origin is where a disguised
    // address would reach the network, so it takes the allowlist.
    labels
        .last()
        .is_some_and(|tld| last_label_names_a_domain(tld.as_bytes()))
}

/// Whether a lowercase DNS label can be a top-level domain: it starts with an
/// ASCII letter. Every IANA top-level domain does, the `xn--` punycode labels
/// included, and no spelling a resolver library reads as an IPv4 part does, so
/// this one check covers decimal, octal, hexadecimal, short and 32-bit forms.
const fn last_label_names_a_domain(label: &[u8]) -> bool {
    matches!(label.first(), Some(b) if b.is_ascii_lowercase())
}

/// Returns `true` strictly if `ip` is a globally routable unicast address,
/// blocking every SSRF target class:
/// - IPv4 loopback (`127.0.0.0/8`), unspecified (`0.0.0.0/8`), RFC 1918 private
///   (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64.0.0/10`), link-local /
///   cloud metadata (`169.254.0.0/16`), benchmark (`198.18.0.0/15`), documentation
///   (`192.0.2/24`, `198.51.100/24`, `203.0.113/24`), multicast (`224/4`),
///   reserved/broadcast (`240/4`).
/// - IPv6 loopback (`::1`), unspecified (`::`), unique local (`fc00::/7`, including
///   AWS EC2 IMDSv2 `fd00:ec2::254`), link-local (`fe80::/10`), multicast (`ff00::/8`),
///   documentation (`2001:db8::/32`), IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible,
///   and NAT64 well-known prefix (`64:ff9b::/96` & `64:ff9b:1::/48`) carrying a
///   non-global IPv4 address.
#[must_use]
pub fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_globally_routable_v4(v4),
        IpAddr::V6(v6) => is_globally_routable_v6(v6),
    }
}

fn is_globally_routable_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _d] = v4.octets();
    if a == 0 // 0.0.0.0/8
        || a == 10 // 10.0.0.0/8 RFC 1918
        || a == 127 // 127.0.0.0/8 loopback
        || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10 CGNAT
        || (a == 169 && b == 254) // 169.254.0.0/16 link-local & cloud IMDS
        || (a == 172 && (16..=31).contains(&b)) // 172.16.0.0/12 RFC 1918
        || (a == 192 && b == 168) // 192.168.0.0/16 RFC 1918
        || (a == 192 && b == 0 && (c == 0 || c == 2)) // IETF protocol / TEST-NET-1
        || (a == 192 && b == 88 && c == 99) // deprecated 6to4 relays
        || (a == 198 && (b == 18 || b == 19)) // 198.18.0.0/15 benchmarking
        || (a == 198 && b == 51 && c == 100) // TEST-NET-2
        || (a == 203 && b == 0 && c == 113) // TEST-NET-3
        || a >= 224
    // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
    {
        return false;
    }
    true
}

fn is_globally_routable_v6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return false;
    }
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_globally_routable_v4(mapped);
    }
    let segs = v6.segments();
    // Unique local addresses fc00::/7 (includes fd00:ec2::254 IMDSv2).
    if (segs[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-local unicast fe80::/10 and deprecated site-local fec0::/10.
    if (segs[0] & 0xffc0) == 0xfe80 || (segs[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    // Tunnel, benchmark, ORCHID/ORCHIDv2 and documentation prefixes.
    if segs[0] == 0x2002
        || (segs[0] == 0x2001
            && (segs[1] == 0
                || (segs[1] == 2 && segs[2] == 0)
                || (0x10..=0x2f).contains(&segs[1])
                || segs[1] == 0xdb8))
        || (segs[0] == 0x3fff && segs[1] <= 0xfff)
    {
        return false;
    }
    // IPv4-compatible ::a.b.c.d (deprecated, high SSRF bypass risk).
    if segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0
    {
        return false;
    }
    // NAT64 well-known prefix 64:ff9b::/96 -> inspect embedded IPv4 address.
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_globally_routable_v4(embedded);
    }
    // NAT64 local-use prefix 64:ff9b:1::/48 -> always non-global.
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return false;
    }
    // Only allow global unicast space 2000::/3.
    (segs[0] & 0xe000) == 0x2000
}

/// Verifies that a DNS resolution result is non-empty and that EVERY resolved
/// address is globally routable (DNS-rebinding and SSRF defense).
///
/// # Errors
/// Returns [`OriginError::NonGlobalResolvedIp`] if `resolved` is empty or any
/// entry is private, loopback, link-local, metadata, multicast or reserved.
pub fn validate_resolved_ips(resolved: &[IpAddr]) -> Result<(), OriginError> {
    if resolved.is_empty() {
        return Err(OriginError::NonGlobalResolvedIp);
    }
    if resolved.iter().all(|ip| is_globally_routable_ip(*ip)) {
        Ok(())
    } else {
        Err(OriginError::NonGlobalResolvedIp)
    }
}

/// Verifies the resolved address set of an internal destination
/// (`DestinationClass::InternalBackend`, `DEP-035`).
///
/// The check is an allowlist. An address passes only if it is one an
/// external route would pass ([`is_globally_routable_ip`]), or one of the
/// private spaces internal backends live in: RFC 1918 (`10.0.0.0/8`,
/// `172.16.0.0/12`, `192.168.0.0/16`), the shared address space
/// (`100.64.0.0/10`, which clusters use for pod networks) and IPv6 unique
/// local addresses (`fc00::/7`). Two addresses inside those spaces are cloud
/// instance-metadata services and are refused by name: Alibaba Cloud's
/// `100.100.100.200` and AWS's `fd00:ec2::254`. An IPv4 address mapped into
/// IPv6 (`::ffff:0:0/96`) is judged as the IPv4 address it names.
///
/// Everything else is refused, so a range nobody listed cannot slip
/// through: loopback, unspecified (`0.0.0.0/8`, which a connect treats as
/// this host), link-local and cloud metadata (`169.254.0.0/16`), multicast,
/// reserved and broadcast; documentation and benchmarking ranges; and every
/// IPv6 form that embeds an IPv4 address this check would have to see
/// through, or carries traffic to a translator or tunnel the gateway does not
/// control: the whole of `::/96` including the deprecated IPv4-compatible
/// form (`::127.0.0.1`), SIIT's IPv4-translated form (`::ffff:0:0:0/96`),
/// 6to4 (`2002::/16`), Teredo (`2001::/32`), NAT64 (`64:ff9b::/96` carrying
/// a non-global IPv4 address, and all of `64:ff9b:1::/48`), the discard
/// prefix (`100::/64`), SRv6 SIDs (`5f00::/16`), deprecated site-local
/// (`fec0::/10`), link-local (`fe80::/10`) and multicast (`ff00::/8`). No
/// exception is made for tests.
///
/// # Errors
/// Returns [`OriginError::NonGlobalResolvedIp`] if `resolved` is empty, as
/// [`validate_resolved_ips`] does, and
/// [`OriginError::LocalOrMetadataResolvedIp`] if any entry is not an
/// address the allowlist above admits.
pub fn validate_internal_resolved_ips(resolved: &[IpAddr]) -> Result<(), OriginError> {
    if resolved.is_empty() {
        return Err(OriginError::NonGlobalResolvedIp);
    }
    if resolved.iter().all(|ip| is_internal_backend_ip(*ip)) {
        Ok(())
    } else {
        Err(OriginError::LocalOrMetadataResolvedIp)
    }
}

/// AWS instance-metadata service over IPv6 (`fd00:ec2::254`).
const AWS_METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// Alibaba Cloud instance-metadata service (`100.100.100.200`). It sits in
/// the shared address space (`100.64.0.0/10`), which internal backends may
/// use, so it is named on its own.
const ALIBABA_METADATA_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);

/// Whether `ip` may be dialled on an internal route (see
/// [`validate_internal_resolved_ips`]). Anything not admitted here is refused.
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
    let [a, b, _, _] = v4.octets();
    is_globally_routable_v4(v4)
        || v4.is_private() // 10/8, 172.16/12, 192.168/16 (RFC 1918)
        || (a == 100 && (b & 0xc0) == 64) // 100.64.0.0/10 shared address space
}

fn is_internal_backend_v6(v6: Ipv6Addr) -> bool {
    if v6 == AWS_METADATA_V6 {
        return false;
    }
    let [first, ..] = v6.segments();
    // `is_globally_routable_v6` admits only `2000::/3` outside the tunnel,
    // documentation and benchmarking prefixes, and a NAT64 well-known address
    // only when the IPv4 address it carries is itself global.
    is_globally_routable_v6(v6) || (first & 0xfe00) == 0xfc00 // fc00::/7 unique local
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Addresses an internal backend may legitimately resolve to.
    const INTERNAL_BACKENDS: &[&str] = &[
        // RFC 1918, edges included.
        "10.0.0.1",
        "10.255.255.255",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.0.1",
        "192.168.1.1",
        // Shared address space, used for pod networks, edges included.
        "100.64.0.1",
        "100.100.100.199",
        "100.100.100.201",
        "100.127.255.254",
        // Unique local, edges included, next to the AWS metadata address.
        "fc00::1",
        "fd12:3456::1",
        "fd12:3456:789a::10",
        "fd00:ec2::253",
        "fd00:ec2::255",
        "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        // IPv4-mapped forms are judged as the IPv4 address.
        "::ffff:10.0.0.1",
        "::ffff:192.168.1.1",
        "::ffff:100.64.0.1",
        "::ffff:93.184.216.34",
        // Public addresses an external route would take too.
        "93.184.216.34",
        "8.8.8.8",
        "2606:2800:220:1:248:1893:25c8:1946",
        "2a00:1450:4001:80b::200e",
        // A NAT64 well-known address carrying a global IPv4 address reaches
        // that global address, as an external route would.
        "64:ff9b::93.184.216.34",
    ];

    /// Addresses no internal route may dial, grouped by why.
    const NOT_INTERNAL_BACKENDS: &[&str] = &[
        // Loopback, unspecified and "this network", in IPv4.
        "127.0.0.1",
        "127.255.255.254",
        "0.0.0.0",
        "0.1.2.3",
        // Link-local and cloud metadata.
        "169.254.169.254",
        "169.254.0.1",
        "100.100.100.200",
        "fd00:ec2::254",
        // Multicast, reserved and broadcast.
        "224.0.0.1",
        "239.255.255.250",
        "240.0.0.1",
        "255.255.255.255",
        "ff02::1",
        "ff05::1:3",
        // IPv4 special-purpose space that is neither public nor private.
        "192.0.0.8",
        "192.0.2.1",
        "198.18.0.1",
        "198.19.255.254",
        "198.51.100.1",
        "203.0.113.1",
        "192.88.99.1",
        // IPv4-mapped forms of refused IPv4 addresses.
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:0.0.0.0",
        "::ffff:100.100.100.200",
        "::ffff:224.0.0.1",
        // `::/96`: unspecified, loopback and IPv4-compatible, whatever the
        // IPv4 address it names.
        "::",
        "::1",
        "::127.0.0.1",
        "::169.254.169.254",
        "::0.0.0.2",
        "::10.0.0.1",
        "::93.184.216.34",
        // SIIT IPv4-translated (`::ffff:0:0:0/96`, RFC 2765).
        "::ffff:0:7f00:1",
        "::ffff:0:a9fe:a9fe",
        "::ffff:0:a00:1",
        // 6to4 (`2002::/16`) embedding any IPv4 address.
        "2002:7f00:1::1",
        "2002:a9fe:a9fe::1",
        "2002:a00:1::1",
        "2002:5db8:d822::1",
        // Teredo (`2001::/32`) and the rest of the IETF protocol space it
        // shares a prefix with that the external check refuses.
        "2001::1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",
        "2001:2::1",
        "2001:10::1",
        "2001:2f::1",
        // Documentation.
        "2001:db8::1",
        "3fff::1",
        "3fff:fff::1",
        // NAT64 well-known prefix carrying a non-global IPv4 address, and the
        // whole local-use prefix, whatever it carries.
        "64:ff9b::127.0.0.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b::10.0.0.1",
        "64:ff9b::192.168.1.1",
        "64:ff9b::100.100.100.200",
        "64:ff9b:1::1",
        "64:ff9b:1::a00:1",
        "64:ff9b:1::5db8:d822",
        // The rest of `64:ff9b::/32` outside both NAT64 prefixes.
        "64:ff9b:2::1",
        // Discard-only (`100::/64`).
        "100::1",
        "100::ffff:ffff:ffff:ffff",
        // SRv6 SIDs (`5f00::/16`).
        "5f00::1",
        // Deprecated site-local (`fec0::/10`) and link-local (`fe80::/10`).
        "fec0::1",
        "feff:ffff::1",
        "fe80::1",
        "febf:ffff::1",
        // Outside `2000::/3` and `fc00::/7` altogether.
        "1::1",
        "4000::1",
        "e000::1",
    ];

    /// `CA-M2`: an internal route takes private, shared, unique-local and
    /// public addresses, and refuses every other address, in every
    /// spelling. The check is an allowlist, so the refused table names each
    /// IPv6 prefix that embeds or tunnels to an IPv4 address the former
    /// denylist let through.
    #[test]
    fn internal_addresses_admit_private_space_and_refuse_local_ones_in_any_form() {
        for backend in INTERNAL_BACKENDS {
            let ip: IpAddr = backend.parse().unwrap();
            assert!(is_internal_backend_ip(ip), "{backend} is a backend");
            assert_eq!(validate_internal_resolved_ips(&[ip]), Ok(()), "{backend}");
        }
        for refused in NOT_INTERNAL_BACKENDS {
            let ip: IpAddr = refused.parse().unwrap();
            assert!(!is_internal_backend_ip(ip), "{refused} is refused");
            for set in [
                vec![ip],
                vec!["10.0.0.1".parse().unwrap(), ip],
                vec![ip, "fd12::1".parse().unwrap()],
            ] {
                assert_eq!(
                    validate_internal_resolved_ips(&set),
                    Err(OriginError::LocalOrMetadataResolvedIp),
                    "{set:?}"
                );
            }
        }
        assert_eq!(
            validate_internal_resolved_ips(&[]),
            Err(OriginError::NonGlobalResolvedIp)
        );
    }

    /// Every address an external route admits, an internal route admits too:
    /// the internal allowlist only adds private space to the external one.
    #[test]
    fn the_internal_allowlist_extends_the_external_one() {
        for raw in INTERNAL_BACKENDS.iter().chain(NOT_INTERNAL_BACKENDS) {
            let ip: IpAddr = raw.parse().unwrap();
            if is_globally_routable_ip(ip) {
                assert!(
                    is_internal_backend_ip(ip),
                    "{raw} is global but refused internally"
                );
            }
        }
        for v4 in (0..=u8::MAX).map(|a| Ipv4Addr::new(a, 1, 2, 3)) {
            for ip in [IpAddr::V4(v4), IpAddr::V6(v4.to_ipv6_mapped())] {
                if is_globally_routable_ip(ip) {
                    assert!(is_internal_backend_ip(ip), "{ip}");
                }
            }
        }
    }

    #[test]
    fn canonicalizes_valid_https_origins_and_rejects_ssrf_variants() {
        let o = PinnedOrigin::parse("HTTPS://API.Partner.Example").unwrap();
        assert_eq!(o.host(), "api.partner.example");
        assert_eq!(o.port(), 443);
        assert_eq!(o.canonical_string(), "https://api.partner.example:443");

        assert!(PinnedOrigin::parse("http://api.partner.example").is_err());
        assert!(PinnedOrigin::parse("https://169.254.169.254").is_err());
        assert!(PinnedOrigin::parse("https://localhost").is_err());
        assert!(PinnedOrigin::parse("https://metadata.google.internal").is_err());
        assert!(PinnedOrigin::parse("https://allowed.example@evil.example").is_err());
        assert!(PinnedOrigin::parse("https://api.partner.example/path").is_err());
        assert!(PinnedOrigin::parse("https://api.partner.example.").is_err());
        assert!(PinnedOrigin::parse("https://api.partner.example:0").is_err());
    }

    /// `CC-SWARM-023`: deserialisation must run the same checks as `parse`.
    /// A struct-shaped document naming the private fields is not an origin at
    /// all, and a string that `parse` refuses is refused here too.
    #[test]
    fn deserialization_goes_through_parse_and_refuses_ssrf_origins() {
        use serde::Deserialize as _;
        use serde::de::IntoDeserializer as _;
        use serde::de::value::{Error as DeError, MapDeserializer, StringDeserializer};

        fn from_string(raw: &str) -> Result<PinnedOrigin, DeError> {
            PinnedOrigin::deserialize(StringDeserializer::<DeError>::new(raw.to_owned()))
        }

        let accepted = from_string("HTTPS://API.Partner.Example").unwrap();
        assert_eq!(
            accepted,
            PinnedOrigin::parse("https://api.partner.example").unwrap()
        );
        assert_eq!(
            accepted.canonical_string(),
            "https://api.partner.example:443"
        );

        for refused in [
            "https://localhost",
            "https://169.254.169.254",
            "https://metadata.google.internal",
            "https://[fd00:ec2::254]",
            "https://api.partner.example.",
            "https://api.partner.example:0",
            "http://api.partner.example",
            "https://allowed.example@evil.example",
            "",
        ] {
            assert!(
                from_string(refused).is_err(),
                "deserialising {refused:?} must fail like parse does"
            );
        }

        // The field-by-field encoding the derive used to accept is no longer an
        // origin: a map is not a string, and the hostname inside it would have
        // failed `parse` anyway.
        let smuggled = MapDeserializer::<_, DeError>::new(
            [
                ("host", "localhost".into_deserializer()),
                ("port", "443".into_deserializer()),
            ]
            .into_iter(),
        );
        assert!(PinnedOrigin::deserialize(smuggled).is_err());
    }

    #[test]
    fn serialization_round_trips_through_the_canonical_string() {
        let origin = PinnedOrigin::parse("https://API.partner.example:8443").unwrap();
        let text = String::from(origin.clone());
        assert_eq!(text, "https://api.partner.example:8443");
        assert_eq!(PinnedOrigin::try_from(text).unwrap(), origin);
        assert_eq!(
            PinnedOrigin::try_from(origin.to_string().as_str()).unwrap(),
            origin
        );
    }

    #[test]
    fn blocks_all_ssrf_ip_ranges_including_ipv4_mapped_and_nat64() {
        let blocked = [
            "192.88.99.1",
            "2002::1",
            "2001::1",
            "2001:2::1",
            "2001:1f::1",
            "2001:2f::1",
            "3fff::1",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "::",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "::ffff:127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b::10.0.0.1",
            "64:ff9b:1::1",
        ];
        for s in blocked {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!is_globally_routable_ip(ip), "expected {s} to be blocked");
        }

        assert!(is_globally_routable_ip("93.184.216.34".parse().unwrap()));
        assert!(is_globally_routable_ip(
            "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()
        ));
    }

    /// `CCA-010`: a host whose last label the resolver reads as a number is an
    /// IPv4 literal in disguise, whether the parts are decimal, octal or
    /// hexadecimal, and `parse` refuses it as it refuses the dotted-decimal
    /// spelling. Case is folded before the check, so the uppercase `0X` prefix
    /// is caught too. A numeric or hex-looking label anywhere but last stays
    /// legal, because the resolver reads such a name as a name.
    #[test]
    fn refuses_every_last_label_that_does_not_start_with_a_letter() {
        let disguised = [
            "0x7f.0x1",
            "127.0.0.0x1",
            "0x7f.0.0.0x1",
            "0177.0.0.01",
            "0xa9.0xfe.0xa9.0xfe",
            "0x7f.0x0.0x0.0x1",
            "0X7F.0X1",
            "0xa9fea9fe.0x",
            "api.partner.0x",
            "api.partner.0177",
            // Short and 32-bit forms `inet_aton` also reads as addresses.
            "127.1",
            "2130706433.0",
            "0x.0x",
            "08.08",
            // No resolver reads these as addresses; no registry issues them either.
            "127.0.0.1a",
            "1e3.1e3",
            "0b1.0b1",
            "example.123abc",
            "api.partner.1-example",
        ];
        for host in disguised {
            assert!(
                PinnedOrigin::parse(&format!("https://{host}")).is_err(),
                "expected {host} to be refused as an IPv4 literal in disguise"
            );
            assert!(
                PinnedOrigin::parse(&format!("https://{host}:8443")).is_err(),
                "expected {host}:8443 to be refused as an IPv4 literal in disguise"
            );
        }

        let names = [
            "0x1.partner.example",
            "0177.partner.example",
            "7f.example",
            "0xg.example",
            "1password.example",
            "example.xn--p1ai",
            "api.partner.x1",
        ];
        for host in names {
            let origin = PinnedOrigin::parse(&format!("https://{host}")).unwrap();
            assert_eq!(
                origin.host(),
                host,
                "a label that is not last may be numeric; a last label starting with a letter names a domain"
            );
        }

        assert!(last_label_names_a_domain(b"example"));
        assert!(last_label_names_a_domain(b"xn--p1ai"));
        assert!(last_label_names_a_domain(b"x1"));
        assert!(!last_label_names_a_domain(b"0x"));
        assert!(!last_label_names_a_domain(b"0x7f"));
        assert!(!last_label_names_a_domain(b"0177"));
        assert!(!last_label_names_a_domain(b"1"));
        assert!(!last_label_names_a_domain(b"7f"));
        assert!(!last_label_names_a_domain(b"1e3"));
        assert!(!last_label_names_a_domain(b""));
    }
}
