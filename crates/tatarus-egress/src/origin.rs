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
    /// Resolved IP address set of an internal destination contains a loopback,
    /// unspecified, link-local, multicast or cloud-metadata address, or one
    /// that names an IPv4 address in a form this check cannot see through
    /// (SSRF defense; see [`validate_internal_resolved_ips`]).
    #[error(
        "resolved destination IP is a loopback, unspecified, link-local, multicast or cloud-metadata address"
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

    /// RFC 9110 §7.2 `Host` authority value, omitting the default HTTPS port `:443` (`AG-AUD-031`).
    #[must_use]
    pub fn host_header(&self) -> String {
        if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// RFC 9421 §2.2.2 / RFC 9110 `@target-uri` origin prefix, omitting default HTTPS port `:443` (`AG-AUD-031`).
    #[must_use]
    pub fn target_uri_origin(&self) -> String {
        if self.port == 443 {
            format!("https://{}", self.host)
        } else {
            format!("https://{}:{}", self.host, self.port)
        }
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
/// Private addresses (RFC 1918, unique local) are allowed, since that is
/// where internal backends live, but the set must not be empty and no address
/// may reach the gateway's own host, the link it sits on or a cloud
/// instance-metadata service: IPv4 loopback (`127.0.0.0/8`), unspecified
/// (`0.0.0.0/8`, which a connect treats as this host), link-local and cloud
/// metadata (`169.254.0.0/16`, including `169.254.169.254`); IPv6 loopback
/// (`::1`), unspecified (`::`), link-local (`fe80::/10`) and the AWS IPv6
/// metadata address (`fd00:ec2::254`); and any of those IPv4 addresses mapped
/// into IPv6 (`::ffff:0:0/96`) or carried in the NAT64 well-known prefix
/// (`64:ff9b::/96`). Nor may it be an address that is no unicast backend, or
/// that names an IPv4 address this check cannot see: IPv4 multicast,
/// reserved and broadcast (`224.0.0.0/3`), IPv6 multicast (`ff00::/8`), the
/// whole of `::/96`, including the deprecated IPv4-compatible form
/// (`::127.0.0.1`), the NAT64 local-use prefix (`64:ff9b:1::/48`), and the
/// Alibaba Cloud metadata address (`100.100.100.200`). No exception is made
/// for tests.
///
/// # Errors
/// Returns [`OriginError::NonGlobalResolvedIp`] if `resolved` is empty, as
/// [`validate_resolved_ips`] does, and
/// [`OriginError::LocalOrMetadataResolvedIp`] if any entry is one of the
/// addresses above.
pub fn validate_internal_resolved_ips(resolved: &[IpAddr]) -> Result<(), OriginError> {
    if resolved.is_empty() {
        return Err(OriginError::NonGlobalResolvedIp);
    }
    if resolved.iter().any(|ip| is_local_or_metadata_ip(*ip)) {
        return Err(OriginError::LocalOrMetadataResolvedIp);
    }
    Ok(())
}

/// AWS instance-metadata service over IPv6 (`fd00:ec2::254`).
const AWS_METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// Alibaba Cloud instance-metadata service (`100.100.100.200`). It sits in
/// the shared address space (`100.64.0.0/10`), which internal backends may
/// use, so it is named on its own.
const ALIBABA_METADATA_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);

/// Whether `ip` reaches this host, its link or a cloud metadata service, or
/// is no unicast backend at all (see [`validate_internal_resolved_ips`]).
fn is_local_or_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_local_or_metadata_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_local_or_metadata_v4(mapped);
            }
            match v6.segments() {
                // `::/96`: the unspecified and loopback addresses, and the
                // deprecated IPv4-compatible form `::a.b.c.d` (RFC 4291
                // 2.5.5.1), which a host or tunnel may carry to `a.b.c.d`,
                // so `::127.0.0.1` is the loopback by another name. No
                // internal backend has such an address.
                [0, 0, 0, 0, 0, 0, _, _] => true,
                // NAT64 well-known prefix `64:ff9b::/96` (RFC 6052): checked
                // as the IPv4 address it carries.
                [0x0064, 0xff9b, 0, 0, 0, 0, high, low] => {
                    let [a, b] = high.to_be_bytes();
                    let [c, d] = low.to_be_bytes();
                    is_local_or_metadata_v4(Ipv4Addr::new(a, b, c, d))
                }
                // NAT64 local-use prefix `64:ff9b:1::/48` (RFC 8215): the
                // translator's own mapping decides which IPv4 address it
                // reaches, and that cannot be checked here.
                [0x0064, 0xff9b, 0x0001, ..] => true,
                [first, ..] => {
                    (first & 0xffc0) == 0xfe80 || v6.is_multicast() || v6 == AWS_METADATA_V6
                }
            }
        }
    }
}

fn is_local_or_metadata_v4(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    a == 127 // 127.0.0.0/8 loopback
        || a == 0 // 0.0.0.0/8, which a connect treats as this host
        || (a == 169 && b == 254) // 169.254.0.0/16 link-local and cloud metadata
        || a >= 224 // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved and broadcast
        || v4 == ALIBABA_METADATA_V4
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An internal route takes private and shared addresses, but not one that
    /// reaches this host, its link or a metadata service in any spelling.
    #[test]
    fn internal_addresses_admit_private_space_and_refuse_local_ones_in_any_form() {
        for backend in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "100.100.100.199",
            "fd12:3456::1",
            "::ffff:10.0.0.1",
            "64:ff9b::10.0.0.1",
            "93.184.216.34",
        ] {
            let ip: IpAddr = backend.parse().unwrap();
            assert!(!is_local_or_metadata_ip(ip), "{backend} is a backend");
            assert_eq!(validate_internal_resolved_ips(&[ip]), Ok(()));
        }
        for local in [
            "::127.0.0.1",
            "::169.254.169.254",
            "::0.0.0.2",
            "::10.0.0.1",
            "64:ff9b:1::1",
            "224.0.0.1",
            "255.255.255.255",
            "ff02::1",
            "100.100.100.200",
            "64:ff9b::100.100.100.200",
        ] {
            let ip: IpAddr = local.parse().unwrap();
            assert!(is_local_or_metadata_ip(ip), "{local} is refused");
            assert_eq!(
                validate_internal_resolved_ips(&["10.0.0.1".parse().unwrap(), ip]),
                Err(OriginError::LocalOrMetadataResolvedIp)
            );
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
