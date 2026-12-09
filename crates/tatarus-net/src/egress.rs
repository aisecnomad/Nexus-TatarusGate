//! Where the client may connect: an address policy applied to every address
//! the client is about to dial.
//!
//! The client pins the server by SPIFFE ID, so a connection to the wrong
//! address cannot pass the handshake. The policy here is the layer before
//! that: it stops the connection attempt itself. A backend address that comes
//! from data rather than from the deployment's own configuration (a registry
//! entry, a policy, a request) must not be able to make the gateway open a
//! TCP connection to a cloud metadata service, to a service on the same host
//! or to a host inside the cluster, even one that would refuse the handshake.
//! The attempt alone is a probe, and a reachable service with a certificate
//! from the right trust domain would be more than that.
//!
//! [`EgressPolicy::default`] refuses every address that names this host, this
//! link, this site or a private network, or no host at all, in either family
//! and in the IPv6 forms that carry an IPv4 address. An operator opts specific
//! ranges back in with [`EgressPolicy::allowing`]: for a lab, or for a cluster
//! whose backends are at private addresses. The client applies the policy to a
//! literal address before anything else, and to every address a name resolves
//! to, after the lookup and before the connection, so a name that resolves to
//! one public and one private address is refused whole.
//!
//! The refusal names no address. The caller has the address it asked for and
//! the operator's log can carry it; an error that quoted it would carry an
//! attacker-chosen string into logs and responses.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// The most ranges an allowlist may hold. Ranges come from configuration, so
/// the bound caps a mistake, not normal use.
pub const MAX_ALLOWED_RANGES: usize = 64;

/// Why a text is not a CIDR range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CidrError {
    /// Not an IP address, a slash and a decimal prefix length.
    #[error("a CIDR range is an IP address, a slash and a prefix length")]
    Syntax,
    /// The prefix length is longer than the address.
    #[error("the prefix length is longer than the address")]
    Prefix,
}

/// A range of IP addresses in CIDR notation: `10.0.0.0/8`, `fd00::/8`.
///
/// The network address is kept with its host bits cleared, so two spellings
/// of one range are equal. A range holds addresses of its own family only: an
/// IPv4-mapped IPv6 address is not in an IPv4 range. The policy unmaps such
/// an address before it asks, so an operator writes IPv4 ranges for IPv4
/// addresses however they arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// The range of the addresses that share their first `prefix` bits with
    /// `address`.
    ///
    /// # Errors
    /// [`CidrError::Prefix`] when `prefix` is longer than the address: 32 bits
    /// for IPv4, 128 for IPv6.
    pub fn new(address: IpAddr, prefix: u8) -> Result<Self, CidrError> {
        let network = match address {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(CidrError::Prefix);
                }
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask_v4(prefix)))
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(CidrError::Prefix);
                }
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask_v6(prefix)))
            }
        };
        Ok(Self { network, prefix })
    }

    /// Reads `address/prefix`.
    ///
    /// # Errors
    /// [`CidrError::Syntax`] when the text is not an IP address, a slash and
    /// a decimal prefix length; [`CidrError::Prefix`] when the prefix is
    /// longer than the address.
    pub fn parse(text: &str) -> Result<Self, CidrError> {
        let (address, prefix) = text.split_once('/').ok_or(CidrError::Syntax)?;
        if prefix.is_empty() || prefix.len() > 3 || !prefix.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CidrError::Syntax);
        }
        let address: IpAddr = address.parse().map_err(|_| CidrError::Syntax)?;
        let prefix: u16 = prefix.parse().map_err(|_| CidrError::Syntax)?;
        let prefix = u8::try_from(prefix).map_err(|_| CidrError::Prefix)?;
        Self::new(address, prefix)
    }

    /// The first address of the range.
    #[must_use]
    pub fn network(&self) -> IpAddr {
        self.network
    }

    /// The prefix length.
    #[must_use]
    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Whether `address` is in the range. An address of the other family
    /// never is.
    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.network, address) {
            (IpAddr::V4(network), IpAddr::V4(v4)) => {
                u32::from(v4) & mask_v4(self.prefix) == u32::from(network)
            }
            (IpAddr::V6(network), IpAddr::V6(v6)) => {
                u128::from(v6) & mask_v6(self.prefix) == u128::from(network)
            }
            (IpAddr::V4(_), IpAddr::V6(_)) | (IpAddr::V6(_), IpAddr::V4(_)) => false,
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

impl FromStr for Cidr {
    type Err = CidrError;

    fn from_str(text: &str) -> Result<Self, CidrError> {
        Self::parse(text)
    }
}

/// The mask that keeps the first `prefix` bits of an IPv4 address, for a
/// prefix of at most 32.
fn mask_v4(prefix: u8) -> u32 {
    u32::MAX
        .checked_shl(u32::from(32_u8.saturating_sub(prefix)))
        .unwrap_or(0)
}

/// The mask that keeps the first `prefix` bits of an IPv6 address, for a
/// prefix of at most 128.
fn mask_v6(prefix: u8) -> u128 {
    u128::MAX
        .checked_shl(u32::from(128_u8.saturating_sub(prefix)))
        .unwrap_or(0)
}

/// The policy refused the address, so no connection was attempted. It names
/// no address: the caller has the one it asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the address is not one the egress policy permits")]
pub struct EgressRefused;

/// Why a range cannot be added to the allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EgressPolicyError {
    /// A range with no prefix bits holds every address of its family: that is
    /// not an exception to the policy but its removal.
    #[error("an allowlist range must name a specific range, not every address")]
    AllowsEverything,
    /// The allowlist already holds [`MAX_ALLOWED_RANGES`] ranges.
    #[error("the allowlist holds as many ranges as the policy accepts")]
    TooManyRanges,
}

/// The addresses a [`Client`](crate::Client) may dial.
///
/// `Default` is the strict policy. It refuses:
///
/// | Family | Refused | Why |
/// |---|---|---|
/// | IPv4 | `0.0.0.0/8` | "this network", the unspecified address included |
/// | IPv4 | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | private (RFC 1918) |
/// | IPv4 | `100.64.0.0/10` | shared address space (RFC 6598), where some clouds put a metadata service (`100.100.100.200`) |
/// | IPv4 | `127.0.0.0/8` | loopback |
/// | IPv4 | `169.254.0.0/16` | link-local, the cloud metadata address `169.254.169.254` included |
/// | IPv4 | `192.0.0.0/24` | IETF protocol assignments (RFC 6890) |
/// | IPv4 | `168.63.129.16/32` | Azure's platform endpoint (WireServer), a metadata service outside link-local |
/// | IPv4 | `198.18.0.0/15` | benchmarking (RFC 2544), not routed on the internet |
/// | IPv4 | `192.88.99.0/24` | the retired 6to4 relay anycast (RFC 7526) |
/// | IPv4 | `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` | documentation (RFC 5737) |
/// | IPv4 | `224.0.0.0/4` | multicast |
/// | IPv4 | `240.0.0.0/4` | reserved, the broadcast address `255.255.255.255` included |
/// | IPv6 | `::`, `::1` | unspecified, loopback |
/// | IPv6 | `fe80::/10`, `fec0::/10` | link-local, and the deprecated site-local |
/// | IPv6 | `fc00::/7` | unique local |
/// | IPv6 | `ff00::/8` | multicast |
/// | IPv6 | `::ffff:0:0/96` | IPv4-mapped: judged as the IPv4 address it carries |
/// | IPv6 | `::/96` | the deprecated IPv4-compatible form, refused whole |
/// | IPv6 | `64:ff9b::/96`, `2002::/16` | NAT64 and 6to4: judged as the IPv4 address they embed |
/// | IPv6 | `64:ff9b:1::/48` | local-use NAT64 (RFC 8215) |
/// | IPv6 | `::ffff:0:0:0/96` | IPv4-translated (RFC 2765): judged as the IPv4 address it carries |
/// | IPv6 | `2001::/32` | Teredo, refused whole: its server and client fields embed IPv4 addresses, the metadata address included |
/// | IPv6 | `2001:db8::/32` | documentation (RFC 3849) |
/// | IPv6 | `100::/64` | discard-only (RFC 6666) |
///
/// Everything else is permitted. A range added with
/// [`EgressPolicy::allowing`] permits the addresses in it whether or not the
/// table refuses them. It is matched against the IPv4 address an IPv4-mapped
/// IPv6 address carries, so `10.0.0.0/8` also admits `::ffff:10.1.2.3`, and
/// against nothing else: allowing `127.0.0.0/8` does not allow `::1`. Nothing
/// in the table can be removed; a lab that needs a refused range names it,
/// and so takes the decision in writing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressPolicy {
    allowed: Vec<Cidr>,
}

impl EgressPolicy {
    /// The strict policy: the table above and no exceptions.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The same policy, also permitting the addresses in `range`.
    ///
    /// # Errors
    /// [`EgressPolicyError::AllowsEverything`] for a `/0` range, and
    /// [`EgressPolicyError::TooManyRanges`] once [`MAX_ALLOWED_RANGES`] are
    /// held.
    pub fn allowing(mut self, range: Cidr) -> Result<Self, EgressPolicyError> {
        if range.prefix == 0 {
            return Err(EgressPolicyError::AllowsEverything);
        }
        if self.allowed.contains(&range) {
            return Ok(self);
        }
        if self.allowed.len() >= MAX_ALLOWED_RANGES {
            return Err(EgressPolicyError::TooManyRanges);
        }
        self.allowed.push(range);
        Ok(self)
    }

    /// The ranges opted back in, in the order they were added.
    #[must_use]
    pub fn allowed(&self) -> &[Cidr] {
        &self.allowed
    }

    /// Whether `address` may be dialled.
    ///
    /// # Errors
    /// [`EgressRefused`] when it may not.
    pub fn permits(&self, address: IpAddr) -> Result<(), EgressRefused> {
        let address = canonical(address);
        if self.allowed.iter().any(|range| range.contains(address)) {
            return Ok(());
        }
        if refused_by_default(address) {
            return Err(EgressRefused);
        }
        Ok(())
    }

    /// Whether every one of `addresses` may be dialled. An empty set is
    /// refused: a name that resolved to nothing vetted nothing.
    ///
    /// # Errors
    /// [`EgressRefused`] when any address may not be dialled, or there is
    /// none.
    pub fn permits_all<I: IntoIterator<Item = IpAddr>>(
        &self,
        addresses: I,
    ) -> Result<(), EgressRefused> {
        let mut any = false;
        for address in addresses {
            self.permits(address)?;
            any = true;
        }
        if any { Ok(()) } else { Err(EgressRefused) }
    }
}

/// The address as it will be dialled: an IPv4-mapped IPv6 address is the IPv4
/// address it carries.
fn canonical(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(_) => address,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
    }
}

fn refused_by_default(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => refused_v4(v4),
        IpAddr::V6(v6) => refused_v6(v6),
    }
}

/// The table's IPv4 rows.
fn refused_v4(address: Ipv4Addr) -> bool {
    let [a, b, c, d] = address.octets();
    match a {
        0 | 10 | 127 => true,
        100 => (64..=127).contains(&b),
        168 => [b, c, d] == [63, 129, 16],
        169 => b == 254,
        172 => (16..=31).contains(&b),
        192 => b == 168 || (b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99),
        198 => b == 18 || b == 19 || (b == 51 && c == 100),
        203 => b == 0 && c == 113,
        224..=255 => true,
        _ => false,
    }
}

/// The table's IPv6 rows. An address that carries an IPv4 address is judged
/// as that address.
fn refused_v6(address: Ipv6Addr) -> bool {
    if address.is_unspecified() || address.is_loopback() {
        return true;
    }
    if let Some(mapped) = address.to_ipv4_mapped() {
        return refused_v4(mapped);
    }
    let [s0, s1, s2, s3, s4, s5, s6, s7] = address.segments();
    // NAT64's well-known prefix, 64:ff9b::/96, and its local-use prefix,
    // 64:ff9b:1::/48 (RFC 8215).
    if s0 == 0x64 && s1 == 0xff9b {
        if s2 == 1 {
            return true;
        }
        if [s2, s3, s4, s5] == [0; 4] {
            return refused_v4(embedded(s6, s7));
        }
    }
    // 6to4, 2002::/16: the IPv4 address is the next 32 bits.
    if s0 == 0x2002 {
        return refused_v4(embedded(s1, s2));
    }
    // The deprecated IPv4-compatible form, ::/96 (RFC 4291 section 2.5.5.1).
    if [s0, s1, s2, s3, s4, s5] == [0; 6] {
        return true;
    }
    // IPv4-translated, ::ffff:0:0:0/96 (RFC 2765): the IPv4 address is the
    // last 32 bits.
    if [s0, s1, s2, s3, s4, s5] == [0, 0, 0, 0, 0xffff, 0] {
        return refused_v4(embedded(s6, s7));
    }
    // Teredo, 2001::/32 (RFC 4380), refused whole: it reaches an IPv4 host
    // through a relay, and both of its IPv4 fields are the sender's to choose.
    // Documentation, 2001:db8::/32 (RFC 3849).
    if s0 == 0x2001 && (s1 == 0 || s1 == 0x0db8) {
        return true;
    }
    // Discard-only, 100::/64 (RFC 6666).
    if [s0, s1, s2, s3] == [0x0100, 0, 0, 0] {
        return true;
    }
    // Link-local fe80::/10, site-local fec0::/10, unique local fc00::/7,
    // multicast ff00::/8.
    matches!(s0 & 0xffc0, 0xfe80 | 0xfec0) || s0 & 0xfe00 == 0xfc00 || s0 & 0xff00 == 0xff00
}

/// The IPv4 address written in two IPv6 segments.
fn embedded(high: u16, low: u16) -> Ipv4Addr {
    let [a, b] = high.to_be_bytes();
    let [c, d] = low.to_be_bytes();
    Ipv4Addr::new(a, b, c, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn cidr(text: &str) -> Cidr {
        Cidr::parse(text).unwrap()
    }

    /// One address from each refused row of the table, at its edges, in
    /// every form the client can meet it in.
    const REFUSED: &[&str] = &[
        // IPv4: this network, private, shared, loopback, link-local and the
        // metadata address, protocol assignments, multicast, reserved and
        // broadcast.
        "0.0.0.0",
        "0.255.255.255",
        "10.0.0.0",
        "10.255.255.255",
        "100.64.0.0",
        "100.100.100.200",
        "100.127.255.255",
        "127.0.0.1",
        "127.255.255.255",
        "169.254.0.0",
        "169.254.169.254",
        "169.254.255.255",
        "172.16.0.0",
        "172.31.255.255",
        "192.0.0.0",
        "192.0.0.255",
        "168.63.129.16",
        "198.18.0.0",
        "198.19.255.255",
        "192.88.99.0",
        "192.88.99.255",
        "192.0.2.0",
        "192.0.2.255",
        "198.51.100.1",
        "203.0.113.1",
        "192.168.0.0",
        "192.168.255.255",
        "224.0.0.1",
        "239.255.255.255",
        "240.0.0.0",
        "255.255.255.255",
        // IPv6: unspecified, loopback, link-local, site-local, unique local,
        // multicast.
        "::",
        "::1",
        "fe80::1",
        "febf:ffff::1",
        "fec0::1",
        "feff::1",
        "fc00::1",
        "fd12:3456:789a::1",
        "fdff:ffff::1",
        "ff00::1",
        "ff02::1",
        "ffff::1",
        // IPv4-mapped forms of refused IPv4 addresses.
        "::ffff:0.0.0.0",
        "::ffff:10.1.2.3",
        "::ffff:100.100.100.200",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:172.16.0.1",
        "::ffff:192.168.0.1",
        "::ffff:224.0.0.1",
        "::ffff:255.255.255.255",
        "::ffff:168.63.129.16",
        // IPv4-translated forms of refused IPv4 addresses.
        "::ffff:0:a9fe:a9fe",
        "::ffff:0:7f00:1",
        // Teredo, whatever it carries (here the metadata address as server and
        // client), documentation and discard-only.
        "2001:0:a9fe:a9fe::5601:5601",
        "2001::1",
        "2001:0:ffff:ffff:ffff:ffff:ffff:ffff",
        "2001:db8::1",
        "100::1",
        "100::ffff:ffff:ffff:ffff",
        // The deprecated IPv4-compatible form, whatever it carries.
        "::7f00:1",
        "::8.8.8.8",
        // NAT64 carrying a refused address, and local-use NAT64.
        "64:ff9b::7f00:1",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b::a00:1",
        "64:ff9b:1::1",
        "64:ff9b:1:ffff::808:808",
        // 6to4 carrying a refused address.
        "2002:7f00:1::",
        "2002:a9fe:a9fe::1",
        "2002:c0a8:1::",
        "2002:a00::1",
    ];

    /// Public addresses, each one step outside a refused range where the
    /// range has a neighbour.
    const PERMITTED: &[&str] = &[
        "1.0.0.0",
        "8.8.8.8",
        "9.255.255.255",
        "11.0.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "126.255.255.255",
        "128.0.0.0",
        "169.253.255.255",
        "169.255.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "192.0.1.0",
        "192.0.3.0",
        "168.63.129.15",
        "168.63.129.17",
        "198.17.255.255",
        "198.20.0.0",
        "192.88.98.255",
        "192.88.100.0",
        "198.51.99.255",
        "198.51.101.0",
        "203.0.112.255",
        "203.0.114.0",
        "192.167.255.255",
        "192.169.0.0",
        "223.255.255.255",
        "2001:4860:4860::8888",
        "2606:4700::1111",
        "fe7f:ffff::1",
        "fe00::1",
        "fbff:ffff::1",
        "::ffff:8.8.8.8",
        "::ffff:203.0.114.9",
        "::ffff:0:808:808",
        "2001:1::1",
        "2001:db9::1",
        "100:0:0:1::1",
        "64:ff9b::808:808",
        "64:ff9b::cb00:7201",
        "64:ff9b:2::1",
        "2002:808:808::",
        "2002:cb00:7201::1",
    ];

    #[test]
    fn the_default_policy_refuses_every_row_of_the_table_in_every_form() {
        let policy = EgressPolicy::default();
        for text in REFUSED {
            assert_eq!(policy.permits(ip(text)), Err(EgressRefused), "{text}");
        }
    }

    #[test]
    fn the_default_policy_permits_public_addresses_and_the_mapped_forms_of_them() {
        let policy = EgressPolicy::default();
        for text in PERMITTED {
            assert_eq!(policy.permits(ip(text)), Ok(()), "{text}");
        }
        assert!(policy.allowed().is_empty());
        assert_eq!(EgressPolicy::new(), policy);
    }

    #[test]
    fn a_set_is_refused_when_any_member_is_and_when_it_is_empty() {
        let policy = EgressPolicy::default();
        let (public, other_public) = (ip("8.8.8.8"), ip("2001:4860:4860::8888"));
        let private = ip("10.0.0.1");
        assert_eq!(policy.permits_all([public, other_public]), Ok(()));
        assert_eq!(policy.permits_all([public, private]), Err(EgressRefused));
        assert_eq!(policy.permits_all([private, public]), Err(EgressRefused));
        assert_eq!(
            policy.permits_all([public, ip("::ffff:169.254.169.254")]),
            Err(EgressRefused)
        );
        assert_eq!(policy.permits_all([]), Err(EgressRefused));
    }

    #[test]
    fn an_allowlisted_range_is_permitted_in_its_own_family_and_the_mapped_form_only() {
        let lab = EgressPolicy::default()
            .allowing(cidr("10.0.0.0/8"))
            .unwrap()
            .allowing(cidr("fd00::/8"))
            .unwrap();
        assert_eq!(lab.allowed(), &[cidr("10.0.0.0/8"), cidr("fd00::/8")]);
        for text in ["10.0.0.1", "10.255.255.255", "::ffff:10.1.2.3", "fd12::1"] {
            assert_eq!(lab.permits(ip(text)), Ok(()), "{text}");
        }
        // Everything outside the ranges is judged as before: the neighbour
        // of an allowed range is public, and the refused rows stay refused,
        // the NAT64 and 6to4 forms of an allowed range included, because the
        // allowlist is matched against the mapped form only.
        assert_eq!(lab.permits(ip("11.0.0.0")), Ok(()));
        for text in [
            "192.168.1.1",
            "127.0.0.1",
            "169.254.169.254",
            "fc00::1",
            "64:ff9b::a00:1",
            "2002:a00::1",
        ] {
            assert_eq!(lab.permits(ip(text)), Err(EgressRefused), "{text}");
        }
        assert_eq!(lab.permits_all([ip("10.0.0.1"), ip("8.8.8.8")]), Ok(()));
        assert_eq!(
            lab.permits_all([ip("10.0.0.1"), ip("127.0.0.1")]),
            Err(EgressRefused)
        );
        // IPv4 loopback allowed is not IPv6 loopback allowed.
        let loopback = EgressPolicy::default()
            .allowing(cidr("127.0.0.0/8"))
            .unwrap();
        assert_eq!(loopback.permits(ip("127.0.0.1")), Ok(()));
        assert_eq!(loopback.permits(ip("::ffff:127.0.0.1")), Ok(()));
        assert_eq!(loopback.permits(ip("::1")), Err(EgressRefused));
        let both = loopback.allowing(cidr("::1/128")).unwrap();
        assert_eq!(both.permits(ip("::1")), Ok(()));
    }

    #[test]
    fn an_allowlist_names_specific_ranges_and_is_bounded() {
        for everything in ["0.0.0.0/0", "::/0"] {
            assert_eq!(
                EgressPolicy::default().allowing(cidr(everything)),
                Err(EgressPolicyError::AllowsEverything),
                "{everything}"
            );
        }
        let mut policy = EgressPolicy::default();
        for n in 0..MAX_ALLOWED_RANGES {
            let range = Cidr::new(ip("10.0.0.0"), 8).unwrap();
            let range = if n == 0 {
                range
            } else {
                Cidr::new(
                    IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0)),
                    u8::try_from(n).unwrap().saturating_add(8),
                )
                .unwrap()
            };
            policy = policy.allowing(range).unwrap();
        }
        assert_eq!(policy.allowed().len(), MAX_ALLOWED_RANGES);
        // A range already held is not counted twice, and one more is refused.
        let again = policy.clone().allowing(cidr("10.0.0.0/8")).unwrap();
        assert_eq!(again.allowed().len(), MAX_ALLOWED_RANGES);
        assert_eq!(
            policy.allowing(cidr("192.168.0.0/16")),
            Err(EgressPolicyError::TooManyRanges)
        );
    }

    #[test]
    fn a_cidr_is_read_normalised_and_compared_within_its_family() {
        let range = cidr("10.1.2.3/8");
        assert_eq!(range.network(), ip("10.0.0.0"));
        assert_eq!(range.prefix(), 8);
        assert_eq!(range.to_string(), "10.0.0.0/8");
        assert_eq!(range, cidr("10.0.0.0/8"));
        assert_eq!("10.0.0.0/8".parse::<Cidr>(), Ok(range));
        assert!(range.contains(ip("10.255.255.255")));
        assert!(!range.contains(ip("11.0.0.0")));
        assert!(
            !range.contains(ip("::ffff:10.1.2.3")),
            "families do not mix"
        );
        let host = cidr("192.168.1.1/32");
        assert!(host.contains(ip("192.168.1.1")));
        assert!(!host.contains(ip("192.168.1.2")));
        let v6 = cidr("fe80::1234/10");
        assert_eq!(v6.to_string(), "fe80::/10");
        assert!(v6.contains(ip("febf:ffff::1")));
        assert!(!v6.contains(ip("fec0::1")));
        assert!(!v6.contains(ip("169.254.0.1")));
        let all_v4 = cidr("0.0.0.0/0");
        assert!(all_v4.contains(ip("255.255.255.255")));
        assert!(!all_v4.contains(ip("::1")));
        assert!(cidr("::/0").contains(ip("ffff::1")));
        assert!(cidr("::1/128").contains(ip("::1")));
    }

    #[test]
    fn a_malformed_cidr_is_refused() {
        for text in [
            "",
            "10.0.0.0",
            "10.0.0.0/",
            "/8",
            "10.0.0.0/+8",
            "10.0.0.0/-1",
            "10.0.0.0/8/8",
            "10.0.0.0/ 8",
            "10.0.0.0/eight",
            "10.0.0.0/0x8",
            "10.0.0/8",
            "example.com/8",
            "10.0.0.0/1000",
        ] {
            assert_eq!(Cidr::parse(text), Err(CidrError::Syntax), "{text:?}");
        }
        for text in ["10.0.0.0/33", "10.0.0.0/255", "::/129", "::/999"] {
            assert_eq!(Cidr::parse(text), Err(CidrError::Prefix), "{text:?}");
        }
        assert_eq!(Cidr::new(ip("10.0.0.0"), 33), Err(CidrError::Prefix));
        assert_eq!(Cidr::new(ip("::"), 129), Err(CidrError::Prefix));
        assert!(Cidr::new(ip("10.0.0.0"), 32).is_ok());
        assert!(Cidr::new(ip("::"), 128).is_ok());
    }
}
