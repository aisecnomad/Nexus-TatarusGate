//! `Address` must not let a number pass for a name.
//!
//! The C resolver (`getaddrinfo`, which `tokio` and `std` call for a host that
//! is not a canonical IP literal) reads `127.1`, `2130706433`, `0177.0.0.1`
//! and `0xa9fea9fe` as IPv4 addresses without asking DNS anything: the first
//! three are loopback, the last is the cloud metadata address. A client that
//! accepts those as *names* has accepted an address it never looked at.
//!
//! Requirement MED-099: the address block also covers address literals in
//! non-canonical forms. These tests pin the first half of that, which belongs
//! to the type that holds the host: such a spelling is not an `Address`.
//!
//! The reference parser below is written for this file, from the `inet_aton`
//! grammar, and shares no code with the crate. Every number it reads, the
//! crate must refuse.

use std::net::Ipv4Addr;

use tatarus_net::{Address, AddressError};

/// One part of a legacy IPv4 literal: decimal, octal (a leading `0`) or
/// hexadecimal (`0x`). `0x` with no digits is zero, as in `inet_aton`.
fn legacy_part(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        return if hex.is_empty() {
            Some(0)
        } else {
            u64::from_str_radix(hex, 16).ok()
        };
    }
    if part.len() > 1 && part.starts_with('0') {
        return u64::from_str_radix(part.get(1..)?, 8).ok();
    }
    part.parse::<u64>().ok()
}

/// What `inet_aton` makes of `host`: one to four parts, the last of which
/// fills every byte that the earlier ones leave.
fn legacy_ipv4(host: &str) -> Option<Ipv4Addr> {
    let numbers = host
        .split('.')
        .map(legacy_part)
        .collect::<Option<Vec<u64>>>()?;
    if numbers.len() > 4 {
        return None;
    }
    let (last, leading) = numbers.split_last()?;
    let mut value: u64 = 0;
    for (index, number) in leading.iter().enumerate() {
        if *number > 255 {
            return None;
        }
        // The first part is the top byte: three bytes up, two, one, none.
        let bytes_below = 3u32.checked_sub(u32::try_from(index).ok()?)?;
        value |= number << bytes_below.checked_mul(8)?;
    }
    // The last part fills every byte the earlier parts leave.
    let bytes_left = 4u32.checked_sub(u32::try_from(leading.len()).ok()?)?;
    if *last >= 1u64 << bytes_left.checked_mul(8)? {
        return None;
    }
    value |= last;
    Some(Ipv4Addr::from(u32::try_from(value).ok()?))
}

#[test]
fn the_reference_parser_agrees_with_the_resolver_on_known_spellings() {
    // The values the libc resolver was observed to return for these hosts in
    // the container that wrote this test (see ADR 0024).
    let observed = [
        ("0xa9fea9fe", Ipv4Addr::new(169, 254, 169, 254)),
        ("127.1", Ipv4Addr::new(127, 0, 0, 1)),
        ("2130706433", Ipv4Addr::new(127, 0, 0, 1)),
        ("0177.0.0.1", Ipv4Addr::new(127, 0, 0, 1)),
        ("0x7f.1", Ipv4Addr::new(127, 0, 0, 1)),
        ("169.254.43518", Ipv4Addr::new(169, 254, 169, 254)),
        ("10.1", Ipv4Addr::new(10, 0, 0, 1)),
        ("0xA9.0xFE.0xA9.0xFE", Ipv4Addr::new(169, 254, 169, 254)),
    ];
    for (host, expected) in observed {
        assert_eq!(legacy_ipv4(host), Some(expected), "{host}");
    }
}

#[test]
fn a_number_in_any_spelling_is_not_a_host() {
    let spellings = [
        // Single numbers.
        "0",
        "1",
        "2130706433",
        "4294967295",
        "0x7f000001",
        "0X7F000001",
        "0xa9fea9fe",
        "017700000001",
        "0x",
        "0x0",
        // Shortened dotted forms.
        "127.1",
        "10.1",
        "127.0.1",
        "169.254.43518",
        // Octal and hexadecimal parts.
        "0177.0.0.1",
        "0x7f.1",
        "0x7f.0x0.0x0.0x1",
        "0xA9.0xFE.0xA9.0xFE",
        "169.254.169.0xfe",
        "0251.0376.0251.0376",
        // Leading zeros: `inet_aton` reads these as octal.
        "01.2.3.4",
        "127.0.0.01",
        // A name that ends in a number is not a name (RFC 3696, 2.)
        "example.123",
        "backend.0x10",
    ];
    for host in spellings {
        assert_eq!(
            Address::new(host, 443),
            Err(AddressError::InvalidHost),
            "{host} was accepted"
        );
    }
}

#[test]
fn every_legacy_spelling_of_every_sampled_address_is_refused() {
    // Deterministic coverage of the grammar without a random source: the
    // special addresses a connection must never reach, and a spread of
    // others, each written every way `inet_aton` accepts.
    let mut values: Vec<u32> = vec![
        0,
        1,
        0x7f00_0001,
        0x7fff_ffff,
        0xa9fe_a9fe,
        0xa9fe_aa02,
        0xa83f_8110,
        0x6464_64c8,
        0x0a00_0001,
        0xac10_0001,
        0xc0a8_0101,
        0xe000_0001,
        0xffff_ffff,
        0x0101_0101,
        0x0808_0808,
    ];
    let mut state: u32 = 0x9e37_79b9;
    for _ in 0..4000 {
        // xorshift32: reproducible, and good enough to spread bits.
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        values.push(state);
    }
    for value in values {
        let [a, b, c, d] = value.to_be_bytes();
        let spellings = [
            format!("{value}"),
            format!("0x{value:x}"),
            format!("0X{value:X}"),
            format!("0{value:o}"),
            format!("{a}.{}", u32::from_be_bytes([0, b, c, d])),
            format!("{a}.{b}.{}", u32::from_be_bytes([0, 0, c, d])),
            format!("0x{a:x}.0x{b:x}.0x{c:x}.0x{d:x}"),
            format!("0{a:o}.0{b:o}.0{c:o}.0{d:o}"),
            format!("0x{a:x}.{b}.0{c:o}.{d}"),
            format!("{a}.{b}.{c}.0x{d:x}"),
        ];
        for spelling in spellings {
            let Some(parsed) = legacy_ipv4(&spelling) else {
                continue;
            };
            assert_eq!(
                parsed,
                Ipv4Addr::from(value),
                "reference parser, {spelling}"
            );
            assert_eq!(
                Address::new(&spelling, 443),
                Err(AddressError::InvalidHost),
                "{spelling} reads as {parsed} and was accepted"
            );
        }
    }
}

#[test]
fn canonical_literals_are_addresses_and_keep_their_canonical_form() {
    let cases = [
        ("127.0.0.1", "127.0.0.1"),
        ("169.254.169.254", "169.254.169.254"),
        ("10.0.0.1", "10.0.0.1"),
        ("::1", "::1"),
        ("fe80::1", "fe80::1"),
        // Rust writes an IPv4-mapped address with a dotted tail. The host is
        // kept as the standard library prints it, one form for one address.
        ("::ffff:169.254.169.254", "::ffff:169.254.169.254"),
        ("::ffff:A9FE:A9FE", "::ffff:169.254.169.254"),
        ("2001:DB8::1", "2001:db8::1"),
    ];
    for (given, canonical) in cases {
        let address = Address::new(given, 443).unwrap();
        assert_eq!(address.host(), canonical, "{given}");
    }
}

#[test]
fn real_names_are_still_names() {
    let names = [
        "backend",
        "Backend.Internal",
        "backend.ns.svc.cluster.local",
        "a1.example",
        "node-1",
        "node_1.example",
        // Numbers inside a name are fine: only the last label decides.
        "10.example.com",
        "10-0-0-1.example.com",
        "0xray.example",
        "x0x10",
        "123abc",
        "1e3.example",
        "0xg",
        "0x1g.example",
    ];
    for name in names {
        let address = Address::new(name, 443);
        assert!(address.is_ok(), "{name} was refused: {address:?}");
        assert_eq!(address.unwrap().host(), name.to_ascii_lowercase());
    }
}
