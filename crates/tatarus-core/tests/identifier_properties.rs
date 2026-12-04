//! Properties of the two parsers that name a caller and an audience.
//!
//! A SPIFFE ID says who is calling and a resource URI says whom a token is for.
//! Both are compared as exact strings afterwards, so each parser may accept one
//! spelling of a name and must refuse every other. The checks below are written
//! from the grammar and from how a resolver reads a host, not from the parsers,
//! and they run on arbitrary text as well as on text built from the fragments
//! that make parsers disagree: dot segments, percent escapes, a second `@`,
//! upper case, a trailing dot, a port and the numeric spellings of an address.

use proptest::prelude::*;
use tatarus_core::{ResourceUri, SpiffeId, TrustDomain};

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: 4096,
        rng_seed: proptest::test_runner::RngSeed::Fixed(0x7461_7461_7275_7303),
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// One piece of a name: usually built from `clean` fragments, now and then
/// from `dirty` ones, so that most generated names are valid except for one
/// thing. A string of random fragments is almost never close to valid, and a
/// property that only ever sees obvious garbage proves little.
fn piece(
    clean: &'static [&'static str],
    dirty: &'static [&'static str],
) -> impl Strategy<Value = String> {
    prop_oneof![
        12 => prop::collection::vec(prop::sample::select(clean), 1..=2).prop_map(|p| p.concat()),
        1 => prop::collection::vec(prop::sample::select(dirty), 1..=2).prop_map(|p| p.concat()),
    ]
}

/// Text shaped like a SPIFFE ID, mostly valid.
fn spiffe_like() -> impl Strategy<Value = String> {
    const SCHEME: &[&str] = &["spiffe://", "spiffe:/", "SPIFFE://", "https://", ""];
    const DOMAIN: &[&str] = &["example", "org", ".", "-", "_", "0", "a.b-c_d"];
    const DOMAIN_DIRTY: &[&str] = &["Example", "\u{e9}", ":80", "@", "%2e", "/", " "];
    const SEGMENT: &[&str] = &["ns", "sa", "agent", "a", "-", "_", "a.b", "0", "A"];
    const SEGMENT_DIRTY: &[&str] = &[
        ".", "..", "%2e", "%2F", "?q", "#f", ":", "\u{e9}", "\u{0}", " ", "\\",
    ];
    const TAIL: &[&str] = &["", "", "", "", "", "", "", "/", "?q", "#f", " ", "\n"];
    (
        prop_oneof![30 => Just("spiffe://"), 1 => prop::sample::select(SCHEME)],
        piece(DOMAIN, DOMAIN_DIRTY),
        prop::collection::vec(piece(SEGMENT, SEGMENT_DIRTY), 0..=4),
        prop::sample::select(TAIL),
    )
        .prop_map(|(scheme, domain, segments, tail)| {
            let path: String = segments.iter().map(|s| format!("/{s}")).collect();
            format!("{scheme}{domain}{path}{tail}")
        })
}

/// The same for a resource URI. The host is built from the pieces of an
/// address as well as from names.
fn resource_like() -> impl Strategy<Value = String> {
    const SCHEME: &[&str] = &["https://", "http://", "HTTPS://", ""];
    const LABEL: &[&str] = &["tools", "example", "org", "a", "b-c", "xn--a", "x1"];
    const LABEL_DIRTY: &[&str] = &[
        "-",
        "_",
        "Example",
        "0",
        "1",
        "07",
        "08",
        "7f",
        "0x",
        "0x7f",
        "0X7F",
        "127",
        "255",
        "256",
        "4294967295",
        "4294967296",
        "\u{e9}",
    ];
    const PORT: &[&str] = &[
        "", "", "", "", "", "", ":8443", ":443", ":0443", ":65536", ":0", ":", ":80a", ":443:443",
    ];
    const SEGMENT: &[&str] = &["mcp", "v1", "a", "-", "_", "~", "a.b", "A"];
    const SEGMENT_DIRTY: &[&str] = &[
        ".", "..", "%2e", "%2F", "?q", "#f", "@", "\\", " ", "\u{e9}",
    ];
    const TAIL: &[&str] = &["", "", "", "", "", "", "", "/", "/.", "?q", "#f"];
    (
        prop_oneof![30 => Just("https://"), 1 => prop::sample::select(SCHEME)],
        prop::collection::vec(piece(LABEL, LABEL_DIRTY), 1..=4),
        prop::sample::select(PORT),
        prop::collection::vec(piece(SEGMENT, SEGMENT_DIRTY), 0..=3),
        prop::sample::select(TAIL),
    )
        .prop_map(|(scheme, labels, port, segments, tail)| {
            let path: String = segments.iter().map(|s| format!("/{s}")).collect();
            format!("{scheme}{}{port}{path}{tail}", labels.join("."))
        })
}

/// The grammar of a SPIFFE ID, as the SPIFFE standard and this repository's
/// identity rules state it: a trust domain of 1 to 255 characters from
/// `[a-z0-9._-]`, then one or more path segments, each non-empty, not `.` or
/// `..`, from `[A-Za-z0-9._-]`; at most 2048 bytes in all.
fn spiffe_grammar(s: &str) -> bool {
    if s.len() > 2048 {
        return false;
    }
    let Some(rest) = s.strip_prefix("spiffe://") else {
        return false;
    };
    let mut parts = rest.split('/');
    let domain = parts.next().unwrap_or("");
    let domain_ok = (1..=255).contains(&domain.len())
        && domain
            .chars()
            .all(|c| matches!(c, 'a'..='z' | '0'..='9' | '.' | '-' | '_'));
    let segments: Vec<&str> = parts.collect();
    let segments_ok = !segments.is_empty()
        && segments.iter().all(|segment| {
            !segment.is_empty()
                && *segment != "."
                && *segment != ".."
                && segment
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        });
    domain_ok && segments_ok
}

/// Whether one part of a host is a number as `inet_aton` reads one: decimal
/// digits (an octal part is digits with a leading zero) or `0x` and
/// hexadecimal digits. `0x` alone reads as zero.
fn is_inet_aton_number(part: &str) -> bool {
    match part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        Some(digits) => digits.chars().all(|c| c.is_ascii_hexdigit()),
        None => !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()),
    }
}

/// Whether the C library would read `host` as an IPv4 address: one to four
/// parts, every one of them a number.
fn read_as_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    (1..=4).contains(&parts.len()) && parts.iter().all(|part| is_inet_aton_number(part))
}

/// What a URL parser does with a host that ends in a number: it reads the host
/// as an IPv4 address, whatever the labels before it say.
fn ends_in_a_number(host: &str) -> bool {
    host.trim_end_matches('.')
        .rsplit('.')
        .next()
        .is_some_and(is_inet_aton_number)
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn a_spiffe_id_is_accepted_exactly_when_it_fits_the_grammar(s in prop_oneof![
        any::<String>(),
        spiffe_like(),
    ]) {
        prop_assert_eq!(SpiffeId::parse(&s).is_ok(), spiffe_grammar(&s), "input {:?}", s);
    }

    #[test]
    fn an_accepted_spiffe_id_is_one_spelling_of_one_name(s in spiffe_like()) {
        if let Ok(id) = SpiffeId::parse(&s) {
            prop_assert_eq!(id.as_str(), s.as_str());
            prop_assert!(s.is_ascii());
            prop_assert!(id.path().starts_with('/'));
            prop_assert_eq!(format!("spiffe://{}{}", id.trust_domain(), id.path()), s.clone());
            prop_assert!(TrustDomain::parse(id.trust_domain()).is_ok());
            // A tenant is read only from the exact Kubernetes form.
            if let (Some(namespace), Some(account)) = (id.namespace(), id.service_account()) {
                prop_assert_eq!(id.path(), format!("/ns/{namespace}/sa/{account}"));
            }
            let json = serde_json::to_string(&id).unwrap();
            prop_assert_eq!(serde_json::from_str::<SpiffeId>(&json).unwrap(), id);
        }
    }

    #[test]
    fn an_accepted_resource_uri_is_a_canonical_name_and_never_an_address(
        s in prop_oneof![any::<String>(), resource_like()]
    ) {
        if let Ok(uri) = ResourceUri::parse(&s) {
            prop_assert_eq!(uri.as_str(), s.as_str());
            prop_assert!(s.is_ascii(), "input {:?}", s);
            prop_assert!(s.starts_with("https://"));
            prop_assert!(
                !s.contains(['?', '#', '@', '\\', '%', ' ', '\0']),
                "input {:?}", s
            );
            prop_assert!(!s.ends_with('/'), "input {:?}", s);
            prop_assert!(!s["https://".len()..].contains("//"), "input {:?}", s);
            prop_assert!(!s.contains("/./") && !s.contains("/../") && !s.ends_with("/.") && !s.ends_with("/.."));
            let host = uri.host();
            // The host is lower case; a path is case sensitive and keeps its case.
            prop_assert!(!host.bytes().any(|b| b.is_ascii_uppercase()), "input {:?}", s);
            let after_scheme = &s["https://".len()..];
            let path = after_scheme.find('/').map_or("", |i| &after_scheme[i..]);
            prop_assert!(
                path.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'_' | b'~')),
                "input {:?}", s
            );
            prop_assert!(!host.is_empty() && !host.ends_with('.') && !host.starts_with('.'));
            prop_assert!(!read_as_ipv4(host), "host {:?} reads as an address", host);
            prop_assert!(!ends_in_a_number(host), "host {:?} ends in a number", host);
            // The default port has one spelling, which is no port.
            prop_assert!(!s["https://".len()..].split('/').next().unwrap_or("").ends_with(":443"));
            prop_assert_eq!(ResourceUri::parse(uri.as_str()).unwrap(), uri.clone());
            let json = serde_json::to_string(&uri).unwrap();
            prop_assert_eq!(serde_json::from_str::<ResourceUri>(&json).unwrap(), uri);
        }
    }

    /// Hosts built only from the pieces of an address, in every arrangement
    /// the C library reads, are all refused.
    #[test]
    fn a_host_that_a_resolver_reads_as_an_address_is_refused(
        parts in prop::collection::vec(
            prop::sample::select(&["0", "1", "07", "08", "7f", "0x", "0x7f", "0X7F", "127", "255", "256", "4294967295", "a", "x1"][..]),
            1..=5,
        ),
        trailing_dot in any::<bool>(),
    ) {
        let mut host = parts.join(".");
        if trailing_dot {
            host.push('.');
        }
        let text = format!("https://{host}/x");
        if read_as_ipv4(&host) || ends_in_a_number(&host) {
            prop_assert!(ResourceUri::parse(&text).is_err(), "{:?} was accepted", text);
        }
    }
}

#[test]
fn the_addresses_that_reach_loopback_and_the_metadata_service_are_refused() {
    for host in [
        "127.0.0.1",
        "127.1",
        "0x7f.1",
        "0x7f000001",
        "2130706433",
        "017700000001",
        "169.254.169.254",
        "0xa9fea9fe",
        "2852039166",
        "0.0.0.0",
        "0",
        "127.0.0.1.",
    ] {
        let text = format!("https://{host}/mcp");
        assert!(ResourceUri::parse(&text).is_err(), "{text} was accepted");
    }
    assert!(ResourceUri::parse("https://tools.example.org/mcp").is_ok());
    assert!(ResourceUri::parse("https://tools.example.org:8443/mcp").is_ok());
}

/// A property is worth what its inputs reach. These generators must produce a
/// fair share of text that the parsers accept and of text that they refuse,
/// or the properties above would pass on obvious garbage alone.
#[test]
fn the_generators_reach_both_accepted_and_refused_names() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;

    const SAMPLES: usize = 2000;
    let mut runner = TestRunner::deterministic();
    let mut spiffe = (0, 0);
    let mut resource = (0, 0);
    for _ in 0..SAMPLES {
        let text = spiffe_like().new_tree(&mut runner).unwrap().current();
        match SpiffeId::parse(&text) {
            Ok(_) => spiffe.0 += 1,
            Err(_) => spiffe.1 += 1,
        }
        let text = resource_like().new_tree(&mut runner).unwrap().current();
        match ResourceUri::parse(&text) {
            Ok(_) => resource.0 += 1,
            Err(_) => resource.1 += 1,
        }
    }
    let at_least = SAMPLES / 20;
    assert!(
        spiffe.0 >= at_least && spiffe.1 >= at_least,
        "SPIFFE generator: {} accepted, {} refused",
        spiffe.0,
        spiffe.1
    );
    assert!(
        resource.0 >= at_least && resource.1 >= at_least,
        "resource generator: {} accepted, {} refused",
        resource.0,
        resource.1
    );
}

#[test]
fn the_length_limits_are_exact() {
    // A SPIFFE ID is at most 2048 bytes; a trust domain at most 255.
    let id = |len: usize| format!("spiffe://a/{}", "x".repeat(len - "spiffe://a/".len()));
    assert!(SpiffeId::parse(&id(2048)).is_ok());
    assert!(SpiffeId::parse(&id(2049)).is_err());
    assert!(TrustDomain::parse(&"a".repeat(255)).is_ok());
    assert!(TrustDomain::parse(&"a".repeat(256)).is_err());
    assert!(SpiffeId::parse(&format!("spiffe://{}/x", "a".repeat(255))).is_ok());
    assert!(SpiffeId::parse(&format!("spiffe://{}/x", "a".repeat(256))).is_err());

    // A resource URI is at most 2048 bytes, a host at most 253, a label at most 63.
    let uri = |len: usize| {
        format!(
            "https://a.example/{}",
            "x".repeat(len - "https://a.example/".len())
        )
    };
    assert!(ResourceUri::parse(&uri(2048)).is_ok());
    assert!(ResourceUri::parse(&uri(2049)).is_err());
    let label = "a".repeat(63);
    assert!(ResourceUri::parse(&format!("https://{label}.example/x")).is_ok());
    assert!(ResourceUri::parse(&format!("https://{label}a.example/x")).is_err());
    // 253 characters: three labels of 63, one of 61, and the dots between them.
    let host = [label.clone(), label.clone(), label.clone(), "a".repeat(61)].join(".");
    assert_eq!(host.len(), 253);
    assert!(ResourceUri::parse(&format!("https://{host}/x")).is_ok());
    assert!(ResourceUri::parse(&format!("https://{host}a/x")).is_err());
}
