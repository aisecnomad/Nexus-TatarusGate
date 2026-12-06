//! Property-based security invariants for `tatarus-egress`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use proptest::prelude::*;
use tatarus_core::UnixMillis;
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_egress::{
    PartnerKeyRing, PartnerMessage, PartnerMessageVerifier, PartnerSignatureError, PinnedOrigin,
    is_globally_routable_ip, sign_partner_message,
};

proptest! {
    /// Any RFC 1918, loopback, link-local, or CGNAT IPv4 address — whether raw or
    /// embedded in IPv4-mapped IPv6 (`::ffff:a.b.c.d`) or NAT64 (`64:ff9b::a.b.c.d`)
    /// — is NEVER considered globally routable.
    #[test]
    fn private_and_metadata_ipv4_never_routable_even_when_ipv6_wrapped(
        b in 0_u8..=255,
        c in 0_u8..=255,
        d in 0_u8..=255,
    ) {
        let non_global = [
            Ipv4Addr::new(127, b, c, d),
            Ipv4Addr::new(10, b, c, d),
            Ipv4Addr::new(169, 254, c, d),
            Ipv4Addr::new(192, 168, c, d),
            Ipv4Addr::new(100, 64_u8.saturating_add(b & 63), c, d),
            Ipv4Addr::new(172, 16_u8.saturating_add(b & 15), c, d),
        ];
        for v4 in non_global {
            prop_assert!(!is_globally_routable_ip(IpAddr::V4(v4)));
            prop_assert!(!is_globally_routable_ip(IpAddr::V6(v4.to_ipv6_mapped())));
            let [o0, o1, o2, o3] = v4.octets();
            let nat64 = Ipv6Addr::new(
                0x0064,
                0xff9b,
                0,
                0,
                0,
                0,
                u16::from_be_bytes([o0, o1]),
                u16::from_be_bytes([o2, o3]),
            );
            prop_assert!(!is_globally_routable_ip(IpAddr::V6(nat64)));
        }
    }

    /// Flipping any single byte in a signed partner message body always causes
    /// verification to reject with `BodyDigestMismatch`.
    #[test]
    fn any_body_mutation_breaks_partner_message_verification(
        body in proptest::collection::vec(any::<u8>(), 1..256),
        nonce_bytes in any::<[u8; 16]>(),
        flip_idx in 0_usize..256,
        flip_mask in 1_u8..=255,
    ) {
        let origin = PinnedOrigin::parse("https://partner.example.org").unwrap();
        let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let mut keyring = PartnerKeyRing::new();
        keyring.insert("partner-prop", signer.public_key().clone());

        let t0 = UnixMillis(1_800_000_000_000);
        let msg = PartnerMessage {
            method: "POST",
            origin: &origin,
            path_and_query: "/v1/hook",
            body: &body,
        };
        let nonce: String = nonce_bytes
            .iter()
            .fold(String::with_capacity(32), |mut out, b| {
                use std::fmt::Write as _;
                write!(out, "{b:02x}").unwrap();
                out
            });
        let sig = sign_partner_message(
            &signer,
            "partner-prop",
            &msg,
            &nonce,
            t0,
            Duration::from_secs(60),
        ).unwrap();

        let mut mutated = body;
        let idx = flip_idx.checked_rem(mutated.len()).unwrap_or(0);
        if let Some(byte) = mutated.get_mut(idx) {
            *byte ^= flip_mask;
        }
        let tampered = PartnerMessage {
            method: "POST",
            origin: &origin,
            path_and_query: "/v1/hook",
            body: &mutated,
        };
        let mut verifier = PartnerMessageVerifier::default();
        prop_assert_eq!(
            verifier.verify(&tampered, Some(&sig), &keyring, t0.plus(Duration::from_secs(1))),
            Err(PartnerSignatureError::BodyDigestMismatch)
        );
    }

    /// Non-HTTPS origins, userinfo `@`, and paths are always rejected by `PinnedOrigin::parse`.
    #[test]
    fn non_https_and_userinfo_origins_always_rejected(
        host in "[a-z]{3,10}\\.[a-z]{2,6}",
        user in "[a-z]{2,8}",
    ) {
        let http_url = format!("http://{host}");
        let userinfo_url = format!("https://{user}@{host}");
        let path_url = format!("https://{host}/extra");
        prop_assert!(PinnedOrigin::parse(&http_url).is_err());
        prop_assert!(PinnedOrigin::parse(&userinfo_url).is_err());
        prop_assert!(PinnedOrigin::parse(&path_url).is_err());
    }
}
