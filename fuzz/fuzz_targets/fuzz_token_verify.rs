#![no_main]
//! Delegation token compact JWS verification, claim decoding, and DSSE
//! envelope decoding (`tatarus-token`, `tatarus-crypto`).
//!
//! Exercises `tatarus_token::verify` (compact JWS split, header check, pinned
//! ES256 low-S verification), `DelegationClaims::from_json` (plus round-trip
//! canonical equality), and strict canonical DSSE `Envelope` parsing.

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use tatarus_canon::{parse_as, Limits};
use tatarus_core::{ResourceUri, UnixMillis};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_token::{verify, DelegationClaims, IssuerKeys};

const NOW: UnixMillis = UnixMillis(1_800_000_000_000);

fn issuer_keys() -> &'static IssuerKeys {
    static KEYS: OnceLock<IssuerKeys> = OnceLock::new();
    KEYS.get_or_init(|| {
        let key = SigningKey::generate(SignatureAlgorithm::Es256)
            .unwrap_or_else(|e| panic!("ES256 key generation failed: {e}"));
        let pub_key = key.public_key();
        let kid = pub_key.key_id();
        let issuer = ResourceUri::parse("https://tokens.tatarus.internal")
            .unwrap_or_else(|_| unreachable!());
        IssuerKeys::uncertified(issuer, [(kid, pub_key)])
            .unwrap_or_else(|e| panic!("IssuerKeys::uncertified failed: {e}"))
    })
}

fuzz_target!(|data: &[u8]| {
    if let Ok(claims) = DelegationClaims::from_json(data) {
        if let Ok(encoded) = claims.to_json() {
            let reparsed = DelegationClaims::from_json(&encoded)
                .unwrap_or_else(|e| panic!("re-encoded DelegationClaims must parse: {e}"));
            assert_eq!(claims, reparsed, "DelegationClaims JSON must round-trip");
        }
    }

    if let Ok(token) = std::str::from_utf8(data) {
        let _ = verify(token, issuer_keys(), NOW);
    }

    let _ = parse_as::<Envelope>(data, &Limits::DEFAULT);
});
