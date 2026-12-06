//! Agent Cards: reading, pinning, signatures, the gateway's own card and the
//! declared payload types.
//!
//! The canonical form is checked against `serde_json`, an independent
//! implementation: for the ASCII documents used here, a `serde_json` map
//! sorts its members and writes no whitespace, which is what RFC 8785 asks of
//! them. Signatures are made by this file from that independent rendering, so
//! a card signed outside the crate is what the crate verifies.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use serde_json::{Value, json};
use tatarus_a2a::{
    AgentCard, CARD_PATH, CardError, CardPin, MAX_CARD_BYTES, Message, Origin, PinnedKeys, Signing,
    classify,
};
use tatarus_core::ResourceUri;
use tatarus_crypto::jws::sign_compact;
use tatarus_crypto::{SignatureAlgorithm, SigningKey, b64url_encode, sha256};

fn gateway() -> ResourceUri {
    ResourceUri::parse("https://gateway.example.com/a2a/support").unwrap()
}

/// A 1.0 card with two skills and a gRPC endpoint next to the JSON-RPC one.
fn current_card() -> Value {
    json!({
        "name": "Support agent",
        "description": "Answers support questions",
        "version": "1.2.0",
        "supportedInterfaces": [
            {"url": "https://origin.internal/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"},
            {"url": "https://origin.internal:9443", "protocolBinding": "GRPC", "protocolVersion": "1.0"},
        ],
        "capabilities": {"streaming": true, "pushNotifications": true},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [
            {"id": "refund", "name": "Refund", "inputModes": ["application/json"]},
            {"id": "faq", "name": "FAQ"},
        ],
    })
}

/// A 0.3 card.
fn legacy_card() -> Value {
    json!({
        "name": "Legacy agent",
        "protocolVersion": "0.3.0",
        "url": "https://origin.internal/a2a",
        "preferredTransport": "JSONRPC",
        "additionalInterfaces": [
            {"url": "https://origin.internal:9443", "transport": "GRPC"},
            {"url": "https://origin.internal/rpc", "transport": "JSONRPC"},
        ],
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [{"id": "faq", "name": "FAQ"}],
    })
}

fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn parse(value: &Value) -> AgentCard {
    AgentCard::parse(&bytes(value)).unwrap()
}

fn key() -> SigningKey {
    SigningKey::generate(SignatureAlgorithm::Es256).unwrap()
}

fn pinned(key: &SigningKey) -> PinnedKeys {
    std::iter::once(key.public_key()).collect()
}

/// The independent canonical form: `serde_json` sorts the members and writes
/// no whitespace.
fn independent_canonical(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

/// Signs `card` as an origin would, from the independent canonical form.
fn sign_outside(card: &Value, signer: &SigningKey, header: &Value) -> Value {
    let token = sign_compact(
        &serde_json::to_vec(header).unwrap(),
        &independent_canonical(card),
        signer,
    )
    .unwrap();
    let mut parts = token.split('.');
    let protected = parts.next().unwrap();
    let _payload = parts.next().unwrap();
    let signature = parts.next().unwrap();
    let mut signed = card.clone();
    signed.as_object_mut().unwrap().insert(
        "signatures".to_owned(),
        json!([{"protected": protected, "signature": signature}]),
    );
    signed
}

fn header_for(signer: &SigningKey) -> Value {
    json!({"alg": "ES256", "kid": signer.key_id().as_str(), "typ": "JOSE"})
}

fn signed_card(signer: &SigningKey) -> Value {
    sign_outside(&current_card(), signer, &header_for(signer))
}

// ---------------------------------------------------------------- reading --

#[test]
fn the_card_path_is_the_one_well_known_path() {
    assert_eq!(CARD_PATH, "/.well-known/agent-card.json");
}

#[test]
fn a_card_is_read_and_its_name_is_kept() {
    let card = parse(&current_card());
    assert_eq!(card.name(), "Support agent");
    assert_eq!(card.signature_count(), 0);
}

#[test]
fn the_canonical_bytes_are_what_an_independent_canonicaliser_writes() {
    let card = parse(&current_card());
    assert_eq!(
        card.canonical_bytes(),
        independent_canonical(&current_card())
    );
}

#[test]
fn the_pin_is_the_digest_of_the_canonical_bytes() {
    let card = parse(&current_card());
    assert_eq!(
        card.pin(),
        CardPin::new(sha256(&independent_canonical(&current_card())))
    );
}

#[test]
fn two_renderings_of_one_card_have_one_pin() {
    let a = AgentCard::parse(br#"{"name":"A","skills":[{"id":"x"}],"url":"https://o.example/a"}"#)
        .unwrap();
    let b = AgentCard::parse(
        b"{ \"url\" : \"https://o.example/a\",\n  \"skills\":[ {\"id\" : \"x\"} ], \"name\":\"A\" }",
    )
    .unwrap();
    assert_eq!(a.pin(), b.pin());
    assert_eq!(a.canonical_bytes(), b.canonical_bytes());
}

#[test]
fn a_card_with_one_field_changed_has_another_pin() {
    let mut other = current_card();
    other["version"] = json!("1.2.1");
    assert_ne!(parse(&current_card()).pin(), parse(&other).pin());
}

#[test]
fn the_signatures_are_not_part_of_the_pin() {
    let signer = key();
    let plain = parse(&current_card());
    let signed = parse(&signed_card(&signer));
    assert_eq!(signed.signature_count(), 1);
    assert_eq!(plain.pin(), signed.pin());
    assert_eq!(plain.canonical_bytes(), signed.canonical_bytes());
}

#[test]
fn the_pin_displays_as_hex_and_debug_names_it() {
    let pin = parse(&current_card()).pin();
    let shown = pin.to_string();
    assert_eq!(shown.len(), 64);
    assert!(shown.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(format!("{pin:?}"), format!("CardPin({shown})"));
}

#[test]
fn a_card_over_the_size_limit_is_refused() {
    let mut body = br#"{"name":"A","description":""#.to_vec();
    body.resize(MAX_CARD_BYTES, b'a');
    body.extend_from_slice(br#""}"#);
    assert_eq!(AgentCard::parse(&body).unwrap_err(), CardError::TooLarge);
}

#[test]
fn a_card_of_exactly_the_size_limit_is_read() {
    let head = br#"{"name":"A","description":""#;
    let tail = br#""}"#;
    let mut body = head.to_vec();
    body.resize(MAX_CARD_BYTES - tail.len(), b'a');
    body.extend_from_slice(tail);
    assert_eq!(body.len(), MAX_CARD_BYTES);
    assert!(AgentCard::parse(&body).is_ok());
}

#[test]
fn a_card_that_is_not_strict_json_is_refused() {
    for body in [
        &br#"{"name":"A","name":"B"}"#[..],
        br#"{"name":"A",}"#,
        br#"{"name":"A"} trailing"#,
        br#"{"name":"A","n":1e999}"#,
        br#"{"name":"A","n":NaN}"#,
        b"",
        b"\xef\xbb\xbf{\"name\":\"A\"}",
        br#"{"name":"A","s":"\ud800"}"#,
    ] {
        assert_eq!(
            AgentCard::parse(body).unwrap_err(),
            CardError::NotStrictJson,
            "{}",
            String::from_utf8_lossy(body)
        );
    }
}

#[test]
fn a_document_that_is_not_an_object_is_not_a_card() {
    for body in [&b"[]"[..], b"\"A\"", b"null", b"7"] {
        assert_eq!(AgentCard::parse(body).unwrap_err(), CardError::NotACard);
    }
}

#[test]
fn a_card_without_a_usable_name_is_not_a_card() {
    for card in [
        json!({}),
        json!({"name": ""}),
        json!({"name": 7}),
        json!({"name": null}),
        json!({"name": ["A"]}),
        json!({"name": "a".repeat(2049)}),
    ] {
        assert_eq!(
            AgentCard::parse(&bytes(&card)).unwrap_err(),
            CardError::NotACard
        );
    }
}

#[test]
fn a_card_nested_deeper_than_the_limit_is_refused() {
    let mut value = json!("leaf");
    for _ in 0..40 {
        value = json!({"n": value});
    }
    let card = json!({"name": "A", "extra": value});
    assert_eq!(
        AgentCard::parse(&bytes(&card)).unwrap_err(),
        CardError::NotStrictJson
    );
}

#[test]
fn a_card_with_more_members_than_the_limit_is_refused() {
    let many: Vec<Value> = (0..20_001).map(|n| json!(n)).collect();
    let card = json!({"name": "A", "many": many});
    assert_eq!(
        AgentCard::parse(&bytes(&card)).unwrap_err(),
        CardError::NotStrictJson
    );
}

#[test]
fn members_the_gateway_does_not_read_are_kept_and_pinned() {
    let mut card = current_card();
    card["x-vendor"] = json!({"anything": [1, 2, 3]});
    let read = parse(&card);
    assert_eq!(read.canonical_bytes(), independent_canonical(&card));
}

#[test]
fn malformed_skills_are_refused() {
    for skills in [
        json!("faq"),
        json!([{"name": "no id"}]),
        json!([{"id": ""}]),
        json!([{"id": 3}]),
        json!([null]),
        json!([{"id": "a", "inputModes": "text/plain"}]),
        json!([{"id": "a", "inputModes": ["not a type"]}]),
        json!([{"id": "a", "outputModes": [7]}]),
    ] {
        let mut card = current_card();
        card["skills"] = skills.clone();
        assert!(
            matches!(
                AgentCard::parse(&bytes(&card)),
                Err(CardError::BadMember("skills"))
            ),
            "{skills}"
        );
    }
}

#[test]
fn more_skills_than_the_limit_are_refused() {
    let skills: Vec<Value> = (0..257).map(|n| json!({"id": format!("s{n}")})).collect();
    let mut card = current_card();
    card["skills"] = json!(skills);
    assert!(matches!(
        AgentCard::parse(&bytes(&card)),
        Err(CardError::BadMember("skills"))
    ));
}

#[test]
fn malformed_modes_are_refused() {
    for member in ["defaultInputModes", "defaultOutputModes"] {
        for modes in [
            json!("text/plain"),
            json!([7]),
            json!(["text"]),
            json!(["text/"]),
            json!(["/plain"]),
            json!(["text/pla in"]),
            json!(["*"]),
            json!(["text/*/x"]),
            json!(["/*"]),
        ] {
            let mut card = current_card();
            card[member] = modes.clone();
            assert!(AgentCard::parse(&bytes(&card)).is_err(), "{member} {modes}");
        }
    }
}

#[test]
fn wildcard_modes_are_read() {
    let mut card = current_card();
    card["defaultInputModes"] = json!(["*/*", "image/*", "text/plain; charset=utf-8"]);
    assert!(AgentCard::parse(&bytes(&card)).is_ok());
}

#[test]
fn more_modes_than_the_limit_are_refused() {
    let modes: Vec<Value> = (0..65).map(|n| json!(format!("text/x-{n}"))).collect();
    let mut card = current_card();
    card["defaultInputModes"] = json!(modes);
    assert!(AgentCard::parse(&bytes(&card)).is_err());
}

#[test]
fn malformed_interfaces_and_urls_are_refused() {
    for (member, value) in [
        ("supportedInterfaces", json!("x")),
        ("supportedInterfaces", json!(["x"])),
        ("supportedInterfaces", json!([{"url": 7}])),
        ("supportedInterfaces", json!([{"url": ""}])),
        ("additionalInterfaces", json!({"url": "x"})),
        ("url", json!(7)),
        ("url", json!("")),
        ("url", json!("u".repeat(2049))),
    ] {
        let mut card = legacy_card();
        card[member] = value.clone();
        assert!(AgentCard::parse(&bytes(&card)).is_err(), "{member} {value}");
    }
}

// ------------------------------------------------------------- signatures --

#[test]
fn a_malformed_signatures_member_is_refused() {
    for signatures in [
        json!("sig"),
        json!({"protected": "a", "signature": "b"}),
        json!([1]),
        json!([{"protected": "a"}]),
        json!([{"signature": "b"}]),
        json!([{"protected": "a", "signature": 7}]),
        json!([{"protected": "a", "signature": "b", "extra": 1}]),
        json!(vec![json!({"protected": "a", "signature": "b"}); 5]),
        json!([{"protected": "x".repeat(2049), "signature": "b"}]),
        json!([{"protected": "a", "signature": "x".repeat(2049)}]),
    ] {
        let mut card = current_card();
        card["signatures"] = signatures.clone();
        assert_eq!(
            AgentCard::parse(&bytes(&card)).unwrap_err(),
            CardError::BadMember("signatures"),
            "{signatures}"
        );
    }
}

#[test]
fn a_card_with_no_signature_is_unsigned() {
    let card = parse(&current_card());
    assert_eq!(card.signing(&PinnedKeys::new()).unwrap(), Signing::Unsigned);
}

#[test]
fn a_signature_made_outside_the_crate_verifies_under_the_pinned_key() {
    let signer = key();
    let card = parse(&signed_card(&signer));
    match card.signing(&pinned(&signer)).unwrap() {
        Signing::Signed { signers } => {
            assert_eq!(signers, BTreeSet::from([signer.key_id()]));
        }
        Signing::Unsigned => panic!("a signed card was read as unsigned"),
    }
}

#[test]
fn an_ed25519_signature_verifies_under_its_pinned_key() {
    let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let header = json!({"alg": "EdDSA", "kid": signer.key_id().as_str()});
    let card = parse(&sign_outside(&current_card(), &signer, &header));
    assert!(matches!(
        card.signing(&pinned(&signer)).unwrap(),
        Signing::Signed { .. }
    ));
}

#[test]
fn a_signed_card_of_the_largest_size_still_verifies() {
    // The signing input is the card in base64url, a third longer than the
    // card: a limit on the token that forgot that would refuse a card the
    // gateway reads.
    let signer = key();
    let mut card = current_card();
    let filler = "a".repeat(MAX_CARD_BYTES - 4096);
    card.as_object_mut()
        .unwrap()
        .insert("description".to_owned(), json!(filler));
    let large = sign_outside(&card, &signer, &header_for(&signer));
    assert!(bytes(&large).len() < MAX_CARD_BYTES);
    assert!(bytes(&large).len() > MAX_CARD_BYTES - 8192);
    let read = parse(&large);
    assert!(matches!(
        read.signing(&pinned(&signer)).unwrap(),
        Signing::Signed { .. }
    ));
}

#[test]
fn a_card_changed_after_it_was_signed_does_not_verify() {
    let signer = key();
    let mut tampered = signed_card(&signer);
    tampered["supportedInterfaces"][0]["url"] = json!("https://evil.example/a2a");
    let card = parse(&tampered);
    assert_eq!(
        card.signing(&pinned(&signer)).unwrap_err(),
        CardError::BadSignature
    );
}

#[test]
fn a_signature_that_is_not_pinned_verifies_nothing() {
    let signer = key();
    let other = key();
    let card = parse(&signed_card(&signer));
    assert_eq!(
        card.signing(&pinned(&other)).unwrap_err(),
        CardError::BadSignature
    );
    assert_eq!(
        card.signing(&PinnedKeys::new()).unwrap_err(),
        CardError::BadSignature
    );
}

#[test]
fn a_kid_cannot_pick_a_key_it_does_not_belong_to() {
    // The attacker signs with its own key but names the pinned key's `kid`.
    let pinned_signer = key();
    let attacker = key();
    let header = json!({"alg": "ES256", "kid": pinned_signer.key_id().as_str()});
    let card = parse(&sign_outside(&current_card(), &attacker, &header));
    assert_eq!(
        card.signing(&pinned(&pinned_signer)).unwrap_err(),
        CardError::BadSignature
    );
}

#[test]
fn a_header_with_the_wrong_algorithm_does_not_verify() {
    let signer = key();
    for alg in ["none", "HS256", "EdDSA", "RS256", ""] {
        let header = json!({"alg": alg, "kid": signer.key_id().as_str()});
        let card = parse(&sign_outside(&current_card(), &signer, &header));
        assert_eq!(
            card.signing(&pinned(&signer)).unwrap_err(),
            CardError::BadSignature,
            "alg {alg}"
        );
    }
}

#[test]
fn a_header_with_a_critical_extension_does_not_verify() {
    let signer = key();
    let header = json!({
        "alg": "ES256",
        "kid": signer.key_id().as_str(),
        "crit": ["exp"],
        "exp": 1,
    });
    let card = parse(&sign_outside(&current_card(), &signer, &header));
    assert_eq!(
        card.signing(&pinned(&signer)).unwrap_err(),
        CardError::BadSignature
    );
}

#[test]
fn a_header_with_no_kid_or_a_bad_one_verifies_nothing() {
    let signer = key();
    for header in [
        json!({"alg": "ES256"}),
        json!({"alg": "ES256", "kid": 7}),
        json!({"alg": "ES256", "kid": ""}),
        json!({"alg": "ES256", "kid": "not-a-pinned-key"}),
    ] {
        let card = parse(&sign_outside(&current_card(), &signer, &header));
        assert_eq!(
            card.signing(&pinned(&signer)).unwrap_err(),
            CardError::BadSignature,
            "{header}"
        );
    }
}

#[test]
fn a_header_that_is_not_an_object_or_repeats_a_member_verifies_nothing() {
    let signer = key();
    let kid = signer.key_id();
    for header in [
        b"[]".to_vec(),
        b"\"x\"".to_vec(),
        format!(r#"{{"alg":"ES256","kid":"{kid}","kid":"{kid}"}}"#).into_bytes(),
        format!(r#"{{"alg":"HS256","alg":"ES256","kid":"{kid}"}}"#).into_bytes(),
        b"not json".to_vec(),
    ] {
        let token =
            sign_compact(&header, &independent_canonical(&current_card()), &signer).unwrap();
        let mut parts = token.split('.');
        let (protected, _, signature) = (
            parts.next().unwrap(),
            parts.next().unwrap(),
            parts.next().unwrap(),
        );
        let mut card = current_card();
        card["signatures"] = json!([{"protected": protected, "signature": signature}]);
        assert_eq!(
            parse(&card).signing(&pinned(&signer)).unwrap_err(),
            CardError::BadSignature
        );
    }
}

#[test]
fn a_signature_that_is_not_base64url_verifies_nothing() {
    let signer = key();
    for (protected, signature) in [("***", "***"), ("", ""), ("e30", "AAAA="), ("e30=", "AAAA")] {
        let mut card = current_card();
        card["signatures"] = json!([{"protected": protected, "signature": signature}]);
        assert_eq!(
            parse(&card).signing(&pinned(&signer)).unwrap_err(),
            CardError::BadSignature
        );
    }
}

#[test]
fn jku_jwk_x5u_and_x5c_in_the_header_are_not_followed_or_trusted() {
    // The attacker signs with a key of its own and hands the verifier that key
    // in every way a JWS header allows. The verifier uses only the pinned key.
    let pinned_signer = key();
    let attacker = key();
    let header = json!({
        "alg": "ES256",
        "kid": attacker.key_id().as_str(),
        "jku": "https://attacker.example/keys.json",
        "x5u": "https://attacker.example/cert.pem",
        "x5c": ["AAAA"],
        "jwk": serde_json::from_str::<Value>(&attacker.public_key().to_jwk()).unwrap(),
    });
    let card = parse(&sign_outside(&current_card(), &attacker, &header));
    assert_eq!(
        card.signing(&pinned(&pinned_signer)).unwrap_err(),
        CardError::BadSignature
    );
    // And the same header with the attacker's key pinned is the only thing
    // that makes it verify: the key came from the pin, not from the header.
    assert!(card.signing(&pinned(&attacker)).is_ok());
}

#[test]
fn one_verifying_signature_among_bad_ones_is_enough_and_names_its_key() {
    let good = key();
    let bad = key();
    let signed = signed_card(&good);
    let bad_signed = sign_outside(&current_card(), &bad, &header_for(&bad));
    let mut card = current_card();
    card["signatures"] = json!([
        bad_signed["signatures"][0].clone(),
        signed["signatures"][0].clone(),
    ]);
    let read = parse(&card);
    assert_eq!(read.signature_count(), 2);
    match read.signing(&pinned(&good)).unwrap() {
        Signing::Signed { signers } => assert_eq!(signers, BTreeSet::from([good.key_id()])),
        Signing::Unsigned => panic!("unsigned"),
    }
}

#[test]
fn two_pinned_signers_are_both_reported() {
    let a = key();
    let b = key();
    let mut card = current_card();
    card["signatures"] = json!([
        sign_outside(&current_card(), &a, &header_for(&a))["signatures"][0].clone(),
        sign_outside(&current_card(), &b, &header_for(&b))["signatures"][0].clone(),
    ]);
    let keys: PinnedKeys = [a.public_key(), b.public_key()].into_iter().collect();
    assert_eq!(keys.len(), 2);
    match parse(&card).signing(&keys).unwrap() {
        Signing::Signed { signers } => {
            assert_eq!(signers, BTreeSet::from([a.key_id(), b.key_id()]));
        }
        Signing::Unsigned => panic!("unsigned"),
    }
}

#[test]
fn the_unprotected_header_of_a_signature_is_not_read() {
    let signer = key();
    let mut card = signed_card(&signer);
    card["signatures"][0]["header"] = json!({"kid": "someone-else", "alg": "none"});
    assert!(parse(&card).signing(&pinned(&signer)).is_ok());
}

#[test]
fn pinned_keys_count_and_emptiness() {
    let mut keys = PinnedKeys::new();
    assert!(keys.is_empty());
    assert_eq!(keys.len(), 0);
    let signer = key();
    keys.pin(signer.public_key());
    keys.pin(signer.public_key());
    assert!(!keys.is_empty());
    assert_eq!(keys.len(), 1);
}

// -------------------------------------------------------------- admission --

#[test]
fn a_partner_card_needs_a_verifying_signature() {
    let signer = key();
    let keys = pinned(&signer);
    assert_eq!(
        parse(&current_card())
            .admit_for_review(Origin::Partner, &keys)
            .unwrap_err(),
        CardError::PartnerUnsigned
    );
    assert!(matches!(
        parse(&signed_card(&signer))
            .admit_for_review(Origin::Partner, &keys)
            .unwrap(),
        Signing::Signed { .. }
    ));
    assert_eq!(
        parse(&signed_card(&signer))
            .admit_for_review(Origin::Partner, &pinned(&key()))
            .unwrap_err(),
        CardError::BadSignature
    );
}

#[test]
fn an_internal_card_may_be_unsigned_but_not_wrongly_signed() {
    let signer = key();
    assert_eq!(
        parse(&current_card())
            .admit_for_review(Origin::Internal, &PinnedKeys::new())
            .unwrap(),
        Signing::Unsigned
    );
    assert!(matches!(
        parse(&signed_card(&signer))
            .admit_for_review(Origin::Internal, &pinned(&signer))
            .unwrap(),
        Signing::Signed { .. }
    ));
    let mut tampered = signed_card(&signer);
    tampered["name"] = json!("Other");
    assert_eq!(
        parse(&tampered)
            .admit_for_review(Origin::Internal, &pinned(&signer))
            .unwrap_err(),
        CardError::BadSignature
    );
}

// -------------------------------------------------------------------- pin --

#[test]
fn the_pinned_card_passes_and_any_other_is_a_mismatch() {
    let card = parse(&current_card());
    assert_eq!(card.check_pin(&card.pin()), Ok(()));
    let mut changed = current_card();
    changed["description"] = json!("Now it also does something else");
    assert_eq!(
        parse(&changed).check_pin(&card.pin()),
        Err(CardError::PinMismatch)
    );
}

#[test]
fn a_resigned_card_with_the_same_content_still_matches_its_pin() {
    let first = key();
    let second = key();
    let pin = parse(&signed_card(&first)).pin();
    let resigned = parse(&signed_card(&second));
    assert_eq!(resigned.check_pin(&pin), Ok(()));
}

// ---------------------------------------------------------- gateway's card --

#[test]
fn the_gateway_card_leads_to_the_gateway_and_drops_other_bindings() {
    let served = parse(&current_card()).for_gateway(&gateway()).unwrap();
    let out: Value = serde_json::from_slice(served.canonical_bytes()).unwrap();
    assert_eq!(
        out["supportedInterfaces"],
        json!([{
            "url": "https://gateway.example.com/a2a/support",
            "protocolBinding": "JSONRPC",
            "protocolVersion": "1.0",
        }])
    );
    assert!(!String::from_utf8_lossy(served.canonical_bytes()).contains("origin.internal"));
}

#[test]
fn the_gateway_card_keeps_everything_else() {
    let served = parse(&current_card()).for_gateway(&gateway()).unwrap();
    let mut expected = current_card();
    expected["supportedInterfaces"] = json!([{
        "url": "https://gateway.example.com/a2a/support",
        "protocolBinding": "JSONRPC",
        "protocolVersion": "1.0",
    }]);
    assert_eq!(served.canonical_bytes(), independent_canonical(&expected));
}

#[test]
fn the_gateway_card_has_no_signature_of_the_origin() {
    let signer = key();
    let served = parse(&signed_card(&signer))
        .for_gateway(&gateway())
        .unwrap();
    assert_eq!(served.signature_count(), 0);
    assert!(!String::from_utf8_lossy(served.canonical_bytes()).contains("signatures"));
}

#[test]
fn a_legacy_card_is_rewritten_in_every_endpoint_and_other_transports_are_dropped() {
    let served = parse(&legacy_card()).for_gateway(&gateway()).unwrap();
    let out: Value = serde_json::from_slice(served.canonical_bytes()).unwrap();
    assert_eq!(out["url"], "https://gateway.example.com/a2a/support");
    assert_eq!(
        out["additionalInterfaces"],
        json!([{"url": "https://gateway.example.com/a2a/support", "transport": "JSONRPC"}])
    );
    assert!(!String::from_utf8_lossy(served.canonical_bytes()).contains("origin.internal"));
}

#[test]
fn a_legacy_card_with_no_preferred_transport_is_json_rpc() {
    let mut card = legacy_card();
    card.as_object_mut().unwrap().remove("preferredTransport");
    let served = parse(&card).for_gateway(&gateway()).unwrap();
    let out: Value = serde_json::from_slice(served.canonical_bytes()).unwrap();
    assert_eq!(out["url"], "https://gateway.example.com/a2a/support");
}

#[test]
fn a_legacy_card_whose_main_endpoint_is_not_json_rpc_is_refused() {
    for transport in ["GRPC", "HTTP+JSON", "jsonrpc", ""] {
        let mut card = legacy_card();
        card["preferredTransport"] = json!(transport);
        assert_eq!(
            parse(&card).for_gateway(&gateway()).unwrap_err(),
            CardError::NoEndpoint,
            "{transport}"
        );
    }
}

#[test]
fn a_card_with_no_json_rpc_endpoint_is_refused() {
    let mut card = current_card();
    card["supportedInterfaces"] = json!([
        {"url": "https://origin.internal:9443", "protocolBinding": "GRPC"},
    ]);
    assert_eq!(
        parse(&card).for_gateway(&gateway()).unwrap_err(),
        CardError::NoEndpoint
    );
    assert_eq!(
        parse(&json!({"name": "Bare"}))
            .for_gateway(&gateway())
            .unwrap_err(),
        CardError::NoEndpoint
    );
}

#[test]
fn a_binding_name_is_matched_exactly() {
    let mut card = current_card();
    card["supportedInterfaces"] = json!([
        {"url": "https://origin.internal/a", "protocolBinding": "jsonrpc"},
        {"url": "https://origin.internal/b", "protocolBinding": "JSONRPC "},
        {"url": "https://origin.internal/c"},
    ]);
    assert_eq!(
        parse(&card).for_gateway(&gateway()).unwrap_err(),
        CardError::NoEndpoint
    );
}

#[test]
fn the_gateway_card_has_a_pin_of_its_own() {
    let origin = parse(&current_card());
    let served = origin.for_gateway(&gateway()).unwrap();
    assert_ne!(origin.pin(), served.pin());
    assert_eq!(served.pin(), CardPin::new(sha256(served.canonical_bytes())));
}

// --------------------------------------------------------- the card served --

#[test]
fn the_card_the_gateway_signs_verifies_under_its_key_and_is_the_canonical_card() {
    let gateway_key = key();
    let served = parse(&current_card()).for_gateway(&gateway()).unwrap();
    let bytes = served.signed_by(&gateway_key).unwrap();
    let reread = AgentCard::parse(&bytes).unwrap();
    assert_eq!(reread.signature_count(), 1);
    assert_eq!(reread.canonical_bytes(), served.canonical_bytes());
    assert_eq!(reread.pin(), served.pin());
    match reread.signing(&pinned(&gateway_key)).unwrap() {
        Signing::Signed { signers } => assert_eq!(signers, BTreeSet::from([gateway_key.key_id()])),
        Signing::Unsigned => panic!("unsigned"),
    }
    // The bytes served are themselves canonical.
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(bytes, independent_canonical(&value));
}

#[test]
fn the_card_the_gateway_signs_names_the_algorithm_and_key_in_its_header() {
    let gateway_key = key();
    let bytes = parse(&current_card()).signed_by(&gateway_key).unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    let protected = value["signatures"][0]["protected"].as_str().unwrap();
    let header: Value =
        serde_json::from_slice(&tatarus_crypto::b64url_decode_strict(protected).unwrap()).unwrap();
    assert_eq!(
        header,
        json!({"alg": "ES256", "kid": gateway_key.key_id().as_str(), "typ": "JOSE"})
    );
    let ed = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let bytes = parse(&current_card()).signed_by(&ed).unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    let protected = value["signatures"][0]["protected"].as_str().unwrap();
    let header: Value =
        serde_json::from_slice(&tatarus_crypto::b64url_decode_strict(protected).unwrap()).unwrap();
    assert_eq!(header["alg"], "EdDSA");
}

#[test]
fn the_signature_covers_the_canonical_card_and_nothing_else() {
    let gateway_key = key();
    let card = parse(&current_card());
    let bytes = card.signed_by(&gateway_key).unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    let protected = value["signatures"][0]["protected"].as_str().unwrap();
    let signature = value["signatures"][0]["signature"].as_str().unwrap();
    let input = format!(
        "{protected}.{}",
        b64url_encode(&independent_canonical(&current_card()))
    );
    gateway_key
        .public_key()
        .verify(
            input.as_bytes(),
            &tatarus_crypto::b64url_decode_strict(signature).unwrap(),
        )
        .unwrap();
}

#[test]
fn only_the_named_members_survive_in_the_minimal_card() {
    let card = parse(&current_card());
    let minimal = card.only_members(&["name", "supportedInterfaces", "nonexistent", "name"]);
    let out: Value = serde_json::from_slice(minimal.canonical_bytes()).unwrap();
    let keys: Vec<&str> = out
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, ["name", "supportedInterfaces"]);
    assert_eq!(out["name"], "Support agent");
}

#[test]
fn the_minimal_card_leaks_nothing_it_was_not_asked_for() {
    let mut extended = current_card();
    extended["description"] = json!("internal: runs against billing-db");
    extended["securitySchemes"] = json!({"s": {"type": "apiKey"}});
    let minimal = parse(&extended).only_members(&["name"]);
    let text = String::from_utf8_lossy(minimal.canonical_bytes());
    assert!(!text.contains("billing-db"));
    assert!(!text.contains("securitySchemes"));
    assert!(!text.contains("skills"));
}

#[test]
fn skills_are_masked_to_the_permitted_ones() {
    let card = parse(&current_card());
    let only_faq = card.with_skills(&BTreeSet::from(["faq"]));
    let out: Value = serde_json::from_slice(only_faq.canonical_bytes()).unwrap();
    let ids: Vec<&str> = out["skills"]
        .as_array()
        .unwrap()
        .iter()
        .map(|skill| skill["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["faq"]);
    let none = card.with_skills(&BTreeSet::new());
    let out: Value = serde_json::from_slice(none.canonical_bytes()).unwrap();
    assert_eq!(out["skills"], json!([]));
    let all = card.with_skills(&BTreeSet::from(["faq", "refund"]));
    assert_eq!(all.canonical_bytes(), card.canonical_bytes());
}

#[test]
fn masking_the_skills_of_a_card_with_none_changes_nothing() {
    let card = parse(&json!({"name": "Bare"}));
    assert_eq!(
        card.with_skills(&BTreeSet::new()).canonical_bytes(),
        card.canonical_bytes()
    );
}

#[test]
fn masking_does_not_widen_the_declared_input_types() {
    let card = parse(&current_card());
    let masked = card.with_skills(&BTreeSet::from(["faq"]));
    assert!(card.declared_input_types().declares("application/json"));
    assert!(!masked.declared_input_types().declares("application/json"));
}

// ----------------------------------------------------------- declared types --

fn message_of(parts: Value) -> Message {
    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "SendMessage",
        "params": {"message": {"messageId": "m1", "role": "ROLE_USER", "parts": parts}},
    }))
    .unwrap();
    let mut headers = http::HeaderMap::new();
    headers.insert("a2a-version", http::HeaderValue::from_static("1.0"));
    classify(&headers, &body)
        .unwrap()
        .message()
        .unwrap()
        .clone()
}

#[test]
fn declared_types_are_the_defaults_and_the_skills_inputs() {
    let types = parse(&current_card()).declared_input_types();
    assert!(types.declares("text/plain"));
    assert!(types.declares("application/json"));
    assert!(!types.declares("image/png"));
    assert!(!types.is_empty());
}

#[test]
fn output_modes_do_not_declare_input() {
    let card = parse(&json!({
        "name": "A",
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["image/png"],
        "skills": [{"id": "s", "outputModes": ["application/pdf"]}],
    }));
    let types = card.declared_input_types();
    assert!(!types.declares("image/png"));
    assert!(!types.declares("application/pdf"));
}

#[test]
fn a_card_that_declares_nothing_accepts_no_part() {
    let types = parse(&json!({"name": "A"})).declared_input_types();
    assert!(types.is_empty());
    assert!(!types.declares("text/plain"));
    assert_eq!(
        types
            .allows(&message_of(json!([{"text": "hi"}])))
            .unwrap_err()
            .part,
        0
    );
}

#[test]
fn parameters_and_case_do_not_matter_when_comparing_types() {
    let card = parse(&json!({"name": "A", "defaultInputModes": ["Text/Plain; charset=utf-8"]}));
    let types = card.declared_input_types();
    assert!(types.declares("text/plain"));
    assert!(types.declares("TEXT/PLAIN;charset=ascii"));
    assert!(types.declares("text/plain ; q=1"));
    assert!(!types.declares("text/plainx"));
    assert!(!types.declares("text/html"));
}

#[test]
fn a_wildcard_is_declared_only_when_the_card_declares_it() {
    let narrow = parse(&json!({"name": "A", "defaultInputModes": ["text/plain"]}));
    assert!(!narrow.declared_input_types().declares("*/*"));
    assert!(!narrow.declared_input_types().declares("text/*"));
    let kind = parse(&json!({"name": "A", "defaultInputModes": ["image/*"]}));
    assert!(kind.declared_input_types().declares("image/png"));
    assert!(kind.declared_input_types().declares("IMAGE/SVG+XML"));
    assert!(!kind.declared_input_types().declares("text/plain"));
    assert!(!kind.declared_input_types().declares("imagex/png"));
    let all = parse(&json!({"name": "A", "defaultInputModes": ["*/*"]}));
    assert!(all.declared_input_types().declares("anything/at-all"));
}

#[test]
fn a_message_is_allowed_when_every_part_is_declared() {
    let types = parse(&current_card()).declared_input_types();
    let message = message_of(json!([
        {"text": "hello"},
        {"data": {"order": 7}},
    ]));
    assert_eq!(types.allows(&message), Ok(()));
}

#[test]
fn the_first_part_that_is_not_declared_is_named_by_its_position() {
    let types =
        parse(&json!({"name": "A", "defaultInputModes": ["text/plain"]})).declared_input_types();
    let message = message_of(json!([
        {"text": "hello"},
        {"text": "again"},
        {"data": {"x": 1}},
        {"url": "https://files.example.com/a.png", "mediaType": "image/png"},
    ]));
    assert_eq!(types.allows(&message).unwrap_err().part, 2);
}

#[test]
fn a_file_is_checked_by_the_type_it_names_and_one_that_names_none_is_refused() {
    let types = parse(&json!({"name": "A", "defaultInputModes": ["application/pdf"]}))
        .declared_input_types();
    assert_eq!(
        types.allows(&message_of(json!([
            {"url": "https://files.example.com/a.pdf", "mediaType": "application/pdf"},
        ]))),
        Ok(())
    );
    assert_eq!(
        types
            .allows(&message_of(json!([
                {"url": "https://files.example.com/a.png", "mediaType": "image/png"},
            ])))
            .unwrap_err()
            .part,
        0
    );
    assert_eq!(
        types
            .allows(&message_of(json!([{"url": "https://files.example.com/a"}])))
            .unwrap_err()
            .part,
        0
    );
}

#[test]
fn the_undeclared_type_error_names_the_position_and_nothing_the_client_sent() {
    let types =
        parse(&json!({"name": "A", "defaultInputModes": ["text/plain"]})).declared_input_types();
    let message = message_of(json!([
        {"url": "https://files.example.com/secret", "mediaType": "x-private/leaky"},
    ]));
    let error = types.allows(&message).unwrap_err();
    let shown = format!("{error} {error:?}");
    assert!(!shown.contains("leaky"));
    assert!(!shown.contains("secret"));
}

#[test]
fn the_card_errors_have_fixed_messages() {
    for error in [
        CardError::TooLarge,
        CardError::NotStrictJson,
        CardError::NotACard,
        CardError::BadMember("skills"),
        CardError::BadSignature,
        CardError::PartnerUnsigned,
        CardError::PinMismatch,
        CardError::NoEndpoint,
        CardError::SigningFailed,
    ] {
        assert!(!error.to_string().is_empty());
    }
}
